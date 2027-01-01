//! Persistent ProtocolV10/V20 session over one BLE connection.
//!
//! `connect_and_handshake` runs the handshake once. Later `status`, `list`,
//! `pull`, and `delete` calls reuse that connection.

use anyhow::{anyhow, Result};
use plaud_core::command::{
    decode_handshake_response, decode_list_response, decode_list_response_v20,
    decode_status_response, sync_start_refused, Command, RecordingEntry, StatusResponse, CMD_LIST,
    CMD_STATUS, CMD_SYNC_FILE_START, CMD_SYNC_FILE_STOP, CMD_SYNC_FILE_STOP_RSP,
};
use plaud_core::credentials::CredentialStore;
use plaud_core::ogg::verify_ogg_opus;
use plaud_core::protocol::ProtocolKind;
use plaud_core::protocol_v10::token_from_secret;
use plaud_core::protocol_v20::{ProtocolV20, V20State};
use plaud_core::transfer::{IngestOutcome, TransferBuffer};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::part::{self, PartSink};
use crate::v20::{flush_writes, handshake_v20, next_command_frame, next_frame};
use crate::{detect_protocol, load_receipt, part_path, sha256_hex, write_receipt, Transport};

/// Bytes transferred so far during a pull.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PullProgress {
    pub session_id: u32,
    pub transferred: u32,
    pub total: u32,
}

pub type ProgressFn<'a> = &'a mut dyn FnMut(PullProgress);

/// Live handshake over an already-connected transport.
pub struct LiveSession {
    pub device_id: String,
    pub kind: ProtocolKind,
    v20: Option<ProtocolV20>,
    handshake_runs: u32,
}

impl LiveSession {
    pub fn handshake_runs(&self) -> u32 {
        self.handshake_runs
    }

    pub fn protocol_label(&self) -> &'static str {
        match self.kind {
            ProtocolKind::V10 => "ProtocolV10",
            ProtocolKind::V20 => "ProtocolV20",
        }
    }

    /// Connect, run `0xFE10`/`0xFE12` (ProtocolV20) or CMD 1 (ProtocolV10), and keep the link open.
    pub fn connect_and_handshake<S: CredentialStore>(
        transport: &mut impl Transport,
        store: &S,
        device_id: &str,
        protocol: Option<ProtocolKind>,
    ) -> Result<Self> {
        let kind = detect_protocol(transport, device_id, protocol)?;
        match kind {
            ProtocolKind::V20 => match handshake_v20(transport, store, device_id) {
                Ok(sm) => Ok(Self {
                    device_id: device_id.to_string(),
                    kind,
                    v20: Some(sm),
                    handshake_runs: 1,
                }),
                Err(e) => {
                    let _ = transport.disconnect();
                    Err(e)
                }
            },
            ProtocolKind::V10 => {
                handshake_v10(transport, store, device_id)?;
                Ok(Self {
                    device_id: device_id.to_string(),
                    kind,
                    v20: None,
                    handshake_runs: 1,
                })
            }
        }
    }

    pub fn status(&mut self, transport: &mut impl Transport) -> Result<StatusResponse> {
        if let Some(sm) = self.v20.as_mut() {
            sm.request_status().map_err(|e| anyhow!(e))?;
            let rsp = next_command_frame(transport, sm, CMD_STATUS)?;
            return decode_status_response(&rsp).map_err(|e| anyhow!(e));
        }
        transport.write(&Command::Status.encode())?;
        let rsp = transport.notify()?;
        decode_status_response(&rsp).map_err(|e| anyhow!(e))
    }

    pub fn list(&mut self, transport: &mut impl Transport) -> Result<Vec<RecordingEntry>> {
        if let Some(sm) = self.v20.as_mut() {
            sm.request_list().map_err(|e| anyhow!(e))?;
            let rsp = next_command_frame(transport, sm, CMD_LIST)?;
            return decode_list_response_v20(&rsp).map_err(|e| anyhow!(e));
        }
        transport.write(
            &Command::List {
                session_id: 0,
                timestamp: 0,
                retry: false,
            }
            .encode(),
        )?;
        let rsp = transport.notify()?;
        decode_list_response(&rsp).map_err(|e| anyhow!(e))
    }

    pub fn pull(
        &mut self,
        transport: &mut impl Transport,
        session_id: u32,
        file_size: Option<u32>,
        out_path: &Path,
        progress: Option<ProgressFn<'_>>,
    ) -> Result<String> {
        self.pull_with_cancel(transport, session_id, file_size, out_path, progress, None)
    }

    pub fn pull_with_cancel(
        &mut self,
        transport: &mut impl Transport,
        session_id: u32,
        file_size: Option<u32>,
        out_path: &Path,
        mut progress: Option<ProgressFn<'_>>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String> {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let listed_size = self
            .list(transport)?
            .into_iter()
            .find(|e| e.session_id == session_id)
            .map(|e| e.file_size)
            .ok_or_else(|| anyhow!("session {session_id} is not listed on the device"))?;
        let file_size = match file_size {
            Some(requested) if requested != listed_size => {
                return Err(anyhow!(
                    "requested size {requested} does not match listed recording size {listed_size}"
                ));
            }
            Some(requested) => requested,
            None => listed_size,
        };
        refuse_foreign_backup(out_path, &self.device_id)?;
        let part = part_path(out_path);
        if let Some((meta_device, meta_session, meta_size)) = part::read_meta(&part)? {
            if meta_device != self.device_id || meta_session != session_id || meta_size != file_size
            {
                return Err(anyhow!(
                    "partial download belongs to a different device or session"
                ));
            }
        } else if part.exists() {
            return Err(anyhow!(
                "partial download is missing device/session metadata"
            ));
        }
        part::write_meta(&part, &self.device_id, session_id, file_size)?;
        let partial = part::read_part(&part)?;
        let last = partial.len() as u32;
        let mut sink = PartSink::open_or_create(&part)?;
        report_progress(&mut progress, session_id, last, file_size);
        let mut buf =
            TransferBuffer::new(session_id, file_size, partial).map_err(|e| anyhow!(e))?;
        let saw_stop = self.pull_resilient(
            transport,
            session_id,
            file_size,
            &mut sink,
            &mut buf,
            &mut progress,
            cancel,
        )?;
        if !saw_stop {
            self.drain_transfer_end(transport)?;
        }
        let ogg = if let Some(sm) = self.v20.as_ref() {
            if buf.last_position() != file_size {
                return Err(anyhow!("transfer ended before the listed size"));
            }
            sm.decrypt_pulled(&buf.bytes).map_err(|e| anyhow!(e))?
        } else {
            buf.finish_ogg().map_err(|e| anyhow!(e))?
        };
        verify_ogg_opus(&ogg).map_err(|e| anyhow!(e))?;
        refuse_foreign_backup(out_path, &self.device_id)?;
        fs::write(out_path, &ogg)?;
        write_receipt(out_path, &self.device_id, session_id, file_size, &ogg)?;
        let _ = fs::remove_file(&part);
        let _ = fs::remove_file(part::meta_path(&part));
        self.stop_transfer(transport)?;
        self.wait_stop_rsp(transport)?;
        report_progress(&mut progress, session_id, file_size, file_size);
        Ok(format!("wrote {}", out_path.display()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn delete(
        &mut self,
        transport: &mut impl Transport,
        session_id: u32,
        confirmed: bool,
        verified_ogg: Option<&[u8]>,
        receipt_path: Option<&Path>,
    ) -> Result<String> {
        if !confirmed {
            return Ok("delete requires --yes".into());
        }
        let status = self.status(transport)?;
        let ogg = verified_ogg.ok_or_else(|| anyhow!("delete requires a verified backup"))?;
        let info = verify_ogg_opus(ogg).map_err(|_| anyhow!("backup Ogg failed verification"))?;
        if info.frames == 0 {
            return Err(anyhow!("empty backup cannot authorize deletion"));
        }
        let receipt = load_receipt(&self.device_id, session_id, ogg, receipt_path)?;
        let listed_size = self
            .list(transport)?
            .into_iter()
            .find(|e| e.session_id == session_id)
            .map(|e| e.file_size)
            .ok_or_else(|| anyhow!("session {session_id} is not listed on the device"))?;
        let digest_ok = receipt.sha256 == sha256_hex(ogg);
        if let Some(sm) = self.v20.as_mut() {
            let length_ok = receipt.raw_len == listed_size;
            sm.recording_active = status.recording;
            sm.delete(session_id, true, Some(ogg), digest_ok, length_ok)
                .map_err(|e| anyhow!(e))?;
            flush_writes(transport, sm)?;
            return Ok("deleted".into());
        }
        let raw_len = (info.frames as u32) * 80;
        let length_ok = receipt.raw_len == raw_len && receipt.raw_len == listed_size;
        let mut sm = plaud_core::protocol_v10::ProtocolV10::new();
        sm.on_connected().ok();
        sm.state = plaud_core::State::Handshaked;
        sm.recording_active = status.recording;
        sm.delete(session_id, true, Some(ogg), digest_ok, length_ok)
            .map_err(|e| anyhow!(e))?;
        for w in sm.take_writes() {
            transport.write(&w)?;
        }
        Ok("deleted".into())
    }

    pub fn close(&mut self, transport: &mut impl Transport) -> Result<()> {
        if let Some(sm) = self.v20.as_mut() {
            sm.disconnect();
        }
        self.v20 = None;
        transport.disconnect()
    }

    fn drain_transfer_end(&mut self, transport: &mut impl Transport) -> Result<()> {
        // A completed pull can leave the device CMD 29 notify queued. Drain it so
        // the next status/list on this connection is not decoded as a transfer frame.
        for _ in 0..8 {
            let pkt = if let Some(sm) = self.v20.as_mut() {
                match next_frame(transport, sm) {
                    Ok(p) => p,
                    Err(_) => return Ok(()),
                }
            } else {
                match transport.notify() {
                    Ok(p) => p,
                    Err(_) => return Ok(()),
                }
            };
            if pkt.len() >= 3 && pkt[0] == 1 && u16::from_le_bytes([pkt[1], pkt[2]]) == 29 {
                return Ok(());
            }
        }
        Ok(())
    }

    fn stop_transfer(&mut self, transport: &mut impl Transport) -> Result<()> {
        if let Some(sm) = self.v20.as_mut() {
            if sm.state == V20State::Transferring {
                let _ = sm.stop_transfer();
                let _ = flush_writes(transport, sm);
            }
            return Ok(());
        }
        let _ = transport.write(&Command::Stop.encode());
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn pull_resilient(
        &mut self,
        transport: &mut impl Transport,
        session_id: u32,
        file_size: u32,
        sink: &mut PartSink,
        buf: &mut TransferBuffer,
        progress: &mut Option<ProgressFn<'_>>,
        cancel: Option<&AtomicBool>,
    ) -> Result<bool> {
        let mut no_progress = 0u32;
        loop {
            if cancelled(cancel) {
                self.send_sync_stop(transport)?;
                let _ = self.wait_stop_rsp(transport);
                return Err(anyhow!("pull cancelled"));
            }
            let start_pos = buf.last_position();
            self.send_sync_start(transport, session_id, start_pos, file_size)?;
            match self.recv_sync_window(
                transport, session_id, file_size, sink, buf, progress, cancel,
            )? {
                SyncWindow::Done { saw_stop } => return Ok(saw_stop),
                SyncWindow::Cancelled => {
                    self.send_sync_stop(transport)?;
                    let _ = self.wait_stop_rsp(transport);
                    return Err(anyhow!("pull cancelled"));
                }
                SyncWindow::Gap => {
                    self.send_sync_stop(transport)?;
                    self.wait_stop_rsp(transport)?;
                    if buf.last_position() == start_pos {
                        no_progress += 1;
                        if no_progress > 3 {
                            return Err(anyhow!(
                                "transfer gap recovery made no progress after 3 restarts: expected_offset={} expected_size={file_size}",
                                buf.last_position()
                            ));
                        }
                    } else {
                        no_progress = 0;
                    }
                }
            }
        }
    }

    fn send_sync_start(
        &mut self,
        transport: &mut impl Transport,
        session_id: u32,
        last_position: u32,
        file_size: u32,
    ) -> Result<()> {
        if let Some(sm) = self.v20.as_mut() {
            sm.start_pull(session_id, last_position, file_size)
                .map_err(|e| anyhow!(e))?;
            flush_writes(transport, sm)?;
            return Ok(());
        }
        transport.write(
            &Command::Pull {
                session_id,
                last_position,
                file_size,
            }
            .encode(),
        )
    }

    fn send_sync_stop(&mut self, transport: &mut impl Transport) -> Result<()> {
        if let Some(sm) = self.v20.as_mut() {
            if sm.state == V20State::Transferring {
                sm.stop_transfer().map_err(|e| anyhow!(e))?;
                flush_writes(transport, sm)?;
            }
            return Ok(());
        }
        transport.write(&Command::Stop.encode())
    }

    fn next_plain(&mut self, transport: &mut impl Transport) -> Result<Vec<u8>> {
        if let Some(sm) = self.v20.as_mut() {
            next_frame(transport, sm)
        } else {
            transport.notify()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn recv_sync_window(
        &mut self,
        transport: &mut impl Transport,
        session_id: u32,
        file_size: u32,
        sink: &mut PartSink,
        buf: &mut TransferBuffer,
        progress: &mut Option<ProgressFn<'_>>,
        cancel: Option<&AtomicBool>,
    ) -> Result<SyncWindow> {
        loop {
            if cancelled(cancel) {
                return Ok(SyncWindow::Cancelled);
            }
            let pkt = self
                .next_plain(transport)
                .map_err(|_| anyhow!("transfer interrupted"))?;
            if pkt.len() >= 3 && pkt[0] == 1 {
                let cmd = u16::from_le_bytes([pkt[1], pkt[2]]);
                if cmd == CMD_SYNC_FILE_START {
                    sync_start_refused(&pkt).map_err(|e| anyhow!(e))?;
                    continue;
                }
                if cmd == CMD_SYNC_FILE_STOP {
                    return Ok(SyncWindow::Done { saw_stop: true });
                }
                continue;
            }
            match ingest_packet(sink, buf, &pkt, session_id, file_size, progress)? {
                IngestOutcome::Gap { .. } => return Ok(SyncWindow::Gap),
                IngestOutcome::Appended { done: true } => {
                    return Ok(SyncWindow::Done { saw_stop: false });
                }
                IngestOutcome::Appended { done: false }
                | IngestOutcome::Duplicate
                | IngestOutcome::IgnoredSession => {}
            }
        }
    }

    fn wait_stop_rsp(&mut self, transport: &mut impl Transport) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if Instant::now() >= deadline {
                return Err(anyhow!("timed out waiting for stop acknowledgement"));
            }
            let pkt = self
                .next_plain(transport)
                .map_err(|_| anyhow!("timed out waiting for stop acknowledgement"))?;
            if pkt.len() >= 3
                && pkt[0] == 1
                && u16::from_le_bytes([pkt[1], pkt[2]]) == CMD_SYNC_FILE_STOP_RSP
            {
                return Ok(());
            }
        }
    }
}

enum SyncWindow {
    Done { saw_stop: bool },
    Gap,
    Cancelled,
}

fn cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::SeqCst))
}

fn refuse_foreign_backup(out_path: &Path, device_id: &str) -> Result<()> {
    let receipt = receipt_path_for(out_path);
    if !receipt.exists() {
        return Ok(());
    }
    let text = fs::read_to_string(&receipt)?;
    if let Some(existing) = text.lines().find_map(|line| line.strip_prefix("device=")) {
        if existing != device_id {
            return Err(anyhow!(
                "refusing to overwrite backup from another device ({existing})"
            ));
        }
    }
    Ok(())
}

fn handshake_v10<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
) -> Result<()> {
    let secret = store
        .get(device_id)
        .map_err(|e| anyhow!(e))?
        .ok_or_else(|| anyhow!("not paired"))?;
    let token = token_from_secret(&secret).map_err(|e| anyhow!(e))?;
    transport.connect(device_id)?;
    transport.write(&Command::Handshake { token }.encode())?;
    let rsp = transport.notify()?;
    let decoded = decode_handshake_response(&rsp).map_err(|e| anyhow!(e))?;
    if decoded.status != 0 {
        let _ = transport.disconnect();
        return Err(anyhow!("handshake failed"));
    }
    Ok(())
}

fn ingest_packet(
    sink: &mut PartSink,
    buf: &mut TransferBuffer,
    pkt: &[u8],
    session_id: u32,
    file_size: u32,
    progress: &mut Option<ProgressFn<'_>>,
) -> Result<IngestOutcome> {
    let before = buf.bytes.len();
    let outcome = buf.ingest_outcome(pkt).map_err(|e| anyhow!(e))?;
    if matches!(outcome, IngestOutcome::Appended { .. }) {
        sink.append(&buf.bytes[before..])?;
        report_progress(progress, session_id, buf.last_position(), file_size);
    }
    Ok(outcome)
}

fn report_progress(
    progress: &mut Option<ProgressFn<'_>>,
    session_id: u32,
    transferred: u32,
    total: u32,
) {
    if let Some(cb) = progress.as_mut() {
        cb(PullProgress {
            session_id,
            transferred,
            total,
        });
    }
}

pub fn receipt_path_for(out: &Path) -> PathBuf {
    let mut p = out.as_os_str().to_os_string();
    p.push(".receipt");
    PathBuf::from(p)
}
