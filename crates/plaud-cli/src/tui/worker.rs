//! Background BLE worker. Owns the persistent session for the TUI lifetime.

use super::state::{ogg_path, Cmd, DeviceRow, RecordingRow, WorkerEvent};
use crate::ble::BtleTransport;
use crate::session::{receipt_path_for, LiveSession, PullProgress};
use crate::{load_receipt, OsKeychain, ScanHit, Transport};
use anyhow::Result;
use plaud_core::advertisement::{model_label, parse_advertisement};
use plaud_core::credentials::CredentialStore;
use plaud_core::ogg::verify_ogg_opus;
use plaud_core::protocol::{select_protocol, ProtocolKind};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub type WorkerHandle = (
    Sender<Cmd>,
    Receiver<WorkerEvent>,
    JoinHandle<()>,
    Arc<AtomicBool>,
);

pub fn spawn_ble_worker(out_dir: PathBuf, debug: bool) -> Result<WorkerHandle> {
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let (evt_tx, evt_rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_worker = Arc::clone(&cancel);
    let handle = thread::Builder::new()
        .name("plaud-ble".into())
        .spawn(move || {
            let transport = match BtleTransport::with_debug(debug) {
                Ok(t) => t,
                Err(e) => {
                    let _ = evt_tx.send(WorkerEvent::Error(e.to_string()));
                    return;
                }
            };
            let store = OsKeychain;
            run_worker(transport, store, out_dir, cmd_rx, evt_tx, cancel_worker);
        })?;
    Ok((cmd_tx, evt_rx, handle, cancel))
}

pub fn run_worker<T, S>(
    mut transport: T,
    store: S,
    out_dir: PathBuf,
    cmd_rx: Receiver<Cmd>,
    evt_tx: Sender<WorkerEvent>,
    cancel: Arc<AtomicBool>,
) where
    T: Transport,
    S: CredentialStore,
{
    let mut session: Option<LiveSession> = None;
    let mut model = "unknown".to_string();
    let mut protocol = "unreadable".to_string();
    loop {
        if cancel.load(Ordering::SeqCst) {
            if let Some(mut live) = session.take() {
                let _ = live.close(&mut transport);
            }
            break;
        }
        match cmd_rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Cmd::Shutdown) => {
                cancel.store(true, Ordering::SeqCst);
                if let Some(mut live) = session.take() {
                    let _ = live.close(&mut transport);
                }
                break;
            }
            Ok(cmd) => {
                if let Err(e) = handle_cmd(
                    cmd,
                    &mut transport,
                    &store,
                    &out_dir,
                    &mut session,
                    &mut model,
                    &mut protocol,
                    &evt_tx,
                    &cancel,
                ) {
                    if cancel.load(Ordering::SeqCst) {
                        if let Some(mut live) = session.take() {
                            let _ = live.close(&mut transport);
                        }
                        break;
                    }
                    let _ = evt_tx.send(WorkerEvent::Error(clean_error(&e.to_string())));
                    if session.is_some() {
                        if let Some(mut live) = session.take() {
                            let _ = live.close(&mut transport);
                        }
                        let _ = evt_tx.send(WorkerEvent::Disconnected);
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_cmd<T, S>(
    cmd: Cmd,
    transport: &mut T,
    store: &S,
    out_dir: &PathBuf,
    session: &mut Option<LiveSession>,
    model: &mut String,
    protocol: &mut String,
    evt_tx: &Sender<WorkerEvent>,
    cancel: &AtomicBool,
) -> Result<()>
where
    T: Transport,
    S: CredentialStore,
{
    match cmd {
        Cmd::Scan => {
            let _ = evt_tx.send(WorkerEvent::ScanStarted);
            let hits = transport.scan()?;
            let rows = hits.iter().filter_map(device_row).collect();
            let _ = evt_tx.send(WorkerEvent::ScanDone(rows));
        }
        Cmd::Connect { device_id } => {
            if let Some(mut live) = session.take() {
                let _ = live.close(transport);
            }
            let _ = evt_tx.send(WorkerEvent::Connecting {
                device_id: device_id.clone(),
            });
            let hits = transport.scan().unwrap_or_default();
            if let Some(hit) = hits.iter().find(|h| h.id == device_id) {
                if let Some(row) = device_row(hit) {
                    *model = row.model;
                    *protocol = row.protocol;
                }
            }
            let live = LiveSession::connect_and_handshake(transport, store, &device_id, None)?;
            *protocol = live.protocol_label().to_string();
            *session = Some(live);
            let _ = evt_tx.send(WorkerEvent::Connected {
                device_id,
                model: model.clone(),
                protocol: protocol.clone(),
            });
        }
        Cmd::Refresh => {
            let live = session
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("not connected"))?;
            let device_id = live.device_id.clone();
            let st = live.status(transport)?;
            let _ = evt_tx.send(WorkerEvent::Status {
                state: st.state,
                recording: st.recording,
            });
            let entries = live.list(transport)?;
            let rows = entries
                .into_iter()
                .map(|e| RecordingRow {
                    session_id: e.session_id,
                    size: e.file_size,
                    saved: local_backup_saved(out_dir, &device_id, e.session_id, e.file_size),
                })
                .collect();
            let _ = evt_tx.send(WorkerEvent::List(rows));
        }
        Cmd::Pull { session_id, size } => {
            fs::create_dir_all(out_dir)?;
            let live = session
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("not connected"))?;
            let path = ogg_path(out_dir, &live.device_id, session_id);
            let started = Instant::now();
            let filename = format!("{session_id}.ogg");
            let tx = evt_tx.clone();
            let mut progress = |p: PullProgress| {
                let _ = tx.send(WorkerEvent::PullProgress {
                    session_id: p.session_id,
                    transferred: p.transferred,
                    total: p.total,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    filename: filename.clone(),
                });
            };
            live.pull_with_cancel(
                transport,
                session_id,
                Some(size),
                &path,
                Some(&mut progress),
                Some(cancel),
            )?;
            let _ = evt_tx.send(WorkerEvent::PullDone {
                session_id,
                path: path.display().to_string(),
            });
        }
        Cmd::Delete { session_id } => {
            let device_id = session
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("not connected"))?
                .device_id
                .clone();
            let path = ogg_path(out_dir, &device_id, session_id);
            let receipt = receipt_path_for(&path);
            let ogg = fs::read(&path).map_err(|_| {
                anyhow::anyhow!("delete requires a verified local backup; pull first")
            })?;
            let live = session
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("not connected"))?;
            live.delete(
                transport,
                session_id,
                true,
                Some(&ogg),
                Some(receipt.as_path()),
            )?;
            let _ = evt_tx.send(WorkerEvent::Deleted { session_id });
        }
        Cmd::Disconnect => {
            if let Some(mut live) = session.take() {
                let _ = live.close(transport);
            }
            let _ = evt_tx.send(WorkerEvent::Disconnected);
        }
        Cmd::Shutdown => {}
    }
    Ok(())
}

pub fn local_backup_saved(
    out_dir: &Path,
    device_id: &str,
    session_id: u32,
    file_size: u32,
) -> bool {
    let path = ogg_path(out_dir, device_id, session_id);
    let Ok(ogg) = fs::read(&path) else {
        return false;
    };
    let Ok(info) = verify_ogg_opus(&ogg) else {
        return false;
    };
    if info.frames == 0 {
        return false;
    }
    let receipt = receipt_path_for(&path);
    let Ok(parsed) = load_receipt(device_id, session_id, &ogg, Some(receipt.as_path())) else {
        return false;
    };
    parsed.raw_len == file_size
}

pub fn device_row(hit: &ScanHit) -> Option<DeviceRow> {
    if !hit.is_plaud_candidate() {
        return None;
    }
    let parsed = hit
        .manufacturer_entries
        .iter()
        .find_map(|(id, data)| parse_advertisement(*id, data).ok());
    let (model, protocol, serial) = if let Some(ad) = parsed {
        (
            model_label(ad.model).to_string(),
            protocol_label(ad.port_version),
            "redacted".into(),
        )
    } else {
        ("unknown".into(), "unreadable".into(), "—".into())
    };
    Some(DeviceRow {
        id: hit.id.clone(),
        name: hit.local_name.clone().unwrap_or_else(|| "PLAUD".into()),
        model,
        protocol,
        serial,
        rssi: hit
            .rssi
            .map(|v| format!("{v} dBm"))
            .unwrap_or_else(|| "—".into()),
    })
}

fn protocol_label(port_version: u16) -> String {
    match select_protocol(port_version) {
        Ok(ProtocolKind::V10) => "ProtocolV10".into(),
        Ok(ProtocolKind::V20) => "ProtocolV20".into(),
        Err(_) => "unreadable".into(),
    }
}

fn clean_error(msg: &str) -> String {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("token") || lower.contains("private") || lower.contains("sn-sign") {
        "device error".into()
    } else {
        msg.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::write_receipt;
    use plaud_core::ogg::pack_ogg_opus;
    use tempfile::tempdir;

    fn frames(n: usize) -> Vec<u8> {
        vec![0x11; n * 80]
    }

    #[test]
    fn saved_requires_verified_ogg_and_matching_receipt() {
        let dir = tempdir().unwrap();
        let ogg = pack_ogg_opus(&frames(2)).unwrap();
        let path = ogg_path(dir.path(), "dev-a", 7);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &ogg).unwrap();
        write_receipt(&path, "dev-a", 7, 160, &ogg).unwrap();
        assert!(local_backup_saved(dir.path(), "dev-a", 7, 160));
        assert!(!local_backup_saved(dir.path(), "dev-b", 7, 160));
        assert!(!local_backup_saved(dir.path(), "dev-a", 7, 80));
    }

    #[test]
    fn truncated_ogg_or_missing_receipt_is_not_saved() {
        let dir = tempdir().unwrap();
        let path = ogg_path(dir.path(), "dev-a", 7);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"OggS truncated").unwrap();
        assert!(!local_backup_saved(dir.path(), "dev-a", 7, 160));

        let ogg = pack_ogg_opus(&frames(2)).unwrap();
        fs::write(&path, &ogg).unwrap();
        assert!(!local_backup_saved(dir.path(), "dev-a", 7, 160));
    }
}
