//! Background BLE worker. Owns the persistent session for the TUI lifetime.

use super::state::{ogg_path, Cmd, DeviceRow, RecordingRow, WorkerEvent};
use crate::ble::BtleTransport;
use crate::session::{receipt_path_for, LiveSession, PullProgress};
use crate::{OsKeychain, ScanHit, Transport};
use anyhow::Result;
use plaud_core::advertisement::{model_label, parse_advertisement};
use plaud_core::credentials::CredentialStore;
use plaud_core::protocol::{select_protocol, ProtocolKind};
use std::fs;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

pub fn spawn_ble_worker(
    out_dir: PathBuf,
    debug: bool,
) -> Result<(Sender<Cmd>, Receiver<WorkerEvent>)> {
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let (evt_tx, evt_rx) = mpsc::channel();
    thread::Builder::new()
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
            run_worker(transport, store, out_dir, cmd_rx, evt_tx);
        })?;
    Ok((cmd_tx, evt_rx))
}

pub fn run_worker<T, S>(
    mut transport: T,
    store: S,
    out_dir: PathBuf,
    cmd_rx: Receiver<Cmd>,
    evt_tx: Sender<WorkerEvent>,
) where
    T: Transport,
    S: CredentialStore,
{
    let mut session: Option<LiveSession> = None;
    let mut model = "unknown".to_string();
    let mut protocol = "unreadable".to_string();
    loop {
        match cmd_rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Cmd::Shutdown) => {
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
                ) {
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
                    saved: ogg_path(out_dir, e.session_id).exists(),
                })
                .collect();
            let _ = evt_tx.send(WorkerEvent::List(rows));
        }
        Cmd::Pull { session_id, size } => {
            fs::create_dir_all(out_dir)?;
            let path = ogg_path(out_dir, session_id);
            let live = session
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("not connected"))?;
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
            live.pull(
                transport,
                session_id,
                Some(size),
                &path,
                Some(&mut progress),
            )?;
            let _ = evt_tx.send(WorkerEvent::PullDone {
                session_id,
                path: path.display().to_string(),
            });
        }
        Cmd::Delete { session_id } => {
            let path = ogg_path(out_dir, session_id);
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
