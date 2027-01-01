//! Pure TUI state machine. No TTY, BLE, or filesystem I/O.

use super::format::{format_bytes, format_recorded_at, progress_ratio, throughput_kb_s};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};

pub const DEFAULT_OUT_DIR: &str = "./recordings";
const LOG_CAP: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRow {
    pub id: String,
    pub name: String,
    pub model: String,
    pub protocol: String,
    pub serial: String,
    pub rssi: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordingRow {
    pub session_id: u32,
    pub size: u32,
    pub saved: bool,
}

impl RecordingRow {
    pub fn recorded_at(&self) -> String {
        format_recorded_at(self.session_id)
    }

    pub fn size_label(&self) -> String {
        format_bytes(self.size as u64)
    }

    pub fn local_status(&self) -> &'static str {
        if self.saved {
            "Saved"
        } else {
            "On device"
        }
    }

    pub fn filename(&self) -> String {
        format!("{}.ogg", self.session_id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum View {
    DevicePicker,
    Connecting,
    Dashboard,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnStatus {
    Disconnected,
    Scanning,
    Connecting,
    Connected,
    Error,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Transfer {
    pub session_id: u32,
    pub filename: String,
    pub transferred: u32,
    pub total: u32,
    pub elapsed_ms: u64,
    pub pull_all_remaining: Vec<(u32, u32)>,
}

impl Transfer {
    pub fn percent(&self) -> u16 {
        (progress_ratio(self.transferred, self.total) * 100.0).round() as u16
    }

    pub fn gauge_ratio(&self) -> f64 {
        progress_ratio(self.transferred, self.total)
    }

    pub fn bytes_label(&self) -> String {
        format!(
            "{} / {}",
            format_bytes(self.transferred as u64),
            format_bytes(self.total as u64)
        )
    }

    pub fn throughput_label(&self) -> String {
        throughput_kb_s(self.transferred as u64, self.elapsed_ms)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteModal {
    pub session_id: u32,
    pub size: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AppState {
    pub view: View,
    pub out_dir: PathBuf,
    pub preferred_device: Option<String>,
    pub devices: Vec<DeviceRow>,
    pub device_index: usize,
    pub recordings: Vec<RecordingRow>,
    pub recording_index: usize,
    pub conn: ConnStatus,
    pub device_id: Option<String>,
    pub model: String,
    pub protocol: String,
    pub recording_active: bool,
    pub device_state: Option<u32>,
    pub banner: String,
    pub logs: VecDeque<String>,
    pub transfer: Option<Transfer>,
    pub modal: Option<DeleteModal>,
    pub should_quit: bool,
    pub batch_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Quit,
    Up,
    Down,
    Top,
    Bottom,
    Confirm,
    PullSelected,
    PullNew,
    Refresh,
    Reconnect,
    Delete,
    ConfirmYes,
    ConfirmNo,
    Devices,
    Rescan,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerEvent {
    ScanStarted,
    ScanDone(Vec<DeviceRow>),
    Connecting {
        device_id: String,
    },
    Connected {
        device_id: String,
        model: String,
        protocol: String,
    },
    Status {
        state: u32,
        recording: bool,
    },
    List(Vec<RecordingRow>),
    PullProgress {
        session_id: u32,
        transferred: u32,
        total: u32,
        elapsed_ms: u64,
        filename: String,
    },
    PullDone {
        session_id: u32,
        path: String,
    },
    Deleted {
        session_id: u32,
    },
    Error(String),
    Disconnected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cmd {
    Scan,
    Connect { device_id: String },
    Refresh,
    Pull { session_id: u32, size: u32 },
    Delete { session_id: u32 },
    Disconnect,
    Shutdown,
}

impl AppState {
    pub fn new(out_dir: PathBuf, preferred_device: Option<String>) -> Self {
        let mut state = Self {
            view: if preferred_device.is_some() {
                View::Connecting
            } else {
                View::DevicePicker
            },
            out_dir,
            preferred_device: preferred_device.clone(),
            devices: Vec::new(),
            device_index: 0,
            recordings: Vec::new(),
            recording_index: 0,
            conn: ConnStatus::Disconnected,
            device_id: preferred_device,
            model: "unknown".into(),
            protocol: "unreadable".into(),
            recording_active: false,
            device_state: None,
            banner: String::new(),
            logs: VecDeque::new(),
            transfer: None,
            modal: None,
            should_quit: false,
            batch_generation: 0,
        };
        state.log("ready");
        state
    }

    pub fn out_dir_display(&self) -> String {
        self.out_dir.display().to_string()
    }

    pub fn selected_device(&self) -> Option<&DeviceRow> {
        self.devices.get(self.device_index)
    }

    pub fn selected_recording(&self) -> Option<&RecordingRow> {
        self.recordings.get(self.recording_index)
    }

    pub fn recording_label(&self) -> &'static str {
        if self.recording_active {
            "RECORDING"
        } else {
            "IDLE"
        }
    }

    pub fn conn_label(&self) -> &'static str {
        match self.conn {
            ConnStatus::Disconnected => "disconnected",
            ConnStatus::Scanning => "scanning",
            ConnStatus::Connecting => "connecting",
            ConnStatus::Connected => "connected",
            ConnStatus::Error => "error",
        }
    }

    fn log(&mut self, line: impl Into<String>) {
        let line = line.into();
        if looks_secret(&line) {
            return;
        }
        self.logs.push_back(line);
        while self.logs.len() > LOG_CAP {
            self.logs.pop_front();
        }
    }

    fn set_banner(&mut self, line: impl Into<String>) {
        let line = line.into();
        if looks_secret(&line) {
            self.banner = "error".into();
            return;
        }
        self.banner = line;
    }
}

pub fn reduce(state: &mut AppState, action: Action) -> Vec<Cmd> {
    if state.modal.is_some() {
        return reduce_modal(state, action);
    }
    match action {
        Action::Quit => {
            state.should_quit = true;
            vec![Cmd::Shutdown]
        }
        Action::ConfirmNo => Vec::new(),
        Action::ConfirmYes => Vec::new(),
        other => match state.view {
            View::DevicePicker => reduce_picker(state, other),
            View::Connecting => reduce_connecting(state, other),
            View::Dashboard => reduce_dashboard(state, other),
        },
    }
}

pub fn apply_worker(state: &mut AppState, event: WorkerEvent) -> Vec<Cmd> {
    match event {
        WorkerEvent::ScanStarted => {
            state.conn = ConnStatus::Scanning;
            state.view = View::DevicePicker;
            state.set_banner("scanning");
            state.log("scanning");
            Vec::new()
        }
        WorkerEvent::ScanDone(devices) => {
            state.devices = devices;
            if state.device_index >= state.devices.len() {
                state.device_index = state.devices.len().saturating_sub(1);
            }
            state.conn = ConnStatus::Disconnected;
            state.view = View::DevicePicker;
            if state.devices.is_empty() {
                state.set_banner("no Plaud devices found");
                state.log("scan finished: 0 devices");
            } else {
                state.set_banner(format!("{} device(s)", state.devices.len()));
                state.log(format!("scan finished: {} device(s)", state.devices.len()));
            }
            if let Some(want) = state.preferred_device.clone() {
                if let Some(idx) = state.devices.iter().position(|d| d.id == want) {
                    state.device_index = idx;
                    return reduce(state, Action::Confirm);
                }
                state.set_banner(format!("device {want} not found"));
                state.preferred_device = None;
            }
            Vec::new()
        }
        WorkerEvent::Connecting { device_id } => {
            state.view = View::Connecting;
            state.conn = ConnStatus::Connecting;
            state.device_id = Some(device_id.clone());
            state.set_banner(format!("connecting {device_id}"));
            state.log(format!("connecting {device_id}"));
            Vec::new()
        }
        WorkerEvent::Connected {
            device_id,
            model,
            protocol,
        } => {
            invalidate_batch(state);
            state.view = View::Dashboard;
            state.conn = ConnStatus::Connected;
            state.device_id = Some(device_id);
            state.model = model;
            state.protocol = protocol;
            state.preferred_device = None;
            state.set_banner("connected");
            state.log("handshake complete");
            vec![Cmd::Refresh]
        }
        WorkerEvent::Status {
            state: st,
            recording,
        } => {
            state.device_state = Some(st);
            state.recording_active = recording;
            Vec::new()
        }
        WorkerEvent::List(rows) => {
            state.recordings = rows;
            if state.recording_index >= state.recordings.len() {
                state.recording_index = state.recordings.len().saturating_sub(1);
            }
            state.log(format!("{} recording(s)", state.recordings.len()));
            Vec::new()
        }
        WorkerEvent::PullProgress {
            session_id,
            transferred,
            total,
            elapsed_ms,
            filename,
        } => {
            if !accepts_transfer_events(state) {
                return Vec::new();
            }
            let remaining = state
                .transfer
                .as_ref()
                .map(|t| t.pull_all_remaining.clone())
                .unwrap_or_default();
            state.transfer = Some(Transfer {
                session_id,
                filename,
                transferred,
                total,
                elapsed_ms,
                pull_all_remaining: remaining,
            });
            Vec::new()
        }
        WorkerEvent::PullDone { session_id, path } => {
            if !accepts_transfer_events(state) {
                return Vec::new();
            }
            if let Some(row) = state
                .recordings
                .iter_mut()
                .find(|r| r.session_id == session_id)
            {
                row.saved = true;
            }
            state.log(format!("saved {path}"));
            state.set_banner(format!("saved {session_id}"));
            let next = state.transfer.as_mut().and_then(|t| {
                if t.pull_all_remaining.is_empty() {
                    None
                } else {
                    Some(t.pull_all_remaining.remove(0))
                }
            });
            if let Some((sid, size)) = next {
                state.transfer = Some(Transfer {
                    session_id: sid,
                    filename: format!("{sid}.ogg"),
                    transferred: 0,
                    total: size,
                    elapsed_ms: 0,
                    pull_all_remaining: state
                        .transfer
                        .as_ref()
                        .map(|t| t.pull_all_remaining.clone())
                        .unwrap_or_default(),
                });
                vec![Cmd::Pull {
                    session_id: sid,
                    size,
                }]
            } else {
                state.transfer = None;
                vec![Cmd::Refresh]
            }
        }
        WorkerEvent::Deleted { session_id } => {
            state.recordings.retain(|r| r.session_id != session_id);
            if state.recording_index >= state.recordings.len() {
                state.recording_index = state.recordings.len().saturating_sub(1);
            }
            state.modal = None;
            state.log(format!("deleted {session_id}"));
            state.set_banner(format!("deleted {session_id}"));
            vec![Cmd::Refresh]
        }
        WorkerEvent::Error(msg) => {
            state.conn = ConnStatus::Error;
            state.transfer = None;
            state.set_banner(msg.clone());
            state.log(msg);
            if state.view == View::Connecting {
                state.view = View::DevicePicker;
            }
            Vec::new()
        }
        WorkerEvent::Disconnected => {
            state.conn = ConnStatus::Disconnected;
            invalidate_batch(state);
            state.set_banner("disconnected — press c or r to reconnect");
            state.log("disconnected");
            Vec::new()
        }
    }
}

fn reduce_modal(state: &mut AppState, action: Action) -> Vec<Cmd> {
    match action {
        Action::Quit => {
            state.should_quit = true;
            vec![Cmd::Shutdown]
        }
        Action::ConfirmYes => {
            let Some(modal) = state.modal.take() else {
                return Vec::new();
            };
            state.log(format!("delete confirmed {}", modal.session_id));
            vec![Cmd::Delete {
                session_id: modal.session_id,
            }]
        }
        Action::ConfirmNo | Action::Delete => {
            state.modal = None;
            state.log("delete cancelled");
            Vec::new()
        }
        _ => Vec::new(),
    }
}

fn reduce_picker(state: &mut AppState, action: Action) -> Vec<Cmd> {
    match action {
        Action::Up => {
            state.device_index = state.device_index.saturating_sub(1);
            Vec::new()
        }
        Action::Down => {
            if state.device_index + 1 < state.devices.len() {
                state.device_index += 1;
            }
            Vec::new()
        }
        Action::Top => {
            state.device_index = 0;
            Vec::new()
        }
        Action::Bottom => {
            state.device_index = state.devices.len().saturating_sub(1);
            Vec::new()
        }
        Action::Confirm => {
            let Some(dev) = state.selected_device().cloned() else {
                state.set_banner("no device selected");
                return Vec::new();
            };
            state.view = View::Connecting;
            state.conn = ConnStatus::Connecting;
            state.device_id = Some(dev.id.clone());
            state.model = dev.model.clone();
            state.protocol = dev.protocol.clone();
            vec![Cmd::Connect { device_id: dev.id }]
        }
        Action::Rescan | Action::Refresh | Action::Reconnect => {
            state.conn = ConnStatus::Scanning;
            vec![Cmd::Scan]
        }
        Action::Devices => vec![Cmd::Scan],
        _ => Vec::new(),
    }
}

fn reduce_connecting(state: &mut AppState, action: Action) -> Vec<Cmd> {
    match action {
        Action::Devices => {
            state.view = View::DevicePicker;
            vec![Cmd::Disconnect, Cmd::Scan]
        }
        Action::Reconnect | Action::Refresh => {
            if let Some(id) = state.device_id.clone() {
                vec![Cmd::Connect { device_id: id }]
            } else {
                vec![Cmd::Scan]
            }
        }
        _ => Vec::new(),
    }
}

fn reduce_dashboard(state: &mut AppState, action: Action) -> Vec<Cmd> {
    if state.transfer.is_some()
        && !matches!(
            action,
            Action::Quit | Action::Refresh | Action::Reconnect | Action::Devices
        )
    {
        return Vec::new();
    }
    match action {
        Action::Up => {
            state.recording_index = state.recording_index.saturating_sub(1);
            Vec::new()
        }
        Action::Down => {
            if state.recording_index + 1 < state.recordings.len() {
                state.recording_index += 1;
            }
            Vec::new()
        }
        Action::Top => {
            state.recording_index = 0;
            Vec::new()
        }
        Action::Bottom => {
            state.recording_index = state.recordings.len().saturating_sub(1);
            Vec::new()
        }
        Action::Confirm | Action::PullSelected => start_pull_selected(state),
        Action::PullNew => start_pull_new(state),
        Action::Refresh => {
            if state.conn == ConnStatus::Connected {
                vec![Cmd::Refresh]
            } else {
                reconnect(state)
            }
        }
        Action::Reconnect => reconnect(state),
        Action::Delete => {
            let Some(row) = state.selected_recording() else {
                state.set_banner("no recording selected");
                return Vec::new();
            };
            if !row.saved {
                state.set_banner("delete requires a verified local backup; pull first");
                state.log("delete refused: no local backup");
                return Vec::new();
            }
            state.modal = Some(DeleteModal {
                session_id: row.session_id,
                size: row.size,
            });
            Vec::new()
        }
        Action::Devices => {
            state.view = View::DevicePicker;
            state.conn = ConnStatus::Disconnected;
            state.recordings.clear();
            invalidate_batch(state);
            vec![Cmd::Disconnect, Cmd::Scan]
        }
        Action::Rescan => Vec::new(),
        _ => Vec::new(),
    }
}

fn start_pull_selected(state: &mut AppState) -> Vec<Cmd> {
    if state.conn != ConnStatus::Connected {
        state.set_banner("not connected");
        return Vec::new();
    }
    let Some(row) = state.selected_recording().cloned() else {
        state.set_banner("no recording selected");
        return Vec::new();
    };
    state.transfer = Some(Transfer {
        session_id: row.session_id,
        filename: row.filename(),
        transferred: 0,
        total: row.size,
        elapsed_ms: 0,
        pull_all_remaining: Vec::new(),
    });
    state.log(format!("pull {}", row.session_id));
    vec![Cmd::Pull {
        session_id: row.session_id,
        size: row.size,
    }]
}

fn start_pull_new(state: &mut AppState) -> Vec<Cmd> {
    if state.conn != ConnStatus::Connected {
        state.set_banner("not connected");
        return Vec::new();
    }
    let pending: Vec<(u32, u32)> = state
        .recordings
        .iter()
        .filter(|r| !r.saved)
        .map(|r| (r.session_id, r.size))
        .collect();
    let Some((session_id, size)) = pending.first().copied() else {
        state.set_banner("nothing new to pull");
        return Vec::new();
    };
    let rest = pending.into_iter().skip(1).collect();
    state.transfer = Some(Transfer {
        session_id,
        filename: format!("{session_id}.ogg"),
        transferred: 0,
        total: size,
        elapsed_ms: 0,
        pull_all_remaining: rest,
    });
    state.log("pull new");
    vec![Cmd::Pull { session_id, size }]
}

fn reconnect(state: &mut AppState) -> Vec<Cmd> {
    invalidate_batch(state);
    if let Some(id) = state.device_id.clone() {
        state.view = View::Connecting;
        state.conn = ConnStatus::Connecting;
        vec![Cmd::Connect { device_id: id }]
    } else {
        state.view = View::DevicePicker;
        vec![Cmd::Scan]
    }
}

fn looks_secret(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("private key")
        || lower.contains("sn-sign")
        || lower.contains("begin rsa")
}

pub fn sanitize_device_id(device_id: &str) -> String {
    let cleaned: String = device_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "device".into()
    } else {
        cleaned
    }
}

pub fn ogg_path(out_dir: &Path, device_id: &str, session_id: u32) -> PathBuf {
    out_dir
        .join(sanitize_device_id(device_id))
        .join(format!("{session_id}.ogg"))
}

fn accepts_transfer_events(state: &AppState) -> bool {
    state.view == View::Dashboard && state.conn == ConnStatus::Connected && state.transfer.is_some()
}

fn invalidate_batch(state: &mut AppState) {
    state.transfer = None;
    state.batch_generation = state.batch_generation.saturating_add(1);
}

pub fn initial_cmds(state: &AppState) -> Vec<Cmd> {
    if let Some(id) = &state.preferred_device {
        vec![Cmd::Connect {
            device_id: id.clone(),
        }]
    } else {
        vec![Cmd::Scan]
    }
}
