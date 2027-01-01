#![cfg(test)]

use super::format::{format_bytes, format_recorded_at};
use super::state::{
    apply_worker, reduce, Action, AppState, ConnStatus, DeviceRow, RecordingRow, View, WorkerEvent,
};
use super::ui::{buffer_text, draw};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use std::path::PathBuf;

fn sample_device() -> DeviceRow {
    DeviceRow {
        id: "dev-1".into(),
        name: "PLAUD".into(),
        model: "NB-100".into(),
        protocol: "ProtocolV20".into(),
        serial: "redacted".into(),
        rssi: "-48 dBm".into(),
    }
}

fn sample_recording(saved: bool) -> RecordingRow {
    RecordingRow {
        session_id: 1_798_830_417,
        size: 99_552,
        saved,
    }
}

fn dashboard_state() -> AppState {
    let mut state = AppState::new(PathBuf::from("./recordings"), None);
    apply_worker(&mut state, WorkerEvent::ScanDone(vec![sample_device()]));
    reduce(&mut state, Action::Confirm);
    apply_worker(
        &mut state,
        WorkerEvent::Connected {
            device_id: "dev-1".into(),
            model: "NB-100".into(),
            protocol: "ProtocolV20".into(),
        },
    );
    apply_worker(
        &mut state,
        WorkerEvent::Status {
            state: 1,
            recording: false,
        },
    );
    apply_worker(&mut state, WorkerEvent::List(vec![sample_recording(false)]));
    state
}

#[test]
fn picker_to_connected_dashboard() {
    let mut state = AppState::new(PathBuf::from("./recordings"), None);
    assert_eq!(state.view, View::DevicePicker);
    let cmds = apply_worker(&mut state, WorkerEvent::ScanDone(vec![sample_device()]));
    assert!(cmds.is_empty());
    let cmds = reduce(&mut state, Action::Confirm);
    assert_eq!(state.view, View::Connecting);
    assert_eq!(cmds.len(), 1);
    apply_worker(
        &mut state,
        WorkerEvent::Connecting {
            device_id: "dev-1".into(),
        },
    );
    let cmds = apply_worker(
        &mut state,
        WorkerEvent::Connected {
            device_id: "dev-1".into(),
            model: "NB-100".into(),
            protocol: "ProtocolV20".into(),
        },
    );
    assert_eq!(state.view, View::Dashboard);
    assert_eq!(state.conn, ConnStatus::Connected);
    assert_eq!(cmds, vec![super::state::Cmd::Refresh]);
}

#[test]
fn list_selection_pull_progress_and_completion() {
    let mut state = dashboard_state();
    reduce(&mut state, Action::Down);
    let cmds = reduce(&mut state, Action::PullSelected);
    assert!(matches!(
        cmds.as_slice(),
        [super::state::Cmd::Pull {
            session_id: 1_798_830_417,
            size: 99_552
        }]
    ));
    apply_worker(
        &mut state,
        WorkerEvent::PullProgress {
            session_id: 1_798_830_417,
            transferred: 40_000,
            total: 99_552,
            elapsed_ms: 1_000,
            filename: "1798830417.ogg".into(),
        },
    );
    let xfer = state.transfer.as_ref().unwrap();
    assert_eq!(xfer.percent(), 40);
    apply_worker(
        &mut state,
        WorkerEvent::PullDone {
            session_id: 1_798_830_417,
            path: "./recordings/1798830417.ogg".into(),
        },
    );
    assert!(state.transfer.is_none());
    assert!(state.recordings[0].saved);
}

#[test]
fn leaving_dashboard_invalidates_bulk_pull_continuation() {
    let mut state = dashboard_state();
    apply_worker(
        &mut state,
        WorkerEvent::List(vec![
            sample_recording(false),
            RecordingRow {
                session_id: 1_798_830_418,
                size: 80,
                saved: false,
            },
        ]),
    );
    let cmds = reduce(&mut state, Action::PullNew);
    assert!(matches!(
        cmds.as_slice(),
        [super::state::Cmd::Pull {
            session_id: 1_798_830_417,
            ..
        }]
    ));
    let cmds = reduce(&mut state, Action::Devices);
    assert_eq!(state.view, View::DevicePicker);
    assert!(matches!(
        cmds.as_slice(),
        [super::state::Cmd::Disconnect, super::state::Cmd::Scan]
    ));
    let late = apply_worker(
        &mut state,
        WorkerEvent::PullDone {
            session_id: 1_798_830_417,
            path: "./recordings/dev-1/1798830417.ogg".into(),
        },
    );
    assert!(
        late.is_empty(),
        "late PullDone must not schedule another pull: {late:?}"
    );
    assert_eq!(state.view, View::DevicePicker);
    assert_ne!(state.conn, ConnStatus::Connected);
}

#[test]
fn reconnect_during_pull_clears_transfer_and_unlocks_dashboard() {
    let mut state = dashboard_state();
    apply_worker(
        &mut state,
        WorkerEvent::List(vec![
            sample_recording(false),
            RecordingRow {
                session_id: 1_798_830_418,
                size: 80,
                saved: false,
            },
        ]),
    );
    let cmds = reduce(&mut state, Action::PullSelected);
    assert!(matches!(
        cmds.as_slice(),
        [super::state::Cmd::Pull {
            session_id: 1_798_830_417,
            ..
        }]
    ));
    assert!(state.transfer.is_some());

    let cmds = reduce(&mut state, Action::Reconnect);
    assert!(matches!(
        cmds.as_slice(),
        [super::state::Cmd::Connect { device_id }] if device_id == "dev-1"
    ));
    assert_eq!(state.view, View::Connecting);
    assert!(
        state.transfer.is_none(),
        "reconnect must clear the in-flight transfer"
    );

    let late = apply_worker(
        &mut state,
        WorkerEvent::PullDone {
            session_id: 1_798_830_417,
            path: "./recordings/dev-1/1798830417.ogg".into(),
        },
    );
    assert!(
        late.is_empty(),
        "late PullDone must not schedule another pull: {late:?}"
    );
    assert!(state.transfer.is_none());

    apply_worker(
        &mut state,
        WorkerEvent::Connecting {
            device_id: "dev-1".into(),
        },
    );
    apply_worker(
        &mut state,
        WorkerEvent::Connected {
            device_id: "dev-1".into(),
            model: "NB-100".into(),
            protocol: "ProtocolV20".into(),
        },
    );
    apply_worker(
        &mut state,
        WorkerEvent::List(vec![
            sample_recording(true),
            RecordingRow {
                session_id: 1_798_830_418,
                size: 80,
                saved: false,
            },
        ]),
    );
    assert_eq!(state.view, View::Dashboard);
    assert_eq!(state.conn, ConnStatus::Connected);
    assert!(state.transfer.is_none());

    assert!(reduce(&mut state, Action::Down).is_empty());
    assert_eq!(state.recording_index, 1);
    assert!(reduce(&mut state, Action::Up).is_empty());
    assert_eq!(state.recording_index, 0);

    let cmds = reduce(&mut state, Action::PullSelected);
    assert!(matches!(
        cmds.as_slice(),
        [super::state::Cmd::Pull {
            session_id: 1_798_830_417,
            ..
        }]
    ));
    apply_worker(
        &mut state,
        WorkerEvent::PullDone {
            session_id: 1_798_830_417,
            path: "./recordings/dev-1/1798830417.ogg".into(),
        },
    );
    assert!(state.transfer.is_none());

    assert!(reduce(&mut state, Action::Delete).is_empty());
    assert!(state.modal.is_some());
    assert!(reduce(&mut state, Action::ConfirmNo).is_empty());
    assert!(state.modal.is_none());
}

#[test]
fn delete_modal_confirm_and_cancel() {
    let mut state = dashboard_state();
    state.recordings[0].saved = true;
    assert!(reduce(&mut state, Action::Delete).is_empty());
    assert!(state.modal.is_some());
    assert!(reduce(&mut state, Action::ConfirmNo).is_empty());
    assert!(state.modal.is_none());

    reduce(&mut state, Action::Delete);
    let cmds = reduce(&mut state, Action::ConfirmYes);
    assert_eq!(
        cmds,
        vec![super::state::Cmd::Delete {
            session_id: 1_798_830_417
        }]
    );
}

#[test]
fn delete_without_local_backup_is_refused() {
    let mut state = dashboard_state();
    let cmds = reduce(&mut state, Action::Delete);
    assert!(cmds.is_empty());
    assert!(state.modal.is_none());
    assert!(state.banner.contains("pull first"));
}

#[test]
fn error_recovery_allows_reconnect() {
    let mut state = dashboard_state();
    apply_worker(&mut state, WorkerEvent::Error("notify timeout".into()));
    apply_worker(&mut state, WorkerEvent::Disconnected);
    assert_eq!(state.conn, ConnStatus::Disconnected);
    let cmds = reduce(&mut state, Action::Reconnect);
    assert!(matches!(
        cmds.as_slice(),
        [super::state::Cmd::Connect { device_id }] if device_id == "dev-1"
    ));
}

#[test]
fn formatters_cover_live_sizes_and_timestamps() {
    assert_eq!(format_bytes(99_552), "97.2 KB");
    assert_eq!(format_recorded_at(1_798_830_417), "2027-01-01 19:06:57 UTC");
}

fn render_at(width: u16, height: u16, state: &AppState) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|frame| draw(frame, state)).unwrap();
    buffer_text(terminal.backend().buffer())
}

#[test]
fn render_dashboard_normal_and_compact_without_panic() {
    let mut state = dashboard_state();
    state.recordings[0].saved = true;
    reduce(&mut state, Action::Delete);
    for (w, h) in [(120, 36), (80, 24)] {
        let text = render_at(w, h, &state);
        assert!(
            text.contains("plaud-link"),
            "{w}x{h} missing title:\n{text}"
        );
        assert!(
            text.contains("Recordings") || text.contains("Session"),
            "{w}x{h} missing table:\n{text}"
        );
        assert!(
            text.contains("./recordings") || text.contains("recordings"),
            "{w}x{h} missing out dir:\n{text}"
        );
        assert!(
            text.contains("Confirm delete") || text.contains("Delete session"),
            "{w}x{h} missing modal:\n{text}"
        );
        assert!(text.contains("IDLE") || text.contains("RECORDING"));
    }
    let compact = render_at(40, 12, &state);
    assert!(compact.contains("plaud-link"));
}

#[test]
fn render_picker_shows_device_labels() {
    let mut state = AppState::new(PathBuf::from("./recordings"), None);
    apply_worker(&mut state, WorkerEvent::ScanDone(vec![sample_device()]));
    let text = render_at(120, 36, &state);
    assert!(text.contains("NB-100"));
    assert!(text.contains("ProtocolV20"));
    assert!(text.contains("redacted"));
    assert!(text.contains("Devices"));
}

#[test]
fn render_transfer_gauge_labels() {
    let mut state = dashboard_state();
    reduce(&mut state, Action::PullSelected);
    apply_worker(
        &mut state,
        WorkerEvent::PullProgress {
            session_id: 1_798_830_417,
            transferred: 49_776,
            total: 99_552,
            elapsed_ms: 2_000,
            filename: "1798830417.ogg".into(),
        },
    );
    let text = render_at(120, 36, &state);
    assert!(text.contains("1798830417.ogg"));
    assert!(text.contains("50%") || text.contains("49%"));
}
