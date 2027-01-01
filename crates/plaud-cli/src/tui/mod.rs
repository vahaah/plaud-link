//! Interactive ratatui front-end. State, rendering, and BLE stay in separate modules.

pub mod format;
pub mod state;
#[cfg(test)]
mod tests;
pub mod ui;
pub mod worker;

use anyhow::{anyhow, Result};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use state::{apply_worker, initial_cmds, reduce, Action, AppState, Cmd};
use std::io::{self, stdout, IsTerminal, Stdout};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;
use worker::spawn_ble_worker;

pub use state::DEFAULT_OUT_DIR;

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<(Self, Terminal<CrosstermBackend<Stdout>>)> {
        enable_raw_mode()?;
        let guard = Self;
        let mut out = stdout();
        execute!(out, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(out);
        let mut terminal = Terminal::new(backend)?;
        terminal.hide_cursor()?;
        Ok((guard, terminal))
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(stdout(), LeaveAlternateScreen);
    let _ = execute!(stdout(), crossterm::cursor::Show);
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        previous(info);
    }));
}

pub fn run(device: Option<String>, out_dir: PathBuf, debug: bool) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(anyhow!("tui requires an interactive terminal"));
    }
    install_panic_hook();
    let (cmd_tx, evt_rx, worker, cancel) = spawn_ble_worker(out_dir.clone(), debug)?;
    let mut state = AppState::new(out_dir, device);
    for cmd in initial_cmds(&state) {
        let _ = cmd_tx.send(cmd);
    }
    let result = match TerminalGuard::enter() {
        Ok((_guard, mut terminal)) => event_loop(&mut terminal, &mut state, &cmd_tx, &evt_rx),
        Err(e) => Err(e),
    };
    cancel.store(true, Ordering::SeqCst);
    let _ = cmd_tx.send(Cmd::Shutdown);
    let _ = worker.join();
    result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    state: &mut AppState,
    cmd_tx: &Sender<Cmd>,
    evt_rx: &Receiver<state::WorkerEvent>,
) -> Result<()> {
    loop {
        terminal.draw(|frame| ui::draw(frame, state))?;
        if state.should_quit {
            return Ok(());
        }
        while let Ok(evt) = evt_rx.try_recv() {
            let cmds = apply_worker(state, evt);
            dispatch(cmd_tx, cmds);
        }
        if event::poll(Duration::from_millis(50))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    if let Some(action) = map_key(key, state) {
                        let cmds = reduce(state, action);
                        dispatch(cmd_tx, cmds);
                    }
                }
                Event::Resize(_, _) => {}
                _ => {}
            }
        }
    }
}

fn dispatch(cmd_tx: &Sender<Cmd>, cmds: Vec<Cmd>) {
    for cmd in cmds {
        let _ = cmd_tx.send(cmd);
    }
}

fn map_key(key: KeyEvent, state: &AppState) -> Option<Action> {
    if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c')) {
        return Some(Action::Quit);
    }
    if state.modal.is_some() {
        return match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => Some(Action::ConfirmYes),
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => Some(Action::ConfirmNo),
            KeyCode::Char('q') => Some(Action::Quit),
            _ => None,
        };
    }
    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => Some(Action::Quit),
        KeyCode::Up | KeyCode::Char('k') => Some(Action::Up),
        KeyCode::Down | KeyCode::Char('j') => Some(Action::Down),
        KeyCode::Char('g') => Some(Action::Top),
        KeyCode::Char('G') => Some(Action::Bottom),
        KeyCode::Enter => Some(Action::Confirm),
        KeyCode::Char('p') => Some(Action::PullSelected),
        KeyCode::Char('a') => Some(Action::PullNew),
        KeyCode::Char('r') => Some(Action::Refresh),
        KeyCode::Char('c') => Some(Action::Reconnect),
        KeyCode::Char('d') => Some(Action::Delete),
        KeyCode::Char('b') => Some(Action::Devices),
        KeyCode::Char('s') => Some(Action::Rescan),
        _ => None,
    }
}
