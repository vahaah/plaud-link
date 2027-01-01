use crate::command::{decode_handshake_response, Command};
use crate::credentials::{CredentialStore, SecretBytes};
use crate::error::{Error, Result};
use crate::ogg::verify_ogg_opus;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Disconnected,
    Connected,
    Handshaked,
    Transferring,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Connected,
    HandshakeOk,
    TransferStarted,
    TransferStopped,
    Disconnected,
}

#[derive(Clone)]
pub struct ProtocolV10 {
    pub state: State,
    pub recording_active: bool,
    pending_writes: Vec<Vec<u8>>,
}

impl fmt::Debug for ProtocolV10 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtocolV10")
            .field("state", &self.state)
            .field("recording_active", &self.recording_active)
            .field("pending_writes", &"[redacted]")
            .field("queued", &self.pending_writes.len())
            .finish()
    }
}

impl Default for ProtocolV10 {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtocolV10 {
    pub fn new() -> Self {
        Self {
            state: State::Disconnected,
            recording_active: false,
            pending_writes: Vec::new(),
        }
    }

    pub fn writes(&self) -> &[Vec<u8>] {
        &self.pending_writes
    }

    pub fn take_writes(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.pending_writes)
    }

    pub fn on_connected(&mut self) -> Result<()> {
        if self.state != State::Disconnected {
            return Err(Error::State("already connected"));
        }
        self.state = State::Connected;
        Ok(())
    }

    pub fn bind<S: CredentialStore>(&mut self, store: &S, device_key: &str) -> Result<()> {
        if self.state != State::Connected {
            return Err(Error::State("bind requires Connected"));
        }
        let secret = store.get(device_key)?.ok_or(Error::CredentialMissing)?;
        let token = token_from_secret(&secret)?;
        self.pending_writes
            .push(Command::Handshake { token }.encode());
        Ok(())
    }

    pub fn on_handshake_response(&mut self, bytes: &[u8]) -> Result<()> {
        if self.state != State::Connected {
            return Err(Error::State("handshake requires Connected"));
        }
        let rsp = decode_handshake_response(bytes)?;
        if rsp.status != 0 {
            return Err(Error::State("handshake rejected"));
        }
        self.state = State::Handshaked;
        Ok(())
    }

    pub fn request_status(&mut self) -> Result<()> {
        self.require_handshaked()?;
        self.pending_writes.push(Command::Status.encode());
        Ok(())
    }

    pub fn request_storage(&mut self) -> Result<()> {
        self.require_handshaked()?;
        self.pending_writes.push(Command::Storage.encode());
        Ok(())
    }

    pub fn request_settings_read(&mut self, setting: u16) -> Result<()> {
        self.require_handshaked()?;
        self.pending_writes
            .push(Command::SettingsRead { setting }.encode());
        Ok(())
    }

    pub fn request_list(&mut self) -> Result<()> {
        self.require_handshaked()?;
        self.pending_writes.push(
            Command::List {
                session_id: 0,
                timestamp: 0,
                retry: false,
            }
            .encode(),
        );
        Ok(())
    }

    pub fn start_pull(
        &mut self,
        session_id: u32,
        last_position: u32,
        file_size: u32,
    ) -> Result<()> {
        self.require_handshaked()?;
        self.pending_writes.push(
            Command::Pull {
                session_id,
                last_position,
                file_size,
            }
            .encode(),
        );
        self.state = State::Transferring;
        Ok(())
    }

    /// CMD 29 stops a transfer. It is never a delete.
    pub fn stop_transfer(&mut self) -> Result<()> {
        if self.state != State::Transferring {
            return Err(Error::State("stop requires Transferring"));
        }
        self.pending_writes.push(Command::Stop.encode());
        self.state = State::Handshaked;
        Ok(())
    }

    pub fn depair(&mut self, confirmed: bool, clear_storage: bool) -> Result<()> {
        if !confirmed {
            return Ok(());
        }
        if self.state == State::Disconnected {
            return Err(Error::State("depair requires a connection"));
        }
        self.pending_writes
            .push(Command::Depair { clear_storage }.encode());
        Ok(())
    }

    /// Explicit delete. Pull never calls this.
    pub fn delete(
        &mut self,
        session_id: u32,
        confirmed: bool,
        verified_ogg: Option<&[u8]>,
        digest_ok: bool,
        length_ok: bool,
    ) -> Result<()> {
        if !confirmed {
            return Ok(());
        }
        if self.recording_active {
            return Err(Error::DeleteRefused);
        }
        if !digest_ok || !length_ok {
            return Err(Error::DeleteRefused);
        }
        let ogg = verified_ogg.ok_or(Error::DeleteRefused)?;
        verify_ogg_opus(ogg).map_err(|_| Error::DeleteRefused)?;
        self.require_handshaked()?;
        self.pending_writes
            .push(Command::Delete { session_id }.encode());
        Ok(())
    }

    pub fn on_disconnected(&mut self) {
        self.state = State::Disconnected;
        self.pending_writes.clear();
    }

    fn require_handshaked(&self) -> Result<()> {
        match self.state {
            State::Handshaked | State::Transferring => Ok(()),
            _ => Err(Error::State("handshake required")),
        }
    }
}

pub fn token_from_secret(secret: &SecretBytes) -> Result<[u8; 32]> {
    let bytes = secret.expose();
    if bytes.len() > 32 {
        return Err(Error::InvalidFrame);
    }
    let mut token = [b'0'; 32];
    token[..bytes.len()].copy_from_slice(bytes);
    Ok(token)
}

pub fn generate_bind_token(seed: u64) -> SecretBytes {
    // Deterministic synthetic UUID-shaped token for tests; CLI uses OS randomness.
    let mut raw = format!("{seed:016x}plaudlinkbindtoken000");
    raw.truncate(32);
    while raw.len() < 32 {
        raw.push('0');
    }
    SecretBytes::new(raw.into_bytes())
}
