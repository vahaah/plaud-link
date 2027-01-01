pub mod ble;
pub mod ble_notify;
pub mod part;

use anyhow::{anyhow, Result};
use plaud_core::advertisement::{model_label, parse_advertisement, MANUFACTURER_ID};
use plaud_core::command::{
    decode_handshake_response, decode_list_response, decode_status_response, Command,
};
use plaud_core::credentials::{CredentialStore, SecretBytes};
use plaud_core::frame::encode_command;
use plaud_core::ogg::verify_ogg_opus;
use plaud_core::protocol::{select_protocol, ProtocolKind};
use plaud_core::protocol_v10::{token_from_secret, ProtocolV10};
use plaud_core::transfer::TransferBuffer;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

pub trait Transport {
    fn scan(&mut self) -> Result<Vec<ScanHit>>;
    fn connect(&mut self, id: &str) -> Result<()>;
    fn write(&mut self, bytes: &[u8]) -> Result<()>;
    fn notify(&mut self) -> Result<Vec<u8>>;
    fn disconnect(&mut self) -> Result<()>;
}

#[derive(Clone)]
pub struct ScanHit {
    pub id: String,
    pub manufacturer_id: u16,
    pub manufacturer_data: Vec<u8>,
}

impl fmt::Debug for ScanHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanHit")
            .field("id", &self.id)
            .field("manufacturer_id", &self.manufacturer_id)
            .field("manufacturer_data", &"[redacted]")
            .finish()
    }
}

pub struct MemoryKeychain {
    inner: HashMap<String, SecretBytes>,
}

impl MemoryKeychain {
    pub fn new() -> Self {
        Self {
            inner: HashMap::new(),
        }
    }
}

impl Default for MemoryKeychain {
    fn default() -> Self {
        Self::new()
    }
}

impl CredentialStore for MemoryKeychain {
    fn get(&self, device_key: &str) -> plaud_core::Result<Option<SecretBytes>> {
        Ok(self.inner.get(device_key).cloned())
    }
    fn put(&mut self, device_key: &str, secret: SecretBytes) -> plaud_core::Result<()> {
        self.inner.insert(device_key.to_string(), secret);
        Ok(())
    }
}

pub struct OsKeychain;

impl CredentialStore for OsKeychain {
    fn get(&self, device_key: &str) -> plaud_core::Result<Option<SecretBytes>> {
        let entry = keyring::Entry::new("plaud-link", device_key)
            .map_err(|_| plaud_core::Error::CredentialMissing)?;
        match entry.get_password() {
            Ok(pw) => Ok(Some(SecretBytes::new(pw.into_bytes()))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(plaud_core::Error::CredentialMissing),
        }
    }

    fn put(&mut self, device_key: &str, secret: SecretBytes) -> plaud_core::Result<()> {
        let entry = keyring::Entry::new("plaud-link", device_key)
            .map_err(|_| plaud_core::Error::CredentialMissing)?;
        let pw = String::from_utf8(secret.expose().to_vec())
            .map_err(|_| plaud_core::Error::CredentialMissing)?;
        entry
            .set_password(&pw)
            .map_err(|_| plaud_core::Error::CredentialMissing)
    }
}

pub fn scan_lines(transport: &mut impl Transport) -> Result<Vec<String>> {
    let hits = transport.scan()?;
    let mut lines = Vec::new();
    for hit in hits {
        if hit.manufacturer_id != MANUFACTURER_ID {
            continue;
        }
        let ad = parse_advertisement(hit.manufacturer_id, &hit.manufacturer_data)
            .map_err(|e| anyhow!(e))?;
        lines.push(format!(
            "id={} model={} portVersion={}",
            hit.id,
            model_label(ad.model),
            ad.port_version
        ));
    }
    Ok(lines)
}

pub fn probe_branch(port_version: u16) -> &'static str {
    match select_protocol(port_version) {
        Ok(ProtocolKind::V10) => "ProtocolV10",
        Ok(ProtocolKind::V20) => "ProtocolV20",
        Err(_) => "unreadable",
    }
}

pub fn probe_note(transport: &mut impl Transport) -> Result<String> {
    let hits = transport.scan()?;
    for hit in hits {
        if hit.manufacturer_id != MANUFACTURER_ID {
            continue;
        }
        let ad = parse_advertisement(hit.manufacturer_id, &hit.manufacturer_data)
            .map_err(|e| anyhow!(e))?;
        return Ok(format!(
            "id={} model={} portVersion={} branch={}",
            hit.id,
            model_label(ad.model),
            ad.port_version,
            probe_branch(ad.port_version)
        ));
    }
    Ok("model=unknown portVersion=unreadable branch=unreadable".into())
}

pub fn pair<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &mut S,
    device_id: &str,
    token: SecretBytes,
) -> Result<String> {
    transport.connect(device_id)?;
    let token_bytes = token_from_secret(&token).map_err(|e| anyhow!(e))?;
    transport.write(&Command::Handshake { token: token_bytes }.encode())?;
    let rsp = transport.notify()?;
    let decoded = decode_handshake_response(&rsp).map_err(|e| anyhow!(e))?;
    if decoded.status != 0 {
        let _ = transport.disconnect();
        return Err(anyhow!("handshake failed"));
    }
    store.put(device_id, token).map_err(|e| anyhow!(e))?;
    transport.disconnect()?;
    Ok("paired".into())
}

pub fn status<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
) -> Result<String> {
    handshake(transport, store, device_id)?;
    transport.write(&Command::Status.encode())?;
    let rsp = transport.notify()?;
    let st = decode_status_response(&rsp).map_err(|e| anyhow!(e))?;
    transport.disconnect()?;
    Ok(format!("state={} recording={}", st.state, st.recording))
}

pub fn list<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
) -> Result<String> {
    handshake(transport, store, device_id)?;
    transport.write(
        &Command::List {
            session_id: 0,
            timestamp: 0,
            retry: false,
        }
        .encode(),
    )?;
    let rsp = transport.notify()?;
    let entries = decode_list_response(&rsp).map_err(|e| anyhow!(e))?;
    transport.disconnect()?;
    let mut out = String::new();
    for e in entries {
        out.push_str(&format!("session={} size={}\n", e.session_id, e.file_size));
    }
    Ok(out)
}

pub fn pull<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
    session_id: u32,
    file_size: u32,
    out_path: &Path,
) -> Result<String> {
    handshake(transport, store, device_id)?;
    let listed_size = match listed_session_size(transport, session_id) {
        Ok(size) => size,
        Err(e) => {
            let _ = transport.disconnect();
            return Err(e);
        }
    };
    if listed_size != file_size {
        let _ = transport.disconnect();
        return Err(anyhow!(
            "requested size {file_size} does not match listed recording size {listed_size}"
        ));
    }
    let part = part_path(out_path);
    if let Some((meta_device, meta_session, meta_size)) = part::read_meta(&part)? {
        if meta_device != device_id || meta_session != session_id || meta_size != file_size {
            let _ = transport.disconnect();
            return Err(anyhow!(
                "partial download belongs to a different device or session"
            ));
        }
    } else if part.exists() {
        let _ = transport.disconnect();
        return Err(anyhow!(
            "partial download is missing device/session metadata"
        ));
    }
    part::write_meta(&part, device_id, session_id, file_size)?;
    let partial = part::read_part(&part)?;
    let last = partial.len() as u32;
    let mut sink = part::PartSink::open_or_create(&part)?;
    transport.write(
        &Command::Pull {
            session_id,
            last_position: last,
            file_size,
        }
        .encode(),
    )?;
    let mut buf = TransferBuffer::new(session_id, file_size, partial).map_err(|e| anyhow!(e))?;
    loop {
        let pkt = match transport.notify() {
            Ok(p) => p,
            Err(_) => {
                let _ = transport.disconnect();
                return Err(anyhow!("transfer interrupted"));
            }
        };
        if pkt.len() >= 3 && pkt[0] == 1 {
            let cmd = u16::from_le_bytes([pkt[1], pkt[2]]);
            if cmd == 29 {
                break;
            }
            continue;
        }
        let before = buf.bytes.len();
        match buf.ingest(&pkt) {
            Ok(done) => {
                sink.append(&buf.bytes[before..])?;
                if done {
                    break;
                }
            }
            Err(e) => {
                let _ = transport.disconnect();
                return Err(anyhow!(e));
            }
        }
    }
    let ogg = buf.finish_ogg().map_err(|e| anyhow!(e))?;
    verify_ogg_opus(&ogg).map_err(|e| anyhow!(e))?;
    fs::write(out_path, &ogg)?;
    write_receipt(out_path, device_id, session_id, file_size, &ogg)?;
    let _ = fs::remove_file(&part);
    let _ = fs::remove_file(part::meta_path(&part));
    // Pull never deletes: send CMD 29 stop only if still transferring, never CMD 30.
    let _ = transport.write(&Command::Stop.encode());
    transport.disconnect()?;
    Ok(format!("wrote {}", out_path.display()))
}

pub fn delete<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
    session_id: u32,
    confirmed: bool,
    verified_ogg: Option<&[u8]>,
    receipt_path: Option<&Path>,
) -> Result<String> {
    if !confirmed {
        return Ok("delete requires --yes".into());
    }
    handshake(transport, store, device_id)?;
    transport.write(&Command::Status.encode())?;
    let status_bytes = match transport.notify() {
        Ok(b) => b,
        Err(_) => {
            let _ = transport.disconnect();
            return Err(anyhow!("could not establish device status"));
        }
    };
    let status = decode_status_response(&status_bytes).map_err(|e| anyhow!(e))?;
    let ogg = verified_ogg.ok_or_else(|| anyhow!("delete requires a verified backup"))?;
    let info = verify_ogg_opus(ogg).map_err(|_| anyhow!("backup Ogg failed verification"))?;
    if info.frames == 0 {
        let _ = transport.disconnect();
        return Err(anyhow!("empty backup cannot authorize deletion"));
    }
    let receipt = load_receipt(device_id, session_id, ogg, receipt_path)?;
    let listed_size = match listed_session_size(transport, session_id) {
        Ok(size) => size,
        Err(e) => {
            let _ = transport.disconnect();
            return Err(e);
        }
    };
    let digest_ok = receipt.sha256 == sha256_hex(ogg);
    let raw_len = (info.frames as u32) * 80;
    let length_ok = receipt.raw_len == raw_len && receipt.raw_len == listed_size;
    let mut sm = ProtocolV10::new();
    sm.on_connected().ok();
    sm.state = plaud_core::State::Handshaked;
    sm.recording_active = status.recording;
    sm.delete(session_id, true, Some(ogg), digest_ok, length_ok)
        .map_err(|e| anyhow!(e))?;
    for w in sm.take_writes() {
        transport.write(&w)?;
    }
    transport.disconnect()?;
    Ok("deleted".into())
}

pub fn depair<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
    confirmed: bool,
) -> Result<String> {
    if !confirmed {
        return Ok("depair requires --yes".into());
    }
    handshake(transport, store, device_id)?;
    transport.write(
        &Command::Depair {
            clear_storage: false,
        }
        .encode(),
    )?;
    transport.disconnect()?;
    Ok("depaired".into())
}

fn handshake<S: CredentialStore>(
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
        return Err(anyhow!("handshake failed"));
    }
    Ok(())
}

fn listed_session_size(transport: &mut impl Transport, session_id: u32) -> Result<u32> {
    transport.write(
        &Command::List {
            session_id: 0,
            timestamp: 0,
            retry: false,
        }
        .encode(),
    )?;
    let rsp = transport
        .notify()
        .map_err(|_| anyhow!("could not list recordings"))?;
    let entries = decode_list_response(&rsp).map_err(|e| anyhow!(e))?;
    entries
        .into_iter()
        .find(|e| e.session_id == session_id)
        .map(|e| e.file_size)
        .ok_or_else(|| anyhow!("session {session_id} is not listed on the device"))
}

fn part_path(out: &Path) -> PathBuf {
    let mut p = out.as_os_str().to_os_string();
    p.push(".part");
    PathBuf::from(p)
}

/// In-memory NB-100 stand-in for integration tests.
pub struct FakeDevice {
    pub manufacturer_data: Vec<u8>,
    pub token: [u8; 32],
    pub recordings: HashMap<u32, Vec<u8>>,
    pub writes: Vec<Vec<u8>>,
    pub connected: bool,
    notify_q: Vec<Vec<u8>>,
    pub interrupt_after: Option<usize>,
    pub recording_active: bool,
    notify_count: usize,
}

impl FakeDevice {
    pub fn new(raw: Vec<u8>, session: u32) -> Self {
        let mut recordings = HashMap::new();
        recordings.insert(session, raw);
        Self {
            manufacturer_data: plaud_core::advertisement::encode_advertisement(
                &plaud_core::advertisement::Advertisement {
                    model: 888,
                    serial: *b"SYNTH001",
                    port_version: 10,
                    bound: true,
                },
            ),
            token: *b"0123456789abcdef0123456789abcdef",
            recordings,
            writes: Vec::new(),
            connected: false,
            notify_q: Vec::new(),
            interrupt_after: None,
            recording_active: false,
            notify_count: 0,
        }
    }

    pub fn interrupt_after(&mut self, n: usize) {
        self.interrupt_after = Some(n);
    }

    pub fn sent_cmd(&self, id: u16) -> bool {
        self.writes
            .iter()
            .any(|w| w.len() >= 3 && u16::from_le_bytes([w[1], w[2]]) == id)
    }
}

impl Transport for FakeDevice {
    fn scan(&mut self) -> Result<Vec<ScanHit>> {
        Ok(vec![ScanHit {
            id: "fake-nb100".into(),
            manufacturer_id: MANUFACTURER_ID,
            manufacturer_data: self.manufacturer_data.clone(),
        }])
    }

    fn connect(&mut self, _id: &str) -> Result<()> {
        self.connected = true;
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.writes.push(bytes.to_vec());
        let cmd = Command::decode(bytes).map_err(|e| anyhow!(e))?;
        match cmd {
            Command::Handshake { token } => {
                let status = if token == self.token { 0 } else { 1 };
                self.notify_q.push(encode_command(1, &[status, 10, 0]));
            }
            Command::Status => {
                let mut payload = vec![0u8; 12];
                payload[0] = 1;
                if self.recording_active {
                    payload[8..12].copy_from_slice(&1u32.to_le_bytes());
                }
                self.notify_q.push(encode_command(3, &payload));
            }
            Command::List { .. } => {
                let entries: Vec<_> = self
                    .recordings
                    .iter()
                    .map(|(id, data)| plaud_core::command::RecordingEntry {
                        session_id: *id,
                        file_size: data.len() as u32,
                    })
                    .collect();
                self.notify_q
                    .push(plaud_core::command::encode_list_response(&entries));
            }
            Command::Pull {
                session_id,
                last_position,
                file_size: _,
            } => {
                let data = self
                    .recordings
                    .get(&session_id)
                    .cloned()
                    .ok_or_else(|| anyhow!("missing session"))?;
                let mut offset = last_position as usize;
                while offset < data.len() {
                    let end = (offset + 80).min(data.len());
                    let pkt =
                        plaud_core::frame::encode_data_packet(&plaud_core::frame::DataPacket {
                            session_id,
                            offset: offset as u32,
                            data: data[offset..end].to_vec(),
                        })
                        .map_err(|e| anyhow!(e))?;
                    self.notify_q.push(pkt);
                    offset = end;
                }
                let mut tail = session_id.to_le_bytes().to_vec();
                tail.extend_from_slice(&0u16.to_le_bytes());
                self.notify_q.push(encode_command(29, &tail));
            }
            Command::Stop | Command::Delete { .. } | Command::Depair { .. } | Command::Storage => {}
            Command::SettingsRead { .. } | Command::SettingsWrite { .. } => {}
        }
        Ok(())
    }

    fn notify(&mut self) -> Result<Vec<u8>> {
        if let Some(limit) = self.interrupt_after {
            if self.notify_count >= limit {
                return Err(anyhow!("forced disconnect"));
            }
        }
        self.notify_count += 1;
        if self.notify_q.is_empty() {
            return Err(anyhow!("no notification"));
        }
        Ok(self.notify_q.remove(0))
    }

    fn disconnect(&mut self) -> Result<()> {
        self.connected = false;
        self.notify_count = 0;
        self.notify_q.clear();
        Ok(())
    }
}

pub fn redact_output(text: &str, secret: &SecretBytes) -> String {
    let needle = String::from_utf8_lossy(secret.expose());
    text.replace(needle.as_ref(), "[redacted]")
}

struct PullReceipt {
    device_id: String,
    session_id: u32,
    raw_len: u32,
    sha256: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn receipt_path(out: &Path) -> PathBuf {
    let mut p = out.as_os_str().to_os_string();
    p.push(".receipt");
    PathBuf::from(p)
}

fn write_receipt(
    out: &Path,
    device_id: &str,
    session_id: u32,
    raw_len: u32,
    ogg: &[u8],
) -> Result<()> {
    fs::write(
        receipt_path(out),
        format!(
            "device={device_id}\nsession={session_id}\nraw_len={raw_len}\nsha256={}\n",
            sha256_hex(ogg)
        ),
    )?;
    Ok(())
}

fn parse_receipt(text: &str) -> Result<PullReceipt> {
    let mut device_id = None;
    let mut session_id = None;
    let mut raw_len = None;
    let mut sha256 = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("device=") {
            device_id = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("session=") {
            session_id = v.parse().ok();
        } else if let Some(v) = line.strip_prefix("raw_len=") {
            raw_len = v.parse().ok();
        } else if let Some(v) = line.strip_prefix("sha256=") {
            sha256 = Some(v.to_string());
        }
    }
    Ok(PullReceipt {
        device_id: device_id.ok_or_else(|| anyhow!("receipt missing device"))?,
        session_id: session_id.ok_or_else(|| anyhow!("receipt missing session"))?,
        raw_len: raw_len.ok_or_else(|| anyhow!("receipt missing length"))?,
        sha256: sha256.ok_or_else(|| anyhow!("receipt missing digest"))?,
    })
}

fn load_receipt(
    device_id: &str,
    session_id: u32,
    ogg: &[u8],
    receipt_path: Option<&Path>,
) -> Result<PullReceipt> {
    let path = receipt_path.ok_or_else(|| anyhow!("delete requires a pull receipt"))?;
    let text = fs::read_to_string(path)?;
    let receipt = parse_receipt(&text)?;
    if receipt.device_id != device_id || receipt.session_id != session_id {
        return Err(anyhow!("receipt does not match device/session"));
    }
    if receipt.sha256 != sha256_hex(ogg) {
        return Err(anyhow!("backup digest does not match receipt"));
    }
    Ok(receipt)
}
