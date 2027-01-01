pub mod ble;
pub mod ble_notify;
pub mod bootstrap;
pub mod part;
pub mod session;
pub mod tui;
pub mod v20;

use anyhow::{anyhow, Result};
pub use bootstrap::{
    bootstrap_keys, normalize_user_token, resolve_api_base, validate_plaud_https_base, HttpClient,
    HttpResponse, UreqClient, DEFAULT_API_BASE,
};
use plaud_core::advertisement::{
    is_plaud_manufacturer_id, model_label, parse_advertisement, MANUFACTURER_ID,
};
use plaud_core::command::{decode_handshake_response, Command};
use plaud_core::credentials::{CredentialStore, SecretBytes};
use plaud_core::frame::encode_command;
use plaud_core::protocol::{select_protocol, ProtocolKind};
use plaud_core::protocol_v10::token_from_secret;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
pub use v20::{pair_v20, provision, FakeDeviceV20};

pub trait Transport {
    fn scan(&mut self) -> Result<Vec<ScanHit>>;
    fn connect(&mut self, id: &str) -> Result<()>;
    fn write(&mut self, bytes: &[u8]) -> Result<()>;
    fn notify(&mut self) -> Result<Vec<u8>>;
    fn disconnect(&mut self) -> Result<()>;
}

/// Canonical BLE service UUID advertised by Plaud recorders.
pub const PLAUD_SERVICE_UUID: &str = "00001910-0000-1000-8000-00805f9b34fb";

const SERIAL_OFFSET: usize = 9;
const PORT_VERSION_OFFSET: usize = 17;

#[derive(Clone)]
pub struct ScanHit {
    pub id: String,
    pub local_name: Option<String>,
    pub services: Vec<String>,
    pub manufacturer_entries: Vec<(u16, Vec<u8>)>,
    pub rssi: Option<i16>,
}

impl ScanHit {
    pub fn plaud_manufacturer_entry(&self) -> Option<(u16, &[u8])> {
        self.manufacturer_entries
            .iter()
            .find(|(id, _)| is_plaud_manufacturer_id(*id))
            .map(|(id, data)| (*id, data.as_slice()))
    }

    pub fn plaud_manufacturer_data(&self) -> Option<&[u8]> {
        self.plaud_manufacturer_entry().map(|(_, data)| data)
    }

    pub fn is_plaud_candidate(&self) -> bool {
        self.plaud_manufacturer_data().is_some()
            || self
                .services
                .iter()
                .any(|uuid| uuid.eq_ignore_ascii_case(PLAUD_SERVICE_UUID))
            || self
                .local_name
                .as_deref()
                .is_some_and(|name| name.to_ascii_lowercase().starts_with("plaud"))
    }
}

impl fmt::Debug for ScanHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanHit")
            .field("id", &self.id)
            .field("local_name", &self.local_name)
            .field("services", &self.services)
            .field("manufacturer_entries", &"[redacted]")
            .field("rssi", &self.rssi)
            .finish()
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn display_name(hit: &ScanHit) -> &str {
    hit.local_name.as_deref().unwrap_or("none")
}

fn format_mfg_lens(entries: &[(u16, Vec<u8>)]) -> String {
    let parts: Vec<String> = entries
        .iter()
        .map(|(id, data)| format!("0x{id:04X}(len={})", data.len()))
        .collect();
    format!("[{}]", parts.join(", "))
}

/// Diagnostic manufacturer summary. Never includes serial bytes `[9..17]`.
pub fn redact_manufacturer_payload(data: &[u8]) -> String {
    if data.len() < PORT_VERSION_OFFSET {
        return format!("len={},redacted", data.len());
    }
    let head_end = 3.min(SERIAL_OFFSET).min(data.len());
    format!(
        "len={},head={},tail={}",
        data.len(),
        hex_bytes(&data[..head_end]),
        hex_bytes(&data[PORT_VERSION_OFFSET..])
    )
}

fn format_mfg_diag(entries: &[(u16, Vec<u8>)]) -> String {
    let parts: Vec<String> = entries
        .iter()
        .map(|(id, data)| format!("0x{id:04X}({})", redact_manufacturer_payload(data)))
        .collect();
    format!("[{}]", parts.join(", "))
}

fn parsed_plaud_advertisement(hit: &ScanHit) -> Option<plaud_core::advertisement::Advertisement> {
    hit.manufacturer_entries.iter().find_map(|(id, data)| {
        if is_plaud_manufacturer_id(*id) {
            parse_advertisement(*id, data).ok()
        } else {
            None
        }
    })
}

fn scan_candidate_line(hit: &ScanHit) -> Option<String> {
    if let Some(ad) = parsed_plaud_advertisement(hit) {
        return Some(format!(
            "id={} model={} portVersion={}",
            hit.id,
            model_label(ad.model),
            ad.port_version
        ));
    }
    if hit.is_plaud_candidate() {
        return Some(format!(
            "id={} name={} model=unknown portVersion=unreadable mfg={}",
            hit.id,
            display_name(hit),
            format_mfg_lens(&hit.manufacturer_entries)
        ));
    }
    None
}

fn scan_all_hit_line(hit: &ScanHit) -> String {
    format!(
        "id={} name={} services=[{}] mfg={}",
        hit.id,
        display_name(hit),
        hit.services.join(", "),
        format_mfg_diag(&hit.manufacturer_entries)
    )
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
    Ok(hits.iter().filter_map(scan_candidate_line).collect())
}

pub fn scan_all_lines(transport: &mut impl Transport) -> Result<Vec<String>> {
    let hits = transport.scan()?;
    let mut lines = Vec::new();
    if hits.is_empty() {
        lines.push(
            "peripherals=0 (check Bluetooth permission and ensure the recorder is awake and disconnected from iPhone)"
                .into(),
        );
        return Ok(lines);
    }
    lines.push(format!("peripherals={}", hits.len()));
    lines.extend(hits.iter().map(scan_all_hit_line));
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
    for hit in &hits {
        if let Some(ad) = parsed_plaud_advertisement(hit) {
            return Ok(format!(
                "id={} model={} portVersion={} branch={}",
                hit.id,
                model_label(ad.model),
                ad.port_version,
                probe_branch(ad.port_version)
            ));
        }
    }
    for hit in &hits {
        if hit.is_plaud_candidate() {
            return Ok(format!(
                "id={} model=unknown portVersion=unreadable branch=unreadable candidate_name={} mfg={}",
                hit.id,
                display_name(hit),
                format_mfg_lens(&hit.manufacturer_entries)
            ));
        }
    }
    Ok("model=unknown portVersion=unreadable branch=unreadable".into())
}

pub fn parse_protocol_override(value: Option<&str>) -> Result<Option<ProtocolKind>> {
    match value {
        None => Ok(None),
        Some("v10") | Some("V10") | Some("10") => Ok(Some(ProtocolKind::V10)),
        Some("v20") | Some("V20") | Some("20") => Ok(Some(ProtocolKind::V20)),
        Some(other) => Err(anyhow!("unsupported --protocol {other}")),
    }
}

pub fn detect_protocol(
    transport: &mut impl Transport,
    device_id: &str,
    override_kind: Option<ProtocolKind>,
) -> Result<ProtocolKind> {
    if let Some(kind) = override_kind {
        return Ok(kind);
    }
    let hits = transport.scan()?;
    for hit in hits {
        if hit.id != device_id {
            continue;
        }
        if let Some(ad) = parsed_plaud_advertisement(&hit) {
            return select_protocol(ad.port_version).map_err(|e| anyhow!(e));
        }
    }
    Ok(ProtocolKind::V10)
}

pub fn pair<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &mut S,
    device_id: &str,
    token: SecretBytes,
) -> Result<String> {
    pair_with_protocol(transport, store, device_id, token, None)
}

pub fn pair_with_protocol<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &mut S,
    device_id: &str,
    token: SecretBytes,
    protocol: Option<ProtocolKind>,
) -> Result<String> {
    if detect_protocol(transport, device_id, protocol)? == ProtocolKind::V20 {
        return pair_v20(transport, store, device_id, token);
    }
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
    status_with_protocol(transport, store, device_id, None)
}

pub fn status_with_protocol<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
    protocol: Option<ProtocolKind>,
) -> Result<String> {
    let mut live =
        session::LiveSession::connect_and_handshake(transport, store, device_id, protocol)?;
    let result = live.status(transport);
    let _ = live.close(transport);
    let st = result?;
    Ok(format!("state={} recording={}", st.state, st.recording))
}

pub fn list<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
) -> Result<String> {
    list_with_protocol(transport, store, device_id, None)
}

pub fn list_with_protocol<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
    protocol: Option<ProtocolKind>,
) -> Result<String> {
    let mut live =
        session::LiveSession::connect_and_handshake(transport, store, device_id, protocol)?;
    let result = live.list(transport);
    let _ = live.close(transport);
    let entries = result?;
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
    pull_with_protocol(
        transport,
        store,
        device_id,
        session_id,
        Some(file_size),
        out_path,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn pull_with_protocol<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
    session_id: u32,
    file_size: Option<u32>,
    out_path: &Path,
    protocol: Option<ProtocolKind>,
) -> Result<String> {
    let mut live =
        session::LiveSession::connect_and_handshake(transport, store, device_id, protocol)?;
    let result = live.pull(transport, session_id, file_size, out_path, None);
    let _ = live.close(transport);
    result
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
    delete_with_protocol(
        transport,
        store,
        device_id,
        session_id,
        confirmed,
        verified_ogg,
        receipt_path,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn delete_with_protocol<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
    session_id: u32,
    confirmed: bool,
    verified_ogg: Option<&[u8]>,
    receipt_path: Option<&Path>,
    protocol: Option<ProtocolKind>,
) -> Result<String> {
    if !confirmed {
        return Ok("delete requires --yes".into());
    }
    let mut live =
        session::LiveSession::connect_and_handshake(transport, store, device_id, protocol)?;
    let result = live.delete(transport, session_id, confirmed, verified_ogg, receipt_path);
    let _ = live.close(transport);
    result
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

pub(crate) fn part_path(out: &Path) -> PathBuf {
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
    pub connect_count: usize,
    pub drop_offset: Option<u32>,
    pub retransmit_last: bool,
    pub refuse_sync: bool,
    dropped_once: bool,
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
            connect_count: 0,
            drop_offset: None,
            retransmit_last: false,
            refuse_sync: false,
            dropped_once: false,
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
            local_name: None,
            services: Vec::new(),
            manufacturer_entries: vec![(MANUFACTURER_ID, self.manufacturer_data.clone())],
            rssi: Some(-42),
        }])
    }

    fn connect(&mut self, _id: &str) -> Result<()> {
        self.connected = true;
        self.connect_count += 1;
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
                let status = if self.refuse_sync { 1 } else { 0 };
                let mut reply = session_id.to_le_bytes().to_vec();
                reply.push(status);
                self.notify_q.push(encode_command(28, &reply));
                if self.refuse_sync {
                    return Ok(());
                }
                let data = self
                    .recordings
                    .get(&session_id)
                    .cloned()
                    .ok_or_else(|| anyhow!("missing session"))?;
                let mut offset = last_position as usize;
                while offset < data.len() {
                    let end = (offset + 80).min(data.len());
                    if self.drop_offset == Some(offset as u32) && !self.dropped_once {
                        self.dropped_once = true;
                        offset = end;
                        continue;
                    }
                    let pkt =
                        plaud_core::frame::encode_data_packet(&plaud_core::frame::DataPacket {
                            session_id,
                            offset: offset as u32,
                            data: data[offset..end].to_vec(),
                        })
                        .map_err(|e| anyhow!(e))?;
                    if self.retransmit_last {
                        self.notify_q.push(pkt.clone());
                    }
                    self.notify_q.push(pkt);
                    offset = end;
                }
                let mut tail = session_id.to_le_bytes().to_vec();
                tail.extend_from_slice(&0u16.to_le_bytes());
                self.notify_q.push(encode_command(29, &tail));
            }
            Command::Stop => {
                self.notify_q.push(encode_command(30, &0u32.to_le_bytes()));
            }
            Command::Delete { .. } | Command::Depair { .. } | Command::Storage => {}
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

pub(crate) struct PullReceipt {
    pub(crate) device_id: String,
    pub(crate) session_id: u32,
    pub(crate) raw_len: u32,
    pub(crate) sha256: String,
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn receipt_path(out: &Path) -> PathBuf {
    let mut p = out.as_os_str().to_os_string();
    p.push(".receipt");
    PathBuf::from(p)
}

pub(crate) fn write_receipt(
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

pub(crate) fn load_receipt(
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
