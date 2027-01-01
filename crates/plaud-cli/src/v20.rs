use anyhow::{anyhow, Result};
use plaud_core::command::{
    decode_list_response_v20, decode_status_response, Command, CMD_LIST, CMD_STATUS,
};
use plaud_core::credentials::{CredentialStore, SecretBytes};
use plaud_core::frame::encode_command;
use plaud_core::ogg::verify_ogg_opus;
use plaud_core::protocol_v20::{
    encode_chunked, parse_private_key_pem, parse_sn_sign, seal_packet, v20_private_key_store_key,
    v20_sn_sign_store_key, wrap_session_secret, ProtocolV20, SessionKeys, V20Notify, V20State,
};
use plaud_core::transfer::TransferBuffer;
use rsa::{PrivateKey, PublicKey};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::part::{self, PartSink};
use crate::{part_path, write_receipt, Transport};

pub fn provision<S: CredentialStore>(
    store: &mut S,
    device_id: &str,
    sn_sign_input: &[u8],
    private_key_pem: &[u8],
) -> Result<String> {
    let sn = parse_sn_sign(sn_sign_input).map_err(|e| anyhow!(e))?;
    let pem =
        std::str::from_utf8(private_key_pem).map_err(|_| anyhow!("private key is not PEM text"))?;
    parse_private_key_pem(pem).map_err(|e| anyhow!(e))?;
    let sn_hex = sn
        .expose()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    store
        .put(
            &v20_sn_sign_store_key(device_id),
            SecretBytes::new(sn_hex.into_bytes()),
        )
        .map_err(|e| anyhow!(e))?;
    store
        .put(
            &v20_private_key_store_key(device_id),
            SecretBytes::new(pem.trim().as_bytes().to_vec()),
        )
        .map_err(|e| anyhow!(e))?;
    Ok("provisioned".into())
}

pub fn handshake_v20<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
) -> Result<ProtocolV20> {
    handshake_v20_with_token(transport, store, device_id, None)
}

fn handshake_v20_with_token<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
    token: Option<SecretBytes>,
) -> Result<ProtocolV20> {
    let mut sm = ProtocolV20::new();
    if let Some(token) = token {
        let sn = store
            .get(&v20_sn_sign_store_key(device_id))
            .map_err(|e| anyhow!(e))?
            .ok_or_else(|| anyhow!("not provisioned"))?;
        let pem = store
            .get(&v20_private_key_store_key(device_id))
            .map_err(|e| anyhow!(e))?
            .ok_or_else(|| anyhow!("not provisioned"))?;
        sm.set_credentials(sn, pem, token)
            .map_err(|_| anyhow!("not provisioned"))?;
    } else {
        sm.load_credentials(store, device_id)
            .map_err(|_| anyhow!("not provisioned"))?;
    }
    transport.connect(device_id)?;
    sm.on_connected().map_err(|e| anyhow!(e))?;
    sm.start_pre_handshake().map_err(|e| anyhow!(e))?;
    drive_until_ready(transport, &mut sm)?;
    Ok(sm)
}

fn drive_until_ready(transport: &mut impl Transport, sm: &mut ProtocolV20) -> Result<()> {
    loop {
        flush_writes(transport, sm)?;
        if sm.state == V20State::Ready {
            return Ok(());
        }
        let pkt = transport.notify()?;
        match sm.handle_notify(&pkt).map_err(|e| anyhow!(e))? {
            V20Notify::Progress
            | V20Notify::PublicKeyRequested
            | V20Notify::SessionEstablished
            | V20Notify::HandshakeOk => {}
            V20Notify::Frame(_) => {}
        }
    }
}

pub fn flush_writes(transport: &mut impl Transport, sm: &mut ProtocolV20) -> Result<()> {
    while let Some(w) = sm.poll_write() {
        transport.write(&w)?;
    }
    Ok(())
}

const CMD_BATTERY: u16 = 9;
const CMD_DEVICE_STATUS: u16 = 141;

fn frame_command(plain: &[u8]) -> Option<u16> {
    if plain.len() >= 3 && plain[0] == 1 {
        Some(u16::from_le_bytes([plain[1], plain[2]]))
    } else {
        None
    }
}

fn is_unsolicited_push(plain: &[u8]) -> bool {
    matches!(
        frame_command(plain),
        Some(CMD_BATTERY) | Some(CMD_DEVICE_STATUS)
    )
}

pub fn next_frame(transport: &mut impl Transport, sm: &mut ProtocolV20) -> Result<Vec<u8>> {
    loop {
        flush_writes(transport, sm)?;
        let pkt = transport.notify()?;
        match sm.handle_notify(&pkt).map_err(|e| anyhow!(e))? {
            V20Notify::Frame(plain) => {
                if is_unsolicited_push(&plain) {
                    continue;
                }
                return Ok(plain);
            }
            V20Notify::Progress
            | V20Notify::PublicKeyRequested
            | V20Notify::SessionEstablished
            | V20Notify::HandshakeOk => {}
        }
    }
}

fn next_command_frame(
    transport: &mut impl Transport,
    sm: &mut ProtocolV20,
    expected: u16,
) -> Result<Vec<u8>> {
    loop {
        let plain = next_frame(transport, sm)?;
        if frame_command(&plain) == Some(expected) {
            return Ok(plain);
        }
    }
}

pub fn status_v20<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
) -> Result<String> {
    let mut sm = handshake_v20(transport, store, device_id)?;
    sm.request_status().map_err(|e| anyhow!(e))?;
    let rsp = next_command_frame(transport, &mut sm, CMD_STATUS)?;
    let st = decode_status_response(&rsp).map_err(|e| anyhow!(e))?;
    sm.disconnect();
    transport.disconnect()?;
    Ok(format!("state={} recording={}", st.state, st.recording))
}

pub fn list_v20<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
) -> Result<String> {
    let mut sm = handshake_v20(transport, store, device_id)?;
    sm.request_list().map_err(|e| anyhow!(e))?;
    let rsp = next_command_frame(transport, &mut sm, CMD_LIST)?;
    let entries = decode_list_response_v20(&rsp).map_err(|e| anyhow!(e))?;
    sm.disconnect();
    transport.disconnect()?;
    let mut out = String::new();
    for e in entries {
        out.push_str(&format!("session={} size={}\n", e.session_id, e.file_size));
    }
    Ok(out)
}

pub fn listed_session_size_v20(
    transport: &mut impl Transport,
    sm: &mut ProtocolV20,
    session_id: u32,
) -> Result<u32> {
    sm.request_list().map_err(|e| anyhow!(e))?;
    let rsp = next_command_frame(transport, sm, CMD_LIST)?;
    let entries = decode_list_response_v20(&rsp).map_err(|e| anyhow!(e))?;
    entries
        .into_iter()
        .find(|e| e.session_id == session_id)
        .map(|e| e.file_size)
        .ok_or_else(|| anyhow!("session {session_id} is not listed on the device"))
}

pub fn pull_v20<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &S,
    device_id: &str,
    session_id: u32,
    file_size: u32,
    out_path: &Path,
) -> Result<String> {
    let mut sm = handshake_v20(transport, store, device_id)?;
    let listed_size = match listed_session_size_v20(transport, &mut sm, session_id) {
        Ok(size) => size,
        Err(e) => {
            sm.disconnect();
            let _ = transport.disconnect();
            return Err(e);
        }
    };
    if listed_size != file_size {
        sm.disconnect();
        let _ = transport.disconnect();
        return Err(anyhow!(
            "requested size {file_size} does not match listed recording size {listed_size}"
        ));
    }
    let part = part_path(out_path);
    if let Some((meta_device, meta_session, meta_size)) = part::read_meta(&part)? {
        if meta_device != device_id || meta_session != session_id || meta_size != file_size {
            sm.disconnect();
            let _ = transport.disconnect();
            return Err(anyhow!(
                "partial download belongs to a different device or session"
            ));
        }
    } else if part.exists() {
        sm.disconnect();
        let _ = transport.disconnect();
        return Err(anyhow!(
            "partial download is missing device/session metadata"
        ));
    }
    part::write_meta(&part, device_id, session_id, file_size)?;
    let partial = part::read_part(&part)?;
    let last = partial.len() as u32;
    let mut sink = PartSink::open_or_create(&part)?;
    sm.start_pull(session_id, last, file_size)
        .map_err(|e| anyhow!(e))?;
    let mut buf = TransferBuffer::new(session_id, file_size, partial).map_err(|e| anyhow!(e))?;
    loop {
        let pkt = match next_frame(transport, &mut sm) {
            Ok(p) => p,
            Err(_) => {
                sm.disconnect();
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
                sm.disconnect();
                let _ = transport.disconnect();
                return Err(anyhow!(e));
            }
        }
    }
    if buf.last_position() != file_size {
        sm.disconnect();
        let _ = transport.disconnect();
        return Err(anyhow!("transfer ended before the listed size"));
    }
    let ogg = sm.decrypt_pulled(&buf.bytes).map_err(|e| anyhow!(e))?;
    verify_ogg_opus(&ogg).map_err(|e| anyhow!(e))?;
    fs::write(out_path, &ogg)?;
    write_receipt(out_path, device_id, session_id, file_size, &ogg)?;
    let _ = fs::remove_file(&part);
    let _ = fs::remove_file(part::meta_path(&part));
    let _ = sm.stop_transfer();
    let _ = flush_writes(transport, &mut sm);
    sm.disconnect();
    transport.disconnect()?;
    Ok(format!("wrote {}", out_path.display()))
}

pub fn delete_v20<S: CredentialStore>(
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
    let mut sm = handshake_v20(transport, store, device_id)?;
    sm.request_status().map_err(|e| anyhow!(e))?;
    let status_bytes = match next_command_frame(transport, &mut sm, CMD_STATUS) {
        Ok(b) => b,
        Err(_) => {
            sm.disconnect();
            let _ = transport.disconnect();
            return Err(anyhow!("could not establish device status"));
        }
    };
    let status = decode_status_response(&status_bytes).map_err(|e| anyhow!(e))?;
    let ogg = verified_ogg.ok_or_else(|| anyhow!("delete requires a verified backup"))?;
    let info = verify_ogg_opus(ogg).map_err(|_| anyhow!("backup Ogg failed verification"))?;
    if info.frames == 0 {
        sm.disconnect();
        let _ = transport.disconnect();
        return Err(anyhow!("empty backup cannot authorize deletion"));
    }
    let receipt = crate::load_receipt(device_id, session_id, ogg, receipt_path)?;
    let listed_size = match listed_session_size_v20(transport, &mut sm, session_id) {
        Ok(size) => size,
        Err(e) => {
            sm.disconnect();
            let _ = transport.disconnect();
            return Err(e);
        }
    };
    let digest_ok = receipt.sha256 == crate::sha256_hex(ogg);
    let length_ok = receipt.raw_len == listed_size;
    sm.recording_active = status.recording;
    sm.delete(session_id, true, Some(ogg), digest_ok, length_ok)
        .map_err(|e| anyhow!(e))?;
    flush_writes(transport, &mut sm)?;
    sm.disconnect();
    transport.disconnect()?;
    Ok("deleted".into())
}

pub fn pair_v20<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &mut S,
    device_id: &str,
    token: SecretBytes,
) -> Result<String> {
    match handshake_v20_with_token(transport, store, device_id, Some(token.clone())) {
        Ok(mut sm) => {
            store.put(device_id, token).map_err(|e| anyhow!(e))?;
            sm.disconnect();
            transport.disconnect()?;
            Ok("paired".into())
        }
        Err(e) => {
            let _ = transport.disconnect();
            Err(e)
        }
    }
}

/// In-memory ProtocolV20 stand-in for integration tests.
pub struct FakeDeviceV20 {
    pub manufacturer_data: Vec<u8>,
    pub token: [u8; 32],
    pub recordings: HashMap<u32, Vec<u8>>,
    pub writes: Vec<Vec<u8>>,
    pub connected: bool,
    notify_q: Vec<Vec<u8>>,
    pub interrupt_after: Option<usize>,
    pub recording_active: bool,
    notify_count: usize,
    require_public_key: bool,
    public: PublicKey,
    sn_chunks: Vec<Vec<u8>>,
    key_chunks: Vec<Vec<u8>>,
    session: Option<SessionKeys>,
    send_seq: u32,
    last_rx_seq: Option<u32>,
    pub decrypted_cmds: Vec<u16>,
    pub emit_unsolicited: bool,
}

impl FakeDeviceV20 {
    pub fn new(container: Vec<u8>, session: u32, private: PrivateKey) -> Self {
        let public = private.to_public_key();
        let mut recordings = HashMap::new();
        recordings.insert(session, container);
        Self {
            manufacturer_data: plaud_core::advertisement::encode_advertisement(
                &plaud_core::advertisement::Advertisement {
                    model: 888,
                    serial: *b"SYNTH001",
                    port_version: 20,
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
            require_public_key: false,
            public,
            sn_chunks: Vec::new(),
            key_chunks: Vec::new(),
            session: None,
            send_seq: 0,
            last_rx_seq: None,
            decrypted_cmds: Vec::new(),
            emit_unsolicited: false,
        }
    }

    pub fn emit_unsolicited_pushes(&mut self) {
        self.emit_unsolicited = true;
    }

    pub fn require_public_key(&mut self) {
        self.require_public_key = true;
    }

    pub fn interrupt_after(&mut self, n: usize) {
        self.interrupt_after = Some(n);
    }

    pub fn sent_cmd(&self, id: u16) -> bool {
        self.decrypted_cmds.contains(&id)
    }

    fn collect_chunks(
        store: &mut Vec<Vec<u8>>,
        total: u8,
        index: u8,
        data: &[u8],
    ) -> Option<Vec<u8>> {
        if store.is_empty() {
            store.resize(total as usize, Vec::new());
        }
        if (index as usize) < store.len() {
            store[index as usize] = data.to_vec();
        }
        if store.iter().all(|c| !c.is_empty()) {
            let mut joined = Vec::new();
            for part in store.iter() {
                joined.extend_from_slice(part);
            }
            store.clear();
            Some(joined)
        } else {
            None
        }
    }

    fn emit_session(&mut self) {
        let keys = SessionKeys {
            key: [7u8; 32],
            nonce: [8u8; 12],
            aad: [9u8; 12],
        };
        let wrapped = wrap_session_secret(&self.public, &keys).expect("wrap session");
        self.session = Some(keys);
        self.send_seq = 0;
        self.last_rx_seq = None;
        for chunk in encode_chunked(65042, &wrapped).expect("session chunks") {
            self.notify_q.push(chunk);
        }
    }

    fn encrypt_notify(&mut self, plain: &[u8]) {
        let keys = self.session.as_ref().expect("session");
        let seq = self.send_seq;
        self.send_seq += 1;
        self.notify_q
            .push(seal_packet(keys, seq, plain).expect("seal"));
    }

    fn handle_plain(&mut self, plain: &[u8]) -> Result<()> {
        let cmd = Command::decode(plain).map_err(|e| anyhow!(e))?;
        self.decrypted_cmds.push(cmd.id());
        match cmd {
            Command::Handshake { token } => {
                let status = if token == self.token { 0 } else { 1 };
                self.encrypt_notify(&encode_command(1, &[status, 20, 0]));
                self.queue_unsolicited();
            }
            Command::Status => {
                self.queue_unsolicited();
                let mut payload = vec![0u8; 12];
                payload[0] = 1;
                if self.recording_active {
                    payload[8..12].copy_from_slice(&1u32.to_le_bytes());
                }
                self.encrypt_notify(&encode_command(3, &payload));
            }
            Command::List { .. } => {
                self.queue_unsolicited();
                let entries: Vec<_> = self
                    .recordings
                    .iter()
                    .map(|(id, data)| plaud_core::command::RecordingEntry {
                        session_id: *id,
                        file_size: data.len() as u32,
                    })
                    .collect();
                self.encrypt_notify(&plaud_core::command::encode_list_response_v20(&entries));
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
                    self.encrypt_notify(&pkt);
                    offset = end;
                }
                let mut tail = session_id.to_le_bytes().to_vec();
                tail.extend_from_slice(&0u16.to_le_bytes());
                self.encrypt_notify(&encode_command(29, &tail));
            }
            Command::Stop | Command::Delete { .. } | Command::Depair { .. } | Command::Storage => {}
            Command::SettingsRead { .. } | Command::SettingsWrite { .. } => {}
        }
        Ok(())
    }
}

impl Transport for FakeDeviceV20 {
    fn scan(&mut self) -> Result<Vec<crate::ScanHit>> {
        Ok(vec![crate::ScanHit {
            id: "fake-nb100".into(),
            local_name: None,
            services: Vec::new(),
            manufacturer_entries: vec![(
                plaud_core::advertisement::NORDIC_MANUFACTURER_ID,
                self.manufacturer_data.clone(),
            )],
        }])
    }

    fn connect(&mut self, _id: &str) -> Result<()> {
        self.connected = true;
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.writes.push(bytes.to_vec());
        if self.session.is_none() {
            if bytes.len() >= 4 {
                let cmd = u16::from_le_bytes([bytes[0], bytes[1]]);
                if cmd == 65040 {
                    if let Some(_sn) =
                        Self::collect_chunks(&mut self.sn_chunks, bytes[2], bytes[3], &bytes[4..])
                    {
                        if self.require_public_key {
                            self.notify_q.push(vec![0x11, 0xFE, 1, 0]);
                        } else {
                            self.emit_session();
                        }
                    }
                    return Ok(());
                }
                if cmd == 65042 {
                    if Self::collect_chunks(&mut self.key_chunks, bytes[2], bytes[3], &bytes[4..])
                        .is_some()
                    {
                        self.emit_session();
                    }
                    return Ok(());
                }
            }
            return Err(anyhow!("expected pre-handshake chunk"));
        }
        let keys = self.session.clone().expect("session");
        let (seq, plain) = plaud_core::protocol_v20::open_packet(&keys, bytes, self.last_rx_seq)
            .map_err(|e| anyhow!(e))?;
        self.last_rx_seq = Some(seq);
        self.handle_plain(&plain)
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
        self.session = None;
        self.sn_chunks.clear();
        self.key_chunks.clear();
        self.last_rx_seq = None;
        Ok(())
    }
}

impl FakeDeviceV20 {
    fn queue_unsolicited(&mut self) {
        if !self.emit_unsolicited {
            return;
        }
        self.encrypt_notify(&encode_command(CMD_BATTERY, &[80]));
        self.encrypt_notify(&encode_command(CMD_DEVICE_STATUS, &[1, 0, 0, 0]));
    }
}
