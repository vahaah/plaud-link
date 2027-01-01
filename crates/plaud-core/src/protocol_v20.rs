use crate::command::{
    decode_handshake_response, Command, CMD_PRE_HANDSHAKE, CMD_PRE_HANDSHAKE_CNF,
    CMD_RSA_PUBLIC_KEY,
};
use crate::credentials::{CredentialStore, SecretBytes};
use crate::error::{Error, Result};
use crate::ogg::{pack_ogg_opus, verify_ogg_opus};
use crate::protocol_v10::token_from_secret;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPublicKey, LineEnding};
use rsa::pkcs8::DecodePrivateKey;
use rsa::{PrivateKey, PublicKey};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const CONTAINER_MAGIC: &[u8; 8] = b"PLAUD.AI";
pub const CONTAINER_HEADER: usize = 512;
pub const CHUNK_PAYLOAD: usize = 100;
pub const SESSION_VERIFY: &[u8] = b"PLAUD.AI";
const SEND_SEQ_START: u32 = 2;

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub key: [u8; 32],
    pub nonce: [u8; 12],
    pub aad: [u8; 12],
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKeys")
            .field("key", &"[redacted]")
            .field("nonce", &"[redacted]")
            .field("aad", &"[redacted]")
            .finish()
    }
}

impl SessionKeys {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 56 {
            return Err(Error::Crypto);
        }
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        let mut aad = [0u8; 12];
        key.copy_from_slice(&bytes[0..32]);
        nonce.copy_from_slice(&bytes[32..44]);
        aad.copy_from_slice(&bytes[44..56]);
        Ok(Self { key, nonce, aad })
    }
}

pub fn wrap_session(public: &PublicKey, keys: &SessionKeys) -> Result<Vec<u8>> {
    let mut plain = Vec::with_capacity(56);
    plain.extend_from_slice(&keys.key);
    plain.extend_from_slice(&keys.nonce);
    plain.extend_from_slice(&keys.aad);
    public.pkcs1v15_encrypt(&plain).map_err(|_| Error::Crypto)
}

pub fn wrap_session_secret(public: &PublicKey, keys: &SessionKeys) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new((&keys.key).into());
    let nonce = Nonce::from_slice(&keys.nonce);
    let verify = cipher
        .encrypt(
            nonce,
            Payload {
                msg: SESSION_VERIFY,
                aad: &keys.aad,
            },
        )
        .map_err(|_| Error::Crypto)?;
    let mut plain = Vec::with_capacity(56 + verify.len());
    plain.extend_from_slice(&keys.key);
    plain.extend_from_slice(&keys.nonce);
    plain.extend_from_slice(&keys.aad);
    plain.extend_from_slice(&verify);
    public.pkcs1v15_encrypt(&plain).map_err(|_| Error::Crypto)
}

pub fn unwrap_session(private: &PrivateKey, wrapped: &[u8]) -> Result<SessionKeys> {
    let plain = private
        .pkcs1v15_decrypt(wrapped)
        .map_err(|_| Error::Crypto)?;
    SessionKeys::from_bytes(&plain)
}

pub fn unwrap_session_secret(private: &PrivateKey, wrapped: &[u8]) -> Result<SessionKeys> {
    let plain = private
        .pkcs1v15_decrypt(wrapped)
        .map_err(|_| Error::Crypto)?;
    let keys = SessionKeys::from_bytes(&plain)?;
    if plain.len() > 56 {
        verify_session_plaintext(&keys, &plain[56..])?;
    }
    Ok(keys)
}

fn verify_session_plaintext(keys: &SessionKeys, rest: &[u8]) -> Result<()> {
    let cipher = ChaCha20Poly1305::new((&keys.key).into());
    let nonce = Nonce::from_slice(&keys.nonce);
    let plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: rest,
                aad: &keys.aad,
            },
        )
        .map_err(|_| Error::Crypto)?;
    if plain == SESSION_VERIFY {
        return Ok(());
    }
    if plain.len() > 4 && &plain[4..] == SESSION_VERIFY {
        return Ok(());
    }
    Err(Error::Crypto)
}

pub fn seal_packet(keys: &SessionKeys, seq: u32, plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new((&keys.key).into());
    let mut inner = Vec::with_capacity(4 + plaintext.len());
    inner.extend_from_slice(&seq.to_le_bytes());
    inner.extend_from_slice(plaintext);
    let nonce = Nonce::from_slice(&keys.nonce);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &inner,
                aad: &keys.aad,
            },
        )
        .map_err(|_| Error::Crypto)?;
    let mut out = Vec::with_capacity(4 + ct.len());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_packet(keys: &SessionKeys, packet: &[u8], last_seq: u32) -> Result<(u32, Vec<u8>)> {
    if packet.len() < 4 + 16 {
        return Err(Error::Truncated);
    }
    let seq = u32::from_le_bytes(packet[0..4].try_into().unwrap());
    if seq <= last_seq {
        return Err(Error::Crypto);
    }
    let cipher = ChaCha20Poly1305::new((&keys.key).into());
    let nonce = Nonce::from_slice(&keys.nonce);
    let plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &packet[4..],
                aad: &keys.aad,
            },
        )
        .map_err(|_| Error::Crypto)?;
    if plain.len() < 4 {
        return Err(Error::Crypto);
    }
    let inner_seq = u32::from_le_bytes(plain[0..4].try_into().unwrap());
    if inner_seq != seq {
        return Err(Error::Crypto);
    }
    Ok((seq, plain[4..].to_vec()))
}

/// Synthetic PLAUD.AI container:
/// magic, version u16=1, header size u16=512, then ChaCha20 nonce at 132, RSA-wrapped content key at 256.
pub fn encrypt_container(
    public: &PublicKey,
    content_key: &[u8; 32],
    nonce: &[u8; 12],
    ogg: &[u8],
) -> Result<Vec<u8>> {
    let wrapped = public
        .pkcs1v15_encrypt(content_key)
        .map_err(|_| Error::Crypto)?;
    if wrapped.len() != 256 {
        return Err(Error::Crypto);
    }
    let mut header = vec![0u8; CONTAINER_HEADER];
    header[0..8].copy_from_slice(CONTAINER_MAGIC);
    header[8..10].copy_from_slice(&1u16.to_le_bytes());
    header[10..12].copy_from_slice(&(CONTAINER_HEADER as u16).to_le_bytes());
    header[128..132].copy_from_slice(&0u32.to_le_bytes());
    header[132..144].copy_from_slice(nonce);
    header[144..148].copy_from_slice(&0u32.to_le_bytes());
    header[256..512].copy_from_slice(&wrapped);
    let mut body = ogg.to_vec();
    apply_container_keystream(content_key, nonce, 0, 0, &mut body);
    header.extend_from_slice(&body);
    Ok(header)
}

/// Same as [`encrypt_container`], with an explicit ChaCha20 block `counter`.
pub fn encrypt_container_counter(
    public: &PublicKey,
    content_key: &[u8; 32],
    nonce: &[u8; 12],
    ogg: &[u8],
    counter: u32,
) -> Result<Vec<u8>> {
    let wrapped = public
        .pkcs1v15_encrypt(content_key)
        .map_err(|_| Error::Crypto)?;
    if wrapped.len() != 256 {
        return Err(Error::Crypto);
    }
    let mut header = vec![0u8; CONTAINER_HEADER];
    header[0..8].copy_from_slice(CONTAINER_MAGIC);
    header[8..10].copy_from_slice(&1u16.to_le_bytes());
    header[10..12].copy_from_slice(&(CONTAINER_HEADER as u16).to_le_bytes());
    header[128..132].copy_from_slice(&counter.to_le_bytes());
    header[132..144].copy_from_slice(nonce);
    header[144..148].copy_from_slice(&0u32.to_le_bytes());
    header[256..512].copy_from_slice(&wrapped);
    let mut body = ogg.to_vec();
    apply_container_keystream(content_key, nonce, counter, 0, &mut body);
    header.extend_from_slice(&body);
    Ok(header)
}

pub fn encrypt_container_frames(
    public: &PublicKey,
    content_key: &[u8; 32],
    nonce: &[u8; 12],
    frames: &[u8],
    segment_size: u32,
) -> Result<Vec<u8>> {
    let wrapped = public
        .pkcs1v15_encrypt(content_key)
        .map_err(|_| Error::Crypto)?;
    if wrapped.len() != 256 {
        return Err(Error::Crypto);
    }
    let mut header = vec![0u8; CONTAINER_HEADER];
    header[0..8].copy_from_slice(CONTAINER_MAGIC);
    header[8..10].copy_from_slice(&1u16.to_le_bytes());
    header[10..12].copy_from_slice(&(CONTAINER_HEADER as u16).to_le_bytes());
    header[132..144].copy_from_slice(nonce);
    header[144..148].copy_from_slice(&segment_size.to_le_bytes());
    header[256..512].copy_from_slice(&wrapped);
    let mut body = frames.to_vec();
    apply_container_keystream(content_key, nonce, 0, segment_size, &mut body);
    header.extend_from_slice(&body);
    Ok(header)
}

fn apply_container_keystream(
    key: &[u8; 32],
    nonce: &[u8; 12],
    counter: u32,
    segment_size: u32,
    body: &mut [u8],
) {
    if segment_size == 0 {
        let mut cipher = ChaCha20::new(key.into(), nonce.into());
        if counter != 0 {
            cipher.seek(u64::from(counter).saturating_mul(64));
        }
        cipher.apply_keystream(body);
        return;
    }
    let seg = segment_size as usize;
    for chunk in body.chunks_mut(seg) {
        let mut cipher = ChaCha20::new(key.into(), nonce.into());
        cipher.apply_keystream(chunk);
    }
}

pub fn decrypt_container(private: &PrivateKey, container: &[u8]) -> Result<Vec<u8>> {
    if container.len() < CONTAINER_HEADER {
        return Err(Error::Container);
    }
    if &container[0..8] != CONTAINER_MAGIC {
        return Err(Error::Container);
    }
    let version = u16::from_le_bytes(container[8..10].try_into().unwrap());
    let header_size = u16::from_le_bytes(container[10..12].try_into().unwrap()) as usize;
    if version != 1 || header_size != CONTAINER_HEADER {
        return Err(Error::Container);
    }
    let counter = u32::from_le_bytes(container[128..132].try_into().unwrap());
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&container[132..144]);
    let segment_size = u32::from_le_bytes(container[144..148].try_into().unwrap());
    let wrapped = &container[256..512];
    let key_plain = private
        .pkcs1v15_decrypt(wrapped)
        .map_err(|_| Error::Crypto)?;
    if key_plain.len() < 32 {
        return Err(Error::Crypto);
    }
    let mut content_key = [0u8; 32];
    content_key.copy_from_slice(&key_plain[key_plain.len() - 32..]);
    let mut body = container[CONTAINER_HEADER..].to_vec();
    apply_container_keystream(&content_key, &nonce, counter, segment_size, &mut body);
    content_key.zeroize();
    finish_container_audio(&body, segment_size)
}

fn finish_container_audio(body: &[u8], segment_size: u32) -> Result<Vec<u8>> {
    if body.starts_with(b"OggS") {
        verify_ogg_opus(body)?;
        return Ok(body.to_vec());
    }
    if segment_size > 0 && !body.is_empty() && body.len() % 80 == 0 {
        let ogg = pack_ogg_opus(body)?;
        verify_ogg_opus(&ogg)?;
        return Ok(ogg);
    }
    Err(Error::OggVerify)
}

pub fn handshake_v20(private: &PrivateKey, wrapped_session: &[u8]) -> Result<SessionKeys> {
    unwrap_session(private, wrapped_session)
}

pub fn v20_sn_sign_store_key(device_key: &str) -> String {
    format!("{device_key}:v20:sn-sign")
}

pub fn v20_private_key_store_key(device_key: &str) -> String {
    format!("{device_key}:v20:private-key")
}

pub fn parse_sn_sign(input: &[u8]) -> Result<SecretBytes> {
    if input.is_empty() {
        return Err(Error::CredentialMissing);
    }
    if let Ok(text) = std::str::from_utf8(input) {
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.is_empty() {
            return Err(Error::CredentialMissing);
        }
        if compact.len() >= 2
            && compact.len() % 2 == 0
            && compact.chars().all(|c| c.is_ascii_hexdigit())
        {
            let bytes = hex::decode(&compact).map_err(|_| Error::InvalidFrame)?;
            if bytes.is_empty() {
                return Err(Error::CredentialMissing);
            }
            return Ok(SecretBytes::new(bytes));
        }
        if let Some(bytes) = decode_base64(&compact) {
            if !bytes.is_empty() {
                return Ok(SecretBytes::new(bytes));
            }
        }
    }
    Ok(SecretBytes::new(input.to_vec()))
}

pub fn parse_private_key_pem(pem: &str) -> Result<PrivateKey> {
    let trimmed = pem.trim();
    if trimmed.is_empty() {
        return Err(Error::CredentialMissing);
    }
    if let Ok(key) = PrivateKey::from_pkcs8_pem(trimmed) {
        return Ok(key);
    }
    PrivateKey::from_pkcs1_pem(trimmed).map_err(|_| Error::Crypto)
}

pub fn public_key_pem(private: &PrivateKey) -> Result<String> {
    private
        .to_public_key()
        .to_pkcs1_pem(LineEnding::LF)
        .map_err(|_| Error::Crypto)
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|b| **b == b'=').count();
        if pad > 2 {
            return None;
        }
        let mut n = 0u32;
        for (i, b) in chunk.iter().enumerate() {
            let v = if *b == b'=' { 0 } else { val(*b)? };
            n |= u32::from(v) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

pub fn encode_chunked(cmd: u16, data: &[u8]) -> Result<Vec<Vec<u8>>> {
    if data.is_empty() {
        return Err(Error::InvalidFrame);
    }
    let total = data.len().div_ceil(CHUNK_PAYLOAD);
    if total > 255 {
        return Err(Error::InvalidFrame);
    }
    let mut out = Vec::with_capacity(total);
    for (index, chunk) in data.chunks(CHUNK_PAYLOAD).enumerate() {
        let mut pkt = Vec::with_capacity(4 + chunk.len());
        pkt.extend_from_slice(&cmd.to_le_bytes());
        pkt.push(total as u8);
        pkt.push(index as u8);
        pkt.extend_from_slice(chunk);
        out.push(pkt);
    }
    Ok(out)
}

fn chunk_cmd(bytes: &[u8]) -> Option<(u16, u8, u8, &[u8])> {
    let body = if bytes.len() >= 3 && bytes[0] == 1 {
        &bytes[1..]
    } else {
        bytes
    };
    if body.len() < 4 {
        return None;
    }
    let cmd = u16::from_le_bytes([body[0], body[1]]);
    if cmd != CMD_PRE_HANDSHAKE && cmd != CMD_PRE_HANDSHAKE_CNF && cmd != CMD_RSA_PUBLIC_KEY {
        return None;
    }
    Some((cmd, body[2], body[3], &body[4..]))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V20State {
    Disconnected,
    PreHandshaking,
    Handshaking,
    Ready,
    Transferring,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum V20Notify {
    Progress,
    PublicKeyRequested,
    SessionEstablished,
    HandshakeOk,
    Frame(Vec<u8>),
}

struct ChunkBuf {
    total: u8,
    parts: BTreeMap<u8, Vec<u8>>,
}

impl ChunkBuf {
    fn new() -> Self {
        Self {
            total: 0,
            parts: BTreeMap::new(),
        }
    }

    fn clear(&mut self) {
        self.total = 0;
        self.parts.clear();
    }

    fn push(&mut self, total: u8, index: u8, data: &[u8]) -> Result<Option<Vec<u8>>> {
        if total == 0 || index >= total {
            return Err(Error::InvalidFrame);
        }
        if self.total == 0 {
            self.total = total;
        } else if self.total != total {
            return Err(Error::InvalidFrame);
        }
        self.parts.insert(index, data.to_vec());
        if self.parts.len() == self.total as usize {
            let mut joined = Vec::new();
            for i in 0..self.total {
                let part = self.parts.get(&i).ok_or(Error::Truncated)?;
                joined.extend_from_slice(part);
            }
            self.clear();
            return Ok(Some(joined));
        }
        Ok(None)
    }
}

pub struct ProtocolV20 {
    pub state: V20State,
    pub recording_active: bool,
    pending_writes: Vec<Vec<u8>>,
    sn_sign: Option<SecretBytes>,
    private_key: Option<PrivateKey>,
    public_pem: Option<String>,
    bind_token: Option<SecretBytes>,
    session: Option<SessionKeys>,
    send_seq: u32,
    recv_seq: u32,
    session_chunks: ChunkBuf,
    cnf_chunks: ChunkBuf,
}

impl fmt::Debug for ProtocolV20 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtocolV20")
            .field("state", &self.state)
            .field("recording_active", &self.recording_active)
            .field("pending_writes", &"[redacted]")
            .field("queued", &self.pending_writes.len())
            .field("sn_sign", &"[redacted]")
            .field("private_key", &"[redacted]")
            .field("bind_token", &"[redacted]")
            .field("session", &self.session.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

impl Default for ProtocolV20 {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtocolV20 {
    pub fn new() -> Self {
        Self {
            state: V20State::Disconnected,
            recording_active: false,
            pending_writes: Vec::new(),
            sn_sign: None,
            private_key: None,
            public_pem: None,
            bind_token: None,
            session: None,
            send_seq: SEND_SEQ_START,
            recv_seq: 0,
            session_chunks: ChunkBuf::new(),
            cnf_chunks: ChunkBuf::new(),
        }
    }

    pub fn writes(&self) -> &[Vec<u8>] {
        &self.pending_writes
    }

    pub fn take_writes(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.pending_writes)
    }

    pub fn poll_write(&mut self) -> Option<Vec<u8>> {
        if self.pending_writes.is_empty() {
            None
        } else {
            Some(self.pending_writes.remove(0))
        }
    }

    pub fn on_connected(&mut self) -> Result<()> {
        if self.state != V20State::Disconnected {
            return Err(Error::State("already connected"));
        }
        self.state = V20State::PreHandshaking;
        Ok(())
    }

    pub fn load_credentials<S: CredentialStore>(
        &mut self,
        store: &S,
        device_key: &str,
    ) -> Result<()> {
        let sn = store
            .get(&v20_sn_sign_store_key(device_key))?
            .ok_or(Error::CredentialMissing)?;
        let pem = store
            .get(&v20_private_key_store_key(device_key))?
            .ok_or(Error::CredentialMissing)?;
        let token = store.get(device_key)?.ok_or(Error::CredentialMissing)?;
        self.set_credentials(sn, pem, token)
    }

    pub fn set_credentials(
        &mut self,
        sn_sign: SecretBytes,
        private_pem: SecretBytes,
        bind_token: SecretBytes,
    ) -> Result<()> {
        let pem = std::str::from_utf8(private_pem.expose()).map_err(|_| Error::Crypto)?;
        let private = parse_private_key_pem(pem)?;
        let public_pem = public_key_pem(&private)?;
        self.sn_sign = Some(parse_sn_sign(sn_sign.expose())?);
        self.private_key = Some(private);
        self.public_pem = Some(public_pem);
        self.bind_token = Some(bind_token);
        Ok(())
    }

    pub fn start_pre_handshake(&mut self) -> Result<()> {
        if self.state != V20State::PreHandshaking {
            return Err(Error::State("pre-handshake requires PreHandshaking"));
        }
        let sn = self.sn_sign.as_ref().ok_or(Error::CredentialMissing)?;
        self.pending_writes
            .extend(encode_chunked(CMD_PRE_HANDSHAKE, sn.expose())?);
        Ok(())
    }

    pub fn handle_notify(&mut self, bytes: &[u8]) -> Result<V20Notify> {
        match self.state {
            V20State::Disconnected => Err(Error::State("notify requires a connection")),
            V20State::PreHandshaking => self.handle_pre_handshake(bytes),
            V20State::Handshaking | V20State::Ready | V20State::Transferring => {
                self.handle_encrypted(bytes)
            }
        }
    }

    fn handle_pre_handshake(&mut self, bytes: &[u8]) -> Result<V20Notify> {
        let (cmd, total, index, data) = chunk_cmd(bytes).ok_or(Error::InvalidFrame)?;
        match cmd {
            CMD_PRE_HANDSHAKE_CNF => {
                if self.cnf_chunks.push(total, index, data)?.is_none() {
                    return Ok(V20Notify::Progress);
                }
                let pem = self.public_pem.as_ref().ok_or(Error::CredentialMissing)?;
                self.pending_writes
                    .extend(encode_chunked(CMD_RSA_PUBLIC_KEY, pem.as_bytes())?);
                Ok(V20Notify::PublicKeyRequested)
            }
            CMD_RSA_PUBLIC_KEY => {
                if let Some(wrapped) = self.session_chunks.push(total, index, data)? {
                    let private = self.private_key.as_ref().ok_or(Error::CredentialMissing)?;
                    let keys = unwrap_session_secret(private, &wrapped)?;
                    self.session = Some(keys);
                    self.send_seq = SEND_SEQ_START;
                    self.recv_seq = 0;
                    self.queue_handshake()?;
                    self.state = V20State::Handshaking;
                    return Ok(V20Notify::SessionEstablished);
                }
                Ok(V20Notify::Progress)
            }
            _ => Err(Error::InvalidFrame),
        }
    }

    fn queue_handshake(&mut self) -> Result<()> {
        let token = self.bind_token.as_ref().ok_or(Error::CredentialMissing)?;
        let token_bytes = token_from_secret(token)?;
        self.queue_encrypted(&Command::Handshake { token: token_bytes }.encode())
    }

    fn handle_encrypted(&mut self, bytes: &[u8]) -> Result<V20Notify> {
        let keys = self.session.as_ref().ok_or(Error::Crypto)?;
        let (seq, plain) = open_packet(keys, bytes, self.recv_seq)?;
        self.recv_seq = seq;
        if self.state == V20State::Handshaking {
            if let Ok(rsp) = decode_handshake_response(&plain) {
                if rsp.status != 0 {
                    return Err(Error::State("handshake rejected"));
                }
                self.state = V20State::Ready;
                return Ok(V20Notify::HandshakeOk);
            }
        }
        Ok(V20Notify::Frame(plain))
    }

    fn queue_encrypted(&mut self, plaintext: &[u8]) -> Result<()> {
        let keys = self.session.as_ref().ok_or(Error::Crypto)?;
        let seq = self.send_seq;
        self.send_seq = self.send_seq.saturating_add(1);
        self.pending_writes.push(seal_packet(keys, seq, plaintext)?);
        Ok(())
    }

    pub fn request_status(&mut self) -> Result<()> {
        self.require_ready()?;
        self.queue_encrypted(&Command::Status.encode())
    }

    pub fn request_list(&mut self) -> Result<()> {
        self.require_ready()?;
        self.queue_encrypted(
            &Command::List {
                session_id: 0,
                timestamp: 0,
                retry: false,
            }
            .encode(),
        )
    }

    pub fn start_pull(
        &mut self,
        session_id: u32,
        last_position: u32,
        file_size: u32,
    ) -> Result<()> {
        self.require_ready()?;
        self.queue_encrypted(
            &Command::Pull {
                session_id,
                last_position,
                file_size,
            }
            .encode(),
        )?;
        self.state = V20State::Transferring;
        Ok(())
    }

    /// CMD 29 stops a transfer. It is never a delete.
    pub fn stop_transfer(&mut self) -> Result<()> {
        if self.state != V20State::Transferring {
            return Err(Error::State("stop requires Transferring"));
        }
        self.queue_encrypted(&Command::Stop.encode())?;
        self.state = V20State::Ready;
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
        self.require_ready()?;
        self.queue_encrypted(&Command::Delete { session_id }.encode())
    }

    pub fn decrypt_pulled(&self, container: &[u8]) -> Result<Vec<u8>> {
        let private = self.private_key.as_ref().ok_or(Error::CredentialMissing)?;
        decrypt_container(private, container)
    }

    pub fn disconnect(&mut self) {
        self.state = V20State::Disconnected;
        self.pending_writes.clear();
        self.session = None;
        self.send_seq = SEND_SEQ_START;
        self.recv_seq = 0;
        self.session_chunks.clear();
        self.cnf_chunks.clear();
        self.recording_active = false;
    }

    pub fn on_disconnected(&mut self) {
        self.disconnect();
    }

    fn require_ready(&self) -> Result<()> {
        match self.state {
            V20State::Ready | V20State::Transferring => Ok(()),
            _ => Err(Error::State("handshake required")),
        }
    }
}
