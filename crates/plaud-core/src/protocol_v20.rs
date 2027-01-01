use crate::error::{Error, Result};
use crate::ogg::verify_ogg_opus;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rsa::{PrivateKey, PublicKey};
use std::fmt;

pub const CONTAINER_MAGIC: &[u8; 8] = b"PLAUD.AI";
pub const CONTAINER_HEADER: usize = 512;

#[derive(Clone, PartialEq, Eq)]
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

pub fn unwrap_session(private: &PrivateKey, wrapped: &[u8]) -> Result<SessionKeys> {
    let plain = private
        .pkcs1v15_decrypt(wrapped)
        .map_err(|_| Error::Crypto)?;
    SessionKeys::from_bytes(&plain)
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
    let mut cipher = ChaCha20::new(content_key.into(), nonce.into());
    cipher.apply_keystream(&mut body);
    header.extend_from_slice(&body);
    Ok(header)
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
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&container[132..144]);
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
    let mut cipher = ChaCha20::new((&content_key).into(), (&nonce).into());
    cipher.apply_keystream(&mut body);
    verify_ogg_opus(&body)?;
    Ok(body)
}

pub fn handshake_v20(private: &PrivateKey, wrapped_session: &[u8]) -> Result<SessionKeys> {
    unwrap_session(private, wrapped_session)
}
