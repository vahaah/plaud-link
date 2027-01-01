use crate::error::{Error, Result};
use std::collections::HashMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Bind material held only in an injected store. Never written to logs or output files.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([redacted])")
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for SecretBytes {}

pub trait CredentialStore {
    fn get(&self, device_key: &str) -> Result<Option<SecretBytes>>;
    fn put(&mut self, device_key: &str, secret: SecretBytes) -> Result<()>;
}

#[derive(Default)]
pub struct MemoryCredentialStore {
    inner: HashMap<String, SecretBytes>,
}

impl fmt::Debug for MemoryCredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryCredentialStore")
            .field("entries", &self.inner.len())
            .field("secrets", &"[redacted]")
            .finish()
    }
}

impl MemoryCredentialStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn get(&self, device_key: &str) -> Result<Option<SecretBytes>> {
        Ok(self.inner.get(device_key).cloned())
    }

    fn put(&mut self, device_key: &str, secret: SecretBytes) -> Result<()> {
        if secret.expose().is_empty() {
            return Err(Error::CredentialMissing);
        }
        self.inner.insert(device_key.to_string(), secret);
        Ok(())
    }
}

/// Scan haystacks (logs, files) for a secret. Used by invariant I1.4 tests.
pub fn contains_secret(haystack: &[u8], secret: &SecretBytes) -> bool {
    let needle = secret.expose();
    if needle.is_empty() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
