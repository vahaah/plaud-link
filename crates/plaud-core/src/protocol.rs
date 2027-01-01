use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolKind {
    V10,
    V20,
}

pub fn select_protocol(port_version: u16) -> Result<ProtocolKind> {
    if port_version == 10 || (port_version > 0 && port_version < 20) {
        Ok(ProtocolKind::V10)
    } else if (20..30).contains(&port_version) {
        Ok(ProtocolKind::V20)
    } else {
        Err(Error::UnsupportedProtocol(port_version))
    }
}
