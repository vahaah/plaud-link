use crate::error::{Error, Result};
use std::fmt;

/// Nordic Semiconductor BLE manufacturer company identifier observed on live NB-100 advertisements.
pub const NORDIC_MANUFACTURER_ID: u16 = 0x0059;

/// BLE manufacturer company identifier used by earlier NB-100 advertisement fixtures.
pub const MANUFACTURER_ID: u16 = 0x005D;

/// Manufacturer ids accepted by [`parse_advertisement`].
pub const MANUFACTURER_IDS: [u16; 2] = [NORDIC_MANUFACTURER_ID, MANUFACTURER_ID];

/// Returns true when `id` is a Plaud NB-100 advertisement manufacturer id.
pub fn is_plaud_manufacturer_id(id: u16) -> bool {
    MANUFACTURER_IDS.contains(&id)
}

/// Parsed advertisement. Serial is retained for pairing keys and is never printed by the CLI scan path.
#[derive(Clone, PartialEq, Eq)]
pub struct Advertisement {
    pub model: u16,
    pub serial: [u8; 8],
    pub port_version: u16,
    pub bound: bool,
}

impl fmt::Debug for Advertisement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Advertisement")
            .field("model", &self.model)
            .field("serial", &"[redacted]")
            .field("port_version", &self.port_version)
            .field("bound", &self.bound)
            .finish()
    }
}

/// Manufacturer payload layout (synthetic fixtures follow this map):
/// `[0]=ver [1..3]=model LE [3..9]=reserved [9..17]=serial [17]=bound [18..20]=portVersion LE`
pub fn parse_advertisement(manufacturer_id: u16, data: &[u8]) -> Result<Advertisement> {
    if !is_plaud_manufacturer_id(manufacturer_id) {
        return Err(Error::AdvertisementId);
    }
    if data.len() < 20 {
        return Err(Error::InvalidAdvertisement);
    }
    let model = u16::from_le_bytes([data[1], data[2]]);
    let mut serial = [0u8; 8];
    serial.copy_from_slice(&data[9..17]);
    let bound = data[17] != 0;
    let port_version = u16::from_le_bytes([data[18], data[19]]);
    Ok(Advertisement {
        model,
        serial,
        port_version,
        bound,
    })
}

pub fn model_label(model: u16) -> &'static str {
    match model {
        888 => "NB-100",
        881 => "Note Pro",
        882 => "NotePin S",
        880 => "NotePin",
        _ => "unknown",
    }
}

pub fn encode_advertisement(ad: &Advertisement) -> Vec<u8> {
    let mut out = vec![0u8; 27];
    out[1..3].copy_from_slice(&ad.model.to_le_bytes());
    out[9..17].copy_from_slice(&ad.serial);
    out[17] = u8::from(ad.bound);
    out[18..20].copy_from_slice(&ad.port_version.to_le_bytes());
    out
}
