//! Sans-I/O interoperability core for Plaud voice recorders.
//!
//! This crate performs no BLE, filesystem, or OS credential I/O.

pub mod advertisement;
pub mod command;
pub mod credentials;
pub mod error;
pub mod frame;
pub mod ogg;
pub mod protocol;
pub mod protocol_v10;
pub mod protocol_v20;
pub mod settings;
pub mod transfer;

pub use advertisement::{
    is_plaud_manufacturer_id, parse_advertisement, Advertisement, MANUFACTURER_ID,
    MANUFACTURER_IDS, NORDIC_MANUFACTURER_ID,
};
pub use command::{decode_sync_start_status, sync_start_refused, Command};
pub use credentials::{contains_secret, CredentialStore, MemoryCredentialStore, SecretBytes};
pub use error::{Error, Result};
pub use ogg::{pack_ogg_opus, verify_ogg_opus};
pub use protocol::{select_protocol, ProtocolKind};
pub use protocol_v10::{ProtocolV10, State};
pub use protocol_v20::{
    decrypt_container, handshake_v20, parse_private_key_pem, parse_sn_sign, unwrap_session,
    unwrap_session_secret, v20_private_key_store_key, v20_sn_sign_store_key, ProtocolV20,
    V20Notify, V20State,
};
pub use transfer::{IngestOutcome, TransferBuffer};
