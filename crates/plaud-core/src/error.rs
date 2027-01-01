use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Error {
    #[error("truncated input")]
    Truncated,
    #[error("invalid frame")]
    InvalidFrame,
    #[error("unknown command {0}")]
    UnknownCommand(u16),
    #[error("advertisement manufacturer id mismatch")]
    AdvertisementId,
    #[error("invalid advertisement")]
    InvalidAdvertisement,
    #[error("protocol state error: {0}")]
    State(&'static str),
    #[error("confirmation required")]
    ConfirmationRequired,
    #[error("delete refused")]
    DeleteRefused,
    #[error("transfer offset mismatch: expected_offset={expected_offset} got_offset={got_offset} data_len={data_len} expected_size={expected_size}")]
    OffsetMismatch {
        expected_offset: u32,
        got_offset: u32,
        data_len: u32,
        expected_size: u32,
    },
    #[error("transfer gap: expected_offset={expected} got_offset={got}")]
    TransferGap { expected: u32, got: u32 },
    #[error("device refused sync, status={0}")]
    SyncRefused(u8),
    #[error("ogg verification failed")]
    OggVerify,
    #[error("opus frame length must be 80 bytes")]
    OpusFrame,
    #[error("credential missing")]
    CredentialMissing,
    #[error("crypto failure")]
    Crypto,
    #[error("unsupported protocol version {0}")]
    UnsupportedProtocol(u16),
    #[error("container rejected")]
    Container,
}

pub type Result<T> = core::result::Result<T, Error>;
