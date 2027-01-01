use crate::error::{Error, Result};
use crate::frame::{decode_frame, encode_command, Frame, TYPE_COMMAND};
use std::fmt;

pub const CMD_HANDSHAKE: u16 = 1;
pub const CMD_STATUS: u16 = 3;
pub const CMD_DEPAIR: u16 = 5;
pub const CMD_STORAGE: u16 = 6;
pub const CMD_SETTINGS: u16 = 8;
pub const CMD_LIST: u16 = 26;
pub const CMD_PULL: u16 = 28;
pub const CMD_STOP: u16 = 29;
pub const CMD_DELETE: u16 = 30;
/// CMD 28 start/resume a file sync.
pub const CMD_SYNC_FILE_START: u16 = CMD_PULL;
/// CMD 29 stop a file sync. Never a delete.
pub const CMD_SYNC_FILE_STOP: u16 = CMD_STOP;
/// Device reply after CMD 29. Same numeric id as delete; pull never sends this.
pub const CMD_SYNC_FILE_STOP_RSP: u16 = 30;
pub const CMD_PRE_HANDSHAKE: u16 = 65040;
pub const CMD_PRE_HANDSHAKE_CNF: u16 = 65041;
pub const CMD_RSA_PUBLIC_KEY: u16 = 65042;

#[derive(Clone, PartialEq, Eq)]
pub enum Command {
    Handshake {
        token: [u8; 32],
    },
    Status,
    Depair {
        clear_storage: bool,
    },
    Storage,
    SettingsRead {
        setting: u16,
    },
    SettingsWrite {
        setting: u16,
        value: u32,
    },
    List {
        session_id: u64,
        timestamp: u64,
        retry: bool,
    },
    Pull {
        session_id: u32,
        last_position: u32,
        file_size: u32,
    },
    Stop,
    Delete {
        session_id: u32,
    },
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Command::Handshake { .. } => f.write_str("Handshake { token: [redacted] }"),
            Command::Status => f.write_str("Status"),
            Command::Depair { clear_storage } => f
                .debug_struct("Depair")
                .field("clear_storage", clear_storage)
                .finish(),
            Command::Storage => f.write_str("Storage"),
            Command::SettingsRead { setting } => f
                .debug_struct("SettingsRead")
                .field("setting", setting)
                .finish(),
            Command::SettingsWrite { setting, value } => f
                .debug_struct("SettingsWrite")
                .field("setting", setting)
                .field("value", value)
                .finish(),
            Command::List {
                session_id,
                timestamp,
                retry,
            } => f
                .debug_struct("List")
                .field("session_id", session_id)
                .field("timestamp", timestamp)
                .field("retry", retry)
                .finish(),
            Command::Pull {
                session_id,
                last_position,
                file_size,
            } => f
                .debug_struct("Pull")
                .field("session_id", session_id)
                .field("last_position", last_position)
                .field("file_size", file_size)
                .finish(),
            Command::Stop => f.write_str("Stop"),
            Command::Delete { session_id } => f
                .debug_struct("Delete")
                .field("session_id", session_id)
                .finish(),
        }
    }
}

impl Command {
    pub fn id(&self) -> u16 {
        match self {
            Command::Handshake { .. } => CMD_HANDSHAKE,
            Command::Status => CMD_STATUS,
            Command::Depair { .. } => CMD_DEPAIR,
            Command::Storage => CMD_STORAGE,
            Command::SettingsRead { .. } | Command::SettingsWrite { .. } => CMD_SETTINGS,
            Command::List { .. } => CMD_LIST,
            Command::Pull { .. } => CMD_PULL,
            Command::Stop => CMD_STOP,
            Command::Delete { .. } => CMD_DELETE,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Command::Handshake { token } => {
                let mut payload = Vec::with_capacity(35);
                payload.push(0x02);
                payload.push(0x00);
                payload.push(0x00);
                payload.extend_from_slice(token);
                encode_command(CMD_HANDSHAKE, &payload)
            }
            Command::Status => encode_command(CMD_STATUS, &[]),
            Command::Depair { clear_storage } => {
                encode_command(CMD_DEPAIR, &[u8::from(*clear_storage)])
            }
            Command::Storage => encode_command(CMD_STORAGE, &[]),
            Command::SettingsRead { setting } => {
                let mut payload = vec![1u8];
                payload.extend_from_slice(&setting.to_le_bytes());
                encode_command(CMD_SETTINGS, &payload)
            }
            Command::SettingsWrite { setting, value } => {
                let mut payload = vec![2u8];
                payload.extend_from_slice(&setting.to_le_bytes());
                payload.extend_from_slice(&value.to_le_bytes());
                encode_command(CMD_SETTINGS, &payload)
            }
            Command::List {
                session_id,
                timestamp,
                retry,
            } => {
                let mut payload = Vec::with_capacity(17);
                payload.extend_from_slice(&session_id.to_le_bytes());
                payload.extend_from_slice(&timestamp.to_le_bytes());
                payload.push(u8::from(*retry));
                encode_command(CMD_LIST, &payload)
            }
            Command::Pull {
                session_id,
                last_position,
                file_size,
            } => {
                let mut payload = Vec::with_capacity(12);
                payload.extend_from_slice(&session_id.to_le_bytes());
                payload.extend_from_slice(&last_position.to_le_bytes());
                payload.extend_from_slice(&file_size.to_le_bytes());
                encode_command(CMD_PULL, &payload)
            }
            Command::Stop => encode_command(CMD_STOP, &[]),
            Command::Delete { session_id } => encode_command(CMD_DELETE, &session_id.to_le_bytes()),
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let frame = decode_frame(bytes)?;
        if frame.packet_type != TYPE_COMMAND {
            return Err(Error::InvalidFrame);
        }
        Self::from_frame(&frame)
    }

    fn from_frame(frame: &Frame) -> Result<Self> {
        match frame.command {
            CMD_HANDSHAKE => {
                if frame.payload.len() < 35 {
                    return Err(Error::Truncated);
                }
                let mut token = [0u8; 32];
                token.copy_from_slice(&frame.payload[3..35]);
                Ok(Command::Handshake { token })
            }
            CMD_STATUS => Ok(Command::Status),
            CMD_DEPAIR => {
                if frame.payload.is_empty() {
                    return Err(Error::Truncated);
                }
                Ok(Command::Depair {
                    clear_storage: frame.payload[0] != 0,
                })
            }
            CMD_STORAGE => Ok(Command::Storage),
            CMD_SETTINGS => {
                if frame.payload.len() < 3 {
                    return Err(Error::Truncated);
                }
                let setting = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                match frame.payload[0] {
                    1 => Ok(Command::SettingsRead { setting }),
                    2 => {
                        if frame.payload.len() < 7 {
                            return Err(Error::Truncated);
                        }
                        let value = u32::from_le_bytes(frame.payload[3..7].try_into().unwrap());
                        Ok(Command::SettingsWrite { setting, value })
                    }
                    _ => Err(Error::InvalidFrame),
                }
            }
            CMD_LIST => {
                if frame.payload.len() < 17 {
                    return Err(Error::Truncated);
                }
                Ok(Command::List {
                    session_id: u64::from_le_bytes(frame.payload[0..8].try_into().unwrap()),
                    timestamp: u64::from_le_bytes(frame.payload[8..16].try_into().unwrap()),
                    retry: frame.payload[16] != 0,
                })
            }
            CMD_PULL => {
                if frame.payload.len() < 12 {
                    return Err(Error::Truncated);
                }
                Ok(Command::Pull {
                    session_id: u32::from_le_bytes(frame.payload[0..4].try_into().unwrap()),
                    last_position: u32::from_le_bytes(frame.payload[4..8].try_into().unwrap()),
                    file_size: u32::from_le_bytes(frame.payload[8..12].try_into().unwrap()),
                })
            }
            CMD_STOP => Ok(Command::Stop),
            CMD_DELETE => {
                if frame.payload.len() < 4 {
                    return Err(Error::Truncated);
                }
                Ok(Command::Delete {
                    session_id: u32::from_le_bytes(frame.payload[0..4].try_into().unwrap()),
                })
            }
            other => Err(Error::UnknownCommand(other)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeResponse {
    pub status: u8,
    pub protocol_version: u16,
}

pub fn decode_handshake_response(bytes: &[u8]) -> Result<HandshakeResponse> {
    let frame = decode_frame(bytes)?;
    if frame.command != CMD_HANDSHAKE || frame.payload.is_empty() {
        return Err(Error::InvalidFrame);
    }
    let protocol_version = if frame.payload.len() >= 3 {
        u16::from_le_bytes([frame.payload[1], frame.payload[2]])
    } else {
        0
    };
    Ok(HandshakeResponse {
        status: frame.payload[0],
        protocol_version,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusResponse {
    pub state: u32,
    pub recording: bool,
    pub session_id: u32,
}

pub fn decode_status_response(bytes: &[u8]) -> Result<StatusResponse> {
    let frame = decode_frame(bytes)?;
    if frame.command != CMD_STATUS || frame.payload.len() < 12 {
        return Err(Error::Truncated);
    }
    let state = u32::from_le_bytes(frame.payload[0..4].try_into().unwrap());
    let session_id = u32::from_le_bytes(frame.payload[8..12].try_into().unwrap());
    Ok(StatusResponse {
        state,
        recording: session_id != 0,
        session_id,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordingEntry {
    pub session_id: u32,
    pub file_size: u32,
}

pub fn decode_list_response(bytes: &[u8]) -> Result<Vec<RecordingEntry>> {
    let frame = decode_frame(bytes)?;
    if frame.command != CMD_LIST || frame.payload.len() < 2 {
        return Err(Error::Truncated);
    }
    let count = u16::from_le_bytes([frame.payload[0], frame.payload[1]]) as usize;
    let mut entries = Vec::with_capacity(count);
    let mut off = 2;
    for _ in 0..count {
        if frame.payload.len() < off + 8 {
            return Err(Error::Truncated);
        }
        entries.push(RecordingEntry {
            session_id: u32::from_le_bytes(frame.payload[off..off + 4].try_into().unwrap()),
            file_size: u32::from_le_bytes(frame.payload[off + 4..off + 8].try_into().unwrap()),
        });
        off += 8;
    }
    Ok(entries)
}

/// ProtocolV20 list replies echo a timestamp, then `total`, `index`, and 10-byte entries.
pub fn decode_list_response_v20(bytes: &[u8]) -> Result<Vec<RecordingEntry>> {
    let frame = decode_frame(bytes)?;
    if frame.command != CMD_LIST {
        return Err(Error::InvalidFrame);
    }
    if frame.payload.len() >= 8 {
        let count = u16::from_le_bytes([frame.payload[4], frame.payload[5]]) as usize;
        let rest = frame.payload.len() - 8;
        let entry_size = if count == 0 {
            0
        } else if rest == count * 10 {
            10
        } else if rest == count * 8 {
            8
        } else {
            0
        };
        let empty_v20 = count == 0 && frame.payload.len() == 8;
        if empty_v20 || entry_size != 0 {
            let mut entries = Vec::with_capacity(count);
            let mut off = 8;
            for _ in 0..count {
                entries.push(RecordingEntry {
                    session_id: u32::from_le_bytes(frame.payload[off..off + 4].try_into().unwrap()),
                    file_size: u32::from_le_bytes(
                        frame.payload[off + 4..off + 8].try_into().unwrap(),
                    ),
                });
                off += entry_size;
            }
            return Ok(entries);
        }
    }
    decode_list_response(bytes)
}

pub fn encode_list_response_v20(entries: &[RecordingEntry]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    for e in entries {
        payload.extend_from_slice(&e.session_id.to_le_bytes());
        payload.extend_from_slice(&e.file_size.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
    }
    encode_command(CMD_LIST, &payload)
}

pub fn encode_list_response(entries: &[RecordingEntry]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for e in entries {
        payload.extend_from_slice(&e.session_id.to_le_bytes());
        payload.extend_from_slice(&e.file_size.to_le_bytes());
    }
    encode_command(CMD_LIST, &payload)
}

/// Status byte of a CMD 28 reply: `payload.get(4)` / frame index 7.
pub fn decode_sync_start_status(bytes: &[u8]) -> Result<u8> {
    let frame = decode_frame(bytes)?;
    if frame.command != CMD_SYNC_FILE_START {
        return Err(Error::InvalidFrame);
    }
    frame
        .payload
        .get(4)
        .copied()
        .or_else(|| bytes.get(7).copied())
        .ok_or(Error::Truncated)
}

pub fn sync_start_refused(bytes: &[u8]) -> Result<()> {
    let status = decode_sync_start_status(bytes)?;
    if status > 0 {
        return Err(Error::SyncRefused(status));
    }
    Ok(())
}
