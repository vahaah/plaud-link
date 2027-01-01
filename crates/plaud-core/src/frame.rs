use crate::error::{Error, Result};
use std::fmt;

pub const TYPE_COMMAND: u8 = 1;
pub const TYPE_DATA: u8 = 2;

#[derive(Clone, PartialEq, Eq)]
pub struct Frame {
    pub packet_type: u8,
    pub command: u16,
    pub payload: Vec<u8>,
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("packet_type", &self.packet_type)
            .field("command", &self.command)
            .field("payload", &"[redacted]")
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

pub fn encode_command(command: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + payload.len());
    out.push(TYPE_COMMAND);
    out.extend_from_slice(&command.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn decode_frame(bytes: &[u8]) -> Result<Frame> {
    if bytes.len() < 3 {
        return Err(Error::Truncated);
    }
    let packet_type = bytes[0];
    if packet_type != TYPE_COMMAND && packet_type != TYPE_DATA {
        return Err(Error::InvalidFrame);
    }
    let command = u16::from_le_bytes([bytes[1], bytes[2]]);
    Ok(Frame {
        packet_type,
        command,
        payload: bytes[3..].to_vec(),
    })
}

/// Type-2 data packet at portVersion >= 7:
/// `[0x02][session u32][offset u32][len u8][data]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPacket {
    pub session_id: u32,
    pub offset: u32,
    pub data: Vec<u8>,
}

pub fn decode_data_packet(bytes: &[u8]) -> Result<DataPacket> {
    if bytes.len() < 10 {
        return Err(Error::Truncated);
    }
    if bytes[0] != TYPE_DATA {
        return Err(Error::InvalidFrame);
    }
    let session_id = u32::from_le_bytes(bytes[1..5].try_into().unwrap());
    let offset = u32::from_le_bytes(bytes[5..9].try_into().unwrap());
    let len = bytes[9] as usize;
    if bytes.len() < 10 + len {
        return Err(Error::Truncated);
    }
    Ok(DataPacket {
        session_id,
        offset,
        data: bytes[10..10 + len].to_vec(),
    })
}

pub fn encode_data_packet(packet: &DataPacket) -> Result<Vec<u8>> {
    if packet.data.len() > 255 {
        return Err(Error::InvalidFrame);
    }
    let mut out = Vec::with_capacity(10 + packet.data.len());
    out.push(TYPE_DATA);
    out.extend_from_slice(&packet.session_id.to_le_bytes());
    out.extend_from_slice(&packet.offset.to_le_bytes());
    out.push(packet.data.len() as u8);
    out.extend_from_slice(&packet.data);
    Ok(out)
}

pub const DATA_EOF_OFFSET: u32 = 0xFFFF_FFFF;
