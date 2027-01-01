use crate::error::{Error, Result};
use crate::frame::{decode_data_packet, DataPacket, DATA_EOF_OFFSET};
use crate::ogg::pack_ogg_opus;

#[derive(Clone, Debug, Default)]
pub struct TransferBuffer {
    pub session_id: u32,
    pub expected_size: u32,
    pub bytes: Vec<u8>,
}

impl TransferBuffer {
    pub fn new(session_id: u32, expected_size: u32, resume_from: Vec<u8>) -> Result<Self> {
        if resume_from.len() as u32 > expected_size {
            return Err(Error::OffsetMismatch);
        }
        Ok(Self {
            session_id,
            expected_size,
            bytes: resume_from,
        })
    }

    pub fn last_position(&self) -> u32 {
        self.bytes.len() as u32
    }

    pub fn ingest(&mut self, packet_bytes: &[u8]) -> Result<bool> {
        let packet = decode_data_packet(packet_bytes)?;
        self.ingest_packet(&packet)
    }

    pub fn ingest_packet(&mut self, packet: &DataPacket) -> Result<bool> {
        if packet.session_id != self.session_id {
            return Err(Error::OffsetMismatch);
        }
        if packet.offset == DATA_EOF_OFFSET {
            return Ok(true);
        }
        if packet.offset != self.last_position() {
            return Err(Error::OffsetMismatch);
        }
        if self.last_position() + packet.data.len() as u32 > self.expected_size {
            return Err(Error::OffsetMismatch);
        }
        self.bytes.extend_from_slice(&packet.data);
        Ok(self.last_position() == self.expected_size)
    }

    pub fn finish_ogg(&self) -> Result<Vec<u8>> {
        if self.last_position() != self.expected_size {
            return Err(Error::OffsetMismatch);
        }
        pack_ogg_opus(&self.bytes)
    }
}

/// Resume an interrupted transfer: keep `partial`, then append remaining packets.
pub fn resume_transfer(
    session_id: u32,
    expected_size: u32,
    partial: Vec<u8>,
    packets: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let mut buf = TransferBuffer::new(session_id, expected_size, partial)?;
    for p in packets {
        let done = buf.ingest(p)?;
        if done {
            break;
        }
    }
    buf.finish_ogg()
}
