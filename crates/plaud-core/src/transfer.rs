use crate::error::{Error, Result};
use crate::frame::{decode_data_packet, DataPacket, DATA_EOF_OFFSET};
use crate::ogg::pack_ogg_opus;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestOutcome {
    /// Bytes were appended. `done` is true when `last_position == expected_size`.
    Appended { done: bool },
    /// Retransmit of an already-received offset. Buffer is unchanged.
    Duplicate,
    /// Data packet for a different session. Ignored.
    IgnoredSession,
    /// Packet starts past the current position. Caller should stop and resume.
    Gap { expected: u32, got: u32 },
}

#[derive(Clone, Debug, Default)]
pub struct TransferBuffer {
    pub session_id: u32,
    pub expected_size: u32,
    pub bytes: Vec<u8>,
}

impl TransferBuffer {
    pub fn new(session_id: u32, expected_size: u32, resume_from: Vec<u8>) -> Result<Self> {
        if resume_from.len() as u32 > expected_size {
            return Err(Error::OffsetMismatch {
                expected_offset: expected_size,
                got_offset: resume_from.len() as u32,
                data_len: 0,
                expected_size,
            });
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
        match self.ingest_outcome(packet_bytes)? {
            IngestOutcome::Appended { done } => Ok(done),
            IngestOutcome::Duplicate | IngestOutcome::IgnoredSession => Ok(false),
            IngestOutcome::Gap { expected, got } => Err(Error::TransferGap { expected, got }),
        }
    }

    pub fn ingest_outcome(&mut self, packet_bytes: &[u8]) -> Result<IngestOutcome> {
        let packet = decode_data_packet(packet_bytes)?;
        self.ingest_packet(&packet)
    }

    pub fn ingest_packet(&mut self, packet: &DataPacket) -> Result<IngestOutcome> {
        if packet.session_id != self.session_id {
            return Ok(IngestOutcome::IgnoredSession);
        }
        if packet.offset == DATA_EOF_OFFSET {
            return Ok(IngestOutcome::Appended {
                done: self.last_position() == self.expected_size,
            });
        }
        let pos = self.last_position();
        if packet.offset < pos {
            return Ok(IngestOutcome::Duplicate);
        }
        if packet.offset > pos {
            return Ok(IngestOutcome::Gap {
                expected: pos,
                got: packet.offset,
            });
        }
        let data_len = packet.data.len() as u32;
        if pos + data_len > self.expected_size {
            return Err(Error::OffsetMismatch {
                expected_offset: pos,
                got_offset: packet.offset,
                data_len,
                expected_size: self.expected_size,
            });
        }
        self.bytes.extend_from_slice(&packet.data);
        Ok(IngestOutcome::Appended {
            done: self.last_position() == self.expected_size,
        })
    }

    pub fn finish_ogg(&self) -> Result<Vec<u8>> {
        if self.last_position() != self.expected_size {
            return Err(Error::OffsetMismatch {
                expected_offset: self.expected_size,
                got_offset: self.last_position(),
                data_len: 0,
                expected_size: self.expected_size,
            });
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
