use crate::error::{Error, Result};

pub const OPUS_FRAME_BYTES: usize = 80;
pub const GRANULE_PER_FRAME: u64 = 960;
const STREAM_SERIAL: u32 = 0x504C_4E4B; // 'PLNK'

fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = (i as u32) << 24;
        let mut j = 0;
        while j < 8 {
            if r & 0x8000_0000 != 0 {
                r = (r << 1) ^ 0x04c1_1db7;
            } else {
                r <<= 1;
            }
            j += 1;
        }
        table[i] = r;
        i += 1;
    }
    table
}

pub fn ogg_crc(data: &[u8]) -> u32 {
    let table = crc_table();
    let mut crc = 0u32;
    for &b in data {
        crc = (crc << 8) ^ table[(((crc >> 24) as u8) ^ b) as usize];
    }
    crc
}

fn write_page(header_type: u8, granule: u64, sequence: u32, packets: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut segments = Vec::new();
    for packet in packets {
        body.extend_from_slice(packet);
        let mut remaining = packet.len();
        while remaining >= 255 {
            segments.push(255);
            remaining -= 255;
        }
        segments.push(remaining as u8);
    }
    let mut page = Vec::new();
    page.extend_from_slice(b"OggS");
    page.push(0);
    page.push(header_type);
    page.extend_from_slice(&granule.to_le_bytes());
    page.extend_from_slice(&STREAM_SERIAL.to_le_bytes());
    page.extend_from_slice(&sequence.to_le_bytes());
    page.extend_from_slice(&0u32.to_le_bytes());
    page.push(segments.len() as u8);
    page.extend_from_slice(&segments);
    page.extend_from_slice(&body);
    let crc = ogg_crc(&page);
    page[22..26].copy_from_slice(&crc.to_le_bytes());
    page
}

fn opus_head() -> Vec<u8> {
    let mut h = Vec::with_capacity(19);
    h.extend_from_slice(b"OpusHead");
    h.push(1); // version
    h.push(1); // channels
    h.extend_from_slice(&0u16.to_le_bytes()); // pre-skip 0 so final granule is 960*N
    h.extend_from_slice(&16_000u32.to_le_bytes());
    h.extend_from_slice(&0i16.to_le_bytes());
    h.push(0); // mapping family
    h
}

fn opus_tags() -> Vec<u8> {
    let vendor = b"plaud-link";
    let mut t = Vec::new();
    t.extend_from_slice(b"OpusTags");
    t.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    t.extend_from_slice(vendor);
    t.extend_from_slice(&0u32.to_le_bytes());
    t
}

/// Pack concatenated 80-byte Opus frames into RFC 7845 Ogg Opus.
pub fn pack_ogg_opus(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() % OPUS_FRAME_BYTES != 0 {
        return Err(Error::OpusFrame);
    }
    let n = raw.len() / OPUS_FRAME_BYTES;
    let mut out = Vec::new();
    out.extend(write_page(0x02, 0, 0, &[&opus_head()]));
    let tags_type = if n == 0 { 0x04 } else { 0x00 };
    out.extend(write_page(tags_type, 0, 1, &[&opus_tags()]));
    if n == 0 {
        return Ok(out);
    }
    let frames: Vec<&[u8]> = raw.chunks(OPUS_FRAME_BYTES).collect();
    // One frame per page keeps granule math exact and resume output deterministic.
    for (i, frame) in frames.iter().enumerate() {
        let granule = GRANULE_PER_FRAME * (i as u64 + 1);
        let header_type = if i + 1 == n { 0x04 } else { 0x00 };
        out.extend(write_page(header_type, granule, (i as u32) + 2, &[frame]));
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OggInfo {
    pub frames: u64,
    pub final_granule: u64,
}

pub fn verify_ogg_opus(bytes: &[u8]) -> Result<OggInfo> {
    let mut offset = 0;
    let mut pages = 0u32;
    let mut last_granule = 0u64;
    let mut audio_packets = 0u64;
    let mut saw_eos = false;
    while offset < bytes.len() {
        if bytes.len() < offset + 27 {
            return Err(Error::OggVerify);
        }
        if &bytes[offset..offset + 4] != b"OggS" {
            return Err(Error::OggVerify);
        }
        let header_type = bytes[offset + 5];
        let granule = u64::from_le_bytes(bytes[offset + 6..offset + 14].try_into().unwrap());
        let nsegs = bytes[offset + 26] as usize;
        if bytes.len() < offset + 27 + nsegs {
            return Err(Error::OggVerify);
        }
        let segs = &bytes[offset + 27..offset + 27 + nsegs];
        let body_len: usize = segs.iter().map(|s| *s as usize).sum();
        let page_len = 27 + nsegs + body_len;
        if bytes.len() < offset + page_len {
            return Err(Error::OggVerify);
        }
        let mut page = bytes[offset..offset + page_len].to_vec();
        let stored = u32::from_le_bytes(page[22..26].try_into().unwrap());
        page[22..26].copy_from_slice(&0u32.to_le_bytes());
        if ogg_crc(&page) != stored {
            return Err(Error::OggVerify);
        }
        if pages >= 2 {
            // count completed packets that are not continued
            let mut acc = 0usize;
            for &s in segs {
                acc += s as usize;
                if s < 255 {
                    if acc == OPUS_FRAME_BYTES {
                        audio_packets += 1;
                    }
                    acc = 0;
                }
            }
            last_granule = granule;
        }
        if header_type & 0x04 != 0 {
            saw_eos = true;
        }
        pages += 1;
        offset += page_len;
    }
    if pages < 2 || !saw_eos {
        return Err(Error::OggVerify);
    }
    if last_granule != GRANULE_PER_FRAME * audio_packets
        && !(audio_packets == 0 && last_granule == 0)
    {
        return Err(Error::OggVerify);
    }
    Ok(OggInfo {
        frames: audio_packets,
        final_granule: if audio_packets == 0 { 0 } else { last_granule },
    })
}
