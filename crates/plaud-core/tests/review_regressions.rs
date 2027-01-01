use plaud_core::advertisement::{parse_advertisement, Advertisement, MANUFACTURER_ID};
use plaud_core::command::Command;
use plaud_core::credentials::{
    contains_secret, CredentialStore, MemoryCredentialStore, SecretBytes,
};
use plaud_core::frame::{decode_frame, encode_command};
use plaud_core::ogg::{ogg_crc, pack_ogg_opus, verify_ogg_opus};
use plaud_core::protocol_v10::{ProtocolV10, State};
use plaud_core::protocol_v20::SessionKeys;
use plaud_core::transfer::TransferBuffer;

const TOKEN: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

fn token_secret() -> SecretBytes {
    SecretBytes::new(TOKEN.to_vec())
}

fn debug_leaks(rendered: &str, secret: &SecretBytes) -> bool {
    if contains_secret(rendered.as_bytes(), secret) {
        return true;
    }
    let decimal = secret
        .expose()
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    rendered.contains(&decimal)
}

fn bound_machine() -> ProtocolV10 {
    let mut store = MemoryCredentialStore::new();
    store.put("dev", token_secret()).unwrap();
    let mut sm = ProtocolV10::new();
    sm.on_connected().unwrap();
    sm.bind(&store, "dev").unwrap();
    sm
}

#[test]
fn protocol_debug_redacts_bind_token_and_queued_frames() {
    let sm = bound_machine();
    let secret = token_secret();
    let machine = format!("{sm:?}");
    assert!(
        !debug_leaks(&machine, &secret),
        "ProtocolV10 debug leaked bind token: {machine}"
    );
    assert!(machine.contains("redacted"), "{machine}");

    let cmd = Command::Handshake { token: *TOKEN };
    let command = format!("{cmd:?}");
    assert!(
        !debug_leaks(&command, &secret),
        "Command::Handshake debug leaked bind token: {command}"
    );
    assert!(command.contains("redacted"), "{command}");

    let frame = decode_frame(&cmd.encode()).unwrap();
    let framed = format!("{frame:?}");
    assert!(
        !debug_leaks(&framed, &secret),
        "Frame debug leaked handshake payload: {framed}"
    );

    let keys = SessionKeys {
        key: *TOKEN,
        nonce: [0xAB; 12],
        aad: [0xCD; 12],
    };
    let session = format!("{keys:?}");
    assert!(
        !debug_leaks(&session, &secret),
        "SessionKeys debug leaked session key: {session}"
    );
    assert!(session.contains("redacted"), "{session}");

    let ad = Advertisement {
        model: 888,
        serial: *b"SYNTH001",
        port_version: 10,
        bound: true,
    };
    let advertisement = format!("{ad:?}");
    assert!(
        !advertisement.contains("SYNTH001"),
        "Advertisement debug leaked serial: {advertisement}"
    );
    let parsed = parse_advertisement(
        MANUFACTURER_ID,
        &plaud_core::advertisement::encode_advertisement(&ad),
    )
    .unwrap();
    assert_eq!(parsed.serial, *b"SYNTH001");
}

fn rewrite_first_page_magic(ogg: &mut [u8], magic: &[u8; 8]) {
    let nsegs = ogg[26] as usize;
    let body = 27 + nsegs;
    ogg[body..body + 8].copy_from_slice(magic);
    ogg[22..26].copy_from_slice(&0u32.to_le_bytes());
    let page_len = body
        + ogg[27..27 + nsegs]
            .iter()
            .map(|s| *s as usize)
            .sum::<usize>();
    let crc = ogg_crc(&ogg[..page_len]);
    ogg[22..26].copy_from_slice(&crc.to_le_bytes());
}

fn second_page_offset(ogg: &[u8]) -> usize {
    let nsegs = ogg[26] as usize;
    27 + nsegs
        + ogg[27..27 + nsegs]
            .iter()
            .map(|s| *s as usize)
            .sum::<usize>()
}

#[test]
fn verify_rejects_non_opus_identification_and_comment_headers() {
    let raw = vec![0x11; 80];
    let mut bad_head = pack_ogg_opus(&raw).unwrap();
    rewrite_first_page_magic(&mut bad_head, b"NotOpus!");
    assert!(
        verify_ogg_opus(&bad_head).is_err(),
        "CRC-valid non-Opus identification header must be rejected"
    );

    let mut bad_tags = pack_ogg_opus(&raw).unwrap();
    let off = second_page_offset(&bad_tags);
    let nsegs = bad_tags[off + 26] as usize;
    let body = off + 27 + nsegs;
    bad_tags[body..body + 8].copy_from_slice(b"NotTags!");
    bad_tags[off + 22..off + 26].copy_from_slice(&0u32.to_le_bytes());
    let page_len = 27
        + nsegs
        + bad_tags[off + 27..off + 27 + nsegs]
            .iter()
            .map(|s| *s as usize)
            .sum::<usize>();
    let crc = ogg_crc(&bad_tags[off..off + page_len]);
    bad_tags[off + 22..off + 26].copy_from_slice(&crc.to_le_bytes());
    assert!(
        verify_ogg_opus(&bad_tags).is_err(),
        "CRC-valid non-Opus comment header must be rejected"
    );

    let good = pack_ogg_opus(&raw).unwrap();
    assert_eq!(verify_ogg_opus(&good).unwrap().frames, 1);
}

#[test]
fn disconnect_clears_queued_writes_and_keeps_partial_bytes() {
    let mut sm = bound_machine();
    sm.take_writes();
    sm.on_handshake_response(&encode_command(1, &[0, 10, 0]))
        .unwrap();
    sm.start_pull(7, 0, 160).unwrap();
    assert_eq!(Command::decode(&sm.writes()[0]).unwrap().id(), 28);

    let partial = vec![0x22; 80];
    let buf = TransferBuffer::new(7, 160, partial.clone()).unwrap();

    sm.on_disconnected();
    assert_eq!(sm.state, State::Disconnected);
    assert!(
        sm.writes().is_empty(),
        "disconnect must drop queued commands"
    );

    sm.on_connected().unwrap();
    let mut store = MemoryCredentialStore::new();
    store.put("dev", token_secret()).unwrap();
    sm.bind(&store, "dev").unwrap();
    let ids: Vec<u16> = sm
        .writes()
        .iter()
        .map(|w| Command::decode(w).unwrap().id())
        .collect();
    assert_eq!(ids, vec![1], "reconnect must start with handshake only");

    sm.take_writes();
    sm.on_handshake_response(&encode_command(1, &[0, 10, 0]))
        .unwrap();
    sm.start_pull(7, buf.last_position(), 160).unwrap();
    let pull = Command::decode(&sm.writes()[0]).unwrap();
    assert_eq!(
        pull,
        Command::Pull {
            session_id: 7,
            last_position: 80,
            file_size: 160,
        }
    );
    assert_eq!(buf.bytes, partial);
}

fn page_ranges(ogg: &[u8]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut offset = 0usize;
    while offset < ogg.len() {
        let nsegs = ogg[offset + 26] as usize;
        let body: usize = ogg[offset + 27..offset + 27 + nsegs]
            .iter()
            .map(|s| *s as usize)
            .sum();
        let len = 27 + nsegs + body;
        ranges.push((offset, offset + len));
        offset += len;
    }
    ranges
}

#[test]
fn verify_rejects_reordered_audio_pages() {
    let raw = vec![0x11; 240];
    let ogg = pack_ogg_opus(&raw).unwrap();
    assert_eq!(verify_ogg_opus(&ogg).unwrap().frames, 3);
    let pages = page_ranges(&ogg);
    assert_eq!(pages.len(), 5);
    let mut swapped = Vec::new();
    swapped.extend_from_slice(&ogg[pages[0].0..pages[0].1]);
    swapped.extend_from_slice(&ogg[pages[1].0..pages[1].1]);
    swapped.extend_from_slice(&ogg[pages[3].0..pages[3].1]);
    swapped.extend_from_slice(&ogg[pages[2].0..pages[2].1]);
    swapped.extend_from_slice(&ogg[pages[4].0..pages[4].1]);
    assert!(
        verify_ogg_opus(&swapped).is_err(),
        "reordered audio pages must not certify a corrupted timeline"
    );
}

#[test]
fn verify_rejects_opus_tags_length_overflow() {
    let mut ogg = pack_ogg_opus(&[0x11; 80]).unwrap();
    let pages = page_ranges(&ogg);
    let tags = pages[1];
    let nsegs = ogg[tags.0 + 26] as usize;
    let body = tags.0 + 27 + nsegs;
    ogg[body + 8..body + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    ogg[tags.0 + 22..tags.0 + 26].copy_from_slice(&0u32.to_le_bytes());
    let crc = ogg_crc(&ogg[tags.0..tags.1]);
    ogg[tags.0 + 22..tags.0 + 26].copy_from_slice(&crc.to_le_bytes());
    assert!(
        verify_ogg_opus(&ogg).is_err(),
        "OpusTags vendor length past the packet must be rejected"
    );
    assert!(plaud_core::ogg::checked_packet_end(12, usize::MAX, 32).is_err());
}
