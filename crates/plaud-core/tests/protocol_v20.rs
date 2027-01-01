use plaud_core::command::{decode_list_response_v20, encode_list_response_v20, RecordingEntry};
use plaud_core::credentials::{
    contains_secret, CredentialStore, MemoryCredentialStore, SecretBytes,
};
use plaud_core::frame::encode_command;
use plaud_core::ogg::pack_ogg_opus;
use plaud_core::protocol::{select_protocol, ProtocolKind};
use plaud_core::protocol_v20::{
    decrypt_container, encode_chunked, encrypt_container, encrypt_container_counter,
    encrypt_container_frames, handshake_v20, open_packet, parse_private_key_pem, parse_sn_sign,
    public_key_pem, seal_packet, unwrap_session, unwrap_session_secret, v20_private_key_store_key,
    v20_sn_sign_store_key, wrap_session, wrap_session_secret, ProtocolV20, SessionKeys, V20Notify,
    V20State,
};
use proptest::prelude::*;
use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
use rsa::pkcs8::EncodePrivateKey;
use rsa::{PrivateKey, PublicKey};

fn keys() -> (PrivateKey, PublicKey) {
    let private = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let public = private.to_public_key();
    (private, public)
}

fn frames(n: usize) -> Vec<u8> {
    vec![0xB8; n * 80]
}

fn pem_pkcs8(private: &PrivateKey) -> String {
    private.to_pkcs8_pem(LineEnding::LF).unwrap().to_string()
}

fn pem_pkcs1(private: &PrivateKey) -> String {
    private.to_pkcs1_pem(LineEnding::LF).unwrap().to_string()
}

fn ready_machine(private: &PrivateKey, require_pubkey: bool) -> (ProtocolV20, SessionKeys) {
    let mut store = MemoryCredentialStore::new();
    store
        .put(
            &v20_sn_sign_store_key("dev"),
            SecretBytes::new(vec![0xAB; 256]),
        )
        .unwrap();
    store
        .put(
            &v20_private_key_store_key("dev"),
            SecretBytes::new(pem_pkcs8(private).into_bytes()),
        )
        .unwrap();
    store
        .put(
            "dev",
            SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec()),
        )
        .unwrap();
    let mut sm = ProtocolV20::new();
    sm.load_credentials(&store, "dev").unwrap();
    sm.on_connected().unwrap();
    sm.start_pre_handshake().unwrap();
    let writes = sm.take_writes();
    assert!(!writes.is_empty());
    assert_eq!(u16::from_le_bytes([writes[0][0], writes[0][1]]), 65040);
    if require_pubkey {
        assert_eq!(
            sm.handle_notify(&[0x11, 0xFE, 1, 0]).unwrap(),
            V20Notify::PublicKeyRequested
        );
        let key_writes = sm.take_writes();
        assert_eq!(
            u16::from_le_bytes([key_writes[0][0], key_writes[0][1]]),
            65042
        );
    }
    let session = SessionKeys {
        key: [7u8; 32],
        nonce: [8u8; 12],
        aad: [9u8; 12],
    };
    let wrapped = wrap_session_secret(&private.to_public_key(), &session).unwrap();
    for chunk in encode_chunked(65042, &wrapped).unwrap() {
        let ev = sm.handle_notify(&chunk).unwrap();
        if sm.state == V20State::Handshaking {
            assert_eq!(ev, V20Notify::SessionEstablished);
        }
    }
    assert_eq!(sm.state, V20State::Handshaking);
    let hs = sm.take_writes();
    assert_eq!(hs.len(), 1);
    let (seq, plain) = open_packet(&session, &hs[0], None).unwrap();
    assert_eq!(seq, 2);
    assert_eq!(hs[0].len(), 4 + plain.len() + 16);
    assert_eq!(plain[0], 1);
    assert_eq!(u16::from_le_bytes([plain[1], plain[2]]), 1);
    let rsp = encode_command(1, &[0, 20, 0]);
    let sealed = seal_packet(&session, 0, &rsp).unwrap();
    assert_eq!(sm.handle_notify(&sealed).unwrap(), V20Notify::HandshakeOk);
    assert_eq!(sm.state, V20State::Ready);
    (sm, session)
}

#[test]
fn protocol_v20_selection() {
    assert_eq!(select_protocol(10).unwrap(), ProtocolKind::V10);
    assert_eq!(select_protocol(20).unwrap(), ProtocolKind::V20);
    assert_eq!(select_protocol(21).unwrap(), ProtocolKind::V20);
}

#[test]
fn protocol_v20_handshake_establishes_session() {
    let (private, public) = keys();
    let session = SessionKeys {
        key: [7u8; 32],
        nonce: [8u8; 12],
        aad: [9u8; 12],
    };
    let wrapped = wrap_session(&public, &session).unwrap();
    let opened = handshake_v20(&private, &wrapped).unwrap();
    assert_eq!(opened, session);
    let pkt = seal_packet(&opened, 2, b"\x01\x03\x00").unwrap();
    assert_eq!(pkt.len(), 4 + 3 + 16);
    let (seq, plain) = open_packet(&opened, &pkt, None).unwrap();
    assert_eq!(seq, 2);
    assert_eq!(plain, b"\x01\x03\x00");
}

#[test]
fn protocol_v20_session_secret_verifies_plaud_ai() {
    let (private, public) = keys();
    let session = SessionKeys {
        key: [1u8; 32],
        nonce: [2u8; 12],
        aad: [3u8; 12],
    };
    let wrapped = wrap_session_secret(&public, &session).unwrap();
    assert_eq!(unwrap_session_secret(&private, &wrapped).unwrap(), session);
    assert_eq!(unwrap_session(&private, &wrapped).unwrap(), session);
}

#[test]
fn protocol_v20_container_round_trip_and_corrupt_ogg_rejected() {
    let (private, public) = keys();
    let ogg = pack_ogg_opus(&frames(3)).unwrap();
    let container = encrypt_container(&public, &[3u8; 32], &[4u8; 12], &ogg).unwrap();
    let plain = decrypt_container(&private, &container).unwrap();
    assert_eq!(plain, ogg);

    let mut bad_ogg = ogg.clone();
    let last = bad_ogg.len() - 1;
    bad_ogg[last] ^= 0x5a;
    let bad = encrypt_container(&public, &[3u8; 32], &[4u8; 12], &bad_ogg).unwrap();
    assert!(decrypt_container(&private, &bad).is_err());
}

#[test]
fn protocol_v20_container_packs_segmented_opus_frames() {
    let (private, public) = keys();
    let raw = frames(2);
    let container = encrypt_container_frames(&public, &[5u8; 32], &[6u8; 12], &raw, 80).unwrap();
    assert_eq!(
        u32::from_le_bytes(container[144..148].try_into().unwrap()),
        80
    );
    let ogg = decrypt_container(&private, &container).unwrap();
    assert_eq!(ogg, pack_ogg_opus(&raw).unwrap());
    plaud_core::verify_ogg_opus(&ogg).unwrap();
}

#[test]
fn protocol_v20_container_decrypts_from_header_counter() {
    let (private, public) = keys();
    let ogg = pack_ogg_opus(&frames(2)).unwrap();
    let container = encrypt_container_counter(&public, &[3u8; 32], &[4u8; 12], &ogg, 7).unwrap();
    assert_eq!(
        u32::from_le_bytes(container[128..132].try_into().unwrap()),
        7
    );
    assert_eq!(
        u32::from_le_bytes(container[144..148].try_into().unwrap()),
        0
    );
    let plain = decrypt_container(&private, &container).unwrap();
    assert_eq!(plain, ogg);
}

#[test]
fn protocol_v20_fe10_chunks_sn_sign_without_type_prefix() {
    let (private, _) = keys();
    let mut store = MemoryCredentialStore::new();
    store
        .put(
            &v20_sn_sign_store_key("dev"),
            SecretBytes::new(vec![0xAB; 256]),
        )
        .unwrap();
    store
        .put(
            &v20_private_key_store_key("dev"),
            SecretBytes::new(pem_pkcs8(&private).into_bytes()),
        )
        .unwrap();
    store
        .put(
            "dev",
            SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec()),
        )
        .unwrap();
    let mut sm = ProtocolV20::new();
    sm.load_credentials(&store, "dev").unwrap();
    sm.on_connected().unwrap();
    sm.start_pre_handshake().unwrap();
    let writes = sm.take_writes();
    assert_eq!(writes.len(), 3);
    let mut joined = Vec::new();
    for (i, pkt) in writes.iter().enumerate() {
        assert_ne!(pkt[0], 0x01);
        assert_eq!(u16::from_le_bytes([pkt[0], pkt[1]]), 65040);
        assert_eq!(pkt[2], 3);
        assert_eq!(pkt[3], i as u8);
        assert!(pkt.len() <= 104);
        assert!(pkt.len() > 4);
        joined.extend_from_slice(&pkt[4..]);
    }
    assert_eq!(joined, vec![0xAB; 256]);
    assert!(writes[0][4..].len() <= 100);
    assert!(writes[1][4..].len() <= 100);
    assert!(writes[2][4..].len() <= 100);
}

#[test]
fn protocol_v20_fe11_sends_chunked_public_key_pem() {
    let (private, _) = keys();
    let mut store = MemoryCredentialStore::new();
    store
        .put(
            &v20_sn_sign_store_key("dev"),
            SecretBytes::new(vec![0xCD; 256]),
        )
        .unwrap();
    store
        .put(
            &v20_private_key_store_key("dev"),
            SecretBytes::new(pem_pkcs8(&private).into_bytes()),
        )
        .unwrap();
    store
        .put(
            "dev",
            SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec()),
        )
        .unwrap();
    let mut sm = ProtocolV20::new();
    sm.load_credentials(&store, "dev").unwrap();
    sm.on_connected().unwrap();
    sm.start_pre_handshake().unwrap();
    let _ = sm.take_writes();
    assert_eq!(
        sm.handle_notify(&[0x11, 0xFE, 1, 0]).unwrap(),
        V20Notify::PublicKeyRequested
    );
    let writes = sm.take_writes();
    assert!(!writes.is_empty());
    let mut pem = Vec::new();
    for (i, pkt) in writes.iter().enumerate() {
        assert_ne!(pkt[0], 0x01);
        assert_eq!(u16::from_le_bytes([pkt[0], pkt[1]]), 65042);
        assert_eq!(pkt[2] as usize, writes.len());
        assert_eq!(pkt[3], i as u8);
        assert!(pkt[4..].len() <= 100);
        pem.extend_from_slice(&pkt[4..]);
    }
    let expected = public_key_pem(&private).unwrap();
    assert_eq!(pem, expected.as_bytes());
    assert!(expected.contains("BEGIN RSA PUBLIC KEY") || expected.contains("BEGIN PUBLIC KEY"));
}

#[test]
fn protocol_v20_fe12_reassembles_out_of_order_and_unwraps() {
    let (private, public) = keys();
    let mut store = MemoryCredentialStore::new();
    store
        .put(
            &v20_sn_sign_store_key("dev"),
            SecretBytes::new(vec![0xEF; 256]),
        )
        .unwrap();
    store
        .put(
            &v20_private_key_store_key("dev"),
            SecretBytes::new(pem_pkcs1(&private).into_bytes()),
        )
        .unwrap();
    store
        .put(
            "dev",
            SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec()),
        )
        .unwrap();
    let mut sm = ProtocolV20::new();
    sm.load_credentials(&store, "dev").unwrap();
    sm.on_connected().unwrap();
    sm.start_pre_handshake().unwrap();
    let _ = sm.take_writes();
    let session = SessionKeys {
        key: [7u8; 32],
        nonce: [8u8; 12],
        aad: [9u8; 12],
    };
    let wrapped = wrap_session_secret(&public, &session).unwrap();
    let mut chunks = encode_chunked(65042, &wrapped).unwrap();
    assert!(chunks.len() > 1);
    chunks.reverse();
    let mut last = V20Notify::Progress;
    for chunk in chunks {
        last = sm.handle_notify(&chunk).unwrap();
    }
    assert_eq!(last, V20Notify::SessionEstablished);
    assert_eq!(sm.state, V20State::Handshaking);
    let hs = sm.take_writes();
    assert_eq!(hs.len(), 1);
    assert_eq!(hs[0].len(), 58);
    let (opened, plain) = open_packet(&session, &hs[0], None).unwrap();
    assert_eq!(opened, 2);
    assert_eq!(plain.len(), 38);
    assert_eq!(u16::from_le_bytes([plain[1], plain[2]]), 1);
}

#[test]
fn protocol_v20_outgoing_seq_starts_at_2() {
    let (private, _) = keys();
    let (mut sm, session) = ready_machine(&private, false);
    sm.request_status().unwrap();
    let writes = sm.take_writes();
    let (seq, plain) = open_packet(&session, &writes[0], Some(2)).unwrap();
    assert_eq!(seq, 3);
    assert_eq!(u16::from_le_bytes([plain[1], plain[2]]), 3);
}

#[test]
fn protocol_v20_unwrap_accepts_56_byte_and_extended_payloads() {
    let (private, public) = keys();
    let session = SessionKeys {
        key: [1u8; 32],
        nonce: [2u8; 12],
        aad: [3u8; 12],
    };
    let short = wrap_session(&public, &session).unwrap();
    assert_eq!(unwrap_session_secret(&private, &short).unwrap(), session);
    let extended = wrap_session_secret(&public, &session).unwrap();
    assert_eq!(unwrap_session_secret(&private, &extended).unwrap(), session);
}

#[test]
fn protocol_v20_credentials_are_redacted() {
    let secret = plaud_core::SecretBytes::new(b"synthetic-v20-private-material".to_vec());
    let log = format!("handshake ok {:?}", secret);
    assert!(!plaud_core::contains_secret(log.as_bytes(), &secret) || log.contains("redacted"));
    assert!(format!("{:?}", secret).contains("redacted"));
}

#[test]
fn protocol_v20_state_machine_pre_handshake_and_encrypted_commands() {
    let (private, _) = keys();
    let (mut sm, session) = ready_machine(&private, false);
    sm.request_status().unwrap();
    let status_writes = sm.take_writes();
    let (_seq, plain) = open_packet(&session, &status_writes[0], Some(2)).unwrap();
    assert_eq!(u16::from_le_bytes([plain[1], plain[2]]), 3);

    sm.request_list().unwrap();
    let list_writes = sm.take_writes();
    let (_seq, plain) = open_packet(&session, &list_writes[0], Some(3)).unwrap();
    assert_eq!(u16::from_le_bytes([plain[1], plain[2]]), 26);

    sm.start_pull(7, 0, 160).unwrap();
    assert_eq!(sm.state, V20State::Transferring);
    let pull_writes = sm.take_writes();
    let (_seq, plain) = open_packet(&session, &pull_writes[0], Some(4)).unwrap();
    assert_eq!(u16::from_le_bytes([plain[1], plain[2]]), 28);
    sm.stop_transfer().unwrap();
    let stop = sm.take_writes();
    let (_seq, plain) = open_packet(&session, &stop[0], Some(5)).unwrap();
    assert_eq!(u16::from_le_bytes([plain[1], plain[2]]), 29);
}

#[test]
fn protocol_v20_optional_public_key_path() {
    let (private, _) = keys();
    let (sm, _) = ready_machine(&private, true);
    assert_eq!(sm.state, V20State::Ready);
}

#[test]
fn protocol_v20_replay_and_out_of_order_rejected() {
    let (private, _) = keys();
    let (mut sm, session) = ready_machine(&private, false);
    let rsp = encode_command(3, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let first = seal_packet(&session, 3, &rsp).unwrap();
    assert!(matches!(
        sm.handle_notify(&first).unwrap(),
        V20Notify::Frame(_)
    ));
    assert!(sm.handle_notify(&first).is_err());
    let older = seal_packet(&session, 0, &rsp).unwrap();
    assert!(sm.handle_notify(&older).is_err());
    let equal = seal_packet(&session, 3, &rsp).unwrap();
    assert!(sm.handle_notify(&equal).is_err());
}

#[test]
fn protocol_v20_disconnect_clears_session_and_pending_writes() {
    let (private, _) = keys();
    let (mut sm, session) = ready_machine(&private, false);
    sm.request_status().unwrap();
    assert!(!sm.writes().is_empty());
    sm.disconnect();
    assert_eq!(sm.state, V20State::Disconnected);
    assert!(sm.writes().is_empty());
    sm.on_connected().unwrap();
    sm.start_pre_handshake().unwrap();
    assert!(sm.request_status().is_err());
    let pkt = seal_packet(&session, 9, &encode_command(3, &[0; 12])).unwrap();
    assert!(sm.handle_notify(&pkt).is_err());
    let debug = format!("{sm:?}");
    assert!(debug.contains("redacted"));
    assert!(!debug.contains("0123456789abcdef0123456789abcdef"));
}

#[test]
fn protocol_v20_pem_and_sn_sign_parsers() {
    let (private, _) = keys();
    parse_private_key_pem(&pem_pkcs8(&private)).unwrap();
    parse_private_key_pem(&pem_pkcs1(&private)).unwrap();
    let hexed = "ab".repeat(256);
    let parsed = parse_sn_sign(hexed.as_bytes()).unwrap();
    assert_eq!(parsed.expose(), vec![0xABu8; 256]);
    let raw = {
        let mut bytes = vec![0xFFu8; 256];
        bytes[0] = 0x20;
        bytes[255] = 0x0A;
        bytes
    };
    let parsed_raw = parse_sn_sign(&raw).unwrap();
    assert_eq!(parsed_raw.expose(), raw.as_slice());
    let store_debug = format!("{:?}", MemoryCredentialStore::new());
    assert!(store_debug.contains("redacted"));
}

#[test]
fn protocol_v20_list_decoder_reads_timestamp_layout() {
    let encoded = encode_list_response_v20(&[RecordingEntry {
        session_id: 7,
        file_size: 160,
    }]);
    let entries = decode_list_response_v20(&encoded).unwrap();
    assert_eq!(entries[0].session_id, 7);
    assert_eq!(entries[0].file_size, 160);

    let empty = encode_list_response_v20(&[]);
    assert!(decode_list_response_v20(&empty).unwrap().is_empty());

    let legacy = plaud_core::command::encode_list_response(&[RecordingEntry {
        session_id: 7,
        file_size: 160,
    }]);
    let fallback = decode_list_response_v20(&legacy).unwrap();
    assert_eq!(fallback.len(), 1);
    assert_eq!(fallback[0].session_id, 7);
    assert_eq!(fallback[0].file_size, 160);
}

proptest! {
    #[test]
    fn protocol_v20_open_packet_rejects_non_monotonic_seq(seq in 0u32..40, last in 0u32..40) {
        let keys = SessionKeys {
            key: [4u8; 32],
            nonce: [5u8; 12],
            aad: [6u8; 12],
        };
        let pkt = seal_packet(&keys, seq, b"\x01\x03\x00").unwrap();
        prop_assert_eq!(pkt.len(), 4 + 3 + 16);
        if seq <= last {
            prop_assert!(open_packet(&keys, &pkt, Some(last)).is_err());
        } else {
            let (opened, plain) = open_packet(&keys, &pkt, Some(last)).unwrap();
            prop_assert_eq!(opened, seq);
            prop_assert_eq!(plain, b"\x01\x03\x00");
        }
        let (opened, plain) = open_packet(&keys, &pkt, None).unwrap();
        prop_assert_eq!(opened, seq);
        prop_assert_eq!(plain, b"\x01\x03\x00");
    }
}

#[test]
fn protocol_v20_seal_is_raw_ciphertext_and_tag() {
    let keys = SessionKeys {
        key: [4u8; 32],
        nonce: [5u8; 12],
        aad: [6u8; 12],
    };
    let handshake = {
        let mut frame = vec![1u8, 1, 0, 2, 0, 0];
        frame.extend_from_slice(&[0x11; 32]);
        frame
    };
    assert_eq!(handshake.len(), 38);
    let pkt = seal_packet(&keys, 2, &handshake).unwrap();
    assert_eq!(pkt.len(), 58);
    let (seq, plain) = open_packet(&keys, &pkt, None).unwrap();
    assert_eq!(seq, 2);
    assert_eq!(plain, handshake);

    let mut prefixed = 2u32.to_le_bytes().to_vec();
    prefixed.extend_from_slice(&pkt);
    assert!(open_packet(&keys, &prefixed, None).is_err());
}

fn handshake_machine(private: &PrivateKey) -> (ProtocolV20, SessionKeys) {
    let mut store = MemoryCredentialStore::new();
    store
        .put(
            &v20_sn_sign_store_key("dev"),
            SecretBytes::new(vec![0xAB; 256]),
        )
        .unwrap();
    store
        .put(
            &v20_private_key_store_key("dev"),
            SecretBytes::new(pem_pkcs8(private).into_bytes()),
        )
        .unwrap();
    store
        .put(
            "dev",
            SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec()),
        )
        .unwrap();
    let mut sm = ProtocolV20::new();
    sm.load_credentials(&store, "dev").unwrap();
    sm.on_connected().unwrap();
    sm.start_pre_handshake().unwrap();
    let _ = sm.take_writes();
    let session = SessionKeys {
        key: [7u8; 32],
        nonce: [8u8; 12],
        aad: [9u8; 12],
    };
    let wrapped = wrap_session_secret(&private.to_public_key(), &session).unwrap();
    for chunk in encode_chunked(65042, &wrapped).unwrap() {
        let _ = sm.handle_notify(&chunk).unwrap();
    }
    let _ = sm.take_writes();
    (sm, session)
}

#[test]
fn protocol_v20_first_reply_accepts_seq_zero_or_one() {
    let hs = encode_command(1, &[0, 20, 0]);
    for seq in [0u32, 1] {
        let (private, _) = keys();
        let (mut sm, session) = handshake_machine(&private);
        let sealed = seal_packet(&session, seq, &hs).unwrap();
        assert_eq!(sm.handle_notify(&sealed).unwrap(), V20Notify::HandshakeOk);
        assert_eq!(sm.state, V20State::Ready);
    }
}

#[test]
fn protocol_v20_rejects_tampered_ciphertext_or_tag() {
    let keys = SessionKeys {
        key: [4u8; 32],
        nonce: [5u8; 12],
        aad: [6u8; 12],
    };
    let pkt = seal_packet(&keys, 2, b"\x01\x03\x00").unwrap();
    let mut bad_ct = pkt.clone();
    bad_ct[0] ^= 0x01;
    assert!(open_packet(&keys, &bad_ct, None).is_err());
    let mut bad_tag = pkt;
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0x01;
    assert!(open_packet(&keys, &bad_tag, None).is_err());
    assert!(open_packet(&keys, &[0u8; 15], None).is_err());
}

#[test]
fn protocol_v20_debug_hides_secrets() {
    let (private, _) = keys();
    let (sm, _) = ready_machine(&private, false);
    let rendered = format!("{sm:?}");
    let secret = SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec());
    assert!(!contains_secret(rendered.as_bytes(), &secret));
    assert!(rendered.contains("redacted"));
}
