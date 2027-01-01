use plaud_core::ogg::pack_ogg_opus;
use plaud_core::protocol::{select_protocol, ProtocolKind};
use plaud_core::protocol_v20::{
    decrypt_container, encrypt_container, handshake_v20, open_packet, seal_packet, wrap_session,
    SessionKeys,
};
use rsa::{PrivateKey, PublicKey};

fn keys() -> (PrivateKey, PublicKey) {
    let private = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let public = private.to_public_key();
    (private, public)
}

fn frames(n: usize) -> Vec<u8> {
    vec![0xB8; n * 80]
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
    let (seq, plain) = open_packet(&opened, &pkt, 1).unwrap();
    assert_eq!(seq, 2);
    assert_eq!(plain, b"\x01\x03\x00");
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
fn protocol_v20_credentials_are_redacted() {
    let secret = plaud_core::SecretBytes::new(b"synthetic-v20-private-material".to_vec());
    let log = format!("handshake ok {:?}", secret);
    assert!(!plaud_core::contains_secret(log.as_bytes(), &secret) || log.contains("redacted"));
    assert!(format!("{:?}", secret).contains("redacted"));
}
