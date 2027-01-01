use plaud_cli::session::LiveSession;
use plaud_cli::{pair, FakeDevice, FakeDeviceV20, MemoryKeychain};
use plaud_core::credentials::{CredentialStore, SecretBytes};
use plaud_core::ogg::{pack_ogg_opus, verify_ogg_opus};
use plaud_core::protocol::ProtocolKind;
use plaud_core::protocol_v20::{
    encrypt_container, v20_private_key_store_key, v20_sn_sign_store_key,
};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::PrivateKey;
use std::fs;
use tempfile::tempdir;

fn token() -> SecretBytes {
    SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec())
}

#[test]
fn v10_session_reuses_one_handshake_for_status_list_pull() {
    let mut device = FakeDevice::new(vec![0x11; 240], 7);
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    device.connect_count = 0;
    let mut live = LiveSession::connect_and_handshake(
        &mut device,
        &store,
        "fake-nb100",
        Some(ProtocolKind::V10),
    )
    .unwrap();
    assert_eq!(device.connect_count, 1);
    assert_eq!(live.handshake_runs(), 1);
    let st = live.status(&mut device).unwrap();
    assert!(!st.recording);
    let list = live.list(&mut device).unwrap();
    assert_eq!(list[0].session_id, 7);
    let dir = tempdir().unwrap();
    let out = dir.path().join("recordings").join("7.ogg");
    let mut seen = 0u32;
    live.pull(
        &mut device,
        7,
        Some(240),
        &out,
        Some(&mut |p| {
            seen = p.transferred;
        }),
    )
    .unwrap();
    assert!(seen > 0);
    verify_ogg_opus(&fs::read(&out).unwrap()).unwrap();
    let st = live.status(&mut device).unwrap();
    assert_eq!(st.state, 1);
    live.close(&mut device).unwrap();
    assert_eq!(device.connect_count, 1);
    assert!(!device.sent_cmd(30));
}

#[test]
fn v20_session_reuses_one_handshake_for_status_list_pull() {
    let private = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let public = private.to_public_key();
    let ogg = pack_ogg_opus(&vec![0xB8; 240]).unwrap();
    let container = encrypt_container(&public, &[3u8; 32], &[4u8; 12], &ogg).unwrap();
    let mut device = FakeDeviceV20::new(container.clone(), 7, private.clone());
    let mut store = MemoryKeychain::new();
    let pem = private.to_pkcs8_pem(LineEnding::LF).unwrap();
    let sn = vec![0x22; 256];
    let hexed = sn.iter().map(|b| format!("{b:02x}")).collect::<String>();
    plaud_cli::provision(&mut store, "fake-nb100", hexed.as_bytes(), pem.as_bytes()).unwrap();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let _ = store.get(&v20_sn_sign_store_key("fake-nb100")).unwrap();
    let _ = store.get(&v20_private_key_store_key("fake-nb100")).unwrap();
    device.connect_count = 0;
    let mut live = LiveSession::connect_and_handshake(
        &mut device,
        &store,
        "fake-nb100",
        Some(ProtocolKind::V20),
    )
    .unwrap();
    assert_eq!(device.connect_count, 1);
    let st = live.status(&mut device).unwrap();
    assert!(!st.recording);
    let list = live.list(&mut device).unwrap();
    assert_eq!(list[0].file_size, container.len() as u32);
    let dir = tempdir().unwrap();
    let out = dir.path().join("7.ogg");
    live.pull(&mut device, 7, Some(container.len() as u32), &out, None)
        .unwrap();
    verify_ogg_opus(&fs::read(&out).unwrap()).unwrap();
    live.list(&mut device).unwrap();
    live.close(&mut device).unwrap();
    assert_eq!(device.connect_count, 1);
    assert!(!device.sent_cmd(30));
}
