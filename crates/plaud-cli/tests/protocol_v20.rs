use plaud_cli::{delete, list, pair, provision, pull, status, FakeDeviceV20, MemoryKeychain};
use plaud_core::credentials::{contains_secret, CredentialStore, SecretBytes};
use plaud_core::ogg::{pack_ogg_opus, verify_ogg_opus};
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

fn frames(n: usize) -> Vec<u8> {
    vec![0xB8; n * 80]
}

fn setup() -> (PrivateKey, FakeDeviceV20, MemoryKeychain, Vec<u8>) {
    let private = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let public = private.to_public_key();
    let ogg = pack_ogg_opus(&frames(3)).unwrap();
    let container = encrypt_container(&public, &[3u8; 32], &[4u8; 12], &ogg).unwrap();
    let device = FakeDeviceV20::new(container.clone(), 7, private.clone());
    let store = MemoryKeychain::new();
    (private, device, store, container)
}

fn provision_store(store: &mut MemoryKeychain, private: &PrivateKey, sn: &[u8]) {
    let pem = private.to_pkcs8_pem(LineEnding::LF).unwrap();
    let hexed = sn.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let out = provision(store, "fake-nb100", hexed.as_bytes(), pem.as_bytes()).unwrap();
    assert_eq!(out, "provisioned");
    assert!(!out.contains(&hexed));
    assert!(!contains_secret(
        out.as_bytes(),
        &SecretBytes::new(sn.to_vec())
    ));
}

#[test]
fn provision_stores_credentials_without_printing_secrets() {
    let (private, _device, mut store, _) = setup();
    let sn = vec![0x11; 256];
    provision_store(&mut store, &private, &sn);
    let stored_sn = store
        .get(&v20_sn_sign_store_key("fake-nb100"))
        .unwrap()
        .unwrap();
    let stored_pem = store
        .get(&v20_private_key_store_key("fake-nb100"))
        .unwrap()
        .unwrap();
    assert_eq!(stored_sn.expose().len(), 512);
    assert!(std::str::from_utf8(stored_pem.expose())
        .unwrap()
        .contains("BEGIN"));
    let debug = format!("{:?}", stored_sn);
    assert!(debug.contains("redacted"));
    assert!(!contains_secret(debug.as_bytes(), &SecretBytes::new(sn)));
}

#[test]
fn provision_rejects_invalid_pem() {
    let mut store = MemoryKeychain::new();
    let err = provision(&mut store, "fake-nb100", b"aa", b"not-a-private-key");
    assert!(err.is_err());
}

#[test]
fn v20_status_list_pull_and_guarded_delete() {
    let (private, mut device, mut store, container) = setup();
    provision_store(&mut store, &private, &[0x22; 256]);
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let st = status(&mut device, &store, "fake-nb100").unwrap();
    assert!(st.contains("recording=false"));
    let listing = list(&mut device, &store, "fake-nb100").unwrap();
    assert!(listing.contains("session=7"));
    assert!(listing.contains(&format!("size={}", container.len())));

    let dir = tempdir().unwrap();
    let out = dir.path().join("rec.ogg");
    pull(
        &mut device,
        &store,
        "fake-nb100",
        7,
        container.len() as u32,
        &out,
    )
    .unwrap();
    let bytes = fs::read(&out).unwrap();
    verify_ogg_opus(&bytes).unwrap();
    assert!(!device.sent_cmd(30));
    assert!(device.recordings.contains_key(&7));

    let refused = delete(&mut device, &store, "fake-nb100", 7, false, None, None).unwrap();
    assert!(refused.contains("--yes"));
    assert!(!device.sent_cmd(30));

    let receipt = dir.path().join("rec.ogg.receipt");
    let deleted = delete(
        &mut device,
        &store,
        "fake-nb100",
        7,
        true,
        Some(&bytes),
        Some(receipt.as_path()),
    )
    .unwrap();
    assert_eq!(deleted, "deleted");
    assert!(device.sent_cmd(30));
}

#[test]
fn v20_interrupted_pull_resumes_decrypts_and_never_deletes() {
    let (private, _device, mut store, container) = setup();
    provision_store(&mut store, &private, &[0x33; 256]);
    let dir = tempdir().unwrap();
    let out_full = dir.path().join("full.ogg");
    let mut full = FakeDeviceV20::new(container.clone(), 7, private.clone());
    pair(&mut full, &mut store, "fake-nb100", token()).unwrap();
    pull(
        &mut full,
        &store,
        "fake-nb100",
        7,
        container.len() as u32,
        &out_full,
    )
    .unwrap();

    let out_resume = dir.path().join("resume.ogg");
    let mut interrupted = FakeDeviceV20::new(container.clone(), 7, private);
    pair(&mut interrupted, &mut store, "fake-nb100", token()).unwrap();
    interrupted.interrupt_after(8);
    let err = pull(
        &mut interrupted,
        &store,
        "fake-nb100",
        7,
        container.len() as u32,
        &out_resume,
    );
    assert!(err.is_err());
    interrupted.interrupt_after = None;
    pull(
        &mut interrupted,
        &store,
        "fake-nb100",
        7,
        container.len() as u32,
        &out_resume,
    )
    .unwrap();
    let a = fs::read(&out_full).unwrap();
    let b = fs::read(&out_resume).unwrap();
    assert_eq!(a, b);
    verify_ogg_opus(&b).unwrap();
    assert!(!interrupted.sent_cmd(30));
    assert!(interrupted.recordings.contains_key(&7));
}

#[test]
fn v20_status_and_list_ignore_unsolicited_battery_and_device_pushes() {
    let (private, mut device, mut store, _) = setup();
    device.emit_unsolicited_pushes();
    provision_store(&mut store, &private, &[0x55; 256]);
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let st = status(&mut device, &store, "fake-nb100").unwrap();
    assert!(st.contains("recording=false"));
    let listing = list(&mut device, &store, "fake-nb100").unwrap();
    assert!(listing.contains("session=7"));
}

#[test]
fn v20_public_key_request_path_lists() {
    let (private, mut device, mut store, _) = setup();
    device.require_public_key();
    provision_store(&mut store, &private, &[0x44; 256]);
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let listing = list(&mut device, &store, "fake-nb100").unwrap();
    assert!(listing.contains("session=7"));
}

#[test]
fn v10_commands_remain_backward_compatible() {
    let mut device = plaud_cli::FakeDevice::new(vec![0x11; 160], 7);
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let listing = list(&mut device, &store, "fake-nb100").unwrap();
    assert!(listing.contains("session=7"));
}
