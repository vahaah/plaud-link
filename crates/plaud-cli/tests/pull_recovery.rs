use plaud_cli::{
    pair, pull, pull_with_protocol, write_receipt, FakeDevice, FakeDeviceV20, MemoryKeychain,
};
use plaud_core::credentials::SecretBytes;
use plaud_core::ogg::{pack_ogg_opus, verify_ogg_opus};
use plaud_core::protocol_v20::encrypt_container;
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::PrivateKey;
use std::fs;
use tempfile::tempdir;

fn token() -> SecretBytes {
    SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec())
}

fn raw_frames(n: usize) -> Vec<u8> {
    vec![0x11; n * 80]
}

#[test]
fn pull_without_size_resolves_listed_length() {
    let mut device = FakeDevice::new(raw_frames(3), 7);
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let dir = tempdir().unwrap();
    let out = dir.path().join("7.ogg");
    pull_with_protocol(&mut device, &store, "fake-nb100", 7, None, &out, None).unwrap();
    verify_ogg_opus(&fs::read(&out).unwrap()).unwrap();
}

#[test]
fn pull_without_size_errors_when_session_missing() {
    let mut device = FakeDevice::new(raw_frames(1), 7);
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let dir = tempdir().unwrap();
    let out = dir.path().join("9.ogg");
    let err =
        pull_with_protocol(&mut device, &store, "fake-nb100", 9, None, &out, None).unwrap_err();
    assert!(err.to_string().contains("session 9 is not listed"), "{err}");
}

#[test]
fn duplicate_retransmit_still_writes_verified_ogg() {
    let mut device = FakeDevice::new(raw_frames(3), 7);
    device.retransmit_last = true;
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let dir = tempdir().unwrap();
    let out = dir.path().join("rec.ogg");
    pull(&mut device, &store, "fake-nb100", 7, 240, &out).unwrap();
    verify_ogg_opus(&fs::read(&out).unwrap()).unwrap();
}

#[test]
fn gap_recovery_drains_stop_ack_across_a_long_window() {
    let mut device = FakeDevice::new(raw_frames(100), 7);
    device.drop_offset = Some(80);
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let dir = tempdir().unwrap();
    let out = dir.path().join("long.ogg");
    pull(&mut device, &store, "fake-nb100", 7, 8000, &out).unwrap();
    verify_ogg_opus(&fs::read(&out).unwrap()).unwrap();
}

#[test]
fn second_device_cannot_overwrite_another_devices_backup() {
    let dir = tempdir().unwrap();
    let out = dir.path().join("7.ogg");
    let ogg = pack_ogg_opus(&raw_frames(2)).unwrap();
    fs::write(&out, &ogg).unwrap();
    write_receipt(&out, "other-device", 7, 160, &ogg).unwrap();
    let before = fs::read(&out).unwrap();

    let mut device = FakeDevice::new(raw_frames(2), 7);
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let err = pull(&mut device, &store, "fake-nb100", 7, 160, &out).unwrap_err();
    assert!(
        err.to_string()
            .contains("refusing to overwrite backup from another device"),
        "{err}"
    );
    assert_eq!(fs::read(&out).unwrap(), before);
}

#[test]
fn mid_transfer_gap_stops_and_restarts_from_pos() {
    let mut device = FakeDevice::new(raw_frames(4), 7);
    device.drop_offset = Some(80);
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let dir = tempdir().unwrap();
    let out = dir.path().join("rec.ogg");
    pull(&mut device, &store, "fake-nb100", 7, 320, &out).unwrap();
    verify_ogg_opus(&fs::read(&out).unwrap()).unwrap();
    assert!(device.sent_cmd(29));
    assert!(!device.sent_cmd(30));
    assert_eq!(device.connect_count, 2); // pair + pull; recovery stays on the pull connection
}

#[test]
fn sync_refused_status_is_a_clear_error() {
    let mut device = FakeDevice::new(raw_frames(2), 7);
    device.refuse_sync = true;
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let dir = tempdir().unwrap();
    let out = dir.path().join("rec.ogg");
    let err = pull(&mut device, &store, "fake-nb100", 7, 160, &out).unwrap_err();
    assert!(
        err.to_string().contains("device refused sync, status=1"),
        "{err}"
    );
}

#[test]
fn v20_gap_recovery_and_sync_refused() {
    let private = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let public = private.to_public_key();
    let ogg = pack_ogg_opus(&raw_frames(4)).unwrap();
    let container = encrypt_container(&public, &[3u8; 32], &[4u8; 12], &ogg).unwrap();
    let mut store = MemoryKeychain::new();
    let pem = private.to_pkcs8_pem(LineEnding::LF).unwrap();
    let sn = [0x22u8; 256];
    let hexed = sn.iter().map(|b| format!("{b:02x}")).collect::<String>();
    plaud_cli::provision(&mut store, "fake-nb100", hexed.as_bytes(), pem.as_bytes()).unwrap();

    let mut device = FakeDeviceV20::new(container.clone(), 7, private.clone());
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    device.drop_offset = Some(80);
    let dir = tempdir().unwrap();
    let out = dir.path().join("v20.ogg");
    pull(
        &mut device,
        &store,
        "fake-nb100",
        7,
        container.len() as u32,
        &out,
    )
    .unwrap();
    verify_ogg_opus(&fs::read(&out).unwrap()).unwrap();
    assert!(!device.sent_cmd(30));

    let mut refused = FakeDeviceV20::new(container.clone(), 7, private);
    pair(&mut refused, &mut store, "fake-nb100", token()).unwrap();
    refused.refuse_sync = true;
    let err = pull(
        &mut refused,
        &store,
        "fake-nb100",
        7,
        container.len() as u32,
        &dir.path().join("nope.ogg"),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("device refused sync, status=1"),
        "{err}"
    );
}
