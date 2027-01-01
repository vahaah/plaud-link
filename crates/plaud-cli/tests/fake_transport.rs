use plaud_cli::{delete, list, pair, pull, scan_lines, status, FakeDevice, MemoryKeychain};
use plaud_core::credentials::{contains_secret, SecretBytes};
use plaud_core::ogg::verify_ogg_opus;
use std::fs;
use tempfile::tempdir;

fn token() -> SecretBytes {
    SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec())
}

fn raw_frames(n: usize) -> Vec<u8> {
    vec![0x11; n * 80]
}

#[test]
fn scan_lists_model_and_port_version_without_serial() {
    let mut device = FakeDevice::new(raw_frames(2), 7);
    let lines = scan_lines(&mut device).unwrap();
    assert_eq!(lines, vec!["id=fake-nb100 model=NB-100 portVersion=10"]);
    assert!(!lines[0].contains("SYNTH001"));
}

#[test]
fn pair_status_list_against_fake_device() {
    let mut device = FakeDevice::new(raw_frames(2), 7);
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let st = status(&mut device, &store, "fake-nb100").unwrap();
    assert!(st.contains("recording=false"));
    let listing = list(&mut device, &store, "fake-nb100").unwrap();
    assert!(listing.contains("session=7"));
    assert!(listing.contains("size=160"));
}

#[test]
fn pull_writes_verified_ogg_and_never_deletes() {
    let mut device = FakeDevice::new(raw_frames(3), 7);
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let dir = tempdir().unwrap();
    let out = dir.path().join("rec.ogg");
    pull(&mut device, &store, "fake-nb100", 7, 240, &out).unwrap();
    let bytes = fs::read(&out).unwrap();
    verify_ogg_opus(&bytes).unwrap();
    assert!(!device.sent_cmd(30));
    assert!(device.recordings.contains_key(&7));
    let log = format!("pulled {}", out.display());
    assert!(!contains_secret(log.as_bytes(), &token()));
    assert!(!contains_secret(&bytes, &token()));
}

#[test]
fn interrupted_pull_resumes_to_identical_ogg() {
    let raw = raw_frames(4);
    let dir = tempdir().unwrap();
    let out_full = dir.path().join("full.ogg");
    let mut full = FakeDevice::new(raw.clone(), 7);
    let mut store = MemoryKeychain::new();
    pair(&mut full, &mut store, "fake-nb100", token()).unwrap();
    pull(&mut full, &store, "fake-nb100", 7, 320, &out_full).unwrap();

    let out_resume = dir.path().join("resume.ogg");
    let mut interrupted = FakeDevice::new(raw, 7);
    pair(&mut interrupted, &mut store, "fake-nb100", token()).unwrap();
    interrupted.interrupt_after(3); // handshake notify + a couple of data packets
    let err = pull(&mut interrupted, &store, "fake-nb100", 7, 320, &out_resume);
    assert!(err.is_err());
    interrupted.interrupt_after = None;
    pull(&mut interrupted, &store, "fake-nb100", 7, 320, &out_resume).unwrap();
    let a = fs::read(&out_full).unwrap();
    let b = fs::read(&out_resume).unwrap();
    assert_eq!(a, b);
}

#[test]
fn delete_without_confirmation_sends_no_cmd30() {
    let mut device = FakeDevice::new(raw_frames(1), 7);
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let msg = delete(&mut device, &store, "fake-nb100", 7, false, None, None).unwrap();
    assert!(msg.contains("--yes"));
    assert!(!device.sent_cmd(30));
}
