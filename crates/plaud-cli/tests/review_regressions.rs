use plaud_cli::{delete, pair, probe_note, pull, scan_lines, FakeDevice, MemoryKeychain};
use plaud_core::advertisement::{encode_advertisement, Advertisement};
use plaud_core::credentials::{CredentialStore, SecretBytes};
use plaud_core::ogg::pack_ogg_opus;
use sha2::{Digest, Sha256};
use std::fs;
use tempfile::tempdir;

fn token() -> SecretBytes {
    SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec())
}

fn raw_frames(n: usize, fill: u8) -> Vec<u8> {
    vec![fill; n * 80]
}

fn paired_device(raw: Vec<u8>, session: u32) -> (FakeDevice, MemoryKeychain) {
    let mut device = FakeDevice::new(raw, session);
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    (device, store)
}

#[test]
fn keyring_manifest_enables_native_credential_stores() {
    let manifest = include_str!("../Cargo.toml");
    assert!(
        manifest.contains("apple-native"),
        "macOS/iOS builds must enable apple-native"
    );
    assert!(
        manifest.contains("windows-native"),
        "Windows builds must enable windows-native"
    );
    assert!(
        manifest.contains("linux-native-sync-persistent")
            || manifest.contains("sync-secret-service"),
        "Linux builds must enable a persistent native store"
    );
    assert!(
        !manifest.contains("keyring = \"3\""),
        "bare keyring dependency falls back to the mock store"
    );
}

#[test]
fn scan_output_includes_device_id_and_omits_serial() {
    let mut device = FakeDevice::new(raw_frames(1, 0x11), 7);
    let lines = scan_lines(&mut device).unwrap();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("id=fake-nb100"), "{}", lines[0]);
    assert!(lines[0].contains("model=NB-100"));
    assert!(lines[0].contains("portVersion=10"));
    assert!(!lines[0].contains("SYNTH001"));
}

fn device_with_port_version(port_version: u16) -> FakeDevice {
    let mut device = FakeDevice::new(raw_frames(1, 0x11), 7);
    device.manufacturer_data = encode_advertisement(&Advertisement {
        model: 888,
        serial: *b"SYNTH001",
        port_version,
        bound: true,
    });
    device
}

#[test]
fn probe_selects_protocol_from_numeric_port_version() {
    let cases = [
        (2, "ProtocolV10"),
        (10, "ProtocolV10"),
        (11, "ProtocolV10"),
        (19, "ProtocolV10"),
        (20, "ProtocolV20"),
        (0, "unreadable"),
        (30, "unreadable"),
    ];
    for (version, branch) in cases {
        let mut device = device_with_port_version(version);
        let note = probe_note(&mut device).unwrap();
        assert!(note.contains(&format!("portVersion={version}")), "{note}");
        assert!(
            note.contains(&format!("branch={branch}")),
            "portVersion {version} should map to {branch}, got {note}"
        );
    }
}

#[test]
fn failed_pair_preserves_existing_credential() {
    let mut device = FakeDevice::new(raw_frames(1, 0x11), 7);
    let mut store = MemoryKeychain::new();
    pair(&mut device, &mut store, "fake-nb100", token()).unwrap();
    let before = store.get("fake-nb100").unwrap().unwrap();

    device.token = *b"ffffffffffffffffffffffffffffffff";
    let err = pair(
        &mut device,
        &mut store,
        "fake-nb100",
        SecretBytes::new(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec()),
    );
    assert!(err.is_err());
    let after = store.get("fake-nb100").unwrap().unwrap();
    assert_eq!(before.expose(), after.expose());
}

#[test]
fn delete_refuses_empty_ogg_backup() {
    let (mut device, store) = paired_device(raw_frames(2, 0x11), 7);
    let empty = pack_ogg_opus(&[]).unwrap();
    let err = delete(
        &mut device,
        &store,
        "fake-nb100",
        7,
        true,
        Some(&empty),
        None,
    );
    assert!(err.is_err(), "empty Ogg must not authorize CMD 30");
    assert!(!device.sent_cmd(30));
}

#[test]
fn delete_refuses_ogg_from_another_session() {
    let dir = tempdir().unwrap();
    let out_a = dir.path().join("a.ogg");
    let (mut device_a, store) = paired_device(raw_frames(2, 0x11), 7);
    pull(&mut device_a, &store, "fake-nb100", 7, 160, &out_a).unwrap();
    let ogg_a = fs::read(&out_a).unwrap();

    let mut device_b = FakeDevice::new(raw_frames(2, 0x22), 8);
    pair(
        &mut device_b,
        &mut store_clone(&store),
        "fake-nb100",
        token(),
    )
    .ok();
    let mut store_b = MemoryKeychain::new();
    pair(&mut device_b, &mut store_b, "fake-nb100", token()).unwrap();
    let receipt_a = {
        let mut p = out_a.as_os_str().to_os_string();
        p.push(".receipt");
        std::path::PathBuf::from(p)
    };
    let err = delete(
        &mut device_b,
        &store_b,
        "fake-nb100",
        8,
        true,
        Some(&ogg_a),
        Some(receipt_a.as_path()),
    );
    assert!(
        err.is_err(),
        "backup of session 7 must not delete session 8"
    );
    assert!(!device_b.sent_cmd(30));
}

fn store_clone(store: &MemoryKeychain) -> MemoryKeychain {
    let mut copy = MemoryKeychain::new();
    if let Ok(Some(secret)) = store.get("fake-nb100") {
        copy.put("fake-nb100", secret).unwrap();
    }
    copy
}

#[test]
fn delete_refuses_when_device_is_recording() {
    let (mut device, store) = paired_device(raw_frames(2, 0x11), 7);
    let dir = tempdir().unwrap();
    let out = dir.path().join("rec.ogg");
    pull(&mut device, &store, "fake-nb100", 7, 160, &out).unwrap();
    let ogg = fs::read(&out).unwrap();
    device.recording_active = true;
    let receipt = {
        let mut p = out.as_os_str().to_os_string();
        p.push(".receipt");
        std::path::PathBuf::from(p)
    };
    let err = delete(
        &mut device,
        &store,
        "fake-nb100",
        7,
        true,
        Some(&ogg),
        Some(receipt.as_path()),
    );
    assert!(err.is_err());
    assert!(!device.sent_cmd(30));
}

#[test]
fn pull_refuses_partial_from_another_session() {
    let dir = tempdir().unwrap();
    let out = dir.path().join("rec.ogg");
    let (mut device_a, store) = paired_device(raw_frames(4, 0x11), 7);
    device_a.interrupt_after(4);
    assert!(pull(&mut device_a, &store, "fake-nb100", 7, 320, &out).is_err());

    let mut device_b = FakeDevice::new(raw_frames(4, 0x22), 8);
    pair(
        &mut device_b,
        &mut store_clone(&store),
        "fake-nb100",
        token(),
    )
    .ok();
    let mut store_b = MemoryKeychain::new();
    pair(&mut device_b, &mut store_b, "fake-nb100", token()).unwrap();
    let err = pull(&mut device_b, &store_b, "fake-nb100", 8, 320, &out);
    assert!(
        err.is_err(),
        "partial bytes from session 7 must not prefix session 8"
    );
}

#[test]
fn interrupted_pull_appends_partial_bytes() {
    let dir = tempdir().unwrap();
    let out = dir.path().join("rec.ogg");
    let (mut device, store) = paired_device(raw_frames(4, 0x11), 7);
    device.interrupt_after(4);
    assert!(pull(&mut device, &store, "fake-nb100", 7, 320, &out).is_err());
    let part = dir.path().join("rec.ogg.part");
    let first = fs::read(&part).unwrap();
    assert!(!first.is_empty());
    let first_len = first.len();

    device.interrupt_after = Some(2);
    let _ = pull(&mut device, &store, "fake-nb100", 7, 320, &out);
    let second = fs::read(&part).unwrap();
    assert!(
        second.starts_with(&first),
        "resume must keep previously appended prefix"
    );
    assert!(second.len() >= first_len);
}

#[test]
fn pull_refuses_size_that_understates_listed_recording() {
    let dir = tempdir().unwrap();
    let out = dir.path().join("trunc.ogg");
    let (mut device, store) = paired_device(raw_frames(2, 0x11), 7);
    let err = pull(&mut device, &store, "fake-nb100", 7, 80, &out);
    assert!(
        err.is_err(),
        "caller size 80 must not complete a 160-byte listed recording"
    );
    assert!(
        !out.exists(),
        "truncated pull must not write a certified backup"
    );
    let receipt = {
        let mut p = out.as_os_str().to_os_string();
        p.push(".receipt");
        std::path::PathBuf::from(p)
    };
    assert!(!receipt.exists());
    assert!(device.recordings.contains_key(&7));
    assert!(!device.sent_cmd(30));
}

#[test]
fn delete_refuses_backup_shorter_than_listed_recording() {
    let dir = tempdir().unwrap();
    let out = dir.path().join("trunc.ogg");
    let (mut device, store) = paired_device(raw_frames(2, 0x11), 7);
    let ogg = pack_ogg_opus(&raw_frames(1, 0x11)).unwrap();
    fs::write(&out, &ogg).unwrap();
    let receipt = {
        let mut p = out.as_os_str().to_os_string();
        p.push(".receipt");
        std::path::PathBuf::from(p)
    };
    let digest = Sha256::digest(&ogg)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    fs::write(
        &receipt,
        format!("device=fake-nb100\nsession=7\nraw_len=80\nsha256={digest}\n"),
    )
    .unwrap();
    let err = delete(
        &mut device,
        &store,
        "fake-nb100",
        7,
        true,
        Some(&ogg),
        Some(receipt.as_path()),
    );
    assert!(
        err.is_err(),
        "a one-frame backup must not delete a two-frame listed session"
    );
    assert!(!device.sent_cmd(30));
    assert_eq!(device.recordings.get(&7).map(Vec::len), Some(160));
}
