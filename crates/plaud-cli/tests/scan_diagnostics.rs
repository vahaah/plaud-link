use anyhow::{anyhow, Result};
use plaud_cli::{
    probe_note, redact_manufacturer_payload, scan_all_lines, scan_lines, FakeDevice, ScanHit,
    Transport, PLAUD_SERVICE_UUID,
};
use plaud_core::advertisement::{
    encode_advertisement, Advertisement, MANUFACTURER_ID, NORDIC_MANUFACTURER_ID,
};

struct Hits(Vec<ScanHit>);

impl Transport for Hits {
    fn scan(&mut self) -> Result<Vec<ScanHit>> {
        Ok(self.0.clone())
    }
    fn connect(&mut self, _id: &str) -> Result<()> {
        Err(anyhow!("scan-only transport"))
    }
    fn write(&mut self, _bytes: &[u8]) -> Result<()> {
        Err(anyhow!("scan-only transport"))
    }
    fn notify(&mut self) -> Result<Vec<u8>> {
        Err(anyhow!("scan-only transport"))
    }
    fn disconnect(&mut self) -> Result<()> {
        Ok(())
    }
}

fn hit(
    id: &str,
    local_name: Option<&str>,
    services: &[&str],
    manufacturer_entries: Vec<(u16, Vec<u8>)>,
) -> ScanHit {
    ScanHit {
        id: id.into(),
        local_name: local_name.map(str::to_string),
        services: services.iter().map(|s| (*s).to_string()).collect(),
        manufacturer_entries,
        rssi: None,
    }
}

fn serial_payload() -> Vec<u8> {
    encode_advertisement(&Advertisement {
        model: 888,
        serial: *b"SERIAL!!",
        port_version: 10,
        bound: true,
    })
}

fn assert_no_serial(text: &str) {
    assert!(!text.contains("SERIAL!!"), "{text}");
    assert!(!text.contains("53455249414c2121"), "{text}");
    assert!(!text.contains("SYNTH001"), "{text}");
}

#[test]
fn scan_all_with_zero_peripherals_prints_summary() {
    let mut hits = Hits(Vec::new());
    let lines = scan_all_lines(&mut hits).unwrap();
    assert_eq!(
        lines,
        vec![
            "peripherals=0 (check Bluetooth permission and ensure the recorder is awake and disconnected from iPhone)"
        ]
    );
}

#[test]
fn scan_all_redacts_serial_bytes() {
    let payload = serial_payload();
    assert_eq!(&payload[9..17], b"SERIAL!!");
    let mut hits = Hits(vec![hit(
        "dev-1",
        Some("Headset"),
        &[],
        vec![(0x004C, payload.clone()), (MANUFACTURER_ID, payload)],
    )]);
    let lines = scan_all_lines(&mut hits).unwrap();
    let joined = lines.join("\n");
    assert!(joined.contains("peripherals=1"), "{joined}");
    assert!(joined.contains("id=dev-1"), "{joined}");
    assert!(joined.contains("name=Headset"), "{joined}");
    assert!(joined.contains("len=27"), "{joined}");
    assert!(joined.contains("head=007803"), "{joined}");
    assert!(joined.contains("tail=010a00"), "{joined}");
    assert_no_serial(&joined);
}

#[test]
fn redact_short_or_ambiguous_payloads() {
    let short = b"SERIAL!!xx";
    let summary = redact_manufacturer_payload(short);
    assert_eq!(summary, "len=10,redacted");
    assert_no_serial(&summary);
}

#[test]
fn scan_hit_debug_redacts_manufacturer_bytes() {
    let payload = serial_payload();
    let debug = format!(
        "{:?}",
        hit(
            "dev-1",
            Some("PLAUD NOTE"),
            &[PLAUD_SERVICE_UUID],
            vec![(MANUFACTURER_ID, payload)],
        )
    );
    assert!(debug.contains("[redacted]"), "{debug}");
    assert_no_serial(&debug);
}

#[test]
fn scan_and_probe_match_service_uuid_without_manufacturer_data() {
    let mut hits = Hits(vec![hit(
        "svc-1",
        Some("Recorder"),
        &["00001910-0000-1000-8000-00805F9B34FB"],
        Vec::new(),
    )]);
    let lines = scan_lines(&mut hits).unwrap();
    assert_eq!(
        lines,
        vec!["id=svc-1 name=Recorder model=unknown portVersion=unreadable mfg=[]"]
    );
    let note = probe_note(&mut hits).unwrap();
    assert_eq!(
        note,
        "id=svc-1 model=unknown portVersion=unreadable branch=unreadable candidate_name=Recorder mfg=[]"
    );
    assert_no_serial(&note);
}

#[test]
fn scan_and_probe_match_plaud_local_name_without_manufacturer_data() {
    let mut hits = Hits(vec![hit(
        "name-1",
        Some("PLAUD NOTE"),
        &[],
        vec![(0x00E0, vec![0x01, 0x02, 0x03])],
    )]);
    let lines = scan_lines(&mut hits).unwrap();
    assert_eq!(
        lines,
        vec!["id=name-1 name=PLAUD NOTE model=unknown portVersion=unreadable mfg=[0x00E0(len=3)]"]
    );
    let note = probe_note(&mut hits).unwrap();
    assert!(note.contains("candidate_name=PLAUD NOTE"), "{note}");
    assert!(note.contains("mfg=[0x00E0(len=3)]"), "{note}");
    assert!(note.contains("portVersion=unreadable"), "{note}");
    assert_no_serial(&lines.join("\n"));
    assert_no_serial(&note);
}

#[test]
fn default_scan_ignores_unrelated_peripherals() {
    let mut hits = Hits(vec![hit(
        "other",
        Some("Keyboard"),
        &["0000180f-0000-1000-8000-00805f9b34fb"],
        vec![(0x004C, vec![0x11, 0x22])],
    )]);
    assert!(scan_lines(&mut hits).unwrap().is_empty());
    assert_eq!(
        probe_note(&mut hits).unwrap(),
        "model=unknown portVersion=unreadable branch=unreadable"
    );
}

fn live_nb100_v20_payload() -> Vec<u8> {
    let mut bytes = encode_advertisement(&Advertisement {
        model: 888,
        serial: *b"SYNTH001",
        port_version: 20,
        bound: false,
    });
    bytes[0] = 0x02;
    bytes
}

#[test]
fn scan_and_probe_parse_nordic_0059_plaud_note() {
    let payload = live_nb100_v20_payload();
    assert_eq!(payload.len(), 27);
    let mut hits = Hits(vec![hit(
        "note-1",
        Some("PLAUD_NOTE"),
        &[],
        vec![(NORDIC_MANUFACTURER_ID, payload)],
    )]);
    let lines = scan_lines(&mut hits).unwrap();
    assert_eq!(lines, vec!["id=note-1 model=NB-100 portVersion=20"]);
    assert!(!lines[0].contains("model=unknown"), "{}", lines[0]);
    assert!(!lines[0].contains("candidate_name"), "{}", lines[0]);
    assert_no_serial(&lines[0]);
    let note = probe_note(&mut hits).unwrap();
    assert_eq!(
        note,
        "id=note-1 model=NB-100 portVersion=20 branch=ProtocolV20"
    );
    assert!(!note.contains("candidate_name"), "{note}");
    assert_no_serial(&note);
}

#[test]
fn scan_and_probe_parse_legacy_005d() {
    let mut hits = Hits(vec![hit(
        "note-d",
        Some("PLAUD_NOTE"),
        &[],
        vec![(
            MANUFACTURER_ID,
            encode_advertisement(&Advertisement {
                model: 888,
                serial: *b"SYNTH001",
                port_version: 10,
                bound: true,
            }),
        )],
    )]);
    assert_eq!(
        scan_lines(&mut hits).unwrap(),
        vec!["id=note-d model=NB-100 portVersion=10"]
    );
    assert_eq!(
        probe_note(&mut hits).unwrap(),
        "id=note-d model=NB-100 portVersion=10 branch=ProtocolV10"
    );
}

#[test]
fn scan_and_probe_keep_005d_output_format() {
    let mut device = FakeDevice::new(vec![0x11; 80], 7);
    let lines = scan_lines(&mut device).unwrap();
    assert_eq!(lines, vec!["id=fake-nb100 model=NB-100 portVersion=10"]);
    assert_no_serial(&lines[0]);
    let note = probe_note(&mut device).unwrap();
    assert_eq!(
        note,
        "id=fake-nb100 model=NB-100 portVersion=10 branch=ProtocolV10"
    );
    assert_no_serial(&note);
}

#[test]
fn probe_prefers_parseable_0059_over_name_only_candidate() {
    let mut hits = Hits(vec![
        hit("name-1", Some("PLAUD_NOTE"), &[], Vec::new()),
        hit(
            "mfg-1",
            Some("PLAUD_NOTE"),
            &[],
            vec![(NORDIC_MANUFACTURER_ID, live_nb100_v20_payload())],
        ),
    ]);
    assert_eq!(
        probe_note(&mut hits).unwrap(),
        "id=mfg-1 model=NB-100 portVersion=20 branch=ProtocolV20"
    );
}

#[test]
fn scan_and_probe_reject_unrelated_manufacturer_id() {
    let mut hits = Hits(vec![hit(
        "other-mfg",
        Some("Headset"),
        &[],
        vec![(0x004C, live_nb100_v20_payload())],
    )]);
    assert!(scan_lines(&mut hits).unwrap().is_empty());
    assert_eq!(
        probe_note(&mut hits).unwrap(),
        "model=unknown portVersion=unreadable branch=unreadable"
    );
}

#[test]
fn probe_prefers_parseable_005d_over_name_only_candidate() {
    let mut hits = Hits(vec![
        hit("name-1", Some("PLAUD NOTE"), &[], Vec::new()),
        hit(
            "mfg-1",
            None,
            &[],
            vec![(
                MANUFACTURER_ID,
                encode_advertisement(&Advertisement {
                    model: 888,
                    serial: *b"SYNTH001",
                    port_version: 10,
                    bound: true,
                }),
            )],
        ),
    ]);
    assert_eq!(
        probe_note(&mut hits).unwrap(),
        "id=mfg-1 model=NB-100 portVersion=10 branch=ProtocolV10"
    );
}
