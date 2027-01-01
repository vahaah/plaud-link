use plaud_core::advertisement::{
    encode_advertisement, is_plaud_manufacturer_id, model_label, parse_advertisement,
    Advertisement, MANUFACTURER_ID, MANUFACTURER_IDS, NORDIC_MANUFACTURER_ID,
};
use plaud_core::protocol::select_protocol;
use plaud_core::{Error, ProtocolKind};

fn live_layout_payload(model: u16, port_version: u16) -> Vec<u8> {
    let mut bytes = encode_advertisement(&Advertisement {
        model,
        serial: *b"SYNTH001",
        port_version,
        bound: false,
    });
    bytes[0] = 0x02;
    bytes
}

#[test]
fn manufacturer_id_constants_cover_nordic_and_legacy() {
    assert_eq!(NORDIC_MANUFACTURER_ID, 0x0059);
    assert_eq!(MANUFACTURER_ID, 0x005D);
    assert_eq!(MANUFACTURER_IDS, [0x0059, 0x005D]);
    assert!(is_plaud_manufacturer_id(0x0059));
    assert!(is_plaud_manufacturer_id(0x005D));
    assert!(!is_plaud_manufacturer_id(0x004C));
    assert!(!is_plaud_manufacturer_id(0x00E0));
}

#[test]
fn parse_accepts_nordic_0059_nb100_protocol_v20() {
    let bytes = live_layout_payload(888, 20);
    assert_eq!(bytes.len(), 27);
    assert_eq!(bytes[0], 0x02);
    assert_eq!(&bytes[1..3], &[0x78, 0x03]);
    assert_eq!(&bytes[18..20], &[0x14, 0x00]);

    let parsed = parse_advertisement(NORDIC_MANUFACTURER_ID, &bytes).unwrap();
    assert_eq!(parsed.model, 888);
    assert_eq!(model_label(parsed.model), "NB-100");
    assert_eq!(parsed.port_version, 20);
    assert_eq!(
        select_protocol(parsed.port_version).unwrap(),
        ProtocolKind::V20
    );
    assert_eq!(&parsed.serial, b"SYNTH001");
}

#[test]
fn parse_accepts_legacy_005d() {
    let bytes = live_layout_payload(888, 10);
    let parsed = parse_advertisement(MANUFACTURER_ID, &bytes).unwrap();
    assert_eq!(parsed.model, 888);
    assert_eq!(parsed.port_version, 10);
    assert_eq!(
        select_protocol(parsed.port_version).unwrap(),
        ProtocolKind::V10
    );
}

#[test]
fn parse_rejects_other_manufacturer_ids() {
    let bytes = live_layout_payload(888, 20);
    for id in [0x0000, 0x004C, 0x0058, 0x005A, 0x00E0, 0xFFFF] {
        assert_eq!(
            parse_advertisement(id, &bytes).unwrap_err(),
            Error::AdvertisementId,
            "id 0x{id:04X} must be rejected"
        );
    }
}
