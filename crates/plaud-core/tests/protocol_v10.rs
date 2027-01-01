use plaud_core::advertisement::{
    encode_advertisement, parse_advertisement, Advertisement, MANUFACTURER_ID,
};
use plaud_core::command::{decode_handshake_response, Command};
use plaud_core::credentials::{CredentialStore, MemoryCredentialStore, SecretBytes};
use plaud_core::frame::{decode_frame, encode_command};
use plaud_core::protocol_v10::{ProtocolV10, State};

fn fixture_advertisement() -> Vec<u8> {
    encode_advertisement(&Advertisement {
        model: 888,
        serial: *b"SYNTH001",
        port_version: 10,
        bound: false,
    })
}

#[test]
fn advertisement_fixture_matches_model_serial_port_version() {
    let bytes = fixture_advertisement();
    let parsed = parse_advertisement(MANUFACTURER_ID, &bytes).unwrap();
    assert_eq!(parsed.model, 888);
    assert_eq!(&parsed.serial, b"SYNTH001");
    assert_eq!(parsed.port_version, 10);
}

#[test]
fn commands_round_trip() {
    let token = *b"0123456789abcdef0123456789abcdef";
    let cmds = [
        Command::Handshake { token },
        Command::Depair {
            clear_storage: false,
        },
        Command::Pull {
            session_id: 7,
            last_position: 80,
            file_size: 160,
        },
        Command::Stop,
        Command::Delete { session_id: 7 },
        Command::Status,
        Command::Storage,
        Command::SettingsRead { setting: 24 },
    ];
    for cmd in cmds {
        let encoded = cmd.encode();
        let decoded = Command::decode(&encoded).unwrap();
        assert_eq!(decoded, cmd);
    }
}

#[test]
fn connection_sequence_advances_states() {
    let mut sm = ProtocolV10::new();
    assert_eq!(sm.state, State::Disconnected);
    sm.on_connected().unwrap();
    assert_eq!(sm.state, State::Connected);
    let mut store = MemoryCredentialStore::new();
    store
        .put(
            "dev",
            SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec()),
        )
        .unwrap();
    sm.bind(&store, "dev").unwrap();
    let rsp = encode_command(1, &[0, 10, 0]);
    sm.on_handshake_response(&rsp).unwrap();
    assert_eq!(sm.state, State::Handshaked);
    sm.start_pull(1, 0, 80).unwrap();
    assert_eq!(sm.state, State::Transferring);
}

#[test]
fn depair_without_confirmation_emits_no_cmd5() {
    let mut sm = ProtocolV10::new();
    sm.on_connected().unwrap();
    sm.depair(false, false).unwrap();
    assert!(sm.writes().is_empty());
}

#[test]
fn handshake_response_decodes() {
    let rsp = encode_command(1, &[0, 10, 0]);
    let decoded = decode_handshake_response(&rsp).unwrap();
    assert_eq!(decoded.status, 0);
    assert_eq!(decoded.protocol_version, 10);
    let frame = decode_frame(&rsp).unwrap();
    assert_eq!(frame.command, 1);
}
