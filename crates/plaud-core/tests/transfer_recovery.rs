use plaud_core::frame::{encode_data_packet, DataPacket};
use plaud_core::transfer::{IngestOutcome, TransferBuffer};
use plaud_core::Error;

fn packet(session: u32, offset: u32, data: &[u8]) -> DataPacket {
    DataPacket {
        session_id: session,
        offset,
        data: data.to_vec(),
    }
}

#[test]
fn duplicate_packet_is_ignored_without_append() {
    let mut buf = TransferBuffer::new(7, 160, Vec::new()).unwrap();
    let first = packet(7, 0, &[0x11; 80]);
    assert_eq!(
        buf.ingest_packet(&first).unwrap(),
        IngestOutcome::Appended { done: false }
    );
    assert_eq!(buf.last_position(), 80);
    assert_eq!(buf.ingest_packet(&first).unwrap(), IngestOutcome::Duplicate);
    assert_eq!(buf.last_position(), 80);
    assert_eq!(buf.bytes, vec![0x11; 80]);
}

#[test]
fn stray_session_packet_is_ignored() {
    let mut buf = TransferBuffer::new(7, 80, Vec::new()).unwrap();
    assert_eq!(
        buf.ingest_packet(&packet(9, 0, &[0x22; 80])).unwrap(),
        IngestOutcome::IgnoredSession
    );
    assert_eq!(buf.last_position(), 0);
}

#[test]
fn gap_reports_expected_and_got_offsets() {
    let mut buf = TransferBuffer::new(7, 240, Vec::new()).unwrap();
    buf.ingest_packet(&packet(7, 0, &[0x11; 80])).unwrap();
    assert_eq!(
        buf.ingest_packet(&packet(7, 160, &[0x33; 80])).unwrap(),
        IngestOutcome::Gap {
            expected: 80,
            got: 160
        }
    );
    assert_eq!(buf.last_position(), 80);
}

#[test]
fn overrun_error_includes_exact_offsets() {
    let mut buf = TransferBuffer::new(7, 80, Vec::new()).unwrap();
    let err = buf.ingest_packet(&packet(7, 0, &[0x11; 160])).unwrap_err();
    match err {
        Error::OffsetMismatch {
            expected_offset,
            got_offset,
            data_len,
            expected_size,
        } => {
            assert_eq!(expected_offset, 0);
            assert_eq!(got_offset, 0);
            assert_eq!(data_len, 160);
            assert_eq!(expected_size, 80);
        }
        other => panic!("unexpected error {other}"),
    }
    let rendered = err.to_string();
    assert!(rendered.contains("expected_offset=0"));
    assert!(rendered.contains("got_offset=0"));
    assert!(rendered.contains("data_len=160"));
    assert!(rendered.contains("expected_size=80"));
}

#[test]
fn encoded_duplicate_bytes_do_not_advance() {
    let mut buf = TransferBuffer::new(7, 80, Vec::new()).unwrap();
    let bytes = encode_data_packet(&packet(7, 0, &[0x44; 80])).unwrap();
    assert!(buf.ingest(&bytes).unwrap());
    assert!(!buf.ingest(&bytes).unwrap());
    assert_eq!(buf.last_position(), 80);
}
