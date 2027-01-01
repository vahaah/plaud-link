use plaud_core::command::Command;
use plaud_core::credentials::{
    contains_secret, CredentialStore, MemoryCredentialStore, SecretBytes,
};
use plaud_core::frame::{encode_data_packet, DataPacket};
use plaud_core::ogg::{pack_ogg_opus, verify_ogg_opus, GRANULE_PER_FRAME};
use plaud_core::protocol_v10::ProtocolV10;
use plaud_core::settings::{
    auto_sync_is_disabled, plan_settings, refuse_enable_auto_sync, SettingsAction,
};
use plaud_core::transfer::{resume_transfer, TransferBuffer};
use proptest::prelude::*;

fn frames(n: usize) -> Vec<u8> {
    let mut raw = Vec::with_capacity(n * 80);
    for i in 0..n {
        raw.extend(std::iter::repeat_n((i % 251) as u8, 80));
    }
    raw
}

fn packets_for(session: u32, raw: &[u8], chunk: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < raw.len() {
        let end = (offset + chunk).min(raw.len());
        out.push(
            encode_data_packet(&DataPacket {
                session_id: session,
                offset: offset as u32,
                data: raw[offset..end].to_vec(),
            })
            .unwrap(),
        );
        offset = end;
    }
    out
}

proptest! {
    #[test]
    fn i1_1_pull_never_deletes_and_stop_is_not_delete(n in 1usize..8) {
        let mut sm = ProtocolV10::new();
        sm.on_connected().unwrap();
        let mut store = MemoryCredentialStore::new();
        store.put("d", SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec())).unwrap();
        sm.bind(&store, "d").unwrap();
        sm.take_writes();
        sm.on_handshake_response(&plaud_core::frame::encode_command(1, &[0, 10, 0])).unwrap();
        sm.start_pull(9, 0, (n * 80) as u32).unwrap();
        sm.stop_transfer().unwrap();
        let writes = sm.take_writes();
        for w in &writes {
            let cmd = Command::decode(w).unwrap();
            prop_assert_ne!(cmd.id(), 30);
        }
        prop_assert!(writes.iter().any(|w| Command::decode(w).unwrap().id() == 29));
        let refused = sm.delete(9, true, None, false, false);
        prop_assert!(refused.is_err());
        sm.recording_active = true;
        let ogg = pack_ogg_opus(&frames(1)).unwrap();
        let refused_active = sm.delete(9, true, Some(&ogg), true, true);
        prop_assert!(refused_active.is_err());
        sm.delete(9, false, Some(&ogg), true, true).unwrap();
        prop_assert!(sm.take_writes().is_empty());
    }

    #[test]
    fn i1_2_resume_matches_uninterrupted(n in 1usize..12, cut in 0usize..12) {
        let raw = frames(n);
        let cut = cut.min(n);
        let session = 42u32;
        let packets = packets_for(session, &raw, 80);
        let mut full = TransferBuffer::new(session, raw.len() as u32, Vec::new()).unwrap();
        for p in &packets {
            full.ingest(p).unwrap();
        }
        let uninterrupted = full.finish_ogg().unwrap();
        let partial = raw[..cut * 80].to_vec();
        let rest = packets_for(session, &raw[cut * 80..], 80)
            .into_iter()
            .enumerate()
            .map(|(i, pkt)| {
                let mut dp = plaud_core::frame::decode_data_packet(&pkt).unwrap();
                dp.offset = (cut * 80 + i * 80) as u32;
                encode_data_packet(&dp).unwrap()
            })
            .collect::<Vec<_>>();
        let resumed = resume_transfer(session, raw.len() as u32, partial, &rest).unwrap();
        prop_assert_eq!(resumed, uninterrupted);
    }

    #[test]
    fn i1_3_granule_is_960_times_n(n in 0usize..16) {
        let ogg = pack_ogg_opus(&frames(n)).unwrap();
        let info = verify_ogg_opus(&ogg).unwrap();
        prop_assert_eq!(info.frames, n as u64);
        prop_assert_eq!(info.final_granule, GRANULE_PER_FRAME * n as u64);
    }

    #[test]
    fn i1_4_credentials_never_appear_in_outputs(secret in proptest::collection::vec(1u8..255, 8..32)) {
        let secret = SecretBytes::new(secret);
        let mut store = MemoryCredentialStore::new();
        store.put("d", secret.clone()).unwrap();
        let mut sm = ProtocolV10::new();
        sm.on_connected().unwrap();
        sm.bind(&store, "d").unwrap();
        let log = format!("state={:?} writes={}", sm.state, sm.writes().len());
        prop_assert!(!contains_secret(log.as_bytes(), &secret));
        let ogg = pack_ogg_opus(&frames(2)).unwrap();
        prop_assert!(!contains_secret(&ogg, &secret));
        let debug = format!("{:?}", secret);
        prop_assert!(!contains_secret(debug.as_bytes(), &secret));
        prop_assert!(debug.contains("redacted"));
    }

    #[test]
    fn i1_5_auto_sync_stays_disabled_and_raw_file_warns(enable in any::<bool>()) {
        refuse_enable_auto_sync(0).unwrap();
        prop_assert!(refuse_enable_auto_sync(1).is_err());
        prop_assert!(auto_sync_is_disabled(0));
        prop_assert!(auto_sync_is_disabled(0xFFFF_FFFF));
        let plan = plan_settings(SettingsAction::DisableAutoSync).unwrap();
        match plan.command {
            Command::SettingsWrite { setting: 26, value: 0 } => {}
            other => prop_assert!(false, "unexpected {other:?}"),
        }
        if enable {
            let warn = plan_settings(SettingsAction::EnableSaveRawFile).unwrap();
            prop_assert!(warn.warning.is_some());
        }
    }
}

#[test]
fn n_zero_and_one_granule_clock() {
    for n in [0usize, 1] {
        let ogg = pack_ogg_opus(&frames(n)).unwrap();
        let info = verify_ogg_opus(&ogg).unwrap();
        assert_eq!(info.final_granule, 960 * n as u64);
    }
}

#[test]
fn corrupted_ogg_page_fails_verification() {
    let mut ogg = pack_ogg_opus(&frames(2)).unwrap();
    let last = ogg.len() - 1;
    ogg[last] ^= 0xff;
    assert!(verify_ogg_opus(&ogg).is_err());
}
