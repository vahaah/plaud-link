use plaud_core::advertisement::parse_advertisement;
use plaud_core::command::Command;
use plaud_core::ogg::{pack_ogg_opus, verify_ogg_opus};
use plaud_core::protocol::select_protocol;
use plaud_core::protocol_v10::{ProtocolV10, State};
use wasm_bindgen::prelude::*;

/// Native-testable advertisement fields. Serial bytes stay inside `plaud-core`.
pub fn parse_advertisement_fields(
    manufacturer_id: u16,
    data: &[u8],
) -> plaud_core::Result<(u16, u16, bool)> {
    let ad = parse_advertisement(manufacturer_id, data)?;
    Ok((ad.model, ad.port_version, ad.bound))
}

#[wasm_bindgen]
pub fn parse_advertisement_js(manufacturer_id: u16, data: &[u8]) -> Result<JsValue, JsValue> {
    let (model, port_version, bound) =
        parse_advertisement_fields(manufacturer_id, data).map_err(js_err)?;
    let obj = js_sys::Object::new();
    js_sys::Reflect::set(&obj, &"model".into(), &JsValue::from(model))?;
    js_sys::Reflect::set(&obj, &"portVersion".into(), &JsValue::from(port_version))?;
    js_sys::Reflect::set(&obj, &"bound".into(), &JsValue::from(bound))?;
    Ok(obj.into())
}

#[wasm_bindgen]
pub fn encode_handshake(token: &[u8]) -> Result<Vec<u8>, JsValue> {
    if token.len() != 32 {
        return Err(JsValue::from_str("token must be 32 bytes"));
    }
    let mut t = [0u8; 32];
    t.copy_from_slice(token);
    Ok(Command::Handshake { token: t }.encode())
}

#[wasm_bindgen]
pub fn encode_stop() -> Vec<u8> {
    Command::Stop.encode()
}

#[wasm_bindgen]
pub fn encode_delete(
    session_id: u32,
    confirmed: bool,
    verified_ogg: &[u8],
) -> Result<Vec<u8>, JsValue> {
    guarded_delete_frame(session_id, confirmed, verified_ogg).map_err(js_err)
}

fn guarded_delete_frame(
    session_id: u32,
    confirmed: bool,
    verified_ogg: &[u8],
) -> plaud_core::Result<Vec<u8>> {
    if !confirmed {
        return Err(plaud_core::Error::DeleteRefused);
    }
    let info = verify_ogg_opus(verified_ogg)?;
    if info.frames == 0 {
        return Err(plaud_core::Error::DeleteRefused);
    }
    Ok(Command::Delete { session_id }.encode())
}

#[wasm_bindgen]
pub fn pack_ogg(raw: &[u8]) -> Result<Vec<u8>, JsValue> {
    pack_ogg_opus(raw).map_err(js_err)
}

#[wasm_bindgen]
pub fn verify_ogg(bytes: &[u8]) -> Result<f64, JsValue> {
    let info = verify_ogg_opus(bytes).map_err(js_err)?;
    Ok(js_granule(info.final_granule))
}

/// JavaScript numbers represent every granule this protocol can produce.
/// A `u32` file size caps the sample count well below `Number.MAX_SAFE_INTEGER`.
pub fn js_granule(granule: u64) -> f64 {
    granule as f64
}

#[wasm_bindgen]
pub fn select_protocol_js(port_version: u16) -> Result<String, JsValue> {
    match select_protocol(port_version).map_err(js_err)? {
        plaud_core::ProtocolKind::V10 => Ok("v10".into()),
        plaud_core::ProtocolKind::V20 => Ok("v20".into()),
    }
}

#[wasm_bindgen]
pub struct WasmSession {
    inner: ProtocolV10,
}

#[wasm_bindgen]
impl WasmSession {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            inner: ProtocolV10::new(),
        }
    }

    pub fn state(&self) -> String {
        match self.inner.state {
            State::Disconnected => "Disconnected",
            State::Connected => "Connected",
            State::Handshaked => "Handshaked",
            State::Transferring => "Transferring",
        }
        .into()
    }

    pub fn connect(&mut self) -> Result<(), JsValue> {
        self.inner.on_connected().map_err(js_err)
    }

    pub fn handshake_ok(&mut self) -> Result<(), JsValue> {
        let rsp = plaud_core::frame::encode_command(1, &[0, 10, 0]);
        self.inner.on_handshake_response(&rsp).map_err(js_err)
    }

    pub fn start_pull(
        &mut self,
        session_id: u32,
        last: u32,
        size: u32,
    ) -> Result<Vec<u8>, JsValue> {
        self.inner
            .start_pull(session_id, last, size)
            .map_err(js_err)?;
        let mut writes = self.inner.take_writes();
        writes.pop().ok_or_else(|| JsValue::from_str("no write"))
    }

    pub fn stop(&mut self) -> Result<Vec<u8>, JsValue> {
        self.inner.stop_transfer().map_err(js_err)?;
        let mut writes = self.inner.take_writes();
        writes.pop().ok_or_else(|| JsValue::from_str("no write"))
    }

    pub fn depair(&mut self, confirmed: bool) -> Result<Option<Vec<u8>>, JsValue> {
        self.inner.depair(confirmed, false).map_err(js_err)?;
        Ok(self.inner.take_writes().pop())
    }

    pub fn set_recording(&mut self, active: bool) {
        self.inner.recording_active = active;
    }

    pub fn delete(
        &mut self,
        session_id: u32,
        confirmed: bool,
        verified_ogg: &[u8],
    ) -> Result<Option<Vec<u8>>, JsValue> {
        self.delete_checked(session_id, confirmed, verified_ogg)
            .map_err(js_err)
    }

    fn delete_checked(
        &mut self,
        session_id: u32,
        confirmed: bool,
        verified_ogg: &[u8],
    ) -> plaud_core::Result<Option<Vec<u8>>> {
        if !confirmed {
            return Ok(None);
        }
        let info = verify_ogg_opus(verified_ogg)?;
        if info.frames == 0 {
            return Err(plaud_core::Error::DeleteRefused);
        }
        self.inner
            .delete(session_id, true, Some(verified_ogg), true, true)?;
        Ok(self.inner.take_writes().pop())
    }
}

impl Default for WasmSession {
    fn default() -> Self {
        Self::new()
    }
}

fn js_err(err: plaud_core::Error) -> JsValue {
    JsValue::from_str(&err.to_string())
}

#[cfg(test)]
mod tests {
    use super::{js_granule, parse_advertisement_fields, verify_ogg};
    use plaud_core::advertisement::{
        encode_advertisement, model_label, Advertisement, MANUFACTURER_ID, NORDIC_MANUFACTURER_ID,
    };
    use plaud_core::ogg::pack_ogg_opus;
    use plaud_core::protocol::{select_protocol, ProtocolKind};
    use plaud_core::protocol_v20::{open_packet, seal_packet, SessionKeys};
    use plaud_core::Error;

    #[test]
    fn verify_ogg_preserves_granule_above_u32() {
        let granule = 4_294_968_000u64;
        assert_eq!(granule as u32, 704);
        assert_eq!(js_granule(granule), 4_294_968_000.0);
        let ogg = pack_ogg_opus(&[0x11; 160]).unwrap();
        assert_eq!(verify_ogg(&ogg).unwrap(), 1920.0);
    }

    fn nb100_payload(port_version: u16) -> Vec<u8> {
        let mut bytes = encode_advertisement(&Advertisement {
            model: 888,
            serial: *b"SYNTH001",
            port_version,
            bound: false,
        });
        bytes[0] = 0x02;
        bytes
    }

    #[test]
    fn parse_advertisement_accepts_nordic_0059_and_legacy_005d() {
        let v20 = nb100_payload(20);
        assert_eq!(v20.len(), 27);
        let (model, port_version, bound) =
            parse_advertisement_fields(NORDIC_MANUFACTURER_ID, &v20).unwrap();
        assert_eq!(model, 888);
        assert_eq!(model_label(model), "NB-100");
        assert_eq!(port_version, 20);
        assert!(!bound);
        assert_eq!(select_protocol(port_version).unwrap(), ProtocolKind::V20);

        let v10 = nb100_payload(10);
        let (model, port_version, _) = parse_advertisement_fields(MANUFACTURER_ID, &v10).unwrap();
        assert_eq!(model, 888);
        assert_eq!(port_version, 10);
        assert_eq!(select_protocol(port_version).unwrap(), ProtocolKind::V10);
    }

    #[test]
    fn parse_advertisement_rejects_other_manufacturer_ids() {
        let payload = nb100_payload(20);
        for id in [0x004C, 0x00E0, 0xFFFF] {
            assert_eq!(
                parse_advertisement_fields(id, &payload).unwrap_err(),
                Error::AdvertisementId
            );
        }
    }

    #[test]
    fn encode_delete_requires_confirmation_and_verified_backup() {
        let ogg = pack_ogg_opus(&[0x11; 80]).unwrap();
        assert!(super::guarded_delete_frame(7, false, &ogg).is_err());
        assert!(super::guarded_delete_frame(7, true, &[]).is_err());
        let cmd = super::guarded_delete_frame(7, true, &ogg).unwrap();
        assert_eq!(u16::from_le_bytes([cmd[1], cmd[2]]), 30);

        let mut session = super::WasmSession::new();
        session.connect().unwrap();
        session.handshake_ok().unwrap();
        session.set_recording(true);
        assert!(session.delete_checked(7, true, &ogg).is_err());
        session.set_recording(false);
        let emitted = session.delete_checked(7, true, &ogg).unwrap().unwrap();
        assert_eq!(u16::from_le_bytes([emitted[1], emitted[2]]), 30);
    }

    fn v20_keys() -> SessionKeys {
        SessionKeys {
            key: [7u8; 32],
            nonce: [8u8; 12],
            aad: [9u8; 12],
        }
    }

    #[test]
    fn protocol_v20_seal_open_raw_ciphertext_and_tag() {
        let keys = v20_keys();
        let mut handshake = vec![1u8, 1, 0, 2, 0, 0];
        handshake.extend_from_slice(&[0x11; 32]);
        assert_eq!(handshake.len(), 38);
        let pkt = seal_packet(&keys, 2, &handshake).unwrap();
        assert_eq!(pkt.len(), 58);
        let (seq, plain) = open_packet(&keys, &pkt, None).unwrap();
        assert_eq!(seq, 2);
        assert_eq!(plain, handshake);
        let (seq0, _) = open_packet(
            &keys,
            &seal_packet(&keys, 0, b"\x01\x01\x00").unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(seq0, 0);
        let first = seal_packet(&keys, 1, b"\x01\x03\x00").unwrap();
        assert!(open_packet(&keys, &first, Some(1)).is_err());
        let mut tampered = pkt;
        tampered[0] ^= 1;
        assert!(open_packet(&keys, &tampered, None).is_err());
    }
}
