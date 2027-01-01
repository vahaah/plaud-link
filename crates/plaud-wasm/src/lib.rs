use plaud_core::advertisement::parse_advertisement;
use plaud_core::command::Command;
use plaud_core::ogg::{pack_ogg_opus, verify_ogg_opus};
use plaud_core::protocol::select_protocol;
use plaud_core::protocol_v10::{ProtocolV10, State};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn parse_advertisement_js(manufacturer_id: u16, data: &[u8]) -> Result<JsValue, JsValue> {
    let ad = parse_advertisement(manufacturer_id, data).map_err(js_err)?;
    let obj = js_sys::Object::new();
    js_sys::Reflect::set(&obj, &"model".into(), &JsValue::from(ad.model))?;
    js_sys::Reflect::set(&obj, &"portVersion".into(), &JsValue::from(ad.port_version))?;
    js_sys::Reflect::set(&obj, &"bound".into(), &JsValue::from(ad.bound))?;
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
pub fn encode_delete(session_id: u32) -> Vec<u8> {
    Command::Delete { session_id }.encode()
}

#[wasm_bindgen]
pub fn pack_ogg(raw: &[u8]) -> Result<Vec<u8>, JsValue> {
    pack_ogg_opus(raw).map_err(js_err)
}

#[wasm_bindgen]
pub fn verify_ogg(bytes: &[u8]) -> Result<u32, JsValue> {
    let info = verify_ogg_opus(bytes).map_err(js_err)?;
    Ok(info.final_granule as u32)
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
}

impl Default for WasmSession {
    fn default() -> Self {
        Self::new()
    }
}

fn js_err(err: plaud_core::Error) -> JsValue {
    JsValue::from_str(&err.to_string())
}
