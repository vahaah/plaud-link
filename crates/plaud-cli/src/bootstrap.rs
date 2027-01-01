//! One-time ProtocolV20 key provisioning from the owner's Plaud account.
//! Tokens, serials, and key bytes never go to disk or process output.

use crate::v20::provision;
use crate::Transport;
use anyhow::{anyhow, Result};
use plaud_core::advertisement::parse_advertisement;
use plaud_core::credentials::{CredentialStore, SecretBytes};
use serde_json::Value;
use std::fmt;

pub const DEFAULT_API_BASE: &str = "https://api.plaud.ai";

const LIST_PATH: &str = "/device-app/device/list";
const SN_SIGN_PATH: &str = "/device-app/device/sn-sign";
const GEN_KEY_PATH: &str = "/device-app/e2ee/gen_key";

#[derive(Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body", &"[redacted]")
            .finish()
    }
}

pub trait HttpClient {
    fn get(&mut self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse>;
    fn post_json(
        &mut self,
        url: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Result<HttpResponse>;
}

pub struct UreqClient {
    agent: ureq::Agent,
}

impl UreqClient {
    pub fn new() -> Result<Self> {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(std::time::Duration::from_secs(30))
            .build();
        Ok(Self { agent })
    }
}

impl Default for UreqClient {
    fn default() -> Self {
        Self::new().expect("ureq agent")
    }
}

impl HttpClient for UreqClient {
    fn get(&mut self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse> {
        let mut req = self.agent.get(url);
        for (k, v) in headers {
            req = req.set(k, v);
        }
        read_ureq(req.call())
    }

    fn post_json(
        &mut self,
        url: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Result<HttpResponse> {
        let mut req = self.agent.post(url).set("Content-Type", "application/json");
        for (k, v) in headers {
            req = req.set(k, v);
        }
        read_ureq(req.send_string(body))
    }
}

fn read_ureq(result: std::result::Result<ureq::Response, ureq::Error>) -> Result<HttpResponse> {
    match result {
        Ok(resp) => {
            let status = resp.status();
            let body = resp
                .into_string()
                .map_err(|_| anyhow!("account request failed"))?;
            Ok(HttpResponse { status, body })
        }
        Err(ureq::Error::Status(status, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            Ok(HttpResponse { status, body })
        }
        Err(_) => Err(anyhow!("account request failed")),
    }
}

/// Accept only `https://plaud.ai` or `https://*.plaud.ai` with no userinfo or non-default port.
pub fn validate_plaud_https_base(input: &str) -> Result<String> {
    let trimmed = input.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| anyhow!("account host rejected"))?;
    if rest.is_empty() || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return Err(anyhow!("account host rejected"));
    }
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() || host.contains(':') {
        return Err(anyhow!("account host rejected"));
    }
    let host = host.to_ascii_lowercase();
    if host != "plaud.ai" && !host.ends_with(".plaud.ai") {
        return Err(anyhow!("account host rejected"));
    }
    if host.starts_with('.') || host.contains("..") {
        return Err(anyhow!("account host rejected"));
    }
    Ok(format!("https://{host}"))
}

fn regional_https_base(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(anyhow!("account host rejected"));
    }
    if trimmed.contains("://") {
        validate_plaud_https_base(trimmed)
    } else {
        validate_plaud_https_base(&format!("https://{trimmed}"))
    }
}

fn auth_headers(token: &SecretBytes) -> Result<Vec<(String, String)>> {
    let token_str =
        std::str::from_utf8(token.expose()).map_err(|_| anyhow!("missing user token"))?;
    let token_str = token_str.trim();
    if token_str.is_empty() {
        return Err(anyhow!("missing user token"));
    }
    Ok(vec![
        ("Authorization".into(), format!("Bearer {token_str}")),
        ("X-Encrypt-Response".into(), "1".into()),
    ])
}

fn header_refs(headers: &[(String, String)]) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

fn parse_json(body: &str) -> Result<Value> {
    serde_json::from_str(body).map_err(|_| anyhow!("account response rejected"))
}

fn json_status(value: &Value) -> Option<i64> {
    value.get("status").and_then(|s| {
        s.as_i64()
            .or_else(|| s.as_u64().map(|n| n as i64))
            .or_else(|| s.as_str().and_then(|t| t.parse().ok()))
    })
}

fn regional_from_redirect(value: &Value) -> Result<String> {
    let data = value.get("data").unwrap_or(value);
    let raw = data
        .pointer("/domains/api")
        .and_then(Value::as_str)
        .or_else(|| data.get("domain").and_then(Value::as_str))
        .or_else(|| value.pointer("/domains/api").and_then(Value::as_str))
        .or_else(|| value.get("domain").and_then(Value::as_str))
        .ok_or_else(|| anyhow!("account host rejected"))?;
    regional_https_base(raw)
}

fn array_entries<'a>(value: &'a Value, key: &str) -> Option<Vec<&'a Value>> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|arr| arr.iter().collect())
}

fn device_entries(value: &Value) -> Vec<&Value> {
    // Real account lists use `data_devices` at the top level or under `data`.
    if let Some(entries) = array_entries(value, "data_devices") {
        return entries;
    }
    if let Some(data) = value.get("data") {
        if let Some(entries) = array_entries(data, "data_devices") {
            return entries;
        }
    }

    let nested = value.get("data");
    let data = nested.unwrap_or(value);
    if let Some(arr) = data.as_array() {
        return arr.iter().collect();
    }
    const KEYS: [&str; 4] = ["list", "devices", "data_list", "device_list"];
    for key in KEYS {
        if let Some(entries) = array_entries(data, key) {
            return entries;
        }
    }
    if nested.is_some() {
        if let Some(arr) = value.as_array() {
            return arr.iter().collect();
        }
        for key in KEYS {
            if let Some(entries) = array_entries(value, key) {
                return entries;
            }
        }
    }
    Vec::new()
}

fn entry_serial(entry: &Value) -> Option<String> {
    for key in [
        "sn",
        "serial",
        "serial_number",
        "serialNumber",
        "device_sn",
        "deviceSn",
    ] {
        if let Some(s) = entry.get(key).and_then(Value::as_str) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

fn serials_match(advertised: &[u8; 8], api_sn: &str) -> bool {
    if api_sn.as_bytes() == advertised {
        return true;
    }
    let ascii = String::from_utf8_lossy(advertised);
    let trimmed = ascii.trim_matches('\0').trim();
    if !trimmed.is_empty() && (api_sn == trimmed || api_sn.eq_ignore_ascii_case(trimmed)) {
        return true;
    }
    let hex: String = advertised.iter().map(|b| format!("{b:02x}")).collect();
    api_sn.eq_ignore_ascii_case(&hex)
}

fn scanned_serial(transport: &mut impl Transport, device_id: &str) -> Result<[u8; 8]> {
    let hits = transport.scan()?;
    for hit in hits {
        if hit.id != device_id {
            continue;
        }
        for (id, data) in &hit.manufacturer_entries {
            if let Ok(ad) = parse_advertisement(*id, data) {
                return Ok(ad.serial);
            }
        }
    }
    Err(anyhow!("could not match device"))
}

fn advertised_serial_string(serial: &[u8; 8]) -> String {
    let trimmed = {
        let start = serial.iter().position(|&b| b != 0).unwrap_or(serial.len());
        let end = serial
            .iter()
            .rposition(|&b| b != 0)
            .map(|i| i + 1)
            .unwrap_or(0);
        if start < end {
            &serial[start..end]
        } else {
            serial.as_slice()
        }
    };
    if let Ok(text) = std::str::from_utf8(trimmed) {
        let printable = text.trim();
        if !printable.is_empty() && printable.chars().all(|c| !c.is_control()) {
            return printable.to_string();
        }
    }
    serial.iter().map(|b| format!("{b:02X}")).collect()
}

fn decode_b64(input: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(compact.as_bytes()))
        .map_err(|_| anyhow!("account response rejected"))
}

fn fetch_device_list(
    http: &mut impl HttpClient,
    api_base: &str,
    headers: &[(String, String)],
) -> Result<(String, Vec<String>)> {
    let url = format!("{api_base}{LIST_PATH}");
    let refs = header_refs(headers);
    let resp = http.get(&url, &refs)?;
    if resp.status != 200 {
        return Err(anyhow!("account request failed"));
    }
    let json = parse_json(&resp.body)?;
    if json_status(&json) == Some(-302) {
        let regional = regional_from_redirect(&json)?;
        let url = format!("{regional}{LIST_PATH}");
        let resp = http.get(&url, &refs)?;
        if resp.status != 200 {
            return Err(anyhow!("account request failed"));
        }
        let json = parse_json(&resp.body)?;
        if json_status(&json) == Some(-302) {
            return Err(anyhow!("account host rejected"));
        }
        return Ok((regional, collect_serials(&json)?));
    }
    Ok((api_base.to_string(), collect_serials(&json)?))
}

fn collect_serials(json: &Value) -> Result<Vec<String>> {
    if let Some(status) = json_status(json) {
        if status != 0 && status != 200 {
            return Err(anyhow!("account request failed"));
        }
    }
    Ok(device_entries(json)
        .into_iter()
        .filter_map(entry_serial)
        .collect())
}

fn select_serial(
    serials: &[String],
    transport: &mut impl Transport,
    device_id: &str,
) -> Result<String> {
    if serials.is_empty() {
        return match scanned_serial(transport, device_id) {
            Ok(advertised) => {
                let serial = advertised_serial_string(&advertised);
                if serial.is_empty() {
                    Err(anyhow!("no devices on this account"))
                } else {
                    Ok(serial)
                }
            }
            Err(_) => Err(anyhow!("no devices on this account")),
        };
    }
    if serials.len() == 1 {
        return Ok(serials[0].clone());
    }
    let advertised = scanned_serial(transport, device_id)?;
    serials
        .iter()
        .find(|sn| serials_match(&advertised, sn))
        .cloned()
        .ok_or_else(|| anyhow!("could not match device"))
}

fn fetch_sn_sign(
    http: &mut impl HttpClient,
    api_base: &str,
    headers: &[(String, String)],
    serial: &str,
) -> Result<Vec<u8>> {
    let url = format!("{api_base}{SN_SIGN_PATH}");
    let body = serde_json::json!({ "sns": [serial] }).to_string();
    let refs = header_refs(headers);
    let resp = http.post_json(&url, &refs, &body)?;
    if resp.status != 200 {
        return Err(anyhow!("account request failed"));
    }
    let json = parse_json(&resp.body)?;
    if let Some(status) = json_status(&json) {
        if status != 0 && status != 200 {
            return Err(anyhow!("account request failed"));
        }
    }
    let sig = signature_field(&json, serial).ok_or_else(|| anyhow!("account response rejected"))?;
    let bytes = decode_b64(sig)?;
    if bytes.len() != 256 {
        return Err(anyhow!("account response rejected"));
    }
    Ok(bytes)
}

fn signature_field<'a>(json: &'a Value, serial: &str) -> Option<&'a str> {
    for pointer in ["/data/signature", "/signature", "/data_signature"] {
        if let Some(value) = json.pointer(pointer) {
            if let Some(sig) = value.get(serial).and_then(Value::as_str) {
                return Some(sig);
            }
            if let Some(sig) = value.as_str() {
                return Some(sig);
            }
        }
    }
    None
}

fn fetch_private_key(
    http: &mut impl HttpClient,
    api_base: &str,
    headers: &[(String, String)],
) -> Result<Vec<u8>> {
    let url = format!("{api_base}{GEN_KEY_PATH}");
    let refs = header_refs(headers);
    let resp = http.post_json(&url, &refs, "{}")?;
    if resp.status != 200 {
        return Err(anyhow!("account request failed"));
    }
    let json = parse_json(&resp.body)?;
    if let Some(status) = json_status(&json) {
        if status != 0 && status != 200 {
            return Err(anyhow!("account request failed"));
        }
    }
    let field = json
        .pointer("/data/private_key_base64")
        .or_else(|| json.pointer("/private_key_base64"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("account response rejected"))?;
    if field.contains("BEGIN") {
        return Ok(field.as_bytes().to_vec());
    }
    let decoded = decode_b64(field)?;
    if decoded.is_empty() {
        return Err(anyhow!("account response rejected"));
    }
    Ok(decoded)
}

/// Fetch `sn-sign` and an RSA private key for `--device` and store them in `store`.
/// Never writes secrets to disk and never returns secret or serial bytes.
pub fn bootstrap_keys<S: CredentialStore>(
    transport: &mut impl Transport,
    store: &mut S,
    http: &mut impl HttpClient,
    device_id: &str,
    token: &SecretBytes,
    api_base: &str,
) -> Result<String> {
    let api_base = validate_plaud_https_base(api_base)?;
    let headers = auth_headers(token)?;
    let (api_base, serials) = fetch_device_list(http, &api_base, &headers)?;
    let serial = select_serial(&serials, transport, device_id)?;
    let sn_sign = fetch_sn_sign(http, &api_base, &headers, &serial)?;
    let pem = fetch_private_key(http, &api_base, &headers)?;
    provision(store, device_id, &sn_sign, &pem)?;
    Ok("provisioned".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ScanHit, Transport};
    use plaud_core::advertisement::{encode_advertisement, Advertisement, NORDIC_MANUFACTURER_ID};

    const SYNTH_SERIAL: &str = "SYNTH001";

    struct ScanTransport {
        id: String,
        serial: Option<[u8; 8]>,
    }

    impl ScanTransport {
        fn with_serial(id: &str, serial: [u8; 8]) -> Self {
            Self {
                id: id.to_string(),
                serial: Some(serial),
            }
        }

        fn missing(id: &str) -> Self {
            Self {
                id: id.to_string(),
                serial: None,
            }
        }
    }

    impl Transport for ScanTransport {
        fn scan(&mut self) -> Result<Vec<ScanHit>> {
            let Some(serial) = self.serial else {
                return Ok(Vec::new());
            };
            Ok(vec![ScanHit {
                id: self.id.clone(),
                local_name: None,
                services: Vec::new(),
                manufacturer_entries: vec![(
                    NORDIC_MANUFACTURER_ID,
                    encode_advertisement(&Advertisement {
                        model: 888,
                        serial,
                        port_version: 20,
                        bound: true,
                    }),
                )],
            }])
        }

        fn connect(&mut self, _id: &str) -> Result<()> {
            Ok(())
        }

        fn write(&mut self, _bytes: &[u8]) -> Result<()> {
            Ok(())
        }

        fn notify(&mut self) -> Result<Vec<u8>> {
            Err(anyhow!("unused"))
        }

        fn disconnect(&mut self) -> Result<()> {
            Ok(())
        }
    }

    fn serials_from(json: &str) -> Vec<String> {
        collect_serials(&parse_json(json).unwrap()).unwrap()
    }

    #[test]
    fn device_entries_reads_top_level_data_devices() {
        let json = format!(r#"{{"status": 0, "data_devices": [{{"sn": "{SYNTH_SERIAL}"}}]}}"#);
        assert_eq!(serials_from(&json), vec![SYNTH_SERIAL.to_string()]);
    }

    #[test]
    fn device_entries_reads_nested_data_devices() {
        let json =
            format!(r#"{{"status": 0, "data": {{"data_devices": [{{"sn": "{SYNTH_SERIAL}"}}]}}}}"#);
        assert_eq!(serials_from(&json), vec![SYNTH_SERIAL.to_string()]);
    }

    #[test]
    fn empty_data_devices_falls_back_to_ble_advertised_serial() {
        let json = parse_json(r#"{"status": 0, "data_devices": []}"#).unwrap();
        let serials = collect_serials(&json).unwrap();
        assert!(serials.is_empty());
        let mut transport = ScanTransport::with_serial("dev-1", *b"SYNTH001");
        let serial = select_serial(&serials, &mut transport, "dev-1").unwrap();
        assert_eq!(serial, SYNTH_SERIAL);
    }

    #[test]
    fn empty_account_list_and_missing_ble_serial_errors() {
        let mut transport = ScanTransport::missing("dev-1");
        let err = select_serial(&[], &mut transport, "dev-1")
            .unwrap_err()
            .to_string();
        assert_eq!(err, "no devices on this account");
        assert!(!err.contains(SYNTH_SERIAL));
    }

    #[test]
    fn advertised_serial_uses_ascii_or_uppercase_hex() {
        assert_eq!(advertised_serial_string(b"SYNTH001"), "SYNTH001");
        assert_eq!(
            advertised_serial_string(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xFF]),
            "00112233445566FF"
        );
    }

    #[test]
    fn entry_serial_accepts_device_sn_aliases() {
        let entry = parse_json(r#"{"deviceSn":"SYNTH001"}"#).unwrap();
        assert_eq!(entry_serial(&entry).as_deref(), Some(SYNTH_SERIAL));
        let entry = parse_json(r#"{"device_sn":"SYNTH001"}"#).unwrap();
        assert_eq!(entry_serial(&entry).as_deref(), Some(SYNTH_SERIAL));
    }

    #[test]
    fn signature_and_private_key_accept_top_level_fields() {
        let json = parse_json(&format!(
            r#"{{"signature":{{"{SYNTH_SERIAL}":"c2ln"}},"private_key_base64":"a2V5"}}"#
        ))
        .unwrap();
        assert_eq!(signature_field(&json, SYNTH_SERIAL), Some("c2ln"));
        assert_eq!(
            json.pointer("/data/private_key_base64")
                .or_else(|| json.pointer("/private_key_base64"))
                .and_then(Value::as_str),
            Some("a2V5")
        );
        let json = parse_json(r#"{"data_signature":"c2ln"}"#).unwrap();
        assert_eq!(signature_field(&json, SYNTH_SERIAL), Some("c2ln"));
    }
}
