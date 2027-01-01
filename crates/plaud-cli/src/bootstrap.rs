//! One-time ProtocolV20 key provisioning from the owner's Plaud account.
//! Tokens, serials, and key bytes never go to disk or process output.

use crate::v20::provision;
use crate::Transport;
use aes::Aes128;
use anyhow::{anyhow, Result};
use base64::Engine;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use cbc::Decryptor;
use hmac::{Hmac, Mac};
use plaud_core::advertisement::parse_advertisement;
use plaud_core::credentials::{CredentialStore, SecretBytes};
use serde_json::Value;
use sha2::Sha256;
use std::fmt;

pub const DEFAULT_API_BASE: &str = "https://api.plaud.ai";

const LIST_PATH: &str = "/device-app/device/list";
const SN_SIGN_PATH: &str = "/device-app/device/sn-sign";
const GEN_KEY_PATH: &str = "/device-app/e2ee/gen_key";

/// Public Plaud web-app transport Fernet key (base64url, 32 bytes).
const FERNET_KEY_B64: &str = "8rRmMCskL3NaUiGr-UsmEEeI8NKH-ZfeGbpRGqSLpuI=";
const FERNET_MIN_LEN: usize = 73;
const FERNET_VERSION: u8 = 0x80;

type HmacSha256 = Hmac<Sha256>;
type Aes128CbcDec = Decryptor<Aes128>;

#[derive(Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
    /// True when the response header `x-encrypt-response` is `"1"`.
    pub encrypt_response: bool,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body", &"[redacted]")
            .field("encrypt_response", &self.encrypt_response)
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

fn encrypt_response_flag(resp: &ureq::Response) -> bool {
    resp.header("x-encrypt-response") == Some("1")
}

fn read_ureq(result: std::result::Result<ureq::Response, ureq::Error>) -> Result<HttpResponse> {
    match result {
        Ok(resp) => {
            let status = resp.status();
            let encrypt_response = encrypt_response_flag(&resp);
            let body = resp
                .into_string()
                .map_err(|_| anyhow!("account request failed"))?;
            Ok(HttpResponse {
                status,
                body,
                encrypt_response,
            })
        }
        Err(ureq::Error::Status(status, resp)) => {
            let encrypt_response = encrypt_response_flag(&resp);
            let body = resp.into_string().unwrap_or_default();
            Ok(HttpResponse {
                status,
                body,
                encrypt_response,
            })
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

/// Trim whitespace and strip optional `val=`, `pld_ut=`, or `Bearer ` prefixes.
pub fn normalize_user_token(raw: &str) -> Result<SecretBytes> {
    let mut token = raw.trim();
    loop {
        let next = if let Some(rest) = token.strip_prefix("val=") {
            rest
        } else if let Some(rest) = token.strip_prefix("pld_ut=") {
            rest
        } else if token.len() >= 7 && token.as_bytes()[..7].eq_ignore_ascii_case(b"bearer ") {
            &token[7..]
        } else {
            break;
        };
        token = next.trim();
    }
    if token.is_empty() {
        return Err(anyhow!("missing user token"));
    }
    Ok(SecretBytes::new(token.as_bytes().to_vec()))
}

fn decode_b64url(input: &str) -> Result<Vec<u8>> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::URL_SAFE
        .decode(compact.as_bytes())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(compact.as_bytes()))
        .map_err(|_| anyhow!("account response rejected"))
}

fn fernet_key() -> Result<[u8; 32]> {
    let decoded = decode_b64url(FERNET_KEY_B64)?;
    decoded
        .try_into()
        .map_err(|_| anyhow!("account response rejected"))
}

/// Decrypt a Fernet token with the public Plaud web-app transport key.
fn fernet_decrypt(token: &str) -> Result<Vec<u8>> {
    let raw = decode_b64url(token.trim())?;
    if raw.len() < FERNET_MIN_LEN || raw[0] != FERNET_VERSION {
        return Err(anyhow!("account response rejected"));
    }
    let key = fernet_key()?;
    let hmac_key = &key[..16];
    let aes_key = &key[16..];
    let mac_start = raw.len() - 32;
    let mut mac =
        HmacSha256::new_from_slice(hmac_key).map_err(|_| anyhow!("account response rejected"))?;
    mac.update(&raw[..mac_start]);
    mac.verify_slice(&raw[mac_start..])
        .map_err(|_| anyhow!("account response rejected"))?;
    let iv = &raw[9..25];
    let ciphertext = &raw[25..mac_start];
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(anyhow!("account response rejected"));
    }
    Aes128CbcDec::new_from_slices(aes_key, iv)
        .map_err(|_| anyhow!("account response rejected"))?
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| anyhow!("account response rejected"))
}

fn jwt_payload_value(token: &str) -> Option<Value> {
    let payload = token.split('.').nth(1)?;
    let bytes = decode_b64url(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn jwt_region_claim(token: &str) -> Option<String> {
    jwt_payload_value(token)?
        .get("region")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn jwt_sub_claim(token: &str) -> Option<String> {
    jwt_payload_value(token)?
        .get("sub")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Trim `sub` and right-pad with `'0'` to the 32-byte BLE bind token.
fn normalize_bind_token(sub: &str) -> Result<SecretBytes> {
    let trimmed = sub.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("missing user subject in token"));
    }
    if !trimmed.is_ascii() || trimmed.len() > 32 {
        return Err(anyhow!("invalid user subject in token"));
    }
    let mut bytes = trimmed.as_bytes().to_vec();
    if bytes.len() < 32 {
        bytes.resize(32, b'0');
    }
    Ok(SecretBytes::new(bytes))
}

fn bind_token_from_user_token(token: &SecretBytes) -> Result<SecretBytes> {
    let token_str =
        std::str::from_utf8(token.expose()).map_err(|_| anyhow!("missing user token"))?;
    let normalized = normalize_user_token(token_str)?;
    let jwt =
        std::str::from_utf8(normalized.expose()).map_err(|_| anyhow!("missing user token"))?;
    let sub = jwt_sub_claim(jwt).ok_or_else(|| anyhow!("missing user subject in token"))?;
    normalize_bind_token(&sub)
}

/// Map a JWT `region` claim to the matching Plaud API origin.
pub fn api_base_from_token_region(token: &str) -> &'static str {
    match jwt_region_claim(token).as_deref() {
        Some("aws:ap-southeast-1") => "https://api-apse1.plaud.ai",
        Some("aws:us-east-1") => "https://api-use1.plaud.ai",
        Some("aws:eu-central-1") => "https://api-euc1.plaud.ai",
        Some("aws:us-west-2") => "https://api-usw2.plaud.ai",
        _ => DEFAULT_API_BASE,
    }
}

/// Use `--api-base` when the user set it; otherwise pick a host from the JWT `region`.
pub fn resolve_api_base(token: &SecretBytes, api_base_override: Option<&str>) -> Result<String> {
    if let Some(base) = api_base_override {
        return validate_plaud_https_base(base);
    }
    let token_str =
        std::str::from_utf8(token.expose()).map_err(|_| anyhow!("missing user token"))?;
    Ok(api_base_from_token_region(token_str).to_string())
}

fn auth_headers(token: &SecretBytes) -> Result<Vec<(String, String)>> {
    let token_str =
        std::str::from_utf8(token.expose()).map_err(|_| anyhow!("missing user token"))?;
    let normalized = normalize_user_token(token_str)?;
    let token_str =
        std::str::from_utf8(normalized.expose()).map_err(|_| anyhow!("missing user token"))?;
    Ok(vec![
        ("Authorization".into(), format!("Bearer {token_str}")),
        ("X-Encrypt-Response".into(), "1".into()),
        ("app-platform".into(), "web".into()),
        ("edit-from".into(), "web".into()),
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

fn parse_account_response(resp: &HttpResponse) -> Result<Value> {
    if resp.encrypt_response {
        let plain = fernet_decrypt(&resp.body)?;
        let text = std::str::from_utf8(&plain).map_err(|_| anyhow!("account response rejected"))?;
        parse_json(text)
    } else {
        parse_json(&resp.body)
    }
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
    let json = parse_account_response(&resp)?;
    if json_status(&json) == Some(-302) {
        let regional = regional_from_redirect(&json)?;
        let url = format!("{regional}{LIST_PATH}");
        let resp = http.get(&url, &refs)?;
        if resp.status != 200 {
            return Err(anyhow!("account request failed"));
        }
        let json = parse_account_response(&resp)?;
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
    let json = parse_account_response(&resp)?;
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
    let json = parse_account_response(&resp)?;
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
/// Also stores the JWT `sub` claim as the BLE bind token under `device_id`.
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
    // Resolve the bind token before any account fetch so a missing `sub`
    // cannot leave `sn-sign` / private-key entries without a handshake secret.
    let bind_token = bind_token_from_user_token(token)?;
    let headers = auth_headers(token)?;
    let (api_base, serials) = fetch_device_list(http, &api_base, &headers)?;
    let serial = select_serial(&serials, transport, device_id)?;
    let sn_sign = fetch_sn_sign(http, &api_base, &headers, &serial)?;
    let pem = fetch_private_key(http, &api_base, &headers)?;
    provision(store, device_id, &sn_sign, &pem)?;
    store.put(device_id, bind_token).map_err(|e| anyhow!(e))?;
    Ok("provisioned".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FakeDeviceV20, MemoryKeychain, ScanHit, Transport};
    use cbc::cipher::BlockEncryptMut;
    use cbc::Encryptor;
    use plaud_core::advertisement::{encode_advertisement, Advertisement, NORDIC_MANUFACTURER_ID};
    use plaud_core::credentials::CredentialStore;
    use plaud_core::ogg::pack_ogg_opus;
    use plaud_core::protocol_v20::{
        encrypt_container, parse_private_key_pem, v20_private_key_store_key, v20_sn_sign_store_key,
        ProtocolV20,
    };
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use rsa::PrivateKey;
    use std::collections::VecDeque;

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
                rssi: None,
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

    fn encode_b64url(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE.encode(bytes)
    }

    fn fernet_encrypt(plaintext: &[u8], iv: [u8; 16], timestamp: u64) -> String {
        let key = fernet_key().unwrap();
        let hmac_key = &key[..16];
        let aes_key = &key[16..];
        let ciphertext = Encryptor::<Aes128>::new_from_slices(aes_key, &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
        let mut raw = Vec::with_capacity(1 + 8 + 16 + ciphertext.len() + 32);
        raw.push(FERNET_VERSION);
        raw.extend_from_slice(&timestamp.to_be_bytes());
        raw.extend_from_slice(&iv);
        raw.extend_from_slice(&ciphertext);
        let mut mac = HmacSha256::new_from_slice(hmac_key).unwrap();
        mac.update(&raw);
        raw.extend_from_slice(&mac.finalize().into_bytes());
        encode_b64url(&raw)
    }

    fn jwt_with_region(region: &str) -> String {
        let header = encode_b64url(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = encode_b64url(format!(r#"{{"region":"{region}"}}"#).as_bytes());
        format!("{header}.{payload}.sig")
    }

    fn jwt_with_sub(sub: &str) -> String {
        let header = encode_b64url(br#"{"alg":"none","typ":"JWT"}"#);
        let payload =
            encode_b64url(format!(r#"{{"sub":"{sub}","region":"aws:eu-central-1"}}"#).as_bytes());
        format!("{header}.{payload}.sig")
    }

    const SYNTH_SUB_32: &str = "synthusersubject0000000000000001";
    const SYNTH_SUB_SHORT: &str = "synth-user-sub";

    fn synth_token_bytes(token: &str) -> SecretBytes {
        SecretBytes::new(token.as_bytes().to_vec())
    }

    #[test]
    fn fernet_encrypt_decrypt_round_trip_json_envelope() {
        let envelope = r#"{"status":0,"data_devices":[{"sn":"SYNTH001"}]}"#;
        let token = fernet_encrypt(envelope.as_bytes(), [0x11; 16], 1_700_000_000);
        let plain = fernet_decrypt(&token).unwrap();
        assert_eq!(plain, envelope.as_bytes());
        let parsed = parse_account_response(&HttpResponse {
            status: 200,
            body: token,
            encrypt_response: true,
        })
        .unwrap();
        assert_eq!(parsed["status"], 0);
        assert_eq!(parsed["data_devices"][0]["sn"], SYNTH_SERIAL);
    }

    #[test]
    fn fernet_rejects_tampered_hmac_truncated_and_bad_version() {
        let token = fernet_encrypt(br#"{"status":0}"#, [0x22; 16], 1_700_000_000);
        let mut raw = decode_b64url(&token).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = encode_b64url(&raw);
        assert_eq!(
            fernet_decrypt(&tampered).unwrap_err().to_string(),
            "account response rejected"
        );

        let truncated = encode_b64url(&[0x80; 40]);
        assert_eq!(
            fernet_decrypt(&truncated).unwrap_err().to_string(),
            "account response rejected"
        );

        let mut bad_version = decode_b64url(&token).unwrap();
        bad_version[0] = 0x81;
        assert_eq!(
            fernet_decrypt(&encode_b64url(&bad_version))
                .unwrap_err()
                .to_string(),
            "account response rejected"
        );
    }

    #[test]
    fn jwt_region_maps_to_regional_api_hosts() {
        assert_eq!(
            api_base_from_token_region(&jwt_with_region("aws:ap-southeast-1")),
            "https://api-apse1.plaud.ai"
        );
        assert_eq!(
            api_base_from_token_region(&jwt_with_region("aws:us-east-1")),
            "https://api-use1.plaud.ai"
        );
        assert_eq!(
            api_base_from_token_region(&jwt_with_region("aws:eu-central-1")),
            "https://api-euc1.plaud.ai"
        );
        assert_eq!(
            api_base_from_token_region(&jwt_with_region("aws:us-west-2")),
            "https://api-usw2.plaud.ai"
        );
        assert_eq!(
            api_base_from_token_region(&jwt_with_region("aws:eu-west-1")),
            DEFAULT_API_BASE
        );
        assert_eq!(api_base_from_token_region("not-a-jwt"), DEFAULT_API_BASE);

        let eu = synth_token_bytes(&jwt_with_region("aws:eu-central-1"));
        assert_eq!(
            resolve_api_base(&eu, None).unwrap(),
            "https://api-euc1.plaud.ai"
        );
        assert_eq!(
            resolve_api_base(&eu, Some("https://api.plaud.ai")).unwrap(),
            "https://api.plaud.ai"
        );
    }

    #[test]
    fn normalize_user_token_strips_cookie_and_bearer_prefixes() {
        let jwt = jwt_with_region("aws:eu-central-1");
        for raw in [
            format!("  val={jwt}  "),
            format!("pld_ut={jwt}"),
            format!("Bearer {jwt}"),
            format!("bearer {jwt}"),
            format!("BEARER {jwt}"),
            format!("val=Bearer {jwt}"),
        ] {
            let got = normalize_user_token(&raw).unwrap();
            assert_eq!(got.expose(), jwt.as_bytes());
        }
        assert_eq!(
            normalize_user_token("   ").unwrap_err().to_string(),
            "missing user token"
        );
    }

    struct EncryptingHttp {
        responses: VecDeque<HttpResponse>,
        saw_web_headers: bool,
    }

    impl HttpClient for EncryptingHttp {
        fn get(&mut self, _url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse> {
            self.saw_web_headers = headers
                .iter()
                .any(|(k, v)| *k == "app-platform" && *v == "web")
                && headers
                    .iter()
                    .any(|(k, v)| *k == "edit-from" && *v == "web")
                && headers
                    .iter()
                    .any(|(k, v)| *k == "X-Encrypt-Response" && *v == "1");
            self.responses
                .pop_front()
                .ok_or_else(|| anyhow!("unexpected GET"))
        }

        fn post_json(
            &mut self,
            _url: &str,
            headers: &[(&str, &str)],
            _body: &str,
        ) -> Result<HttpResponse> {
            self.saw_web_headers = self.saw_web_headers
                && headers
                    .iter()
                    .any(|(k, v)| *k == "app-platform" && *v == "web")
                && headers
                    .iter()
                    .any(|(k, v)| *k == "edit-from" && *v == "web");
            self.responses
                .pop_front()
                .ok_or_else(|| anyhow!("unexpected POST"))
        }
    }

    fn encrypted_ok(json: &str) -> HttpResponse {
        HttpResponse {
            status: 200,
            body: fernet_encrypt(json.as_bytes(), [0x33; 16], 1_700_000_000),
            encrypt_response: true,
        }
    }

    #[test]
    fn bootstrap_keys_decrypts_fernet_encrypted_account_responses() {
        let private = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        let pem = private.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let sn_sign = vec![0xFFu8; 256];
        let public = private.to_public_key();
        let ogg = pack_ogg_opus(&[0xB8; 80]).unwrap();
        let container = encrypt_container(&public, &[3u8; 32], &[4u8; 12], &ogg).unwrap();
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);

        let mut http = EncryptingHttp {
            responses: vec![
                encrypted_ok(&format!(
                    r#"{{"status":0,"data_devices":[{{"sn":"{SYNTH_SERIAL}"}}]}}"#
                )),
                encrypted_ok(&format!(
                    r#"{{"status":0,"data":{{"signature":{{"{SYNTH_SERIAL}":"{}"}}}}}}"#,
                    b64(&sn_sign)
                )),
                encrypted_ok(&format!(
                    r#"{{"status":0,"data":{{"private_key_base64":"{}"}}}}"#,
                    b64(pem.as_bytes())
                )),
            ]
            .into(),
            saw_web_headers: false,
        };
        let mut store = MemoryKeychain::new();
        let mut device = FakeDeviceV20::new(container, 7, private);
        let jwt = jwt_with_sub(SYNTH_SUB_32);
        let token = synth_token_bytes(&jwt);
        let out = bootstrap_keys(
            &mut device,
            &mut store,
            &mut http,
            "fake-nb100",
            &token,
            "https://api-euc1.plaud.ai",
        )
        .unwrap();
        assert_eq!(out, "provisioned");
        assert!(http.saw_web_headers);
        let stored_sn = store
            .get(&v20_sn_sign_store_key("fake-nb100"))
            .unwrap()
            .unwrap();
        let stored_pem = store
            .get(&v20_private_key_store_key("fake-nb100"))
            .unwrap()
            .unwrap();
        parse_private_key_pem(std::str::from_utf8(stored_pem.expose()).unwrap()).unwrap();
        let parsed = plaud_core::protocol_v20::parse_sn_sign(stored_sn.expose()).unwrap();
        assert_eq!(parsed.expose(), sn_sign.as_slice());
        assert!(!out.contains(&jwt));
        assert!(!out.contains(SYNTH_SUB_32));
        assert!(!out.contains(SYNTH_SERIAL));
    }

    fn bootstrap_http(pem: &str, sn_sign: &[u8]) -> EncryptingHttp {
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        EncryptingHttp {
            responses: vec![
                encrypted_ok(&format!(
                    r#"{{"status":0,"data_devices":[{{"sn":"{SYNTH_SERIAL}"}}]}}"#
                )),
                encrypted_ok(&format!(
                    r#"{{"status":0,"data":{{"signature":{{"{SYNTH_SERIAL}":"{}"}}}}}}"#,
                    b64(sn_sign)
                )),
                encrypted_ok(&format!(
                    r#"{{"status":0,"data":{{"private_key_base64":"{}"}}}}"#,
                    b64(pem.as_bytes())
                )),
            ]
            .into(),
            saw_web_headers: false,
        }
    }

    fn dummy_v20(private: PrivateKey) -> FakeDeviceV20 {
        let public = private.to_public_key();
        let ogg = pack_ogg_opus(&[0xB8; 80]).unwrap();
        let container = encrypt_container(&public, &[3u8; 32], &[4u8; 12], &ogg).unwrap();
        FakeDeviceV20::new(container, 7, private)
    }

    #[test]
    fn bootstrap_keys_stores_bind_token_so_load_credentials_succeeds() {
        let private = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        let pem = private.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let sn_sign = vec![0xFFu8; 256];
        let mut http = bootstrap_http(&pem, &sn_sign);
        let mut store = MemoryKeychain::new();
        let mut device = dummy_v20(private);
        let jwt = jwt_with_sub(SYNTH_SUB_32);
        let token = synth_token_bytes(&jwt);
        let out = bootstrap_keys(
            &mut device,
            &mut store,
            &mut http,
            "fake-nb100",
            &token,
            "https://api-euc1.plaud.ai",
        )
        .unwrap();
        assert_eq!(out, "provisioned");
        assert!(store
            .get(&v20_sn_sign_store_key("fake-nb100"))
            .unwrap()
            .is_some());
        assert!(store
            .get(&v20_private_key_store_key("fake-nb100"))
            .unwrap()
            .is_some());
        let stored_bind = store.get("fake-nb100").unwrap().unwrap();
        assert_eq!(stored_bind.expose(), SYNTH_SUB_32.as_bytes());
        ProtocolV20::new()
            .load_credentials(&store, "fake-nb100")
            .unwrap();
        assert!(!out.contains(&jwt));
        assert!(!out.contains(SYNTH_SUB_32));
        assert!(!out.contains(SYNTH_SERIAL));
    }

    #[test]
    fn bootstrap_keys_preserves_32_char_sub_and_pads_shorter_sub() {
        assert_eq!(SYNTH_SUB_32.len(), 32);
        assert!(SYNTH_SUB_SHORT.len() < 32);

        let private = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        let pem = private.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let sn_sign = vec![0xFFu8; 256];

        let mut http = bootstrap_http(&pem, &sn_sign);
        let mut store = MemoryKeychain::new();
        let mut device = dummy_v20(private.clone());
        let jwt32 = jwt_with_sub(SYNTH_SUB_32);
        bootstrap_keys(
            &mut device,
            &mut store,
            &mut http,
            "fake-nb100",
            &synth_token_bytes(&jwt32),
            "https://api-euc1.plaud.ai",
        )
        .unwrap();
        assert_eq!(
            store.get("fake-nb100").unwrap().unwrap().expose(),
            SYNTH_SUB_32.as_bytes()
        );

        let mut http = bootstrap_http(&pem, &sn_sign);
        let mut store = MemoryKeychain::new();
        let mut device = dummy_v20(private);
        let jwt_short = jwt_with_sub(SYNTH_SUB_SHORT);
        bootstrap_keys(
            &mut device,
            &mut store,
            &mut http,
            "fake-nb100",
            &synth_token_bytes(&jwt_short),
            "https://api-euc1.plaud.ai",
        )
        .unwrap();
        let mut padded = SYNTH_SUB_SHORT.as_bytes().to_vec();
        padded.resize(32, b'0');
        assert_eq!(store.get("fake-nb100").unwrap().unwrap().expose(), padded);
        ProtocolV20::new()
            .load_credentials(&store, "fake-nb100")
            .unwrap();
    }

    #[test]
    fn bootstrap_keys_missing_sub_errors_without_leaking_token() {
        let private = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        let pem = private.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let sn_sign = vec![0xFFu8; 256];
        let mut http = bootstrap_http(&pem, &sn_sign);
        let mut store = MemoryKeychain::new();
        let mut device = dummy_v20(private);
        let jwt = jwt_with_region("aws:eu-central-1");
        let token = synth_token_bytes(&jwt);
        let err = bootstrap_keys(
            &mut device,
            &mut store,
            &mut http,
            "fake-nb100",
            &token,
            "https://api-euc1.plaud.ai",
        )
        .unwrap_err()
        .to_string();
        assert_eq!(err, "missing user subject in token");
        assert!(!err.contains(&jwt));
        assert!(!err.contains(SYNTH_SERIAL));
        assert_eq!(http.responses.len(), 3);
        assert!(store
            .get(&v20_sn_sign_store_key("fake-nb100"))
            .unwrap()
            .is_none());
        assert!(store
            .get(&v20_private_key_store_key("fake-nb100"))
            .unwrap()
            .is_none());
        assert!(store.get("fake-nb100").unwrap().is_none());
    }
}
