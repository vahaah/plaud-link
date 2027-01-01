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

fn device_entries(value: &Value) -> Vec<&Value> {
    let data = value.get("data").unwrap_or(value);
    if let Some(arr) = data.as_array() {
        return arr.iter().collect();
    }
    for key in ["list", "devices", "data_list", "device_list"] {
        if let Some(arr) = data.get(key).and_then(Value::as_array) {
            return arr.iter().collect();
        }
    }
    Vec::new()
}

fn entry_serial(entry: &Value) -> Option<String> {
    for key in ["sn", "serial", "serial_number", "serialNumber"] {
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
    let serials: Vec<String> = device_entries(json)
        .into_iter()
        .filter_map(entry_serial)
        .collect();
    if serials.is_empty() {
        return Err(anyhow!("no devices on this account"));
    }
    Ok(serials)
}

fn select_serial(
    serials: &[String],
    transport: &mut impl Transport,
    device_id: &str,
) -> Result<String> {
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
    let sig = json
        .pointer("/data/signature")
        .and_then(|v| v.get(serial))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("account response rejected"))?;
    let bytes = decode_b64(sig)?;
    if bytes.len() != 256 {
        return Err(anyhow!("account response rejected"));
    }
    Ok(bytes)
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
