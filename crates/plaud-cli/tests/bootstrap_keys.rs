use base64::Engine;
use plaud_cli::{
    bootstrap_keys, validate_plaud_https_base, FakeDeviceV20, HttpClient, HttpResponse,
    MemoryKeychain,
};
use plaud_core::credentials::{contains_secret, CredentialStore, SecretBytes};
use plaud_core::ogg::pack_ogg_opus;
use plaud_core::protocol_v20::{
    encrypt_container, parse_private_key_pem, v20_private_key_store_key, v20_sn_sign_store_key,
};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::PrivateKey;
use std::collections::VecDeque;

const SERIAL_A: &str = "SYNTH001";
const SERIAL_B: &str = "SYNTH002";
const SUB: &str = "synthusersubject0000000000000001";

fn encode_b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE.encode(bytes)
}

fn synth_jwt() -> String {
    let header = encode_b64url(br#"{"alg":"none","typ":"JWT"}"#);
    let payload = encode_b64url(format!(r#"{{"sub":"{SUB}"}}"#).as_bytes());
    format!("{header}.{payload}.sig")
}

struct ScriptedHttp {
    calls: Vec<String>,
    responses: VecDeque<HttpResponse>,
}

impl ScriptedHttp {
    fn new(responses: Vec<HttpResponse>) -> Self {
        Self {
            calls: Vec::new(),
            responses: responses.into(),
        }
    }
}

impl HttpClient for ScriptedHttp {
    fn get(&mut self, url: &str, headers: &[(&str, &str)]) -> anyhow::Result<HttpResponse> {
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "Authorization" && v.starts_with("Bearer ")));
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "X-Encrypt-Response" && *v == "1"));
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "app-platform" && *v == "web"));
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "edit-from" && *v == "web"));
        self.calls.push(format!("GET {url}"));
        self.responses
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("unexpected GET"))
    }

    fn post_json(
        &mut self,
        url: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> anyhow::Result<HttpResponse> {
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "Authorization" && v.starts_with("Bearer ")));
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "X-Encrypt-Response" && *v == "1"));
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "app-platform" && *v == "web"));
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "edit-from" && *v == "web"));
        assert!(!body.contains(&synth_jwt()));
        assert!(!body.contains(SUB));
        self.calls.push(format!("POST {url}"));
        self.responses
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("unexpected POST"))
    }
}

fn json_ok(body: &str) -> HttpResponse {
    HttpResponse {
        status: 200,
        body: body.to_string(),
        encrypt_response: false,
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn fixture() -> (PrivateKey, String, Vec<u8>) {
    let private = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let pem = private.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    let sn_sign = vec![0xFF; 256];
    (private, pem, sn_sign)
}

fn leak_needles(token: &str, serial: &str, sn_sign: &[u8], pem: &str) -> Vec<Vec<u8>> {
    vec![
        token.as_bytes().to_vec(),
        serial.as_bytes().to_vec(),
        sn_sign.to_vec(),
        pem.as_bytes().to_vec(),
        b"BEGIN".to_vec(),
    ]
}

fn assert_no_leak(text: &str, needles: &[Vec<u8>]) {
    for n in needles {
        assert!(
            !contains_secret(text.as_bytes(), &SecretBytes::new(n.clone())),
            "output leaked secret material"
        );
        let lossy = String::from_utf8_lossy(n);
        if !lossy.is_empty() {
            assert!(!text.contains(lossy.as_ref()), "output leaked secret text");
        }
    }
}

fn dummy_device(private: PrivateKey) -> FakeDeviceV20 {
    let public = private.to_public_key();
    let ogg = pack_ogg_opus(&[0xB8; 80]).unwrap();
    let container = encrypt_container(&public, &[3u8; 32], &[4u8; 12], &ogg).unwrap();
    FakeDeviceV20::new(container, 7, private)
}

#[test]
fn validate_plaud_https_base_accepts_only_plaud_https() {
    assert_eq!(
        validate_plaud_https_base("https://api.plaud.ai").unwrap(),
        "https://api.plaud.ai"
    );
    assert_eq!(
        validate_plaud_https_base("https://api-us.plaud.ai/").unwrap(),
        "https://api-us.plaud.ai"
    );
    for bad in [
        "http://api.plaud.ai",
        "https://evil.example",
        "https://plaud.ai.evil.com",
        "https://notplaud.ai",
        "https://api.plaud.ai:8443",
        "https://user@api.plaud.ai",
        "ftp://api.plaud.ai",
    ] {
        let err = validate_plaud_https_base(bad).unwrap_err().to_string();
        assert_eq!(err, "account host rejected");
        assert!(!err.contains(bad));
    }
}

#[test]
fn bootstrap_keys_follows_minus_302_and_stores_keychain() {
    let (private, pem, sn_sign) = fixture();
    let mut http = ScriptedHttp::new(vec![
        json_ok(r#"{"status":-302,"data":{"domains":{"api":"https://api-us.plaud.ai"}}}"#),
        json_ok(&format!(
            r#"{{"status":0,"data":{{"list":[{{"sn":"{SERIAL_A}"}}]}}}}"#
        )),
        json_ok(&format!(
            r#"{{"status":0,"data":{{"signature":{{"{SERIAL_A}":"{}"}}}}}}"#,
            b64(&sn_sign)
        )),
        json_ok(&format!(
            r#"{{"status":0,"data":{{"private_key_base64":"{}"}}}}"#,
            b64(pem.as_bytes())
        )),
    ]);
    let mut store = MemoryKeychain::new();
    let mut device = dummy_device(private);
    let jwt = synth_jwt();
    let token = SecretBytes::new(jwt.as_bytes().to_vec());
    let out = bootstrap_keys(
        &mut device,
        &mut store,
        &mut http,
        "fake-nb100",
        &token,
        "https://api.plaud.ai",
    )
    .unwrap();
    assert_eq!(out, "provisioned");
    assert_eq!(
        http.calls,
        vec![
            "GET https://api.plaud.ai/device-app/device/list",
            "GET https://api-us.plaud.ai/device-app/device/list",
            "POST https://api-us.plaud.ai/device-app/device/sn-sign",
            "POST https://api-us.plaud.ai/device-app/e2ee/gen_key",
        ]
    );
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
    let stored_bind = store.get("fake-nb100").unwrap().unwrap();
    assert_eq!(stored_bind.expose(), SUB.as_bytes());
    let needles = leak_needles(&jwt, SERIAL_A, &sn_sign, &pem);
    assert_no_leak(&out, &needles);
    assert_no_leak(&out, &[SUB.as_bytes().to_vec()]);
}

#[test]
fn bootstrap_keys_rejects_non_plaud_regional_host() {
    let (private, pem, sn_sign) = fixture();
    let mut http = ScriptedHttp::new(vec![json_ok(
        r#"{"status":-302,"data":{"domain":"https://evil.example"}}"#,
    )]);
    let mut store = MemoryKeychain::new();
    let mut device = dummy_device(private);
    let jwt = synth_jwt();
    let token = SecretBytes::new(jwt.as_bytes().to_vec());
    let err = bootstrap_keys(
        &mut device,
        &mut store,
        &mut http,
        "fake-nb100",
        &token,
        "https://api.plaud.ai",
    )
    .unwrap_err()
    .to_string();
    assert_eq!(err, "account host rejected");
    assert_eq!(http.calls.len(), 1);
    assert!(store
        .get(&v20_sn_sign_store_key("fake-nb100"))
        .unwrap()
        .is_none());
    let needles = leak_needles(&jwt, SERIAL_A, &sn_sign, &pem);
    assert_no_leak(&err, &needles);
    assert_no_leak(&err, &[SUB.as_bytes().to_vec()]);
}

#[test]
fn bootstrap_keys_matches_scanned_serial_when_account_has_many() {
    let (private, pem, sn_sign) = fixture();
    let mut http = ScriptedHttp::new(vec![
        json_ok(&format!(
            r#"{{"status":0,"data":[{{"sn":"{SERIAL_B}"}},{{"sn":"{SERIAL_A}"}}]}}"#
        )),
        json_ok(&format!(
            r#"{{"status":0,"data":{{"signature":{{"{SERIAL_A}":"{}"}}}}}}"#,
            b64(&sn_sign)
        )),
        json_ok(&format!(
            r#"{{"status":0,"data":{{"private_key_base64":"{}"}}}}"#,
            b64(pem.as_bytes())
        )),
    ]);
    let mut store = MemoryKeychain::new();
    let mut device = dummy_device(private);
    let jwt = synth_jwt();
    let token = SecretBytes::new(jwt.as_bytes().to_vec());
    let out = bootstrap_keys(
        &mut device,
        &mut store,
        &mut http,
        "fake-nb100",
        &token,
        "https://api.plaud.ai",
    )
    .unwrap();
    assert_eq!(out, "provisioned");
    assert!(http.calls[1].contains("/device-app/device/sn-sign"));
    let needles = leak_needles(&jwt, SERIAL_A, &sn_sign, &pem);
    assert_no_leak(&out, &needles);
    assert_no_leak(&out, &[SERIAL_B.as_bytes().to_vec()]);
    assert_no_leak(&out, &[SUB.as_bytes().to_vec()]);
}

#[test]
fn bootstrap_keys_errors_never_include_secrets_or_serials() {
    let (private, pem, sn_sign) = fixture();
    let mut http = ScriptedHttp::new(vec![json_ok(&format!(
        r#"{{"status":0,"data":{{"list":[{{"sn":"{SERIAL_A}"}}]}}}}"#
    ))]);
    let mut store = MemoryKeychain::new();
    let mut device = dummy_device(private);
    let jwt = synth_jwt();
    let token = SecretBytes::new(jwt.as_bytes().to_vec());
    let err = bootstrap_keys(
        &mut device,
        &mut store,
        &mut http,
        "fake-nb100",
        &token,
        "https://api.plaud.ai",
    )
    .unwrap_err()
    .to_string();
    let needles = leak_needles(&jwt, SERIAL_A, &sn_sign, &pem);
    assert_no_leak(&err, &needles);
    assert!(!err.contains(SERIAL_A));
    assert!(!err.contains(&jwt));
    assert!(!err.contains(SUB));
}
