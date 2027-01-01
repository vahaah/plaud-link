# AGENTS.md

Read GitHub Issues before changing protocol behaviour. Tracker: GitHub Issues on `vahaah/plaud-link`. `.astack/profile.json` sets `tracker.kind` to `github`.

## Non-negotiables

- Independent interoperability only. README must keep the non-affiliation notice.
- Never commit vendor binaries, firmware, SDKs, real device keys, credentials, recordings, transcripts, serial numbers, or personal names/emails.
- `plaud-core` stays sans-I/O: no BLE, filesystem, or OS credential crates.
- Pull never deletes. CMD 29 is stop-transfer. CMD 30 is explicit delete and needs confirmation.
- Bind tokens stay in the injected `CredentialStore` / OS keychain. Logs and output files must not contain them.

## Gates

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo clippy -p plaud-core --target wasm32-unknown-unknown --locked -- -D warnings
```

## Hardware

Issues #2 and #5 live NB-100 checks, and issue #6 Expo Hermes checks, are maintainer hardware sign-off. CI uses synthetic fixtures and a fake transport.
