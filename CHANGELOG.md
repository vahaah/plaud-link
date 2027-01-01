# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2027-01-01

### Added

- Sans-I/O `plaud-core` crate with `ProtocolV10` and live-verified `ProtocolV20` over ChaCha20-Poly1305 AEAD, RSA unwrap, audio container decryption, Ogg Opus packaging, and resumable transfer with gap recovery.
- `plaud-cli` binary with an interactive `ratatui` TUI (persistent BLE session, device picker, recordings table, progress gauge, namespaced backups, verified Ogg+receipt status, explicit delete confirmation modal) and a scriptable CLI (`scan`, `probe`, `bootstrap-keys`, `provision`, `status`, `list`, `pull`, `delete`).
- OS keychain credential storage with zero key files on disk and redacted serials.
- `crates/plaud-wasm` and `packages/plaud-wasm` WebAssembly bindings with Bun parity tests.
- Live hardware verification on Plaud Note (`NB-100`, Nordic `0x0059`, `portVersion=20`) on macOS CoreBluetooth.

[Unreleased]: https://github.com/vahaah/plaud-link/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/vahaah/plaud-link/releases/tag/v0.1.0
