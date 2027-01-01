# plaud-link

Independent Rust sans-I/O library, WASM package, and CLI for direct local BLE interoperability with Plaud voice recorders.

This project is independent and is **not affiliated with, endorsed by, or supported by Plaud**.

## What it does

- `plaud-core`: ProtocolV10 framing, advertisement parser, transfer resume, RFC 7845 Ogg Opus packaging, and synthetic ProtocolV20 session/container crypto. No BLE or OS I/O.
- `plaud-cli`: scan, probe, pair, status, list, pull, and delete. Bind tokens stay in the OS keychain.
- `plaud-wasm` / `packages/plaud-wasm`: the same sans-I/O core for JavaScript hosts. Hosts supply BLE.

## Checks

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
```

WASM:

```bash
wasm-pack build crates/plaud-wasm --target nodejs --out-dir ../../packages/plaud-wasm/pkg
bun test packages/plaud-wasm
```

## Hardware

Live NB-100 scan and pull need a Bluetooth adapter. See [docs/hardware.md](docs/hardware.md). Physical device checks are maintainer sign-off, not CI.

## Licence

MIT. See [LICENSE](LICENSE).
