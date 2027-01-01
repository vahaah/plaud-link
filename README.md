<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/plaud-link-mark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/plaud-link-mark-ink.svg" />
    <img src="./docs/assets/plaud-link-mark-ink.svg" alt="plaud-link" width="96" height="96" />
  </picture>
</p>

<h1 align="center"><b>plaud-link</b></h1>

<p align="center">
  Independent local BLE interoperability for Plaud voice recorders.
  <br />
  Sans-I/O Rust core, <code>plaud-cli</code>, and a WebAssembly package for JavaScript hosts.
  <br />
  <br />
  <a href="https://github.com/vahaah/plaud-link/issues">Issues</a>
  ·
  <a href="./docs/protocol.md">Protocol</a>
  ·
  <a href="./docs/hardware.md">Hardware Guide</a>
  ·
  <a href="./docs/adr/0001-invariants.md">Invariants</a>
  ·
  <a href="./LICENSE">Licence</a>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/Licence-MIT-111111?style=for-the-badge" alt="Licence: MIT" /></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-1.101-111111?style=for-the-badge&logo=rust&logoColor=white" alt="Rust" /></a>
  <a href="./packages/plaud-wasm"><img src="https://img.shields.io/badge/WebAssembly-654FF0?style=for-the-badge&logo=webassembly&logoColor=white" alt="WebAssembly" /></a>
  <a href="https://github.com/vahaah/plaud-link/actions/workflows/check.yml"><img src="https://img.shields.io/github/actions/workflow/status/vahaah/plaud-link/check.yml?branch=main&style=for-the-badge&label=check" alt="check.yml status" /></a>
</p>

This project is independent and is **not affiliated with, endorsed by, or supported by Plaud**.

> **Status:** CI on `main` builds the workspace on Linux and macOS, runs the sans-I/O core tests (including invariants I1.1–I1.5), exercises `plaud-cli` against a fake transport, and loads `packages/plaud-wasm` in Bun and Node. A live NB-100 passive probe ([#2](https://github.com/vahaah/plaud-link/issues/2)) recorded `model=NB-100`, `portVersion=20`, `ProtocolV20` from manufacturer id `0x0059`. Interrupted pull and resume on a physical recorder ([#5](https://github.com/vahaah/plaud-link/issues/5)) and Expo Hermes WebAssembly load ([#6](https://github.com/vahaah/plaud-link/issues/6)) await maintainer hardware sign-off. `plaud-cli` auto-selects ProtocolV10 or ProtocolV20 from advertisement `portVersion`. ProtocolV20 needs `bootstrap-keys` (or `provision` plus a stored bind token) so `sn-sign`, the RSA private key, and the BLE bind token are in the OS keychain.

## About plaud-link

`plaud-link` is a local interoperability stack for Plaud recorders. The first target is the NB-100 (Plaud Note). A host scans manufacturer data `0x0059` (Nordic Semiconductor, verified on live NB-100 hardware) or `0x005D`, reads `portVersion` from bytes 18–19, and then talks GATT service `0x1910` (notify `0x2BB0`, write `0x2BB1`).

`plaud-core` encodes and decodes frames, resumes a transfer from `lastPosition`, packs concatenated 80-byte Opus frames into RFC 7845 Ogg Opus, and holds bind material behind an injected `CredentialStore`. It performs no BLE, filesystem, or OS credential I/O. `plaud-cli` supplies `btleplug` and the native OS keychain. `packages/plaud-wasm` exposes the same core to JavaScript; the host supplies BLE.

A completed pull writes verified Ogg Opus and a receipt. The recording stays on the device. Delete is a separate command and needs `--yes`, a verified backup, and a matching receipt.

## Features

- **Sans-I/O protocol core**: Advertisement parser, ProtocolV10 state machine (`Disconnected` → `Connected` → `Handshaked` → `Transferring`), ProtocolV20 state machine (`Disconnected` → `PreHandshaking` → `Handshaking` → `Ready`), command codec, and RSA + ChaCha20-Poly1305 helpers, with no BLE or OS I/O in `plaud-core`.
- **Protocol selection from `portVersion`**: `1..19` selects ProtocolV10, `20..29` selects ProtocolV20, and any other value is unreadable. `plaud-cli probe` prints the branch without pairing.
- **CLI over BLE**: `scan`, `probe`, `pair`, `provision`, `bootstrap-keys`, `status`, `list`, `pull`, `delete`, `depair`, and `tui`. Scan matches manufacturer id `0x0059` or `0x005D`, GATT service `0x1910`, or a local name that starts with `PLAUD`. `scan --all` prints a redacted line for every peripheral. Serial numbers stay out of scan output. `status`, `list`, `pull`, and `delete` pick ProtocolV10 or ProtocolV20 from `portVersion`, or from `--protocol v10|v20`. The TUI keeps one BLE session open while it is active.
- **Resumable pull**: An interrupted download keeps `<out>.part` and `<out>.part.meta`. The same `pull` command resumes from the stored byte count and writes byte-identical Ogg Opus.
- **Receipt-bound delete**: `delete --yes --ogg <file>` requires `<file>.receipt`, a matching SHA-256 digest, a listed recording length, a non-empty verified Ogg backup, and a device that is not recording.
- **RFC 7845 Ogg Opus**: Each 20 ms, 80-byte frame advances the 48 kHz granule clock by 960. After `N` frames the final granule is `960 * N`, including `N = 0` and `N = 1`.
- **Native credential stores**: Bind tokens live in the OS keychain (`apple-native`, `windows-native`, `linux-native-sync-persistent`). `Debug` output redacts secrets, serials, and queued frames.
- **JavaScript hosts**: `packages/plaud-wasm` packs and verifies Ogg, selects the protocol branch, and drives `WasmSession`. CI loads the Node build in Bun and Node. Hosts supply BLE.

## Architecture & Workspace

| Path | Role |
|---|---|
| [`crates/plaud-core`](./crates/plaud-core) | Sans-I/O ProtocolV10/V20 codec, transfer resume, RFC 7845 Ogg Opus packager, credential trait, settings guards |
| [`crates/plaud-cli`](./crates/plaud-cli) | `plaud-cli` binary: `btleplug` transport, OS keychain, scan/pair/bootstrap-keys/list/pull/delete |
| [`crates/plaud-wasm`](./crates/plaud-wasm) | `wasm-bindgen` crate that wraps `plaud-core` for JavaScript |
| [`packages/plaud-wasm`](./packages/plaud-wasm) | npm package (`plaud-wasm` 0.1.0) with Node `wasm-pack` output, Bun tests, and smoke scripts |

```mermaid
flowchart LR
  subgraph hosts [Hosts supply I/O]
    CLI["plaud-cli"]
    JS["packages/plaud-wasm"]
  end
  BLE["BLE adapter"]
  KC["OS keychain"]
  FS["filesystem"]
  WASM["crates/plaud-wasm"]
  CORE["plaud-core sans-I/O"]
  CLI --> BLE
  CLI --> KC
  CLI --> FS
  CLI --> CORE
  JS --> WASM
  WASM --> CORE
```

`plaud-core` never opens a Bluetooth adapter, a file, or a keychain. The CLI and JavaScript hosts inject those operations.

## Prerequisites & Install

The repository pins Rust **1.101.0** in [`rust-toolchain.toml`](./rust-toolchain.toml), with `rustfmt`, `clippy`, and the `wasm32-unknown-unknown` target. Workspace crates declare `rust-version = "1.85"`. [rustup](https://rustup.rs) reads the pin on first `cargo` invocation.

Also needed for the WASM package:

- [`wasm-pack`](https://rustwasm.github.io/wasm-pack/)
- [Bun](https://bun.sh) (CI uses 1.2.0) and Node.js for `packages/plaud-wasm/smoke.js`

### OS Bluetooth and keychain

| OS | Bluetooth | Bind-token store | Notes |
|---|---|---|---|
| Linux | BlueZ | Secret Service (`linux-native-sync-persistent`) | Build needs `libdbus-1-dev`, `pkg-config`, and `libudev-dev`. Live hardware checks in [`docs/hardware.md`](./docs/hardware.md) run on Linux with BlueZ. |
| macOS | CoreBluetooth | Keychain (`apple-native`) | Unsigned shell binaries that use CoreBluetooth are terminated by the system. Use Linux, or a signed app bundle. A live NB-100 passive scan and probe succeeded from a Bluetooth-permitted terminal. |
| Windows | Windows Bluetooth stack | Credential Manager (`windows-native`) | Build the CLI with a working Bluetooth adapter for live scan and pull. |

### Build from source

```bash
git clone https://github.com/vahaah/plaud-link.git
cd plaud-link
cargo build --release
cargo install --path crates/plaud-cli
```

`cargo install` puts `plaud-cli` on `PATH` (usually `~/.cargo/bin`). From the workspace you can also run `./target/release/plaud-cli`.

### Build the WASM package

```bash
cargo install wasm-pack --locked
wasm-pack build crates/plaud-wasm --target nodejs --out-dir ../../packages/plaud-wasm/pkg
```

The package entry points are `packages/plaud-wasm/pkg/plaud_wasm.js` and `plaud_wasm.d.ts`. `pkg/` is gitignored; rebuild it after a clone.

## Usage

Live commands need a Bluetooth adapter and a recorder that is advertising. Device ids come from `scan`. Replace the placeholders below with those values. `pull --size` is optional; when omitted, the CLI reads the listed length for `--session`.

### `plaud-cli`

```bash
plaud-cli --help
```

```text
Usage: plaud-cli [OPTIONS] [COMMAND]

Commands:
  scan
  probe
  pair
  provision
  bootstrap-keys  Fetch ProtocolV20 keys from the owner's account and store them in the OS keychain
  status
  list
  pull
  delete
  depair
  tui             Interactive terminal UI. Keeps one BLE session open while active
  help            Print this message or the help of the given subcommand(s)

Options:
      --debug  Trace BLE packet headers on stderr. Prints at most two write bytes and four notify bytes
  -h, --help   Print help
```

`--debug` is global. Write traces print only the first two packet bytes; notify traces print only the first four. Serials, bind tokens, `sn-sign`, RSA keys, session keys, and recording bytes stay out of that output.

#### Scan and probe

`scan` lists Plaud candidates: manufacturer id `0x0059` or `0x005D`, advertised service `00001910-0000-1000-8000-00805f9b34fb`, or a local name that starts with `PLAUD` (case-insensitive). A parseable `0x0059` or `0x005D` advertisement prints `id=<id> model=<label> portVersion=<n>`. Known model labels: `888` → `NB-100`, `881` → `Note Pro`, `882` → `NotePin S`, `880` → `NotePin`. A `0x1910` or `PLAUD` match without a parseable Plaud manufacturer payload prints `id=<id> name=<name> model=unknown portVersion=unreadable mfg=[...]`. Serial numbers are parsed and not printed.

```bash
plaud-cli scan
```

```text
id=<device-id> model=NB-100 portVersion=10
```

`scan --all` prints every discovered peripheral. When the adapter returns none, the line is `peripherals=0 (check Bluetooth permission and ensure the recorder is awake and disconnected from iPhone)`. Each peripheral line is `id=<id> name=<name-or-none> services=[...] mfg=[0xXXXX(len=N,head=..,tail=..)]`. Manufacturer payloads show length, at most the first 3 bytes, and bytes from index 17 onward. Bytes `[9..17]` stay redacted. Payloads shorter than 17 bytes print `redacted`.

```bash
plaud-cli scan --all
```

`probe` reads the first parseable `0x0059` or `0x005D` advertisement and prints the protocol branch. It does not pair, change settings, or touch recordings. `portVersion` `1..19` → `ProtocolV10`, `20..29` → `ProtocolV20`. If only a `0x1910` or `PLAUD` candidate is present, the line includes `candidate_name` and a length-only `mfg` list. If nothing matches, the line is `model=unknown portVersion=unreadable branch=unreadable`.

```bash
plaud-cli probe
```

```text
id=<device-id> model=NB-100 portVersion=10 branch=ProtocolV10
```

#### Connecting a recorder already paired with iPhone

A recorder that is connected to iPhone usually stops advertising to the Mac.

1. On iPhone, open **Settings → Bluetooth** and turn Bluetooth off. Control Centre leaves active BLE peripherals connected.
2. Wake the recorder so it advertises again.
3. On macOS, grant Bluetooth to the terminal in **System Settings → Privacy & Security → Bluetooth**. Unsigned shell binaries that use CoreBluetooth are terminated; use a signed `.app` bundle, or Linux with BlueZ.
4. Run `plaud-cli probe` and `plaud-cli scan --all` before pairing. `scan --all` shows whether macOS returned zero peripherals or a candidate with service `0x1910`, a `PLAUD` name, or another manufacturer id.
5. `portVersion = 10` uses ProtocolV10. If `pair` is rejected, export recordings from the existing bind, unbind there, then retry. `portVersion >= 20` selects ProtocolV20.

#### Provision, pair, status, list

ProtocolV20 devices need owner credentials before a session can start. Prefer `bootstrap-keys`: it reads the `pld_ut` user token from stdin (or `--token-file`, including `-`), talks only to `https://*.plaud.ai`, and writes `sn-sign`, the RSA private key, and the JWT `sub` bind token into the OS keychain. The token never appears in argv, shell history, or `ps`. Nothing secret is written to disk. Success prints `provisioned`.

Copy `pld_ut` from the account website: DevTools → Application → Cookies. On macOS:

```bash
pbpaste | plaud-cli bootstrap-keys --device "$PLAUD_DEV"
```

When `--api-base` is omitted, the JWT `region` claim selects the regional host (`aws:eu-central-1` → `https://api-euc1.plaud.ai`, and the matching `apse1` / `use1` / `usw2` hosts). Unknown or missing regions use `https://api.plaud.ai`. A JSON `status` of `-302` may still redirect once to another `https://*.plaud.ai` host. Cookie pastes may include a leading `val=`, `pld_ut=`, or `Bearer ` prefix. If the account lists more than one recorder, the CLI matches the scanned BLE advertisement serial for `--device` and never prints that serial.

`provision` remains available when `sn-sign` and the RSA private key already exist as files (or `-` for stdin). It does not accept those secrets as flag values. Delete the temporary export files after the OS keychain write succeeds.

```bash
plaud-cli provision --device <device-id> --sn-sign-file sn-sign.hex --private-key-file owner.pem
```

`--private-key-file` accepts PKCS#1 (`BEGIN RSA PRIVATE KEY`) or PKCS#8 (`BEGIN PRIVATE KEY`) PEM. `--sn-sign-file` accepts raw bytes, hex, or base64.

`pair --device <id>` connects, sends handshake CMD 1 with a new 32-byte token, and stores the token in the OS keychain under that device id. On ProtocolV20 the CLI first runs `PRE_HANDSHAKE` (`65040`) and the encrypted session unwrap. A failed handshake leaves any existing stored token in place. Success prints `paired`.

```bash
plaud-cli pair --device <device-id>
plaud-cli status --device <device-id>
plaud-cli list --device <device-id>
```

`status` prints `state=<n> recording=<true|false>`. `list` prints one line per recording: `session=<id> size=<bytes>`. Later commands reuse the stored token and, on ProtocolV20, the provisioned `sn-sign` and private key. If a ProtocolV10 device is not paired, they fail with `not paired`. If a ProtocolV20 device is missing provisioned credentials, they fail with `not provisioned`. Optional `--protocol v10|v20` overrides advertisement selection.

#### Pull, resume, receipts

```bash
plaud-cli pull --device <device-id> --session <session>
plaud-cli pull --device <device-id> --session <session> --size <size> --out rec.ogg
```

`pull` lists recordings on the same BLE session. When `--size` is omitted, the listed length for `--session` is used; a missing session is an error. When `--size` is present, it must match the listed length. When `--out` is omitted, the file is `./<session>.ogg`. Bytes append to `<out>.part`. Metadata in `<out>.part.meta` binds the partial to the device id, session, and size. A partial from another device or session is refused.

A duplicate notify (`offset` behind the current position) is ignored. A dropped-packet gap (`offset` ahead of the current position) sends CMD 29, waits for the stop reply, and restarts CMD 28 from the current position on the same connection, up to 3 consecutive no-progress restarts. A CMD 28 reply with status `> 0` fails with `device refused sync, status=...`.

If Bluetooth drops, run the same command again. Resume starts at the current `.part` length (`lastPosition` on CMD 28). On ProtocolV10 success the CLI packs verified Ogg Opus to the output path. On ProtocolV20 the `.part` holds the `PLAUD.AI` container; after the listed size arrives the CLI decrypts it with the keychain RSA private key, verifies Ogg Opus CRCs and structure, then writes the Ogg file. Both paths write `<out>.receipt`, remove the `.part` files, send CMD 29 (stop transfer), and print `wrote <out>`. Pull never sends CMD 30. The recording stays on the device.

Receipt format:

```text
device=<device-id>
session=<session>
raw_len=<listed size>
sha256=<hex digest of the Ogg file>
```

#### Delete and depair

Without `--yes`, both commands print a refusal and send no CMD 30 or CMD 5:

```bash
plaud-cli delete --device <device-id> --session <session>
# delete requires --yes

plaud-cli depair --device <device-id>
# depair requires --yes
```

Delete also needs the verified backup and its receipt:

```bash
plaud-cli delete --device <device-id> --session <session> --yes --ogg rec.ogg
```

The CLI reads `rec.ogg` and `rec.ogg.receipt`. It refuses delete when confirmation is missing, the backup is missing or empty, Ogg verification fails, the receipt device/session/digest does not match, the listed recording length does not match `raw_len`, or `status` reports that the device is recording. The same guards apply to ProtocolV10 and ProtocolV20. Success prints `deleted`.

```bash
plaud-cli depair --device <device-id> --yes
```

Confirmed depair sends CMD 5 with `clear_storage = false` and prints `depaired`.

#### Interactive TUI

```bash
plaud-cli tui
plaud-cli tui --device <device-id> --out ./recordings
```

`plaud-cli` with no subcommand also opens the TUI when stdin and stdout are an interactive TTY. When they are not a TTY, the CLI prints help and exits non-zero. `--out` defaults to `./recordings` and that directory is created on demand when pulling. The header and footer show the output path.

The TUI scans, connects once, and reuses that BLE session for status, list, pull, and delete. Scripted subcommands still connect, run one command, and disconnect.

| Key | Action |
|---|---|
| `↑`/`↓` or `j`/`k` | Move selection |
| `g` / `G` | First / last row |
| `Enter` | Connect (device picker) or pull the selected recording |
| `p` | Pull the selected recording |
| `a` | Pull recordings that are not already saved |
| `r` | Refresh status and list; reconnect when disconnected |
| `c` | Reconnect |
| `d` | Delete the selected recording after `y` confirmation |
| `b` | Return to the device picker |
| `s` | Rescan |
| `q` / `Esc` / `Ctrl-C` | Quit and restore the terminal |

Delete still requires a verified local Ogg backup and matching receipt. Pull never deletes.

### `plaud-core` in Rust

Add a path dependency on `crates/plaud-core`. The example below uses the synthetic NB-100 advertisement fixture and a 160-byte Opus payload (two 80-byte frames). Bind tokens stay in the injected store; this snippet never prints them.

```rust
use plaud_core::credentials::CredentialStore;
use plaud_core::frame::encode_command;
use plaud_core::{
    pack_ogg_opus, parse_advertisement, select_protocol, verify_ogg_opus, MemoryCredentialStore,
    ProtocolKind, ProtocolV10, SecretBytes, MANUFACTURER_ID,
};

fn main() -> plaud_core::Result<()> {
    let payload = [
        0x00, 0x78, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53, 0x59, 0x4e, 0x54, 0x48, 0x30,
        0x30, 0x31, 0x00, 0x0a, 0x00,
    ];
    let ad = parse_advertisement(MANUFACTURER_ID, &payload)?;
    assert_eq!(select_protocol(ad.port_version)?, ProtocolKind::V10);

    let mut store = MemoryCredentialStore::new();
    store.put(
        "nb100",
        SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec()),
    )?;

    let mut session = ProtocolV10::new();
    session.on_connected()?;
    session.bind(&store, "nb100")?;
    let _handshake = session.take_writes();
    session.on_handshake_response(&encode_command(1, &[0, 10, 0]))?;
    session.request_list()?;
    let _list = session.take_writes();

    let raw = vec![0x11; 160];
    let ogg = pack_ogg_opus(&raw)?;
    let info = verify_ogg_opus(&ogg)?;
    assert_eq!(info.frames, 2);
    assert_eq!(info.final_granule, 1920);
    Ok(())
}
```

The host writes `session.take_writes()` to the device and feeds notify payloads back into the state machine. `ProtocolV10::stop_transfer` emits CMD 29. `ProtocolV10::delete` emits CMD 30 only after confirmation, a verified Ogg backup, matching digest and length flags, and `recording_active == false`.

### `packages/plaud-wasm` in JavaScript

Build `pkg/` first. The Node target is CommonJS, matching [`packages/plaud-wasm/smoke.js`](./packages/plaud-wasm/smoke.js).

```js
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const wasm = require("./pkg/plaud_wasm.js");

const raw = new Uint8Array(160).fill(0x11);
const ogg = wasm.pack_ogg(raw);
const granule = wasm.verify_ogg(ogg);
if (granule !== 1920) {
  throw new Error(`expected granule 1920, got ${granule}`);
}

if (wasm.select_protocol_js(10) !== "v10" || wasm.select_protocol_js(20) !== "v20") {
  throw new Error("protocol selection mismatch");
}

const session = new wasm.WasmSession();
session.connect();
session.handshake_ok();
if (session.state() !== "Handshaked") {
  throw new Error(`unexpected state ${session.state()}`);
}

const pull = session.start_pull(1, 0, 160);
const stop = session.stop();
if (stop[1] !== 29) {
  throw new Error("stop must be CMD 29");
}

if (session.depair(false) != null) {
  throw new Error("unconfirmed depair must emit nothing");
}

const handshake = wasm.encode_handshake(new Uint8Array(32).fill(0x61));
const advertisement = wasm.parse_advertisement_js(
  0x005d,
  Uint8Array.from([
    0x00, 0x78, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53, 0x59, 0x4e, 0x54,
    0x48, 0x30, 0x30, 0x31, 0x00, 0x0a, 0x00,
  ]),
);
```

`verify_ogg` returns the final granule as a JavaScript number. `encode_delete(sessionId, confirmed, verifiedOgg)` and `WasmSession.delete` require confirmation and a verified non-empty Ogg backup. `WasmSession.delete` also refuses while `set_recording(true)`. The host writes the returned frames over its own BLE stack.

From `packages/plaud-wasm`:

```bash
node smoke.js
```

## Security & Safety Model

The transfer invariants are recorded in [`docs/adr/0001-invariants.md`](./docs/adr/0001-invariants.md) and covered by named tests `i1_1` … `i1_5` in `crates/plaud-core/tests/invariants.rs`.

1. **I1.1 — explicit-only delete.** A pull never sends CMD 30. CMD 29 stops a transfer and is never treated as delete. Delete is refused when `--yes` is missing, the Ogg CRC/length/digest check failed, the receipt does not match the device and session, the listed recording length does not match, the backup is empty, or a recording is active.
2. **I1.2 — idempotent resumable transfers.** Resume from `lastPosition` and `<out>.part` produces byte-for-byte the same Ogg Opus as an uninterrupted pull. Partial files are bound to device id, session, and size.
3. **I1.3 — RFC 7845 granule clock.** Each 20 ms, 80-byte, 16 kHz Opus frame advances the 48 kHz granule position by 960. Verification checks page CRCs, contiguous sequence numbers, OpusHead/OpusTags, and a final granule of `960 * N`.
4. **I1.4 — native OS keychain and redacted `Debug`.** Bind tokens stay in the injected `CredentialStore` / OS keychain. Core, CLI, and WASM paths do not persist plaintext secrets in logs or output files. `SecretBytes`, `Advertisement`, `Command::Handshake`, `ScanHit`, and `ProtocolV10` redact secret or serial fields in `Debug`.
5. **I1.5 — cloud-sync and `SAVE_RAW_FILE` guards.** Vendor auto sync stays disabled (`refuse_enable_auto_sync`). Enabling `SAVE_RAW_FILE` raises the warning `SAVE_RAW_FILE writes an uncompressed copy that wireless pull cannot fetch`.

Do not commit vendor binaries, firmware, SDKs, real device keys, credentials, recordings, transcripts, serial numbers, or personal names and emails.

## Development & Checks

These are the gates in [`AGENTS.md`](./AGENTS.md) and [`.github/workflows/check.yml`](./.github/workflows/check.yml):

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo clippy -p plaud-core --target wasm32-unknown-unknown --locked -- -D warnings
bash scripts/check-core-boundary.sh
bash scripts/check-binaries.sh
cargo deny check
```

Linux also needs the BLE build packages listed above. CI installs `cargo-deny` 0.22.3 and runs gitleaks 8.24.3:

```bash
gitleaks detect --config .gitleaks.toml --redact --no-git
```

WASM package, matching CI:

```bash
cargo install wasm-pack --locked
wasm-pack build crates/plaud-wasm --target nodejs --out-dir ../../packages/plaud-wasm/pkg
bun test packages/plaud-wasm
node packages/plaud-wasm/smoke.js
```

[`packages/plaud-wasm/electron-smoke.js`](./packages/plaud-wasm/electron-smoke.js) is the Electron load check. It is not part of the GitHub Actions job.

## Hardware Verification

CI never talks to a recorder. A maintainer runs the live checks on Linux with BlueZ, or on macOS from a Bluetooth-permitted terminal. Record only model, `portVersion`, and pass/fail. Do not record serial numbers, credentials, or recording content.

A live NB-100 passive probe recorded `model=NB-100`, `portVersion=20`, `ProtocolV20`. The advertisement used manufacturer id `0x0059`.

The steps are in [`docs/hardware.md`](./docs/hardware.md):

- [#2](https://github.com/vahaah/plaud-link/issues/2) — passive `plaud-cli probe` for NB-100 `portVersion`
- [#5](https://github.com/vahaah/plaud-link/issues/5) — scan, pair, list, interrupted pull, resume; confirm delete and depair do nothing without `--yes`
- [#6](https://github.com/vahaah/plaud-link/issues/6) — load `packages/plaud-wasm` in Expo iOS and Android Dev Builds

## Documentation

| Document | Contents |
|---|---|
| [`AGENTS.md`](./AGENTS.md) | Non-negotiables, workspace gates, hardware sign-off notes |
| [`CONTEXT.md`](./CONTEXT.md) | Glossary: NB-100, `portVersion`, ProtocolV10/V20, bind token, CMD 28/29/30, granule clock, `SAVE_RAW_FILE` |
| [`docs/protocol.md`](./docs/protocol.md) | Advertisement layout, GATT UUIDs, frame format, command ids, ProtocolV20 pre-handshake and containers |
| [`docs/hardware.md`](./docs/hardware.md) | Maintainer hardware checks for issues #2, #5, and #6 |
| [`docs/adr/0001-invariants.md`](./docs/adr/0001-invariants.md) | Transfer invariants I1.1–I1.5 |

## Licence

MIT. See [LICENSE](./LICENSE).
