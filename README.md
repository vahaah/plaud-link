<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/plaud-link-mark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/plaud-link-mark-ink.svg" />
    <img src="./docs/assets/plaud-link-mark-ink.svg" alt="plaud-link" width="96" height="96" />
  </picture>
</p>

<h1 align="center"><b>plaud-link</b></h1>

<p align="center">
  Local BLE client for Plaud voice recorders. Pull verified Ogg Opus straight off the hardware.
  <br />
  Sans-I/O Rust core, <code>plaud-cli</code>, and a WebAssembly package for JavaScript hosts.
  <br />
  <br />
  <a href="#prerequisites--install">Install</a>
  ·
  <a href="#quickstart">Quickstart</a>
  ·
  <a href="./docs/protocol.md">Protocol</a>
  ·
  <a href="./docs/hardware.md">Hardware Checks</a>
  ·
  <a href="./docs/adr/0001-invariants.md">Invariants</a>
  ·
  <a href="./CHANGELOG.md">Changelog</a>
  ·
  <a href="https://github.com/vahaah/plaud-link/issues">Issues</a>
  ·
  <a href="./LICENSE">Licence</a>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/Licence-MIT-111111?style=for-the-badge" alt="Licence: MIT" /></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-1.101-111111?style=for-the-badge&logo=rust&logoColor=white" alt="Rust" /></a>
  <a href="./packages/plaud-wasm"><img src="https://img.shields.io/badge/WebAssembly-111111?style=for-the-badge&logo=webassembly&logoColor=white" alt="WebAssembly" /></a>
  <a href="https://github.com/vahaah/plaud-link/actions/workflows/check.yml"><img src="https://img.shields.io/github/actions/workflow/status/vahaah/plaud-link/check.yml?branch=main&style=for-the-badge&label=check" alt="check.yml status" /></a>
</p>

<p align="center">This project is independent and is <strong>not affiliated with, endorsed by, or supported by Plaud</strong>.</p>

<p align="center">
  <img src="./docs/assets/tui-demo.gif" alt="plaud-cli interactive TUI demo" />
</p>

Live Plaud Note (NB-100): scan, ProtocolV20 handshake, recordings table, and live pull progress.

[Watch full-resolution MP4](./docs/assets/tui-demo.mp4)

## About

`plaud-link` talks to Plaud recorders over BLE from a local host. The first verified target is the Plaud Note (`NB-100`).

- [`plaud-core`](./crates/plaud-core) encodes and decodes frames, resumes a transfer from `lastPosition`, unwraps ProtocolV20 session keys, decrypts `PLAUD.AI` audio containers, packs RFC 7845 Ogg Opus, and holds bind material behind an injected `CredentialStore`. It performs no BLE, filesystem, or OS credential I/O.
- [`plaud-cli`](./crates/plaud-cli) supplies `btleplug` and the native OS keychain.
- [`packages/plaud-wasm`](./packages/plaud-wasm) exposes the same core to JavaScript. The host supplies BLE.

A completed pull writes verified Ogg Opus and a receipt. The recording stays on the device. Delete is a separate command and needs confirmation, a verified backup, and a matching receipt.

## Prerequisites & install

The repository pins Rust **1.101.0** in [`rust-toolchain.toml`](./rust-toolchain.toml), with `rustfmt`, `clippy`, and the `wasm32-unknown-unknown` target. Workspace crates declare `rust-version = "1.85"`. [rustup](https://rustup.rs) reads the pin on first `cargo` invocation.

WASM package builds also need [`wasm-pack`](https://wasm-bindgen.github.io/wasm-pack/). CI uses [Bun](https://bun.sh) 1.2.0 and Node.js for `packages/plaud-wasm`.

### OS Bluetooth and keychain

**macOS**: CoreBluetooth · Keychain (`apple-native`)

- Grant Bluetooth to the terminal in **System Settings → Privacy & Security → Bluetooth**.
- Live NB-100 scan, probe, bootstrap, status, list, pull, and TUI ran from a Bluetooth-permitted terminal.

**Linux**: BlueZ · Secret Service (`linux-native-sync-persistent`)

- Build needs `libdbus-1-dev`, `pkg-config`, and `libudev-dev`.

**Windows**: Windows Bluetooth stack · Credential Manager (`windows-native`)

- Live scan and pull need a working Bluetooth adapter.

### Prebuilt binaries

Download the archive for your platform and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/vahaah/plaud-link/releases/latest):

- macOS Apple Silicon: `plaud-cli-v*-aarch64-apple-darwin.tar.gz`
- macOS Intel: `plaud-cli-v*-x86_64-apple-darwin.tar.gz`
- Linux x86_64: `plaud-cli-v*-x86_64-unknown-linux-gnu.tar.gz`

`SHA256SUMS.txt` lists every platform archive. Verify only the file you downloaded, then extract `plaud-cli`:

```bash
shasum -a 256 --ignore-missing -c SHA256SUMS.txt
tar -xzf plaud-cli-v0.1.0-aarch64-apple-darwin.tar.gz
```

On macOS, Gatekeeper may quarantine a downloaded binary. Clear the attribute with `xattr -d com.apple.quarantine plaud-cli` if the first launch is blocked. Grant Bluetooth to the terminal as described above.

### Build from source

```bash
git clone https://github.com/vahaah/plaud-link.git
cd plaud-link
cargo install --path crates/plaud-cli
```

`cargo install` puts `plaud-cli` on `PATH` (usually `~/.cargo/bin`). From the workspace you can also `cargo build --release` and run `./target/release/plaud-cli`.

```bash
cargo install wasm-pack --locked
wasm-pack build crates/plaud-wasm --target nodejs --out-dir ../../packages/plaud-wasm/pkg
```

The package entry points are `packages/plaud-wasm/pkg/plaud_wasm.js` and `plaud_wasm.d.ts`. `pkg/` is gitignored. Rebuild it after a clone.

## Quickstart

Live commands need a Bluetooth adapter and a recorder that is advertising. Device ids come from `scan`. Set `PLAUD_DEV` to that id.

### Switch a Plaud Note from iPhone to Mac

A recorder connected to iPhone usually stops advertising to the Mac.

1. On iPhone, open **Settings → Bluetooth** and turn Bluetooth off. Control Centre leaves active BLE peripherals connected.
2. Wake the recorder so it advertises again.
3. On macOS, grant Bluetooth to the terminal as above.
4. Run `plaud-cli scan` (and `plaud-cli scan --all` if nothing matches).

### Discover the device

```bash
plaud-cli scan
plaud-cli scan --all
plaud-cli probe
```

`scan` lists Plaud candidates: manufacturer id `0x0059` or `0x005D`, advertised service `00001910-0000-1000-8000-00805f9b34fb`, or a local name that starts with `PLAUD` (case-insensitive). A parseable advertisement prints `id=<id> model=<label> portVersion=<n>`. Serial numbers stay out of scan output.

`scan --all` prints every discovered peripheral. When the adapter returns none, the line is `peripherals=0 (check Bluetooth permission and ensure the recorder is awake and disconnected from iPhone)`. Manufacturer payloads show length, at most the first 3 bytes, and bytes from index 17 onward. Bytes `[9..17]` stay redacted.

`probe` reads the first parseable `0x0059` or `0x005D` advertisement and prints `id=<device-id> model=NB-100 portVersion=20 branch=ProtocolV20`. It does not pair, change settings, or touch recordings. `probe` has no `--device` flag.

```bash
export PLAUD_DEV=<device-id>
```

### One-time ProtocolV20 key setup

`portVersion` 20 or above needs owner credentials before a session can start. Prefer `bootstrap-keys`. It reads the `pld_ut` user token from stdin (or `--token-file`, including `-`), talks only to `https://*.plaud.ai`, Fernet-decrypts account responses, and writes `sn-sign`, the RSA private key, and the JWT `sub` bind token into the OS keychain. The token never appears in argv, shell history, or `ps`. Nothing secret is written to disk. Success prints `provisioned`.

Copy `pld_ut` from [web.plaud.ai](https://web.plaud.ai): DevTools → Application → Cookies. On macOS:

```bash
pbpaste | plaud-cli bootstrap-keys --device "$PLAUD_DEV"
```

On Linux: `wl-paste | plaud-cli bootstrap-keys --device "$PLAUD_DEV"` or `xclip -o | plaud-cli bootstrap-keys --device "$PLAUD_DEV"`.

When `--api-base` is omitted, the JWT `region` claim selects the regional host (`aws:eu-central-1` → `https://api-euc1.plaud.ai`, and the matching `apse1` / `use1` / `usw2` hosts). Unknown or missing regions use `https://api.plaud.ai`. A JSON `status` of `-302` may still redirect once to another `https://*.plaud.ai` host. Cookie pastes may include a leading `val=`, `pld_ut=`, or `Bearer ` prefix. If the account lists more than one recorder, the CLI matches the scanned BLE advertisement serial for `--device` and never prints that serial.

`provision` remains available when `sn-sign` and the RSA private key already exist as files (or `-` for stdin). It does not accept those secrets as flag values, and it does not store the bind token. Run `pair` after `provision`. Delete the temporary export files after the OS keychain write succeeds.

```bash
plaud-cli provision --device "$PLAUD_DEV" --sn-sign-file sn-sign.hex --private-key-file owner.pem
plaud-cli pair --device "$PLAUD_DEV"
```

`--private-key-file` accepts PKCS#1 (`BEGIN RSA PRIVATE KEY`) or PKCS#8 (`BEGIN PRIVATE KEY`) PEM. `--sn-sign-file` accepts raw bytes, hex, or base64.

ProtocolV10 (`portVersion` below 20) uses `pair` instead of `bootstrap-keys`. `pair` connects, sends handshake CMD 1 with a new 32-byte token, and stores the token in the OS keychain under that device id. On ProtocolV20 the CLI first runs `PRE_HANDSHAKE` (`65040`) and the encrypted session unwrap. A failed handshake leaves any existing stored token in place. Success prints `paired`.

### Interactive TUI

```bash
plaud-cli
plaud-cli tui
plaud-cli tui --device "$PLAUD_DEV" --out ./recordings
```

`plaud-cli` with no subcommand opens the TUI when stdin and stdout are an interactive TTY. Otherwise it prints help and exits non-zero. `--out` defaults to `./recordings` and that directory is created on demand when pulling.

The TUI scans, connects once, and reuses that BLE session for status, list, pull, and delete. The device picker lists name, model, protocol, redacted serial, RSSI, and id. The dashboard shows live status and a recordings table (`Session ID`, `Recorded At`, `Size`, `Local`). A pull draws a progress gauge. Files land at `<out>/<device>/<session>.ogg` (device ids are sanitised to `[A-Za-z0-9._-]`). `Local` is `Saved` only when the Ogg verifies and the receipt matches device, session, and listed size. Delete opens a modal that requires `y` / `n`. Pull never deletes.

| Key | Action |
|---|---|
| `↑`/`↓` or `j`/`k` | Move selection |
| `g` / `G` | First / last row |
| `Enter` | Connect (device picker) or pull the selected recording |
| `p` | Pull the selected recording |
| `a` | Pull recordings that are not already saved |
| `r` | Refresh status and list, reconnect when disconnected |
| `c` | Reconnect |
| `d` | Open delete confirmation (`y` confirm, `n` / `Esc` cancel) |
| `b` | Return to the device picker |
| `s` | Rescan |
| `q` / `Esc` / `Ctrl-C` | Quit and restore the terminal |

### Scriptable status, list, pull

```bash
plaud-cli status --device "$PLAUD_DEV"
plaud-cli list --device "$PLAUD_DEV"
plaud-cli pull --device "$PLAUD_DEV" --session <id>
```

## Hardware & protocol support

A host scans manufacturer data `0x0059` (Nordic Semiconductor) or `0x005D`, reads `portVersion` from bytes 18-19, and then uses GATT service `0x1910` (notify `0x2BB0`, write `0x2BB1`).

**Plaud Note (`NB-100`, model `888`)**: Nordic `0x0059`, `portVersion=20`, `ProtocolV20`

- Verified live on macOS CoreBluetooth: scan, probe, key bootstrap, status, list, resilient pull, interactive TUI.

**Earlier NB-100 fixtures**: `0x005D`, `portVersion=10`, `ProtocolV10`

- Implemented. The CLI auto-selects from advertisement `portVersion`.

**Note Pro (`881`), NotePin S (`882`), NotePin (`880`)**: same manufacturer layout and model labels

- Protocol selected from `portVersion` (`1..19` → V10, `20..29` → V20).
- Labels parse today. Live sessions on those models are not signed off.

`plaud-cli probe` prints the protocol branch without pairing. Any other `portVersion` is unreadable.

CI never talks to a recorder. It uses synthetic fixtures and a fake transport. Live sign-off steps are in [Hardware verification](#hardware-verification).

## CLI reference

<details>
<summary>CLI reference (commands, pull/resume, delete/depair)</summary>

| Command | What it does |
|---|---|
| `scan` | List Plaud candidates from manufacturer id `0x0059` or `0x005D`, GATT service `0x1910`, or a `PLAUD` local name. `--all` prints a redacted line for every peripheral. |
| `probe` | Print the protocol branch from the first parseable advertisement. Does not pair, change settings, or touch recordings. |
| `pair` | Connect, send handshake CMD 1 with a new 32-byte token, and store the token in the OS keychain. |
| `provision` | Store `sn-sign` and the RSA private key from files (or stdin) in the OS keychain. Does not store the bind token. |
| `bootstrap-keys` | Fetch ProtocolV20 keys from the owner's account and store `sn-sign`, the RSA private key, and the JWT `sub` bind token in the OS keychain. |
| `status` | Print `state=<n> recording=<true\|false>`. |
| `list` | Print one line per recording: `session=<id> size=<bytes>`. |
| `pull` | Download a recording as verified Ogg Opus, write `<out>.receipt`, and leave the recording on the device. |
| `delete` | Delete a recording after `--yes`, a verified Ogg backup, and a matching receipt. |
| `depair` | Unbind the device after `--yes`. Sends CMD 5 with `clear_storage = false`. |
| `tui` | Open the interactive terminal UI and keep one BLE session open while it is active. |

`--debug` is global. Write traces print only the first two packet bytes. Notify traces print only the first four. Serials, bind tokens, `sn-sign`, RSA keys, session keys, and recording bytes stay out of that output.

`status`, `list`, `pull`, `delete`, and `pair` accept optional `--protocol v10|v20` to override advertisement selection. Later commands reuse the stored token and, on ProtocolV20, the provisioned `sn-sign` and private key. If a ProtocolV10 device is not paired, they fail with `not paired`. If a ProtocolV20 device is missing provisioned credentials, they fail with `not provisioned`.

### Pull, resume, receipts

```bash
plaud-cli pull --device "$PLAUD_DEV" --session <session>
plaud-cli pull --device "$PLAUD_DEV" --session <session> --size <size> --out rec.ogg
```

`pull` lists recordings on the same BLE session. When `--size` is omitted, the CLI uses the listed length for `--session`. A missing session is an error. When `--size` is present, it must match the listed length. When `--out` is omitted, the file is `./<session>.ogg`. Bytes append to `<out>.part`. Metadata in `<out>.part.meta` binds the partial to the device id, session, and size. The CLI refuses a partial from another device or session.

A duplicate notify (`offset` behind the current position) is ignored. A dropped-packet gap (`offset` ahead of the current position) sends CMD 29, waits for the stop reply, and restarts CMD 28 from the current position on the same connection, up to 3 consecutive no-progress restarts. A CMD 28 reply with status `> 0` fails with `device refused sync, status=...`.

If Bluetooth drops, run the same command again. Resume starts at the current `.part` length (`lastPosition` on CMD 28). On ProtocolV10 success the CLI packs verified Ogg Opus to the output path. On ProtocolV20 the `.part` holds the `PLAUD.AI` container. After the listed size arrives the CLI decrypts it with the keychain RSA private key, verifies Ogg Opus CRCs and structure, then writes the Ogg file. Both paths write `<out>.receipt`, remove the `.part` files, send CMD 29 (stop transfer), and print `wrote <out>`. Pull never sends CMD 30. The recording stays on the device.

Receipt format:

```text
device=<device-id>
session=<session>
raw_len=<listed size>
sha256=<hex digest of the Ogg file>
```

### Delete and depair

Without `--yes`, both commands print a refusal and send no CMD 30 or CMD 5:

```bash
plaud-cli delete --device "$PLAUD_DEV" --session <session>
# delete requires --yes

plaud-cli depair --device "$PLAUD_DEV"
# depair requires --yes
```

Delete also needs the verified backup and its receipt:

```bash
plaud-cli delete --device "$PLAUD_DEV" --session <session> --yes --ogg rec.ogg
```

The CLI reads `rec.ogg` and `rec.ogg.receipt`. It refuses delete when:

- confirmation is missing
- the backup is missing or empty
- Ogg verification fails
- the receipt device, session, or digest does not match
- the listed recording length does not match `raw_len`
- `status` reports that the device is recording

The same guards apply to ProtocolV10 and ProtocolV20. Success prints `deleted`.

```bash
plaud-cli depair --device "$PLAUD_DEV" --yes
```

Confirmed depair sends CMD 5 with `clear_storage = false` and prints `depaired`.

</details>

## Workspace architecture

| Path | Role |
|---|---|
| [`crates/plaud-core`](./crates/plaud-core) | Sans-I/O ProtocolV10/V20 codec, ChaCha20-Poly1305 AEAD, RSA session unwrap, `PLAUD.AI` container decrypt, transfer resume, RFC 7845 Ogg Opus packager, credential trait, settings guards |
| [`crates/plaud-cli`](./crates/plaud-cli) | `plaud-cli` binary: `btleplug` transport, OS keychain, scan/pair/bootstrap-keys/list/pull/delete, interactive TUI |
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

<details>
<summary><code>plaud-core</code> in Rust</summary>

Add a path dependency on `crates/plaud-core`. The example below uses the synthetic NB-100 advertisement fixture and a 160-byte Opus payload (two 80-byte frames). Bind tokens stay in the injected store. This snippet never prints them.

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

The host writes `session.take_writes()` to the device and feeds notify payloads back into the state machine. `ProtocolV10::stop_transfer` emits CMD 29. `ProtocolV10::delete` emits CMD 30 only after confirmation, a verified Ogg backup, matching digest and length flags, and `recording_active == false`. ProtocolV20 lives in `plaud_core::protocol_v20` (`handshake_v20`, `unwrap_session`, `decrypt_container`).

</details>

<details>
<summary><code>packages/plaud-wasm</code> in JavaScript</summary>

Build `pkg/` first. The Node target is CommonJS, matching [`packages/plaud-wasm/smoke.js`](./packages/plaud-wasm/smoke.js). The same `pkg/` load works from Bun, Node, and Electron (`electron-smoke.js`). `WasmSession` drives ProtocolV10. `select_protocol_js` reports `v10` or `v20` from `portVersion`.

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

</details>

## Security & privacy

Bind tokens, `sn-sign`, and RSA private keys stay in the injected `CredentialStore` / OS keychain. `bootstrap-keys` never writes those secrets to disk. Logs, `--debug` traces, scan output, and the TUI redact serials. Receipts and `.part.meta` store device id, session, size, and Ogg digest, never keys or recording bytes.

Pull never deletes. CMD 29 stops a transfer. CMD 30 is explicit delete and is refused while the device is recording, without confirmation, or without a verified local Ogg plus a receipt whose device, session, size, and SHA-256 match.

The transfer invariants are recorded in [`docs/adr/0001-invariants.md`](./docs/adr/0001-invariants.md) and covered by named tests `i1_1` … `i1_5` in `crates/plaud-core/tests/invariants.rs`.

1. **I1.1: explicit-only delete.** A pull never sends CMD 30. CMD 29 stops a transfer and is never treated as delete. Delete is refused when `--yes` is missing, the Ogg CRC/length/digest check failed, the receipt does not match the device and session, the listed recording length does not match, the backup is empty, or a recording is active.
2. **I1.2: idempotent resumable transfers.** Resume from `lastPosition` and `<out>.part` produces byte-for-byte the same Ogg Opus as an uninterrupted pull. Partial files are bound to device id, session, and size.
3. **I1.3: RFC 7845 granule clock.** Each 20 ms, 80-byte, 16 kHz Opus frame advances the 48 kHz granule position by 960. Verification checks page CRCs, contiguous sequence numbers, OpusHead/OpusTags, and a final granule of `960 * N`.
4. **I1.4: native OS keychain and redacted `Debug`.** Bind tokens stay in the injected `CredentialStore` / OS keychain. Core, CLI, and WASM paths do not persist plaintext secrets in logs or output files. `SecretBytes`, `Advertisement`, `Command::Handshake`, `ScanHit`, and `ProtocolV10` redact secret or serial fields in `Debug`.
5. **I1.5: cloud-sync and `SAVE_RAW_FILE` guards.** Vendor auto sync stays disabled (`refuse_enable_auto_sync`). Enabling `SAVE_RAW_FILE` raises the warning `SAVE_RAW_FILE writes an uncompressed copy that wireless pull cannot fetch`.

Do not commit vendor binaries, firmware, SDKs, real device keys, credentials, recordings, transcripts, serial numbers, or personal names and emails.

## Development & verification

<details>
<summary>Development & verification gates</summary>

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

</details>

## Hardware verification

CI never talks to a recorder. A maintainer runs the live checks on Linux with BlueZ, or on macOS from a Bluetooth-permitted terminal. Record only model, `portVersion`, and pass/fail. Do not record serial numbers, credentials, or recording content.

A live NB-100 on macOS CoreBluetooth recorded `model=NB-100`, `portVersion=20`, `ProtocolV20`, manufacturer id `0x0059`. The same host path covers scan, probe, `bootstrap-keys`, status, list, resilient pull, and the interactive TUI.

The steps are in [`docs/hardware.md`](./docs/hardware.md):

- [#2](https://github.com/vahaah/plaud-link/issues/2): passive `plaud-cli probe` for NB-100 `portVersion`
- [#5](https://github.com/vahaah/plaud-link/issues/5): scan, pair, list, interrupted pull, resume, confirm delete and depair do nothing without `--yes`
- [#6](https://github.com/vahaah/plaud-link/issues/6): load `packages/plaud-wasm` in Expo iOS and Android Dev Builds

## Documentation

| Document | Contents |
|---|---|
| [`AGENTS.md`](./AGENTS.md) | Non-negotiables, workspace gates, hardware sign-off notes |
| [`CONTEXT.md`](./CONTEXT.md) | Glossary: NB-100, `portVersion`, ProtocolV10/V20, bind token, CMD 28/29/30, granule clock, `SAVE_RAW_FILE` |
| [`docs/protocol.md`](./docs/protocol.md) | Advertisement layout, GATT UUIDs, frame format, command ids, ProtocolV20 pre-handshake and containers |
| [`docs/hardware.md`](./docs/hardware.md) | Maintainer hardware checks for issues #2, #5, and #6 |
| [`docs/adr/0001-invariants.md`](./docs/adr/0001-invariants.md) | Transfer invariants I1.1-I1.5 |
| [`CHANGELOG.md`](./CHANGELOG.md) | Release notes in Keep a Changelog format |

## Licence

MIT. See [LICENSE](./LICENSE).
