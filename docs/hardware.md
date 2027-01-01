# Hardware checks

CI never talks to a recorder. A maintainer runs these on Linux with BlueZ, or on macOS from a Bluetooth-permitted terminal.

Unsigned macOS shell binaries that use CoreBluetooth are terminated by the system. Use Linux, or a signed app bundle.

A live NB-100 passive scan and probe on macOS CoreBluetooth succeeded from a Bluetooth-permitted terminal. The recorder advertised local name `PLAUD_NOTE` and manufacturer id `0x0059` (Nordic Semiconductor).

## Connecting a recorder already paired with iPhone

A recorder that is connected to iPhone usually stops advertising to the Mac.

1. On iPhone, open **Settings → Bluetooth** and turn Bluetooth off. Control Centre leaves active BLE peripherals connected.
2. Wake the recorder so it advertises again.
3. On macOS, grant Bluetooth to the terminal in **System Settings → Privacy & Security → Bluetooth**. If macOS aborts an unsigned binary, use a signed `.app` bundle or Linux with BlueZ.
4. Run `plaud-cli probe` and `plaud-cli scan --all` before pairing. `scan --all` reports `peripherals=0` when the adapter sees nothing, and otherwise prints a redacted line per peripheral (`id`, name, services, manufacturer id and payload length). Serial bytes stay out of that output.
5. `portVersion = 10` uses ProtocolV10. If `pair` is rejected, export recordings from the recorder's existing bind, unbind there, then retry. `portVersion >= 20` selects ProtocolV20 and needs `plaud-cli bootstrap-keys` (or `provision`) before `status`, `list`, `pull`, or `delete`.

## Issue #2 — passive portVersion probe

1. Power the NB-100 so it advertises. If it is already paired with iPhone, follow the section above.
2. Run `plaud-cli probe`. If the note is unreadable, run `plaud-cli scan --all`.
3. Record only `model` and `portVersion`. Do not record serial numbers or credentials.
4. Confirm the scan did not pair, change settings, or alter recordings.
5. Branch:
   - `portVersion = 10` → ProtocolV10
   - `portVersion >= 20` → ProtocolV20
   - unreadable → stop and re-scan

Recorded live NB-100 result (macOS CoreBluetooth passive probe, no serials or device ids): `model=NB-100`, `portVersion=20`, `ProtocolV20`. Manufacturer id `0x0059`.

## Issue #5 — live pull with resume

1. `plaud-cli scan`
2. If `portVersion` is 20 or above, provision ProtocolV20 credentials once. Prefer `bootstrap-keys` so the user token never lands in argv, shell history, or a plaintext file:
   On macOS, copy `pld_ut` from the account site DevTools → Application → Cookies, then:
   `pbpaste | plaud-cli bootstrap-keys --device "$PLAUD_DEV"`
   On Linux: `wl-paste | plaud-cli bootstrap-keys --device "$PLAUD_DEV"` or `xclip -o | plaud-cli bootstrap-keys --device "$PLAUD_DEV"`.
   `--token-file` may point at a path or `-` for stdin. Cookie pastes may include a leading `val=`, `pld_ut=`, or `Bearer ` prefix. When `--api-base` is omitted, the JWT `region` claim selects the regional `https://*.plaud.ai` host. The command stores `sn-sign`, the RSA private key, and the JWT `sub` bind token in the OS keychain and prints only `provisioned`.
   Fallback when the key files already exist: `plaud-cli provision --device <id> --sn-sign-file sn-sign.bin --private-key-file owner.pem`. Delete any temporary export files after the keychain write succeeds. `provision` does not store the bind token; `pair` still does that.
3. If `portVersion` is below 20, `plaud-cli pair --device <id>`.
4. `plaud-cli list --device <id>` and `plaud-cli status --device <id>`. Add `--debug` to print BLE packet headers only (first two write bytes, first four notify bytes).
5. Start `plaud-cli pull ...`, interrupt Bluetooth, then run the same pull again.
6. Confirm the output is verified Ogg Opus and the recording is still on the device.
7. Confirm `delete` and depair do nothing without `--yes`.

`--protocol v10|v20` overrides advertisement selection when a scan cannot be repeated.

Record the result without serial numbers, credentials, or recording content.

## Issue #6 — Expo Hermes

Load `packages/plaud-wasm` in Expo iOS and Android Dev Builds. Record pass or fail per platform. If load fails, report that before changing bindings.
