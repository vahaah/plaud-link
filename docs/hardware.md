# Hardware checks

CI never talks to a recorder. A maintainer runs these on Linux with BlueZ.

Unsigned macOS shell binaries that use CoreBluetooth are terminated by the system. Use Linux, or a signed app bundle.

## Issue #2 — passive portVersion probe

1. Power the NB-100 so it advertises.
2. Run `plaud-cli probe`.
3. Record only `model` and `portVersion`. Do not record serial numbers or credentials.
4. Confirm the scan did not pair, change settings, or alter recordings.
5. Branch:
   - `portVersion = 10` → ProtocolV10
   - `portVersion >= 20` → ProtocolV20
   - unreadable → stop and re-scan

## Issue #5 — live pull with resume

1. `plaud-cli scan`
2. `plaud-cli pair --device <id>`
3. `plaud-cli list --device <id>` and `plaud-cli status --device <id>`
4. Start `plaud-cli pull ...`, interrupt Bluetooth, then run the same pull again.
5. Confirm the output is verified Ogg Opus and the recording is still on the device.
6. Confirm `delete` and depair do nothing without `--yes`.

Record the result without serial numbers, credentials, or recording content.

## Issue #6 — Expo Hermes

Load `packages/plaud-wasm` in Expo iOS and Android Dev Builds. Record pass or fail per platform. If load fails, report that before changing bindings.
