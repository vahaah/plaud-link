#!/usr/bin/env bash
set -euo pipefail
manifest="crates/plaud-core/Cargo.toml"
if grep -Eiq 'btleplug|tokio|keyring|bluez|dbus|serialport|rusb' "$manifest"; then
  echo "plaud-core must not depend on BLE or OS I/O crates" >&2
  exit 1
fi
echo "plaud-core boundary ok"
