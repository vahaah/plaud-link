#!/usr/bin/env bash
set -euo pipefail
fail=0
while IFS= read -r -d '' file; do
  case "$file" in
    ./fixtures/synthetic/*) continue ;;
    ./target/*) continue ;;
    ./.git/*) continue ;;
    ./packages/plaud-wasm/pkg/*) continue ;;
    ./packages/plaud-wasm/node_modules/*) continue ;;
    ./docs/assets/tui-demo.gif) continue ;;
    ./docs/assets/tui-demo.mp4) continue ;;
  esac
  if file --mime "$file" | grep -q 'charset=binary'; then
    echo "binary file not allowed: $file" >&2
    fail=1
  fi
done < <(find . -type f -print0)
exit "$fail"
