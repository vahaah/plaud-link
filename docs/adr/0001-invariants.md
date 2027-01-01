# ADR 0001 — transfer invariants

## I1.1 No implicit deletion

A pull never sends CMD 30. CMD 29 stops a transfer and is never treated as delete. Delete is refused when confirmation is missing, the Ogg CRC/length/digest check failed, or a recording is active.

## I1.2 Idempotent resume

Resuming from `lastPosition` / `.part` produces byte-for-byte the same Ogg Opus as an uninterrupted pull.

## I1.3 Granule clock

Each 20 ms, 80-byte, 16 kHz Opus frame advances the RFC 7845 granule position by 960. After N frames the final granule is `960 * N`, including N = 0 and N = 1.

## I1.4 Credential store

Bind material lives behind `CredentialStore`. Core, CLI, and WASM paths do not persist plaintext secrets in logs or output files.

## I1.5 Settings guards

Vendor auto sync stays disabled. Enabling `SAVE_RAW_FILE` raises a warning.
