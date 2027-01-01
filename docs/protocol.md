# Wire format implemented here

This is the independent codec used by tests. Live firmware can differ; hardware sign-off records any mismatch.

## Advertisement

Manufacturer ids `0x0059` (Nordic Semiconductor, verified on live NB-100 hardware with `portVersion=20` / `ProtocolV20`) and `0x005D`. Payload:

| Offset | Field |
|---|---|
| 1-2 | model u16 LE |
| 9-16 | serial (parsed, not printed by scan) |
| 17 | bound flag |
| 18-19 | portVersion u16 LE |

## GATT

Service `0x1910`, notify `0x2BB0`, write `0x2BB1`.

## Frames

Plaintext: `[type u8][cmd u16 LE][payload]`. Type 1 = command, type 2 = data.

Data: `[0x02][session u32][offset u32][len u8][bytes]`.

## Commands

- 1 handshake with 32-byte bind token
- 3 status
- 5 depair (confirmation required)
- 6 storage
- 8 settings
- 26 list
- 28 pull / sync-file start (`session`, `lastPosition`, `fileSize` as u32 LE). Reply status is payload byte 4; `> 0` means the device refused the sync.
- 29 stop / sync-file stop
- 30 delete (confirmation required). During pull recovery the device may also notify cmd 30 as the stop reply; the host never sends cmd 30 from pull.

## ProtocolV20

`portVersion` 20 or above uses an RSA-wrapped ChaCha20-Poly1305 session. Live NB-100 advertisements report `portVersion=20`.

Pre-handshake, before the bind-token handshake:

1. Send `sn-sign` as `PRE_HANDSHAKE` (`65040` / `0xFE10`) chunks: `[cmd u16 LE][total u8][index u8][<=100 bytes]`.
2. If the device answers `65041` / `0xFE11`, send the owner RSA public key PEM as `RSA_PUBLIC_KEY` (`65042` / `0xFE12`) chunks. A device that already holds the key skips this step.
3. Reassemble `0xFE12` session-secret chunks, RSA PKCS#1 v1.5 unwrap key[32] + nonce[12] + AAD[12], and verify the trailing ChaCha20-Poly1305 payload decrypts to `PLAUD.AI`.
4. From then on every packet is raw `ciphertext || tag` from `ChaCha20-Poly1305(key, nonce, aad, seq_le32 || packet)`. The sequence lives inside the AEAD plaintext; there is no outer plaintext `seq` prefix. The sender sequence starts at 2. The first received packet may use `seq = 0` or `1`. Later packets must be strictly greater than the last accepted sequence.

After the session is up, the existing commands run encrypted: handshake CMD 1, status, list, pull CMD 28, stop CMD 29, and delete CMD 30. Pull never sends CMD 30.

`PLAUD.AI` container: 512-byte header. ChaCha20 `counter` is `u32` LE at offset 128. Nonce is 12 bytes at offset 132. `segment_size` is `u32` LE at offset 144. The content key is RSA-wrapped at offset 256.

- `segment_size == 0`: decrypt the whole body with ChaCha20 using the header nonce, starting at block `counter`. The plaintext is Ogg Opus and must pass `verify_ogg_opus`.
- `segment_size > 0` (original NB-100 uses `80`): decrypt each `segment_size`-byte segment independently with ChaCha20 reset to block counter `0` and the header nonce. If the plaintext does not start with `OggS`, wrap the bare 20 ms mono Opus frames as RFC 7845 Ogg Opus (`OpusHead`, `OpusTags`, audio pages, valid Ogg CRCs) and verify.

Tests generate ephemeral RSA keys; no vendor keys are stored.

`plaud-cli bootstrap-keys` fetches `sn-sign` and an RSA private key from the owner's account and stores them in the OS keychain, together with the JWT `sub` claim as the BLE bind token. `plaud-cli provision` remains available when those values already exist as files. Status, list, pull, and delete then auto-select ProtocolV20 from the advertisement `portVersion`.
