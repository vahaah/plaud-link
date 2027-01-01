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
- 28 pull (`session`, `lastPosition`, `fileSize` as u32 LE)
- 29 stop
- 30 delete (confirmation required)

## ProtocolV20 (synthetic)

RSA PKCS#1 v1.5 unwrap of key[32] + nonce[12] + AAD[12], then ChaCha20-Poly1305 packets. `PLAUD.AI` container: 512-byte header, content key wrapped at offset 256, body ChaCha20. Tests generate ephemeral RSA keys; no vendor keys are stored.
