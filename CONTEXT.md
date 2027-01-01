# Context

| Term | Meaning |
|---|---|
| NB-100 | Plaud Note recorder targeted first |
| portVersion | Advertisement bytes 18-19 of manufacturer data `0x0059` or `0x005D` |
| ProtocolV10 | Plaintext GATT `0x1910` protocol used when portVersion is below 20 |
| ProtocolV20 | RSA-wrapped ChaCha20-Poly1305 session used when portVersion is 20 or above |
| sn-sign | Device serial signature sent as PRE_HANDSHAKE 65040 chunks |
| bootstrap-keys | One-time CLI command that stores ProtocolV20 `sn-sign`, RSA private key, and JWT `sub` bind token from the owner account into the OS keychain |
| bind token | 32-byte handshake secret stored in the credential store |
| CMD 28 | Start or resume a file pull from `lastPosition` |
| CMD 29 | Stop transfer |
| CMD 30 | Explicit delete |
| granule clock | RFC 7845 48 kHz sample counter; 20 ms Opus frames advance by 960 |
| SAVE_RAW_FILE | Device setting that writes an extra uncompressed copy |
