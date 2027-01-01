import { expect, test } from "bun:test";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const wasm = require("./pkg/plaud_wasm.js");

test("wasm ogg granule matches core 960*N", () => {
  const raw = new Uint8Array(160).fill(0x22);
  const ogg = wasm.pack_ogg(raw);
  const granule = wasm.verify_ogg(ogg);
  expect(typeof granule).toBe("number");
  expect(granule).toBe(1920);
});

test("unconfirmed depair emits no CMD 5", () => {
  const session = new wasm.WasmSession();
  session.connect();
  session.handshake_ok();
  expect(session.depair(false)).toBeUndefined();
});
