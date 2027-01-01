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

function nb100Payload(portVersion) {
  return Uint8Array.from([
    0x02, 0x78, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53, 0x59, 0x4e, 0x54,
    0x48, 0x30, 0x30, 0x31, 0x00, portVersion, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00,
  ]);
}

test("parse_advertisement_js accepts 0x0059 NB-100 ProtocolV20", () => {
  const ad = wasm.parse_advertisement_js(0x0059, nb100Payload(20));
  expect(ad.model).toBe(888);
  expect(ad.portVersion).toBe(20);
  expect(wasm.select_protocol_js(ad.portVersion)).toBe("v20");
});

test("parse_advertisement_js accepts 0x005D", () => {
  const ad = wasm.parse_advertisement_js(0x005d, nb100Payload(10));
  expect(ad.model).toBe(888);
  expect(ad.portVersion).toBe(10);
  expect(wasm.select_protocol_js(ad.portVersion)).toBe("v10");
});

test("parse_advertisement_js rejects other manufacturer ids", () => {
  expect(() => wasm.parse_advertisement_js(0x004c, nb100Payload(20))).toThrow();
});
