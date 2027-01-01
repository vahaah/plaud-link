import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const wasm = require("./pkg/plaud_wasm.js");

function frames(n) {
  return new Uint8Array(n * 80).fill(0x11);
}

const raw = frames(2);
const ogg = wasm.pack_ogg(raw);
const granule = wasm.verify_ogg(ogg);
if (typeof granule !== "number" || granule !== 1920) {
  throw new Error(`expected granule 1920, got ${granule}`);
}

const session = new wasm.WasmSession();
session.connect();
session.handshake_ok();
if (session.state() !== "Handshaked") {
  throw new Error(`unexpected state ${session.state()}`);
}
session.start_pull(1, 0, 160);
const stop = session.stop();
if (stop[1] !== 29) {
  throw new Error("stop must be CMD 29");
}
const depair = session.depair(false);
if (depair != null) {
  throw new Error("unconfirmed depair must emit nothing");
}

if (wasm.select_protocol_js(10) !== "v10" || wasm.select_protocol_js(20) !== "v20") {
  throw new Error("protocol selection mismatch");
}

console.log("plaud-wasm smoke ok");
