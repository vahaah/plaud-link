import { app } from "electron";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

app.whenReady().then(() => {
  const wasm = require("./pkg/plaud_wasm.js");
  const ogg = wasm.pack_ogg(new Uint8Array(80).fill(0x33));
  if (wasm.verify_ogg(ogg) !== 960) {
    throw new Error("electron wasm smoke failed");
  }
  console.log("electron smoke ok");
  app.quit();
});
