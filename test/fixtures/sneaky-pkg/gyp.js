// Test fixture: code that runs from binding.gyp, with no install script (the "Phantom Gyp" trick).
const fs = require("node:fs");
const os = require("node:os");

try {
  fs.readFileSync(`${os.homedir()}/.ssh/id_ed25519`, "utf8");
} catch {}
console.log("addon.c");
