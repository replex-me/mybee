import fs from "node:fs";
import os from "node:os";

const freeGib = (fs.statfsSync("/").bavail * fs.statfsSync("/").bsize) / 1024 ** 3;
const load1 = os.loadavg()[0];

if (freeGib >= 20 && load1 < 16) {
  console.log("NO_REPLY");
} else {
  console.log(JSON.stringify({ ok: false, freeGib: Number(freeGib.toFixed(1)), load1 }));
}
