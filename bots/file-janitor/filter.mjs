import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const dataDir = process.env.MYBEE_DATA_DIR || process.env.AGENT_KERNEL_DATA_DIR;
const workspaceRoot =
  process.env.MYBEE_WORKSPACE_ROOT ||
  process.env.AGENT_KERNEL_WORKSPACE_ROOT ||
  (dataDir ? path.join(dataDir, "workspace") : "");
if (!dataDir || !workspaceRoot) {
  console.log("NO_REPLY");
  process.exit(0);
}

const inboxDir = path.join(workspaceRoot, "inbox");
if (!fs.existsSync(inboxDir)) {
  console.log("NO_REPLY");
  process.exit(0);
}

const entries = [];
walkRegularFiles(inboxDir, inboxDir, entries, 0);
if (entries.length === 0) {
  console.log("NO_REPLY");
  process.exit(0);
}

entries.sort((a, b) => a.path.localeCompare(b.path));
const sig = crypto.createHash("sha256").update(JSON.stringify(entries)).digest("hex");

const stateDir = path.join(dataDir, "state");
fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
const stateFile = path.join(
  stateDir,
  `${process.env.MYBEE_FILTER_STATE_NAME || process.env.AGENT_KERNEL_FILTER_STATE_NAME || "file-janitor"}.json`,
);
let prev = { sig: "", seen: {} };
if (fs.existsSync(stateFile)) {
  try {
    prev = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  } catch {
    prev = { sig: "", seen: {} };
  }
}

if (prev.sig === sig) {
  console.log("NO_REPLY");
  process.exit(0);
}

const allChanged = entries.filter((e) => prev.seen?.[e.path] !== e.stamp);
const changed = allChanged.slice(0, 20);
const isDryRun = process.env.MYBEE_FILTER_DRY_RUN === "1";
const stagedStateFile = process.env.MYBEE_FILTER_STAGED_STATE ? path.resolve(process.env.MYBEE_FILTER_STAGED_STATE) : "";
if (!isDryRun) {
  const existingPaths = new Set(entries.map((e) => e.path));
  const nextSeen = {};
  for (const [k, v] of Object.entries(prev.seen || {})) {
    if (existingPaths.has(k)) nextSeen[k] = v;
  }
  for (const c of changed) {
    nextSeen[c.path] = c.stamp;
  }
  const nextSig = allChanged.length > changed.length ? "" : sig;
  const statePayload = JSON.stringify({ sig: nextSig, seen: nextSeen, updatedAt: new Date().toISOString() });
  if (stagedStateFile) {
    fs.mkdirSync(path.dirname(stagedStateFile), { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      stagedStateFile,
      JSON.stringify({ targetFile: stateFile, content: statePayload }),
      { mode: 0o600 },
    );
  } else {
    fs.writeFileSync(stateFile, statePayload, { mode: 0o600 });
  }
}

console.log(
  JSON.stringify({
    changedCount: changed.length,
    totalInboxFiles: entries.length,
    changedFiles: changed.map((c) => ({ path: `inbox/${c.path}`, bytes: c.size })),
  }),
);

function walkRegularFiles(rootDir, curDir, out, depth) {
  if (depth > 6 || out.length >= 200) return;
  let items = [];
  try {
    items = fs.readdirSync(curDir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const ent of items) {
    if (ent.name.startsWith(".") || ent.isSymbolicLink()) continue;
    const full = path.join(curDir, ent.name);
    if (ent.isDirectory()) {
      walkRegularFiles(rootDir, full, out, depth + 1);
    } else if (ent.isFile()) {
      try {
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink() || !st.isFile()) continue;
        const rel = path.relative(rootDir, full).split(path.sep).join("/");
        out.push({ path: rel, size: st.size, stamp: `${st.size}:${Math.trunc(st.mtimeMs)}` });
      } catch {
        // ignore vanished file
      }
    }
  }
}
