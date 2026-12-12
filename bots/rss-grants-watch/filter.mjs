import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const webWatchUrl = process.env.MYBEE_WEB_WATCH_MODULE
  ? pathToFileURL(process.env.MYBEE_WEB_WATCH_MODULE).href
  : "../../src/capabilities/web-watch.mjs";
const { safeFetchPublicText } = await import(webWatchUrl);

const feedUrls = String(process.env.MYBEE_FILTER_FEED_URLS || process.env.AGENT_KERNEL_FILTER_FEED_URLS || "")
  .split(",")
  .map((s) => s.trim())
  .filter((u) => /^https?:\/\//i.test(u));

if (feedUrls.length === 0) {
  console.log("NO_REPLY");
  process.exit(0);
}

const isDryRun = process.env.MYBEE_FILTER_DRY_RUN === "1";
const dataDir = process.env.MYBEE_DATA_DIR || process.env.AGENT_KERNEL_DATA_DIR || "";
const stateDir = dataDir ? path.join(dataDir, "state") : "";
const stateFile = stateDir
  ? path.join(stateDir, `${process.env.MYBEE_FILTER_STATE_NAME || process.env.AGENT_KERNEL_FILTER_STATE_NAME || "rss-grants-watch"}.json`)
  : "";
let prev = { seenHashes: {} };
if (stateFile && fs.existsSync(stateFile)) {
  try {
    prev = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  } catch {
    prev = { seenHashes: {} };
  }
}

const freshItems = [];
const nextSeen = { ...(prev.seenHashes || {}) };

for (const rawUrl of feedUrls.slice(0, 6)) {
  try {
    const res = await safeFetchPublicText(rawUrl);
    if (!res || res.status < 200 || res.status >= 400) continue;
    const xml = String(res.body || "").slice(0, 256 * 1024);
    for (const item of extractFeedItems(xml)) {
      const h = crypto.createHash("sha256").update(`${item.title}|${item.link}`).digest("hex").slice(0, 20);
      if (!prev.seenHashes?.[h]) {
        freshItems.push({ hash: h, source: rawUrl, title: item.title, link: item.link });
      }
    }
  } catch {
    // Ignore blocked/SSRF or transient upstream feed errors cleanly
  }
}

const emitted = freshItems.slice(0, 12);
const stagedStatePath = process.env.MYBEE_FILTER_STAGED_STATE || "";
const stagedStateGen = Number(process.env.MYBEE_FILTER_STATE_GEN || 0);
if (!isDryRun && stateDir && stateFile && emitted.length > 0) {
  const nowIso = new Date().toISOString();
  for (const item of emitted) {
    nextSeen[item.hash] = nowIso;
  }
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const trimmedEntries = Object.entries(nextSeen).slice(-500);
  const content = JSON.stringify({ seenHashes: Object.fromEntries(trimmedEntries) });
  if (stagedStatePath) {
    const payloadObj =
      Number.isInteger(stagedStateGen) && stagedStateGen >= 1
        ? { targetFile: stateFile, content, gen: stagedStateGen }
        : { targetFile: stateFile, content };
    fs.writeFileSync(stagedStatePath, JSON.stringify(payloadObj), { mode: 0o600 });
  } else {
    fs.writeFileSync(stateFile, content, { mode: 0o600 });
  }
}

if (emitted.length === 0) {
  console.log("NO_REPLY");
} else {
  console.log(
    JSON.stringify({
      newItemsCount: freshItems.length,
      items: emitted.map(({ source, title, link }) => ({ source, title, link })),
    }),
  );
}

function extractFeedItems(xml) {
  const out = [];
  const blockRe = /<(?:item|entry)\b[^>]*>([\s\S]*?)<\/(?:item|entry)>/gi;
  let m;
  while ((m = blockRe.exec(xml)) !== null && out.length < 30) {
    const chunk = m[1];
    const title = decodeXmlText((chunk.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || "");
    const linkMatch =
      chunk.match(/<link\b[^>]*href=["']([^"']+)["'][^>]*\/?>/i) ||
      chunk.match(/<link\b[^>]*>([\s\S]*?)<\/link>/i);
    const link = decodeXmlText(linkMatch ? linkMatch[1] : "");
    if (title || link) out.push({ title: title.slice(0, 140), link: link.slice(0, 240) });
  }
  return out;
}

function decodeXmlText(s) {
  return String(s || "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}
