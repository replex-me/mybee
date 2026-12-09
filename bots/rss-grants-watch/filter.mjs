import crypto from "node:crypto";
import dns from "node:dns/promises";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

const feedUrls = String(process.env.MYBEE_FILTER_FEED_URLS || process.env.AGENT_KERNEL_FILTER_FEED_URLS || "")
  .split(",")
  .map((s) => s.trim())
  .filter((u) => /^https?:\/\//i.test(u));

if (feedUrls.length === 0) {
  console.log("NO_REPLY");
  process.exit(0);
}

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
    await assertSafePublicUrl(rawUrl);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7000);
    const resp = await fetch(rawUrl, {
      redirect: "error",
      headers: { "User-Agent": "mybee-filter/0.2" },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!resp.ok) continue;
    const xml = (await resp.text()).slice(0, 256 * 1024);
    for (const item of extractFeedItems(xml)) {
      const h = crypto.createHash("sha256").update(`${item.title}|${item.link}`).digest("hex").slice(0, 20);
      nextSeen[h] = new Date().toISOString();
      if (!prev.seenHashes?.[h]) {
        freshItems.push({ source: rawUrl, title: item.title, link: item.link });
      }
    }
  } catch {
    // Ignore blocked/SSRF or transient upstream feed errors cleanly
  }
}

if (stateDir && stateFile) {
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const trimmedEntries = Object.entries(nextSeen).slice(-500);
  fs.writeFileSync(stateFile, JSON.stringify({ seenHashes: Object.fromEntries(trimmedEntries) }), { mode: 0o600 });
}

if (freshItems.length === 0) {
  console.log("NO_REPLY");
} else {
  console.log(JSON.stringify({ newItemsCount: freshItems.length, items: freshItems.slice(0, 12) }));
}

async function assertSafePublicUrl(rawUrl) {
  const u = new URL(rawUrl);
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error("Unsupported scheme");
  if (u.username || u.password) throw new Error("Credentials forbidden");
  const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    throw new Error("Blocked internal hostname");
  }
  if (net.isIP(host) !== 0) {
    if (isDisallowedIp(host)) throw new Error("Blocked non-public IP");
    return;
  }
  const recs = await dns.lookup(host, { all: true, verbatim: true });
  if (!recs.length || recs.some((r) => !r.address || isDisallowedIp(r.address))) {
    throw new Error("Blocked DNS target");
  }
}

function isDisallowedIp(ip) {
  const s = String(ip).trim().toLowerCase().split("%")[0];
  if (s.startsWith("::ffff:")) {
    const v4 = s.slice(7);
    if (net.isIPv4(v4)) return isDisallowedV4(v4);
    const hex = v4.split(":");
    if (hex.length === 2) {
      const hi = parseInt(hex[0], 16);
      const lo = parseInt(hex[1], 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        return isDisallowedV4(`${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`);
      }
    }
    return true;
  }
  if (net.isIPv4(s)) return isDisallowedV4(s);
  if (net.isIPv6(s)) {
    return (
      s === "::" ||
      s === "::1" ||
      s.startsWith("fc") ||
      s.startsWith("fd") ||
      s.startsWith("fe8") ||
      s.startsWith("fe9") ||
      s.startsWith("fea") ||
      s.startsWith("feb") ||
      s.startsWith("64:ff9b:") ||
      s.startsWith("2001:db8:") ||
      s.startsWith("2002:") ||
      s === "2001::" ||
      s.startsWith("2001:0:")
    );
  }
  return true;
}

function isDisallowedV4(ip) {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = p;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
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
