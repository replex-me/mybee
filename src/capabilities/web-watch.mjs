import crypto from "node:crypto";
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";

const MAX_BYTES = 512 * 1024;
const MAX_REDIRECTS = 3;
const TIMEOUT_MS = 8000;

/**
 * Validate an external HTTP/HTTPS URL and pin DNS to a public IP to block SSRF & DNS rebinding.
 * Blocks loopback, RFC1918 private ranges, CGNAT (100.64/10), link-local/metadata (169.254/16),
 * IPv6 ULA/link-local/loopback, and IPv4-mapped IPv6 addresses.
 *
 * @param {string} rawUrl
 * @param {{ resolveHost?: (host: string) => Promise<Array<{ address: string, family: number }>> }} [opts]
 * @returns {Promise<{ url: URL, address: string, family: number }>}
 */
export async function validatePublicHttpTarget(rawUrl, opts = {}) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL: ${rawUrl}`);
  }

  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error(`Blocked non-HTTP protocol: ${u.protocol}`);
  }
  if (u.username || u.password) {
    throw new Error("Credentials in URL are forbidden.");
  }
  const hostname = u.hostname.replace(/^\[|\]$/g, "");
  if (!hostname || hostname.toLowerCase() === "localhost" || hostname.endsWith(".local") || hostname.endsWith(".internal")) {
    throw new Error(`Blocked internal hostname: ${hostname}`);
  }

  // If hostname itself is an IP literal, validate it directly
  const ipVer = net.isIP(hostname);
  if (ipVer !== 0) {
    if (isDisallowedIp(hostname)) {
      throw new Error(`Blocked non-public IP target: ${hostname}`);
    }
    return { url: u, address: hostname, family: ipVer };
  }

  const resolver = opts.resolveHost || ((h) => dns.lookup(h, { all: true, verbatim: true }));
  const records = await resolver(hostname);
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`DNS resolution failed for host: ${hostname}`);
  }
  for (const rec of records) {
    if (!rec?.address || isDisallowedIp(rec.address)) {
      throw new Error(`Blocked DNS target IP (${rec?.address || "unknown"}) for host ${hostname}`);
    }
  }
  return { url: u, address: records[0].address, family: records[0].family || net.isIP(records[0].address) };
}

/**
 * Check whether an IPv4 or IPv6 address falls into loopback, private, link-local, CGNAT, or reserved ranges.
 * @param {string} ip
 * @returns {boolean}
 */
export function isDisallowedIp(ip) {
  const normalized = String(ip).trim().toLowerCase();
  if (!normalized) return true;

  // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
  if (normalized.startsWith("::ffff:")) {
    const v4 = normalized.slice(7);
    if (net.isIPv4(v4)) return isDisallowedIpv4(v4);
    // Hex form e.g. ::ffff:7f00:1
    const hexParts = v4.split(":");
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        const reconstructed = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isDisallowedIpv4(reconstructed);
      }
    }
    return true;
  }

  if (net.isIPv4(normalized)) return isDisallowedIpv4(normalized);
  if (net.isIPv6(normalized)) return isDisallowedIpv6(normalized);
  return true;
}

function isDisallowedIpv4(ip) {
  const parts = ip.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT / Tailscale
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && parts[2] === 0) return true;
  if (a === 192 && b === 0 && parts[2] === 2) return true;
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmark
  if (a === 198 && b === 51 && parts[2] === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && parts[2] === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast/reserved
  return false;
}

function isDisallowedIpv6(ip) {
  const bare = ip.split("%")[0].toLowerCase();
  const h = parseIpv6Hextets(bare);
  if (!h) return true;
  // Unspecified :: (0:0:0:0:0:0:0:0) or loopback ::1 (0:0:0:0:0:0:0:1)
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    if (h[6] === 0 && (h[7] === 0 || h[7] === 1)) return true;
    // IPv4-compatible ::a.b.c.d
    const v4compat = `${(h[6] >> 8) & 0xff}.${h[6] & 0xff}.${(h[7] >> 8) & 0xff}.${h[7] & 0xff}`;
    return isDisallowedIpv4(v4compat);
  }
  // IPv4-mapped ::ffff:a.b.c.d
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
    const v4mapped = `${(h[6] >> 8) & 0xff}.${h[6] & 0xff}.${(h[7] >> 8) & 0xff}.${h[7] & 0xff}`;
    return isDisallowedIpv4(v4mapped);
  }
  // fe80::/10 link-local and fec0::/10 deprecated site-local
  if ((h[0] & 0xffc0) === 0xfe80 || (h[0] & 0xffc0) === 0xfec0) return true;
  // fc00::/7 unique local address
  if ((h[0] & 0xfe00) === 0xfc00) return true;
  // ff00::/8 multicast
  if ((h[0] & 0xff00) === 0xff00) return true;
  // 100::/64 discard-only
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;
  // 64:ff9b::/96 (NAT64) and 64:ff9b:1::/48 (local NAT64)
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] <= 1) return true;
  // 2001::/32 Teredo and 2001:db8::/32 docs
  if (h[0] === 0x2001 && (h[1] === 0x0000 || h[1] === 0x0db8)) return true;
  // 2002::/16 6to4 (encapsulates embedded IPv4 in h[1], h[2])
  if (h[0] === 0x2002) {
    const embedded = `${(h[1] >> 8) & 0xff}.${h[1] & 0xff}.${(h[2] >> 8) & 0xff}.${h[2] & 0xff}`;
    if (isDisallowedIpv4(embedded)) return true;
  }
  return false;
}

function parseIpv6Hextets(addr) {
  let work = addr;
  // Convert trailing embedded IPv4 dotted quad if present
  const lastColon = work.lastIndexOf(":");
  if (lastColon !== -1 && work.slice(lastColon + 1).includes(".")) {
    const v4 = work.slice(lastColon + 1);
    const parts = v4.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((parts[0] << 8) | parts[1]).toString(16);
    const lo = ((parts[2] << 8) | parts[3]).toString(16);
    work = `${work.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = work.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  if (halves.length === 1 && left.length !== 8) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const full = halves.length === 2 ? [...left, ...Array(missing).fill("0"), ...right] : left;
  if (full.length !== 8) return null;
  const nums = [];
  for (const hex of full) {
    if (!/^[0-9a-f]{1,4}$/.test(hex)) return null;
    nums.push(parseInt(hex, 16));
  }
  return nums;
}

/**
 * Perform a pinned HTTPS/HTTP GET with manual SSRF-checked redirects and overall deadline.
 * @param {string} targetUrl
 * @param {{ resolveHost?: Function }} [opts]
 * @returns {Promise<{ finalUrl: string, status: number, body: string }>}
 */
export async function safeFetchPublicText(targetUrl, opts = {}) {
  let current = targetUrl;
  const signal = AbortSignal.timeout(TIMEOUT_MS);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (signal.aborted) throw new Error("Upstream fetch overall deadline exceeded.");
    const { url, address, family } = await validatePublicHttpTarget(current, opts);
    const res = await singlePinnedRequest(url, address, family, signal);
    if (res.status >= 300 && res.status < 400 && res.location) {
      current = new URL(res.location, url).toString();
      continue;
    }
    return { finalUrl: url.toString(), status: res.status, body: res.body };
  }
  throw new Error("Too many redirects.");
}

function singlePinnedRequest(url, pinnedIp, family, signal) {
  return new Promise((resolve, reject) => {
    const mod = url.protocol === "https:" ? https : http;
    const req = mod.request(
      {
        host: pinnedIp,
        port: url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80,
        path: url.pathname + url.search,
        method: "GET",
        family,
        signal,
        servername: url.protocol === "https:" ? url.hostname : undefined,
        headers: {
          Host: url.host,
          "User-Agent": "mybee/0.1 (+https://github.com/replex-me/mybee)",
          Accept: "application/rss+xml, application/atom+xml, application/xml, text/plain, text/html",
        },
        timeout: TIMEOUT_MS,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on("data", (chunk) => {
          total += chunk.length;
          if (total > MAX_BYTES) {
            req.destroy(new Error("Response exceeded 512 KiB limit."));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          resolve({
            status: res.statusCode || 0,
            location: res.headers.location || "",
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error("Upstream request timed out.")));
    req.on("error", reject);
    req.end();
  });
}

/**
 * Create SSRF-hardened web watch capabilities (L0 read-only, untrusted output).
 * @param {{ resolveHost?: Function, fetcher?: Function }} [opts]
 */
export function createWebCapabilities(opts = {}) {
  const fetchFn = opts.fetcher || ((u) => safeFetchPublicText(u, opts));
  return [
    {
      name: "web.fetch_feed",
      title: "공개 웹·RSS 피드 읽기",
      defaultLevel: "L0",
      irreversible: false,
      externalEffect: false,
      untrustedOutput: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["url"],
        properties: { url: { type: "string", description: "조회할 공개 HTTP/HTTPS 피드 URL" } },
      },
      execute: async (input) => {
        const { finalUrl, status, body } = await fetchFn(String(input.url));
        const titles = [];
        for (const m of body.matchAll(/<title[^>]*>(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?<\/title>/gi)) {
          const t = m[1].replace(/\s+/g, " ").trim();
          if (t) titles.push(t);
          if (titles.length >= 12) break;
        }
        const sha256 = crypto.createHash("sha256").update(body).digest("hex");
        return {
          data: {
            url: finalUrl,
            status,
            sha256,
            titles,
            excerpt: body.slice(0, 2000),
          },
          taintExcerpt: body.slice(0, 16384),
          summary: `공개 피드 확인 (${status}, 항목 ${titles.length}개)`,
        };
      },
    },
  ];
}
