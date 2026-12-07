/**
 * Lightweight calm push notifier (`ntfy` JSON or UTF-8 RFC 2047 header webhook).
 * Encodes non-ASCII titles safely so Node fetch never throws ByteString header errors.
 */
export async function sendL2PushNotification(cfg, ticket) {
  if (!cfg.ntfyUrl) return { sent: false, skipped: "AGENT_KERNEL_NTFY_URL not configured" };
  try {
    const u = new URL(cfg.ntfyUrl);
    if (u.protocol !== "https:" && u.protocol !== "http:") {
      return { sent: false, skipped: "Invalid ntfy scheme" };
    }
    const bareHost = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    const isLoopback = bareHost === "127.0.0.1" || bareHost === "localhost" || bareHost === "::1";
    if (cfg.ntfyToken && u.protocol !== "https:" && !isLoopback) {
      return { sent: false, error: "Authenticated remote ntfy URL must use https://" };
    }

    const rawTitle = `[결재] ${String(ticket.title || ticket.capability).replace(/[\r\n]/g, " ").slice(0, 80)}`;
    const bodyText = `${ticket.botId}: ${ticket.summary}\n위험신호: ${(ticket.riskSignals || []).map((s) => s.label).join(", ") || "L2 확인 필요"}`;
    const headers = {};
    if (cfg.ntfyToken) {
      headers.Authorization = `Bearer ${cfg.ntfyToken}`;
    }

    const pathSegments = u.pathname.split("/").filter(Boolean);
    const useNtfyJson =
      pathSegments.length === 1 &&
      (cfg.ntfyFormat === "json" || (cfg.ntfyFormat !== "webhook" && u.hostname.endsWith("ntfy.sh")));

    let targetUrl = u.toString();
    let payloadBody = bodyText;
    if (useNtfyJson) {
      targetUrl = u.origin;
      headers["Content-Type"] = "application/json; charset=utf-8";
      payloadBody = JSON.stringify({
        topic: decodeURIComponent(pathSegments[0]),
        title: rawTitle,
        message: bodyText,
        priority: 4,
        tags: ["inbox_tray", "shield"],
      });
    } else {
      headers["Content-Type"] = "text/plain; charset=utf-8";
      headers.Title = encodeHeaderUtf8(rawTitle);
      headers.Priority = "high";
      headers.Tags = "inbox_tray,shield";
    }

    const resp = await fetch(targetUrl, {
      method: "POST",
      headers,
      body: payloadBody,
      signal: AbortSignal.timeout(5000),
    });
    return { sent: resp.ok, status: resp.status };
  } catch (err) {
    return { sent: false, error: err.message || String(err) };
  }
}

function encodeHeaderUtf8(text) {
  if (/^[\x20-\x7e]*$/.test(text)) return text;
  const b64 = Buffer.from(text, "utf8").toString("base64");
  return `=?UTF-8?B?${b64}?=`;
}
