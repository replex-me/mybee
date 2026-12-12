import { isLoopbackHost } from "./shared.mjs";

/**
 * Lightweight calm push notifier (`ntfy` JSON or UTF-8 RFC 2047 header webhook).
 * Keeps sensitive ticket content off public push servers and attaches an owner-configured deep link (`click`)
 * so users review risk signals inside the authenticated MyBee UI rather than approving blindly on lockscreen.
 */
export async function sendL2PushNotification(cfg, ticket) {
  const clickUrl = cfg.publicUrl ? `${cfg.publicUrl}/?ticket=${encodeURIComponent(String(ticket?.id || ""))}` : "";
  return dispatchNtfy(cfg, {
    title: "MyBee 결재 대기",
    message: "새 L2 결재 1건이 대기 중입니다. 앱에서 상세 내용과 위험 신호를 확인하세요.",
    clickUrl,
    priority: 4,
    tags: ["inbox_tray", "shield"],
  });
}

/**
 * Send a safe connectivity test push notification verifying ntfy delivery and PWA deep-link configuration.
 */
export async function sendTestNotification(cfg) {
  return dispatchNtfy(cfg, {
    title: "MyBee 연결 테스트",
    message: "모바일 푸시 알림과 결재함 딥링크가 정상 연결되었습니다.",
    clickUrl: cfg.publicUrl ? `${cfg.publicUrl}/` : "",
    priority: 3,
    tags: ["white_check_mark", "shield"],
  });
}

async function dispatchNtfy(cfg, { title, message, clickUrl = "", priority = 4, tags = ["inbox_tray", "shield"] }) {
  if (!cfg.ntfyUrl) return { sent: false, skipped: "MYBEE_NTFY_URL not configured" };
  try {
    const u = new URL(cfg.ntfyUrl);
    if (u.protocol !== "https:" && u.protocol !== "http:") {
      return { sent: false, skipped: "Invalid ntfy scheme" };
    }
    if (cfg.ntfyToken && u.protocol !== "https:" && !isLoopbackHost(u.hostname)) {
      return { sent: false, error: "Authenticated remote ntfy URL must use https://" };
    }

    const rawTitle = String(title || "MyBee").replace(/[\r\n]/g, " ").slice(0, 80);
    const bodyText = String(message || "").replace(/\r/g, "").slice(0, 300);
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
      const payload = {
        topic: decodeURIComponent(pathSegments[0]),
        title: rawTitle,
        message: bodyText,
        priority,
        tags,
      };
      if (clickUrl) payload.click = clickUrl;
      payloadBody = JSON.stringify(payload);
    } else {
      headers["Content-Type"] = "text/plain; charset=utf-8";
      headers.Title = encodeHeaderUtf8(rawTitle);
      headers.Priority = priority >= 4 ? "high" : "default";
      headers.Tags = tags.join(",");
      if (clickUrl) headers.Click = clickUrl;
    }

    const resp = await fetch(targetUrl, {
      method: "POST",
      headers,
      body: payloadBody,
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) {
      return { sent: false, status: resp.status, error: `Push notification failed with HTTP ${resp.status}` };
    }
    return { sent: true, status: resp.status };
  } catch (err) {
    return { sent: false, error: err.message || String(err) };
  }
}

function encodeHeaderUtf8(text) {
  if (/^[\x20-\x7e]*$/.test(text)) return text;
  const b64 = Buffer.from(text, "utf8").toString("base64");
  return `=?UTF-8?B?${b64}?=`;
}
