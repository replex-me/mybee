// Minimal PWA Service Worker for MyBee v0.3.1.
// Caches ONLY public static shell assets (network-first). Never caches API/auth/SSE/MCP traffic.
const CACHE_NAME = "mybee-shell-v0.3.1";
const PUBLIC_SHELL_PATHS = new Set([
  "/",
  "/index.html",
  "/tokens.css",
  "/styles.css",
  "/icons.js",
  "/state.js",
  "/views-workspace.js",
  "/views-manage.js",
  "/modals.js",
  "/app.js",
  "/manifest.webmanifest",
  "/icon.svg",
  "/icon-192.png",
  "/icon-512.png",
  "/apple-touch-icon.png",
]);

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll([...PUBLIC_SHELL_PATHS]))
      .catch(() => {})
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => (k.startsWith("mybee-") || k.startsWith("agent-kernel-")) && k !== CACHE_NAME)
            .map((k) => caches.delete(k)),
        ),
      )
      .catch(() => {})
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (
    url.pathname.startsWith("/api/") ||
    url.pathname === "/events" ||
    url.pathname === "/mcp" ||
    url.pathname === "/broker/mcp" ||
    url.pathname.startsWith("/ext/")
  ) {
    return;
  }
  if (req.headers.has("authorization")) return;

  // Deep-links such as /?ticket=abc resolve the "/" static shell cleanly
  const cacheKeyPath = PUBLIC_SHELL_PATHS.has(url.pathname) ? url.pathname : null;
  if (!cacheKeyPath) return;

  event.respondWith(
    fetch(req)
      .then((networkResp) => {
        if (networkResp && networkResp.ok && networkResp.type === "basic" && !networkResp.redirected) {
          const clone = networkResp.clone();
          caches
            .open(CACHE_NAME)
            .then((cache) => cache.put(cacheKeyPath, clone))
            .catch(() => {});
        }
        return networkResp;
      })
      .catch(() =>
        caches
          .match(cacheKeyPath)
          .then((cached) => cached || Response.error())
          .catch(() => Response.error()),
      ),
  );
});
