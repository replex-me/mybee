# Security Architecture & Threat Model

1. **Loopback-First Enforcement**: Refuses unauthenticated bind on any non-loopback host (`loadConfig`).
2. **Process & Secret Isolation**: Background CLIs spawn with a stripped `buildSanitizedCliEnv` (only minimal CLI OAuth pointers) and `--strict-mcp-config --tools ""` / `exec -s read-only`. External secrets live exclusively in `BlindVault` (`macOS Keychain` / `age`) and are scrubbed via `redactOutput`.
3. **SSRF Hardening (`web.fetch_feed`)**: Validates URLs, resolves DNS, rejects loopback/private/RFC1918/CGNAT(`100.64/10`)/link-local/metadata(`169.254/16`)/IPv4-mapped IPv6 addresses, pins TCP sockets directly to the validated IP (preventing DNS rebinding), and re-validates redirects.
4. **Workspace Path Confinement (`files.*`)**: Blocks `.env*`, `.git`, `.secrets`, `*.key`, `*.pem`, `*.agekey`, rejects symlinks via `lstatSync`, and enforces `realpathSync` confinement.
5. **Taint-Aware Policy Guard (`L0~L3`)**: External reads mark `untrusted: true`. Destinations (`to`, `url`) matching tainted excerpts automatically escalate to mandatory human review (`L2`) and trigger semantic risk signals (`tainted_recipient_or_url`, `new_external_domain`) rendered from raw Broker parameters—never LLM summaries.
6. **UI/Transport Hardening**: Zero `innerHTML` usage, strict `CSP` (`script-src 'self'; style-src 'self'`), CSRF blocking on `Sec-Fetch-Site: same-site|cross-site`, strict Origin validation, and constant-time SHA-256 auth comparisons.
