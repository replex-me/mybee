import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildSanitizedCliEnv } from "../cli-runner.mjs";

const SERVICE_NAME_RE = /^[a-z0-9][a-z0-9._-]{1,80}$/;

/**
 * Create local host system telemetry & controlled service capabilities.
 */
export function createSystemCapabilities() {
  return [
    {
      name: "system.health_check",
      title: "호스트 자원·상태 점검",
      defaultLevel: "L0",
      irreversible: false,
      externalEffect: false,
      schema: { type: "object", additionalProperties: false, required: [], properties: {} },
      execute: async (_input, ctx) => {
        const statfs = fs.statfsSync("/");
        const rootFreeGib = Number(((statfs.bavail * statfs.bsize) / 1024 ** 3).toFixed(1));
        let memoryPressure = 1;
        if (process.platform === "darwin") {
          try {
            memoryPressure = Number(
              execFileSync("/usr/sbin/sysctl", ["-n", "kern.memorystatus_vm_pressure_level"], {
                encoding: "utf8",
                timeout: 2000,
                env: buildSanitizedCliEnv(ctx?.cfg),
              }).trim(),
            );
          } catch {
            memoryPressure = 1;
          }
        }
        return {
          data: {
            hostname: os.hostname(),
            platform: process.platform,
            loadavg: os.loadavg().map((n) => Number(n.toFixed(2))),
            rootFreeGib,
            memoryPressure,
            dataDir: ctx.cfg.dataDir,
          },
          summary: `시스템 점검 (디스크 여유 ${rootFreeGib} GiB, 메모리 압력 ${memoryPressure})`,
        };
      },
    },
    {
      name: "system.read_log",
      title: "허용 로그 꼬리 읽기",
      defaultLevel: "L0",
      irreversible: false,
      externalEffect: false,
      untrustedOutput: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["file"],
        properties: {
          file: { type: "string", description: "MYBEE_LOG_ROOTS 하위 로그 파일 경로" },
          lines: { type: "integer", minimum: 1, maximum: 120, description: "마지막 N줄" },
        },
      },
      execute: async (input, ctx) => {
        const roots = ctx.cfg.logRoots || [];
        if (roots.length === 0) {
          throw new Error("No MYBEE_LOG_ROOTS (or AGENT_KERNEL_LOG_ROOTS) configured.");
        }
        const resolvedRoots = roots
          .map((r) => {
            try {
              return fs.existsSync(r) ? fs.realpathSync(r) : null;
            } catch {
              return null;
            }
          })
          .filter(Boolean);
        if (resolvedRoots.length === 0) {
          throw new Error("No existing MYBEE_LOG_ROOTS (or AGENT_KERNEL_LOG_ROOTS) found on disk.");
        }
        const rawTarget = String(input.file || "");
        if (rawTarget.includes("\0")) throw new Error("Invalid path.");
        const abs = path.resolve(rawTarget);
        const lst = fs.lstatSync(abs, { throwIfNoEntry: false });
        if (!lst) throw new Error("Log file not found.");
        if (lst.isSymbolicLink()) throw new Error("Symlink log targets are forbidden.");
        const real = fs.realpathSync(abs);
        const allowed = resolvedRoots.some((rReal) => real === rReal || real.startsWith(rReal + path.sep));
        if (!allowed) throw new Error("Log file is outside MYBEE_LOG_ROOTS.");
        const maxLines = Math.max(10, Math.min(120, Number(input.lines || 50)));
        const MAX_LOG_BYTES = 256 * 1024;
        const fd = fs.openSync(real, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
        let raw = "";
        try {
          const st = fs.fstatSync(fd);
          if (!st.isFile()) throw new Error("Log target is not a regular file.");
          const start = Math.max(0, st.size - MAX_LOG_BYTES);
          const len = st.size - start;
          const buf = Buffer.allocUnsafe(len);
          let off = 0;
          while (off < len) {
            const n = fs.readSync(fd, buf, off, len - off, start + off);
            if (n === 0) break;
            off += n;
          }
          raw = buf.subarray(0, off).toString("utf8");
        } finally {
          fs.closeSync(fd);
        }
        const tail = raw.split("\n").slice(-maxLines).join("\n");
        return {
          data: { file: path.basename(real), lines: maxLines, tail },
          taintExcerpt: tail.slice(0, 16384),
          summary: `로그 확인: ${path.basename(real)} (마지막 ${maxLines}줄)`,
        };
      },
    },
    {
      name: "system.restart_service",
      title: "등록 서비스 재시작",
      defaultLevel: "L2",
      irreversible: true,
      externalEffect: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["service"],
        properties: {
          service: { type: "string", description: "허용 목록에 등록된 LaunchAgent 서비스 식별자" },
          reason: { type: "string", description: "재시작 사유" },
        },
      },
      execute: async (input, ctx) => {
        const svc = String(input.service || "").trim();
        if (!SERVICE_NAME_RE.test(svc)) throw new Error("Invalid service identifier.");
        const allow = ctx.cfg.allowedRestartServices || [];
        if (!allow.includes(svc)) {
          throw new Error(`Service ${svc} is not in MYBEE_ALLOWED_SERVICES allowlist.`);
        }
        if (ctx.restartHandler) {
          await ctx.restartHandler(svc);
        } else if (process.platform === "darwin") {
          const uid = typeof process.getuid === "function" ? process.getuid() : 501;
          execFileSync("/bin/launchctl", ["kickstart", "-k", `gui/${uid}/${svc}`], {
            timeout: 8000,
            env: buildSanitizedCliEnv(ctx?.cfg),
          });
        } else {
          throw new Error("Service restart runner not configured on this OS.");
        }
        return {
          data: { restarted: svc },
          summary: `서비스 재시작 완료: ${svc}`,
        };
      },
    },
  ];
}
