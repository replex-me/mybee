import fs from "node:fs";
import path from "node:path";

const SENSITIVE_NAME_RE = /(^\.env(\.|$)|^\.git$|^\.secrets$|^connectors\.(json|ya?ml)$|\.(key|pem|agekey|p12|pfx|sqlite|sqlite3|db)$)/i;

function getProtectedFileTargets(cfg) {
  const targets = [];
  if (cfg?.botsDir) targets.push(cfg.botsDir);
  if (cfg?.connectorsFile) targets.push(cfg.connectorsFile);
  if (cfg?.dbPath) {
    targets.push(cfg.dbPath, `${cfg.dbPath}-wal`, `${cfg.dbPath}-shm`, `${cfg.dbPath}-journal`);
  }
  if (cfg?.vaultAgeFile) targets.push(cfg.vaultAgeFile);
  if (cfg?.ageIdentityFile) targets.push(cfg.ageIdentityFile);
  if (cfg?.dataDir) {
    targets.push(path.join(cfg.dataDir, "connectors.json"), path.join(cfg.dataDir, "connectors.yaml"));
    if (cfg.workspaceRoot && fs.existsSync(cfg.dataDir) && fs.existsSync(cfg.workspaceRoot)) {
      try {
        const dataReal = fs.realpathSync(cfg.dataDir);
        const wsReal = fs.realpathSync(cfg.workspaceRoot);
        if (dataReal.startsWith(wsReal + path.sep)) {
          targets.push(dataReal);
        }
      } catch {
        // ignore if realpath fails
      }
    }
  }
  return targets;
}

/**
 * Resolve a relative user path inside rootDir, walking every intermediate component to block
 * broken/dangling symlink escapes, hidden secrets, and protected directories (such as botsDir).
 *
 * @param {string} rootDir
 * @param {string} relPath
 * @param {{ mustExist?: boolean, excludedRoots?: string[] }} [opts]
 * @returns {string}
 */
export function resolveConfinedPath(rootDir, relPath, opts = {}) {
  if (typeof relPath !== "string" || relPath.includes("\0") || relPath.includes("\\")) {
    throw new Error("Invalid file path.");
  }
  const cleaned = relPath.trim().replace(/^\/+/, "");
  const parts = cleaned.split("/").filter(Boolean);
  for (const part of parts) {
    if (part === "." || part === ".." || SENSITIVE_NAME_RE.test(part)) {
      throw new Error(`Forbidden path segment: ${part}`);
    }
  }

  const rootReal = fs.realpathSync(rootDir);
  const candidate = path.resolve(rootReal, ...parts);
  if (candidate !== rootReal && !candidate.startsWith(rootReal + path.sep)) {
    throw new Error("Path escapes workspace root.");
  }

  // Enforce excluded roots (e.g. botsDir must never be readable/writable as workspace files)
  for (const excl of opts.excludedRoots || []) {
    if (!excl) continue;
    try {
      const exclReal = fs.existsSync(excl) ? fs.realpathSync(excl) : path.resolve(excl);
      if (candidate === exclReal || candidate.startsWith(exclReal + path.sep)) {
        throw new Error("Path enters restricted configuration directory.");
      }
    } catch (err) {
      if (String(err.message).includes("restricted")) throw err;
    }
  }

  // Walk every component sequentially with lstatSync so broken symlinks cannot slip past existsSync()
  let cur = rootReal;
  for (let i = 0; i < parts.length; i++) {
    cur = path.join(cur, parts[i]);
    const st = fs.lstatSync(cur, { throwIfNoEntry: false });
    if (!st) {
      if (opts.mustExist) {
        throw new Error(`Path does not exist: ${cleaned || "."}`);
      }
      break;
    }
    if (st.isSymbolicLink()) {
      throw new Error("Symlinks are forbidden inside workspace.");
    }
    if (i < parts.length - 1 && !st.isDirectory()) {
      throw new Error("Non-directory encountered along path.");
    }
    const real = fs.realpathSync(cur);
    if (real !== rootReal && !real.startsWith(rootReal + path.sep)) {
      throw new Error("Realpath escapes workspace root.");
    }
  }

  if (opts.mustExist && !fs.lstatSync(candidate, { throwIfNoEntry: false })) {
    throw new Error(`Path does not exist: ${cleaned || "."}`);
  }
  return candidate;
}

/**
 * Safely read up to maxBytes from a regular file using O_NOFOLLOW (TOCTOU symlink defense).
 * @param {string} targetPath
 * @param {number} [maxBytes]
 * @returns {{ size: number, text: string }}
 */
export function readBoundedFileNoFollow(targetPath, maxBytes = 32768) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(targetPath, flags);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw new Error("Target is not a regular file.");
    const toRead = Math.min(stat.size, maxBytes);
    const buf = Buffer.allocUnsafe(toRead);
    let offset = 0;
    while (offset < toRead) {
      const n = fs.readSync(fd, buf, offset, toRead - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    return { size: stat.size, text: buf.subarray(0, offset).toString("utf8") };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Safely overwrite/create a regular file using O_NOFOLLOW (TOCTOU symlink defense).
 * @param {string} targetPath
 * @param {string} content
 */
export function writeFileNoFollow(targetPath, content) {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(targetPath, flags, 0o600);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw new Error("Target is not a regular file.");
    const buf = Buffer.from(content, "utf8");
    let offset = 0;
    while (offset < buf.length) {
      offset += fs.writeSync(fd, buf, offset, buf.length - offset);
    }
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Create confined workspace file capabilities (L0 read/list, L1 move/write_note with Undo, L2 delete).
 */
export function createFileCapabilities() {
  return [
    {
      name: "files.list",
      title: "작업폴더 목록 조회",
      defaultLevel: "L0",
      irreversible: false,
      externalEffect: false,
      schema: {
        type: "object",
        additionalProperties: false,
        required: [],
        properties: { dir: { type: "string", description: "workspace 기준 하위 폴더" } },
      },
      execute: async (input, ctx) => {
        const target = resolveConfinedPath(ctx.cfg.workspaceRoot, input?.dir || "", {
          mustExist: true,
          excludedRoots: getProtectedFileTargets(ctx.cfg),
        });
        const entries = fs.readdirSync(target, { withFileTypes: true })
          .filter((d) => !d.isSymbolicLink() && !SENSITIVE_NAME_RE.test(d.name))
          .slice(0, 100)
          .map((d) => ({
            name: d.name,
            type: d.isDirectory() ? "dir" : "file",
          }));
        return {
          data: { dir: input?.dir || ".", entries },
          summary: `폴더 목록 조회 (${entries.length}건)`,
        };
      },
    },
    {
      name: "files.read",
      title: "작업폴더 파일 읽기",
      defaultLevel: "L0",
      irreversible: false,
      externalEffect: false,
      untrustedOutput: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["path"],
        properties: { path: { type: "string", description: "읽을 파일의 상대 경로" } },
      },
      execute: async (input, ctx) => {
        const target = resolveConfinedPath(ctx.cfg.workspaceRoot, input.path, {
          mustExist: true,
          excludedRoots: getProtectedFileTargets(ctx.cfg),
        });
        const { size, text } = readBoundedFileNoFollow(target, 32768);
        return {
          data: { path: input.path, size, content: text },
          taintExcerpt: text.slice(0, 16384),
          summary: `파일 읽기: ${input.path}`,
        };
      },
    },
    {
      name: "files.move",
      title: "파일 이동·정리",
      defaultLevel: "L1",
      irreversible: false,
      externalEffect: false,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["fromPath", "toPath"],
        properties: {
          fromPath: { type: "string", description: "이동할 원본 경로" },
          toPath: { type: "string", description: "이동 대상 경로" },
        },
      },
      execute: async (input, ctx) => {
        const excl = getProtectedFileTargets(ctx.cfg);
        const src = resolveConfinedPath(ctx.cfg.workspaceRoot, input.fromPath, { mustExist: true, excludedRoots: excl });
        const dst = resolveConfinedPath(ctx.cfg.workspaceRoot, input.toPath, { mustExist: false, excludedRoots: excl });
        if (src === dst) throw new Error("Source and destination paths must differ.");
        if (fs.lstatSync(dst, { throwIfNoEntry: false })) {
          throw new Error(`Destination already exists: ${input.toPath}`);
        }
        if (!fs.lstatSync(src).isFile()) throw new Error("Only files can be moved.");
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        fs.renameSync(src, dst);
        return {
          data: { moved: true, fromPath: input.fromPath, toPath: input.toPath },
          summary: `파일 이동: ${input.fromPath} → ${input.toPath}`,
          undoBefore: { fromPath: input.fromPath, toPath: input.toPath },
          undoAfter: { currentPath: input.toPath },
        };
      },
      undo: async (beforeState, _afterState, ctx) => {
        const excl = getProtectedFileTargets(ctx.cfg);
        const dst = resolveConfinedPath(ctx.cfg.workspaceRoot, beforeState.toPath, { mustExist: true, excludedRoots: excl });
        const src = resolveConfinedPath(ctx.cfg.workspaceRoot, beforeState.fromPath, { mustExist: false, excludedRoots: excl });
        if (fs.lstatSync(src, { throwIfNoEntry: false })) {
          throw new Error(`Cannot revert move because original path already exists: ${beforeState.fromPath}`);
        }
        fs.mkdirSync(path.dirname(src), { recursive: true });
        fs.renameSync(dst, src);
        return `원위치 복원: ${beforeState.toPath} → ${beforeState.fromPath}`;
      },
    },
    {
      name: "files.write_note",
      title: "정리 노트·요약 파일 저장",
      defaultLevel: "L1",
      irreversible: false,
      externalEffect: false,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["path", "content"],
        properties: {
          path: { type: "string", description: "저장할 노트 상대 경로" },
          content: { type: "string", description: "저장할 본문 텍스트" },
        },
      },
      execute: async (input, ctx) => {
        const excl = getProtectedFileTargets(ctx.cfg);
        const target = resolveConfinedPath(ctx.cfg.workspaceRoot, input.path, { mustExist: false, excludedRoots: excl });
        const existed = Boolean(fs.lstatSync(target, { throwIfNoEntry: false }));
        const previousContent = existed ? readBoundedFileNoFollow(target, 65536).text : null;
        const body = String(input.content).slice(0, 65536);
        writeFileNoFollow(target, body);
        return {
          data: { written: true, path: input.path, bytes: Buffer.byteLength(body, "utf8") },
          summary: `${existed ? "노트 수정" : "새 노트 저장"}: ${input.path}`,
          undoBefore: { path: input.path, existed, previousContent },
          undoAfter: { path: input.path },
        };
      },
      undo: async (beforeState, _afterState, ctx) => {
        const target = resolveConfinedPath(ctx.cfg.workspaceRoot, beforeState.path, {
          mustExist: false,
          excludedRoots: getProtectedFileTargets(ctx.cfg),
        });
        if (!beforeState.existed) {
          if (fs.lstatSync(target, { throwIfNoEntry: false })) fs.unlinkSync(target);
          return `새로 만든 파일 삭제 복원: ${beforeState.path}`;
        }
        writeFileNoFollow(target, String(beforeState.previousContent ?? ""));
        return `이전 내용으로 복원: ${beforeState.path}`;
      },
    },
    {
      name: "files.delete",
      title: "파일 영구 삭제",
      defaultLevel: "L2",
      irreversible: true,
      externalEffect: false,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["path"],
        properties: { path: { type: "string", description: "삭제할 파일 상대 경로" } },
      },
      execute: async (input, ctx) => {
        const target = resolveConfinedPath(ctx.cfg.workspaceRoot, input.path, {
          mustExist: true,
          excludedRoots: getProtectedFileTargets(ctx.cfg),
        });
        const st = fs.lstatSync(target);
        if (!st.isFile() || st.isSymbolicLink()) throw new Error("Only regular files can be deleted.");
        fs.unlinkSync(target);
        return {
          data: { deleted: true, path: input.path },
          summary: `파일 삭제 완료: ${input.path}`,
        };
      },
    },
  ];
}
