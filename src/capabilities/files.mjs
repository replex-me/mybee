import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { httpError, isPidAlive } from "../shared.mjs";

const SENSITIVE_NAME_RE = /(^\.env(\.|$)|^\.git$|^\.secrets$|^connectors\.(json|ya?ml)$|\.(key|pem|agekey|p12|pfx|sqlite|sqlite3|db)$)/i;
const MAX_UNDO_HASH_BYTES = 256 * 1024 * 1024;
const IGNORABLE_FSYNC_CODES = new Set(["EINVAL", "ENOTSUP", "EOPNOTSUPP", "EROFS"]);
const NONBLOCK_FLAG = fs.constants.O_NONBLOCK || 0;

const CONFINED_FS_PY = String.raw`
import base64, ctypes, errno, fcntl, hashlib, json, os, re, stat, sys, time

FORBIDDEN_PROTO_KEYS = {"__proto__", "constructor", "prototype"}

SENSITIVE_RE = re.compile(
    r"(^\.env(\.|$)|^\.git$|^\.secrets$|^connectors\.(json|ya?ml)$|\.(key|pem|agekey|p12|pfx|sqlite|sqlite3|db)$)",
    re.IGNORECASE,
)
STAGE_DIR_RE = re.compile(r"^\.mybee-stage-(\d+)-[0-9a-f]{12}$")
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
IGNORABLE_FSYNC = {
    errno.EINVAL,
    getattr(errno, "ENOTSUP", errno.EINVAL),
    getattr(errno, "EOPNOTSUPP", errno.EINVAL),
    errno.EROFS,
}

def err_name(e):
    return errno.errorcode.get(e, str(e))

class HelperFail(Exception):
    def __init__(self, code, msg, errno_name=""):
        super().__init__(msg)
        self.code = code
        self.msg = msg
        self.errno_name = errno_name

def fail(code, msg, errno_name=""):
    raise HelperFail(code, msg, errno_name)

def ok(data):
    return {"ok": True, **data}

def fsync_fd_safe(fd):
    try:
        os.fsync(fd)
    except OSError as e:
        if e.errno not in IGNORABLE_FSYNC:
            raise

def map_rename_noreplace(src_dir_fd, src_name, dst_dir_fd, dst_name):
    libc = ctypes.CDLL(None, use_errno=True)
    sb = os.fsencode(src_name)
    db = os.fsencode(dst_name)
    if sys.platform == "darwin":
        fn = getattr(libc, "renameatx_np", None)
        if fn is None:
            return errno.ENOSYS
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        rc = fn(src_dir_fd, sb, dst_dir_fd, db, 4)  # RENAME_EXCL = 4
        return 0 if rc == 0 else ctypes.get_errno()
    if sys.platform.startswith("linux"):
        fn = getattr(libc, "renameat2", None)
        if fn is None:
            try:
                l2 = ctypes.CDLL("libc.so.6", use_errno=True)
                fn = getattr(l2, "renameat2", None)
            except Exception:
                fn = None
        if fn is None:
            return errno.ENOSYS
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        rc = fn(src_dir_fd, sb, dst_dir_fd, db, 1)  # RENAME_NOREPLACE = 1
        return 0 if rc == 0 else ctypes.get_errno()
    return errno.ENOSYS

def build_exclusions(excl_list):
    prefixes = []
    inodes = set()
    for raw in excl_list or []:
        if not raw:
            continue
        norm_abs = os.path.normpath(os.path.abspath(raw))
        prefixes.append(norm_abs)
        try:
            real_p = os.path.realpath(raw)
            prefixes.append(os.path.normpath(real_p))
        except OSError:
            pass
        if os.path.lexists(raw):
            try:
                st = os.lstat(raw)
                inodes.add((st.st_dev, st.st_ino))
            except OSError:
                pass
            try:
                if os.path.exists(raw):
                    st2 = os.stat(raw)
                    inodes.add((st2.st_dev, st2.st_ino))
            except OSError:
                pass
    return prefixes, inodes

def assert_not_excluded(cur_path, st, prefixes, inodes):
    norm_p = os.path.normpath(cur_path)
    for pref in prefixes:
        if norm_p == pref or norm_p.startswith(pref + os.sep):
            fail("RESTRICTED", "Path enters restricted configuration directory.")
    if st is not None and (st.st_dev, st.st_ino) in inodes:
        fail("RESTRICTED", "Path enters restricted configuration directory.")

def validate_parts(parts):
    if not isinstance(parts, list):
        fail("BAD_PATH", "Invalid file path.")
    for p in parts:
        if not isinstance(p, str) or not p or p in (".", "..") or "/" in p or "\\" in p or "\0" in p or SENSITIVE_RE.search(p):
            fail("FORBIDDEN", f"Forbidden path segment: {p}")

def walk_dir(root_fd, root_real, dir_parts, create_parents, prefixes, inodes):
    cur_fd = os.dup(root_fd)
    cur_path = root_real
    for p in dir_parts:
        next_path = os.path.join(cur_path, p)
        try:
            next_fd = os.open(p, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=cur_fd)
        except OSError as e:
            if e.errno == errno.ELOOP:
                os.close(cur_fd)
                fail("SYMLINK", "Symlinks are forbidden inside workspace.")
            if e.errno == errno.ENOTDIR:
                os.close(cur_fd)
                fail("NOT_DIR", "Non-directory encountered along path.")
            if e.errno == errno.ENOENT:
                if not create_parents:
                    os.close(cur_fd)
                    fail("ENOENT", f"Path does not exist: {'/'.join(dir_parts) or '.'}", "ENOENT")
                assert_not_excluded(next_path, None, prefixes, inodes)
                try:
                    os.mkdir(p, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                except OSError as mk_e:
                    os.close(cur_fd)
                    fail("OS_ERROR", str(mk_e), err_name(mk_e.errno))
                try:
                    next_fd = os.open(p, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=cur_fd)
                except OSError as e2:
                    os.close(cur_fd)
                    if e2.errno == errno.ELOOP:
                        fail("SYMLINK", "Symlinks are forbidden inside workspace.")
                    if e2.errno == errno.ENOTDIR:
                        fail("NOT_DIR", "Non-directory encountered along path.")
                    fail("OS_ERROR", str(e2), err_name(e2.errno))
            else:
                os.close(cur_fd)
                fail("OS_ERROR", str(e), err_name(e.errno))
        try:
            st = os.fstat(next_fd)
        except OSError as e:
            os.close(next_fd)
            os.close(cur_fd)
            fail("OS_ERROR", str(e), err_name(e.errno))
        if not stat.S_ISDIR(st.st_mode):
            os.close(next_fd)
            os.close(cur_fd)
            fail("NOT_DIR", "Non-directory encountered along path.")
        try:
            assert_not_excluded(next_path, st, prefixes, inodes)
        except Exception:
            os.close(next_fd)
            os.close(cur_fd)
            raise
        os.close(cur_fd)
        cur_fd = next_fd
        cur_path = next_path
    return cur_fd, cur_path

def open_leaf_readonly(parent_fd, leaf, prefixes, inodes, leaf_path):
    try:
        fd = os.open(leaf, os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK, dir_fd=parent_fd)
    except OSError as e:
        if e.errno == errno.ELOOP:
            fail("SYMLINK", "Symlinks are forbidden inside workspace.")
        if e.errno == errno.ENOENT:
            fail("ENOENT", f"Path does not exist: {leaf}", "ENOENT")
        if e.errno == errno.EISDIR:
            fail("ENOTREG", "Target is not a regular file.")
        fail("OS_ERROR", str(e), err_name(e.errno))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            fail("ENOTREG", "Target is not a regular file.")
        assert_not_excluded(leaf_path, st, prefixes, inodes)
        return fd, st
    except Exception:
        os.close(fd)
        raise

def handle_move_error(rc, exists_msg, dst_hint):
    code = err_name(rc)
    if rc == errno.EEXIST:
        fail("EEXIST", exists_msg, "EEXIST")
    if rc == errno.ENOENT:
        fail("ENOENT", f"Source file no longer exists", "ENOENT")
    if rc in (errno.ENOSYS, errno.EXDEV, errno.EPERM, errno.EACCES, errno.EINVAL, getattr(errno, "ENOTSUP", errno.EINVAL), getattr(errno, "EOPNOTSUPP", errno.EINVAL)):
        fail("RENAME_UNSUPPORTED", f"원자적 비덮어쓰기 이동을 지원하지 않는 파일 시스템/권한 경로({code})에서는 대상 덮어쓰기 경합을 방지하기 위해 이동을 차단했습니다: {dst_hint}", code)
    fail("OS_ERROR", f"Rename failed ({code})", code)

def is_pid_alive_py(pid):
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except ProcessLookupError:
        return False
    except OSError:
        return False

def sweep_orphaned_stages_in_dir(dfd, dpath, prefixes, inodes):
    restored = 0
    skipped = 0
    try:
        names = os.listdir(dfd)
    except OSError:
        return restored, skipped
    for name in names:
        m = STAGE_DIR_RE.match(name)
        if not m:
            continue
        stage_pid = int(m.group(1))
        if is_pid_alive_py(stage_pid):
            skipped += 1
            continue
        sdir_fd = None
        try:
            st = os.lstat(name, dir_fd=dfd)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                continue
            sdir_fd = os.open(name, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=dfd)
            manifest = None
            has_manifest = False
            try:
                mfd = os.open("manifest.json", os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK, dir_fd=sdir_fd)
                has_manifest = True
                try:
                    raw_m = os.read(mfd, 32768)
                    manifest = json.loads(raw_m.decode("utf-8"))
                finally:
                    os.close(mfd)
            except (OSError, ValueError, UnicodeDecodeError):
                manifest = None
            has_payload = False
            try:
                pst = os.lstat("payload", dir_fd=sdir_fd)
                has_payload = not stat.S_ISLNK(pst.st_mode) and stat.S_ISREG(pst.st_mode)
            except OSError:
                has_payload = False
            if not has_payload:
                if has_manifest:
                    try:
                        os.unlink("manifest.json", dir_fd=sdir_fd)
                    except OSError:
                        pass
                os.close(sdir_fd)
                sdir_fd = None
                try:
                    os.rmdir(name, dir_fd=dfd)
                except OSError:
                    pass
                continue
            src_leaf = manifest.get("srcLeaf") if isinstance(manifest, dict) else None
            if (
                not isinstance(src_leaf, str)
                or not src_leaf
                or src_leaf in (".", "..")
                or "/" in src_leaf
                or "\\" in src_leaf
                or "\0" in src_leaf
                or SENSITIVE_RE.search(src_leaf)
            ):
                skipped += 1
                continue
            m_pid = manifest.get("pid") if isinstance(manifest, dict) else None
            if isinstance(m_pid, int) and m_pid != stage_pid and is_pid_alive_py(m_pid):
                skipped += 1
                continue
            src_full = os.path.join(dpath, src_leaf)
            try:
                assert_not_excluded(src_full, None, prefixes, inodes)
            except HelperFail:
                skipped += 1
                continue
            rc_restore = map_rename_noreplace(sdir_fd, "payload", dfd, src_leaf)
            if rc_restore == 0:
                fsync_fd_safe(dfd)
                restored += 1
                if has_manifest:
                    try:
                        os.unlink("manifest.json", dir_fd=sdir_fd)
                    except OSError:
                        pass
                os.close(sdir_fd)
                sdir_fd = None
                try:
                    os.rmdir(name, dir_fd=dfd)
                except OSError:
                    pass
            else:
                skipped += 1
        except OSError:
            skipped += 1
        finally:
            if sdir_fd is not None:
                os.close(sdir_fd)
    return restored, skipped

def dispatch_request(req):
    op = req.get("op")
    if op == "ping":
        return ok({"pong": True})
    if op == "raw_move_no_clobber":
        src = req["rawSrc"]
        dst = req["rawDst"]
        exists_msg = req.get("existsMsg") or f"Destination already exists: {dst}"
        src_dir = os.path.dirname(os.path.abspath(src))
        dst_dir = os.path.dirname(os.path.abspath(dst))
        src_base = os.path.basename(src)
        dst_base = os.path.basename(dst)
        if not src_base or not dst_base:
            fail("BAD_PATH", "Invalid source or destination filename.")
        os.makedirs(dst_dir, exist_ok=True)
        try:
            src_dfd = os.open(src_dir, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        except OSError as e:
            if e.errno == errno.ELOOP:
                fail("SYMLINK", "Only regular files can be moved.")
            fail("ENOENT" if e.errno == errno.ENOENT else "OS_ERROR", str(e), err_name(e.errno))
        try:
            dst_dfd = os.open(dst_dir, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        except OSError as e:
            os.close(src_dfd)
            if e.errno == errno.ELOOP:
                fail("SYMLINK", "Symlinks are forbidden at destination.")
            fail("OS_ERROR", str(e), err_name(e.errno))
        try:
            try:
                st = os.lstat(src_base, dir_fd=src_dfd)
            except OSError as e:
                fail("ENOENT" if e.errno == errno.ENOENT else "OS_ERROR", str(e), err_name(e.errno))
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                fail("ENOTREG", "Only regular files can be moved.")
            rc = map_rename_noreplace(src_dfd, src_base, dst_dfd, dst_base)
            if rc != 0:
                handle_move_error(rc, exists_msg, dst)
            fsync_fd_safe(src_dfd)
            if dst_dfd != src_dfd:
                fsync_fd_safe(dst_dfd)
            return ok({"moved": True})
        finally:
            os.close(src_dfd)
            os.close(dst_dfd)
    root_dir = req["rootDir"]
    prefixes, inodes = build_exclusions(req.get("excludedRoots"))
    if not os.path.lexists(root_dir):
        fail("ENOENT", "Workspace root does not exist.", "ENOENT")
    try:
        root_lst = os.lstat(root_dir)
    except OSError as e:
        fail("ENOENT" if e.errno == errno.ENOENT else "OS_ERROR", str(e), err_name(e.errno))
    if stat.S_ISLNK(root_lst.st_mode):
        fail("SYMLINK", "Workspace root must not be a symlink.")
    root_real = os.path.realpath(root_dir)
    try:
        root_fd = os.open(root_dir, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
    except OSError as e:
        if e.errno == errno.ELOOP:
            fail("SYMLINK", "Workspace root must not be a symlink.")
        if e.errno == errno.ENOTDIR:
            fail("NOT_DIR", "Workspace root is not a directory.")
        fail("ENOENT" if e.errno == errno.ENOENT else "OS_ERROR", str(e), err_name(e.errno))
    try:
        root_st = os.fstat(root_fd)
        try:
            real_st = os.stat(root_real)
        except OSError as e:
            fail("ROOT_CHANGED", f"Workspace root vanished during verification: {e}")
        if (real_st.st_dev, real_st.st_ino) != (root_st.st_dev, root_st.st_ino):
            fail("ROOT_CHANGED", "Workspace root identity changed concurrently during verification.")
        exp_real = req.get("expectedRootReal")
        exp_dev = req.get("expectedRootDev")
        exp_ino = req.get("expectedRootIno")
        if exp_real is not None and os.path.normpath(root_real) != os.path.normpath(str(exp_real)):
            fail("ROOT_CHANGED", "Workspace root realpath changed unexpectedly.")
        if exp_dev is not None and exp_ino is not None:
            if str(root_st.st_dev) != str(exp_dev) or str(root_st.st_ino) != str(exp_ino):
                fail("ROOT_CHANGED", "Workspace root identity (dev/ino) changed unexpectedly.")
        assert_not_excluded(root_real, root_st, prefixes, inodes)

        if op == "sweep_orphaned_stages":
            parts = req.get("dirParts") or []
            validate_parts(parts)
            try:
                dfd, dpath = walk_dir(root_fd, root_real, parts, False, prefixes, inodes)
            except HelperFail as hf:
                if hf.code == "ENOENT":
                    return ok({"restored": 0, "skipped": 0})
                raise
            try:
                restored, skipped = sweep_orphaned_stages_in_dir(dfd, dpath, prefixes, inodes)
                return ok({"restored": restored, "skipped": skipped})
            finally:
                os.close(dfd)

        elif op == "list":
            parts = req.get("dirParts") or []
            validate_parts(parts)
            dfd, dpath = walk_dir(root_fd, root_real, parts, False, prefixes, inodes)
            try:
                entries = []
                for name in os.listdir(dfd):
                    if SENSITIVE_RE.search(name):
                        continue
                    try:
                        est = os.lstat(name, dir_fd=dfd)
                    except OSError:
                        continue
                    if stat.S_ISLNK(est.st_mode):
                        continue
                    full_ep = os.path.join(dpath, name)
                    norm_ep = os.path.normpath(full_ep)
                    if any(norm_ep == pref or norm_ep.startswith(pref + os.sep) for pref in prefixes):
                        continue
                    if (est.st_dev, est.st_ino) in inodes:
                        continue
                    if stat.S_ISDIR(est.st_mode):
                        entries.append({"name": name, "type": "dir"})
                    elif stat.S_ISREG(est.st_mode):
                        entries.append({"name": name, "type": "file"})
                    if len(entries) >= 100:
                        break
                return ok({"entries": entries})
            finally:
                os.close(dfd)

        elif op == "read_bounded":
            parts = req["parts"]
            validate_parts(parts)
            if not parts:
                fail("BAD_PATH", "Invalid file path.")
            max_bytes = int(req.get("maxBytes", 32768))
            dfd, dpath = walk_dir(root_fd, root_real, parts[:-1], False, prefixes, inodes)
            try:
                fd, st = open_leaf_readonly(dfd, parts[-1], prefixes, inodes, os.path.join(dpath, parts[-1]))
                try:
                    chunks = []
                    rem = max_bytes
                    while rem > 0:
                        b = os.read(fd, min(65536, rem))
                        if not b:
                            break
                        chunks.append(b)
                        rem -= len(b)
                    data = b"".join(chunks)
                    return ok({"size": st.st_size, "base64": base64.b64encode(data).decode("ascii")})
                finally:
                    os.close(fd)
            finally:
                os.close(dfd)

        elif op == "stat_regular":
            parts = req["parts"]
            validate_parts(parts)
            if not parts:
                fail("BAD_PATH", "Invalid file path.")
            dfd, dpath = walk_dir(root_fd, root_real, parts[:-1], False, prefixes, inodes)
            try:
                leaf = parts[-1]
                st = os.lstat(leaf, dir_fd=dfd)
                if stat.S_ISLNK(st.st_mode):
                    fail("SYMLINK", "Symlinks are forbidden inside workspace.")
                assert_not_excluded(os.path.join(dpath, leaf), st, prefixes, inodes)
                if not stat.S_ISREG(st.st_mode):
                    fail("ENOTREG", "Only files can be moved.")
                return ok({"size": st.st_size})
            except OSError as e:
                if e.errno == errno.ENOENT:
                    fail("ENOENT", "Path does not exist.", "ENOENT")
                fail("OS_ERROR", str(e), err_name(e.errno))
            finally:
                os.close(dfd)

        elif op == "read_optional_snapshot":
            parts = req["parts"]
            validate_parts(parts)
            if not parts:
                fail("BAD_PATH", "Invalid file path.")
            max_bytes = int(req.get("maxBytes", 262144))
            try:
                dfd, dpath = walk_dir(root_fd, root_real, parts[:-1], False, prefixes, inodes)
            except HelperFail as hf:
                if hf.code == "ENOENT":
                    return ok({"existed": False, "contentBase64": None, "sha256": None, "size": 0})
                raise
            try:
                leaf = parts[-1]
                leaf_full = os.path.join(dpath, leaf)
                try:
                    fd, st = open_leaf_readonly(dfd, leaf, prefixes, inodes, leaf_full)
                except HelperFail as hf:
                    if hf.code == "ENOENT":
                        return ok({"existed": False, "contentBase64": None, "sha256": None, "size": 0})
                    raise
                try:
                    if st.st_size > max_bytes:
                        fail("TOO_LARGE", f"File exceeds maximum allowed size ({max_bytes} bytes): {st.st_size} bytes.")
                    chunks = []
                    total = 0
                    while True:
                        b = os.read(fd, 65536)
                        if not b:
                            break
                        total += len(b)
                        if total > max_bytes:
                            fail("TOO_LARGE", f"File exceeds maximum allowed size ({max_bytes} bytes): {total} bytes.")
                        chunks.append(b)
                    raw_bytes = b"".join(chunks)
                    return ok({
                        "existed": True,
                        "size": st.st_size,
                        "contentBase64": base64.b64encode(raw_bytes).decode("ascii"),
                        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                    })
                finally:
                    os.close(fd)
            finally:
                os.close(dfd)

        elif op == "stat_hash_file":
            parts = req["parts"]
            validate_parts(parts)
            if not parts:
                fail("BAD_PATH", "Invalid file path.")
            max_bytes = int(req.get("maxBytes", 268435456))
            dfd, dpath = walk_dir(root_fd, root_real, parts[:-1], False, prefixes, inodes)
            try:
                leaf = parts[-1]
                fd, st = open_leaf_readonly(dfd, leaf, prefixes, inodes, os.path.join(dpath, leaf))
                try:
                    if st.st_size > max_bytes:
                        return ok({"size": st.st_size, "sha256": None})
                    h = hashlib.sha256()
                    while True:
                        b = os.read(fd, 65536)
                        if not b:
                            break
                        h.update(b)
                    return ok({"size": st.st_size, "sha256": h.hexdigest()})
                finally:
                    os.close(fd)
            finally:
                os.close(dfd)

        elif op == "delete":
            parts = req["parts"]
            validate_parts(parts)
            if not parts:
                fail("BAD_PATH", "Invalid file path.")
            dfd, dpath = walk_dir(root_fd, root_real, parts[:-1], False, prefixes, inodes)
            try:
                leaf = parts[-1]
                try:
                    st = os.lstat(leaf, dir_fd=dfd)
                except OSError as e:
                    fail("ENOENT" if e.errno == errno.ENOENT else "OS_ERROR", str(e), err_name(e.errno))
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    fail("ENOTREG", "Only regular files can be deleted.")
                assert_not_excluded(os.path.join(dpath, leaf), st, prefixes, inodes)
                os.unlink(leaf, dir_fd=dfd)
                fsync_fd_safe(dfd)
                return ok({"deleted": True})
            finally:
                os.close(dfd)

        elif op == "write_note":
            parts = req["parts"]
            validate_parts(parts)
            if not parts:
                fail("BAD_PATH", "Invalid file path.")
            body = base64.b64decode(req["contentBase64"])
            if len(body) > 262144:
                fail("TOO_LARGE", "Note content exceeds maximum allowed size (262144 bytes).")
            dfd, dpath = walk_dir(root_fd, root_real, parts[:-1], True, prefixes, inodes)
            try:
                leaf = parts[-1]
                leaf_full = os.path.join(dpath, leaf)
                assert_not_excluded(leaf_full, None, prefixes, inodes)
                existed = False
                prev_b64 = None
                prev_sha = None
                prev_id = None
                preserve_mode = None
                try:
                    old_fd = os.open(leaf, os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK, dir_fd=dfd)
                    try:
                        ost = os.fstat(old_fd)
                        if not stat.S_ISREG(ost.st_mode):
                            fail("ENOTREG", "Target is not a regular file.")
                        assert_not_excluded(leaf_full, ost, prefixes, inodes)
                        if ost.st_size > 262144:
                            fail("TOO_LARGE", f"File exceeds maximum allowed size (262144 bytes): {ost.st_size} bytes.")
                        chunks = []
                        total = 0
                        while True:
                            chunk = os.read(old_fd, 65536)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > 262144:
                                fail("TOO_LARGE", f"File exceeds maximum allowed size (262144 bytes): {total} bytes.")
                            chunks.append(chunk)
                        prev_raw = b"".join(chunks)
                        existed = True
                        prev_b64 = base64.b64encode(prev_raw).decode("ascii")
                        prev_sha = hashlib.sha256(prev_raw).hexdigest()
                        prev_id = (ost.st_dev, ost.st_ino)
                        preserve_mode = stat.S_IMODE(ost.st_mode)
                    finally:
                        os.close(old_fd)
                except OSError as e:
                    if e.errno != errno.ENOENT:
                        if e.errno == errno.ELOOP:
                            fail("SYMLINK", "Target is not a regular file.")
                        fail("ENOTREG" if e.errno == errno.EISDIR else "OS_ERROR", "Target is not a regular file.", err_name(e.errno))

                if "expectedPrevExisted" in req:
                    exp_prev_existed = bool(req.get("expectedPrevExisted"))
                    exp_prev_sha = req.get("expectedPrevSha256")
                    if bool(existed) != exp_prev_existed:
                        fail("CONFLICT", "Target file existence changed concurrently after pre-execution undo snapshot.")
                    if existed and exp_prev_sha is not None and prev_sha != str(exp_prev_sha):
                        fail("CONFLICT", "Target file content changed concurrently after pre-execution undo snapshot.")

                tmp_name = f".{leaf}.tmp-{os.getpid()}-{os.urandom(6).hex()}"
                tmp_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600, dir_fd=dfd)
                try:
                    off = 0
                    while off < len(body):
                        n = os.write(tmp_fd, body[off:])
                        if n <= 0:
                            raise OSError("Short write")
                        off += n
                    if preserve_mode is not None:
                        os.fchmod(tmp_fd, preserve_mode)
                    fsync_fd_safe(tmp_fd)
                except Exception:
                    os.close(tmp_fd)
                    try:
                        os.unlink(tmp_name, dir_fd=dfd)
                    except OSError:
                        pass
                    raise
                os.close(tmp_fd)
                try:
                    if existed:
                        try:
                            pre_st = os.lstat(leaf, dir_fd=dfd)
                        except OSError as pre_e:
                            if pre_e.errno == errno.ENOENT:
                                fail("CONFLICT", "Target file was deleted concurrently during write.")
                            raise
                        if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
                            fail("CONFLICT", "Target is not a regular file.")
                        if (pre_st.st_dev, pre_st.st_ino) != prev_id:
                            fail("CONFLICT", "Target file was replaced concurrently during write.")
                        assert_not_excluded(leaf_full, pre_st, prefixes, inodes)
                        os.rename(tmp_name, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
                    else:
                        rc_new = map_rename_noreplace(dfd, tmp_name, dfd, leaf)
                        if rc_new == errno.EEXIST:
                            fail("CONFLICT", "Target file was created concurrently after pre-execution undo snapshot.")
                        elif rc_new == errno.ENOSYS:
                            try:
                                os.lstat(leaf, dir_fd=dfd)
                                fail("CONFLICT", "Target file was created concurrently after pre-execution undo snapshot.")
                            except OSError as pre_e:
                                if pre_e.errno != errno.ENOENT:
                                    raise
                            os.rename(tmp_name, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
                        elif rc_new != 0:
                            handle_move_error(rc_new, "Concurrent file conflict during write.", leaf_full)
                    fsync_fd_safe(dfd)
                except Exception:
                    try:
                        os.unlink(tmp_name, dir_fd=dfd)
                    except OSError:
                        pass
                    raise
                after_sha = hashlib.sha256(body).hexdigest()
                return ok({"existed": existed, "previousBase64": prev_b64, "bytes": len(body), "afterSha256": after_sha})
            finally:
                os.close(dfd)

        elif op == "undo_write_note":
            parts = req["parts"]
            validate_parts(parts)
            if not parts:
                fail("BAD_PATH", "Invalid file path.")
            expected_sha = req["expectedSha256"]
            existed = bool(req["existed"])
            dfd, dpath = walk_dir(root_fd, root_real, parts[:-1], False, prefixes, inodes)
            try:
                leaf = parts[-1]
                leaf_full = os.path.join(dpath, leaf)
                if not existed:
                    try:
                        cur_st = os.lstat(leaf, dir_fd=dfd)
                    except OSError as e:
                        if e.errno == errno.ENOENT:
                            fail("CONFLICT", "Cannot undo note write: target file no longer exists.")
                        fail("CONFLICT", f"Cannot undo note write: {e}")
                    if stat.S_ISLNK(cur_st.st_mode) or not stat.S_ISREG(cur_st.st_mode):
                        fail("CONFLICT", "Cannot undo note write: target is not a regular file.")
                    assert_not_excluded(leaf_full, cur_st, prefixes, inodes)
                    stage = f".mybee-undo-{os.getpid()}-{os.urandom(6).hex()}"
                    rc = map_rename_noreplace(dfd, leaf, dfd, stage)
                    if rc != 0:
                        handle_move_error(rc, "Cannot undo note write due to concurrent modification.", leaf)
                    try:
                        sfd = os.open(stage, os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK, dir_fd=dfd)
                    except Exception:
                        map_rename_noreplace(dfd, stage, dfd, leaf)
                        fail("CONFLICT", "Cannot undo note write: staged file unreadable.")
                    try:
                        sst = os.fstat(sfd)
                        if not stat.S_ISREG(sst.st_mode) or sst.st_size > 524288:
                            raise ValueError("changed")
                        h = hashlib.sha256()
                        while True:
                            chunk = os.read(sfd, 65536)
                            if not chunk:
                                break
                            h.update(chunk)
                        if h.hexdigest() != expected_sha:
                            raise ValueError("hash_mismatch")
                    except (ValueError, OSError) as ve:
                        os.close(sfd)
                        map_rename_noreplace(dfd, stage, dfd, leaf)
                        if str(ve) == "hash_mismatch":
                            fail("CONFLICT", "Cannot undo note write: file was modified externally after execution.")
                        fail("CONFLICT", "Cannot undo note write: target file unreadable or exceeds snapshot limit.")
                    os.close(sfd)
                    os.unlink(stage, dir_fd=dfd)
                    fsync_fd_safe(dfd)
                    return ok({"undone": True})
                else:
                    if req.get("previousBase64") is None:
                        fail("CONFLICT", "Cannot undo note write: missing previous content snapshot.")
                    prev_bytes = base64.b64decode(req["previousBase64"])
                    try:
                        cfd = os.open(leaf, os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK, dir_fd=dfd)
                    except OSError as e:
                        if e.errno == errno.ENOENT:
                            fail("CONFLICT", "Cannot undo note write: target file no longer exists.")
                        fail("CONFLICT", f"Cannot undo note write: {e}")
                    try:
                        cst = os.fstat(cfd)
                        if not stat.S_ISREG(cst.st_mode):
                            fail("CONFLICT", "Target is not a regular file.")
                        if cst.st_size > 524288:
                            fail("CONFLICT", "File exceeds maximum allowed size for undo.")
                        h = hashlib.sha256()
                        while True:
                            chunk = os.read(cfd, 65536)
                            if not chunk:
                                break
                            h.update(chunk)
                        if h.hexdigest() != expected_sha:
                            fail("CONFLICT", "Cannot undo note write: file was modified externally after execution.")
                        orig_id = (cst.st_dev, cst.st_ino)
                        orig_mode = stat.S_IMODE(cst.st_mode)
                    finally:
                        os.close(cfd)
                    tmp_name = f".{leaf}.undo-{os.getpid()}-{os.urandom(6).hex()}"
                    tfd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600, dir_fd=dfd)
                    try:
                        off = 0
                        while off < len(prev_bytes):
                            n = os.write(tfd, prev_bytes[off:])
                            if n <= 0:
                                raise OSError("Short write")
                            off += n
                        os.fchmod(tfd, orig_mode)
                        fsync_fd_safe(tfd)
                    except Exception:
                        os.close(tfd)
                        try:
                            os.unlink(tmp_name, dir_fd=dfd)
                        except OSError:
                            pass
                        raise
                    os.close(tfd)
                    try:
                        cur_now = os.lstat(leaf, dir_fd=dfd)
                        if stat.S_ISLNK(cur_now.st_mode) or (cur_now.st_dev, cur_now.st_ino) != orig_id:
                            fail("CONFLICT", "Cannot undo note write: file changed concurrently before restore.")
                        os.rename(tmp_name, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
                        fsync_fd_safe(dfd)
                    except Exception:
                        try:
                            os.unlink(tmp_name, dir_fd=dfd)
                        except OSError:
                            pass
                        raise
                    return ok({"undone": True})
            finally:
                os.close(dfd)

        elif op == "flock_json_update":
            parts = req["parts"]
            validate_parts(parts)
            if not parts:
                fail("BAD_PATH", "Invalid file path.")
            action = req["action"]
            max_bytes = int(req.get("maxBytes", 1048576))
            create_parents = action != "mail_label_undo"
            try:
                dfd, dpath = walk_dir(root_fd, root_real, parts[:-1], create_parents, prefixes, inodes)
            except HelperFail as hf:
                if action == "mail_label_undo":
                    fail("CONFLICT", f"Cannot undo mail label: {hf.msg}")
                raise
            lock_fd = None
            try:
                leaf = parts[-1]
                leaf_full = os.path.join(dpath, leaf)
                assert_not_excluded(leaf_full, None, prefixes, inodes)
                lock_name = f".{leaf}.lock"
                try:
                    lock_fd = os.open(lock_name, os.O_CREAT | os.O_RDWR | O_NOFOLLOW, 0o600, dir_fd=dfd)
                except OSError as e:
                    fail("CONFLICT" if action == "mail_label_undo" else "OS_ERROR", f"Lock open failed: {e}", err_name(e.errno))
                fcntl.flock(lock_fd, fcntl.LOCK_EX)

                cur_data = {} if action != "calendar_append" else []
                preserve_mode = None
                try:
                    rfd = os.open(leaf, os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK, dir_fd=dfd)
                    try:
                        rst = os.fstat(rfd)
                        if not stat.S_ISREG(rst.st_mode):
                            fail("CONFLICT" if action == "mail_label_undo" else "ENOTREG", "Store target is not a regular file.")
                        assert_not_excluded(leaf_full, rst, prefixes, inodes)
                        if rst.st_size > max_bytes:
                            fail("TOO_LARGE", f"Store exceeds {max_bytes} byte limit.")
                        chunks = []
                        total = 0
                        while True:
                            ch = os.read(rfd, 65536)
                            if not ch:
                                break
                            total += len(ch)
                            if total > max_bytes:
                                fail("TOO_LARGE", f"Store exceeds {max_bytes} byte limit.")
                            chunks.append(ch)
                        preserve_mode = stat.S_IMODE(rst.st_mode)
                        raw_txt = b"".join(chunks).decode("utf-8")
                        cur_data = json.loads(raw_txt) if raw_txt.strip() else ({} if action != "calendar_append" else [])
                    finally:
                        os.close(rfd)
                except OSError as e:
                    if e.errno != errno.ENOENT:
                        if e.errno == errno.ELOOP:
                            fail("SYMLINK", "Symlinks are forbidden inside workspace.")
                        fail("CONFLICT" if action == "mail_label_undo" else "OS_ERROR", str(e), err_name(e.errno))
                except (ValueError, UnicodeDecodeError) as pe:
                    fail("CONFLICT" if action == "mail_label_undo" else "BAD_JSON", f"Store JSON invalid: {pe}")

                out_meta = {}
                if action == "mail_label_set":
                    if not isinstance(cur_data, dict):
                        fail("BAD_JSON", "Mail label store must be a JSON object.")
                    cur_clean = {k: v for k, v in cur_data.items() if k not in FORBIDDEN_PROTO_KEYS}
                    msg_id = str(req["messageId"])
                    new_label = str(req["label"])[:60]
                    prev_label = cur_clean.get(msg_id, None)
                    cur_clean[msg_id] = new_label
                    next_text = json.dumps(cur_clean, indent=2, ensure_ascii=False)
                    if len(next_text.encode("utf-8")) > max_bytes:
                        fail("TOO_LARGE", "Mail label store exceeds 1 MiB limit.")
                    out_meta = {"prevLabel": prev_label, "label": new_label}
                elif action == "mail_label_undo":
                    if not isinstance(cur_data, dict):
                        fail("CONFLICT", "Cannot undo mail label: label store corrupted.")
                    cur_clean = {k: v for k, v in cur_data.items() if k not in FORBIDDEN_PROTO_KEYS}
                    msg_id = str(req["messageId"])
                    exp_label = req.get("expectedLabel")
                    if cur_clean.get(msg_id, None) != exp_label:
                        fail("CONFLICT", "Cannot revert mail label because it was modified externally.")
                    prev_label = req.get("prevLabel", None)
                    if prev_label is None:
                        cur_clean.pop(msg_id, None)
                    else:
                        cur_clean[msg_id] = prev_label
                    next_text = json.dumps(cur_clean, indent=2, ensure_ascii=False)
                    if len(next_text.encode("utf-8")) > max_bytes:
                        fail("CONFLICT", "Cannot undo mail label: restored label store exceeds 1 MiB limit.")
                    out_meta = {"reverted": True}
                elif action == "calendar_append":
                    if not isinstance(cur_data, list):
                        fail("BAD_JSON", "Calendar store must be a JSON array.")
                    cur_data.append(req["eventItem"])
                    next_text = json.dumps(cur_data, indent=2, ensure_ascii=False)
                    if len(next_text.encode("utf-8")) > max_bytes:
                        fail("TOO_LARGE", "Local calendar exceeds 2MB size limit.")
                    out_meta = {"appended": True}
                else:
                    fail("BAD_PATH", f"Unsupported store action: {action}")

                next_bytes = next_text.encode("utf-8")
                tmp_name = f".{leaf}.tmp-{os.getpid()}-{os.urandom(6).hex()}"
                tfd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600, dir_fd=dfd)
                try:
                    off = 0
                    while off < len(next_bytes):
                        n = os.write(tfd, next_bytes[off:])
                        if n <= 0:
                            raise OSError("Short write")
                        off += n
                    if preserve_mode is not None:
                        os.fchmod(tfd, preserve_mode)
                    fsync_fd_safe(tfd)
                except Exception:
                    os.close(tfd)
                    try:
                        os.unlink(tmp_name, dir_fd=dfd)
                    except OSError:
                        pass
                    raise
                os.close(tfd)
                try:
                    try:
                        pre_st = os.lstat(leaf, dir_fd=dfd)
                        if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
                            fail("CONFLICT" if action == "mail_label_undo" else "ENOTREG", "Store target changed concurrently.")
                        assert_not_excluded(leaf_full, pre_st, prefixes, inodes)
                    except OSError as pre_e:
                        if pre_e.errno != errno.ENOENT:
                            raise
                    os.rename(tmp_name, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
                    fsync_fd_safe(dfd)
                except Exception:
                    try:
                        os.unlink(tmp_name, dir_fd=dfd)
                    except OSError:
                        pass
                    raise
                return ok(out_meta)
            finally:
                if lock_fd is not None:
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                    os.close(lock_fd)
                os.close(dfd)

        elif op == "move_verified":
            from_parts = req["fromParts"]
            to_parts = req["toParts"]
            validate_parts(from_parts)
            validate_parts(to_parts)
            if not from_parts or not to_parts:
                fail("BAD_PATH", "Invalid file path.")
            max_hash_bytes = int(req.get("maxHashBytes", 268435456))
            req_hash_l1 = bool(req.get("requireHashForL1", False))
            expected_sha = req.get("expectedSha256")
            exists_msg = req.get("existsMsg") or f"Destination already exists: {'/'.join(to_parts)}"

            src_dfd, src_dpath = walk_dir(root_fd, root_real, from_parts[:-1], False, prefixes, inodes)
            dst_dfd = None
            stage_dir = None
            stage_dfd = None
            try:
                dst_dfd, dst_dpath = walk_dir(root_fd, root_real, to_parts[:-1], True, prefixes, inodes)
                src_leaf = from_parts[-1]
                dst_leaf = to_parts[-1]
                src_full = os.path.join(src_dpath, src_leaf)
                dst_full = os.path.join(dst_dpath, dst_leaf)
                assert_not_excluded(dst_full, None, prefixes, inodes)
                sweep_orphaned_stages_in_dir(src_dfd, src_dpath, prefixes, inodes)
                s_dir_st = os.fstat(src_dfd)
                d_dir_st = os.fstat(dst_dfd)
                if (s_dir_st.st_dev, s_dir_st.st_ino) == (d_dir_st.st_dev, d_dir_st.st_ino) and src_leaf == dst_leaf:
                    fail("SAME_PATH", "Source and destination paths must differ.")
                try:
                    dst_pre = os.lstat(dst_leaf, dir_fd=dst_dfd)
                    assert_not_excluded(dst_full, dst_pre, prefixes, inodes)
                    fail("EEXIST", exists_msg, "EEXIST")
                except OSError as e:
                    if e.errno != errno.ENOENT:
                        fail("OS_ERROR", str(e), err_name(e.errno))
                try:
                    src_st = os.lstat(src_leaf, dir_fd=src_dfd)
                except OSError as e:
                    fail("ENOENT" if e.errno == errno.ENOENT else "OS_ERROR", f"Path does not exist: {'/'.join(from_parts)}", err_name(e.errno))
                assert_not_excluded(src_full, src_st, prefixes, inodes)
                if stat.S_ISLNK(src_st.st_mode):
                    fail("SYMLINK", "Only regular files can be moved.")
                if not stat.S_ISREG(src_st.st_mode):
                    fail("ENOTREG", "Only files can be moved.")

                stage_dir = f".mybee-stage-{os.getpid()}-{os.urandom(6).hex()}"
                os.mkdir(stage_dir, 0o700, dir_fd=src_dfd)
                try:
                    stage_dfd = os.open(stage_dir, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW, dir_fd=src_dfd)
                    manifest_bytes = json.dumps({
                        "pid": os.getpid(),
                        "srcLeaf": src_leaf,
                        "dstLeaf": dst_leaf,
                        "createdAt": time.time(),
                    }).encode("utf-8")
                    mfd = os.open("manifest.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600, dir_fd=stage_dfd)
                    try:
                        off_m = 0
                        while off_m < len(manifest_bytes):
                            nm = os.write(mfd, manifest_bytes[off_m:])
                            if nm <= 0:
                                raise OSError("Short write")
                            off_m += nm
                        fsync_fd_safe(mfd)
                    finally:
                        os.close(mfd)
                    fsync_fd_safe(stage_dfd)
                except Exception:
                    if stage_dfd is not None:
                        try:
                            os.unlink("manifest.json", dir_fd=stage_dfd)
                        except OSError:
                            pass
                        os.close(stage_dfd)
                        stage_dfd = None
                    try:
                        os.rmdir(stage_dir, dir_fd=src_dfd)
                    except OSError:
                        pass
                    stage_dir = None
                    raise

                rc_stage = map_rename_noreplace(src_dfd, src_leaf, stage_dfd, "payload")
                if rc_stage != 0:
                    try:
                        os.unlink("manifest.json", dir_fd=stage_dfd)
                    except OSError:
                        pass
                    os.close(stage_dfd)
                    stage_dfd = None
                    try:
                        os.rmdir(stage_dir, dir_fd=src_dfd)
                    except OSError:
                        pass
                    stage_dir = None
                    handle_move_error(rc_stage, f"Staging collision during move of {src_leaf}", src_full)

                size = 0
                sha = None
                committed = False
                rollback_note = ""
                sfd = None
                hash_mismatch_msg = req.get("hashMismatchMsg") or "Cannot undo file move: moved file was modified externally after execution."
                try:
                    sfd = os.open("payload", os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK, dir_fd=stage_dfd)
                    sst = os.fstat(sfd)
                    if not stat.S_ISREG(sst.st_mode):
                        fail("ENOTREG", "Only regular files can be moved.")
                    assert_not_excluded(src_full, sst, prefixes, inodes)
                    staged_id = (sst.st_dev, sst.st_ino)
                    size = sst.st_size
                    if size > max_hash_bytes:
                        if req_hash_l1:
                            fail("TOO_LARGE_L1", "File exceeds 256MiB auto-undo checksum limit for L1; requires L2 approval.")
                        if expected_sha:
                            fail("HASH_MISMATCH", "Cannot undo file move: file exceeds verification limit.")
                    else:
                        h = hashlib.sha256()
                        total = 0
                        while True:
                            chunk = os.read(sfd, 65536)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > max_hash_bytes:
                                sha = None
                                if req_hash_l1:
                                    fail("TOO_LARGE_L1", "File exceeds 256MiB auto-undo checksum limit for L1; requires L2 approval.")
                                if expected_sha:
                                    fail("HASH_MISMATCH", "Cannot undo file move: file exceeds verification limit.")
                                break
                            h.update(chunk)
                        if total <= max_hash_bytes:
                            sha = h.hexdigest()
                        if expected_sha and sha != expected_sha:
                            fail("HASH_MISMATCH", hash_mismatch_msg)

                    rc_dst = map_rename_noreplace(stage_dfd, "payload", dst_dfd, dst_leaf)
                    if rc_dst != 0:
                        handle_move_error(rc_dst, exists_msg, dst_full)
                    dst_now = os.lstat(dst_leaf, dir_fd=dst_dfd)
                    if (dst_now.st_dev, dst_now.st_ino) != staged_id:
                        fail("CONFLICT", "Destination inode changed concurrently during move verification.")
                    committed = True
                    fsync_fd_safe(src_dfd)
                    if (d_dir_st.st_dev, d_dir_st.st_ino) != (s_dir_st.st_dev, s_dir_st.st_ino):
                        fsync_fd_safe(dst_dfd)
                    return ok({"size": size, "sha256": sha})
                except HelperFail:
                    raise
                finally:
                    if sfd is not None:
                        os.close(sfd)
                    if not committed and stage_dfd is not None:
                        rc_rb = map_rename_noreplace(stage_dfd, "payload", src_dfd, src_leaf)
                        if rc_rb != 0:
                            rollback_note = f"Rollback failed (rc={rc_rb}); staged file preserved at {os.path.join(src_dpath, stage_dir, 'payload')}"
                    if stage_dfd is not None:
                        if not rollback_note:
                            try:
                                os.unlink("manifest.json", dir_fd=stage_dfd)
                            except OSError:
                                pass
                        os.close(stage_dfd)
                        stage_dfd = None
                    if stage_dir is not None and not rollback_note:
                        try:
                            os.rmdir(stage_dir, dir_fd=src_dfd)
                        except OSError:
                            pass
                    if rollback_note:
                        if sys.exc_info()[0] is None:
                            fail("ROLLBACK_FAILED", rollback_note)
                        else:
                            cur_exc = sys.exc_info()[1]
                            if isinstance(cur_exc, HelperFail):
                                cur_exc.code = "ROLLBACK_FAILED"
                                cur_exc.msg = f"{cur_exc.msg}; {rollback_note}"
            finally:
                os.close(src_dfd)
                if dst_dfd is not None:
                    os.close(dst_dfd)
    finally:
        os.close(root_fd)

def main():
    if "--worker" in sys.argv[1:]:
        while True:
            line = sys.stdin.readline()
            if not line:
                break
            stripped = line.strip()
            if not stripped:
                continue
            try:
                req = json.loads(stripped)
                resp = dispatch_request(req)
            except HelperFail as hf:
                resp = {"ok": False, "code": hf.code, "errno": hf.errno_name, "error": hf.msg}
            except Exception as exc:
                sys.stdout.write(json.dumps({"ok": False, "code": "INTERNAL", "errno": "", "error": str(exc)}) + "\n")
                sys.stdout.flush()
                break
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    else:
        raw = sys.stdin.read()
        try:
            req = json.loads(raw or "{}")
            resp = dispatch_request(req)
        except HelperFail as hf:
            resp = {"ok": False, "code": hf.code, "errno": hf.errno_name, "error": hf.msg}
        sys.stdout.write(json.dumps(resp))
        sys.stdout.flush()

main()
`;

function parseConfinedParts(relPath) {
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
  return { cleaned, parts };
}

const PYTHON3_CANDIDATES = ["/usr/bin/python3", "/usr/local/bin/python3", "/opt/homebrew/bin/python3", "/bin/python3"];
let _cachedPython3Bin = undefined;
let _python3ProbePromise = null;
const _python3ProbeMeta = { candidateFound: false, lastError: "" };
const _pinnedRoots = new Map();

/**
 * Pin the canonical realpath and device/inode identity of a workspace root to detect swaps at runtime.
 * @param {string} rootDir
 * @returns {{ expectedRootReal: string, expectedRootDev: string, expectedRootIno: string }}
 */
export function pinWorkspaceRoot(rootDir) {
  const resolved = path.resolve(String(rootDir || ""));
  const lst = fs.lstatSync(resolved, { throwIfNoEntry: false });
  if (!lst) {
    throw new Error(`Workspace root does not exist: ${rootDir}`);
  }
  if (lst.isSymbolicLink() || !lst.isDirectory()) {
    throw httpError(409, "Workspace root must be a real directory (symlinks forbidden).");
  }
  const realPath = fs.realpathSync(resolved);
  const st = fs.statSync(realPath, { bigint: true });
  const pin = {
    expectedRootReal: realPath,
    expectedRootDev: String(st.dev),
    expectedRootIno: String(st.ino),
  };
  if (_pinnedRoots.has(resolved)) _pinnedRoots.delete(resolved);
  _pinnedRoots.set(resolved, pin);
  if (_pinnedRoots.size > 1000) {
    const oldest = _pinnedRoots.keys().next().value;
    if (oldest) _pinnedRoots.delete(oldest);
  }
  return pin;
}

function getPinnedRootExpectation(rootDir) {
  if (!rootDir) return {};
  const resolved = path.resolve(String(rootDir));
  const cached = _pinnedRoots.get(resolved);
  if (cached) return cached;
  if (!fs.existsSync(resolved)) return {};
  return pinWorkspaceRoot(resolved);
}

function spawnPythonAsync(bin, args, { input = "", timeoutMs = 15000, maxBuffer = 16 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let totalBytes = 0;
    const chunks = [];
    const errChunks = [];
    const child = spawn(bin, args, {
      cwd: "/",
      stdio: ["pipe", "pipe", "pipe"],
      env: { PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", LANG: "en_US.UTF-8" },
    });
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore kill error
      }
      if (!settled) {
        settled = true;
        reject(new Error(`Helper timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);
    if (typeof timer.unref === "function") timer.unref();
    child.stdout.on("data", (c) => {
      if (settled) return;
      const buf = Buffer.isBuffer(c) ? c : Buffer.from(String(c), "utf8");
      totalBytes += buf.length;
      if (totalBytes > maxBuffer) {
        settled = true;
        clearTimeout(timer);
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
        reject(new Error("Confined workspace helper output exceeded limit"));
        return;
      }
      chunks.push(buf);
    });
    child.stderr.on("data", (c) => {
      if (errChunks.length < 16) errChunks.push(Buffer.isBuffer(c) ? c : Buffer.from(String(c), "utf8"));
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
    child.on("close", (code, sig) => {
      clearTimeout(timer);
      if (settled) return;
      settled = true;
      if (code !== 0) {
        const stderrTxt = Buffer.concat(errChunks).toString("utf8").trim();
        reject(new Error(stderrTxt || `Helper exited with code ${code ?? sig ?? "unknown"}`));
        return;
      }
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    if (child.stdin) {
      child.stdin.on("error", () => {});
      child.stdin.end(input);
    }
  });
}

/**
 * Non-blocking probe for trusted system Python 3 supporting `-I` mode and POSIX `os`/`fcntl`/`ctypes`.
 * @returns {Promise<string | null>}
 */
export async function resolveConfinedPython3BinaryAsync() {
  if (_cachedPython3Bin !== undefined) return _cachedPython3Bin;
  if (process.platform !== "darwin" && process.platform !== "linux") {
    _cachedPython3Bin = null;
    return null;
  }
  if (_python3ProbePromise) return _python3ProbePromise;
  _python3ProbePromise = (async () => {
    let foundCand = false;
    let lastProbeErr = "";
    try {
      for (const cand of PYTHON3_CANDIDATES) {
        try {
          if (!fs.existsSync(cand)) continue;
          const st = fs.lstatSync(cand);
          if (!st.isFile() && !st.isSymbolicLink()) continue;
          foundCand = true;
          const out = await spawnPythonAsync(cand, ["-I", "-c", "import os,fcntl,ctypes; print('MYBEE_PY_OK')"], {
            timeoutMs: 3000,
            maxBuffer: 4096,
          });
          if (String(out || "").trim() === "MYBEE_PY_OK") {
            _python3ProbeMeta.candidateFound = true;
            _python3ProbeMeta.lastError = "";
            _cachedPython3Bin = cand;
            return cand;
          }
          lastProbeErr = `Unexpected output from ${cand}`;
        } catch (probeErr) {
          lastProbeErr = probeErr?.message || String(probeErr);
        }
      }
      _python3ProbeMeta.candidateFound = foundCand;
      _python3ProbeMeta.lastError = lastProbeErr;
      _cachedPython3Bin = null;
      return null;
    } finally {
      _python3ProbePromise = null;
    }
  })();
  return _python3ProbePromise;
}

/**
 * Synchronously resolve and probe a trusted system Python 3 binary supporting isolated `-I` mode and POSIX `os`/`fcntl`/`ctypes`.
 * @returns {string | null}
 */
export function resolveConfinedPython3Binary() {
  if (_cachedPython3Bin !== undefined) return _cachedPython3Bin;
  if (process.platform !== "darwin" && process.platform !== "linux") {
    _python3ProbeMeta.candidateFound = false;
    _python3ProbeMeta.lastError = "";
    _cachedPython3Bin = null;
    return null;
  }
  let foundCand = false;
  let lastProbeErr = "";
  for (const cand of PYTHON3_CANDIDATES) {
    try {
      if (!fs.existsSync(cand)) continue;
      const st = fs.lstatSync(cand);
      if (!st.isFile() && !st.isSymbolicLink()) continue;
      foundCand = true;
      const out = execFileSync(cand, ["-I", "-c", "import os,fcntl,ctypes; print('MYBEE_PY_OK')"], {
        cwd: "/",
        encoding: "utf8",
        timeout: 3000,
        env: { PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", LANG: "en_US.UTF-8" },
      });
      if (String(out || "").trim() === "MYBEE_PY_OK") {
        _python3ProbeMeta.candidateFound = true;
        _python3ProbeMeta.lastError = "";
        _cachedPython3Bin = cand;
        return cand;
      }
      lastProbeErr = `Unexpected output from ${cand}`;
    } catch (probeErr) {
      lastProbeErr = probeErr?.message || String(probeErr);
    }
  }
  _python3ProbeMeta.candidateFound = foundCand;
  _python3ProbeMeta.lastError = lastProbeErr;
  _cachedPython3Bin = null;
  return null;
}

function mapHelperError(res) {
  const code = String(res?.code || "");
  const msg = String(res?.error || "Confined file operation failed");
  if (code === "EEXIST" || code === "RENAME_UNSUPPORTED" || code === "TOO_LARGE_L1" || code === "HASH_MISMATCH" || code === "CONFLICT" || code === "ROOT_CHANGED") {
    return httpError(409, msg);
  }
  if (code === "ROLLBACK_FAILED") {
    return Object.assign(httpError(500, msg), { code: "FILE_MOVE_ROLLBACK_FAILED" });
  }
  if (code === "BAD_PATH" || code === "FORBIDDEN" || code === "SYMLINK" || code === "NOT_DIR" || code === "RESTRICTED" || code === "ENOENT") {
    return new Error(msg);
  }
  if (code === "ENOTREG" || code === "SAME_PATH" || code === "TOO_LARGE" || code === "BAD_JSON") {
    return httpError(400, msg);
  }
  return new Error(msg);
}

let _fsWorker = null;
let _fsWorkerQueue = Promise.resolve();
let _fsWorkerInFlight = 0;

function setWorkerRef(child, active) {
  if (!child) return;
  const method = active ? "ref" : "unref";
  try {
    child[method]?.();
    child.stdin?.[method]?.();
    child.stdout?.[method]?.();
    child.stderr?.[method]?.();
  } catch {
    // ignore closed stream
  }
}

function resetFsWorker(reason = "Worker closed") {
  const cur = _fsWorker;
  _fsWorker = null;
  if (!cur) return;
  if (cur.currentReject) {
    const rej = cur.currentReject;
    cur.currentReject = null;
    cur.currentResolve = null;
    clearTimeout(cur.timer);
    rej(new Error(reason));
  }
  try {
    cur.child.kill("SIGKILL");
  } catch {
    // ignore kill error
  }
}

function ensureFsWorker(pyBin) {
  if (_fsWorker && !_fsWorker.dead && _fsWorker.pyBin === pyBin) {
    return _fsWorker;
  }
  if (_fsWorker) resetFsWorker("Switching helper binary");
  const child = spawn(pyBin, ["-I", "-c", CONFINED_FS_PY, "--worker"], {
    cwd: "/",
    stdio: ["pipe", "pipe", "pipe"],
    env: { PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", LANG: "en_US.UTF-8" },
  });
  const worker = {
    pyBin,
    child,
    dead: false,
    bufChunks: [],
    bufBytes: 0,
    currentResolve: null,
    currentReject: null,
    timer: null,
  };
  const failWorker = (msg) => {
    if (worker.dead) return;
    worker.dead = true;
    clearTimeout(worker.timer);
    if (_fsWorker === worker) _fsWorker = null;
    if (worker.currentReject) {
      const rej = worker.currentReject;
      worker.currentReject = null;
      worker.currentResolve = null;
      rej(new Error(msg));
    }
    try {
      child.kill("SIGKILL");
    } catch {
      // ignore
    }
  };
  child.stdout.on("data", (c) => {
    const chunk = Buffer.isBuffer(c) ? c : Buffer.from(String(c), "utf8");
    worker.bufChunks.push(chunk);
    worker.bufBytes += chunk.length;
    if (worker.bufBytes > 16 * 1024 * 1024 + 65536) {
      failWorker("Confined workspace helper output exceeded limit");
      return;
    }
    if (!chunk.includes(0x0a)) return;
    const joined = Buffer.concat(worker.bufChunks).toString("utf8");
    const nlIdx = joined.indexOf("\n");
    if (nlIdx === -1) return;
    const line = joined.slice(0, nlIdx);
    const rest = joined.slice(nlIdx + 1);
    worker.bufChunks = rest ? [Buffer.from(rest, "utf8")] : [];
    worker.bufBytes = rest ? Buffer.byteLength(rest, "utf8") : 0;
    clearTimeout(worker.timer);
    if (worker.currentResolve) {
      const res = worker.currentResolve;
      worker.currentResolve = null;
      worker.currentReject = null;
      res(line);
    }
  });
  child.stderr.on("data", () => {});
  child.stdin.on("error", (e) => failWorker(e?.message || "Helper stdin error"));
  child.on("error", (e) => failWorker(e?.message || "Helper spawn error"));
  child.on("close", (code, sig) => failWorker(`Helper exited (${code ?? sig ?? "closed"})`));
  setWorkerRef(child, _fsWorkerInFlight > 0);
  _fsWorker = worker;
  return worker;
}

function sendWorkerRequestAsync(pyBin, jsonLine, timeoutMs = 15000, signal = null) {
  if (signal?.aborted) {
    return Promise.reject(httpError(409, "Operation aborted before filesystem execution."));
  }
  const run = async () => {
    if (signal?.aborted) {
      throw httpError(409, "Operation aborted before filesystem execution.");
    }
    _fsWorkerInFlight += 1;
    const worker = ensureFsWorker(pyBin);
    setWorkerRef(worker.child, true);
    try {
      return await new Promise((resolve, reject) => {
        if (signal?.aborted) {
          reject(httpError(409, "Operation aborted before filesystem execution."));
          return;
        }
        worker.currentResolve = resolve;
        worker.currentReject = reject;
        worker.timer = setTimeout(() => {
          worker.dead = true;
          if (_fsWorker === worker) _fsWorker = null;
          worker.currentResolve = null;
          worker.currentReject = null;
          try {
            worker.child.kill("SIGKILL");
          } catch {
            // ignore
          }
          reject(new Error(`Helper timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        if (typeof worker.timer.unref === "function") worker.timer.unref();
        worker.child.stdin.write(`${jsonLine}\n`);
      });
    } finally {
      _fsWorkerInFlight -= 1;
      if (_fsWorker === worker && _fsWorkerInFlight === 0) {
        setWorkerRef(worker.child, false);
      }
    }
  };
  const next = _fsWorkerQueue.then(run, run);
  _fsWorkerQueue = next.catch(() => {});
  return next;
}

/**
 * Warm up the confined Python 3 helper binary and persistent isolated worker pipe cleanly without blocking.
 */
export async function warmupConfinedFsWorkerAsync() {
  try {
    await runConfinedFsHelperAsync({ op: "ping" });
  } catch {
    // Ignore when Python 3 is intentionally absent
  }
}

/**
 * Execute a confined POSIX `dirfd`/`O_NOFOLLOW` filesystem operation via isolated system Python 3 (non-blocking async).
 * Fails closed with HTTP 503 if POSIX Python 3 is absent or HTTP 500 if probe fails unless `opts.optional` is explicitly true.
 *
 * @param {object} payload
 * @param {{ optional?: boolean, timeoutMs?: number, signal?: AbortSignal | null }} [opts]
 */
export async function runConfinedFsHelperAsync(payload, opts = {}) {
  if (opts?.signal?.aborted) {
    throw httpError(409, "Operation aborted before filesystem execution.");
  }
  const pyBin = await resolveConfinedPython3BinaryAsync();
  if (!pyBin) {
    if (opts.optional) return null;
    if (_python3ProbeMeta.candidateFound) {
      throw httpError(
        500,
        `Confined workspace Python 3 probe failed: ${_python3ProbeMeta.lastError || "interpreter check failed"}`,
      );
    }
    throw httpError(503, "Confined workspace file operations require POSIX Python 3 for dirfd/O_NOFOLLOW/flock safety.");
  }
  const finalPayload =
    payload?.rootDir && payload.op !== "ping" && payload.op !== "raw_move_no_clobber"
      ? { ...payload, ...getPinnedRootExpectation(payload.rootDir) }
      : payload;
  const timeoutMs =
    typeof opts.timeoutMs === "number" && opts.timeoutMs > 0
      ? opts.timeoutMs
      : finalPayload?.op === "move_verified" || finalPayload?.op === "stat_hash_file"
        ? 120_000
        : 15_000;
  let stdout;
  try {
    stdout = await sendWorkerRequestAsync(pyBin, JSON.stringify(finalPayload), timeoutMs, opts.signal || null);
  } catch (err) {
    if (err?.statusCode === 409) throw err;
    const wrapped = httpError(500, `Confined workspace helper failed: ${err?.message || err}`);
    if (finalPayload?.op === "move_verified") {
      wrapped.alreadyExecuted = true;
      wrapped.code = "FILE_MOVE_OUTCOME_UNKNOWN";
    }
    throw wrapped;
  }
  let parsed;
  try {
    parsed = JSON.parse(stdout || "{}");
  } catch (parseErr) {
    throw httpError(500, `Confined workspace helper returned invalid JSON: ${parseErr?.message || parseErr}`);
  }
  if (!parsed.ok) {
    throw mapHelperError(parsed);
  }
  return parsed;
}

/**
 * Execute a confined POSIX `dirfd`/`O_NOFOLLOW` filesystem operation via isolated system Python 3.
 * Fails closed with HTTP 503 if POSIX Python 3 is absent or HTTP 500 if probe fails unless `opts.optional` is explicitly true.
 *
 * @param {object} payload
 * @param {{ optional?: boolean, timeoutMs?: number }} [opts]
 */
export function runConfinedFsHelper(payload, opts = {}) {
  const pyBin = resolveConfinedPython3Binary();
  if (!pyBin) {
    if (opts.optional) return null;
    if (_python3ProbeMeta.candidateFound) {
      throw httpError(
        500,
        `Confined workspace Python 3 probe failed: ${_python3ProbeMeta.lastError || "interpreter check failed"}`,
      );
    }
    throw httpError(503, "Confined workspace file operations require POSIX Python 3 for dirfd/O_NOFOLLOW/flock safety.");
  }
  const finalPayload =
    payload?.rootDir && payload.op !== "ping" && payload.op !== "raw_move_no_clobber"
      ? { ...payload, ...getPinnedRootExpectation(payload.rootDir) }
      : payload;
  const timeoutMs =
    typeof opts.timeoutMs === "number" && opts.timeoutMs > 0
      ? opts.timeoutMs
      : finalPayload?.op === "move_verified" || finalPayload?.op === "stat_hash_file"
        ? 120_000
        : 15_000;
  let stdout;
  try {
    stdout = execFileSync(pyBin, ["-I", "-c", CONFINED_FS_PY], {
      cwd: "/",
      input: JSON.stringify(finalPayload),
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 16 * 1024 * 1024,
      env: { PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", LANG: "en_US.UTF-8" },
    });
  } catch (err) {
    throw httpError(500, `Confined workspace helper failed: ${err?.message || err}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(stdout || "{}");
  } catch (parseErr) {
    throw httpError(500, `Confined workspace helper returned invalid JSON: ${parseErr?.message || parseErr}`);
  }
  if (!parsed.ok) {
    throw mapHelperError(parsed);
  }
  return parsed;
}

/**
 * Best-effort synchronous recovery sweep for dead-PID orphaned move staging directories during daemon startup.
 * @param {object} cfg
 * @param {Array<string>} [relFromPaths]
 */
export function sweepOrphanedMoveStagesSync(cfg, relFromPaths = []) {
  if (!cfg?.workspaceRoot || !fs.existsSync(cfg.workspaceRoot)) return;
  const excl = getProtectedFileTargets(cfg);
  const seenDirs = new Set();
  for (const rawRel of relFromPaths) {
    try {
      const { parts } = parseConfinedParts(String(rawRel || ""));
      const dirParts = parts.slice(0, -1);
      const key = dirParts.join("/");
      if (seenDirs.has(key)) continue;
      seenDirs.add(key);
      runConfinedFsHelper(
        {
          op: "sweep_orphaned_stages",
          rootDir: cfg.workspaceRoot,
          excludedRoots: excl,
          dirParts,
        },
        { optional: true },
      );
    } catch {
      // ignore invalid path or unavailable helper during startup sweep
    }
  }
}

/**
 * Advisory + O_CREAT|O_EXCL inter-process lock file wrapper for shared workspace JSON stores.
 * Reclaims stale/dead-PID locks and safely removes only the lock owned by this acquisition.
 *
 * @template T
 * @param {string} targetPath
 * @param {() => T | Promise<T>} fn
 * @param {{ timeoutMs?: number, staleMs?: number }} [opts]
 * @returns {Promise<T>}
 */
export async function withFileLock(targetPath, fn, { timeoutMs = 4000, staleMs = 30_000 } = {}) {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const lockPath = `${targetPath}.lock`;
  const token = `${process.pid}:${Date.now()}:${crypto.randomBytes(6).toString("hex")}`;
  const deadline = Date.now() + timeoutMs;

  let acquired = false;
  while (!acquired) {
    try {
      const fd = fs.openSync(
        lockPath,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0),
        0o600,
      );
      try {
        fs.writeSync(fd, token, null, "utf8");
      } finally {
        fs.closeSync(fd);
      }
      acquired = true;
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
      let reclaimed = false;
      try {
        const st = fs.lstatSync(lockPath, { throwIfNoEntry: false });
        if (st && !st.isSymbolicLink() && st.isFile()) {
          let holderRaw = "";
          try {
            const rfd = fs.openSync(lockPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | NONBLOCK_FLAG);
            try {
              const buf = Buffer.allocUnsafe(Math.min(128, st.size));
              const n = fs.readSync(rfd, buf, 0, buf.length, 0);
              holderRaw = buf.subarray(0, n).toString("utf8").trim();
            } finally {
              fs.closeSync(rfd);
            }
          } catch {
            // ignore read error
          }
          const parts = holderRaw.split(":");
          const parsedPid = Number(parts[0]);
          const holderPid = Number.isInteger(parsedPid) && parsedPid > 0 ? parsedPid : 0;
          const isStaleAge = Date.now() - st.mtimeMs > staleMs;
          const canReclaim = holderPid > 0 ? !isPidAlive(holderPid) : isStaleAge;
          if (canReclaim) {
            try {
              const cfd = fs.openSync(lockPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | NONBLOCK_FLAG);
              let nowRaw = "";
              try {
                const cbuf = Buffer.allocUnsafe(128);
                const cn = fs.readSync(cfd, cbuf, 0, cbuf.length, 0);
                nowRaw = cbuf.subarray(0, cn).toString("utf8").trim();
              } finally {
                fs.closeSync(cfd);
              }
              if (nowRaw === holderRaw) {
                fs.unlinkSync(lockPath);
                reclaimed = true;
              }
            } catch {
              // another contender reclaimed it first
            }
          }
        }
      } catch {
        // ignore stat errors
      }
      if (reclaimed) continue;
      if (Date.now() >= deadline) {
        throw httpError(503, `Resource lock busy timeout: ${path.basename(targetPath)}`);
      }
      await new Promise((r) => setTimeout(r, 15));
    }
  }

  try {
    return await fn();
  } finally {
    try {
      const fd = fs.openSync(lockPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | NONBLOCK_FLAG);
      let current = "";
      try {
        const buf = Buffer.allocUnsafe(128);
        const n = fs.readSync(fd, buf, 0, buf.length, 0);
        current = buf.subarray(0, n).toString("utf8");
      } finally {
        fs.closeSync(fd);
      }
      if (current === token) {
        fs.unlinkSync(lockPath);
      }
    } catch {
      // ignore cleanup errors
    }
  }
}

export function moveFileNoClobber(src, dst, existsMsg, opts = {}) {
  if (opts.forceLinkFallback) {
    throw httpError(
      409,
      `원자적 비덮어쓰기 이동을 지원하지 않는 파일 시스템/권한 경로(EXDEV)에서는 대상 덮어쓰기 경합을 방지하기 위해 이동을 차단했습니다: ${dst}`,
    );
  }
  const res = runConfinedFsHelper({
    op: "raw_move_no_clobber",
    rawSrc: src,
    rawDst: dst,
    existsMsg,
  });
  if (!res) {
    throw httpError(
      409,
      `원자적 비덮어쓰기 이동을 지원하지 않는 플랫폼/권한 경로(UNSUPPORTED)에서는 대상 덮어쓰기 경합을 방지하기 위해 이동을 차단했습니다: ${dst}`,
    );
  }
}

export function getProtectedFileTargets(cfg) {
  const targets = [];
  if (cfg?.botsDir) targets.push(cfg.botsDir);
  if (cfg?.connectorsFile) targets.push(cfg.connectorsFile);
  if (cfg?.dbPath) {
    targets.push(cfg.dbPath, `${cfg.dbPath}-wal`, `${cfg.dbPath}-shm`, `${cfg.dbPath}-journal`);
  }
  if (cfg?.vaultAgeFile) targets.push(cfg.vaultAgeFile);
  if (cfg?.ageIdentityFile) targets.push(cfg.ageIdentityFile);
  if (cfg?.dataDir) {
    const dbBase = cfg.dbPath || path.join(cfg.dataDir, "kernel.sqlite");
    targets.push(
      path.join(cfg.dataDir, "state"),
      path.join(cfg.dataDir, "bots"),
      path.join(cfg.dataDir, "connectors.json"),
      path.join(cfg.dataDir, "connectors.yaml"),
      path.join(cfg.dataDir, "daemon.sock"),
      path.join(cfg.dataDir, "vault.age"),
      path.join(cfg.dataDir, "kernel.agekey"),
      dbBase,
      `${dbBase}-wal`,
      `${dbBase}-shm`,
      `${dbBase}-journal`,
    );
    if (cfg.ipcSocketPath && !(process.platform === "win32" && String(cfg.ipcSocketPath).startsWith("\\\\.\\pipe\\"))) {
      targets.push(cfg.ipcSocketPath);
    }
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
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | NONBLOCK_FLAG;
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
 * Safely read an exact regular file buffer using O_NOFOLLOW without truncating.
 * Throws httpError(400) if size exceeds maxBytes so undo snapshots are never lossy.
 * @param {string} targetPath
 * @param {number} [maxBytes]
 * @returns {{ size: number, buffer: Buffer, sha256: string }}
 */
export function readExactFileBufferNoFollow(targetPath, maxBytes = 262144) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | NONBLOCK_FLAG;
  const fd = fs.openSync(targetPath, flags);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw httpError(400, "Target is not a regular file.");
    if (stat.size > maxBytes) {
      throw httpError(400, `File exceeds maximum allowed size (${maxBytes} bytes): ${stat.size} bytes.`);
    }
    const buf = Buffer.allocUnsafe(stat.size);
    let offset = 0;
    while (offset < stat.size) {
      const n = fs.readSync(fd, buf, offset, stat.size - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    const exact = buf.subarray(0, offset);
    const sha256 = crypto.createHash("sha256").update(exact).digest("hex");
    return { size: stat.size, buffer: exact, sha256 };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Compute streaming SHA-256 of a regular file using O_NOFOLLOW without loading it into memory.
 * For files above maxBytes, returns { size, sha256: null } so legitimate large-file moves remain supported.
 * @param {string} targetPath
 * @param {number} [maxBytes]
 * @returns {{ size: number, sha256: string | null }}
 */
function sha256FileNoFollow(targetPath, maxBytes = 256 * 1024 * 1024) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | NONBLOCK_FLAG;
  const fd = fs.openSync(targetPath, flags);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw httpError(400, "Target is not a regular file.");
    if (stat.size > maxBytes) {
      return { size: stat.size, sha256: null };
    }
    const hash = crypto.createHash("sha256");
    const chunk = Buffer.allocUnsafe(65536);
    let offset = 0;
    while (offset < stat.size) {
      const n = fs.readSync(fd, chunk, 0, Math.min(chunk.length, stat.size - offset), offset);
      if (n === 0) break;
      hash.update(chunk.subarray(0, n));
      offset += n;
    }
    return { size: stat.size, sha256: hash.digest("hex") };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Safely overwrite/create a regular file from a Buffer using atomic temp write + rename (TOCTOU symlink & truncation defense).
 * @param {string} targetPath
 * @param {Buffer} buf
 */
export function writeBinaryNoFollow(targetPath, buf) {
  const existing = fs.lstatSync(targetPath, { throwIfNoEntry: false });
  if (existing && (existing.isSymbolicLink() || !existing.isFile())) {
    throw new Error("Target is not a regular file.");
  }
  const preserveMode = existing ? existing.mode & 0o777 : null;
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `.${path.basename(targetPath)}.tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`);
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(tmpPath, flags, 0o600);
  try {
    let offset = 0;
    while (offset < buf.length) {
      const n = fs.writeSync(fd, buf, offset, buf.length - offset);
      if (n <= 0) throw new Error("Short write while writing file.");
      offset += n;
    }
    if (preserveMode !== null) {
      try {
        fs.fchmodSync(fd, preserveMode);
      } catch (chmodErr) {
        if ((preserveMode & 0o7777) !== 0o600 || !IGNORABLE_FSYNC_CODES.has(chmodErr?.code)) {
          throw chmodErr;
        }
      }
    }
    try {
      fs.fsyncSync(fd);
    } catch (syncErr) {
      if (!IGNORABLE_FSYNC_CODES.has(syncErr?.code)) {
        throw syncErr;
      }
    }
  } catch (err) {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore close error
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
  fs.closeSync(fd);
  try {
    const preRename = fs.lstatSync(targetPath, { throwIfNoEntry: false });
    if (preRename && (preRename.isSymbolicLink() || !preRename.isFile())) {
      throw new Error("Target is not a regular file.");
    }
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

/**
 * Safely overwrite/create a regular file using O_NOFOLLOW (TOCTOU symlink defense).
 * @param {string} targetPath
 * @param {string} content
 */
export function writeFileNoFollow(targetPath, content) {
  writeBinaryNoFollow(targetPath, Buffer.from(String(content ?? ""), "utf8"));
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
        const excl = getProtectedFileTargets(ctx.cfg);
        const { parts } = parseConfinedParts(input?.dir || "");
        const helperRes = await runConfinedFsHelperAsync({
          op: "list",
          rootDir: ctx.cfg.workspaceRoot,
          excludedRoots: excl,
          dirParts: parts,
        });
        return {
          data: { dir: input?.dir || ".", entries: helperRes.entries || [] },
          summary: `폴더 목록 조회 (${(helperRes.entries || []).length}건)`,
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
        const excl = getProtectedFileTargets(ctx.cfg);
        const { parts } = parseConfinedParts(input.path);
        if (parts.length === 0) throw new Error("Invalid file path.");
        const helperRes = await runConfinedFsHelperAsync({
          op: "read_bounded",
          rootDir: ctx.cfg.workspaceRoot,
          excludedRoots: excl,
          parts,
          maxBytes: 32768,
        });
        const size = helperRes.size;
        const text = Buffer.from(helperRes.base64 || "", "base64").toString("utf8");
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
      checkReversibleAuto: async (input, ctx) => {
        try {
          const excl = getProtectedFileTargets(ctx.cfg);
          const { parts } = parseConfinedParts(input.fromPath);
          if (parts.length === 0) return { reversible: true };
          const helperRes = await runConfinedFsHelperAsync(
            {
              op: "stat_regular",
              rootDir: ctx.cfg.workspaceRoot,
              excludedRoots: excl,
              parts,
            },
            { signal: ctx?.abortSignal },
          );
          const size = helperRes.size;
          if (size > MAX_UNDO_HASH_BYTES) {
            return {
              reversible: false,
              reason: "256MiB 초과 파일 이동은 자동 되돌리기 해시 검증 한도를 넘어 수동 L2 승인이 필요합니다.",
            };
          }
        } catch {
          // Let execute() surface path validation errors normally
        }
        return { reversible: true };
      },
      prepareUndoBefore: async (input, ctx) => {
        const excl = getProtectedFileTargets(ctx.cfg);
        const { parts: fromParts } = parseConfinedParts(input.fromPath);
        const { parts: toParts } = parseConfinedParts(input.toPath);
        if (fromParts.length === 0 || toParts.length === 0) return null;
        const helperRes = await runConfinedFsHelperAsync(
          {
            op: "stat_hash_file",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: excl,
            parts: fromParts,
            maxBytes: MAX_UNDO_HASH_BYTES,
          },
          { signal: ctx?.abortSignal },
        );
        if (!helperRes?.sha256) return null;
        return {
          undoBefore: { fromPath: input.fromPath, toPath: input.toPath },
          undoAfter: { currentPath: input.toPath, afterSha256: helperRes.sha256, afterSize: helperRes.size },
        };
      },
      execute: async (input, ctx) => {
        const excl = getProtectedFileTargets(ctx.cfg);
        const { parts: fromParts } = parseConfinedParts(input.fromPath);
        const { parts: toParts } = parseConfinedParts(input.toPath);
        if (fromParts.length === 0 || toParts.length === 0) {
          throw new Error("Invalid file path.");
        }
        const preSha = ctx?.preparedUndoSnapshot?.undoAfter?.afterSha256;
        let helperRes;
        try {
          helperRes = await runConfinedFsHelperAsync(
            {
              op: "move_verified",
              rootDir: ctx.cfg.workspaceRoot,
              excludedRoots: excl,
              fromParts,
              toParts,
              maxHashBytes: MAX_UNDO_HASH_BYTES,
              requireHashForL1: ctx?.executionLevel === "L1",
              ...(preSha
                ? {
                    expectedSha256: preSha,
                    hashMismatchMsg: "Cannot move file: source file was modified after pre-execution undo snapshot.",
                  }
                : {}),
              existsMsg: `Destination already exists: ${input.toPath}`,
            },
            { signal: ctx?.abortSignal },
          );
        } catch (err) {
          if (err?.code === "FILE_MOVE_OUTCOME_UNKNOWN") {
            try {
              await runConfinedFsHelperAsync(
                {
                  op: "sweep_orphaned_stages",
                  rootDir: ctx.cfg.workspaceRoot,
                  excludedRoots: excl,
                  dirParts: fromParts.slice(0, -1),
                },
                { optional: true },
              );
            } catch {
              // best-effort orphan stage cleanup after unknown move outcome
            }
          }
          throw err;
        }
        if (!helperRes) {
          throw httpError(
            409,
            `원자적 비덮어쓰기 이동을 지원하지 않는 플랫폼/권한 경로에서는 이동을 차단했습니다: ${input.toPath}`,
          );
        }
        const out = {
          data: { moved: true, fromPath: input.fromPath, toPath: input.toPath },
          summary: `파일 이동: ${input.fromPath} → ${input.toPath}`,
        };
        if (typeof helperRes.sha256 === "string" && helperRes.sha256) {
          out.undoBefore = { fromPath: input.fromPath, toPath: input.toPath };
          out.undoAfter = { currentPath: input.toPath, afterSha256: helperRes.sha256, afterSize: helperRes.size };
        }
        return out;
      },
      undo: async (beforeState, afterState, ctx) => {
        if (typeof afterState?.afterSha256 !== "string" || !afterState.afterSha256) {
          throw httpError(409, "Cannot safely undo file move: missing post-execution content checksum.");
        }
        const excl = getProtectedFileTargets(ctx.cfg);
        try {
          const { parts: fromParts } = parseConfinedParts(beforeState.toPath);
          const { parts: toParts } = parseConfinedParts(beforeState.fromPath);
          if (fromParts.length === 0 || toParts.length === 0) {
            throw new Error("Invalid file path.");
          }
          const helperRes = await runConfinedFsHelperAsync({
            op: "move_verified",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: excl,
            fromParts,
            toParts,
            expectedSha256: afterState.afterSha256,
            maxHashBytes: MAX_UNDO_HASH_BYTES,
            existsMsg: `Cannot revert move because original path already exists: ${beforeState.fromPath}`,
          });
          if (!helperRes) {
            throw httpError(409, "Atomic verified move helper unavailable for undo.");
          }
        } catch (err) {
          if (err?.statusCode === 409) throw err;
          throw httpError(409, `Cannot undo file move: target state changed (${err?.message || err}).`);
        }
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
      prepareUndoBefore: async (input, ctx) => {
        const excl = getProtectedFileTargets(ctx.cfg);
        const { parts } = parseConfinedParts(input.path);
        if (parts.length === 0) return null;
        const bodyBuf = Buffer.from(String(input.content), "utf8");
        if (bodyBuf.length > 262144) return null;
        const afterSha256 = crypto.createHash("sha256").update(bodyBuf).digest("hex");
        const snap = await runConfinedFsHelperAsync(
          {
            op: "read_optional_snapshot",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: excl,
            parts,
            maxBytes: 262144,
          },
          { signal: ctx?.abortSignal },
        );
        return {
          undoBefore: {
            path: input.path,
            existed: Boolean(snap?.existed),
            previousBase64: snap?.existed ? (snap.contentBase64 ?? "") : null,
          },
          undoAfter: { path: input.path, afterSha256 },
          meta: {
            expectedPrevExisted: Boolean(snap?.existed),
            expectedPrevSha256: snap?.existed ? String(snap.sha256 || "") : null,
          },
        };
      },
      execute: async (input, ctx) => {
        const excl = getProtectedFileTargets(ctx.cfg);
        const { parts } = parseConfinedParts(input.path);
        if (parts.length === 0) throw new Error("Invalid file path.");
        const bodyBuf = Buffer.from(String(input.content), "utf8");
        if (bodyBuf.length > 262144) {
          throw httpError(400, "Note content exceeds maximum allowed size (262144 bytes).");
        }
        const prepMeta = ctx?.preparedUndoSnapshot?.meta;
        const helperRes = await runConfinedFsHelperAsync(
          {
            op: "write_note",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: excl,
            parts,
            contentBase64: bodyBuf.toString("base64"),
            ...(prepMeta
              ? {
                  expectedPrevExisted: Boolean(prepMeta.expectedPrevExisted),
                  expectedPrevSha256: prepMeta.expectedPrevSha256 ?? null,
                }
              : {}),
          },
          { signal: ctx?.abortSignal },
        );
        return {
          data: { written: true, path: input.path, bytes: helperRes.bytes },
          summary: `${helperRes.existed ? "노트 수정" : "새 노트 저장"}: ${input.path}`,
          undoBefore: {
            path: input.path,
            existed: Boolean(helperRes.existed),
            previousBase64: helperRes.existed ? (helperRes.previousBase64 ?? "") : null,
          },
          undoAfter: { path: input.path, afterSha256: helperRes.afterSha256 },
        };
      },
      undo: async (beforeState, afterState, ctx) => {
        if (!afterState?.afterSha256) {
          throw httpError(409, "Cannot safely undo note write: missing post-execution checksum.");
        }
        if (beforeState.existed && typeof beforeState.previousBase64 !== "string") {
          throw httpError(409, "Cannot safely undo note write: missing lossless binary snapshot.");
        }
        const excl = getProtectedFileTargets(ctx.cfg);
        try {
          const { parts } = parseConfinedParts(beforeState.path);
          if (parts.length === 0) throw new Error("Invalid file path.");
          await runConfinedFsHelperAsync({
            op: "undo_write_note",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: excl,
            parts,
            existed: Boolean(beforeState.existed),
            expectedSha256: afterState.afterSha256,
            previousBase64: beforeState.existed ? (beforeState.previousBase64 ?? "") : null,
          });
          return beforeState.existed
            ? `이전 내용으로 복원: ${beforeState.path}`
            : `새로 만든 파일 삭제 복원: ${beforeState.path}`;
        } catch (err) {
          if (err?.statusCode === 409) throw err;
          throw httpError(409, `Cannot undo note write: target file changed (${err?.message || err}).`);
        }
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
        const excl = getProtectedFileTargets(ctx.cfg);
        const { parts } = parseConfinedParts(input.path);
        if (parts.length === 0) throw new Error("Invalid file path.");
        await runConfinedFsHelperAsync(
          {
            op: "delete",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: excl,
            parts,
          },
          { signal: ctx?.abortSignal },
        );
        return {
          data: { deleted: true, path: input.path },
          summary: `파일 삭제 완료: ${input.path}`,
        };
      },
    },
  ];
}
