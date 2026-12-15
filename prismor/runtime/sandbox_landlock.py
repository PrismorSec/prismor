"""Linux fallback sandbox on Landlock, for hosts where bubblewrap cannot start.

Ubuntu 23.10+ blocks the unprivileged user namespaces bubblewrap needs unless
AppArmor grants them. Landlock needs no namespace, no setuid and no root, only
a 5.13+ kernel with the LSM on. The launcher restricts its own process and
then execs the command; every child inherits the limits and cannot lift them.

    python -m prismor.runtime.sandbox_landlock '<spec json>' -- bash -c '…'

spec: ``hidden`` (no read), ``writable`` (write roots), ``port`` (the only TCP
port connect() may reach; omit for open network, 0 for none).

Landlock only grants, never denies. "Read everything but ~/.aws" is built by
granting each sibling along the path to ~/.aws and never ~/.aws itself.
Directory listing (READ_DIR) is granted everywhere: names under a hidden
path are visible, contents are not.

ponytail ceilings:
* a file created later directly in an ancestor of a hidden path (e.g. a new
  file in $HOME itself) is not readable; that fails closed;
* TCP connect is filtered by port only (ABI 4+): UDP, so DNS, is not;
* a pathname unix socket (docker.sock) stays reachable;
* a protected path inside a writable root cannot be excluded (directory
  rights cover everything beneath), so the caller snapshots and restores it,
  after killing the command's process group; a child that calls setsid()
  leaves the group and can still write after the restore.
"""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import struct
import sys
from functools import lru_cache
from typing import Any, Dict, Iterable, List, Tuple

# Unified syscall numbers (same on every architecture since 5.13).
_SYS_CREATE, _SYS_ADD, _SYS_RESTRICT = 444, 445, 446
_PR_SET_NO_NEW_PRIVS = 38
_RULE_PATH_BENEATH, _RULE_NET_PORT = 1, 2

EXECUTE, WRITE_FILE, READ_FILE, READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
REMOVE_DIR, REMOVE_FILE, MAKE_CHAR, MAKE_DIR = 1 << 4, 1 << 5, 1 << 6, 1 << 7
MAKE_REG, MAKE_SOCK, MAKE_FIFO, MAKE_BLOCK, MAKE_SYM = 1 << 8, 1 << 9, 1 << 10, 1 << 11, 1 << 12
REFER, TRUNCATE = 1 << 13, 1 << 14          # ABI 2, ABI 3
NET_CONNECT_TCP = 1 << 1                     # ABI 4

_FILE_RIGHTS = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE
_READ = EXECUTE | READ_FILE
_WRITE = (WRITE_FILE | REMOVE_DIR | REMOVE_FILE | MAKE_CHAR | MAKE_DIR | MAKE_REG
          | MAKE_SOCK | MAKE_FIFO | MAKE_BLOCK | MAKE_SYM | REFER | TRUNCATE)

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long


@lru_cache(maxsize=1)
def abi() -> int:
    """Landlock ABI version this kernel offers, 0 when there is none."""
    if not sys.platform.startswith("linux"):
        return 0
    try:
        v = _libc.syscall(_SYS_CREATE, None, ctypes.c_size_t(0), ctypes.c_uint32(1))
    except Exception:
        return 0
    return int(v) if v > 0 else 0


def status() -> Dict[str, Any]:
    # ABI 4 (Linux 6.7) is the first that can hold TCP to the proxy port. The
    # default sandbox (ring 2) needs that, so an older Landlock is not offered.
    v = abi()
    if v >= 4:
        return {"engine": "landlock", "ready": True, "abi": v}
    return {"engine": "landlock", "ready": False,
            "error": (f"Landlock ABI {v} cannot filter network (needs Linux 6.7+)" if v else
                      "Landlock is not enabled in this kernel (5.13+ with lsm=landlock)")}


def _err(what: str) -> OSError:
    e = ctypes.get_errno()
    return OSError(e, f"landlock {what}: {os.strerror(e)}")


def _handled(v: int) -> int:
    fs = _READ | READ_DIR | _WRITE
    if v < 2:
        fs &= ~REFER
    if v < 3:
        fs &= ~TRUNCATE
    return fs


def _add_path(rs: int, path: str, rights: int) -> None:
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except OSError:
        return  # gone or unreachable: nothing to grant
    try:
        if not os.path.isdir(path):
            rights &= _FILE_RIGHTS
        if not rights:
            return
        attr = struct.pack("=Qi", rights, fd)   # landlock_path_beneath_attr (packed)
        buf = ctypes.create_string_buffer(attr, len(attr))
        if _libc.syscall(_SYS_ADD, rs, _RULE_PATH_BENEATH, buf, 0) != 0:
            raise _err(f"add_rule {path}")
    finally:
        os.close(fd)


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def grants(root: str, excluded: Iterable[str]) -> List[str]:
    """Paths that together cover ``root`` minus every ``excluded`` subtree.

    The walk only descends along an excluded path, so it lists a handful of
    directories, not the tree.
    """
    inside = [e for e in excluded if _under(e, root)]
    if root in inside:
        return []
    if not inside:
        return [root]
    out: List[str] = []
    try:
        entries = sorted(os.scandir(root), key=lambda d: d.name)
    except OSError:
        return out
    for ent in entries:
        real = os.path.realpath(ent.path)
        if ent.is_symlink():
            # The rule lands on what the link points at: never a hidden path.
            if not any(_under(e, real) or _under(real, e) for e in inside):
                out.append(real)
            continue
        out += grants(ent.path, inside)
    return out


def restrict(spec: Dict[str, Any]) -> None:
    """Apply ``spec`` to this process. Raises OSError if Landlock refuses."""
    v = abi()
    if not v:
        raise OSError("Landlock is not available")
    hidden = [os.path.realpath(p) for p in spec.get("hidden") or []]
    port = spec.get("port")
    if port is not None and v < 4:
        raise OSError(f"Landlock ABI {v} cannot filter network (needs 4, Linux 6.7+)")
    fs = _handled(v)
    net = NET_CONNECT_TCP if port is not None else 0
    attr = struct.pack("=QQ", fs, net) if v >= 4 else struct.pack("=Q", fs)
    buf = ctypes.create_string_buffer(attr, len(attr))
    rs = _libc.syscall(_SYS_CREATE, buf, ctypes.c_size_t(len(attr)), ctypes.c_uint32(0))
    if rs < 0:
        raise _err("create_ruleset")
    try:
        _add_path(rs, "/", READ_DIR)
        for p in grants("/", hidden):
            _add_path(rs, p, _READ)
        for w in ["/dev"] + list(spec.get("writable") or []):
            for p in grants(os.path.realpath(w), hidden):
                _add_path(rs, p, _READ | READ_DIR | _WRITE)
        if port:
            pa = struct.pack("=QQ", NET_CONNECT_TCP, int(port))
            pbuf = ctypes.create_string_buffer(pa, len(pa))
            if _libc.syscall(_SYS_ADD, rs, _RULE_NET_PORT, pbuf, 0) != 0:
                raise _err("add_rule port")
        if _libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise _err("no_new_privs")
        if _libc.syscall(_SYS_RESTRICT, rs, 0) != 0:
            raise _err("restrict_self")
    finally:
        os.close(rs)


# ── protected paths inside a writable root: snapshot, then restore ─────────

def snapshot(paths: Iterable[str], into: str) -> List[Tuple[str, str]]:
    """Copy each existing protected path aside. Returns (path, copy) pairs."""
    saved = []
    for i, p in enumerate(paths):
        if not os.path.lexists(p):
            continue
        dst = os.path.join(into, f"p{i}")
        try:
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.copytree(p, dst, symlinks=True)
            else:
                shutil.copy2(p, dst, follow_symlinks=False)
        except OSError as exc:
            raise OSError(f"could not snapshot protected path {p}: {exc}") from exc
        saved.append((p, dst))
    return saved


def _same(a: str, b: str) -> bool:
    if os.path.islink(a) or os.path.islink(b):
        return os.path.islink(a) and os.path.islink(b) and os.readlink(a) == os.readlink(b)
    if os.path.isdir(a) != os.path.isdir(b):
        return False
    if not os.path.isdir(a):
        with open(a, "rb") as fa, open(b, "rb") as fb:
            return fa.read() == fb.read()
    names = sorted(os.listdir(a))
    return names == sorted(os.listdir(b)) and all(
        _same(os.path.join(a, n), os.path.join(b, n)) for n in names)


def restore(saved: List[Tuple[str, str]]) -> List[str]:
    """Put back every snapshotted path the command changed. Returns those paths."""
    changed = []
    for p, copy in saved:
        try:
            if os.path.lexists(p) and _same(p, copy):
                continue
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            elif os.path.lexists(p):
                os.unlink(p)
            if os.path.isdir(copy) and not os.path.islink(copy):
                shutil.copytree(copy, p, symlinks=True)
            else:
                shutil.copy2(copy, p, follow_symlinks=False)
            changed.append(p)
        except OSError as exc:
            sys.stderr.write(f"[prismor] sandbox could not restore {p}: {exc}\n")
            changed.append(p)
    return changed


def main(argv: List[str]) -> int:
    sep = argv.index("--")
    spec, cmd = json.loads(argv[0]), argv[sep + 1:]
    try:
        restrict(spec)
    except OSError as exc:
        sys.stderr.write(f"Prismor sandbox (landlock) could not start: {exc}\n")
        return 126
    os.execvp(cmd[0], cmd)
    return 127  # unreachable


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
