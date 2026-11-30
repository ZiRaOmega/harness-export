"""Which processes currently hold a file open. Linux only, through /proc: used to refuse restoring a
database that a running agent is using."""
from __future__ import annotations

import os
import stat


def available() -> bool:
    """Whether this system exposes the Linux descriptor table used for liveness checks."""
    return os.path.isdir("/proc/self/fd")


def _name(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as f:
            return f.read().strip() or str(pid)
    except OSError:
        return str(pid)


def open_files(paths, include_self: bool = False) -> dict:
    """{absolute path: [{"pid": int, "name": str}]} for the given paths that some process holds open.

    Processes of other users are invisible (their /proc/<pid>/fd is not readable): the result is a
    lower bound, never a proof that a file is free."""
    wanted = {}
    for p in paths:
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            wanted[(st.st_dev, st.st_ino)] = str(p)
    out: dict = {}
    if not wanted:
        return out
    me = os.getpid()
    try:
        entries = list(os.scandir("/proc"))
    except OSError:
        return out
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == me and not include_self:
            continue
        try:
            fds = list(os.scandir(f"/proc/{pid}/fd"))
        except OSError:
            continue
        for fd in fds:
            try:
                st = os.stat(fd.path)
            except OSError:
                continue
            p = wanted.get((st.st_dev, st.st_ino))
            if p is not None:
                out.setdefault(p, []).append({"pid": pid, "name": _name(pid)})
                break
    return out
