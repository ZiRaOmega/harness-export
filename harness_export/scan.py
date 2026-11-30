"""Read-only inventory of a HOME: what every harness stores here, in which category."""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import catalog

SPECIAL_REASON = "special-file (fifo/device/socket)"
EXTRA_FALLBACK_CATEGORY = "system"      # explicit --include paths no rule knows about


@dataclass
class Item:
    path: str                 # $HOME-relative posix path, or __external__/<symbolic path>
    harness: str
    category: str
    kind: str                 # file | link
    size: int
    mode: int                 # permission bits only
    mtime: int
    link_target: str | None = None
    source: str = ""          # absolute path to read from on this machine


@dataclass
class ScanResult:
    profile: str
    items: list = field(default_factory=list)
    excluded: list = field(default_factory=list)      # {path, harness, category, size, reason}
    warnings: list = field(default_factory=list)      # {code, path, ...}
    empty_dirs: list = field(default_factory=list)
    present: list = field(default_factory=list)       # harness ids found on this machine
    git_repos: list = field(default_factory=list)     # excluded git checkouts: {path, harness, head, branch, dirty, remote}
    dir_modes: dict = field(default_factory=dict)     # directory -> mode, restrictive directories only

    def by_path(self) -> dict:
        return {i.path: i for i in self.items}

    def size_by_category(self) -> dict:
        out: dict = {}
        for i in self.items:
            out[i.category] = out.get(i.category, 0) + i.size
        return dict(sorted(out.items(), key=lambda kv: -kv[1]))

    def size_by_harness(self) -> dict:
        out: dict = {}
        for i in self.items:
            out[i.harness] = out.get(i.harness, 0) + i.size
        return dict(sorted(out.items(), key=lambda kv: -kv[1]))

    def total_bytes(self) -> int:
        return sum(i.size for i in self.items)


def _redact_remote(url: str | None) -> str | None:
    """Drop what could be a secret in a remote URL: userinfo and query string."""
    if not url:
        return None
    url = re.sub(r"^(https?://)[^/@]+@", r"\1", url)
    return url.split("?", 1)[0].split("#", 1)[0]


def git_info(path: str, timeout: float = 20.0) -> dict | None:
    """Read-only identity of a git checkout (HEAD commit, branch, cleanliness, origin). Never writes."""
    if shutil.which("git") is None:
        return None

    def run(*args: str):
        """git stdout, or None when git failed or timed out (the two must not be confused with 'clean')."""
        try:
            p = subprocess.run(["git", "-C", path, "-c", "safe.directory=*", *args],
                               capture_output=True, text=True, timeout=timeout)
        except (subprocess.TimeoutExpired, OSError):
            return None
        return p.stdout.strip() if p.returncode == 0 else None

    head = run("rev-parse", "HEAD")
    if head is None or not re.fullmatch(r"[0-9a-f]{40}", head):
        return None
    branch = run("rev-parse", "--abbrev-ref", "HEAD")
    status = run("status", "--porcelain", "--untracked-files=normal")
    remote = run("remote", "get-url", "origin")
    return {"head": head, "branch": (None if branch in (None, "HEAD") else branch),
            "dirty": None if status is None else bool(status),
            "remote": _redact_remote(remote) or None}


def _find_git_dirs(abs_dir: str, max_depth: int = 3) -> list:
    """Checkouts nested in an excluded tree (your projects under a harness workspace), bounded depth.
    Keeps descending past a found checkout: a project cloned inside another repo is not a submodule."""
    found, stack = [], [(abs_dir, 0)]
    while stack:
        d, depth = stack.pop()
        if os.path.exists(os.path.join(d, ".git")):
            found.append(d)
        if depth >= max_depth:
            continue
        try:
            with os.scandir(d) as it:
                stack.extend((e.path, depth + 1) for e in it
                             if e.is_dir(follow_symlinks=False) and e.name != ".git")
        except OSError:
            continue
    return found


def git_repos(home: str, excluded: list) -> list:
    """Identity of every git checkout among the excluded directories (read-only git calls)."""
    out, seen = [], set()
    for e in excluded:
        p = e["path"]
        if p.startswith(catalog.EXTERNAL_PREFIX):
            continue
        abs_p = os.path.join(home, p)
        if os.path.islink(abs_p) or not os.path.isdir(abs_p):
            continue
        for abs_repo in _find_git_dirs(abs_p):
            if abs_repo in seen:
                continue
            info = git_info(abs_repo)
            if info:
                seen.add(abs_repo)
                rel = os.path.relpath(abs_repo, home)
                out.append({"path": rel if rel != "." else p, "harness": e.get("harness"),
                            "category": e.get("category"), **info})
    out.sort(key=lambda r: r["path"])
    return out


def dir_size(path: str) -> int:
    """Recursive apparent size, never following symlinks."""
    total, stack = 0, [path]
    while stack:
        d = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                stack.append(e.path)
            else:
                total += st.st_size
    return total


def _rel(a: str, b: str) -> str:
    return os.path.relpath(a, b).replace(os.sep, "/")


def _restrictive_mode(path: str):
    """Permission bits of a directory when they are stricter than the usual rwxr-xr-x / rwxrwxr-x
    (0700 on a vault or a secrets folder), else None: the manifest only keeps what must be set back."""
    try:
        mode = stat.S_IMODE(os.lstat(path).st_mode)
    except OSError:
        return None
    return mode if (mode & 0o077) not in (0o055, 0o075) else None


def detect_ollama_models(explicit=None) -> str | None:
    """Where Ollama keeps models on this machine. An explicit directory is respected as is (None if it
    does not exist); otherwise $OLLAMA_MODELS > ~/.ollama/models > system store, first one that exists."""
    if explicit is not None:
        return str(explicit) if os.path.isdir(str(explicit)) else None
    for cand in (os.environ.get("OLLAMA_MODELS"), os.path.expanduser("~/.ollama/models"),
                 catalog.OLLAMA_MODELS_DEFAULT):
        if cand and os.path.isdir(str(cand)):
            return str(cand)
    return None


def resolve_root(root_path: str, home, ollama_models=None) -> str | None:
    """Absolute path to read for a catalog root, or None when it does not exist on this machine."""
    pre = catalog.EXTERNAL_PREFIX + "/"
    if root_path.startswith(pre):
        rest = root_path[len(pre):]
        if rest.startswith("ollama/models"):
            models = detect_ollama_models(ollama_models)
            if models is None:
                return None
            return str(Path(models) / rest[len("ollama/models"):].lstrip("/"))
        return None
    return str(Path(home) / root_path)


def scan_home(home, profile: str = "full", only=None, extra_includes=(), extra_excludes=(),
              ollama_models=None) -> ScanResult:
    """Walk every known harness root under `home`. Read-only; symlinks are recorded, never followed."""
    if profile not in catalog.PROFILE_CATEGORIES:
        raise ValueError(f"unknown profile {profile!r}; choose one of {catalog.PROFILE_ORDER}")
    home = Path(home).resolve()
    cats = catalog.PROFILE_CATEGORIES[profile]
    res = ScanResult(profile)
    seen = set()
    added = set()
    rows = catalog.index()
    root_set = {r[0] for r in rows}

    def excluded(path, hid, category, size, reason):
        res.excluded.append({"path": path, "harness": hid, "category": category, "size": size, "reason": reason})

    def add_entry(abs_path: str, rel: str, hid_hint: str | None = None, bypass_profile: bool = False):
        if rel in added:
            return
        try:
            st = os.lstat(abs_path)
        except OSError as exc:
            res.warnings.append({"code": "STAT_FAILED", "path": rel, "error": str(exc)})
            return
        added.add(rel)
        is_link = stat.S_ISLNK(st.st_mode)
        if not is_link and not stat.S_ISREG(st.st_mode):
            excluded(rel, hid_hint or "extra", "socket", st.st_size, SPECIAL_REASON)
            return
        hid, category, _ = catalog.classify_rel(rel, is_dir=False, size=st.st_size)
        if hid_hint:
            hid = hid_hint
        if category in catalog.NEVER_CATEGORIES:
            excluded(rel, hid, category, st.st_size, "never exported (recreated automatically)")
            return
        if catalog.user_excludes_match(rel, extra_excludes):
            excluded(rel, hid, category, st.st_size, "excluded by --exclude")
            return
        if category not in cats:
            if not bypass_profile:
                excluded(rel, hid, category, st.st_size, f"not in profile '{profile}'")
                return
            category = EXTRA_FALLBACK_CATEGORY
        res.items.append(Item(
            path=rel, harness=hid, category=category, kind="link" if is_link else "file",
            size=st.st_size, mode=stat.S_IMODE(st.st_mode), mtime=int(st.st_mtime),
            link_target=os.readlink(abs_path) if is_link else None, source=abs_path,
        ))

    def walk_dir(abs_root: str, root_rel: str, hid: str, bypass_profile: bool = False):
        for dp, dns, fns in os.walk(abs_root, followlinks=False):
            rel_dp = _rel(dp, abs_root)
            rel = root_rel if rel_dp == "." else root_rel + "/" + rel_dp
            strict = _restrictive_mode(dp)
            if strict is not None:
                res.dir_modes[rel] = strict
            had_children = bool(dns) or bool(fns)
            for d in list(dns):
                rel_d = rel + "/" + d
                abs_d = os.path.join(dp, d)
                if rel_d in root_set and rel_d != root_rel:
                    dns.remove(d)                      # another harness root: its own walk covers it
                    continue
                if os.path.islink(abs_d):
                    dns.remove(d)
                    add_entry(abs_d, rel_d, hid, bypass_profile)
                    continue
                hid_d, cat_d, hered = catalog.classify_rel(rel_d, is_dir=True)
                if not bypass_profile and cat_d not in cats and hered \
                        and not catalog.user_excludes_match(rel_d, extra_excludes):
                    dns.remove(d)                      # whole subtree is out of profile: one summary line
                    excluded(rel_d, hid_d, cat_d, dir_size(abs_d), f"not in profile '{profile}'")
            if not had_children and rel != root_rel:
                hid_e, cat_e, _ = catalog.classify_rel(rel, is_dir=True)
                if bypass_profile and cat_e not in cats:
                    cat_e = EXTRA_FALLBACK_CATEGORY
                if cat_e in cats and not catalog.user_excludes_match(rel, extra_excludes):
                    res.empty_dirs.append(rel)
            for f in fns:
                rel_f = rel + "/" + f
                if rel_f in root_set and rel_f != root_rel:
                    continue                          # a root file owned by another harness
                add_entry(os.path.join(dp, f), rel_f, hid, bypass_profile)

    if only:
        rows = [r for r in rows if r[1].id in only]
    for root_path, h, _root in rows:
        abs_root = resolve_root(root_path, home, ollama_models)
        if abs_root is None or not os.path.lexists(abs_root):
            continue
        seen.add(h.id)
        if os.path.islink(abs_root) or not os.path.isdir(abs_root):
            add_entry(abs_root, root_path, h.id)
        else:
            walk_dir(abs_root, root_path, h.id)

    for inc in extra_includes:
        inc = str(inc).rstrip("/") or "/"
        abs_inc = inc if os.path.isabs(inc) else str(home / inc)
        if not os.path.lexists(abs_inc):
            res.warnings.append({"code": "EXTRA_INCLUDE_MISSING", "path": inc})
            continue
        rel = _rel(abs_inc, str(home)) if (abs_inc == str(home) or abs_inc.startswith(str(home) + "/")) \
            else catalog.EXTERNAL_PREFIX + "/" + abs_inc.lstrip("/")
        seen.add("extra")
        if os.path.islink(abs_inc) or not os.path.isdir(abs_inc):
            add_entry(abs_inc, rel, "extra", bypass_profile=True)
        else:
            walk_dir(abs_inc, rel, "extra", bypass_profile=True)

    # Symlink targets that will dangle after a restore
    exported = {i.path for i in res.items}
    parents: set = set()
    for p in exported | set(res.empty_dirs):
        parts = p.split("/")
        for n in range(1, len(parts)):
            parents.add("/".join(parts[:n]))
    for item in res.items:
        if item.kind != "link":
            continue
        target = item.link_target or ""
        if os.path.isabs(target):
            resolved = os.path.normpath(target)
            rel_t = _rel(resolved, str(home)) if (resolved == str(home) or resolved.startswith(str(home) + "/")) else None
        else:
            resolved = os.path.normpath(os.path.join(os.path.dirname(item.source), target))
            rel_t = _rel(resolved, str(home))
        if rel_t is None or rel_t.startswith(".."):
            res.warnings.append({"code": "LINK_OUTSIDE_EXPORT", "path": item.path, "target": target,
                                 "detail": "points outside $HOME; it will dangle on the new machine unless the target exists there"})
        elif rel_t not in exported and rel_t not in parents:
            res.warnings.append({"code": "LINK_TARGET_NOT_EXPORTED", "path": item.path, "target": target,
                                 "detail": f"target {rel_t} is not part of this export"})

    # Git repositories left out of the export: nothing of theirs is lost if the commit is known
    res.git_repos = git_repos(str(home), res.excluded)

    res.items.sort(key=lambda i: i.path)
    res.excluded.sort(key=lambda e: e["path"])
    res.empty_dirs.sort()
    order = [h.id for h in catalog.harnesses()] + ["extra"]
    res.present = [hid for hid in order if hid in seen]
    return res
