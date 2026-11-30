"""Compare inventories without writing anything.

Two uses, one model:

- archive against archive: what changed between two backups;
- archive against the live HOME: did the migration actually land?

Only the inventory held by the archive is compared. A file present on this machine
but absent from the archive is not reported: the archive is the reference, and
scanning a whole HOME just to list local extras would cost more than it proves.
Live SQLite databases are reported as "not compared": the archive holds a
consistent snapshot, so hashing the file while an agent writes it would always
differ and would teach the user to ignore the result.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field

from . import content, restore


@dataclass
class Change:
    path: str
    harness: str = ""
    kind: str = ""
    size: int = 0
    sha256: str | None = None
    reason: str = ""            # type | lien | taille | contenu | droits

    def as_dict(self) -> dict:
        return {"path": self.path, "harness": self.harness, "kind": self.kind,
                "size": self.size, "reason": self.reason}


@dataclass
class Comparison:
    mode: str                   # "archives" | "home"
    left: str
    right: str
    added: list = field(default_factory=list)       # only in right
    removed: list = field(default_factory=list)     # only in left
    modified: list = field(default_factory=list)
    identical: int = 0
    skipped: list = field(default_factory=list)

    @property
    def changes(self) -> int:
        return len(self.added) + len(self.removed) + len(self.modified)

    def by_harness(self) -> dict:
        out: dict = {}
        for bucket, kind in ((self.added, "added"), (self.removed, "removed"), (self.modified, "modified")):
            for change in bucket:
                row = out.setdefault(change.harness or "?", {"added": 0, "removed": 0, "modified": 0})
                row[kind] += 1
        return dict(sorted(out.items()))

    def as_dict(self) -> dict:
        return {
            "mode": self.mode, "left": self.left, "right": self.right,
            "identical": self.identical, "changes": self.changes, "by_harness": self.by_harness(),
            "added": [c.as_dict() for c in self.added],
            "removed": [c.as_dict() for c in self.removed],
            "modified": [c.as_dict() for c in self.modified],
            "skipped": self.skipped,
        }


def _change(item: dict, reason: str = "") -> Change:
    return Change(path=item.get("path", ""), harness=item.get("harness", ""),
                  kind=item.get("kind", ""), size=int(item.get("size") or 0),
                  sha256=item.get("sha256"), reason=reason)


def _file_reason(left: dict, right: dict) -> str:
    """Why two manifest lines for the same path differ ('' when they do not)."""
    if left.get("kind") != right.get("kind"):
        return "type"
    if left.get("kind") == "link":
        return "lien" if left.get("link_target") != right.get("link_target") else ""
    if int(left.get("size") or 0) != int(right.get("size") or 0):
        return "taille"
    if left.get("sha256") and right.get("sha256") and left["sha256"] != right["sha256"]:
        return "contenu"
    if int(left.get("mode") or 0) != int(right.get("mode") or 0):
        return "droits"
    return ""


def compare_manifests(left, right, left_label: str, right_label: str) -> Comparison:
    """Compare two archives by their manifests. Never reads member content."""
    cmp = Comparison(mode="archives", left=left_label, right=right_label)
    a, b = left.by_path(), right.by_path()
    for path in sorted(set(a) | set(b)):
        if path not in b:
            cmp.removed.append(_change(a[path]))
        elif path not in a:
            cmp.added.append(_change(b[path]))
        else:
            reason = _file_reason(a[path], b[path])
            if reason:
                cmp.modified.append(_change(b[path], reason))
            else:
                cmp.identical += 1
    return cmp


def _mode(path: str) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def compare_to_home(manifest, home, label: str, *, ollama_models=None) -> Comparison:
    """Compare every archive entry to the same path under `home` (read-only)."""
    cmp = Comparison(mode="home", left=getattr(manifest, "created", "archive"), right=label)
    for item in manifest.items:
        path = item.get("path", "")
        target, reason = restore.target_of(path, home, ollama_models=ollama_models, allow_external=True)
        if not target:
            cmp.skipped.append({"path": path, "reason": reason or "chemin non résolu"})
            continue
        try:
            if not os.path.lexists(target):
                cmp.removed.append(_change(item))
                continue
            if item.get("kind") == "link":
                if not os.path.islink(target):
                    cmp.modified.append(_change(item, "type"))
                elif os.readlink(target) != item.get("link_target"):
                    cmp.modified.append(_change(item, "lien"))
                else:
                    cmp.identical += 1
                continue
            if os.path.islink(target) or not os.path.isfile(target):
                cmp.modified.append(_change(item, "type"))
                continue
            if content.is_sqlite(target):
                cmp.skipped.append({"path": path, "reason": "base SQLite vivante : contenu non comparé"})
                continue
            if os.stat(target).st_size != int(item.get("size") or 0):
                cmp.modified.append(_change(item, "taille"))
                continue
            digest, _ = content.sha256_file(target)
            if item.get("sha256") and digest != item["sha256"]:
                cmp.modified.append(_change(item, "contenu"))
            elif int(item.get("mode") or 0) != _mode(target):
                cmp.modified.append(_change(item, "droits"))
            else:
                cmp.identical += 1
        except OSError as exc:
            cmp.skipped.append({"path": path, "reason": f"illisible : {exc.strerror or exc}"})
    return cmp

