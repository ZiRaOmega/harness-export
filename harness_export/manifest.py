"""The archive manifest: one JSON member, one line per file, verifiable before any restore."""
from __future__ import annotations

import getpass
import time
from dataclasses import dataclass, field

from . import __version__

FORMAT_VERSION = 1
MANIFEST_NAME = "manifest.json"
DATA_PREFIX = "data/"
TOOL_VERSION = __version__


@dataclass
class Manifest:
    format_version: int
    tool_version: str
    created: str                       # ISO-8601 UTC
    profile: str
    encrypted: bool
    source_home: str                   # absolute HOME on the source machine (links are remapped from it)
    source_user: str
    items: list = field(default_factory=list)        # see archive._write_item(): path, harness, category,
    empty_dirs: list = field(default_factory=list)   # kind, size, mode, mtime, sha256, link_target, sqlite, ...
    excluded: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)
    git_repos: list = field(default_factory=list)     # git checkouts left out: {path, harness, head, branch, dirty, remote}
    dir_modes: dict = field(default_factory=dict)     # directory -> permission bits (restrictive dirs only; absent in older archives)

    def by_path(self) -> dict:
        return {i["path"]: i for i in self.items}

    def total_bytes(self) -> int:
        return sum(i["size"] for i in self.items if i["kind"] == "file")

    def to_json(self) -> str:
        import json
        # `digest` (SHA-256 of the manifest member, set when read from an archive) never goes in:
        # a manifest cannot contain its own hash.
        return json.dumps({k: v for k, v in self.__dict__.items() if k != "digest"},
                          ensure_ascii=False, sort_keys=True, indent=1)

    @classmethod
    def from_json(cls, text: str) -> "Manifest":
        import json
        try:
            raw = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"manifeste illisible : {exc}") from None
        if not isinstance(raw, dict) or "format_version" not in raw:
            raise ValueError("manifeste illisible : format inconnu")
        if raw["format_version"] > FORMAT_VERSION:
            raise ValueError(
                f"archive créée par une version plus récente (format {raw['format_version']} > {FORMAT_VERSION}) : "
                "mettez à jour harness-export")
        if raw["format_version"] < FORMAT_VERSION:
            raise ValueError(f"format de manifeste {raw['format_version']} non supporté")
        required = ("tool_version", "created", "profile", "encrypted", "source_home", "source_user")
        missing = [key for key in required if key not in raw]
        if missing:
            raise ValueError("manifeste illisible : champ(s) manquant(s) " + ", ".join(missing))
        if not isinstance(raw["encrypted"], bool):
            raise ValueError("manifeste illisible : encrypted doit être un booléen")
        for key in ("items", "empty_dirs", "excluded", "warnings", "git_repos"):
            if key in raw and not isinstance(raw[key], list):
                raise ValueError(f"manifeste illisible : {key} doit être une liste")
        if "counts" in raw and not isinstance(raw["counts"], dict):
            raise ValueError("manifeste illisible : counts doit être un objet")
        if "dir_modes" in raw and not isinstance(raw["dir_modes"], dict):
            raise ValueError("manifeste illisible : dir_modes doit être un objet")
        allowed = set(cls.__dataclass_fields__)
        try:
            return cls(**{k: v for k, v in raw.items() if k in allowed})
        except TypeError as exc:                      # a corrupted archive must never crash the CLI
            raise ValueError(f"manifeste illisible : {exc}") from None


def new_manifest(scan, source_home: str, encrypted: bool) -> Manifest:
    return Manifest(
        format_version=FORMAT_VERSION,
        tool_version=TOOL_VERSION,
        created=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        profile=scan.profile,
        encrypted=encrypted,
        source_home=str(source_home),
        source_user=getpass.getuser(),
        excluded=list(scan.excluded),
        warnings=list(scan.warnings),
        empty_dirs=list(scan.empty_dirs),
        git_repos=list(getattr(scan, "git_repos", [])),
        dir_modes=dict(getattr(scan, "dir_modes", {})),
    )
