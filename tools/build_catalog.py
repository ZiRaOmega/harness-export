#!/usr/bin/env python3
"""Regenerate harness_export/catalog_data.py.

Sources (both public, both read-only):
  * clients.dev machine-readable catalog  (https://clients.dev/api/catalog.json)
  * agent-manual "Configuration File Locations" (global paths for tools clients.dev does not
    cover, e.g. oh-my-pi, Aider, Amazon Q CLI, Muse Code, Paseo, ...)

Usage:
    python3 tools/build_catalog.py                 # fetch clients.dev, write the module
    python3 tools/build_catalog.py --cached FILE   # reuse a previously downloaded JSON

The generated module is committed so the tool itself is stdlib-only and works offline.
"""
from __future__ import annotations

import datetime as _dt
import json
import pathlib
import pprint
import sys
import urllib.request

CLIENTS_DEV = "https://clients.dev/api/catalog.json"
AGENT_MANUAL = "https://github.com/Ar9av/agent-manual/blob/main/_shared/config-file-locations.md"
OUT = pathlib.Path(__file__).resolve().parents[1] / "harness_export" / "catalog_data.py"

# Harnesses whose roots must be claimed before the alphabetical order (so a compat root such as
# opencode -> ~/.claude or antigravity -> ~/.gemini does not steal the owner's directory).
PRIORITY = ["hermes-agent", "claude-code", "codex", "opencode", "cursor", "openclaw", "gemini-cli"]

# Extra global roots documented by agent-manual (verified 2026-06-26 / 2026-07-23 there).
EXTRA_ROOTS = {
    "antigravity-cli": [".gemini/antigravity-cli"],
    "kimi-code-cli": [".kimi-code"],
    "cline": [".cline"],
    "github-copilot-cli": [".copilot"],
}

EXTRA_CLIENTS = [
    {"id": "oh-my-pi", "name": "Oh My Pi (omp)", "roots": [".omp/agent"],
     "surfaces": {"settings": ["~/.omp/agent/config.yml"], "models": ["~/.omp/agent/models.yml"]},
     "docs": AGENT_MANUAL},
    {"id": "aider", "name": "Aider", "roots": [".aider.conf.yml", ".aider"],
     "surfaces": {"settings": ["~/.aider.conf.yml"]}, "docs": "https://aider.chat/docs/config.html"},
    {"id": "amazon-q-cli", "name": "Amazon Q Developer CLI", "roots": [".aws/amazonq"],
     "surfaces": {"settings": ["~/.aws/amazonq/cli-agents/"], "mcp": ["~/.aws/amazonq/mcp.json"]},
     "docs": "https://docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/command-line-installing.html"},
    {"id": "muse-code", "name": "Muse Code", "roots": [".config/muse"],
     "surfaces": {"settings": ["~/.config/muse/settings.json"], "skills": ["~/.config/muse/skills/"],
                  "hooks": ["settings.json -> hooks"]}, "docs": AGENT_MANUAL},
    {"id": "paseo", "name": "Paseo", "roots": [".paseo"],
     "surfaces": {"settings": ["~/.paseo/config.json"]}, "docs": AGENT_MANUAL},
    {"id": "jcode", "name": "jcode", "roots": [".jcode"],
     "surfaces": {"settings": ["~/.jcode/config.toml"], "mcp": ["~/.jcode/mcp.json"]}, "docs": AGENT_MANUAL},
    {"id": "codewhale", "name": "Codewhale", "roots": [".codewhale"],
     "surfaces": {"settings": ["~/.codewhale/config.toml"], "credentials": ["~/.codewhale/secrets/secrets.json"]},
     "docs": AGENT_MANUAL},
    {"id": "tau", "name": "Tau", "roots": [".tau"],
     "surfaces": {"models": ["~/.tau/catalog.toml"]}, "docs": AGENT_MANUAL},
    {"id": "mimo-code", "name": "MiMo Code", "roots": [".config/mimocode"],
     "surfaces": {"skills": ["~/.config/mimocode/skills/"]}, "docs": AGENT_MANUAL},
]

FILE_NAMES_WITHOUT_EXT = {".env"}
# XDG-style directories shared by every tool on the machine: never a harness root by themselves.
GENERIC_ROOTS = {".", ".config", ".local", ".local/share", ".local/state", ".cache"}
# Directories shared by many unrelated tools: a root is never promoted above them.
SHARED_TOP_DIRS = {".config", ".local", ".cache", ".aws", ".ssh", ".gnupg", ".docker", ".kube", ".npm", ".vscode"}


def _is_file_part(part: str) -> bool:
    return part in FILE_NAMES_WITHOUT_EXT or any(ch in part for ch in "<[*") or "." in part[1:]


def _root_of(path: str) -> tuple[str | None, bool]:
    """(root relative to $HOME or None, the path designates a single file)."""
    if not path.startswith("~/"):
        return None, False
    parts = [p for p in path[2:].split("/") if p]
    root, is_file = [], False
    for part in parts:
        if _is_file_part(part):
            is_file = True
            break
        root.append(part)
    if not root:
        return (parts[0] if is_file else None), is_file          # e.g. ~/.aider.conf.yml: the file is the root
    r = "/".join(root)
    if r in GENERIC_ROOTS:
        # e.g. ~/.config/AGENTS.md: claim the file only, never the whole generic directory
        return ("/".join(parts[:len(root) + 1]) if is_file else None), is_file
    return r, is_file


def _promote(root: str) -> str:
    """The config directory is the unit of export: ~/.foo/skills -> ~/.foo, ~/.config/foo/x -> ~/.config/foo."""
    parts = root.split("/")
    if len(parts) == 1:
        return root
    if parts[0] == ".local" and len(parts) >= 3:
        return "/".join(parts[:3])
    if parts[0] in SHARED_TOP_DIRS:
        return "/".join(parts[:2])
    return parts[0]


# Shared skill directories used by many harnesses: exported once, by the "shared-skills" harness.
SHARED_SKILL_ROOTS = {".agents", ".config/agents"}


def load_catalog(cached: str | None) -> dict:
    if cached:
        return json.loads(pathlib.Path(cached).read_text())
    req = urllib.request.Request(CLIENTS_DEV, headers={"User-Agent": "harness-export-catalog-builder"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode())


def build(data: dict) -> list[dict]:
    clients = list(data["clients"]) + EXTRA_CLIENTS
    by_id = {c["id"]: c for c in clients}
    for hid, roots in EXTRA_ROOTS.items():
        if hid in by_id:
            by_id[hid].setdefault("_extra_roots", []).extend(roots)
    order = PRIORITY + sorted(c["id"] for c in clients if c["id"] not in PRIORITY and not str(c["id"]).startswith("_"))
    claimed: dict[str, str] = {}
    out = []
    for hid in order:
        c = by_id[hid]
        surfaces: dict[str, dict[str, list[str]]] = {}
        explicit = [r for r in (c.get("roots") or []) if r not in SHARED_SKILL_ROOTS]
        roots = []
        file_roots: set = set()
        covered: set = set()
        for sname, s in (c.get("surfaces") or {}).items():
            if isinstance(s, list):
                paths = list(s)
            else:
                paths = s.get("global") or s.get("paths") or [f["path"] for f in s.get("files", [])]
            for path in paths:
                bucket = "global" if path.startswith("~/") else "project"
                surfaces.setdefault(sname, {"global": [], "project": []})[bucket].append(path)
                if bucket == "global" and not explicit:
                    base, is_file = _root_of(path)
                    if not base:
                        continue
                    r = _promote(base)
                    if r in SHARED_SKILL_ROOTS:
                        covered.add("shared-skills")
                        continue
                    if not r.startswith("."):
                        # a non dot-directory (e.g. ~/Documents/.clinerules) is a project location,
                        # never a global config root
                        continue
                    if r in claimed:
                        covered.add(claimed[r])
                        continue
                    if r not in roots:
                        roots.append(r)
                        if is_file and r == base:
                            file_roots.add(r)
        if explicit:
            # hand-written entry (EXTRA_CLIENTS): its roots are authoritative
            for r in explicit:
                parts = r.split("/")
                if r in claimed:
                    covered.add(claimed[r])
                    continue
                roots.append(r)
                if _is_file_part(parts[-1]):
                    file_roots.add(r)
        for r in c.get("_extra_roots", []):
            if r in claimed:
                covered.add(claimed[r])
            elif r not in roots:
                roots.append(r)
        for r in roots:
            claimed[r] = hid
        docs = ""
        for s in (c.get("surfaces") or {}).values():
            if isinstance(s, dict) and s.get("docs"):
                docs = s["docs"]
                break
        out.append({
            "id": hid,
            "name": c["name"],
            "roots": roots,
            "file_roots": sorted(file_roots),
            # every root it uses belongs to another harness (e.g. antigravity inside ~/.gemini)
            "covered_by": sorted(covered - {hid}) if not roots else [],
            "surfaces": {k: v for k, v in sorted(surfaces.items())},
            "docs": docs or f"https://clients.dev/clients/{hid}",
        })
    return out


def main(argv: list[str]) -> int:
    cached = None
    if len(argv) == 3 and argv[1] == "--cached":
        cached = argv[2]
    data = load_catalog(cached)
    clients = build(data)
    header = f'''"""GENERATED FILE - do not edit by hand, run: python3 tools/build_catalog.py

Harness catalog: every AI coding agent / harness known from public references, with its
configuration roots (relative to $HOME) and the config paths of each surface
(settings, skills, rules, hooks, commands, mcp).  Used by harness_export.catalog.

Sources
  [1] clients.dev catalog.json  dataVersion={data.get("dataVersion")}  generatedAt={data.get("generatedAt")}
      {CLIENTS_DEV}
  [2] agent-manual - Configuration File Locations
      {AGENT_MANUAL}

Built {_dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}.
"""

SOURCE = {{"clients_dev": {CLIENTS_DEV!r}, "clients_dev_data_version": {data.get("dataVersion")!r},
           "agent_manual": {AGENT_MANUAL!r}, "built": {_dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")!r}}}

'''
    body = "CLIENTS = " + pprint.pformat(clients, width=118, sort_dicts=True) + "\n"
    OUT.write_text(header + body)
    with_roots = sum(1 for c in clients if c["roots"])
    print(f"wrote {OUT} ({len(clients)} harnesses, {with_roots} with a global config root)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
