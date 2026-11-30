"""Harness catalog: what each AI harness stores, where, and how it is classified.

Classification order for a path (relative to $HOME):
  1. never-export      lock / pid / socket files and SQLite sidecars (-wal, -shm, -journal)
  2. harness rules     per-root glob rules (first match wins) for the harnesses we know in detail
  3. generic rules     directory-segment and file-name conventions shared by most agents
  4. root default      usually "data"

Profile levels are nested: core < full < everything.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from functools import lru_cache

from .catalog_data import CLIENTS, SOURCE
from . import usercatalog

CATEGORIES = (
    "config", "skills", "hooks", "rules", "commands", "agents", "plugins", "memories", "mcp",
    "credentials", "models", "identity", "system", "sessions", "state", "cron", "snapshot", "data",
    "cache", "runtime", "logs", "archive", "workspace",
)
NEVER_CATEGORIES = frozenset({"lock", "socket", "sqlite-sidecar", "transient"})
# Scheduler / gateway runtime state found on a real machine: restoring it makes the new machine
# replay the old one's ticks and catch-up runs. It is recreated by the agent on its first start.
TRANSIENT_FILES = frozenset({"ticker_heartbeat", "catch_up_occurrences"})
PROFILE_CATEGORIES = {
    "core": frozenset({
        "config", "skills", "hooks", "rules", "commands", "agents", "plugins", "memories", "mcp",
        "credentials", "models", "identity", "system",
    }),
}
PROFILE_CATEGORIES["full"] = PROFILE_CATEGORIES["core"] | {"sessions", "state", "cron", "snapshot", "data"}
PROFILE_CATEGORIES["everything"] = PROFILE_CATEGORIES["full"] | {"cache", "runtime", "logs", "archive", "workspace"}
PROFILE_ORDER = ("core", "full", "everything")

CATEGORY_LABELS = {
    "config": "settings", "skills": "skills", "hooks": "hooks", "rules": "rules / instructions",
    "commands": "commands / prompts", "agents": "sub-agents", "plugins": "plugins / extensions",
    "memories": "memory", "mcp": "MCP servers", "credentials": "credentials / tokens",
    "models": "model configuration", "identity": "device / installation identity", "system": "shell, scripts, services",
    "sessions": "sessions / history", "state": "state databases", "cron": "scheduled jobs",
    "snapshot": "file snapshots / checkpoints", "data": "other data", "cache": "caches (rebuildable)",
    "runtime": "runtimes, binaries, venvs (reinstallable)", "logs": "logs", "archive": "old backups of state",
    "workspace": "agent workspaces (your projects)", "lock": "lock files", "socket": "sockets",
    "sqlite-sidecar": "SQLite WAL/SHM (folded into the snapshot)",
}
# A category is "hereditary" when everything below a directory of that category has it too:
# the scanner then records the directory as a single excluded entry instead of walking it.
HEREDITARY = frozenset({"cache", "runtime", "logs", "archive", "workspace", "snapshot", "sessions"})

MIB = 1024 * 1024
EXTERNAL_PREFIX = "__external__"
# Ollama manifests are stored outside $HOME (often root-owned). They are archived under a symbolic
# location; the restore maps it to the Ollama models directory detected on the target machine.
OLLAMA_ARCHIVE_ROOT = EXTERNAL_PREFIX + "/ollama/models"
OLLAMA_MANIFESTS_ARCHIVE = OLLAMA_ARCHIVE_ROOT + "/manifests"
OLLAMA_MODELS_DEFAULT = "/usr/share/ollama/.ollama/models"


@dataclass(frozen=True)
class Root:
    path: str                                   # relative to $HOME (posix); may be a file
    default: str = "data"                       # category of the root itself / final fallback
    rules: tuple = ()                           # (glob-on-sub-path, category[, max_bytes]) first match wins
    strip: str | None = None                    # e.g. "profiles": rules apply below profiles/<name>/


@dataclass(frozen=True)
class Harness:
    id: str
    name: str
    roots: tuple
    surfaces: dict                              # surface -> {"global": [...], "project": [...]}
    doc_url: str | None                # None: local tool with no public documentation (never a bare site root)
    summary: str = ""
    custom: bool = False                        # local / user-specific harness, not from clients.dev

    def all_paths(self) -> list:
        return sorted({p for s in self.surfaces.values() for p in s.get("global", [])})


# ---- detailed rules for the harnesses we know inside-out (verified on a real install) ------
_HERMES = (
    ("**/.curator_backups/**", "archive"),    ("config.yaml*", "config"), ("*.md", "rules"), ("ecc-install-state.json", "config"),
    ("channel_directory.json", "state"), (".env", "credentials"), ("auth.json*", "credentials"),
    ("models_dev_cache*", "cache"), ("ollama_cloud_models_cache*", "cache"),
    ("context_length_cache.yaml*", "cache"), (".skills_prompt_snapshot.json", "cache"),
    ("skills/**", "skills"), ("plugins/**", "plugins"), ("hooks/**", "hooks"), ("agent-hooks/**", "hooks"),
    ("scripts/**", "hooks"), ("memories/**", "memories"), ("mcp-configs/**", "mcp"), ("rules/**", "rules"),
    ("commands/**", "commands"), ("agents/**", "agents"), ("secrets/**", "credentials"), ("vault/**", "credentials"),
    ("saga_keys/**", "credentials"), ("pairing/**", "identity"), ("whatsapp/**", "identity"),
    ("sessions/**", "sessions"), ("sessions.db", "state"), ("*.db", "state"), ("gateway/**", "state"),
    ("runtime/**", "state"), (".restart_last_processed.json", "state"), (".hermes_history", "sessions"),
    ("images/**", "data"), ("cron/output/**", "logs"), ("cron/**", "cron"), ("checkpoints/**", "snapshot"), ("backups/**", "archive"),
    (".curator_backups/**", "archive"),
    ("state-snapshots/**", "archive"), ("source-checks/**", "cache"), ("logs/**", "logs"), ("*.log", "logs"),
    ("cache/**", "cache"), ("audio_cache/**", "cache"), ("image_cache/**", "cache"), ("migration/**", "cache"),
    ("hermes-agent/**", "runtime"), ("tools/**", "runtime"), ("lsp/**", "runtime"), ("bin/**", "runtime"),
    ("environments/**", "runtime"), ("sandboxes/**", "runtime"),
)
_CLAUDE = (
    ("settings.json*", "config"), ("CLAUDE.md", "rules"), ("RTK.md", "rules"), ("*.md", "rules"),
    ("policy-limits*", "config"), ("remote-settings*", "config"), (".last-update-result.json", "config"),
    (".credentials.json", "credentials"), ("mcp-needs-auth-cache.json", "cache"), ("stats-cache.json", "cache"),
    ("hooks/**", "hooks"), ("skills/**", "skills"), ("commands/**", "commands"), ("rules/**", "rules"),
    ("agents/**", "agents"), ("ecc/**", "skills"), ("plugins/**", "plugins"), ("projects/**", "sessions"),
    ("sessions/**", "sessions"), ("session-data/**", "sessions"), ("session-env/**", "sessions"),
    ("history.jsonl", "sessions"), ("shell-snapshots/**", "sessions"), ("file-history/**", "snapshot"),
    ("backups/**", "archive"), ("cache/**", "cache"), ("debug/**", "cache"), ("paste-cache/**", "cache"),
    ("uploads/**", "cache"), ("feedback/**", "cache"), ("ide/**", "cache"), ("jobs/**", "cache"),
    ("daemon/**", "cache"), ("metrics/**", "cache"), ("statsig/**", "cache"), ("telemetry/**", "logs"),
    ("todo/**", "data"), ("tasks/**", "data"), ("plans/**", "data"), ("*.log", "logs"),
)
_CODEX = (
    ("config.toml*", "config"), ("hooks.json*", "hooks"), ("AGENTS.md*", "rules"), ("RTK.md", "rules"),
    ("requirements.toml", "config"), ("auth.json*", "credentials"), (".credentials.json", "credentials"),
    ("installation_id", "identity"), ("version.json", "config"), ("models_cache.json", "cache"),
    ("skills/**", "skills"), ("memories/**", "memories"), ("memories_*.sqlite", "memories"),
    ("prompts/**", "commands"), ("rules/**", "rules"), ("hooks/**", "hooks"), ("plugins/**", "plugins"),
    ("sessions/**", "sessions"), ("history.jsonl", "sessions"), ("session_index.jsonl", "sessions"),
    ("thread_history_*.sqlite", "state"), ("state_*.sqlite", "state"), ("queue_*.sqlite", "state"),
    ("goals_*.sqlite", "state"), ("logs_*.sqlite", "logs"), ("log/**", "logs"), ("packages/**", "runtime"),
    ("cache/**", "cache"), ("shell_snapshots/**", "cache"), ("tmp/**", "cache"), (".tmp/**", "cache"),
    ("thread-writer-locks/**", "cache"), ("mcp-oauth-locks/**", "cache"),
    ("tui-thread-reference-capabilities/**", "cache"), ("app-server-daemon/**", "cache"),
    ("app-server-control/**", "cache"),
)
_OPENCODE_CFG = (
    ("opencode.json*", "config"), ("*.jsonc", "config"), ("package.json", "config"),
    ("package-lock.json", "config"), ("tsconfig.json", "config"), ("*.md", "rules"), ("index.ts", "config"),
    ("ecc-install-state.json", "config"), (".git/**", "config"), ("skills/**", "skills"),
    ("instructions/**", "rules"), ("rules/**", "rules"), ("plugins/**", "plugins"), ("tools/**", "plugins"),
    ("hooks/**", "hooks"), ("scripts/**", "hooks"), ("commands/**", "commands"), ("prompts/**", "commands"),
    ("mcp-configs/**", "mcp"), ("node_modules/**", "runtime"), ("dist/**", "runtime"),
)
_OPENCODE_DATA = (
    ("auth.json", "credentials"), ("account.json", "credentials"), ("*.db", "state"), ("storage/**", "sessions"),
    ("snapshot/**", "snapshot"), ("log/**", "logs"), ("tool-output/**", "cache"), ("repos/**", "cache"),
)
_CURSOR = (
    ("mcp.json", "mcp"), ("hooks.json", "hooks"), ("ide_state.json", "config"), ("settings.json*", "config"),
    ("permissions.json*", "config"), ("*.md", "rules"), ("rules/**", "rules"), ("skills/**", "skills"),
    ("skills-cursor/**", "skills"), ("plugins/**", "plugins"), ("commands/**", "commands"), ("agents/**", "agents"),
    ("projects/**", "state"), ("*.db", "state"), ("*.json", "state"),
)
_OPENCLAW = (
    ("openclaw.json*", "config"), ("*.md", "rules"), ("agents/**", "agents"), ("memory/**", "memories"),
    ("cron/**", "cron"), ("skills/**", "skills"), ("extensions/**", "plugins"), ("hooks/**", "hooks"),
    ("scripts/**", "hooks"), ("identity/**", "credentials"), ("devices/**", "credentials"),
    ("credentials/**", "credentials"), ("workspace/**", "workspace"), ("completions/**", "cache"),
    ("worktrees/**", "workspace"),        # git worktrees of the user's projects (GiB of data, not config)
    ("cron/output/**", "logs"), ("cron/outputs/**", "logs"),
    ("logs/**", "logs"), ("*.log", "logs"), ("browser/**", "cache"), ("media/**", "data"),
    ("sandbox/**", "runtime"), ("*.db", "state"), ("*.json", "state"),
)
# id -> {root path: (default, rules, strip)}
DETAILED: dict = {
    "hermes-agent": {".hermes": ("data", _HERMES, "profiles")},
    "claude-code": {".claude": ("config", _CLAUDE, None), ".claude.json": ("config", (), None)},
    "codex": {".codex": ("data", _CODEX, None)},
    "opencode": {
        ".config/opencode": ("config", _OPENCODE_CFG, None),
        ".local/share/opencode": ("data", _OPENCODE_DATA, None),
        ".opencode": ("runtime", (("bin/**", "runtime"),), None),
    },
    "cursor": {".cursor": ("config", _CURSOR, None)},
    "openclaw": {".openclaw": ("config", _OPENCLAW, None)},
    "gemini-cli": {".gemini": ("config", (
        ("settings.json*", "config"), ("GEMINI.md", "rules"), ("*.md", "rules"), ("oauth_creds.json", "credentials"),
        ("google_accounts.json", "credentials"), ("install_id", "identity"), ("state.json", "state"),
        ("skills/**", "skills"), ("commands/**", "commands"), ("extensions/**", "plugins"), ("hooks/**", "hooks"),
        ("mcp/**", "mcp"), ("tmp/**", "cache"), ("history/**", "sessions"), ("sessions/**", "sessions"),
        ("cloudbug/**", "cache"), ("logs/**", "logs"), ("*.log", "logs"),
    ), None)},
}

# Local / user-specific harnesses that no public catalog knows about.
CUSTOM: dict = {
    "shared-skills": dict(
        name="Shared skills (~/.agents) and global instruction files",
        summary="Skills shared by Codex, Amp, Cursor, Gemini CLI, omp... plus global AGENTS.md / CLAUDE.md / GEMINI.md.",
        roots={".agents": ("skills", (("**", "skills"),), None), ".config/agents": ("skills", (("**", "skills"),), None),
               "AGENTS.md": ("rules", (), None),
               "CLAUDE.md": ("rules", (), None), "GEMINI.md": ("rules", (), None),
               ".config/AGENTS.md": ("rules", (), None)},
        surfaces={"skills": {"global": ["~/.agents/skills/<name>/SKILL.md"], "project": []},
                  "rules": {"global": ["~/AGENTS.md", "~/CLAUDE.md", "~/GEMINI.md", "~/.config/AGENTS.md"], "project": []}},
        doc_url="https://clients.dev/llms.txt"),
    "system": dict(
        name="Shell, personal scripts, user services",
        summary="Dotfiles, omp model files, ~/.local/bin scripts, systemd user units, logrotate. The customisations that live outside any harness directory.",
        roots={
            ".zshrc": ("system", (), None), ".zshenv": ("system", (), None), ".zprofile": ("system", (), None),
            ".bashrc": ("system", (), None), ".bash_profile": ("system", (), None), ".profile": ("system", (), None),
            ".gitconfig": ("system", (), None), ".npmrc": ("system", (), None), ".gitignore": ("system", (), None),
            ".curlrc": ("system", (), None), ".wgetrc": ("system", (), None), ".editorconfig": ("system", (), None),
            ".inputrc": ("system", (), None),
            "omp-models.yml": ("models", (), None), "omp-RULES.md": ("rules", (), None),
            "omp-APPEND_SYSTEM.md": ("rules", (), None),
            ".local/bin": ("system", (("**", "system", 5 * MIB), ("**", "runtime")), None),
            ".config/git": ("system", (), None), ".config/systemd/user": ("system", (), None),
            ".config/logrotate": ("system", (), None),
        },
        surfaces={"settings": {"global": ["~/.zshrc", "~/.zshenv", "~/.bashrc", "~/.profile", "~/.gitconfig",
                                            "~/.npmrc", "~/.local/bin/", "~/.config/systemd/user/"],
                               "project": []},
                  "models": {"global": ["~/omp-models.yml"], "project": []}},
        doc_url="https://agent-manual.vercel.app/_shared/config-file-locations"),

    "claw": dict(
        name="Claw skills (~/.claw)",
        summary="Skills installed for the claw tooling.",
        roots={".claw": ("skills", (("**", "skills"),), None)},
        surfaces={"skills": {"global": ["~/.claw/skills/"], "project": []}},
        doc_url="https://clients.dev/llms.txt"),

    "ollama": dict(
        name="Ollama (model manifests)",
        summary="Ollama model manifests (the Modelfile-derived definition of every pulled model). Weights/blobs are re-pulled with `ollama pull`, never copied.",
        roots={OLLAMA_MANIFESTS_ARCHIVE: ("models", (("**", "models"),), None)},
        surfaces={"models": {"global": ["[ollama models dir]/manifests/ (outside $HOME: $OLLAMA_MODELS, ~/.ollama/models or /usr/share/ollama/.ollama/models)"],
                             "project": []}},
        doc_url="https://docs.ollama.com/cli"),
    "lm-studio": dict(
        name="LM Studio",
        summary="LM Studio CLI/app settings (models are not copied).",
        roots={".lmstudio": ("config", (("models/**", "runtime"), ("extensions/**", "plugins")), None),
               ".cache/lm-studio": ("cache", (), None)},
        surfaces={"settings": {"global": ["~/.lmstudio/"], "project": []}, "models": {"global": ["~/.cache/lm-studio/models/"], "project": []}},
        doc_url="https://lmstudio.ai/docs/cli"),
    "jan": dict(
        name="Jan",
        summary="Jan local model runner settings (models are not copied).",
        roots={".jan": ("config", (("models/**", "runtime"), ("engines/**", "runtime"), ("extensions/**", "plugins")), None)},
        surfaces={"settings": {"global": ["~/.jan/"], "project": []}},
        doc_url="https://github.com/menloresearch/jan"),
}

OLLAMA_MANIFESTS_CANONICAL = "/usr/share/ollama/.ollama/models/manifests"
OLLAMA_MODELS_DEFAULT = "/usr/share/ollama/.ollama/models"
EXTERNAL_PREFIX = "__external__"


@lru_cache(maxsize=None)
def _rx(pattern: str) -> re.Pattern:
    if pattern.endswith("/**"):
        return re.compile("^" + re.escape(pattern[:-3]) + "(?:/.*)?$")
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


GENERIC_DIRS = {
    "skills": "skills", "sessions": "sessions", "conversations": "sessions", "chats": "sessions",
    "transcripts": "sessions", "cache": "cache", "node_modules": "cache", "tmp": "cache", ".tmp": "cache",
    # runtime environments wherever they hide: found on a real machine under .hermes/installs/<id>/environments
    "environments": "runtime", ".venv": "runtime", "venv": "runtime", "site-packages": "runtime",
    "__pycache__": "runtime", "ws-browser": "runtime", ".trash": "cache",
    "temp": "cache", "completions": "cache", "logs": "logs", "log": "logs", "plugins": "plugins",
    "extensions": "plugins", "marketplaces": "plugins", "hooks": "hooks", "memories": "memories",
    "memory": "memories", "rules": "rules", "instructions": "rules", "steering": "rules",
    ".clinerules": "rules", "commands": "commands", "prompts": "commands", "workflows": "commands",
    "agents": "agents", "droids": "agents", "cron": "cron", "mcp": "mcp", "mcp-configs": "mcp",
    "snapshots": "snapshot", "snapshot": "snapshot", "checkpoints": "snapshot", "file-history": "snapshot",
    "bin": "runtime", "dist": "runtime", "vendor": "runtime", "runtimes": "runtime", "lsp": "runtime",
    "models": "runtime",
}
INSTRUCTION_FILES = {"AGENTS.md", "CLAUDE.md", "GEMINI.md", "SOUL.md", "WARP.md", "CRUSH.md", "QWEN.md", "conventions.md"}
MCP_FILE_RX = re.compile(r"mcp[-_]?config.*\.json$|^\.?mcp\.json$")


def never_category(basename: str, size: int | None = None) -> str | None:
    """Lock / pid / socket / SQLite sidecar files: never exported, always recreated."""
    if basename.endswith((".lock", ".pid")) and (size is None or size <= 64 * 1024):
        return "lock"
    if basename.endswith(".sock"):
        return "socket"
    if basename.endswith(("-wal", "-shm", "-journal")):
        return "sqlite-sidecar"
    if basename.endswith(".tmp") or basename in TRANSIENT_FILES:
        return "transient"
    return None


def generic_category(sub: str, is_dir: bool = False):
    """(category, hereditary) from shared conventions, or None."""
    parts = sub.split("/")
    base = parts[-1]
    if not is_dir:
        if (base in {"auth.json", ".credentials.json", "credentials.json", ".env"}
                or base.endswith((".env", ".token", ".password", ".pem", ".key")) or "credentials" in base.lower()):
            return "credentials", False
        if base in INSTRUCTION_FILES:
            return "rules", False
        if base in {"install_id", "installation_id", "device_id"}:
            return "identity", False
        if base == "SKILL.md":
            return "skills", False
        if base in {"models.yml", "models.yaml", "models.json"}:
            return "models", False
        if base.endswith((".db", ".sqlite", ".sqlite3")):
            return "state", False
        if base.endswith(".log"):
            return "logs", False
        if MCP_FILE_RX.search(base):
            return "mcp", False
        if base.endswith((".toml", ".jsonc")) or base in {"config.yaml", "config.yml", "config.json"} \
                or (base.startswith("settings") and base.endswith((".json", ".jsonc"))):
            return "config", False
        if base.endswith((".conf", ".conf.yml", ".conf.yaml", ".conf.json", ".conf.toml")) \
                or ("settings" in base.lower() and base.endswith((".json", ".jsonc", ".yml", ".yaml", ".toml", ".md"))):
            return "config", False
    for part in parts if is_dir else parts[:-1]:
        cat = GENERIC_DIRS.get(part)
        if cat:
            return cat, cat in HEREDITARY and part == parts[-1]
    return None


def _match_root(root: Root, sub: str, is_dir: bool, size: int | None):
    if sub == "":
        return root.default, False
    if root.strip:
        pre = root.strip + "/"
        if sub.startswith(pre):
            parts = sub[len(pre):].split("/")
            if len(parts) < 2:                 # "profiles" itself or "profiles/<name>": not a profile's content
                return None
            sub = "/".join(parts[1:])          # the same rules apply inside every profile directory
    for rule in root.rules:
        pattern, cat = rule[0], rule[1]
        maxb = rule[2] if len(rule) > 2 else None
        if _rx(pattern).match(sub) and (maxb is None or (size is not None and size <= maxb)):
            return cat, cat in HEREDITARY and (pattern.endswith("/**") or pattern == "**")
    g = generic_category(sub, is_dir)
    if g:
        return g
    return root.default, False


def _norm(p: str) -> str:
    return "/".join(part for part in p.split("/") if part)


# XDG-style directories shared by every tool on the machine: never a harness root by themselves.
GENERIC_ROOTS = frozenset({".", ".config", ".local", ".local/share", ".local/state", ".cache"})


def _builtin_ids() -> frozenset:
    """IDs reserved by the checked-in public and shared catalog."""
    return frozenset({c["id"] for c in CLIENTS} | set(CUSTOM))


def _builtin_root_owners() -> dict:
    """Every checked-in root, including roots later represented by their owning harness."""
    roots = {}
    for hid, spec in CUSTOM.items():
        for root in spec["roots"]:
            roots[_norm(root)] = hid
    for client in CLIENTS:
        hid = client["id"]
        for root in DETAILED.get(hid, {}):
            roots.setdefault(_norm(root), hid)
        for root in client["roots"]:
            root = _norm(root)
            if root not in GENERIC_ROOTS:
                roots.setdefault(root, hid)
    return roots


def _catalog_key(home=None) -> tuple:
    path = usercatalog.config_path(home=home).absolute()
    try:
        info = path.stat()
    except OSError:
        return str(path), None, None
    return str(path), info.st_mtime_ns, info.st_size


@lru_cache(maxsize=64)
def _built(config_path: str, mtime_ns: int | None, size: int | None):
    """-> (harnesses, nested roots, user-catalog errors), cached by path and file metadata."""
    raw: dict = {}            # harness id -> {root path: Root}
    detailed: dict = {}       # harness id -> roots that carry hand-written rules
    meta: dict = {}
    for hid, spec in CUSTOM.items():
        raw[hid] = {_norm(rp): Root(_norm(rp), d, r, s) for rp, (d, r, s) in spec["roots"].items()}
        detailed[hid] = set(raw[hid])
        meta[hid] = dict(name=spec["name"], surfaces=spec["surfaces"], doc_url=spec["doc_url"],
                         summary=spec["summary"], custom=True)
    for c in CLIENTS:
        hid = c["id"]
        if hid in raw:
            continue                                     # the curated definition wins over the public catalog
        roots, det = {}, set()
        for rp, (default, rules, strip) in DETAILED.get(hid, {}).items():
            roots[_norm(rp)] = Root(_norm(rp), default, rules, strip)
            det.add(_norm(rp))
        files = set(c.get("file_roots") or ())
        for rp in c["roots"]:
            rp = _norm(rp)
            if rp in roots or rp in GENERIC_ROOTS:
                continue
            roots[rp] = Root(rp, "config" if rp in files else "data", (), None)
        meta[hid] = dict(name=c["name"], surfaces=c["surfaces"], doc_url=c["docs"] or f"https://clients.dev/clients/{hid}",
                         summary="", custom=False)
        if roots:
            raw[hid] = roots
            detailed[hid] = det
    loaded = usercatalog.load(path=config_path, builtin_ids=_builtin_ids(),
                              claimed_roots=_builtin_root_owners())
    for spec in loaded["harnesses"]:
        hid = spec["id"]
        rules = tuple((pattern, category) for pattern, category in spec["rules"])
        roots = {path: Root(path, "data", rules, None) for path in spec["roots"]}
        raw[hid] = roots
        detailed[hid] = set()
        meta[hid] = dict(
            name=spec["name"], surfaces={"settings": {"global": [f"~/{r}" for r in spec["roots"]], "project": []}},
            doc_url=spec["doc_url"], summary="Harness personnalisé défini localement par l’utilisateur.", custom=True)
    # Within one harness the rule-carrying root, then the shortest, wins; a root nested inside another
    # harness's root is dropped because the owner exports the whole directory.
    kept: dict = {}                                     # root path -> owner (catalog order)
    drop: dict = {hid: set() for hid in raw}
    for hid, roots in raw.items():
        for rp in sorted(roots, key=lambda p: (p not in detailed[hid], len(p), p)):
            if rp in kept or any(rp.startswith(p + "/") for p in kept):
                drop[hid].add(rp)
            else:
                kept[rp] = hid
    for rp, owner in list(kept.items()):
        if any(rp.startswith(p + "/") for p, o in kept.items() if o != owner):
            drop[owner].add(rp)
            del kept[rp]
    out = []
    for hid, roots in raw.items():
        live = tuple(roots[rp] for rp in sorted(roots) if rp not in drop[hid])
        if not live:
            continue                                     # nothing of its own: exported by the owner below
        m = meta[hid]
        out.append(Harness(hid, m["name"], live, m["surfaces"], m["doc_url"], m["summary"], m["custom"]))
    # dropped roots -> the harness that exports them (same place on restore, so nothing is lost)
    nested: dict = {}
    by_len = sorted(kept, key=len, reverse=True)
    for hid, dropped in drop.items():
        for rp in dropped:
            owner_root = next((p for p in by_len if rp == p or rp.startswith(p + "/")), None)
            if owner_root is not None:
                nested[rp] = {"harness": hid, "owner": kept[owner_root], "owner_root": owner_root}
    return tuple(out), nested, tuple(loaded["errors"])


def harnesses(home=None) -> tuple:
    """All built-in and user-defined harnesses; `home` isolates config lookup in tests/tools."""
    return _built(*_catalog_key(home))[0]


def nested_roots(home=None) -> dict:
    """{root path: {harness, owner, owner_root}} for every root exported through another harness."""
    return _built(*_catalog_key(home))[1]


def user_catalog_errors(home=None) -> list:
    """French diagnostics for invalid user-defined catalog entries."""
    return list(_built(*_catalog_key(home))[2])


def covered_by(hid: str, home=None) -> list:
    """Harnesses whose whole config directory lives inside this harness's roots (exported with it)."""
    own = {h.id for h in harnesses(home)}
    out = {v["harness"] for v in nested_roots(home).values() if v["owner"] == hid and v["harness"] != hid}
    for c in CLIENTS:
        if c["id"] not in own and hid in (c.get("covered_by") or ()):
            out.add(c["id"])
    return sorted(out)


def get(hid: str, home=None):
    for h in harnesses(home):
        if h.id == hid:
            return h
    return None


def index(home=None) -> tuple:
    """(root path, harness, Root) sorted by longest root first."""
    rows = []
    for h in harnesses(home):
        for r in h.roots:
            rows.append((r.path, h, r))
    rows.sort(key=lambda x: (-len(x[0]), x[0]))
    return tuple(rows)


def locate(rel: str, home=None):
    """The (harness, Root, sub-path) that owns a $HOME-relative path, or None."""
    for rp, h, r in index(home):
        if rel == rp or rel.startswith(rp + "/"):
            sub = rel[len(rp) + 1:] if len(rel) > len(rp) else ""
            return h, r, sub
    return None


def classify_rel(rel: str, is_dir: bool = False, size: int | None = None, harness_id: str | None = None,
                 home=None):
    """-> (harness id, category, hereditary). 'extra' for paths no harness claims."""
    loc = locate(rel, home)
    if loc is None:
        h, r, sub = None, Root(rel, "data", (), None), rel
    else:
        h, r, sub = loc
    hid = h.id if h else "extra"
    never = never_category(rel.rsplit("/", 1)[-1], size)
    if never:
        return hid, never, False
    m = _match_root(r, sub, is_dir, size)
    if m is None:                                     # e.g. "profiles/<name>" dir outside the strip depth
        return hid, "data", False
    return hid, m[0], m[1]


def classify(harness_id: str, rel: str, is_dir: bool = False, size: int | None = None, home=None) -> str:
    """Category of a $HOME-relative path for a given harness (public helper / tests)."""
    return classify_rel(rel, is_dir, size, harness_id, home)[1]


def user_excludes_match(rel: str, patterns) -> bool:
    return any(fnmatch.fnmatchcase(rel, p) or fnmatch.fnmatchcase(rel, p.rstrip("/*")) for p in patterns)


def source_info() -> dict:
    return dict(SOURCE)
