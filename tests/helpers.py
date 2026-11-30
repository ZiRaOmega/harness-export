"""Shared fixtures: a realistic fake HOME built from scratch in a temp dir."""
from __future__ import annotations

import os
import sqlite3
import tempfile
from pathlib import Path

# path -> content. None = directory. ("link", target) = symlink. ("mode", 0o600, content).
LAYOUT = {
    # ---- Hermes (default profile) -------------------------------------------
    ".hermes/config.yaml": "model: glm\nworkspace: /home/alice/proj\n",
    ".hermes/config.yaml.bak-1": "model: old\n",
    ".hermes/.env": "ZAI_KEY=secret\n",
    ".hermes/auth.json": '{"zai": "x"}\n',
    ".hermes/SOUL.md": "# soul\n",
    ".hermes/AGENTS.md": "# agents\n",
    ".hermes/ecc-install-state.json": "{}\n",
    ".hermes/channel_directory.json": "{}\n",
    ".hermes/models_dev_cache.json": "{}\n",
    ".hermes/skills/custom/SKILL.md": "---\nname: custom\n---\n",
    ".hermes/skills/linked": ("link", "../../.agents/skills/linked"),
    ".hermes/skills/rl": ("link", "/nonexistent/outside"),
    ".hermes/plugins/p1/plugin.json": "{}\n",
    ".hermes/agent-hooks/gate.sh": ("mode", 0o700, "#!/bin/sh\nexit 0\n"),
    ".hermes/scripts/my.py": "print(1)\n",
    ".hermes/memories/MEMORY.md": "mem\n",
    ".hermes/mcp-configs/servers.json": "{}\n",
    ".hermes/rules/r1.md": "rule\n",
    ".hermes/commands/c1.md": "cmd\n",
    ".hermes/agents/a1.md": "agent\n",
    ".hermes/secrets/cloudflare.env": ("mode", 0o600, "TOKEN=1\n"),
    ".hermes/saga_keys/pc.key": ("mode", 0o600, "key\n"),
    ".hermes/pairing/telegram-approved.json": "{}\n",
    ".hermes/sessions/20260101_000000_abc.jsonl": "{}\n",
    ".hermes/sessions.db": "sqlite: empty",
    ".hermes/state.db": "sqlite: state",
    ".hermes/state.db-wal": b"\x00" * 64,
    ".hermes/state.db-shm": b"\x00" * 32,
    ".hermes/kanban.db": "sqlite: kanban",
    ".hermes/cron/jobs.json": "[]\n",
    ".hermes/cron/executions.db": "sqlite: execs",
    ".hermes/cron/output/2026/x.txt": "out\n",
    ".hermes/installs/abc/install.json": "{}\n",
    ".hermes/installs/abc/environments/py/bin/python": "bin\n",
    ".hermes/.curator_backups/skills/x.md": "bak\n",
    ".hermes/checkpoints/store/c1.json": "{}\n",
    ".hermes/backups/config/x": "bak\n",
    ".hermes/state-snapshots/2026/state.db": "sqlite: snapshot",
    ".hermes/logs/gateway.log": "log\n",
    ".hermes/cache/uv/x.bin": "cache\n",
    ".hermes/hermes-agent/venv/bin/python": "bin\n",
    ".hermes/tools/node-26/bin/node": "bin\n",
    ".hermes/lsp/node_modules/x/index.js": "js\n",
    ".hermes/lsp/bin/pyright-langserver": ("link", "/home/alice/.hermes/lsp/node_modules/.bin/pyright-langserver"),
    ".hermes/bin/tirith": "bin\n",
    ".hermes/environments/browser-use/x": "x\n",
    ".hermes/auth.lock": "",
    ".hermes/gateway.lock": "",
    ".hermes/runtime/active_sessions.lock": "",
    ".hermes/gateway/restart_loop.json": "{}\n",
    # profile: same rules, applied to the sub-path
    ".hermes/profiles/zai/config.yaml": "model: glm\n",
    ".hermes/profiles/zai/auth.json": "{}\n",
    ".hermes/profiles/zai/skills/s/SKILL.md": "---\nname: s\n---\n",
    ".hermes/profiles/zai/sessions/s.jsonl": "{}\n",
    ".hermes/profiles/zai/state.db": "sqlite: pstate",
    ".hermes/profiles/zai/cron/jobs.json": "[]\n",
    ".hermes/profiles/zai/lsp/node_modules/x.js": "js\n",
    ".hermes/profiles/zai/cache/x": "c\n",
    ".hermes/profiles/zai/migration/openclaw/x.json": "{}\n",
    ".hermes/profiles/zai/bin/x": "bin\n",
    # ---- Claude Code ----------------------------------------------------------
    ".claude.json": '{"mcpServers": {}}\n',
    ".claude/settings.json": '{"model": "opus"}\n',
    ".claude/settings.json.bak-1": "{}\n",
    ".claude/CLAUDE.md": "# claude\n",
    ".claude/.credentials.json": ("mode", 0o600, '{"claudeAiOauth": {}}\n'),
    ".claude/hooks/h.sh": "#!/bin/sh\n",
    ".claude/skills/linked": ("link", "../../.agents/skills/linked"),
    ".claude/commands/c.md": "cmd\n",
    ".claude/plugins/installed_plugins.json": "{}\n",
    ".claude/plugins/cache/x/plugin.json": "{}\n",
    ".claude/plugins/marketplaces/m/.git/config": "[core]\n",
    ".claude/projects/-home-alice-proj/session.jsonl": "{}\n",
    ".claude/history.jsonl": "{}\n",
    ".claude/file-history/1/x": "x\n",
    ".claude/session-env/1": "x\n",
    ".claude/shell-snapshots/s1": "x\n",
    ".claude/backups/1": "x\n",
    ".claude/cache/x": "x\n",
    ".claude/debug/x": "x\n",
    ".claude/bash-commands.log": "x\n",
    ".claude/stats-cache.json": "{}\n",
    # ---- Codex ---------------------------------------------------------------
    ".codex/config.toml": 'model = "gpt"\n',
    ".codex/hooks.json": "{}\n",
    ".codex/AGENTS.md": "# codex\n",
    ".codex/auth.json": "{}\n",
    ".codex/.credentials.json": ("mode", 0o600, "{}\n"),
    ".codex/skills/s1/SKILL.md": "---\nname: s1\n---\n",
    ".codex/memories/MEMORY.md": "m\n",
    ".codex/memories_1.sqlite": "sqlite: mem",
    ".codex/memories_1.sqlite-wal": b"\x00" * 32,
    ".codex/sessions/2026/01/01/rollout.jsonl": "{}\n",
    ".codex/history.jsonl": "{}\n",
    ".codex/session_index.jsonl": "{}\n",
    ".codex/thread_history_1.sqlite": "sqlite: th",
    ".codex/thread_history_1.sqlite-wal": b"\x00" * 32,
    ".codex/thread_history_1.sqlite-shm": b"\x00" * 32,
    ".codex/state_5.sqlite": "sqlite: st",
    ".codex/logs_2.sqlite": "sqlite: logs",
    ".codex/logs_2.sqlite-wal": b"\x00" * 32,
    ".codex/plugins/p/.plugin.json": "{}\n",
    ".codex/packages/app-server-daemon/current": ("link", "releases/0.1"),
    ".codex/packages/app-server-daemon/releases/0.1/bin": "bin\n",
    ".codex/cache/x": "x\n",
    ".codex/tmp/arg0/x/codex": ("link", "/home/alice/.nvm/versions/node/v24/bin/codex"),
    ".codex/app-server-control/app-server-control.sock": "",
    ".codex/installation_id": "abc\n",
    ".codex/models_cache.json": "{}\n",
    ".codex/shell_snapshots/s": "x\n",
    ".codex/log/l.log": "x\n",
    # ---- shared skills (target of the symlinks) -----------------------------
    ".agents/skills/linked/SKILL.md": "---\nname: linked\n---\n",
    ".agents/skills/codex-skill/SKILL.md": "---\nname: cs\n---\n",
    ".agents/.skill-lock.json": "{}\n",
    # ---- OpenCode ------------------------------------------------------------
    ".config/opencode/opencode.json": '{"model": "x"}\n',
    ".config/opencode/opencode.jsonc": "{}\n",
    ".config/opencode/package.json": "{}\n",
    ".config/opencode/skills/s/SKILL.md": "---\nname: s\n---\n",
    ".config/opencode/plugins/p.ts": "ts\n",
    ".config/opencode/commands/c.md": "cmd\n",
    ".config/opencode/prompts/p.md": "p\n",
    ".config/opencode/instructions/AGENTS.md": "rules\n",
    ".config/opencode/hooks/h.ts": "ts\n",
    ".config/opencode/tools/t.ts": "ts\n",
    ".config/opencode/scripts/s.ts": "ts\n",
    ".config/opencode/mcp-configs/m.json": "{}\n",
    ".config/opencode/node_modules/x/index.js": "js\n",
    ".config/opencode/dist/index.js": "js\n",
    ".config/opencode/ecc-install-state.json": "{}\n",
    ".config/opencode/.git/config": "[core]\n",
    ".opencode/bin/opencode": "bin\n",
    ".local/share/opencode/opencode.db": "sqlite: oc",
    ".local/share/opencode/opencode.db-wal": b"\x00" * 64,
    ".local/share/opencode/auth.json": "{}\n",
    ".local/share/opencode/account.json": "{}\n",
    ".local/share/opencode/storage/session/1.json": "{}\n",
    ".local/share/opencode/storage/message/1/2.json": "{}\n",
    ".local/share/opencode/snapshot/x": "x\n",
    ".local/share/opencode/log/1.log": "x\n",
    ".local/share/opencode/tool-output/x": "x\n",
    # ---- Cursor --------------------------------------------------------------
    ".cursor/mcp.json": "{}\n",
    ".cursor/ide_state.json": "{}\n",
    ".cursor/rules/r.mdc": "rule\n",
    ".cursor/skills/s/SKILL.md": "---\nname: s\n---\n",
    ".cursor/skills-cursor/s/SKILL.md": "---\nname: s\n---\n",
    ".cursor/plugins/p": "p\n",
    ".cursor/projects/x.json": "{}\n",
    # ---- OpenClaw ------------------------------------------------------------
    ".openclaw/openclaw.json": "{}\n",
    ".openclaw/agents/main/agent/model.json": "{}\n",
    ".openclaw/agents/main/sessions/s.json": "{}\n",
    ".openclaw/memory/2026-01.md": "m\n",
    ".openclaw/cron/jobs.json": "[]\n",
    ".openclaw/extensions/e.ts": "ts\n",
    ".openclaw/credentials/c.json": ("mode", 0o600, "{}\n"),
    ".openclaw/identity/id.json": "{}\n",
    ".openclaw/devices/d.json": "{}\n",
    ".openclaw/workspace/.git/config": "[core]\n",
    ".openclaw/workspace/proj/file.py": "x\n",
    ".openclaw/completions/c.jsonl": "{}\n",
    ".openclaw/logs/x.log": "x\n",
    # ---- system / dotfiles / user scripts -----------------------------------
    ".zshrc": "export PATH=$HOME/.local/bin:$PATH\n",
    ".zshenv": "x\n",
    ".bashrc": "x\n",
    ".profile": "x\n",
    ".gitconfig": "[user]\n",
    ".npmrc": "x\n",
    "omp-models.yml": "models:\n",
    "omp-RULES.md": "x\n",
    "omp-APPEND_SYSTEM.md": "x\n",
    ".local/bin/gguf-preinstall-check": "#!/usr/bin/env python3\n",
    ".local/bin/ollama": "B" * (6 * 1024 * 1024),
    ".config/systemd/user/hermes-gateway.service": "[Service]\n",
    ".config/systemd/user/timers.target.wants/x.timer": "[Timer]\n",
    ".config/logrotate/example-bot_service": "daily\n",
    ".config/uv/uv.toml": "x\n",
    ".ssh/id_ed25519": "x\n",
}


def _put(root: Path, rel: str, spec) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    if spec is None:
        target.mkdir(parents=True, exist_ok=True)
    elif isinstance(spec, tuple) and spec[0] == "link":
        target.symlink_to(spec[1])
    elif isinstance(spec, tuple) and spec[0] == "mode":
        target.write_bytes(spec[2].encode())
        target.chmod(spec[1])
    elif isinstance(spec, bytes):
        target.write_bytes(spec)
    elif isinstance(spec, str) and spec.startswith("sqlite: "):
        _make_sqlite(target, spec[len("sqlite: "):])
    elif isinstance(spec, str):
        target.write_bytes(spec.encode())
    else:
        raise TypeError(f"unsupported fixture spec for {rel}: {spec!r}")


def _make_sqlite(path: Path, label: str) -> None:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE IF NOT EXISTS t (label TEXT)")
    conn.execute("INSERT INTO t VALUES (?)", (label,))
    conn.commit()
    conn.close()


def make_fake_home(tmp: str | None = None) -> Path:
    root = Path(tmp or tempfile.mkdtemp(prefix="hx-home-"))
    for rel, spec in LAYOUT.items():
        _put(root, rel, spec)
    (root / ".hermes" / "images").mkdir(exist_ok=True)  # an empty dir
    return root


def make_gnupghome() -> str:
    d = tempfile.mkdtemp(prefix="hx-gnupg-")
    os.chmod(d, 0o700)
    return d
