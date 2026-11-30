"""Scan: classify a HOME into harness / category / profile level. Real code, fake HOME."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from harness_export import catalog  # noqa: E402
from harness_export.scan import scan_home  # noqa: E402
from tests.helpers import make_fake_home  # noqa: E402


def by_path(result):
    return {i.path: i for i in result.items}


class ScanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = make_fake_home()

    def test_core_excludes_sessions_state_and_cache(self):
        r = scan_home(self.home, "core")
        paths = by_path(r)
        self.assertIn(".hermes/config.yaml", paths)
        self.assertIn(".claude/settings.json", paths)
        self.assertNotIn(".hermes/sessions/20260101_000000_abc.jsonl", paths)
        self.assertNotIn(".hermes/state.db", paths)
        self.assertNotIn(".hermes/cache/uv/x.bin", paths)
        self.assertNotIn(".claude/projects/-home-alice-proj/session.jsonl", paths)

    def test_full_includes_sessions_and_sqlite_but_not_sidecars_or_locks(self):
        r = scan_home(self.home, "full")
        paths = by_path(r)
        self.assertIn(".hermes/state.db", paths)
        self.assertIn(".hermes/sessions/20260101_000000_abc.jsonl", paths)
        self.assertIn(".claude/projects/-home-alice-proj/session.jsonl", paths)
        self.assertIn(".local/share/opencode/opencode.db", paths)
        self.assertNotIn(".hermes/state.db-wal", paths)
        self.assertNotIn(".hermes/state.db-shm", paths)
        self.assertNotIn(".codex/thread_history_1.sqlite-wal", paths)
        self.assertNotIn(".hermes/auth.lock", paths)
        self.assertNotIn(".hermes/gateway.lock", paths)
        self.assertNotIn(".hermes/runtime/active_sessions.lock", paths)
        self.assertNotIn(".codex/app-server-control/app-server-control.sock", paths)
        # full still excludes cache / runtime / logs
        self.assertNotIn(".hermes/cache/uv/x.bin", paths)
        self.assertNotIn(".hermes/hermes-agent/venv/bin/python", paths)
        self.assertNotIn(".hermes/logs/gateway.log", paths)
        self.assertNotIn(".openclaw/workspace/proj/file.py", paths)

    def test_everything_includes_cache_runtime_logs_and_workspaces(self):
        r = scan_home(self.home, "everything")
        paths = by_path(r)
        self.assertIn(".hermes/cache/uv/x.bin", paths)
        self.assertIn(".hermes/hermes-agent/venv/bin/python", paths)
        self.assertIn(".hermes/logs/gateway.log", paths)
        self.assertIn(".openclaw/workspace/proj/file.py", paths)
        # locks and sidecars are never exported
        self.assertNotIn(".hermes/auth.lock", paths)
        self.assertNotIn(".hermes/state.db-wal", paths)

    def test_categories_are_classified_per_harness(self):
        r = scan_home(self.home, "everything")
        paths = by_path(r)
        expected = {
            ".hermes/config.yaml": "config",
            ".hermes/config.yaml.bak-1": "config",
            ".hermes/.env": "credentials",
            ".hermes/auth.json": "credentials",
            ".hermes/SOUL.md": "rules",
            ".hermes/skills/custom/SKILL.md": "skills",
            ".hermes/plugins/p1/plugin.json": "plugins",
            ".hermes/agent-hooks/gate.sh": "hooks",
            ".hermes/scripts/my.py": "hooks",
            ".hermes/memories/MEMORY.md": "memories",
            ".hermes/mcp-configs/servers.json": "mcp",
            ".hermes/rules/r1.md": "rules",
            ".hermes/commands/c1.md": "commands",
            ".hermes/agents/a1.md": "agents",
            ".hermes/secrets/cloudflare.env": "credentials",
            ".hermes/saga_keys/pc.key": "credentials",
            ".hermes/pairing/telegram-approved.json": "identity",
            ".hermes/sessions/20260101_000000_abc.jsonl": "sessions",
            ".hermes/state.db": "state",
            ".hermes/kanban.db": "state",
            ".hermes/cron/jobs.json": "cron",
            ".hermes/cron/output/2026/x.txt": "logs",
            ".hermes/installs/abc/install.json": "data",
            ".hermes/installs/abc/environments/py/bin/python": "runtime",
            ".hermes/.curator_backups/skills/x.md": "archive",
            ".hermes/checkpoints/store/c1.json": "snapshot",
            ".hermes/backups/config/x": "archive",
            ".hermes/state-snapshots/2026/state.db": "archive",
            ".hermes/logs/gateway.log": "logs",
            ".hermes/cache/uv/x.bin": "cache",
            ".hermes/hermes-agent/venv/bin/python": "runtime",
            ".hermes/tools/node-26/bin/node": "runtime",
            ".hermes/lsp/node_modules/x/index.js": "runtime",
            ".hermes/bin/tirith": "runtime",
            ".hermes/gateway/restart_loop.json": "state",
            ".hermes/models_dev_cache.json": "cache",
            ".hermes/ecc-install-state.json": "config",
            ".hermes/profiles/zai/config.yaml": "config",
            ".hermes/profiles/zai/sessions/s.jsonl": "sessions",
            ".hermes/profiles/zai/state.db": "state",
            ".hermes/profiles/zai/cron/jobs.json": "cron",
            ".hermes/profiles/zai/lsp/node_modules/x.js": "runtime",
            ".hermes/profiles/zai/cache/x": "cache",
            ".hermes/profiles/zai/migration/openclaw/x.json": "cache",
            ".claude.json": "config",
            ".claude/settings.json": "config",
            ".claude/CLAUDE.md": "rules",
            ".claude/.credentials.json": "credentials",
            ".claude/hooks/h.sh": "hooks",
            ".claude/commands/c.md": "commands",
            ".claude/plugins/installed_plugins.json": "plugins",
            ".claude/plugins/cache/x/plugin.json": "plugins",
            ".claude/plugins/marketplaces/m/.git/config": "plugins",
            ".claude/projects/-home-alice-proj/session.jsonl": "sessions",
            ".claude/history.jsonl": "sessions",
            ".claude/file-history/1/x": "snapshot",
            ".claude/session-env/1": "sessions",
            ".claude/shell-snapshots/s1": "sessions",
            ".claude/backups/1": "archive",
            ".claude/cache/x": "cache",
            ".claude/debug/x": "cache",
            ".claude/bash-commands.log": "logs",
            ".claude/stats-cache.json": "cache",
            ".codex/config.toml": "config",
            ".codex/hooks.json": "hooks",
            ".codex/AGENTS.md": "rules",
            ".codex/auth.json": "credentials",
            ".codex/.credentials.json": "credentials",
            ".codex/skills/s1/SKILL.md": "skills",
            ".codex/memories/MEMORY.md": "memories",
            ".codex/memories_1.sqlite": "memories",
            ".codex/sessions/2026/01/01/rollout.jsonl": "sessions",
            ".codex/history.jsonl": "sessions",
            ".codex/thread_history_1.sqlite": "state",
            ".codex/state_5.sqlite": "state",
            ".codex/logs_2.sqlite": "logs",
            ".codex/plugins/p/.plugin.json": "plugins",
            ".codex/packages/app-server-daemon/releases/0.1/bin": "runtime",
            ".codex/cache/x": "cache",
            ".codex/tmp/arg0/x/codex": "cache",
            ".codex/installation_id": "identity",
            ".codex/models_cache.json": "cache",
            ".codex/shell_snapshots/s": "cache",
            ".codex/log/l.log": "logs",
            ".agents/skills/linked/SKILL.md": "skills",
            ".agents/skills/codex-skill/SKILL.md": "skills",
            ".agents/.skill-lock.json": "skills",
            ".config/opencode/opencode.json": "config",
            ".config/opencode/opencode.jsonc": "config",
            ".config/opencode/package.json": "config",
            ".config/opencode/skills/s/SKILL.md": "skills",
            ".config/opencode/plugins/p.ts": "plugins",
            ".config/opencode/commands/c.md": "commands",
            ".config/opencode/prompts/p.md": "commands",
            ".config/opencode/instructions/AGENTS.md": "rules",
            ".config/opencode/hooks/h.ts": "hooks",
            ".config/opencode/tools/t.ts": "plugins",
            ".config/opencode/scripts/s.ts": "hooks",
            ".config/opencode/mcp-configs/m.json": "mcp",
            ".config/opencode/node_modules/x/index.js": "runtime",
            ".config/opencode/dist/index.js": "runtime",
            ".config/opencode/ecc-install-state.json": "config",
            ".config/opencode/.git/config": "config",
            ".opencode/bin/opencode": "runtime",
            ".local/share/opencode/opencode.db": "state",
            ".local/share/opencode/auth.json": "credentials",
            ".local/share/opencode/account.json": "credentials",
            ".local/share/opencode/storage/session/1.json": "sessions",
            ".local/share/opencode/storage/message/1/2.json": "sessions",
            ".local/share/opencode/snapshot/x": "snapshot",
            ".local/share/opencode/log/1.log": "logs",
            ".local/share/opencode/tool-output/x": "cache",
            ".cursor/mcp.json": "mcp",
            ".cursor/ide_state.json": "config",
            ".cursor/rules/r.mdc": "rules",
            ".cursor/skills/s/SKILL.md": "skills",
            ".cursor/skills-cursor/s/SKILL.md": "skills",
            ".cursor/plugins/p": "plugins",
            ".cursor/projects/x.json": "state",
            ".openclaw/openclaw.json": "config",
            ".openclaw/agents/main/agent/model.json": "agents",
            ".openclaw/agents/main/sessions/s.json": "agents",
            ".openclaw/memory/2026-01.md": "memories",
            ".openclaw/cron/jobs.json": "cron",
            ".openclaw/extensions/e.ts": "plugins",
            ".openclaw/credentials/c.json": "credentials",
            ".openclaw/identity/id.json": "credentials",
            ".openclaw/devices/d.json": "credentials",
            ".openclaw/workspace/proj/file.py": "workspace",
            ".openclaw/workspace/.git/config": "workspace",
            ".openclaw/completions/c.jsonl": "cache",
            ".openclaw/logs/x.log": "logs",
            ".zshrc": "system",
            ".gitconfig": "system",
            ".npmrc": "system",
            "omp-models.yml": "models",
            "omp-RULES.md": "rules",
            "omp-APPEND_SYSTEM.md": "rules",
            ".local/bin/gguf-preinstall-check": "system",
            ".local/bin/ollama": "runtime",
            ".config/systemd/user/hermes-gateway.service": "system",
            ".config/systemd/user/timers.target.wants/x.timer": "system",
            ".config/logrotate/example-bot_service": "system",
        }
        missing = [p for p in expected if p not in paths]
        self.assertEqual(missing, [], f"paths not scanned in 'everything': {missing}")
        wrong = {p: (paths[p].category, c) for p, c in expected.items() if paths[p].category != c}
        self.assertEqual(wrong, {}, "wrong category (got, expected)")

    def test_harness_is_attributed(self):
        r = scan_home(self.home, "full")
        paths = by_path(r)
        self.assertEqual(paths[".hermes/config.yaml"].harness, "hermes-agent")
        self.assertEqual(paths[".claude.json"].harness, "claude-code")
        self.assertEqual(paths[".codex/config.toml"].harness, "codex")
        self.assertEqual(paths[".config/opencode/opencode.json"].harness, "opencode")
        self.assertEqual(paths[".local/share/opencode/opencode.db"].harness, "opencode")
        self.assertEqual(paths[".cursor/mcp.json"].harness, "cursor")
        self.assertEqual(paths[".openclaw/openclaw.json"].harness, "openclaw")
        self.assertEqual(paths[".agents/skills/linked/SKILL.md"].harness, "shared-skills")
        self.assertEqual(paths[".zshrc"].harness, "system")
        self.assertEqual(paths[".hermes/profiles/zai/sessions/s.jsonl"].harness, "hermes-agent")

    def test_symlinks_are_kept_as_links_and_not_followed(self):
        r = scan_home(self.home, "core")
        paths = by_path(r)
        link = paths[".hermes/skills/linked"]
        self.assertEqual(link.kind, "link")
        self.assertEqual(link.link_target, "../../.agents/skills/linked")
        # the target's content is exported once, under its real location
        self.assertIn(".agents/skills/linked/SKILL.md", paths)
        self.assertNotIn(".hermes/skills/linked/SKILL.md", paths)

    def test_symlink_targets_outside_the_export_are_reported(self):
        r = scan_home(self.home, "core")
        flagged = {w["path"]: w for w in r.warnings if w["code"] == "LINK_OUTSIDE_EXPORT"}
        self.assertIn(".hermes/skills/rl", flagged)
        self.assertEqual(flagged[".hermes/skills/rl"]["target"], "/nonexistent/outside")
        # a relative link whose target is inside the exported set is not flagged
        self.assertNotIn(".hermes/skills/linked", flagged)

    def test_excluded_items_are_reported_with_size_and_reason(self):
        r = scan_home(self.home, "core")
        excluded = {e["path"]: e for e in r.excluded}
        self.assertIn(".hermes/state.db", excluded)
        self.assertEqual(excluded[".hermes/state.db"]["category"], "state")
        self.assertGreater(excluded[".hermes/state.db"]["size"], 0)
        self.assertEqual(excluded[".hermes/auth.lock"]["category"], "lock")
        self.assertEqual(excluded[".hermes/state.db-wal"]["category"], "sqlite-sidecar")

    def test_venvs_and_browsers_are_runtime_whatever_the_harness(self):
        # found on a real machine: a 795 MiB venv under .hermes/installs/<id>/environments and
        # Windsurf's bundled Chromium were about to be shipped as ordinary data
        home = make_fake_home()
        for p in (".hermes/installs/abc/environments/py/bin/python", ".hermes/.venv/x.py",
                  ".hermes/deep/venv/lib/x.py", ".hermes/deep/site-packages/x/y.py", ".hermes/deep/__pycache__/x.pyc",
                  ".codeium/ws-browser/chromium-1155/chrome-linux/chrome", ".codeium/windsurf/x.json",
                  ".openclaw/worktrees/proj/data/big.bin", ".openclaw/agents/main/a.md"):
            f = home / p
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(b"x")
        paths = by_path(scan_home(home, "everything"))
        self.assertEqual(paths[".hermes/installs/abc/environments/py/bin/python"].category, "runtime")
        self.assertEqual(paths[".hermes/.venv/x.py"].category, "runtime")
        self.assertEqual(paths[".hermes/deep/venv/lib/x.py"].category, "runtime")
        self.assertEqual(paths[".hermes/deep/site-packages/x/y.py"].category, "runtime")
        self.assertEqual(paths[".hermes/deep/__pycache__/x.pyc"].category, "runtime")
        self.assertEqual(paths[".codeium/ws-browser/chromium-1155/chrome-linux/chrome"].category, "runtime")
        self.assertEqual(paths[".openclaw/worktrees/proj/data/big.bin"].category, "workspace")
        self.assertEqual(paths[".openclaw/agents/main/a.md"].category, "agents")
        full = by_path(scan_home(home, "full"))
        self.assertNotIn(".openclaw/worktrees/proj/data/big.bin", full)
        self.assertIn(".hermes/installs/abc/install.json", full)          # unknown = kept (data)
        self.assertNotIn(".hermes/cron/output/2026/x.txt", full)          # cron run outputs are logs

    def test_excluded_git_repos_are_recorded(self):
        git = shutil.which("git")
        if git is None:
            self.skipTest("git absent")
        home = make_fake_home()
        repo = home / ".openclaw" / "workspace" / "proj"
        repo.mkdir(parents=True, exist_ok=True)

        def g(*a):
            return subprocess.run([git, "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@x", *a],
                                  capture_output=True, text=True, check=True).stdout.strip()
        g("init", "-q", "-b", "main")
        (repo / "a.txt").write_text("a\n")
        g("add", "-A")                       # the fixture's own files too, so the tree is clean
        g("commit", "-q", "-m", "init")
        g("remote", "add", "origin", "https://user:SECRETTOKEN@github.com/o/r.git")
        head = g("rev-parse", "HEAD")
        r = scan_home(home, "full")
        self.assertEqual([x["path"] for x in r.git_repos], [".openclaw/workspace/proj"])
        info = r.git_repos[0]
        self.assertEqual(info["head"], head)
        self.assertEqual(info["branch"], "main")
        self.assertFalse(info["dirty"])
        self.assertEqual(info["remote"], "https://github.com/o/r.git")    # credentials never recorded
        self.assertNotIn("SECRETTOKEN", json.dumps(r.git_repos))
        self.assertNotIn(".openclaw/workspace/proj/a.txt", by_path(r))    # still not exported
        (repo / "uncommitted.txt").write_text("work\n")
        self.assertTrue(scan_home(home, "full").git_repos[0]["dirty"])
        self.assertEqual(scan_home(home, "everything").git_repos, [])     # exported whole: nothing to record

    def test_item_records_size_mode_and_mtime(self):
        r = scan_home(self.home, "full")
        item = by_path(r)[".hermes/secrets/cloudflare.env"]
        self.assertEqual(item.size, len("TOKEN=1\n"))
        self.assertEqual(item.mode & 0o777, 0o600)
        self.assertGreater(item.mtime, 1_600_000_000)

    def test_empty_directories_are_listed(self):
        r = scan_home(self.home, "full")
        self.assertIn(".hermes/images", r.empty_dirs)
        self.assertNotIn(".hermes/images", scan_home(self.home, "core").empty_dirs)

    def test_present_harnesses_and_absent_ones(self):
        r = scan_home(self.home, "core")
        for h in ("hermes-agent", "claude-code", "codex", "opencode", "cursor", "openclaw", "shared-skills", "system"):
            self.assertIn(h, r.present, h)
        self.assertNotIn("gemini-cli", r.present)
        self.assertNotIn("aider", r.present)

    def test_only_filter_and_extra_includes(self):
        r = scan_home(self.home, "core", only={"codex"})
        self.assertTrue(all(i.harness == "codex" for i in r.items))
        self.assertEqual(len(r.items), len([i for i in r.items if i.path.startswith(".codex/")]))
        r2 = scan_home(self.home, "core", extra_includes=[".config/uv", ".ssh/id_ed25519"])
        paths = by_path(r2)
        self.assertIn(".config/uv/uv.toml", paths)
        self.assertIn(".ssh/id_ed25519", paths)
        self.assertNotIn(".config/uv/uv.toml", by_path(scan_home(self.home, "core")))

    def test_extra_excludes_win_over_rules(self):
        r = scan_home(self.home, "full", extra_excludes=["*/sessions/*"])
        paths = by_path(r)
        self.assertNotIn(".hermes/sessions/20260101_000000_abc.jsonl", paths)
        self.assertNotIn(".codex/sessions/2026/01/01/rollout.jsonl", paths)
        self.assertIn(".hermes/config.yaml", paths)

    def test_ollama_manifests_are_exported_from_outside_home(self):
        tmp = Path(tempfile.mkdtemp(prefix="hx-ollama-"))
        man = tmp / "models" / "manifests" / "registry.ollama.ai" / "library" / "llama3" / "latest"
        man.parent.mkdir(parents=True)
        man.write_text('{"layers": []}\n')
        (tmp / "models" / "blobs" / "sha256-abc").parent.mkdir(parents=True)
        (tmp / "models" / "blobs" / "sha256-abc").write_bytes(b"x" * 1024)
        r = scan_home(self.home, "core", ollama_models=tmp / "models")
        paths = by_path(r)
        ext = "__external__/ollama/models/manifests/registry.ollama.ai/library/llama3/latest"
        self.assertEqual(paths[ext].harness, "ollama")
        self.assertEqual(paths[ext].category, "models")
        self.assertFalse(any("blobs" in p for p in paths))
        self.assertIn("ollama", r.present)
        self.assertNotIn("ollama", scan_home(self.home, "core", ollama_models=tmp / "nope").present)


class CatalogTest(unittest.TestCase):
    def test_catalog_is_large_and_well_formed(self):
        hs = catalog.harnesses()
        self.assertGreaterEqual(len(hs), 75)
        ids = [h.id for h in hs]
        self.assertEqual(len(ids), len(set(ids)))
        for h in hs:
            self.assertTrue(h.name, h.id)
            self.assertTrue(h.roots, h.id)
            self.assertTrue(h.surfaces, h.id)
            self.assertTrue(h.doc_url is None or (h.doc_url.startswith("http") and h.doc_url.rstrip("/").count("/") >= 3),
                            h.id)                     # None = local tool; never a bare site root
        # no root is nested inside another one, and no root is a generic XDG directory
        roots = [r.path for h in hs for r in h.roots]
        for r in roots:
            self.assertNotIn(r, catalog.GENERIC_ROOTS, r)
            self.assertFalse(any(r.startswith(p + "/") for p in roots if p != r), r)
        # a harness whose directory belongs to another one is still listed, as covered by the owner
        self.assertIn("antigravity-cli", catalog.covered_by("gemini-cli"))
        self.assertIn("antigravity", catalog.covered_by("gemini-cli"))
        self.assertNotIn("antigravity-cli", ids)
        self.assertNotIn("gemini-cli", catalog.covered_by("gemini-cli"))
        self.assertTrue(catalog.nested_roots())
        for info in catalog.nested_roots().values():
            self.assertIn(info["owner"], ids, info)

    def test_generic_classification_for_uninstalled_harnesses(self):
        c = catalog.classify
        self.assertEqual(c("gemini-cli", ".gemini/settings.json"), "config")
        self.assertEqual(c("gemini-cli", ".gemini/skills/x/SKILL.md"), "skills")
        self.assertEqual(c("gemini-cli", ".gemini/tmp/chats/x.json"), "cache")
        self.assertEqual(c("aider", ".aider.conf.yml"), "config")
        self.assertEqual(c("aider", ".aider/.aider.model.settings.md"), "config")
        self.assertEqual(c("oh-my-pi", ".omp/agent/models.yml"), "models")
        self.assertEqual(c("oh-my-pi", ".omp/agent/sessions/1.jsonl"), "sessions")
        self.assertEqual(c("kiro-cli", ".kiro/steering/x.md"), "rules")
        self.assertEqual(c("kiro-cli", ".kiro/config.json"), "config")
        self.assertEqual(c("openhands", ".openhands/conversations/1.json"), "sessions")
        self.assertEqual(c("openhands", ".openhands/settings.json"), "config")
        self.assertEqual(c("goose", ".config/goose/config.yaml"), "config")
        self.assertEqual(c("amp", ".config/amp/settings.json"), "config")
        self.assertEqual(c("github-copilot-cli", ".copilot/mcp-config.json"), "mcp")
        self.assertEqual(c("github-copilot-cli", ".copilot/.credentials.json"), "credentials")
        self.assertEqual(c("any-tool", ".x/foo.lock"), "lock")
        self.assertEqual(c("any-tool", ".x/state.db-wal"), "sqlite-sidecar")

    def test_profiles_are_nested(self):
        self.assertTrue(catalog.PROFILE_CATEGORIES["core"] < catalog.PROFILE_CATEGORIES["full"])
        self.assertTrue(catalog.PROFILE_CATEGORIES["full"] < catalog.PROFILE_CATEGORIES["everything"])
        self.assertIn("credentials", catalog.PROFILE_CATEGORIES["core"])
        self.assertNotIn("lock", catalog.PROFILE_CATEGORIES["everything"])

    def test_real_home_can_be_scanned_read_only(self):
        if not (Path.home() / ".agents").is_dir():
            self.skipTest("this HOME has no ~/.agents; the check targets a configured developer machine")
        r = scan_home(Path.home(), "core", only={"shared-skills"})
        self.assertEqual({i.harness for i in r.items}, {"shared-skills"})
        if len(r.items) < 50:
            self.skipTest(f"this HOME holds only {len(r.items)} shared-skill items; "
                          "the >50 check targets a developer machine")


if __name__ == "__main__":
    unittest.main()
