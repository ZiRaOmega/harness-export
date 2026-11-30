"""The command line, end to end, on a fake HOME. Exit codes are part of the contract."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness_export import cli, liveness
from harness_export import catalog as cat
from tests.helpers import make_fake_home

ROOT = Path(__file__).resolve().parents[1]


def run(*args, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="hx-cli-"))
        cls.home = make_fake_home(cls.tmp / "home")
        cls.ollama = cls.home / "ollama-models"
        (cls.ollama / "manifests" / "registry.ollama.ai" / "library" / "llama3").mkdir(parents=True)
        (cls.ollama / "manifests" / "registry.ollama.ai" / "library" / "llama3" / "latest").write_text("{}\n")
        cls.pw = cls.tmp / "passphrase.txt"
        cls.pw.write_text("une phrase longue de test\n")
        cls.wrong = cls.tmp / "wrong.txt"
        cls.wrong.write_text("fausse\n")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def fresh(self, name) -> Path:
        p = self.tmp / name
        p.mkdir()
        return p

    def test_help_is_french_and_lists_every_command(self):
        code, out, _ = run("--help")
        self.assertEqual(code, 0)
        for word in ("list", "scan", "export", "verify", "import", "dry-run", "passphrase"):
            self.assertIn(word, out)
        self.assertIn("harness", out.lower())

    def test_help_uses_english_under_c_locale(self):
        # What: locks the default locale choice for general help under C.
        # Side effects: temporarily replaces locale environment variables only.
        # Why: a non-French machine must not inherit French parser text.
        env = {"LANGUAGE": "C", "LC_ALL": "C", "LC_MESSAGES": "C", "LANG": "C"}
        with mock.patch.dict(os.environ, env, clear=True):
            code, out, _ = run("--help")
        self.assertEqual(code, 0)
        self.assertIn("usage:", out)
        self.assertIn("Create an encrypted backup", out)
        code, out, _ = run("export", "--help")
        self.assertEqual(code, 0)
        self.assertIn("Create an encrypted backup", out)
        self.assertNotIn("Créer", out)

    def test_locale_auto_detects_french_and_language_override_is_global(self):
        # What: checks locale autodetection plus explicit --lang on root and subcommands.
        # Side effects: temporarily replaces locale variables; help exits before work.
        # Why: help must match the chosen language regardless of option position.
        with mock.patch.dict(os.environ, {"LC_MESSAGES": "fr_FR.UTF-8"}, clear=True):
            code, out, _ = run("--help")
        self.assertEqual(code, 0)
        self.assertIn("utilisation :", out)
        self.assertIn("Créer une sauvegarde chiffrée", out)

        env = {"LANGUAGE": "C", "LC_ALL": "C", "LC_MESSAGES": "C", "LANG": "C"}
        with mock.patch.dict(os.environ, env, clear=True):
            code, out, _ = run("--lang", "fr", "--help")
            self.assertEqual(code, 0)
            self.assertIn("Créer une sauvegarde chiffrée", out)
            code, out, _ = run("export", "--lang", "fr", "--help")
            self.assertEqual(code, 0)
            self.assertIn("Créer une archive chiffrée", out)
            code, out, _ = run("--lang", "en", "export", "--help")
            self.assertEqual(code, 0)
            self.assertIn("Create an encrypted backup", out)

    def test_no_args_non_tty_shows_hint_without_reading_input(self):
        # What: verifies the no-argument non-TTY path returns a short hint.
        # Side effects: substitutes stdin/stdout and records any attempted input.
        # Why: scripts and pipes must never hang waiting for a menu choice.
        out = io.StringIO()
        with mock.patch.object(cli.sys, "stdin", io.StringIO("")), \
                mock.patch.object(cli.sys, "stdout", out), \
                mock.patch("builtins.input", side_effect=AssertionError("input must not be read")) as read:
            code = cli.main([])
        self.assertEqual(code, 0)
        self.assertIn("--help", out.getvalue())
        read.assert_not_called()

    def test_menu_create_choice_routes_to_existing_export_handler(self):
        # What: verifies menu choice 1 dispatches the established export command.
        # Side effects: uses fake TTY streams and mocks the export handler.
        # Why: the menu must not invent a second, less-safe export path.
        class TTYStream(io.StringIO):
            def isatty(self):
                return True

        out = TTYStream()
        with mock.patch.object(cli.sys, "stdin", TTYStream()), \
                mock.patch.object(cli.sys, "stdout", out), \
                mock.patch("builtins.input", return_value="1"), \
                mock.patch.object(cli, "cmd_export", return_value=0) as export:
            code = cli.main([])
        self.assertEqual(code, 0)
        self.assertIn("Create an encrypted backup", out.getvalue())
        export.assert_called_once()

    def test_menu_restore_choice_routes_to_existing_import_handler(self):
        # What: verifies menu choice 2 passes the entered archive to normal import.
        # Side effects: uses fake TTY streams and mocks the import handler.
        # Why: restore must retain the established verification and safety path.
        class TTYStream(io.StringIO):
            def isatty(self):
                return True

        out = TTYStream()
        with mock.patch.object(cli.sys, "stdin", TTYStream()), \
                mock.patch.object(cli.sys, "stdout", out), \
                mock.patch("builtins.input", side_effect=["2", "backup.tar.gz.gpg"]), \
                mock.patch.object(cli, "cmd_import", return_value=0) as importer:
            code = cli.main([])
        self.assertEqual(code, 0)
        self.assertIn("Restore a backup", out.getvalue())
        importer.assert_called_once()
        self.assertEqual(importer.call_args.args[0].archive, "backup.tar.gz.gpg")

    def test_old_subcommand_parser_still_dispatches(self):
        # What: verifies a pre-existing scriptable subcommand still parses normally.
        # Side effects: parser construction only; no filesystem command is executed.
        # Why: adding an interactive no-command path must preserve the CLI contract.
        args = cli.build_parser().parse_args(["list", "--markdown"])
        self.assertEqual(args.command, "list")
        self.assertTrue(args.markdown)
        self.assertIs(args.func, cli.cmd_list)

    def test_catalog_add_list_remove_roundtrip_on_an_isolated_home(self):
        # What: exercises the user catalog through the public CLI only.
        # Side effects: writes a harnesses.json inside a fresh temporary HOME.
        # Why: declaring a custom harness must not require hand-editing JSON.
        home = self.fresh("catalog-home")
        code, out, _ = run("catalog", "--home", home, "path")
        self.assertEqual(code, 0)
        self.assertTrue(out.strip().endswith(".config/harness-export/harnesses.json"))

        code, out, _ = run("catalog", "--home", home, "add", "mytool",
                           "--path", ".mytool", "--name", "My Tool")
        self.assertEqual(code, 0, out)
        self.assertIn("mytool", out)

        code, out, _ = run("catalog", "--home", home, "list")
        self.assertEqual(code, 0)
        self.assertIn("~/.mytool", out)
        self.assertIn("My Tool", out)

        code, out, _ = run("list", "--home", home)
        self.assertEqual(code, 0)
        self.assertIn("mytool", out)
        code, out, _ = run("list", "--home", home, "--markdown")
        self.assertEqual(code, 0)
        self.assertIn("`mytool`", out)

        code, out, _ = run("catalog", "--home", home, "add", "hermes-agent", "--path", ".hm")
        self.assertEqual(code, 1)
        self.assertIn("hermes-agent", out)

        code, out, _ = run("catalog", "--home", home, "remove", "mytool")
        self.assertEqual(code, 0)
        code, out, _ = run("catalog", "--home", home, "remove", "mytool")
        self.assertEqual(code, 1)

    def test_module_entry_point(self):
        p = subprocess.run([sys.executable, "-m", "harness_export", "--help"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("export", p.stdout)

    def test_list_shows_the_whole_catalogue(self):
        code, out, _ = run("list", "--markdown")
        self.assertEqual(code, 0)
        ids = {h.id for h in cat.harnesses()}
        shown = {line.split("|")[1].strip().strip("`") for line in out.splitlines()
                 if line.startswith("| `")}
        self.assertGreaterEqual(len(shown), 80)
        self.assertIn("hermes-agent", shown)
        self.assertIn("claude-code", shown)
        self.assertIn("codex", shown)
        self.assertIn("https://", out)                       # every line carries its source
        code, out, _ = run("list", "--home", self.home)
        self.assertEqual(code, 0)
        self.assertIn("présents", out)                       # what this machine actually has
        self.assertIn("hermes-agent", out)
        self.assertLessEqual(len(ids) - len(shown), 5)       # only covered harnesses lack a root of their own

    def test_scan_summarises_includes_and_excludes(self):
        code, out, _ = run("scan", "--home", self.home, "--ollama-models", self.ollama)
        self.assertEqual(code, 0)
        self.assertIn("profil full", out)
        self.assertIn("hermes-agent", out)
        self.assertIn("exclus", out)                         # nothing is silently left behind
        self.assertIn("logs", out)
        code, out, _ = run("scan", "--home", self.home, "--ollama-models", self.ollama, "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["profile"], "full")
        self.assertIn("hermes-agent", data["present"])
        self.assertTrue(any(e["reason"].startswith("not in profile") for e in data["excluded"]))
        code, out, err = run("scan", "--home", self.home, "--profile", "nope")
        self.assertEqual(code, 1)
        self.assertIn("--profile", err)

    def test_git_checkouts_left_out_are_named_and_their_commit_kept(self):
        # a clean clone (the harness source itself, a workspace) is not shipped: GiB for nothing.
        # Its commit travels in the manifest so the new machine can rebuild the very same one.
        git = shutil.which("git")
        if git is None:
            self.skipTest("git absent")
        home = make_fake_home(str(self.fresh("git-home")))
        repo = home / ".openclaw" / "workspace" / "proj"

        def g(*a):
            return subprocess.run([git, "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@x", *a],
                                  capture_output=True, text=True, check=True).stdout.strip()
        g("init", "-q", "-b", "main")
        g("add", "-A")
        g("commit", "-q", "-m", "init")
        g("remote", "add", "origin", "https://github.com/o/r.git")
        head = g("rev-parse", "HEAD")
        code, out, _ = run("scan", "--home", home, "--ollama-models", self.ollama)
        self.assertEqual(code, 0)
        self.assertIn("dépôts git non exportés", out)
        self.assertIn(".openclaw/workspace/proj", out)
        self.assertIn("propre", out)
        code, out, _ = run("scan", "--home", home, "--ollama-models", self.ollama, "--json")
        self.assertEqual(json.loads(out)["git_repos"][0]["head"], head)
        arc = self.tmp / "git.tar.gz"
        code, out, _ = run("export", "--home", home, "--ollama-models", self.ollama, "--plaintext", "--out", arc)
        self.assertEqual(code, 0, out)
        self.assertIn("dépôt", out)
        target = self.fresh("git-target")
        code, out, _ = run("import", arc, "--home", target, "--ollama-models", self.tmp / "store-git", "--dry-run")
        self.assertEqual(code, 0, out)
        self.assertIn("dépôts git non inclus", out)
        self.assertIn(".openclaw/workspace/proj  commit " + head[:12], out)
        self.assertIn("https://github.com/o/r.git", out)
        self.assertIn("[propre]", out)
        self.assertFalse((target / ".openclaw").exists())

    def test_export_dry_run_writes_nothing(self):
        out_file = self.tmp / "dry.tar.gz"
        code, out, _ = run("export", "--home", self.home, "--ollama-models", self.ollama, "--plaintext",
                           "--out", out_file, "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("dry-run", out)
        self.assertFalse(out_file.exists())

    @unittest.skipIf(os.geteuid() == 0, "root reads anything")
    def test_export_that_could_not_take_a_file_says_so_and_exits_5(self):
        home = make_fake_home(str(self.fresh("lost-home")))
        (home / "ollama-models" / "manifests" / "registry.ollama.ai" / "library" / "llama3").mkdir(parents=True)
        (home / "ollama-models" / "manifests" / "registry.ollama.ai" / "library" / "llama3" / "latest").write_text("{}\n")
        locked = home / ".hermes" / "SOUL.md"
        locked.chmod(0)
        arc = self.tmp / "lost.tar.gz"
        try:
            code, out, _ = run("export", "--home", home, "--ollama-models", home / "ollama-models", "--plaintext",
                               "--out", arc)
        finally:
            locked.chmod(0o644)
        self.assertEqual(code, 5, out)
        self.assertIn("archive INCOMPLÈTE : 1 fichier(s)", out)
        self.assertIn(".hermes/SOUL.md", out)
        self.assertTrue(arc.exists())                       # the rest is exported, whole and verifiable
        code, out, _ = run("verify", arc)
        self.assertEqual(code, 0, out)
        self.assertIn("1 fichier(s) n'ont pas été pris", out)

    def test_export_requires_a_passphrase_unless_plaintext_is_asked(self):
        code, out, _ = run("export", "--home", self.home, "--ollama-models", self.ollama, "--out", self.tmp / "x")
        self.assertEqual(code, 1)
        self.assertIn("passphrase", out)
        self.assertFalse((self.tmp / "x.tar.gz.gpg").exists())

    def test_export_verify_import_plaintext_roundtrip(self):
        arc = self.tmp / "plain.tar.gz"
        code, out, _ = run("export", "--home", self.home, "--ollama-models", self.ollama, "--plaintext", "--out", arc)
        self.assertEqual(code, 0, out)
        self.assertTrue(Path(str(arc) + ".sha256").exists())
        self.assertIn("SHA-256", out)
        code, out, _ = run("verify", arc)
        self.assertEqual(code, 0, out)
        self.assertIn("OK", out)
        target = self.fresh("target-plain")
        code, out, _ = run("import", arc, "--home", target, "--ollama-models", self.tmp / "store-plain", "--dry-run")
        self.assertEqual(code, 0, out)
        self.assertIn("dry-run", out)
        self.assertEqual(list(target.iterdir()), [])           # a dry-run writes nothing, ever
        code, out, _ = run("import", arc, "--home", target, "--ollama-models", self.tmp / "store-plain")
        self.assertEqual(code, 0, out)
        self.assertIn("écrit", out)
        self.assertEqual((target / ".hermes" / "config.yaml").read_text(), "model: glm\nworkspace: /home/alice/proj\n")
        self.assertTrue((self.tmp / "store-plain" / "manifests" / "registry.ollama.ai" / "library" / "llama3" / "latest").exists())

    def test_export_verify_import_encrypted_roundtrip(self):
        arc = self.tmp / "enc.tar.gz.gpg"
        code, out, _ = run("export", "--home", self.home, "--ollama-models", self.ollama, "--out", arc,
                           "--passphrase-file", self.pw)
        self.assertEqual(code, 0, out)
        self.assertTrue(arc.exists())
        self.assertNotIn(b"ZAI_KEY", arc.read_bytes()[:4096])
        self.assertIn("chiffrée", out)
        code, out, _ = run("verify", arc, "--passphrase-file", self.wrong)
        self.assertEqual(code, 4)                               # wrong passphrase has its own exit code
        self.assertIn("passphrase", out.lower())
        code, out, _ = run("verify", arc)
        self.assertEqual(code, 1)
        self.assertIn("chiffrée", out)
        code, out, _ = run("verify", arc, "--passphrase-file", self.pw)
        self.assertEqual(code, 0, out)
        target = self.fresh("target-enc")
        code, out, _ = run("import", arc, "--home", target, "--ollama-models", self.tmp / "store-enc",
                           "--passphrase-file", self.pw)
        self.assertEqual(code, 0, out)
        self.assertEqual((target / ".hermes" / "SOUL.md").read_text(), "# soul\n")

    def test_import_tampered_archive_is_exit_2_and_writes_nothing(self):
        arc = self.tmp / "plain.tar.gz"
        raw = bytearray(arc.read_bytes())
        raw[len(raw) // 3] ^= 0x5A
        bad = self.tmp / "bad.tar.gz"
        bad.write_bytes(raw)
        target = self.fresh("target-bad")
        code, out, _ = run("import", bad, "--home", target)
        self.assertEqual(code, 2)
        self.assertIn("rien n'a été écrit", out)
        self.assertEqual(list(target.iterdir()), [])

    @unittest.skipUnless(liveness.available(), "needs /proc to detect files held open")
    def test_import_refuses_files_in_use_exit_3_then_forces(self):
        arc = self.tmp / "plain.tar.gz"
        target = self.fresh("target-open")
        code, out, _ = run("import", arc, "--home", target, "--ollama-models", self.tmp / "store-open", "--yes")
        self.assertEqual(code, 0, out)
        (target / ".hermes" / "config.yaml").write_text("local edit\n")
        db = target / ".hermes" / "kanban.db"
        conn = sqlite3.connect(db)
        conn.execute("INSERT INTO t VALUES ('local')")
        conn.commit()
        script = (
            "import os, sqlite3, sys\n"
            f"db = {str(db)!r}\n"
            "conn = sqlite3.connect(db)\n"
            "conn.execute(\"INSERT INTO t VALUES ('held')\")\n"
            "conn.commit()\n"
            "sys.stdout.write('ready\\n'); sys.stdout.flush()\n"
            "sys.stdin.readline()\n"
        )
        holder = subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(holder.stdout.readline().strip(), "ready")
            code, out, _ = run("import", arc, "--home", target, "--ollama-models", self.tmp / "store-open", "--yes")
            self.assertEqual(code, 3, out)
            self.assertIn(str(holder.pid), out)                 # the user is told which process to stop
            self.assertEqual((target / ".hermes" / "config.yaml").read_text(), "local edit\n")
            code, out, _ = run("import", arc, "--home", target, "--ollama-models", self.tmp / "store-open", "--yes", "--force")
            self.assertEqual(code, 0, out)
            self.assertEqual((target / ".hermes" / "config.yaml").read_text(), "model: glm\nworkspace: /home/alice/proj\n")
        finally:
            holder.stdin.write("\n")
            holder.stdin.close()
            holder.stdout.close()
            holder.wait(timeout=30)

    def test_import_asks_before_replacing_unless_yes(self):
        arc = self.tmp / "plain.tar.gz"
        target = self.fresh("target-ask")
        run("import", arc, "--home", target, "--ollama-models", self.tmp / "store-ask", "--yes")
        (target / ".hermes" / "config.yaml").write_text("local edit\n")
        code, out, _ = run("import", arc, "--home", target, "--ollama-models", self.tmp / "store-ask", "--assume-tty")
        self.assertEqual(code, 3)
        self.assertIn("local edit", (target / ".hermes" / "config.yaml").read_text())
        self.assertIn("--yes", out)

    def test_version(self):
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertIn(cli.TOOL_VERSION, out)


if __name__ == "__main__":
    unittest.main()
