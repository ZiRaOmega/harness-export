"""End-to-end tests: the real command line, in a subprocess, on an isolated HOME.

Unit tests call functions; these start the program the way a user does, check its
exit codes, its stdout/stderr, the files it creates and the interactive menu in a
real pseudo-terminal. They are the safety net for the whole chain
scan -> export -> verify -> import.
"""
from __future__ import annotations

import json
import os
import pty
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PASS = "une passphrase de test suffisamment longue\n"


def cli(*args, home=None, timeout=120, extra_env=None):
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    if home is not None:
        env["HOME"] = str(home)
    env.pop("HARNESS_EXPORT_CONFIG", None)
    env.pop("XDG_CONFIG_HOME", None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run([sys.executable, "-m", "harness_export", *map(str, args)],
                          cwd=ROOT, capture_output=True, text=True, env=env, timeout=timeout)


def run_in_pty(args, keys, timeout=15):
    """Run the CLI in a real pseudo-terminal and type `keys` (bytes)."""
    env = dict(os.environ, PYTHONPATH=str(ROOT), TERM="xterm", LANG="C", LC_ALL="C")
    master, slave = pty.openpty()
    proc = subprocess.Popen([sys.executable, "-m", "harness_export", *map(str, args)],
                            cwd=ROOT, stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True)
    os.close(slave)
    output = b""
    deadline = time.time() + timeout
    time.sleep(0.4)
    for key in keys:
        os.write(master, key)
        time.sleep(0.3)
    while time.time() < deadline:
        ready, _, _ = select.select([master], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
        elif proc.poll() is not None:
            break
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    os.close(master)
    return proc.returncode, output.decode("utf-8", "replace")


class EndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="hx-e2e-")).resolve()
        cls.home = cls.tmp / "home"
        (cls.home / ".hermes" / "skills" / "demo").mkdir(parents=True)
        (cls.home / ".hermes" / "config.yaml").write_text("model: demo\nworkspace: /tmp/proj\n")
        (cls.home / ".hermes" / "skills" / "demo" / "SKILL.md").write_text("# demo\n")
        (cls.home / ".claude").mkdir()
        (cls.home / ".claude" / "settings.json").write_text('{"theme": "dark"}\n')
        (cls.home / ".claude" / ".credentials.json").write_text('{"token": "not-a-real-token"}\n')
        os.chmod(cls.home / ".claude" / ".credentials.json", 0o600)
        (cls.home / ".config" / "opencode").mkdir(parents=True)
        (cls.home / ".config" / "opencode" / "opencode.json").write_text("{}\n")
        cls.passphrase = cls.tmp / "pass.txt"
        cls.passphrase.write_text(PASS)
        cls.bad_passphrase = cls.tmp / "bad.txt"
        cls.bad_passphrase.write_text("fausse passphrase\n")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def fresh(self, name) -> Path:
        path = self.tmp / name
        path.mkdir()
        return path

    # ---- the module entry point -------------------------------------------------------------

    def test_module_entry_point_prints_the_version(self):
        p = cli("--version")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertRegex(p.stdout.strip(), r"^harness-export \d+\.\d+\.\d+$")

    def test_no_arguments_without_a_tty_returns_immediately_with_a_hint(self):
        p = cli(home=self.home, timeout=20)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("--help", p.stdout)
        self.assertIn("scan", p.stdout)

    # ---- the whole chain --------------------------------------------------------------------

    def test_encrypted_export_verify_import_roundtrip(self):
        archive = self.tmp / "roundtrip.tar.gz"
        p = cli("export", "--home", self.home, "--profile", "core", "--out", archive,
                "--passphrase-file", self.passphrase)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        encrypted = Path(str(archive) + ".gpg")
        sidecar = Path(str(encrypted) + ".sha256")
        self.assertTrue(encrypted.is_file())
        self.assertTrue(sidecar.is_file())
        self.assertEqual(stat.S_IMODE(encrypted.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(sidecar.stat().st_mode), 0o600)
        self.assertNotIn("not-a-real-token", encrypted.read_bytes().decode("latin-1"))

        p = cli("verify", encrypted, "--passphrase-file", self.passphrase)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("OK", p.stdout)

        target = self.fresh("roundtrip-target")
        p = cli("import", encrypted, "--home", target, "--dry-run", "--passphrase-file", self.passphrase)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(list(target.iterdir()), [], "a dry-run must not write anything")

        p = cli("import", encrypted, "--home", target, "--yes", "--passphrase-file", self.passphrase)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for rel in (".hermes/config.yaml", ".hermes/skills/demo/SKILL.md", ".claude/settings.json"):
            self.assertEqual((target / rel).read_bytes(), (self.home / rel).read_bytes(), rel)
        self.assertEqual(stat.S_IMODE((target / ".claude" / ".credentials.json").stat().st_mode), 0o600)

    def test_plaintext_export_has_no_gpg_file_and_is_a_real_gzip(self):
        out = self.tmp / "plain.tar.gz"
        p = cli("export", "--home", self.home, "--profile", "core", "--out", out, "--plaintext")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(out.is_file())
        self.assertFalse(Path(str(out) + ".gpg").exists())
        self.assertEqual(out.read_bytes()[:2], b"\x1f\x8b")
        p = cli("verify", out)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_export_into_a_directory_picks_a_dated_name(self):
        outdir = self.fresh("export-dir")
        p = cli("export", "--home", self.home, "--profile", "core", "--out", outdir, "--plaintext")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        produced = sorted(path.name for path in outdir.iterdir())
        self.assertEqual(len(produced), 2, produced)
        self.assertRegex(produced[0], r"^harness-export-\d{8}-\d{6}(\.tar\.gz)?$")
        self.assertEqual(produced[1], produced[0] + ".sha256")

    def test_dry_run_export_writes_nothing(self):
        out = self.tmp / "dry.tar.gz"
        p = cli("export", "--home", self.home, "--profile", "core", "--out", out, "--dry-run")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("dry-run", p.stdout)
        self.assertFalse(out.exists())
        self.assertFalse(Path(str(out) + ".gpg").exists())

    def test_tampered_archive_is_refused_with_exit_2_and_nothing_written(self):
        source = self.tmp / "to-tamper.tar.gz"
        p = cli("export", "--home", self.home, "--profile", "core", "--out", source, "--plaintext")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        raw = bytearray(source.read_bytes())
        raw[-120] ^= 0x01
        source.write_bytes(bytes(raw))
        target = self.fresh("tampered-target")
        p = cli("import", source, "--home", target, "--yes")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertEqual(list(target.iterdir()), [])

    def test_wrong_passphrase_is_exit_4(self):
        archive = self.tmp / "wrong-pass.tar.gz"
        p = cli("export", "--home", self.home, "--profile", "core", "--out", archive,
                "--passphrase-file", self.passphrase)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        p = cli("verify", str(archive) + ".gpg", "--passphrase-file", self.bad_passphrase)
        self.assertEqual(p.returncode, 4, p.stdout + p.stderr)

    def test_missing_archive_is_a_clean_error_not_a_traceback(self):
        p = cli("verify", self.tmp / "does-not-exist.tar.gz", "--passphrase-file", self.passphrase)
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn("Traceback", p.stderr)
        self.assertIn("erreur", (p.stdout + p.stderr).lower())

    def test_scan_json_is_machine_readable(self):
        p = cli("scan", "--home", self.home, "--profile", "core", "--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        payload = json.loads(p.stdout)
        self.assertEqual(payload["profile"], "core")
        self.assertTrue(any(i["harness"] == "hermes-agent" for i in payload["items"]))

    # ---- the user catalog -------------------------------------------------------------------

    def test_catalog_lifecycle_through_the_cli(self):
        home = self.fresh("catalog-home")
        p = cli("catalog", "--home", home, "add", "demo-tool", "--path", ".demo-tool",
                "--name", "Demo Tool", "--rule", "skills/**=skills")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        p = cli("catalog", "--home", home, "list")
        self.assertIn("demo-tool", p.stdout)
        self.assertIn("~/.demo-tool", p.stdout)
        p = cli("list", "--home", home, "--markdown")
        self.assertIn("`demo-tool`", p.stdout)
        p = cli("catalog", "--home", home, "remove", "demo-tool")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        p = cli("catalog", "--home", home, "list")
        self.assertNotIn("demo-tool", p.stdout)

    # ---- the interactive menu, in a real terminal -------------------------------------------

    def test_menu_exits_cleanly(self):
        code, output = run_in_pty(["--lang", "en"], [b"0\n"])
        self.assertEqual(code, 0, output)
        self.assertIn("What would you like to do?", output)
        self.assertIn("Goodbye.", output)

    def test_menu_rejects_an_invalid_choice_then_exits(self):
        code, output = run_in_pty(["--lang", "fr"], [b"9\n", b"0\n"])
        self.assertEqual(code, 0, output)
        self.assertIn("Saisissez 1, 2 ou 0.", output)
        self.assertIn("Au revoir.", output)

    def test_menu_in_french_when_forced(self):
        code, output = run_in_pty(["--lang", "fr"], [b"0\n"])
        self.assertEqual(code, 0, output)
        self.assertIn("Créer une sauvegarde chiffrée", output)


if __name__ == "__main__":
    unittest.main()
