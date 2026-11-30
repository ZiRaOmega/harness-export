"""Regression tests for bugs that actually happened.

Each test names the failure it pins so a future refactor cannot silently bring it
back. They are deliberately end-to-end where the bug was visible to the user
(exit codes, printed warnings, catalog files on disk).
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness_export import archive, cli, liveness, restore, usercatalog
from tests.helpers import make_fake_home


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class RegressionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="hx-regressions-")).resolve()
        cls.home = make_fake_home(str(cls.tmp / "home"))
        res = __import__("harness_export.scan", fromlist=["scan_home"]).scan_home(cls.home, "core")
        cls.arc = cls.tmp / "valid.tar.gz"
        cls.manifest = archive.write_archive(cls.arc, res, plaintext=True, source_home=cls.home).manifest

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def fresh(self, name) -> Path:
        path = self.tmp / name
        path.mkdir()
        return path

    # ---- 2026-11: an explicit --home was redirected by an ambient XDG_CONFIG_HOME

    def test_explicit_home_wins_over_ambient_xdg_for_the_user_catalog(self):
        home = self.fresh("xdg-home")
        xdg = self.fresh("xdg-elsewhere")
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}, clear=False):
            code, out, _ = run("catalog", "--home", home, "add", "mytool",
                               "--path", ".mytool", "--name", "My Tool")
            self.assertEqual(code, 0, out)
            code, out, _ = run("catalog", "--home", home, "list")
        self.assertEqual(code, 0)
        self.assertIn("mytool", out)
        self.assertTrue((home / ".config" / "harness-export" / "harnesses.json").is_file())
        self.assertFalse((xdg / "harness-export" / "harnesses.json").exists())

    # ---- 2026-11: the /proc portability warning was computed but never printed

    def test_restore_plan_warnings_are_actually_shown_to_the_user(self):
        target = self.fresh("warn-target")
        with mock.patch.object(liveness, "available", return_value=False):
            code, out, _ = run("import", self.arc, "--home", target, "--dry-run")
        self.assertEqual(code, 0, out)
        self.assertIn("indisponible sur ce système", out)
        self.assertIn("arrêtez vos agents", out)

    # ---- 2026-11: a corrupted manifest surfaced as a generic error (exit 1), not an invalid archive

    def test_corrupted_archive_is_exit_2_for_verify_and_import(self):
        broken = self.tmp / "broken.tar.gz"
        shutil.copyfile(self.arc, broken)
        raw = bytearray(broken.read_bytes())
        raw[len(raw) // 2:] = b""
        broken.write_bytes(bytes(raw))
        code, out, _ = run("verify", broken)
        self.assertEqual(code, 2, out)
        self.assertIn("INVALIDE", out)
        target = self.fresh("broken-target")
        code, out, _ = run("import", broken, "--home", target, "--yes")
        self.assertEqual(code, 2, out)
        self.assertEqual(list(target.iterdir()), [])

    def test_a_wrong_passphrase_is_exit_4_and_never_writes(self):
        gnupg = tempfile.mkdtemp(prefix="hx-reg-gpg-")
        try:
            with mock.patch.dict(os.environ, {"GNUPGHOME": gnupg}, clear=False):
                arc = self.tmp / "enc.tar.gz"
                good = self.tmp / "good.txt"
                good.write_text("une passphrase assez longue\n")
                bad = self.tmp / "bad.txt"
                bad.write_text("mauvaise passphrase\n")
                code, out, _ = run("export", "--home", self.home, "--profile", "core",
                                   "--out", arc, "--passphrase-file", good)
                self.assertEqual(code, 0, out)
                code, out, _ = run("verify", str(arc) + ".gpg", "--passphrase-file", bad)
                self.assertEqual(code, 4, out)
                target = self.fresh("wrong-pass-target")
                code, out, _ = run("import", str(arc) + ".gpg", "--home", target,
                                   "--yes", "--passphrase-file", bad)
                self.assertEqual(code, 4, out)
                self.assertEqual(list(target.iterdir()), [])
        finally:
            shutil.rmtree(gnupg, ignore_errors=True)

    # ---- 2026-11: `--lang` was only understood before the subcommand

    def test_language_errors_and_positions_are_stable(self):
        code, out, _ = run("--lang", "de", "--help")
        self.assertEqual(code, 1)
        code, out, _ = run("export", "--help", "--lang", "fr")
        self.assertEqual(code, 0)
        self.assertIn("Créer une archive chiffrée", out)

    # ---- 2026-11: a malformed --rule crashed instead of being refused

    def test_catalog_rule_without_equals_is_refused_and_writes_nothing(self):
        home = self.fresh("bad-rule")
        code, out, _ = run("--lang", "fr", "catalog", "--home", home, "add", "x",
                           "--path", ".x", "--rule", "broken")
        self.assertEqual(code, 1, out)
        self.assertIn("règle invalide", out)
        self.assertFalse((home / ".config" / "harness-export" / "harnesses.json").exists())

    def test_catalog_remove_of_unknown_id_is_exit_1(self):
        home = self.fresh("remove-unknown")
        code, out, _ = run("catalog", "--home", home, "remove", "ghost")
        self.assertEqual(code, 1, out)

    # ---- 2026-11: an interrupted export could leave a .partial file behind

    def test_failed_export_leaves_no_partial_file(self):
        outdir = self.fresh("readonly-out")
        os.chmod(outdir, stat.S_IRUSR | stat.S_IXUSR)
        try:
            code, out, _ = run("export", "--home", self.home, "--profile", "core",
                               "--out", outdir / "x.tar.gz", "--plaintext")
        finally:
            os.chmod(outdir, stat.S_IRWXU)
        self.assertNotEqual(code, 0)
        self.assertEqual([p.name for p in outdir.iterdir()], [])

    # ---- 2026-11: restore guards must stay reachable from the CLI

    def test_restore_refuses_root_and_insufficient_disk_with_exit_3(self):
        target = self.fresh("guarded")
        with mock.patch.object(restore.os, "geteuid", return_value=0):
            code, out, _ = run("import", self.arc, "--home", target, "--yes")
        self.assertEqual(code, 3, out)
        self.assertIn("root", out.lower())
        with mock.patch("harness_export.restore.shutil.disk_usage",
                        return_value=SimpleNamespace(total=0, used=0, free=0)):
            code, out, _ = run("import", self.arc, "--home", target, "--yes")
        self.assertEqual(code, 3, out)
        self.assertIn("espace disque insuffisant", out.lower())
        self.assertEqual(list(target.iterdir()), [])

    def test_no_overwrite_keeps_an_existing_file_intact(self):
        target = self.fresh("no-overwrite")
        existing = target / ".hermes" / "config.yaml"
        existing.parent.mkdir()
        existing.write_text("local: keep\n")
        code, out, _ = run("import", self.arc, "--home", target, "--yes", "--no-overwrite")
        self.assertEqual(code, 0, out)
        self.assertEqual(existing.read_text(), "local: keep\n")

    # ---- 2026-11: process names are not always "python3"

    def test_process_name_detection_does_not_assume_python3(self):
        if liveness.available():
            name = liveness._name(os.getpid())
            self.assertTrue(name.startswith("python"), name)
        # An unreadable /proc entry falls back to the pid, never to a hard-coded name.
        self.assertEqual(liveness._name(2 ** 22), str(2 ** 22))

    # ---- 2026-11: empty selections must fail loudly, not produce an empty archive

    def test_export_with_no_matching_item_is_exit_1_and_writes_nothing(self):
        out = self.tmp / "empty.tar.gz"
        code, printed, _ = run("export", "--home", self.home, "--only", "does-not-exist",
                               "--out", out, "--plaintext")
        self.assertEqual(code, 1, printed)
        self.assertFalse(out.exists())
        self.assertFalse(Path(str(out) + ".gpg").exists())

    # ---- 2026-11: scan --json is a machine contract used by scripts

    def test_scan_json_keeps_its_top_level_keys(self):
        code, out, _ = run("scan", "--home", self.home, "--profile", "core", "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        for key in ("profile", "items", "excluded", "warnings", "git_repos", "empty_dirs"):
            self.assertIn(key, payload)
        self.assertTrue(payload["items"])

    # ---- 2026-11: a user catalog with a bad entry must not hide the good ones

    def test_invalid_user_entry_is_reported_and_valid_ones_still_load(self):
        home = self.fresh("mixed-catalog")
        path = home / ".config" / "harness-export" / "harnesses.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"version": 1, "harnesses": [
            {"id": "good", "name": "Good", "roots": [".good"]},
            {"id": "bad", "name": "", "roots": ["../escape"]},
        ]}), encoding="utf-8")
        loaded = usercatalog.load(home=home)
        self.assertEqual([e["id"] for e in loaded["harnesses"]], ["good"])
        self.assertTrue(loaded["errors"])


if __name__ == "__main__":
    unittest.main()
