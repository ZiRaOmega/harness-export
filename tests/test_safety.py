"""Safety contracts: the promises that protect user data.

These tests cover the failure modes that matter most — an incomplete export, a
restore that overwrites without a backup, an archive with no manifest, an
external path that must not be written, a missing gpg. They assert observable
behaviour (exit codes, files on disk, messages), not implementation details.
"""
from __future__ import annotations

import contextlib
import io
import os
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness_export import archive, cli, restore
from harness_export.scan import scan_home


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class SafetyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="hx-safety-")).resolve()
        cls.home = cls.tmp / "home"
        (cls.home / ".hermes" / "skills" / "x").mkdir(parents=True)
        (cls.home / ".hermes" / "config.yaml").write_text("model: source\n")
        (cls.home / ".hermes" / "skills" / "x" / "SKILL.md").write_text("# x\n")
        (cls.home / ".claude").mkdir()
        (cls.home / ".claude" / "settings.json").write_text("{}\n")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def fresh(self, name) -> Path:
        path = self.tmp / name
        path.mkdir()
        return path

    def plain_archive(self, name="base.tar.gz"):
        path = self.tmp / name
        result = archive.write_archive(path, scan_home(self.home, "core"),
                                       plaintext=True, source_home=self.home)
        return path, result

    # ---- incomplete export -----------------------------------------------------------------

    def test_incomplete_export_exits_5_and_the_archive_remains_verifiable(self):
        archive_path = self.tmp / "incomplete.tar.gz"
        stale_scan = scan_home(self.home, "core")
        victim = self.home / ".hermes" / "config.yaml"
        saved = victim.read_text()
        victim.unlink()
        try:
            with mock.patch.object(cli, "_scan", return_value=stale_scan):
                code, out, _ = run("export", "--home", self.home, "--profile", "core",
                                   "--out", archive_path, "--plaintext")
        finally:
            victim.write_text(saved)
        self.assertEqual(code, 5, out)
        self.assertIn("INCOMPLÈTE", out)
        self.assertIn("code de sortie 5", out)
        # The archive is still complete and verifiable: the vanished file is a warning, not corruption.
        result = archive.verify_archive(archive_path)
        self.assertTrue(result.ok, result.error)
        self.assertTrue(any(w["code"] == "FILE_VANISHED" for w in result.manifest.warnings))

    # ---- restore backups -------------------------------------------------------------------

    def test_import_backs_up_every_replaced_file_before_writing(self):
        source, _ = self.plain_archive("backup-source.tar.gz")
        target = self.fresh("backup-target")
        existing = target / ".hermes" / "config.yaml"
        existing.parent.mkdir(parents=True)
        existing.write_text("local: precious\n")
        before_mode = 0o640
        os.chmod(existing, before_mode)
        code, out, _ = run("import", source, "--home", target, "--yes")
        self.assertEqual(code, 0, out)
        self.assertEqual(existing.read_text(), "model: source\n")
        backups = list(target.glob(".harness-export-restore-backup-*"))
        self.assertEqual(len(backups), 1, backups)
        restored = backups[0] / ".hermes" / "config.yaml"
        self.assertEqual(restored.read_text(), "local: precious\n")
        self.assertEqual(oct(restored.stat().st_mode & 0o777), oct(before_mode))
        # A second import with --no-overwrite must leave the local file untouched.
        existing.write_text("local: again\n")
        code, out, _ = run("import", source, "--home", target, "--yes", "--no-overwrite")
        self.assertEqual(code, 0, out)
        self.assertEqual(existing.read_text(), "local: again\n")

    def test_custom_backup_directory_is_honoured(self):
        source, _ = self.plain_archive("backup-dir-source.tar.gz")
        target = self.fresh("backup-dir-target")
        existing = target / ".hermes" / "config.yaml"
        existing.parent.mkdir(parents=True)
        existing.write_text("keep me\n")
        backup_root = self.tmp / "my-backups"
        code, out, _ = run("import", source, "--home", target, "--yes", "--backup-dir", backup_root)
        self.assertEqual(code, 0, out)
        self.assertTrue(any(backup_root.rglob("config.yaml")), list(backup_root.rglob("*")) if backup_root.exists() else "absent")

    # ---- external paths --------------------------------------------------------------------

    def test_external_paths_are_skipped_without_allow_external(self):
        from harness_export.manifest import Manifest
        manifest = Manifest(format_version=1, tool_version="test", created="2026-01-01T00:00:00Z",
                            profile="full", encrypted=False, source_home="/src", source_user="u",
                            items=[{"path": "__external__/tmp/x", "kind": "file", "size": 3, "mode": 0o644}])
        target = self.fresh("external-target")
        plan = restore.plan_restore(manifest, target)
        self.assertEqual(plan.create, [])
        self.assertTrue(plan.skipped)
        self.assertIn("--allow-external", plan.skipped[0]["reason"])

    # ---- archives that are not what they claim to be ----------------------------------------

    def test_archive_without_a_manifest_is_reported_as_incomplete(self):
        path = self.tmp / "no-manifest.tar.gz"
        with tarfile.open(path, "w:gz") as tar:
            data = b"hello"
            info = tarfile.TarInfo("data/.hermes/config.yaml")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        result = archive.verify_archive(path)
        self.assertFalse(result.ok)
        self.assertIn("manifeste final absent", result.error or "")

    def test_extra_member_is_reported(self):
        source, result = self.plain_archive("extra-source.tar.gz")
        tampered = self.tmp / "extra.tar.gz"
        with tarfile.open(source) as original, tarfile.open(tampered, "w:gz") as rebuilt:
            for member in original.getmembers():
                data = original.extractfile(member).read() if member.isreg() else None
                rebuilt.addfile(member, io.BytesIO(data) if data is not None else None)
            payload = b"unexpected"
            info = tarfile.TarInfo("data/.hermes/unexpected.txt")
            info.size = len(payload)
            rebuilt.addfile(info, io.BytesIO(payload))
        checked = archive.verify_archive(tampered)
        self.assertFalse(checked.ok)
        self.assertIn(".hermes/unexpected.txt", checked.extra)

    # ---- missing dependency ----------------------------------------------------------------

    def test_missing_gpg_is_an_actionable_error_not_a_traceback(self):
        out = self.tmp / "needs-gpg.tar.gz"
        with mock.patch("harness_export.archive.shutil.which", return_value=None):
            with self.assertRaises(archive.ArchiveError) as caught:
                archive.write_archive(out, scan_home(self.home, "core"), "passphrase de test",
                                      source_home=self.home)
        self.assertIn("gnupg", str(caught.exception).lower())
        self.assertFalse(out.exists())
        self.assertFalse(Path(str(out) + ".gpg").exists())


if __name__ == "__main__":
    unittest.main()
