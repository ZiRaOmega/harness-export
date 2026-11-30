"""inspect, diff, doctor and export --verify: seeing inside, proving a migration,
preflighting a machine."""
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

from harness_export import archive, cli


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class Fixture(unittest.TestCase):
    """One HOME with a settings file, a skill, a live SQLite database and a symlink."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hx-inspect-")).resolve()
        self.home = self.tmp / "home"
        (self.home / ".hermes" / "skills" / "x").mkdir(parents=True)
        (self.home / ".hermes" / "config.yaml").write_text("model: one\n")
        (self.home / ".hermes" / "skills" / "x" / "SKILL.md").write_text("# skill\n")
        os.symlink("config.yaml", self.home / ".hermes" / "config-link")
        db = sqlite3.connect(self.home / ".hermes" / "state.db")
        db.execute("create table t (id integer primary key, v text)")
        db.execute("insert into t (v) values ('one')")
        db.commit()
        db.close()
        self.ollama = self.tmp / "ollama"
        self.ollama.mkdir()
        self.pw = self.tmp / "passphrase.txt"
        self.pw.write_text("passphrase de test\n")
        self.arc = self.tmp / "a.tar.gz"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def export(self, out, *extra, encrypted=False):
        args = ["export", "--home", self.home, "--only", "hermes-agent,claude-code",
                "--ollama-models", self.ollama, "--out", out]
        args += ["--passphrase-file", self.pw] if encrypted else ["--plaintext"]
        code, text, err = run(*args, *extra)
        self.assertEqual(code, 0, text + err)
        return out

    def make_archive(self):
        return self.export(self.arc)


class InspectTest(Fixture):
    def test_text_inventory_names_harnesses_files_and_database(self):
        self.make_archive()
        code, text, _ = run("inspect", self.arc)
        self.assertEqual(code, 0, text)
        self.assertIn("archive en clair", text)
        self.assertIn("hermes-agent", text)
        self.assertIn("par harness", text)
        self.assertIn("par catégorie", text)
        self.assertNotIn("fichiers (", text)          # the file list needs --files

    def test_files_lists_every_member_and_the_link_target(self):
        self.make_archive()
        code, text, _ = run("inspect", self.arc, "--files")
        self.assertEqual(code, 0, text)
        self.assertIn(".hermes/config.yaml", text)
        self.assertIn(".hermes/config-link -> config.yaml", text)
        self.assertIn(".hermes/state.db", text)

    def test_json_is_machine_readable_and_hides_items_by_default(self):
        self.make_archive()
        code, text, _ = run("inspect", self.arc, "--json")
        self.assertEqual(code, 0, text)
        data = json.loads(text)
        self.assertEqual(data["profile"], "full")
        self.assertTrue(data["encrypted"] is False)
        self.assertNotIn("items", data)
        self.assertEqual(data["counts"]["files"], 3)
        code, text, _ = run("inspect", self.arc, "--json", "--files")
        self.assertEqual(len(json.loads(text)["items"]), 4)   # 3 files + 1 link

    def test_harness_filter_only_keeps_its_members(self):
        self.make_archive()
        code, text, _ = run("inspect", self.arc, "--files", "--harness", "hermes-agent")
        self.assertEqual(code, 0, text)
        self.assertIn(".hermes/config.yaml", text)
        code, text, _ = run("inspect", self.arc, "--harness", "does-not-exist")
        self.assertEqual(code, 1)
        self.assertIn("aucun fichier", text)

    def test_wrong_passphrase_is_exit_4(self):
        encrypted = self.export(self.tmp / "enc.tar.gz", encrypted=True)
        bad = self.tmp / "bad.txt"
        bad.write_text("not the passphrase\n")
        code, text, _ = run("inspect", str(encrypted) + ".gpg", "--passphrase-file", bad)
        self.assertEqual(code, 4, text)
        self.assertIn("passphrase erronée", text)

    def test_missing_archive_is_a_clean_error(self):
        code, text, _ = run("inspect", self.tmp / "absent.tar.gz")
        self.assertEqual(code, 1)
        self.assertIn("erreur", text)

    def test_the_real_program_answers_in_a_subprocess(self):
        self.make_archive()
        env = {k: v for k, v in os.environ.items()
               if k not in ("HARNESS_EXPORT_CONFIG", "XDG_CONFIG_HOME")}
        env["HOME"] = str(self.home)
        proc = subprocess.run([sys.executable, "-m", "harness_export", "inspect", str(self.arc), "--json"],
                              capture_output=True, text=True, env=env, cwd=str(Path(__file__).resolve().parents[1]))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["source_user"], __import__("getpass").getuser())


class DiffArchivesTest(Fixture):
    def test_two_archives_report_added_removed_and_modified(self):
        first = self.make_archive()
        (self.home / ".hermes" / "config.yaml").write_text("model: two\n")
        (self.home / ".hermes" / "skills" / "x" / "SKILL.md").unlink()
        (self.home / ".hermes" / "new.txt").write_text("new\n")
        second = self.export(self.tmp / "b.tar.gz")
        code, text, _ = run("diff", first, second, "--json")
        self.assertEqual(code, 6, text)
        data = json.loads(text)
        self.assertEqual([c["path"] for c in data["added"]], [".hermes/new.txt"])
        self.assertEqual([c["path"] for c in data["removed"]], [".hermes/skills/x/SKILL.md"])
        self.assertIn(".hermes/config.yaml", [c["path"] for c in data["modified"]])
        self.assertIn("contenu", [c["reason"] for c in data["modified"]])

    def test_identical_archive_is_exit_0(self):
        first = self.make_archive()
        code, text, _ = run("diff", first, first)
        self.assertEqual(code, 0, text)
        self.assertIn("aucune différence", text)

    def test_an_encrypted_archive_and_a_plaintext_one_can_be_compared(self):
        first = self.make_archive()
        second = self.export(self.tmp / "enc.tar.gz", encrypted=True)
        code, text, _ = run("diff", first, str(second) + ".gpg", "--passphrase-file", self.pw)
        self.assertIn(code, (0, 6), text)
        self.assertIn("→", text)

    def test_a_single_target_is_required(self):
        first = self.make_archive()
        code, text, _ = run("diff", first)
        self.assertEqual(code, 1)
        self.assertIn("seconde archive", text)
        code, text, _ = run("diff", first, first, "--home", self.home)
        self.assertEqual(code, 1)
        self.assertIn("une seule cible", text)

    def test_a_missing_home_is_refused_instead_of_reporting_everything_missing(self):
        first = self.make_archive()
        code, text, _ = run("diff", first, "--home", self.tmp / "absent")
        self.assertEqual(code, 1)
        self.assertIn("n'est pas un dossier", text)


class DiffHomeTest(Fixture):
    def test_a_matching_home_has_no_difference(self):
        self.make_archive()
        code, text, _ = run("diff", self.arc, "--home", self.home)
        self.assertEqual(code, 0, text)
        self.assertIn("cette machine correspond", text)

    def test_missing_changed_and_permission_differences_are_named(self):
        self.make_archive()
        (self.home / ".hermes" / "skills" / "x" / "SKILL.md").unlink()
        (self.home / ".hermes" / "config.yaml").write_text("model: two\n")   # same size, new content
        code, text, _ = run("diff", self.arc, "--home", self.home, "--json")
        self.assertEqual(code, 6, text)
        data = json.loads(text)
        self.assertEqual([c["path"] for c in data["removed"]], [".hermes/skills/x/SKILL.md"])
        reasons = {c["path"]: c["reason"] for c in data["modified"]}
        self.assertEqual(reasons[".hermes/config.yaml"], "contenu")

    def test_permission_only_change_is_reported_as_droits(self):
        self.make_archive()
        target = self.home / ".hermes" / "skills" / "x" / "SKILL.md"
        os.chmod(target, 0o600)
        code, text, _ = run("diff", self.arc, "--home", self.home, "--json")
        self.assertEqual(code, 6, text)
        data = json.loads(text)
        self.assertIn("droits", [c["reason"] for c in data["modified"]])

    def test_a_changed_symlink_target_is_reported(self):
        self.make_archive()
        link = self.home / ".hermes" / "config-link"
        link.unlink()
        os.symlink("state.db", link)
        code, text, _ = run("diff", self.arc, "--home", self.home, "--json")
        self.assertEqual(code, 6, text)
        data = json.loads(text)
        self.assertIn("lien", [c["reason"] for c in data["modified"]])

    def test_a_live_sqlite_database_is_skipped_with_a_reason(self):
        self.make_archive()
        code, text, _ = run("diff", self.arc, "--home", self.home, "--json")
        data = json.loads(text)
        self.assertIn("SQLite", json.dumps(data["skipped"]))
        self.assertEqual(data["identical"], 3)      # config, skill, link; the database is not guessed


class DoctorTest(Fixture):
    def test_json_shape_and_success_on_a_healthy_machine(self):
        code, text, _ = run("doctor", "--home", self.home, "--out-dir", self.tmp, "--json")
        self.assertEqual(code, 0, text)
        data = json.loads(text)
        self.assertTrue(data["ok"])
        names = [c["name"] for c in data["checks"]]
        self.assertEqual(names[:2], ["Python", "gpg"])
        self.assertTrue(all("status" in c and "detail" in c for c in data["checks"]))

    def test_missing_gpg_is_an_error_with_a_fix(self):
        with mock.patch("harness_export.doctor.shutil.which", return_value=None):
            code, text, _ = run("doctor", "--home", self.home, "--out-dir", self.tmp)
        self.assertEqual(code, 1, text)
        self.assertIn("[ERREUR] gpg", text)
        self.assertIn("GnuPG", text)

    def test_a_missing_home_is_an_error_not_a_traceback(self):
        code, text, _ = run("doctor", "--home", self.tmp / "absent", "--out-dir", self.tmp)
        self.assertEqual(code, 1, text)
        self.assertIn("[ERREUR] HOME", text)

    def test_an_invalid_user_catalog_is_reported(self):
        config = self.home / ".config" / "harness-export" / "harnesses.json"
        config.parent.mkdir(parents=True)
        config.write_text("{not json")
        code, text, _ = run("doctor", "--home", self.home, "--out-dir", self.tmp)
        self.assertEqual(code, 1, text)
        self.assertIn("catalogue utilisateur", text)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can write anywhere")
    def test_an_unwritable_output_directory_is_an_error(self):
        out = self.tmp / "readonly"
        out.mkdir()
        os.chmod(out, 0o500)
        try:
            code, text, _ = run("doctor", "--home", self.home, "--out-dir", out)
        finally:
            os.chmod(out, 0o700)
        self.assertEqual(code, 1, text)
        self.assertIn("[ERREUR] sortie", text)


class ExportVerifyTest(Fixture):
    def test_a_good_archive_is_read_back_and_checked(self):
        code, text, _ = run("export", "--home", self.home, "--only", "hermes-agent",
                            "--ollama-models", self.ollama, "--plaintext",
                            "--out", self.tmp / "v.tar.gz", "--verify")
        self.assertEqual(code, 0, text)
        self.assertIn("vérifiée", text)

    def test_a_bad_write_is_exit_2(self):
        with mock.patch("harness_export.archive.verify_archive",
                        return_value=archive.VerifyResult(error="simulé")):
            code, text, _ = run("export", "--home", self.home, "--only", "hermes-agent",
                                "--ollama-models", self.ollama, "--plaintext",
                                "--out", self.tmp / "bad.tar.gz", "--verify")
        self.assertEqual(code, 2, text)
        self.assertIn("archive INVALIDE", text)


if __name__ == "__main__":
    unittest.main()
