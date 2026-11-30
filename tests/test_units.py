"""Unit tests for the small, individually fragile pieces.

They complement the functional and end-to-end suites: here every branch that is
cheap to isolate (formatting, passphrase sources, SQLite snapshots, catalog
validation, liveness parsing) is exercised without building a whole archive.
"""
from __future__ import annotations

import os
import sqlite3
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness_export import archive, catalog, cli, content, liveness, manifest, usercatalog
from harness_export.scan import scan_home


class FormattingTest(unittest.TestCase):
    def test_human_units(self):
        self.assertEqual(cli.human(0), "0 o")
        self.assertEqual(cli.human(1023), "1023 o")
        self.assertEqual(cli.human(1024), "1 Kio")
        self.assertEqual(cli.human(1024 * 1024), "1 Mio")
        self.assertEqual(cli.human(1536), "1.5 Kio")

    def test_thousands_separator_uses_spaces(self):
        self.assertEqual(cli._int(1234567), "1 234 567")
        self.assertEqual(cli._int(0), "0")

    def test_exclusion_reasons_are_translated(self):
        self.assertIn("jamais exporté", cli._reason("never exported (recreated automatically)"))
        self.assertEqual(cli._reason("something else"), "something else")


class PassphraseTest(unittest.TestCase):
    def args(self, **overrides):
        base = dict(plaintext=False, passphrase_file=None, passphrase_fd=None, assume_tty=False)
        base.update(overrides)
        return SimpleNamespace(**base)

    def test_plaintext_needs_no_passphrase(self):
        self.assertIsNone(cli._passphrase(self.args(plaintext=True), confirm=True))

    def test_reads_the_first_line_of_a_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write("ma passphrase\nseconde ligne\n")
            path = handle.name
        try:
            self.assertEqual(cli._passphrase(self.args(passphrase_file=path), confirm=False), "ma passphrase")
        finally:
            os.unlink(path)

    def test_reads_from_a_file_descriptor(self):
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"depuis un descripteur\n")
        os.close(write_fd)
        try:
            self.assertEqual(cli._passphrase(self.args(passphrase_fd=read_fd), confirm=False),
                             "depuis un descripteur")
        finally:
            os.close(read_fd)

    def test_non_interactive_without_source_is_a_clear_error(self):
        with mock.patch.object(cli.sys, "stdin", SimpleNamespace(isatty=lambda: False)):
            with self.assertRaises(archive.ArchiveError) as caught:
                cli._passphrase(self.args(), confirm=True)
        self.assertIn("--passphrase-file", str(caught.exception))

    def test_confirmation_mismatch_and_short_passphrase_are_refused(self):
        tty = SimpleNamespace(isatty=lambda: True)
        with mock.patch.object(cli.sys, "stdin", tty), \
                mock.patch.object(cli.getpass, "getpass", side_effect=["aaaaaaaa", "bbbbbbbb"]):
            with self.assertRaises(archive.ArchiveError) as caught:
                cli._passphrase(self.args(), confirm=True)
        self.assertIn("diffèrent", str(caught.exception))
        with mock.patch.object(cli.sys, "stdin", tty), \
                mock.patch.object(cli.getpass, "getpass", side_effect=["court", "court"]):
            with self.assertRaises(archive.ArchiveError) as caught:
                cli._passphrase(self.args(), confirm=True)
        self.assertIn("trop courte", str(caught.exception))


class ContentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hx-content-"))

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_sqlite_is_detected_by_magic_not_extension(self):
        database = self.tmp / "store.bin"
        connection = sqlite3.connect(database)
        connection.execute("CREATE TABLE t (v TEXT)")
        connection.commit()
        connection.close()
        self.assertTrue(content.is_sqlite(database))
        plain = self.tmp / "plain.db"
        plain.write_text("not a database\n")
        self.assertFalse(content.is_sqlite(plain))
        self.assertFalse(content.is_sqlite(self.tmp / "missing"))

    def test_quick_check_accepts_a_valid_database_and_reports_a_corrupt_one(self):
        good = self.tmp / "good.db"
        connection = sqlite3.connect(good)
        connection.execute("CREATE TABLE t (v TEXT)")
        connection.commit()
        connection.close()
        self.assertIsNone(content.sqlite_quick_check(good))
        bad = self.tmp / "bad.db"
        bad.write_bytes(b"SQLite format 3\x00" + b"\x00" * 200)
        self.assertIsNotNone(content.sqlite_quick_check(bad))

    def test_snapshot_copies_the_committed_rows(self):
        source = self.tmp / "source.db"
        connection = sqlite3.connect(source)
        connection.execute("CREATE TABLE t (v TEXT)")
        connection.execute("INSERT INTO t VALUES ('committed')")
        connection.commit()
        destination = self.tmp / "copy.db"
        self.assertEqual(content.snapshot_sqlite(source, destination), "backup")
        check = sqlite3.connect(destination)
        try:
            self.assertEqual(check.execute("SELECT v FROM t").fetchone()[0], "committed")
        finally:
            check.close()
        connection.close()

    def test_snapshot_reports_a_non_database(self):
        broken = self.tmp / "broken.db"
        broken.write_bytes(b"definitely not sqlite")
        with self.assertRaises(content.SnapshotError):
            content.snapshot_sqlite(broken, self.tmp / "out.db")


class LivenessTest(unittest.TestCase):
    @unittest.skipUnless(liveness.available(), "needs /proc to inspect open descriptors")
    def test_open_files_finds_a_file_held_by_this_process(self):
        handle = tempfile.NamedTemporaryFile(delete=False)
        handle.write(b"x")
        handle.flush()
        path = handle.name
        try:
            found = liveness.open_files([path], include_self=True)
            self.assertIn(path, found)
            self.assertEqual(found[path][0]["pid"], os.getpid())
            self.assertEqual(liveness.open_files([path], include_self=False), {})
        finally:
            handle.close()
            os.unlink(path)

    def test_open_files_ignores_directories_and_missing_paths(self):
        self.assertEqual(liveness.open_files(["/nonexistent/file"]), {})


class ManifestTest(unittest.TestCase):
    def test_new_manifest_copies_the_scan_metadata(self):
        scan = SimpleNamespace(profile="core", excluded=[{"path": "x"}], warnings=[{"code": "W"}],
                               empty_dirs=[".empty"], git_repos=[{"path": ".repo"}], dir_modes={".vault": 0o700})
        result = manifest.new_manifest(scan, "/home/source", encrypted=True)
        self.assertEqual(result.profile, "core")
        self.assertEqual(result.excluded, [{"path": "x"}])
        self.assertEqual(result.warnings, [{"code": "W"}])
        self.assertEqual(result.empty_dirs, [".empty"])
        self.assertEqual(result.git_repos, [{"path": ".repo"}])
        self.assertEqual(result.dir_modes, {".vault": 0o700})
        self.assertTrue(result.encrypted)
        self.assertGreaterEqual(result.format_version, 1)


class UserCatalogValidationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hx-unit-catalog-"))
        self.path = self.tmp / "harnesses.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def entry(self, **overrides):
        base = {"id": "tool", "name": "Tool", "roots": [".tool"]}
        base.update(overrides)
        return base

    def test_doc_url_must_be_http_without_credentials(self):
        for url in ("ftp://example.test/x", "https://user:pass@example.test/x", "not a url", 42):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    usercatalog.add(self.entry(doc_url=url), path=self.path)
        usercatalog.add(self.entry(doc_url="https://example.test/docs"), path=self.path)
        self.assertEqual(usercatalog.load(path=self.path)["harnesses"][0]["doc_url"],
                         "https://example.test/docs")

    def test_structural_errors_are_refused(self):
        cases = [
            self.entry(unknown="x"),
            {"id": "tool", "roots": [".tool"]},
            self.entry(id="Bad_ID"),
            self.entry(name="  "),
            self.entry(roots=".tool"),
            self.entry(roots=[]),
            self.entry(roots=[f".r{n}" for n in range(33)]),
            self.entry(roots=["/absolute"]),
            self.entry(roots=[".a/../b"]),
            self.entry(roots=[""]),
            self.entry(rules=[["only-one"]]),
            self.entry(rules=[["x/**", "not-a-category"]]),
            self.entry(rules="nope"),
        ]
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    usercatalog.add(case, path=self.path)
        self.assertFalse(self.path.exists())

    def test_duplicate_json_keys_are_rejected_as_a_whole_document(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text('{"version": 1, "version": 1, "harnesses": []}', encoding="utf-8")
        loaded = usercatalog.load(path=self.path)
        self.assertEqual(loaded["harnesses"], [])
        self.assertTrue(loaded["errors"])

    def test_add_and_remove_refuse_a_corrupt_existing_catalog(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(ValueError):
            usercatalog.add(self.entry(), path=self.path)
        with self.assertRaises(ValueError):
            usercatalog.remove("tool", path=self.path)
        self.assertEqual(self.path.read_text(encoding="utf-8"), "{not json")

    def test_remove_unknown_id_is_false_without_rewriting(self):
        usercatalog.add(self.entry(), path=self.path)
        before = self.path.read_bytes()
        self.assertFalse(usercatalog.remove("other", path=self.path))
        self.assertEqual(self.path.read_bytes(), before)


class ClassificationTest(unittest.TestCase):
    def test_never_export_categories_win_over_any_rule(self):
        # Why: lock/tmp/sqlite-sidecar must never become exportable, whatever the profile.
        self.assertEqual(catalog.classify_rel(".x/.run.lock")[1], "lock")
        self.assertEqual(catalog.classify_rel(".x/state.db-wal")[1], "sqlite-sidecar")
        self.assertEqual(catalog.classify_rel(".x/a.tmp")[1], "transient")

    def test_unknown_paths_are_extra(self):
        harness_id, category, _ = catalog.classify_rel(".unclaimed/path.txt")
        self.assertEqual((harness_id, category), ("extra", "data"))


class ScanOptionsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hx-unit-scan-"))
        self.home = self.tmp / "home"
        (self.home / ".hermes").mkdir(parents=True)
        (self.home / ".hermes" / "config.yaml").write_text("a: 1\n")
        (self.home / ".hermes" / "skills").mkdir()
        (self.home / ".hermes" / "skills" / "keep.md").write_text("k\n")
        (self.home / ".hermes" / "skills" / "skip.log").write_text("s\n")
        self.outside = self.tmp / "outside"
        self.outside.mkdir()
        (self.outside / "note.txt").write_text("n\n")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_only_exclude_and_external_include(self):
        result = scan_home(self.home, "core", only={"hermes-agent"},
                           extra_excludes=["*.log"], extra_includes=[str(self.outside)],
                           ollama_models=str(self.tmp / "no-ollama"))
        paths = {item.path for item in result.items}
        self.assertIn(".hermes/config.yaml", paths)
        self.assertIn(".hermes/skills/keep.md", paths)
        self.assertNotIn(".hermes/skills/skip.log", paths)
        self.assertTrue(any(p.startswith("__external__") and p.endswith("note.txt") for p in paths))
        self.assertEqual({item.harness for item in result.items if not item.path.startswith("__external__")},
                         {"hermes-agent"})

    def test_unknown_only_selection_is_empty_not_an_error(self):
        result = scan_home(self.home, "core", only={"does-not-exist"}, ollama_models=str(self.tmp / "no-ollama"))
        self.assertEqual(result.items, [])

    def test_every_item_carries_a_reason_when_excluded(self):
        result = scan_home(self.home, "core", ollama_models=str(self.tmp / "no-ollama"))
        for item in result.excluded:
            self.assertTrue(item["reason"], item)


class ArchiveErrorsTest(unittest.TestCase):
    def test_a_non_archive_file_is_an_integrity_error_not_a_crash(self):
        with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as handle:
            handle.write(b"this is not a tar archive")
            path = handle.name
        try:
            # The verifier reports instead of raising, but the message must name the real
            # problem: a file that is neither gzip nor OpenPGP is not an archive at all.
            result = archive.verify_archive(path)
            self.assertFalse(result.ok)
            self.assertIn("pas une archive", result.error or "")
            result = archive.verify_archive(path, "a passphrase")
            self.assertFalse(result.ok)
            self.assertIn("OpenPGP", result.error or "")
        finally:
            os.unlink(path)

    def test_reading_a_manifest_from_a_missing_archive_fails_cleanly(self):
        # The library surfaces the OSError; the CLI turns it into "erreur : ..." and exit 1.
        with self.assertRaises(OSError):
            archive.read_manifest("/nonexistent/archive.tar.gz", "passphrase")


class _SlowGpg:
    """A gpg process that has not exited yet when tarfile rejects its first bytes."""

    def __init__(self, message: bytes):
        self.returncode = None
        self._hx_stderr = tempfile.TemporaryFile()
        self._hx_stderr.write(message)
        self._hx_stderr.flush()
        self._hx_stderr.seek(0)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        time.sleep(0.05)
        self.returncode = 2
        return 2


class StreamErrorTest(unittest.TestCase):
    def test_a_wrong_passphrase_is_recognised_even_if_gpg_exits_late(self):
        # Why: on a slow runner tarfile fails before gpg writes "Bad session key"; the user
        # must still see "wrong passphrase" (exit 4), never "invalid archive" (exit 2).
        proc = _SlowGpg(b"gpg: decryption failed: Bad session key\n")
        with self.assertRaises(archive.WrongPassphrase):
            raise archive._stream_error(tarfile.ReadError("not a gzip file"), proc, wait=5)

    def test_another_gpg_failure_stays_an_integrity_error(self):
        proc = _SlowGpg(b"gpg: invalid packet (ctb=00)\n")
        with self.assertRaises(archive.IntegrityError):
            raise archive._stream_error(tarfile.ReadError("not a gzip file"), proc, wait=5)


class CliRenderingTest(unittest.TestCase):
    """The parts of the CLI that only run on a terminal or on unusual input."""

    class FakeTTY(__import__("io").StringIO):
        def isatty(self):
            return True

    def test_progress_is_absent_without_a_terminal(self):
        self.assertIsNone(cli._progress(SimpleNamespace(isatty=lambda: False)))

    def test_progress_rewrites_one_line_and_erases_it(self):
        stream = self.FakeTTY()
        progress = cli._progress(stream)
        assert progress is not None
        callback, end = progress
        callback("scan", 0, 10, ".hermes/config.yaml")
        callback("scan", 5, 10, ".hermes/config.yaml")   # throttled: same instant
        callback("scan", 10, 10, ".hermes/config.yaml")  # always rendered at the end
        end()
        rendered = stream.getvalue()
        self.assertIn("\r", rendered)
        self.assertIn("100", rendered)
        self.assertTrue(rendered.endswith("\r"))

    def test_git_state_covers_clean_dirty_and_unknown(self):
        self.assertEqual(cli._git_state({"dirty": False}), "propre")
        self.assertIn("MODIFIÉ", cli._git_state({"dirty": True}))
        self.assertIn("inconnu", cli._git_state({}))

    def test_git_repos_put_dirty_ones_first_and_summarise_the_rest(self):
        import contextlib
        import io
        repos = [{"path": f".repo{n}", "head": "abcdef1234567890", "branch": "main", "dirty": n == 13}
                 for n in range(14)]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli._print_git_repos(repos, "dépôts non exportés")
        text = out.getvalue()
        self.assertIn(".repo13", text.splitlines()[1], "the dirty repository must come first")
        self.assertIn("et 2 autres", text)

    def test_lost_files_are_summarised_and_counted(self):
        import contextlib
        import io
        recorded = manifest.Manifest(format_version=1, tool_version="t", created="c", profile="full",
                                     encrypted=False, source_home="/h", source_user="u",
                                     warnings=[{"code": "FILE_VANISHED", "path": f".f{n}"} for n in range(12)])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            lost = cli._print_lost(recorded, "perdus")
        self.assertEqual(lost, 12)
        self.assertIn("et 2 autres", out.getvalue())

    def test_markdown_listing_is_translated(self):
        import contextlib
        import io
        home = Path(tempfile.mkdtemp(prefix="hx-unit-md-"))
        try:
            usercatalog.add({"id": "local-tool", "name": "Local Tool", "roots": [".local-tool"]}, home=home)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli.main(["--lang", "fr", "list", "--home", str(home), "--markdown"])
            text = out.getvalue()
        finally:
            import shutil
            shutil.rmtree(home, ignore_errors=True)
        self.assertEqual(code, 0)
        self.assertIn("# Harness connus", text)
        self.assertIn("`local-tool`", text)
        self.assertIn("outil local : pas de documentation publique", text)


if __name__ == "__main__":
    unittest.main()
