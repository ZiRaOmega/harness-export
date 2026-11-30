"""Unit contracts of the comparison engine (manifest vs manifest, manifest vs HOME)."""
from __future__ import annotations

import os
import hashlib
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from harness_export import compare
from harness_export.manifest import Manifest


def manifest(items, created="2026-01-01T00:00:00Z"):
    return Manifest(format_version=1, tool_version="test", created=created, profile="full",
                    encrypted=False, source_home="/src", source_user="u", items=items)


def item(path, *, kind="file", size=10, mode=0o644, sha256="a" * 64, link_target=None, harness="h1"):
    return {"path": path, "harness": harness, "category": "config", "kind": kind, "size": size,
            "mode": mode, "mtime": 0, "sha256": sha256, "link_target": link_target, "sqlite": False}


class ManifestComparisonTest(unittest.TestCase):
    def test_added_removed_modified_and_identical_are_separated(self):
        left = manifest([item("same"), item("gone"), item("changed")])
        right = manifest([item("same"), item("new"), item("changed", sha256="b" * 64)])
        cmp = compare.compare_manifests(left, right, "A", "B")
        self.assertEqual([c.path for c in cmp.added], ["new"])
        self.assertEqual([c.path for c in cmp.removed], ["gone"])
        self.assertEqual([c.path for c in cmp.modified], ["changed"])
        self.assertEqual(cmp.modified[0].reason, "contenu")
        self.assertEqual(cmp.identical, 1)
        self.assertEqual(cmp.changes, 3)

    def test_a_different_kind_is_a_type_change(self):
        cmp = compare.compare_manifests(manifest([item("x")]),
                                        manifest([item("x", kind="link", link_target="y")]), "A", "B")
        self.assertEqual(cmp.modified[0].reason, "type")

    def test_a_different_link_target_is_a_link_change(self):
        cmp = compare.compare_manifests(manifest([item("x", kind="link", link_target="a")]),
                                        manifest([item("x", kind="link", link_target="b")]), "A", "B")
        self.assertEqual(cmp.modified[0].reason, "lien")

    def test_a_size_change_is_reported_before_hashing(self):
        cmp = compare.compare_manifests(manifest([item("x", size=10)]),
                                        manifest([item("x", size=11)]), "A", "B")
        self.assertEqual(cmp.modified[0].reason, "taille")

    def test_a_mode_only_change_is_reported_as_droits(self):
        cmp = compare.compare_manifests(manifest([item("x", mode=0o644)]),
                                        manifest([item("x", mode=0o600)]), "A", "B")
        self.assertEqual(cmp.modified[0].reason, "droits")

    def test_by_harness_counts_every_bucket(self):
        cmp = compare.compare_manifests(
            manifest([item("a", harness="one"), item("b", harness="two")]),
            manifest([item("a", harness="one", sha256="c" * 64), item("c", harness="three")]), "A", "B")
        self.assertEqual(cmp.by_harness()["one"]["modified"], 1)
        self.assertEqual(cmp.by_harness()["two"]["removed"], 1)
        self.assertEqual(cmp.by_harness()["three"]["added"], 1)


class HomeComparisonTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hx-compare-")).resolve()
        self.home = self.tmp / "home"
        self.home.mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, rel, data=b"hello"):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.chmod(path, 0o644)          # independent of the runner's umask
        return path

    def test_missing_and_identical_files(self):
        self.write("a.txt", b"hello")
        digest = hashlib.sha256(b"hello").hexdigest()
        m = manifest([item("a.txt", size=5, sha256=digest),
                      item("b.txt", size=5, sha256=digest)])
        cmp = compare.compare_to_home(m, self.home, "home")
        self.assertEqual([c.path for c in cmp.removed], ["b.txt"])
        self.assertEqual(cmp.identical, 1)

    def test_a_directory_where_a_file_is_expected_is_a_type_change(self):
        (self.home / "a.txt").mkdir()
        cmp = compare.compare_to_home(manifest([item("a.txt", size=0)]), self.home, "home")
        self.assertEqual(cmp.modified[0].reason, "type")

    def test_a_symlink_where_a_file_is_expected_is_a_type_change(self):
        self.write("target")
        os.symlink("target", self.home / "a.txt")
        cmp = compare.compare_to_home(manifest([item("a.txt", size=5)]), self.home, "home")
        self.assertEqual(cmp.modified[0].reason, "type")

    def test_a_link_is_compared_by_its_target(self):
        self.write("target")
        os.symlink("target", self.home / "link")
        same = manifest([item("link", kind="link", size=0, link_target="target")])
        other = manifest([item("link", kind="link", size=0, link_target="elsewhere")])
        self.assertEqual(compare.compare_to_home(same, self.home, "home").identical, 1)
        self.assertEqual(compare.compare_to_home(other, self.home, "home").modified[0].reason, "lien")

    def test_a_live_sqlite_file_is_never_guessed(self):
        db = sqlite3.connect(self.home / "state.db")
        db.execute("create table t (x)")
        db.commit()
        db.close()
        cmp = compare.compare_to_home(manifest([item("state.db", size=1)]), self.home, "home")
        self.assertEqual(cmp.skipped[0]["path"], "state.db")
        self.assertIn("SQLite", cmp.skipped[0]["reason"])
        self.assertEqual(cmp.identical, 0)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can read anything")
    def test_an_unreadable_file_is_skipped_not_crashed(self):
        path = self.write("secret.txt", b"hello")
        os.chmod(path, 0)
        try:
            cmp = compare.compare_to_home(manifest([item("secret.txt", size=5)]), self.home, "home")
        finally:
            os.chmod(path, 0o644)
        self.assertIn("illisible", cmp.skipped[0]["reason"])


if __name__ == "__main__":
    unittest.main()
