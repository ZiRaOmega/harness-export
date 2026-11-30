"""Restore: plan (dry-run), safe writes, backups, refusal of unsafe paths. Real archives."""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness_export import archive, liveness, restore
from harness_export.manifest import DATA_PREFIX, MANIFEST_NAME
from harness_export.scan import scan_home
from tests.helpers import make_fake_home

OLLAMA = "__external__/ollama/models/"


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rewrite_archive(src, dst, *, manifest_fn=None, extra=(), change=None):
    """Copy a plaintext archive, rewriting its manifest and/or members (to craft hostile inputs)."""
    with tarfile.open(src, "r:gz") as tin:
        members = [(m, tin.extractfile(m).read() if m.isreg() else None) for m in tin.getmembers()]
    with tarfile.open(dst, "w:gz") as tout:
        for m, data in members:
            if m.name == MANIFEST_NAME and manifest_fn:
                man = json.loads(data)
                manifest_fn(man)
                data = json.dumps(man).encode()
                m.size = len(data)
            if change and m.name in change:
                data = change[m.name]
                m.size = len(data)
            tout.addfile(m, io.BytesIO(data) if data is not None else None)
        for name, content in extra:
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode = len(content), 0o644
            tout.addfile(ti, io.BytesIO(content))


def snapshot(root: Path) -> dict:
    out = {}
    for dp, dns, fns in os.walk(root):
        for n in dns + fns:
            p = Path(dp) / n
            st = p.lstat()
            out[str(p.relative_to(root))] = ("L" if p.is_symlink() else "F", st.st_size, int(st.st_mtime),
                                             None if p.is_symlink() or p.is_dir() else sha256_file(p))
    return out


def lines(m, home):
    """Manifest items comparable between two machines: absolute link targets neutralised."""
    out = []
    for i in m.items:
        d = {k: v for k, v in i.items() if k != "mtime"}
        if d["link_target"]:
            # the size of a symlink is the length of its target: it follows the HOME name, not the content
            d.pop("size")
            d["link_target"] = d["link_target"].replace(str(home), "<HOME>")
        out.append(d)
    return out


class RestoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="hx-restore-")).resolve()
        cls.home_a = make_fake_home(cls.tmp / "home-a")
        cls.ollama_a = cls.home_a / "ollama-models"
        (cls.ollama_a / "manifests" / "registry.ollama.ai" / "library" / "llama3").mkdir(parents=True)
        (cls.ollama_a / "manifests" / "registry.ollama.ai" / "library" / "llama3" / "latest").write_text("{}\n")
        # an absolute link into the source HOME itself, and a file that embeds the source HOME path
        (cls.home_a / ".hermes" / "abs-link").symlink_to(cls.home_a / ".hermes" / "config.yaml")
        (cls.home_a / ".hermes" / "refs.txt").write_text(f"workspace: {cls.home_a}/proj\n")
        res = scan_home(cls.home_a, "full", ollama_models=cls.ollama_a)
        cls.arc = cls.tmp / "a.tar.gz"
        cls.manifest = archive.write_archive(cls.arc, res, plaintext=True, source_home=cls.home_a).manifest

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.home_b = self.tmp / self.home_b_name()
        self.home_b.mkdir()
        self.ollama_b = self.tmp / (self.home_b_name() + "-ollama")

    def home_b_name(self):
        return "home-" + self.id().rsplit(".", 1)[-1]

    def where(self, path) -> Path:
        return self.ollama_b / path[len(OLLAMA):] if path.startswith(OLLAMA) else self.home_b / path

    def restore(self, arc=None, **kw):
        kw.setdefault("ollama_models", self.ollama_b)
        return restore.restore_archive(arc or self.arc, self.home_b, **kw)

    # ---- the promise -----------------------------------------------------------------------------

    def test_fresh_home_gets_every_file_back_bit_for_bit(self):
        rep = self.restore()
        self.assertEqual(rep.errors, [])
        self.assertEqual(rep.refused, [])
        files = links = 0
        for d in self.manifest.items:
            p = self.where(d["path"])
            if d["kind"] == "link":
                links += 1
                self.assertTrue(p.is_symlink(), d["path"])
            else:
                files += 1
                self.assertEqual(sha256_file(p), d["sha256"], d["path"])
                self.assertEqual(p.stat().st_mode & 0o777, d["mode"], d["path"])
                self.assertEqual(int(p.stat().st_mtime), d["mtime"], d["path"])
        self.assertEqual(rep.written, files)
        self.assertEqual(rep.links, links)
        for rel in self.manifest.empty_dirs:
            self.assertTrue((self.home_b / rel).is_dir(), rel)
        # the live database restored from its snapshot opens and holds the WAL rows
        conn = sqlite3.connect(self.home_b / ".hermes" / "kanban.db")
        self.assertEqual(conn.execute("SELECT count(*) FROM t").fetchone()[0], 1)
        conn.close()
        # exporting the restored HOME again gives the same manifest: nothing was lost
        res_b = scan_home(self.home_b, "full", ollama_models=self.ollama_b)
        r_b = archive.write_archive(self.tmp / "b.tar.gz", res_b, plaintext=True, source_home=self.home_b)
        self.assertEqual(lines(r_b.manifest, self.home_b), lines(self.manifest, self.home_a))
        self.assertEqual(sorted(res_b.empty_dirs), sorted(self.manifest.empty_dirs))

    def test_ollama_manifests_go_to_the_store_of_the_target_machine(self):
        self.restore()
        p = self.ollama_b / "manifests" / "registry.ollama.ai" / "library" / "llama3" / "latest"
        self.assertTrue(p.exists())
        self.assertFalse((self.home_b / "__external__").exists())

    def test_ollama_manifests_skipped_when_no_store(self):
        with mock.patch.object(restore, "detect_ollama_models", return_value=None):
            rep = restore.restore_archive(self.arc, self.home_b)   # detection only: never auto-created
        self.assertEqual([s["path"] for s in rep.skipped], [OLLAMA + "manifests/registry.ollama.ai/library/llama3/latest"])
        self.assertIn("Ollama", rep.skipped[0]["reason"])

    def test_absolute_links_into_the_old_home_are_remapped(self):
        rep = self.restore()
        self.assertEqual(os.readlink(self.home_b / ".hermes" / "abs-link"), str(self.home_b / ".hermes" / "config.yaml"))
        self.assertTrue((self.home_b / ".hermes" / "abs-link").resolve().exists())
        # a link pointing outside the source HOME is kept verbatim, never invented
        self.assertEqual(os.readlink(self.home_b / ".hermes" / "skills" / "rl"), "/nonexistent/outside")
        self.assertEqual([r["path"] for r in rep.remapped_links], [".hermes/abs-link"])
        self.assertEqual(rep.old_home_refs, [".hermes/refs.txt"])

    # ---- dry-run ---------------------------------------------------------------------------------

    def test_dry_run_touches_nothing_and_predicts_the_outcome(self):
        (self.home_b / ".hermes").mkdir()
        (self.home_b / ".hermes" / "config.yaml").write_text("old\n")
        (self.home_b / ".claude").mkdir()
        (self.home_b / ".claude" / "settings.json").write_bytes((self.home_a / ".claude" / "settings.json").read_bytes())
        os.utime(self.home_b / ".claude" / "settings.json", (1_000_000, 1_000_000))
        before = snapshot(self.home_b)
        plan = restore.plan_restore(self.manifest, self.home_b, ollama_models=self.ollama_b)
        self.assertEqual(snapshot(self.home_b), before)
        s = plan.summary()
        files = self.manifest.counts["files"]
        self.assertEqual(s["create"] + s["replace"] + s["identical"], files)
        self.assertEqual(s["replace"], 1)
        self.assertEqual(s["identical"], 1)
        self.assertEqual(s["links"], self.manifest.counts["links"])
        self.assertEqual(s["skipped"], 0)
        self.assertFalse((self.home_b / ".harness-export-restore-backup-1").exists())

    # ---- existing content ----------------------------------------------------------------------

    def test_existing_files_are_backed_up_and_identical_ones_untouched(self):
        (self.home_b / ".hermes").mkdir()
        (self.home_b / ".hermes" / "config.yaml").write_text("local edit\n")
        (self.home_b / ".claude").mkdir()
        (self.home_b / ".claude" / "settings.json").write_bytes((self.home_a / ".claude" / "settings.json").read_bytes())
        os.utime(self.home_b / ".claude" / "settings.json", (1_000_000, 1_000_000))
        backup = self.tmp / (self.home_b_name() + "-backup")
        rep = self.restore(backup_root=backup)
        self.assertEqual((self.home_b / ".hermes" / "config.yaml").read_text(), "model: glm\nworkspace: /home/alice/proj\n")
        self.assertEqual((backup / ".hermes" / "config.yaml").read_text(), "local edit\n")
        self.assertEqual(int((self.home_b / ".claude" / "settings.json").stat().st_mtime), 1_000_000)
        self.assertEqual(rep.backed_up, 1)
        self.assertEqual(rep.identical, 1)
        self.assertEqual(rep.backup_dir, str(backup))
        self.assertIn(str(backup), str(rep))

    def test_no_overwrite_keeps_every_existing_file(self):
        (self.home_b / ".hermes").mkdir()
        (self.home_b / ".hermes" / "config.yaml").write_text("local edit\n")
        rep = self.restore(overwrite=False)
        self.assertEqual((self.home_b / ".hermes" / "config.yaml").read_text(), "local edit\n")
        self.assertEqual([(s["path"], s["reason"]) for s in rep.skipped if s["path"] == ".hermes/config.yaml"],
                         [(".hermes/config.yaml", "existe déjà (--no-overwrite)")])
        self.assertEqual((self.home_b / ".hermes" / "SOUL.md").read_text(), "# soul\n")

    def test_only_restores_the_selected_harnesses(self):
        self.restore(only=["claude-code"])
        self.assertTrue((self.home_b / ".claude" / "settings.json").exists())
        self.assertFalse((self.home_b / ".hermes").exists())

    # ---- refusals -------------------------------------------------------------------------------

    @unittest.skipUnless(liveness.available(), "needs /proc to detect files held open")
    def test_running_processes_block_until_stopped_or_forced(self):
        self.restore()
        (self.home_b / ".hermes" / "config.yaml").write_text("local edit\n")
        db = self.home_b / ".hermes" / "kanban.db"
        conn = sqlite3.connect(db)                                   # held open, like a running gateway...
        conn.execute("INSERT INTO t VALUES ('local row')")            # ...and changed since the export
        conn.commit()
        try:
            plan = restore.plan_restore(self.manifest, self.home_b, ollama_models=self.ollama_b, include_self=True)
            self.assertEqual([o["path"] for o in plan.open_files], [str(db)])
            self.assertEqual(plan.open_files[0]["pids"][0]["pid"], os.getpid())
            self.assertTrue(plan.open_files[0]["pids"][0]["name"].startswith("python"))
            with self.assertRaises(restore.RestoreRefused):
                restore.restore_archive(self.arc, self.home_b, ollama_models=self.ollama_b, include_self=True)
            self.assertEqual((self.home_b / ".hermes" / "config.yaml").read_text(), "local edit\n")
            self.assertEqual(conn.execute("SELECT count(*) FROM t").fetchone()[0], 2)
            rep = restore.restore_archive(self.arc, self.home_b, ollama_models=self.ollama_b, include_self=True, force=True)
            self.assertEqual((self.home_b / ".hermes" / "config.yaml").read_text(),
                             "model: glm\nworkspace: /home/alice/proj\n")
            self.assertEqual(rep.forced, [str(db)])
            self.assertEqual(sha256_file(db), self.manifest.by_path()[".hermes/kanban.db"]["sha256"])
        finally:
            conn.close()

    def test_unsafe_paths_are_refused_before_anything_is_written(self):
        evil = b"pwned\n"
        digest = hashlib.sha256(evil).hexdigest()

        def patch(man):
            for p in ("../evil", "/tmp/evil", ".hermes/../../evil", ".hermes/./x", ".hermes//x", "", ".hermes/x/..",
                      ".hermes/\\x", "C:/evil", ".hermes/x\x00y"):
                man["items"].append({"path": p, "harness": "hermes-agent", "category": "config", "kind": "file",
                                     "size": len(evil), "mode": 0o644, "mtime": 0, "link_target": None,
                                     "sha256": digest, "sqlite": False})
        arc = self.tmp / "evil.tar.gz"
        rewrite_archive(self.arc, arc, manifest_fn=patch,
                        extra=[(DATA_PREFIX + "../evil", evil), (DATA_PREFIX + ".hermes/../../evil", evil)])
        # through plan + apply directly: the archive-level verify rejects it first anyway (members missing)
        plan = restore.plan_restore(archive.read_manifest(arc), self.home_b, ollama_models=self.ollama_b)
        self.assertEqual(len(plan.skipped), 10)
        self.assertTrue(all("refus" in s["reason"] for s in plan.skipped), plan.skipped[:2])
        rep = restore.apply_restore(arc, plan)                       # only 2 of them have a member in the tar
        self.assertEqual(len(rep.skipped), 2)
        self.assertEqual(rep.written + rep.identical, self.manifest.counts["files"])
        self.assertTrue(all("refus" in s["reason"] for s in rep.skipped), rep.skipped[:2])
        self.assertFalse((self.tmp / "evil").exists())
        self.assertFalse((self.tmp / "home-a" / "evil").exists())
        self.assertFalse((Path("/tmp") / "evil").exists())

    def test_files_under_a_symlinked_directory_are_never_written(self):
        outside = self.tmp / (self.home_b_name() + "-outside")
        outside.mkdir()
        (self.home_b / ".hermes" / "skills").mkdir(parents=True)
        (self.home_b / ".hermes" / "skills" / "linked").symlink_to(outside)   # pre-existing link on the target
        evil = b"pwned\n"
        arc = self.tmp / "through-link.tar.gz"

        def patch(man):
            man["items"].append({"path": ".hermes/skills/linked/pwned", "harness": "hermes-agent",
                                 "category": "skills", "kind": "file", "size": len(evil), "mode": 0o644,
                                 "mtime": 0, "link_target": None, "sha256": hashlib.sha256(evil).hexdigest(),
                                 "sqlite": False})
        rewrite_archive(self.arc, arc, manifest_fn=patch, extra=[(DATA_PREFIX + ".hermes/skills/linked/pwned", evil)])
        before = os.readlink(self.home_b / ".hermes" / "skills" / "linked")
        rep = self.restore(arc)
        self.assertEqual([r["path"] for r in rep.refused], [".hermes/skills/linked/pwned"])
        self.assertIn("lien symbolique", rep.refused[0]["reason"])
        self.assertEqual(list(outside.iterdir()), [])
        # the link itself is part of the archive: it is restored like any file, the old one kept aside
        self.assertEqual(os.readlink(self.home_b / ".hermes" / "skills" / "linked"), "../../.agents/skills/linked")
        self.assertEqual(os.readlink(Path(rep.backup_dir) / ".hermes" / "skills" / "linked"), before)
        # everything else was restored normally
        self.assertTrue((self.home_b / ".hermes" / "SOUL.md").exists())

    def test_a_member_that_does_not_match_its_hash_aborts_the_restore(self):
        arc = self.tmp / "tampered.tar.gz"
        rewrite_archive(self.arc, arc, change={DATA_PREFIX + ".hermes/config.yaml": b"model: evil\n"})
        with self.assertRaises(archive.ArchiveError):
            self.restore(arc)                                   # verify first: nothing written at all
        with self.assertRaises(restore.RestoreError):
            self.restore(arc)                                   # ... and the caller sees a restore error too
        self.assertEqual(list(self.home_b.iterdir()), [])
        self.home_b.rmdir()
        self.home_b.mkdir()
        with self.assertRaises(restore.RestoreError):
            self.restore(arc, verify_first=False)               # even without the pre-check, the member is caught
        self.assertFalse((self.home_b / ".hermes" / "config.yaml").exists())
        self.assertEqual([p.name for p in (self.home_b / ".hermes").iterdir() if p.name.endswith("-tmp")], [])

    def test_another_archive_than_the_planned_one_is_refused_at_apply(self):
        # Same files, different manifest (here: another creation date). Every file is checked against
        # the planned manifest as it is written; the final manifest settles it.
        other = self.tmp / "other.tar.gz"
        rewrite_archive(self.arc, other, manifest_fn=lambda man: man.update(created="2000-01-01T00:00:00Z"))
        planned = archive.read_manifest(self.arc)            # the CLI plans from what it read, digest included
        self.assertTrue(planned.digest)
        plan = restore.plan_restore(planned, self.home_b, ollama_models=self.ollama_b)
        with self.assertRaises(restore.InvalidArchive) as cm:
            restore.apply_restore(other, plan)
        self.assertIn("ne correspond pas au plan", str(cm.exception))

    def test_archive_that_ends_before_its_manifest_is_never_restored_silently(self):
        headless = self.tmp / "headless.tar.gz"
        with tarfile.open(self.arc, "r:gz") as tin:
            members = [(m, tin.extractfile(m).read() if m.isreg() else None) for m in tin.getmembers()]
        with tarfile.open(headless, "w:gz") as tout:
            for m, data in members[:-1]:
                tout.addfile(m, io.BytesIO(data) if data is not None else None)
        with self.assertRaises(archive.IntegrityError) as cm:
            archive.read_manifest(headless)
        self.assertIn("manifeste final absent", str(cm.exception))
        v = archive.verify_archive(headless)
        self.assertFalse(v.ok)
        self.assertIn("manifeste final absent", v.error)
        plan = restore.plan_restore(self.manifest, self.home_b, ollama_models=self.ollama_b)
        with self.assertRaises(restore.InvalidArchive) as cm:
            restore.apply_restore(headless, plan)
        self.assertIn("manifeste final absent", str(cm.exception))

    def test_refuses_to_restore_into_a_file_or_the_root(self):
        with self.assertRaises(restore.RestoreRefused):
            restore.plan_restore(self.manifest, self.arc)
        with self.assertRaises(restore.RestoreRefused):
            restore.plan_restore(self.manifest, "/")


if __name__ == "__main__":
    unittest.main()
