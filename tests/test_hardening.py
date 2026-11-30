"""Hardening required by the independent security review: each test is one verifiable requirement."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness_export import archive, catalog, restore
from harness_export.manifest import DATA_PREFIX
from harness_export.scan import scan_home
from tests.helpers import make_fake_home
from tests.test_restore import rewrite_archive

CORRUPT_DB = b"SQLite format 3\x00" + b"\x00" * 8176 + b"garbage" * 50


class HardeningTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="hx-hard-"))
        cls.home = make_fake_home(str(cls.tmp / "home"))
        cls.ollama = cls.home / "ollama-models"
        (cls.ollama / "manifests" / "registry.ollama.ai" / "library" / "llama3").mkdir(parents=True)
        (cls.ollama / "manifests" / "registry.ollama.ai" / "library" / "llama3" / "latest").write_text("{}\n")
        cls.vault = cls.home / ".hermes" / "vault-private"
        cls.vault.mkdir(mode=0o700)
        (cls.vault / "k.txt").write_text("material\n")
        cls.vault.chmod(0o700)
        cls.res = scan_home(cls.home, "full", ollama_models=cls.ollama)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def fresh(self, name) -> Path:
        p = self.tmp / name
        p.mkdir()
        return p

    def test_transient_files_are_never_exported(self):
        # Found on a real machine: a restored tick/heartbeat/catch-up state makes the cron of the new
        # machine replay work that belonged to the old one. Temp files are never configuration.
        for rel in (".hermes/.gateway_state_1.tmp", ".hermes/cron/.jobs_1.tmp", ".hermes/cron/ticker_heartbeat",
                    ".hermes/cron/catch_up_occurrences", ".hermes/gateway/daemon.pid", ".hermes/gateway.sock",
                    ".hermes/state.db-wal", ".hermes/state.db-shm", ".hermes/.install_id.lock"):
            with self.subTest(rel=rel):
                _hid, cat, _x = catalog.classify_rel(rel, is_dir=False)
                self.assertIn(cat, catalog.NEVER_CATEGORIES)
        self.assertEqual(catalog.classify_rel(".hermes/install_id", is_dir=False)[1], "identity")

    def test_archive_and_sidecar_are_private_whatever_the_umask(self):
        old = os.umask(0)
        try:
            arc = self.tmp / "private.tar.gz"
            archive.write_archive(arc, self.res, None, plaintext=True, source_home=self.home)
            enc = self.tmp / "private-enc.tar.gz.gpg"
            archive.write_archive(enc, self.res, "une phrase de test longue", source_home=self.home)
        finally:
            os.umask(old)
        for p in (arc, Path(str(arc) + ".sha256"), enc, Path(str(enc) + ".sha256")):
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600, p)

    def _export(self):
        arc = self.tmp / "hard.tar.gz"
        return arc, archive.write_archive(arc, self.res, plaintext=True, source_home=self.home).manifest

    def test_restore_refuses_to_run_as_root(self):
        arc, m = self._export()
        with mock.patch.object(restore.os, "geteuid", return_value=0, create=True):
            with self.assertRaises(restore.RestoreRefused) as cm:
                restore.plan_restore(m, self.fresh("root-home"), ollama_models=self.tmp / "store-root")
        self.assertIn("root", str(cm.exception).lower())

    def test_restore_checks_free_space_before_writing(self):
        arc, m = self._export()
        home_b = self.fresh("space-home")
        usage = shutil.disk_usage(str(home_b))
        tiny = type(usage)(usage.total, usage.used, 10)   # 10 bytes free
        with mock.patch.object(restore.shutil, "disk_usage", return_value=tiny):
            with self.assertRaises(restore.RestoreRefused) as cm:
                restore.plan_restore(m, home_b, ollama_models=self.tmp / "store-space")
        self.assertIn("espace", str(cm.exception).lower())
        self.assertEqual([p.name for p in home_b.iterdir()], [])       # nothing was written

    def test_directory_modes_survive_the_roundtrip(self):
        arc, m = self._export()
        self.assertEqual(m.dir_modes[".hermes/vault-private"], 0o700)
        home_b = self.fresh("modes-home")
        restore.restore_archive(arc, home_b, ollama_models=self.tmp / "store-modes")
        self.assertEqual(stat.S_IMODE((home_b / ".hermes" / "vault-private").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((home_b / ".hermes" / "vault-private" / "k.txt").stat().st_mode),
                         stat.S_IMODE((self.vault / "k.txt").stat().st_mode))

    def test_archive_without_dir_modes_still_restores(self):
        arc, m = self._export()                                           # older archives have no dir_modes
        old_arc = self.tmp / "old-format.tar.gz"
        rewrite_archive(arc, old_arc, manifest_fn=lambda man: man.pop("dir_modes", None))   # archives made before
        old = archive.read_manifest(old_arc)
        self.assertEqual(old.dir_modes, {})
        home_b = self.fresh("nodir-home")
        rep = restore.restore_archive(old_arc, home_b, ollama_models=self.tmp / "store-nodir")
        self.assertEqual(rep.errors, [])

    def test_a_corrupt_database_is_never_put_in_place(self):
        arc, m = self._export()

        def rehash(man):
            for i in man["items"]:
                if i["path"] == ".hermes/kanban.db":
                    i["sha256"], i["size"] = hashlib.sha256(CORRUPT_DB).hexdigest(), len(CORRUPT_DB)
        evil = self.tmp / "corrupt.tar.gz"
        rewrite_archive(arc, evil, manifest_fn=rehash, change={DATA_PREFIX + ".hermes/kanban.db": CORRUPT_DB})
        home_b = self.fresh("corrupt-home")
        rep = restore.restore_archive(evil, home_b, ollama_models=self.tmp / "store-corrupt")
        bad = [e for e in rep.errors if e["path"] == ".hermes/kanban.db"]
        self.assertEqual(len(bad), 1, rep.errors)
        self.assertIn("SQLite", bad[0]["reason"])
        self.assertFalse((home_b / ".hermes" / "kanban.db").exists())
        self.assertTrue((home_b / ".hermes" / "config.yaml").exists())   # the rest is restored

    def test_an_agent_running_on_the_target_machine_is_named_before_writing(self):
        arc, m = self._export()
        home_b = self.fresh("live-home")
        (home_b / ".hermes").mkdir()
        (home_b / ".hermes" / "gateway.pid").write_text(json.dumps({"pid": os.getpid()}))
        (home_b / ".hermes" / "dead.pid").write_text(json.dumps({"pid": 2 ** 22 + 7}))
        plan = restore.plan_restore(m, home_b, ollama_models=self.tmp / "store-live")
        self.assertEqual([d["pid"] for d in plan.live_daemons], [os.getpid()])
        rep = restore.apply_restore(arc, plan)                           # a warning, not a refusal
        self.assertEqual(rep.errors, [])
        self.assertTrue((home_b / ".hermes" / "config.yaml").exists())


if __name__ == "__main__":
    unittest.main()
