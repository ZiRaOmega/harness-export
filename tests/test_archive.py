"""Manifest + archive + verify: real tar/gzip/gpg, fake HOME."""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from harness_export import archive  # noqa: E402
from harness_export import manifest as mf  # noqa: E402
from harness_export.manifest import MANIFEST_NAME  # noqa: E402
from harness_export.scan import scan_home  # noqa: E402
from tests.helpers import make_fake_home, make_gnupghome  # noqa: E402

GPG = shutil.which("gpg")
PASS = "correct horse battery staple"


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class ArchiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = make_fake_home()
        cls.out = Path(tempfile.mkdtemp(prefix="hx-out-"))
        # a private Ollama store: the test must never see the real machine's models
        (cls.home / "ollama-models" / "manifests" / "registry.ollama.ai" / "library" / "llama3").mkdir(parents=True)
        (cls.home / "ollama-models" / "manifests" / "registry.ollama.ai" / "library" / "llama3" / "latest").write_text("{}\n")
        # a live WAL database: committed rows that are not checkpointed, connection kept open
        cls.wal_db = cls.home / ".hermes" / "kanban.db"
        cls.wal_conn = sqlite3.connect(cls.wal_db)
        cls.wal_conn.execute("PRAGMA journal_mode=WAL")
        cls.wal_conn.execute("CREATE TABLE IF NOT EXISTS wal_rows (v TEXT)")
        cls.wal_conn.execute("INSERT INTO wal_rows VALUES ('committed-in-wal')")
        cls.wal_conn.commit()
        assert Path(str(cls.wal_db) + "-wal").exists(), "fixture must leave a real -wal file"
        cls.res = scan_home(cls.home, "full", ollama_models=cls.home / "ollama-models")

    @classmethod
    def tearDownClass(cls):
        cls.wal_conn.close()
        shutil.rmtree(cls.home, ignore_errors=True)
        shutil.rmtree(cls.out, ignore_errors=True)

    def export_plain(self, name="a.tar.gz", **kw):
        return archive.write_archive(self.out / name, self.res, plaintext=True,
                                     source_home=self.home, **kw)

    def src_of(self, path) -> Path:
        """Archive path -> file in the fixture (the symbolic Ollama root maps to the private store)."""
        pre = "__external__/ollama/models/"
        return self.home / "ollama-models" / path[len(pre):] if path.startswith(pre) else self.home / path

    def test_manifest_hashes_every_file_and_roundtrips(self):
        r = self.export_plain()
        m = r.manifest
        self.assertEqual(m.format_version, mf.FORMAT_VERSION)
        self.assertEqual(m.profile, "full")
        self.assertFalse(m.encrypted)
        by = {i["path"]: i for i in m.items}
        self.assertEqual(len(by), len(self.res.items))
        for path, item in by.items():
            if item["kind"] == "file" and not item.get("sqlite"):
                self.assertEqual(item["sha256"], sha256_file(self.src_of(path)), path)
        self.assertEqual(by[".hermes/skills/linked"]["kind"], "link")
        self.assertEqual(by[".hermes/skills/linked"]["link_target"], "../../.agents/skills/linked")
        self.assertIsNone(by[".hermes/skills/linked"]["sha256"])
        self.assertEqual(by[".hermes/secrets/cloudflare.env"]["mode"], 0o600)
        self.assertIn(".hermes/images", m.empty_dirs)
        ex = {e["path"]: e["reason"] for e in m.excluded}
        self.assertEqual(ex[".hermes/auth.lock"], "never exported (recreated automatically)")
        self.assertEqual(ex[".hermes/state.db-wal"], "never exported (recreated automatically)")
        self.assertNotIn(".hermes/state.db-wal", by)
        self.assertNotIn(".hermes/auth.lock", by)
        self.assertEqual(m.source_home, str(self.home))
        m2 = mf.Manifest.from_json(m.to_json())
        self.assertEqual(m2, m)

    def test_live_sqlite_is_snapshotted_through_the_backup_api(self):
        r = self.export_plain("sqlite.tar.gz")
        by = {i["path"]: i for i in r.manifest.items}
        self.assertTrue(by[".hermes/kanban.db"]["sqlite"])
        with tarfile.open(self.out / "sqlite.tar.gz", "r:gz") as tar:
            data = tar.extractfile("data/.hermes/kanban.db").read()
        self.assertEqual(hashlib.sha256(data).hexdigest(), by[".hermes/kanban.db"]["sha256"])
        self.assertTrue(data.startswith(b"SQLite format 3\x00"))
        snap = self.out / "snap.db"
        snap.write_bytes(data)
        conn = sqlite3.connect(snap)
        rows = conn.execute("SELECT v FROM wal_rows").fetchall()
        conn.close()
        snap.unlink()
        self.assertEqual(rows, [("committed-in-wal",)])   # not in the main file yet: only in the WAL
        # the live database was not touched: WAL still there, connection still usable
        self.assertTrue(Path(str(self.wal_db) + "-wal").exists())
        self.assertEqual(self.wal_conn.execute("SELECT count(*) FROM wal_rows").fetchone()[0], 1)

    def test_archive_layout_manifest_last_and_verify_ok(self):
        r = self.export_plain("layout.tar.gz")
        self.assertEqual(r.sha256, sha256_file(self.out / "layout.tar.gz"))
        self.assertEqual(Path(str(self.out / "layout.tar.gz") + ".sha256").read_text().split()[0], r.sha256)
        with tarfile.open(self.out / "layout.tar.gz", "r:gz") as tar:
            names = tar.getnames()
        # The manifest closes the archive: it records the hashes of the bytes written just before.
        self.assertEqual(names[-1], "manifest.json")
        self.assertEqual(names.count("manifest.json"), 1)
        self.assertTrue(all(n == "manifest.json" or n.startswith("data/") for n in names), names[:5])
        self.assertNotIn("data/.hermes/state.db-wal", names)
        self.assertNotIn("data/.hermes/auth.lock", names)
        self.assertNotIn("data/.codex/app-server-control/app-server-control.sock", names)
        self.assertIn("data/.hermes/images", names)
        with tarfile.open(self.out / "layout.tar.gz", "r:gz") as tar:
            link = tar.getmember("data/.hermes/skills/linked")
            self.assertTrue(link.issym())
            self.assertEqual(link.linkname, "../../.agents/skills/linked")
            self.assertEqual(tar.getmember("data/.hermes/secrets/cloudflare.env").mode & 0o777, 0o600)
        v = archive.verify_archive(self.out / "layout.tar.gz")
        self.assertTrue(v.ok, v.error)
        self.assertEqual(v.mismatches, [])
        self.assertEqual(v.missing, [])
        self.assertEqual(v.extra, [])
        self.assertEqual(v.archive_sha256, r.sha256)
        self.assertEqual(v.checked, len(self.res.items))
        m = archive.read_manifest(self.out / "layout.tar.gz")
        self.assertEqual(m, r.manifest)

    def test_sidecar_hash_mismatch_is_reported(self):
        self.export_plain("side.tar.gz")
        Path(self.out / "side.tar.gz.sha256").write_text("0" * 64 + "  side.tar.gz\n")
        v = archive.verify_archive(self.out / "side.tar.gz", expected_sha256="0" * 64)
        self.assertFalse(v.ok)
        self.assertIn("SHA-256", v.error)

    def test_tampered_content_fails_verification(self):
        self.export_plain("tamper.tar.gz")
        # same manifest, one file's content changed
        src = tarfile.open(self.out / "tamper.tar.gz", "r:gz")
        members = [(m, src.extractfile(m).read() if m.isreg() else None) for m in src.getmembers()]
        src.close()
        with tarfile.open(self.out / "tampered.tar.gz", "w:gz") as out:
            for m, data in members:
                if m.name == "data/.hermes/config.yaml":
                    data = b"model: evil\n"
                    m.size = len(data)
                out.addfile(m, __import__("io").BytesIO(data) if data is not None else None)
        v = archive.verify_archive(self.out / "tampered.tar.gz")
        self.assertFalse(v.ok)
        self.assertEqual([x["path"] for x in v.mismatches], [".hermes/config.yaml"])

    def test_truncated_archive_is_an_integrity_error(self):
        self.export_plain("trunc.tar.gz")
        raw = (self.out / "trunc.tar.gz").read_bytes()
        (self.out / "trunc.tar.gz").write_bytes(raw[: len(raw) // 2])
        v = archive.verify_archive(self.out / "trunc.tar.gz")
        self.assertFalse(v.ok)
        self.assertIsNotNone(v.error)

    def test_no_plaintext_copy_is_left_behind(self):
        tmp = self.out / "tmp"
        tmp.mkdir(exist_ok=True)
        self.export_plain("clean.tar.gz", tmp_dir=tmp)
        self.assertEqual(list(tmp.iterdir()), [])

    def test_passphrase_required_unless_plaintext(self):
        with self.assertRaises(archive.ArchiveError):
            archive.write_archive(self.out / "x.tar.gz.gpg", self.res, source_home=self.home)

    @unittest.skipUnless(GPG, "gpg absent")
    def test_encrypted_archive_roundtrip(self):
        env = dict(os.environ, GNUPGHOME=make_gnupghome())
        r = archive.write_archive(self.out / "enc.tar.gz.gpg", self.res, PASS, source_home=self.home, env=env)
        raw = (self.out / "enc.tar.gz.gpg").read_bytes()
        self.assertNotEqual(raw[:2], b"\x1f\x8b")                      # not a bare gzip
        self.assertNotIn(b"ZAI_KEY=secret", raw)                       # no secret in clear
        self.assertNotIn(b"manifest.json", raw)
        self.assertTrue(r.manifest.encrypted)
        self.assertEqual(r.sha256, sha256_file(self.out / "enc.tar.gz.gpg"))
        with self.assertRaises(archive.WrongPassphrase):
            archive.verify_archive(self.out / "enc.tar.gz.gpg", "nope", env=env)
        with self.assertRaises(archive.WrongPassphrase):
            archive.read_manifest(self.out / "enc.tar.gz.gpg", "nope", env=env)
        v = archive.verify_archive(self.out / "enc.tar.gz.gpg", PASS, expected_sha256=r.sha256, env=env)
        self.assertTrue(v.ok, v.error)
        self.assertEqual(v.checked, len(self.res.items))
        # the hash verify reports is the hash of the FILE on disk, i.e. what the .sha256 sidecar holds
        self.assertEqual(v.archive_sha256, r.sha256)
        self.assertTrue(Path(str(r.path) + ".sha256").read_text().startswith(r.sha256))
        chk = subprocess.run(["sha256sum", "-c", "enc.tar.gz.gpg.sha256"], cwd=self.out, capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, chk.stderr)                # the sidecar is a standard sha256sum file
        self.assertTrue(archive.read_manifest(self.out / "enc.tar.gz.gpg", PASS, env=env).encrypted)
        # a flipped byte in the ciphertext is detected, never silently restored
        raw = bytearray(raw)
        raw[len(raw) // 2] ^= 0x01
        (self.out / "enc_bad.tar.gz.gpg").write_bytes(raw)
        v2 = archive.verify_archive(self.out / "enc_bad.tar.gz.gpg", PASS, env=env)
        self.assertFalse(v2.ok)

    def _fstat_by_inode(self, path: Path, on_call: dict):
        """os.fstat wrapper: `on_call[n]` runs before the n-th call (1-based) on `path`'s inode."""
        real = os.fstat
        ino = path.stat().st_ino
        calls = {"n": 0}

        def fstat(fd):
            st = real(fd)
            if st.st_ino == ino:
                calls["n"] += 1
                fn = on_call.get(calls["n"])
                if fn:
                    out = fn(st)
                    return out if out is not None else real(fd)   # the hook acted: report the file as it is now
            return st
        return fstat

    def test_files_written_by_running_agents_do_not_break_the_export(self):
        # Measured on a real machine: hundreds of files of the export set change every quarter of an
        # hour while the gateways run. The archive holds what it read, hashed as it was written.
        cfg = self.home / ".hermes" / "config.yaml"
        original = cfg.read_bytes()
        replaced = b"model: glm-5.4\nworkspace: /home/alice/proj\n"
        try:
            tmp = cfg.with_name("config.yaml.new")
            tmp.write_bytes(replaced)
            os.replace(tmp, cfg)                              # atomic replace, the way agents save state
            log = self.home / ".hermes" / "sessions" / "20260101_000000_abc.jsonl"
            with open(log, "ab") as f:
                f.write(b'{"role":"user","text":"appended while exporting"}\n')
            r = self.export_plain("live.tar.gz")
            by = r.manifest.by_path()
            self.assertEqual(by[".hermes/config.yaml"]["sha256"], hashlib.sha256(replaced).hexdigest())
            self.assertEqual(by[".hermes/config.yaml"]["size"], len(replaced))
            self.assertEqual(by[".hermes/sessions/20260101_000000_abc.jsonl"]["sha256"], sha256_file(log))
            v = archive.verify_archive(self.out / "live.tar.gz")
            self.assertTrue(v.ok, v.error)
            self.assertEqual(v.checked, len(self.res.items))
        finally:
            cfg.write_bytes(original)

    def test_small_file_rewritten_in_place_while_read_is_reread(self):
        target = self.home / ".hermes" / "config.yaml"
        original, new = target.read_bytes(), b"model: glm-5.4\nworkspace: /home/alice/proj\n"

        def rewrite(_st):
            with open(target, "r+b") as f:                   # same size, different bytes, in place
                f.write(new)
            return None                                      # caller re-reads: the change is what matters

        def bump(st):                                         # the read overlapped the rewrite: unstable
            return os.stat_result(st[:7] + (st.st_atime, st.st_mtime + 5.0, st.st_ctime))

        try:
            with mock.patch.object(archive.os, "fstat", self._fstat_by_inode(target, {1: lambda st: (rewrite(st), bump(st))[1]})):
                r = self.export_plain("reread.tar.gz")
            self.assertEqual(r.manifest.by_path()[".hermes/config.yaml"]["sha256"], hashlib.sha256(new).hexdigest())
            self.assertTrue(archive.verify_archive(self.out / "reread.tar.gz").ok)
        finally:
            target.write_bytes(original)

    def test_big_file_rewritten_in_place_same_size_while_read_aborts(self):
        big = self.home / ".hermes" / "big.bin"
        big.write_bytes(b"A" * 4096)
        res = scan_home(self.home, "full", ollama_models=self.home / "ollama-models")

        def rewrite(_st):                                     # happens after the bytes went into the tar
            with open(big, "r+b") as f:
                f.write(b"B" * 4096)
            return None
        try:
            with mock.patch.object(archive, "SMALL_FILE_LIMIT", 64), \
                 mock.patch.object(archive.os, "fstat", self._fstat_by_inode(big, {2: rewrite})):
                with self.assertRaises(archive.ArchiveError) as cm:
                    archive.write_archive(self.out / "big.tar.gz", res, plaintext=True, source_home=self.home)
            self.assertIn("big.bin", str(cm.exception))
            self.assertFalse((self.out / "big.tar.gz").exists())
        finally:
            big.unlink()

    def test_big_file_appended_while_read_keeps_its_prefix(self):
        big = self.home / ".hermes" / "grow.bin"
        big.write_bytes(b"A" * 4096)
        res = scan_home(self.home, "full", ollama_models=self.home / "ollama-models")

        def append(_st):                                      # a log being written: more bytes, same prefix
            with open(big, "ab") as f:
                f.write(b"B" * 100)
            return None
        try:
            with mock.patch.object(archive, "SMALL_FILE_LIMIT", 64), \
                 mock.patch.object(archive.os, "fstat", self._fstat_by_inode(big, {2: append})):
                r = archive.write_archive(self.out / "grow.tar.gz", res, plaintext=True, source_home=self.home)
            self.assertEqual(r.manifest.by_path()[".hermes/grow.bin"]["size"], 4096)
            self.assertEqual(r.manifest.by_path()[".hermes/grow.bin"]["sha256"], hashlib.sha256(b"A" * 4096).hexdigest())
            self.assertTrue(archive.verify_archive(self.out / "grow.tar.gz").ok)
        finally:
            big.unlink()

    def test_file_removed_between_scan_and_write_is_reported_not_fatal(self):
        gone = self.home / ".hermes" / "SOUL.md"
        keep = gone.read_bytes()
        gone.unlink()
        try:
            r = self.export_plain("gone.tar.gz")
        finally:
            gone.write_bytes(keep)
        codes = [w["code"] for w in r.manifest.warnings if w["path"] == ".hermes/SOUL.md"]
        self.assertEqual(codes, ["FILE_VANISHED"])
        self.assertNotIn(".hermes/SOUL.md", r.manifest.by_path())
        v = archive.verify_archive(self.out / "gone.tar.gz")
        self.assertTrue(v.ok, v.error)
        self.assertEqual(v.checked, len(self.res.items) - 1)

    @unittest.skipIf(os.geteuid() == 0, "root reads anything")
    def test_unreadable_file_is_reported_not_silently_skipped(self):
        locked = self.home / ".hermes" / "SOUL.md"
        locked.chmod(0)
        try:
            r = self.export_plain("locked.tar.gz")
        finally:
            locked.chmod(0o644)
        w = [w for w in r.manifest.warnings if w["path"] == ".hermes/SOUL.md"]
        self.assertEqual([x["code"] for x in w], ["FILE_UNREADABLE"])
        self.assertNotIn(".hermes/SOUL.md", r.manifest.by_path())
        self.assertTrue(archive.verify_archive(self.out / "locked.tar.gz").ok)

    def test_manifest_is_the_last_member_and_carries_its_own_digest(self):
        r = self.export_plain("last.tar.gz")
        with tarfile.open(self.out / "last.tar.gz", "r:gz") as t:
            names = t.getnames()
            raw = t.extractfile(MANIFEST_NAME).read()
        self.assertEqual(names[-1], MANIFEST_NAME)
        self.assertEqual(names.count(MANIFEST_NAME), 1)
        m = archive.read_manifest(self.out / "last.tar.gz")
        self.assertEqual(m.digest, hashlib.sha256(raw).hexdigest())
        self.assertEqual(m.items, r.manifest.items)
        self.assertNotIn("digest", json.loads(raw))           # the manifest cannot contain its own hash

    def test_archive_without_its_final_manifest_is_incomplete(self):
        self.export_plain("whole.tar.gz")
        with tarfile.open(self.out / "whole.tar.gz", "r:gz") as t:
            members = [(m, t.extractfile(m).read() if m.isreg() else None) for m in t.getmembers()]
        with tarfile.open(self.out / "headless.tar.gz", "w:gz") as t:
            for m, data in members[:-1]:
                t.addfile(m, io.BytesIO(data) if data is not None else None)
        with self.assertRaises(archive.IntegrityError) as cm:
            archive.read_manifest(self.out / "headless.tar.gz")
        self.assertIn("manifeste", str(cm.exception))
        v = archive.verify_archive(self.out / "headless.tar.gz")
        self.assertFalse(v.ok)
        self.assertIn("manifeste", v.error)


if __name__ == "__main__":
    unittest.main()
