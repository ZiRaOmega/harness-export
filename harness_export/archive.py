"""Streaming archive: data first, the manifest as the LAST member. Encrypted with gpg (AES-256,
symmetric) unless the user explicitly asks for plaintext. The data only ever travels through pipes:
no unencrypted copy of the export is written to disk, whatever the mode.

One single pass, hashed while written. The harnesses keep running during an export: files are
replaced, appended to, removed. So nothing is hashed "before" being written — each file is hashed
as its bytes go into the tar, and the manifest that records those hashes is written at the very end.
What the manifest says is therefore exactly what the archive holds.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import zlib
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from . import content
from .manifest import DATA_PREFIX, MANIFEST_NAME, Manifest, new_manifest

GPG_SYMMETRIC = ["--symmetric", "--cipher-algo", "AES256", "--s2k-mode", "3",
                 "--s2k-digest-algo", "SHA512", "--s2k-count", "65011712"]
GPG = "gpg"
_PASSPHRASE_ERRORS = ("bad session key", "decryption failed", "incorrect passphrase", "bad passphrase")
GZIP_MAGIC = b"\x1f\x8b"
_STREAM_ERRORS = (tarfile.TarError, OSError, EOFError, zlib.error)
SMALL_FILE_LIMIT = 8 << 20     # read whole, and read again if it changed meanwhile; bigger files stream
_REREADS = 5


class ArchiveError(Exception):
    pass


class WrongPassphrase(ArchiveError):
    pass


class IntegrityError(ArchiveError):
    pass


@dataclass
class WriteResult:
    path: str
    sha256: str
    size: int
    manifest: Manifest
    duration: float


@dataclass
class VerifyResult:
    archive_sha256: str = ""
    manifest: Manifest | None = None
    checked: int = 0
    mismatches: list = field(default_factory=list)   # {path, expected, actual}
    missing: list = field(default_factory=list)
    extra: list = field(default_factory=list)
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and not self.mismatches and not self.missing and not self.extra


# ---- byte plumbing -------------------------------------------------------------------------------

class _HashingWriter:
    def __init__(self, f):
        self.f, self.h, self.n = f, hashlib.sha256(), 0

    def write(self, b):
        self.h.update(b)
        self.n += len(b)
        return self.f.write(b)

    def flush(self):
        self.f.flush()


class _HashingReader:
    def __init__(self, f):
        self.f, self.h, self.n = f, hashlib.sha256(), 0

    def read(self, n=-1):
        b = self.f.read(n)
        self.h.update(b)
        self.n += len(b)
        return b

    def hexdigest(self) -> str:
        return self.h.hexdigest()


def _pump(src, dst):
    try:
        for chunk in iter(lambda: src.read(1 << 20), b""):
            dst.write(chunk)
    except (OSError, ValueError):
        pass          # the writer side reports the real error (gpg exit code)


def _feed(src, dst):
    """Pump, then close `dst`: gpg only ends its output once it has seen EOF on its input."""
    try:
        _pump(src, dst)
    finally:
        try:
            dst.close()
        except OSError:
            pass


def _spawn_gpg(decrypt: bool, passphrase: str, env, **popen_kw) -> subprocess.Popen:
    if shutil.which(GPG) is None:
        raise ArchiveError("gpg est requis pour chiffrer l'archive (paquet gnupg)")
    r, w = os.pipe()
    os.write(w, passphrase.encode() + b"\n")
    os.close(w)
    cmd = [GPG, "--batch", "--quiet", "--no-tty", "--pinentry-mode", "loopback", "--passphrase-fd", str(r)]
    cmd += ["--decrypt"] if decrypt else GPG_SYMMETRIC
    errf = tempfile.TemporaryFile()
    proc = subprocess.Popen(cmd, pass_fds=(r,), stderr=errf, env=env, **popen_kw)
    os.close(r)
    proc._hx_stderr = errf  # type: ignore[attr-defined]
    return proc


def _finish_gpg(proc, timeout=60):
    """Exit status of gpg once its output was consumed. Raises the classified error on failure."""
    if proc is None:
        return
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        _close_stderr(proc)
        raise ArchiveError("gpg n'a pas terminé") from None
    text = _stderr_text(proc)
    if rc != 0:
        low = text.lower()
        cls = WrongPassphrase if any(k in low for k in _PASSPHRASE_ERRORS) else ArchiveError
        raise cls("gpg : " + (text or f"code de sortie {rc}"))


def _close_stderr(proc):
    try:
        proc._hx_stderr.close()  # type: ignore[attr-defined]
    except OSError:
        pass


def _stderr_text(proc) -> str:
    errf = proc._hx_stderr  # type: ignore[attr-defined]
    if errf.closed:
        return ""
    errf.seek(0)
    text = errf.read().decode(errors="replace").strip()
    _close_stderr(proc)
    return text


def _gpg_error(proc, default=ArchiveError):
    text = _stderr_text(proc)
    low = text.lower()
    cls = WrongPassphrase if any(k in low for k in _PASSPHRASE_ERRORS) else default
    return cls("gpg : " + (text or f"code de sortie {proc.returncode}"))


def _file_sha256(proc, hasher) -> str:
    """SHA-256 of the archive as it is on disk — what `<archive>.sha256` records, whatever the mode."""
    fh = getattr(proc, "_hx_file", None)
    return fh.hexdigest() if fh is not None else hasher.hexdigest()


@contextmanager
def _open_stream(path, passphrase, env=None):
    """Yields (binary stream of the tar.gz, gpg process or None). Magic bytes decide the mode, so a
    plaintext archive is never mistaken for an encrypted one and vice versa."""
    with open(path, "rb") as probe:
        magic = probe.read(2)
    # A high bit in the first byte is the OpenPGP packet-header signature. Anything else
    # (a text file, a truncated download, another tool's output) is not an archive at all:
    # telling the user "passphrase required" would send them chasing the wrong problem.
    looks_openpgp = bool(magic) and magic[0] & 0x80 == 0x80
    if passphrase is None:
        if magic != GZIP_MAGIC:
            if not looks_openpgp:
                raise IntegrityError(f"{path} n'est pas une archive harness-export "
                                     "(ni gzip en clair, ni archive OpenPGP)")
            raise ArchiveError("l'archive est chiffrée : passphrase requise")
        f = open(path, "rb")
        try:
            yield f, None
        finally:
            f.close()
        return
    if magic == GZIP_MAGIC:
        raise ArchiveError("l'archive n'est pas chiffrée : ne passez pas de passphrase")
    if not looks_openpgp:
        raise IntegrityError(f"{path} n'est pas une archive chiffrée valide "
                             "(en-tête OpenPGP absent)")
    with open(path, "rb") as src:
        # gpg is fed by a thread through a hashing reader: the SHA-256 of the archive *file* (what
        # `<archive>.sha256` records) is known without a second pass over a possibly huge file.
        file_hash = _HashingReader(src)
        proc = _spawn_gpg(True, passphrase, env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        proc._hx_file = file_hash  # type: ignore[attr-defined]
        feeder = threading.Thread(target=_feed, args=(file_hash, proc.stdin), daemon=True)
        feeder.start()
        try:
            yield proc.stdout, proc
        finally:
            # closing our stdout end first: a stream abandoned half-way makes gpg exit, which
            # unblocks the feeder; only then is it safe to close gpg's stdin.
            proc.stdout.close()
            feeder.join(timeout=30)
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            try:
                proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            _close_stderr(proc)


def is_encrypted(path) -> bool:
    """True when the file starts like an OpenPGP stream, False for gzip or anything else.

    Lets `diff` decide whether a second archive needs its own passphrase, without
    guessing from the file name.
    """
    with open(path, "rb") as probe:
        magic = probe.read(2)
    return magic != GZIP_MAGIC and bool(magic) and magic[0] & 0x80 == 0x80


# ---- write ---------------------------------------------------------------------------------------

class _Vanished(Exception):
    """The scan saw it, it is gone now: reported, never fatal (the harnesses keep running)."""


def _rm(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def _read_stable(path, retries=_REREADS) -> tuple[bytes, os.stat_result]:
    """Whole content of a small file, proven unchanged across the read (size, mtime and ctime before
    and after). A file rewritten in place meanwhile is simply read again."""
    for _ in range(retries):
        with open(path, "rb") as f:
            b = os.fstat(f.fileno())
            data = f.read()
            a = os.fstat(f.fileno())
        if len(data) == a.st_size and (a.st_mtime_ns, a.st_ctime_ns) == (b.st_mtime_ns, b.st_ctime_ns):
            return data, a
    raise ArchiveError(f"fichier réécrit sans arrêt pendant l'export : {path}")


def _entry(item) -> dict:
    return {"path": item.path, "harness": item.harness, "category": item.category, "kind": item.kind,
            "size": item.size, "mode": item.mode, "mtime": item.mtime, "link_target": item.link_target,
            "sha256": None, "sqlite": False}


def _write_sqlite(tar, ti, d, src, now, snap_dir) -> None:
    """A live database is never read raw: a consistent snapshot (online backup API) is taken, written
    and hashed from the snapshot, then deleted. The snapshot lives only until it is in the tar, next
    to the archive being written (disk space already chosen for the export, never RAM-backed /tmp)."""
    fd, snap = tempfile.mkstemp(prefix="hx-snapshot-", dir=str(snap_dir))
    os.close(fd)
    try:
        try:
            content.snapshot_sqlite(src, snap)
            d["snapshot"] = "backup"
        except content.SnapshotError as exc:
            d["warning"] = {"code": "SQLITE_SNAPSHOT_FAILED", "path": d["path"],
                            "detail": f"{exc} ; copie brute (peut être incohérente)"}
            content.copy_raw(src, snap)
            d["snapshot"] = "raw"
            if os.path.exists(src + "-wal"):
                content.copy_raw(src + "-wal", snap + "-wal")
                d["wal_sidecar"] = True
        with open(snap, "rb") as f:
            st = os.fstat(f.fileno())
            hr = _HashingReader(f)
            ti.size = st.st_size
            tar.addfile(ti, hr)
            d["sha256"] = hr.hexdigest()
            if d.get("wal_sidecar"):
                with open(snap + "-wal", "rb") as wf:
                    wi = tarfile.TarInfo(DATA_PREFIX + d["path"] + "-wal")
                    wi.size, wi.mode, wi.mtime, wi.uid, wi.gid = os.fstat(wf.fileno()).st_size, 0o600, now, 0, 0
                    tar.addfile(wi, wf)
        d.update(sqlite=True, size=ti.size)
    finally:
        _rm(snap)
        _rm(snap + "-wal")


def _write_item(tar, item, now, snap_dir) -> dict:
    """Write one scanned item into the tar, hashing the bytes as they are written. Returns its
    manifest line. Raises _Vanished (gone), PermissionError (unreadable) or OSError."""
    d = _entry(item)
    ti = tarfile.TarInfo(DATA_PREFIX + item.path)
    ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = d["mode"], d["mtime"], 0, 0, "", ""
    if item.kind == "link":
        ti.type, ti.linkname, ti.size = tarfile.SYMTYPE, item.link_target, 0
        tar.addfile(ti)
        return d
    src = item.source
    try:
        small = os.stat(src).st_size <= SMALL_FILE_LIMIT
    except FileNotFoundError as exc:
        raise _Vanished(str(exc)) from None
    if content.is_sqlite(src):
        _write_sqlite(tar, ti, d, src, now, snap_dir)
        return d
    if small:
        data, st = _read_stable(src)
        ti.size = len(data)
        tar.addfile(ti, io.BytesIO(data))
        d["sha256"] = hashlib.sha256(data).hexdigest()
    else:
        with open(src, "rb") as f:
            st = os.fstat(f.fileno())
            ti.size = st.st_size
            hr = _HashingReader(f)
            try:
                tar.addfile(ti, hr)
            except (OSError, tarfile.TarError) as exc:
                raise ArchiveError(f"fichier tronqué pendant sa lecture : {item.path} ({exc})") from None
            d["sha256"] = hr.hexdigest()
            a = os.fstat(f.fileno())
            # A file that grew is fine: its prefix is in the archive, the hash is the prefix's hash.
            # Same size but touched in place: the bytes may be a mix of two versions. Never guessed.
            if a.st_size == st.st_size and (a.st_mtime_ns, a.st_ctime_ns) != (st.st_mtime_ns, st.st_ctime_ns):
                raise ArchiveError(f"fichier réécrit en place pendant sa lecture : {item.path} "
                                   "(taille identique, contenu incertain) — relancez l'export")
    d.update(size=ti.size, mode=stat.S_IMODE(st.st_mode), mtime=int(st.st_mtime))
    return d


def _count(manifest: Manifest) -> None:
    by_h, by_c, files, links = {}, {}, 0, 0
    for d in manifest.items:
        if d["kind"] == "link":
            links += 1
            continue
        files += 1
        by_h[d["harness"]] = by_h.get(d["harness"], 0) + 1
        by_c[d["category"]] = by_c.get(d["category"], 0) + d["size"]
    manifest.counts = {"items": len(manifest.items), "files": files, "links": links,
                       "bytes": manifest.total_bytes(), "empty_dirs": len(manifest.empty_dirs),
                       "by_harness": dict(sorted(by_h.items())), "by_category": dict(sorted(by_c.items()))}


def _open_private(path):
    """Create/open a file readable by its owner only (0600), whatever the umask or a previous mode:
    the archive holds every credential of the machine."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        pass
    return os.fdopen(fd, "wb")


def _write_private(path, text: str) -> None:
    with _open_private(path) as f:
        f.write(text.encode())


def _stream_write(partial: Path, scan, manifest: Manifest, passphrase, progress, env,
                  snap_dir) -> tuple[str, int]:
    """Returns (sha256, size) of the final archive bytes."""
    proc = copier = out = raw = hashed_out = None
    if passphrase is None:
        raw = _open_private(partial)
        sink = _HashingWriter(raw)
    else:
        proc = _spawn_gpg(False, passphrase, env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        out = _open_private(partial)
        hashed_out = _HashingWriter(out)
        copier = threading.Thread(target=_pump, args=(proc.stdout, hashed_out), daemon=True)
        copier.start()
        sink = proc.stdin
    now = int(time.time())
    try:
        # level 6, measured on real data (state.db sample): ratio 0.293 vs 0.291 at level 9, 1.6x faster
        with gzip.GzipFile(filename="", mode="wb", fileobj=sink, compresslevel=6, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                warnings = list(manifest.warnings)
                items = []
                total = sum(i.size for i in scan.items if i.kind == "file")
                done = 0
                for item in scan.items:
                    try:
                        d = _write_item(tar, item, now, snap_dir)
                    except _Vanished as exc:
                        warnings.append({"code": "FILE_VANISHED", "path": item.path, "detail": str(exc)})
                        continue
                    except FileNotFoundError as exc:
                        warnings.append({"code": "FILE_VANISHED", "path": item.path, "detail": str(exc)})
                        continue
                    except PermissionError as exc:
                        warnings.append({"code": "FILE_UNREADABLE", "path": item.path, "detail": str(exc)})
                        continue
                    except OSError as exc:
                        raise ArchiveError(f"lecture impossible : {item.path} : {exc}") from None
                    w = d.pop("warning", None)
                    if w:
                        warnings.append(w)
                    items.append(d)
                    done += d["size"]
                    if progress:
                        progress("write", done, total, item.path)
                for rel in manifest.empty_dirs:
                    di = tarfile.TarInfo(DATA_PREFIX + rel)
                    di.type, di.mode, di.mtime = tarfile.DIRTYPE, manifest.dir_modes.get(rel, 0o755), now
                    tar.addfile(di)
                manifest.items = sorted(items, key=lambda d: d["path"])
                manifest.warnings = warnings
                _count(manifest)
                data = manifest.to_json().encode()
                ti = tarfile.TarInfo(MANIFEST_NAME)
                ti.size, ti.mode, ti.mtime = len(data), 0o600, now
                tar.addfile(ti, io.BytesIO(data))
    finally:
        if proc is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
            copier.join()
            proc.stdout.close()
        if out is not None:
            out.close()
        if raw is not None:
            raw.close()
    if proc is not None:
        _finish_gpg(proc, timeout=300)
        return hashed_out.h.hexdigest(), hashed_out.n
    return sink.h.hexdigest(), sink.n


def write_archive(out_path, scan, passphrase=None, *, plaintext=False, progress=None, tmp_dir=None,
                  env=None, source_home=None) -> WriteResult:
    """Build `<out>` (+ `<out>.sha256`). Encrypted by default: a passphrase is mandatory unless
    `plaintext=True`. Nothing is left behind: the file appears under its final name only once complete.
    A single pass over the data: files that change, appear or vanish meanwhile neither corrupt the
    archive nor stop it — they are recorded in `manifest.warnings` (see cmd_export for the exit code).
    `tmp_dir` is where the transient SQLite snapshots live (default: next to the archive)."""
    out_path = Path(out_path)
    if not plaintext and not passphrase:
        raise ArchiveError("une passphrase est requise (ou --plaintext en connaissance de cause)")
    if plaintext and passphrase is not None:
        raise ArchiveError("--plaintext et une passphrase sont exclusifs l'un de l'autre")
    if not plaintext and out_path.suffix != ".gpg":
        out_path = out_path.with_name(out_path.name + ".gpg")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    partial = out_path.with_name(out_path.name + ".partial")
    t0 = time.time()
    manifest = new_manifest(scan, source_home or str(Path.home()), not plaintext)
    try:
        digest, size = _stream_write(partial, scan, manifest, passphrase, progress, env,
                                     Path(tmp_dir) if tmp_dir else out_path.parent)
        os.replace(partial, out_path)
        _write_private(str(out_path) + ".sha256", f"{digest}  {out_path.name}\n")
        return WriteResult(str(out_path), digest, size, manifest, time.time() - t0)
    finally:
        _rm(partial)


# ---- read ----------------------------------------------------------------------------------------

def _stream_error(exc, proc, wait: float = 0):
    """A stream that cannot be read: gpg's own failure (wrong passphrase) is reported as such
    rather than as a generic unreadable stream.

    On a slow machine gpg may not have exited yet when tarfile rejects the first bytes.
    Waiting briefly at open time is what makes "wrong passphrase" deterministic instead of
    a timing race between "Bad session key" and "not a gzip file".
    """
    if proc is not None:
        if wait and proc.poll() is None:
            try:
                proc.wait(timeout=wait)
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() not in (None, 0):
            return _gpg_error(proc, IntegrityError)
    return IntegrityError(f"archive illisible : {exc}")


@contextmanager
def open_tar(path, passphrase=None, env=None):
    """Yields (tar stream, gpg process or None, hashing reader). Data members come first; the
    manifest is the last member — the whole stream must be consumed to reach it."""
    with _open_stream(path, passphrase, env) as (stream, proc):
        hasher = _HashingReader(stream)
        try:
            tar = tarfile.open(fileobj=hasher, mode="r|gz")
        except _STREAM_ERRORS as exc:
            raise _stream_error(exc, proc, wait=5) from None
        try:
            yield tar, proc, hasher
        finally:
            tar.close()


def _drain(hasher) -> None:
    """Plaintext archives: read the tail so the hash covers the whole file."""
    try:
        for _ in iter(lambda: hasher.read(1 << 20), b""):
            pass
    except _STREAM_ERRORS:
        pass


def _load(raw: bytes) -> Manifest:
    try:
        m = Manifest.from_json(raw.decode())
    except ValueError as exc:
        raise IntegrityError(str(exc)) from None
    m.digest = hashlib.sha256(raw).hexdigest()     # not serialised: a manifest cannot hold its own hash
    return m


def _manifest_member(tar, member) -> bytes:
    f = tar.extractfile(member)
    if f is None:
        raise IntegrityError("manifeste illisible")
    return f.read()


def read_manifest(path, passphrase=None, *, env=None) -> Manifest:
    """The manifest is the last member: the stream is read to its end (through pipes, nothing
    written). An archive that ends without it is incomplete."""
    with open_tar(path, passphrase, env) as (tar, proc, _):
        raw = None
        try:
            for member in tar:
                if member.name == MANIFEST_NAME:
                    if raw is not None:
                        raise IntegrityError("deux manifestes dans l'archive")
                    raw = _manifest_member(tar, member)
        except _STREAM_ERRORS as exc:
            raise _stream_error(exc, proc) from None
        if proc is not None:
            _finish_gpg(proc)
    if raw is None:
        raise IntegrityError("archive incomplète : manifeste final absent")
    return _load(raw)


def verify_archive(path, passphrase=None, *, expected_sha256=None, env=None, progress=None) -> VerifyResult:
    """Decrypt + read the whole archive in one pass, then compare every member to the manifest
    (the last member). Never writes anything."""
    path = Path(path)
    res = VerifyResult()
    seen: dict = {}
    raw = None
    try:
        with open_tar(path, passphrase, env) as (tar, proc, hasher):
            try:
                for member in tar:
                    if member.name == MANIFEST_NAME:
                        if raw is not None:
                            raise IntegrityError("deux manifestes dans l'archive")
                        raw = _manifest_member(tar, member)
                        continue
                    if not member.name.startswith(DATA_PREFIX):
                        res.extra.append(member.name)
                        continue
                    rel = member.name[len(DATA_PREFIX):]
                    if member.isreg():
                        hr = _HashingReader(tar.extractfile(member))
                        for _ in iter(lambda: hr.read(1 << 20), b""):
                            pass
                        seen[rel] = {"kind": "file", "sha256": hr.hexdigest(), "size": member.size,
                                     "mode": member.mode}
                    elif member.issym():
                        seen[rel] = {"kind": "link", "link_target": member.linkname}
                    elif member.isdir():
                        seen.setdefault(rel, {"kind": "dir"})
                    else:
                        res.extra.append(rel)
            except _STREAM_ERRORS as exc:
                res.error = f"archive illisible ou incomplète : {exc}"
            _drain(hasher)
            res.archive_sha256 = _file_sha256(proc, hasher)
            if proc is not None and res.error is None:
                _finish_gpg(proc)
    except WrongPassphrase:
        raise
    except ArchiveError as exc:
        res.error = str(exc)
        return res
    if res.error is not None:
        return res
    if raw is None:
        res.error = "archive incomplète : manifeste final absent"
        return res
    res.manifest = m = _load(raw)
    by = m.by_path()
    for rel, d in by.items():
        s = seen.get(rel)
        if s is None:
            res.missing.append(rel)
            continue
        if d["kind"] == "file" and s["kind"] == "file":
            if s["sha256"] != d["sha256"]:
                res.mismatches.append({"path": rel, "expected": d["sha256"], "actual": s["sha256"]})
            elif s["size"] != d["size"]:
                res.mismatches.append({"path": rel, "expected": f"taille {d['size']}", "actual": f"taille {s['size']}"})
            elif s["mode"] != d["mode"]:
                res.mismatches.append({"path": rel, "expected": f"droits {d['mode']:o}", "actual": f"droits {s['mode']:o}"})
        elif d["kind"] == "link" and s["kind"] == "link":
            if s["link_target"] != d["link_target"]:
                res.mismatches.append({"path": rel, "expected": d["link_target"], "actual": s["link_target"]})
        else:
            res.mismatches.append({"path": rel, "expected": d["kind"], "actual": "type inattendu"})
    res.missing += [rel for rel in m.empty_dirs if rel not in seen]
    res.checked = sum(1 for p in by if p in seen)
    expected = set(by) | set(m.empty_dirs) | {p + "-wal" for p, d in by.items() if d.get("wal_sidecar")}
    res.extra += sorted(r for r in seen if r not in expected)
    if progress:
        progress("verify", res.checked, len(by), "")
    if expected_sha256 and expected_sha256.lower() != res.archive_sha256:
        res.error = (f"SHA-256 de l'archive différent du fichier .sha256 "
                     f"(attendu {expected_sha256[:12]}…, obtenu {res.archive_sha256[:12]}…)")
    return res
