"""Restore an archive into a HOME. Always in two steps: plan_restore() decides and explains every
write (dry-run), apply_restore() streams the archive and writes only what the plan allows."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import archive, catalog, content, liveness
from .manifest import DATA_PREFIX, MANIFEST_NAME, Manifest
from .scan import detect_ollama_models

TMP_SUFFIX = ".harness-export-tmp"
OLLAMA_REL = "ollama/models"
EXTERNAL = catalog.EXTERNAL_PREFIX + "/"


class RestoreError(Exception):
    pass


class RestoreRefused(RestoreError):
    pass


class InvalidArchive(RestoreError, archive.IntegrityError):
    """The archive does not match its manifest: nothing is written."""
    pass


def safe_rel(rel: str) -> bool:
    """A member path may only be a clean relative path inside its root."""
    if not rel or rel.startswith("/") or "\\" in rel or "\x00" in rel:
        return False
    if len(rel) > 1 and rel[1] == ":":
        return False
    return all(p not in ("", ".", "..") for p in rel.split("/"))


def _resolve(rel, home: Path, ollama_models, allow_external: bool):
    """(absolute target path, None, root it must stay under) or (None, reason, None).

    `ollama_models` given explicitly = the store is created if missing; None = only an existing store
    detected on this machine is used."""
    if not safe_rel(rel):
        return None, "chemin refusé (sortie de la racine)", None
    if not rel.startswith(EXTERNAL):
        return str(home / rel), None, home
    rest = rel[len(EXTERNAL):]
    if rest.startswith(OLLAMA_REL):
        explicit = ollama_models is not None
        models = ollama_models if explicit else detect_ollama_models()
        if not models:
            return None, "répertoire Ollama introuvable sur cette machine (--ollama-models DIR)", None
        if not explicit and not os.path.isdir(models):
            return None, f"répertoire Ollama introuvable : {models}", None
        top = Path(models)
        top = top.resolve() if top.exists() else Path(os.path.normpath(top))
        return str(top / rest[len(OLLAMA_REL):].lstrip("/")), None, top
    if not allow_external:
        return None, "hors de $HOME sur cette machine (--allow-external pour l'écrire)", None
    return "/" + rest, None, Path("/")


def target_of(rel, home, ollama_models=None, allow_external=False):
    """(absolute target path, None) or (None, reason)."""
    tgt, reason, _ = _resolve(rel, Path(home), ollama_models, allow_external)
    return tgt, reason


def _writable(path: Path) -> bool:
    cur = path
    while not cur.exists():
        if cur.parent == cur:
            return False
        cur = cur.parent
    return os.access(cur, os.W_OK)


def _symlink_in_parents(parent: Path, top: Path):
    """The first component from `top` down to `parent` that is a symlink (or not a directory)."""
    try:
        rel = parent.relative_to(top)
    except ValueError:
        return None
    cur = top
    for part in rel.parts:
        cur = cur / part
        if os.path.islink(cur):
            return str(cur)
        if os.path.exists(cur) and not os.path.isdir(cur):
            return str(cur)
    return None


def _ensure_parents(parent: Path, top: Path):
    """Create `parent` and its missing ancestors. Below `top`, a symlink is never followed: it
    could point anywhere."""
    missing = []
    cur = parent
    while not cur.exists():
        if cur.parent == cur:
            break
        missing.append(cur)
        cur = cur.parent
    top_str = str(top)
    for path in reversed(missing):
        under_top = str(path) == top_str or str(path).startswith(top_str.rstrip("/") + "/")
        if under_top and (os.path.islink(path) or (os.path.exists(path) and not os.path.isdir(path))):
            raise RestoreRefused(f"{path} est un lien symbolique : écriture refusée")
        path.mkdir(exist_ok=True)


def _read_pid(pid_file: Path):
    """PID held by a pid file (a JSON object with a "pid" key, a bare number, or text holding one)."""
    try:
        txt = pid_file.read_text(errors="replace").strip()
    except OSError:
        return None
    try:
        val = json.loads(txt)
    except ValueError:
        m = re.search(r"\d{2,}", txt)
        return int(m.group()) if m else None
    if isinstance(val, dict):
        val = val.get("pid")
    return val if isinstance(val, int) and not isinstance(val, bool) and val > 1 else None


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _live_daemons(home: Path, plan: "Plan") -> list:
    """Agents running on the target machine, from the pid files that sit at or just below the roots
    the restore is about to write into. Nothing is signalled, stopped or killed: the user decides."""
    out = []
    for top in sorted({p.split("/")[0] for p in plan.targets}):
        base = home / top
        if not base.is_dir():
            continue
        for pattern in ("*.pid", "*/*.pid"):
            for pid_file in sorted(base.glob(pattern)):
                pid = _read_pid(pid_file)
                if pid is not None and _alive(pid):
                    out.append({"path": str(pid_file.relative_to(home)), "pid": pid})
    return out


def _apply_dir_modes(manifest: Manifest, plan: "Plan") -> None:
    """Set back the restrictive permission bits of restored directories: a 0700 vault must not
    come back as 0755. Deepest first, existing directories under the target HOME only."""
    home = Path(plan.target_home)
    for rel, mode in sorted(manifest.dir_modes.items(), key=lambda kv: -kv[0].count("/")):
        tgt, reason, _top = _resolve(rel, home, plan.ollama_models, False)
        if reason or tgt is None or not tgt.startswith(str(home).rstrip("/") + "/"):
            continue
        if os.path.isdir(tgt) and not os.path.islink(tgt):
            os.chmod(tgt, mode & 0o7777)


@dataclass
class Plan:
    manifest: Manifest
    target_home: str
    ollama_models: str | None = None
    overwrite: bool = True
    create: list = field(default_factory=list)
    replace: list = field(default_factory=list)
    identical: list = field(default_factory=list)      # same content already there: left untouched
    links: list = field(default_factory=list)
    dirs: list = field(default_factory=list)           # empty directories to create
    skipped: list = field(default_factory=list)        # {path, reason}
    refused: list = field(default_factory=list)        # {path, reason}
    open_files: list = field(default_factory=list)     # {path, pids: [{pid, name}]}
    warnings: list = field(default_factory=list)       # limitations that do not block a dry-run or restore
    live_daemons: list = field(default_factory=list)   # {path, pid}: agents running on the target machine
    remap: dict = field(default_factory=dict)          # link path -> rewritten target
    targets: dict = field(default_factory=dict)        # path -> absolute target
    tops: dict = field(default_factory=dict)           # path -> root the target must stay under
    backup_root: str = ""
    manifest_digest: str | None = None                 # SHA-256 of the planned archive's manifest member

    def summary(self) -> dict:
        return {"create": len(self.create), "replace": len(self.replace), "identical": len(self.identical),
                "links": len(self.links), "dirs": len(self.dirs), "skipped": len(self.skipped),
                "refused": len(self.refused), "open": len(self.open_files)}

    def blocked(self) -> list:
        return self.open_files


def plan_restore(manifest: Manifest, target_home, *, ollama_models=None, allow_external=False, only=None,
                 backup_root=None, overwrite=True, include_self=False, check_open=True) -> Plan:
    """Decide everything, write nothing."""
    home = Path(target_home)
    if str(home) == "/" or not home.is_dir():
        raise RestoreRefused(f"--home doit être un dossier existant, pas « {target_home} »")
    home = home.resolve()
    if getattr(os, "geteuid", lambda: 1)() == 0:
        raise RestoreRefused("restauration en root refusée : tout serait écrit comme appartenant à root, et les agents "
                             "de l'utilisateur ne pourraient plus y écrire ; relancez avec le compte de l'utilisateur")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    plan = Plan(manifest=manifest, target_home=str(home), ollama_models=ollama_models, overwrite=overwrite,
                backup_root=str(backup_root or home / f".harness-export-restore-backup-{stamp}"),
                manifest_digest=getattr(manifest, "digest", None))
    if not liveness.available():
        plan.warnings.append("détection des fichiers utilisés par un agent : indisponible sur ce système (pas de /proc) ; "
                             "arrêtez vos agents avant d'importer")
    src_home = manifest.source_home.rstrip("/")

    def locate(rel):
        tgt, reason, top = _resolve(rel, home, ollama_models, allow_external)
        if reason is None and not tgt.startswith(str(home) + "/") and not _writable(Path(tgt).parent):
            reason = (f"non accessible en écriture : {tgt} — pour les manifests Ollama, indiquez un magasin où "
                      "vous pouvez écrire (--ollama-models DIR) ou refaites « ollama pull » sur la cible")
        return tgt, reason, top

    for d in manifest.items:
        if only and d["harness"] not in only:
            plan.skipped.append({"path": d["path"], "reason": "hors de --only"})
            continue
        tgt, reason, top = locate(d["path"])
        if reason:
            plan.skipped.append({"path": d["path"], "reason": reason})
            continue
        plan.targets[d["path"]] = tgt
        plan.tops[d["path"]] = str(top)
        bad = _symlink_in_parents(Path(tgt).parent, top)
        if bad:
            plan.refused.append({"path": d["path"],
                                 "reason": f"le dossier parent {bad} est un lien symbolique sur cette machine"})
            continue
        if d["kind"] == "link":
            plan.links.append(d["path"])
            new = d["link_target"] or ""
            if new.startswith(src_home + "/") and src_home != str(home):
                plan.remap[d["path"]] = str(home) + new[len(src_home):]
            continue
        if not os.path.lexists(tgt):
            plan.create.append(d["path"])
            continue
        st = os.lstat(tgt)
        if stat.S_ISDIR(st.st_mode):
            plan.refused.append({"path": d["path"], "reason": "un dossier existe déjà là où un fichier doit aller"})
            continue
        if not overwrite:
            plan.skipped.append({"path": d["path"], "reason": "existe déjà (--no-overwrite)"})
            continue
        if stat.S_ISREG(st.st_mode) and st.st_size == d["size"] and content.sha256_file(tgt)[0] == d["sha256"]:
            plan.identical.append(d["path"])
        else:
            plan.replace.append(d["path"])
    for rel in manifest.empty_dirs:
        if only and catalog.classify_rel(rel, is_dir=True)[0] not in only:
            continue
        tgt, reason, top = locate(rel)
        if reason or os.path.lexists(tgt):
            continue
        if _symlink_in_parents(Path(tgt), top) is None:
            plan.dirs.append(rel)
            plan.targets[rel] = tgt
            plan.tops[rel] = str(top)
    if check_open and plan.replace:
        held = liveness.open_files([plan.targets[p] for p in plan.replace], include_self=include_self)
        for p, pids in sorted(held.items()):
            plan.open_files.append({"path": p, "pids": pids})
    # Free space: the files to write, plus a copy of each existing file that will be replaced (both
    # are on disk at the same time). Checked here, before anything is written.
    sizes = {d["path"]: d["size"] for d in manifest.items if d["kind"] == "file"}
    need = sum(sizes.get(p, 0) for p in plan.create + plan.replace)
    for p in plan.replace:
        try:
            need += os.lstat(plan.targets[p]).st_size
        except OSError:
            pass
    if need:
        free = shutil.disk_usage(str(home)).free
        if free < need:
            raise RestoreRefused(f"espace disque insuffisant dans {home} : {need} octets nécessaires "
                                 f"(fichiers à écrire + sauvegarde de l'existant), {free} disponibles")
    plan.live_daemons = _live_daemons(home, plan)
    return plan


@dataclass
class Report:
    written: int = 0
    identical: int = 0
    links: int = 0
    dirs: int = 0
    backed_up: int = 0
    skipped: list = field(default_factory=list)
    refused: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    remapped_links: list = field(default_factory=list)
    old_home_refs: list = field(default_factory=list)
    forced: list = field(default_factory=list)
    backup_dir: str | None = None
    duration: float = 0.0

    def __str__(self) -> str:
        s = (f"terminée en {self.duration:.1f} s : {self.written} fichier(s) écrit(s), {self.links} lien(s), "
             f"{self.dirs} dossier(s), {self.identical} identique(s), {self.backed_up} sauvegardé(s)")
        if self.backup_dir:
            s += f"\n  sauvegarde de l'existant : {self.backup_dir}"
        if self.remapped_links:
            s += f"\n  liens re-mappés vers le nouveau HOME : {len(self.remapped_links)}"
        if self.old_home_refs:
            s += f"\n  fichiers citant l'ancien HOME ({len(self.old_home_refs)}) : " + \
                 ", ".join(self.old_home_refs[:5]) + (" …" if len(self.old_home_refs) > 5 else "")
        if self.skipped:
            s += f"\n  ignorés : {len(self.skipped)}"
        if self.refused:
            s += f"\n  refusés : {len(self.refused)}"
        if self.errors:
            s += f"\n  erreurs : {len(self.errors)}"
        return s


def _rm(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def _backup_rel(tgt: str, home: str) -> str:
    prefix = home.rstrip("/") + "/"
    return tgt[len(prefix):] if tgt.startswith(prefix) else EXTERNAL + tgt.lstrip("/")


def _backup_if_exists(tgt: str, plan: Plan, rep: Report) -> None:
    """Move an existing file/link aside (the link itself, never its target). Reversible."""
    if not os.path.lexists(tgt):
        return
    dest = Path(plan.backup_root) / _backup_rel(tgt, plan.target_home)
    dest.parent.mkdir(parents=True, exist_ok=True)
    os.replace(tgt, dest)
    rep.backed_up += 1
    rep.backup_dir = plan.backup_root


def apply_restore(archive_path, plan: Plan, *, passphrase=None, env=None, force=False, progress=None) -> Report:
    """Stream the archive and write what the plan allows. Every member is checked against its
    SHA-256 while it is written; a mismatch aborts before that file is put in place."""
    if plan.open_files and not force:
        names = "; ".join(f"{o['path']} (pid {', '.join(str(p['pid']) for p in o['pids'])})" for o in plan.open_files)
        raise RestoreRefused(f"fichiers utilisés par un processus en cours : {names}. "
                             "Arrêtez les agents concernés (ou --force pour écraser quand même).")
    manifest = plan.manifest
    by = manifest.by_path()
    rep = Report(forced=[o["path"] for o in plan.open_files] if force else [])
    t0 = time.time()
    skip = {s["path"]: s["reason"] for s in plan.skipped}
    refused = {r["path"]: r["reason"] for r in plan.refused}
    identical = set(plan.identical)
    writable = set(plan.create) | (set(plan.replace) if plan.overwrite else set())
    link_paths = set(plan.links)
    dirs = set(plan.dirs)
    home = plan.target_home
    src = manifest.source_home.encode()
    check_refs = manifest.source_home != home
    total = sum(d["size"] for d in manifest.items if d["path"] in writable)
    done = 0
    with archive.open_tar(archive_path, passphrase, env) as (tar, proc, _):
        final_seen = False
        try:
            # The manifest is the LAST member. Every file is checked against the planned manifest
            # (its hash, size, mode) as it is written, so an archive other than the planned one is
            # caught at its first differing file; the final manifest confirms it beyond doubt.
            for member in tar:
                if member.name == MANIFEST_NAME:
                    final_seen = True
                    digest = hashlib.sha256(archive._manifest_member(tar, member)).hexdigest()
                    if plan.manifest_digest and digest != plan.manifest_digest:
                        raise InvalidArchive("l'archive ne correspond pas au plan (manifeste différent) ; "
                                             "les fichiers déjà écrits sont conformes au plan, l'existant est dans la sauvegarde")
                    continue
                if not member.name.startswith(DATA_PREFIX):
                    rep.errors.append({"path": member.name, "reason": "membre hors de data/"})
                    continue
                rel = member.name[len(DATA_PREFIX):]
                if member.isdir():
                    if rel in dirs:
                        _ensure_parents(Path(plan.targets[rel]), Path(plan.tops[rel]))
                        rep.dirs += 1
                    continue
                if rel.endswith("-wal") and rel[:-4] in by and by[rel[:-4]].get("wal_sidecar"):
                    base = plan.targets.get(rel[:-4])
                    if base:
                        with open(base + "-wal", "wb") as out:
                            for chunk in iter(lambda: tar.extractfile(member).read(1 << 20), b""):
                                out.write(chunk)
                    continue
                d = by.get(rel)
                if d is None:
                    rep.errors.append({"path": rel, "reason": "absent du manifeste"})
                    continue
                if rel in skip:
                    rep.skipped.append({"path": rel, "reason": skip[rel]})
                    continue
                if rel in refused:
                    rep.refused.append({"path": rel, "reason": refused[rel]})
                    continue
                if rel in identical:
                    rep.identical += 1
                    continue
                tgt = plan.targets[rel]
                top = Path(plan.tops.get(rel, home))
                if d["kind"] == "link":
                    if rel not in link_paths:
                        continue
                    _ensure_parents(Path(tgt).parent, top)
                    _backup_if_exists(tgt, plan, rep)
                    new = plan.remap.get(rel, d["link_target"])
                    os.symlink(new, tgt)
                    rep.links += 1
                    if rel in plan.remap:
                        rep.remapped_links.append({"path": rel, "from": d["link_target"], "to": new})
                    continue
                if rel not in writable:
                    continue
                _ensure_parents(Path(tgt).parent, top)
                tmp = tgt + TMP_SUFFIX
                h = hashlib.sha256()
                size = 0
                has_ref = False
                tail = b""
                f = tar.extractfile(member)
                try:
                    with open(tmp, "wb") as out:
                        for chunk in iter(lambda: f.read(1 << 20), b""):
                            out.write(chunk)
                            h.update(chunk)
                            size += len(chunk)
                            if check_refs and not has_ref and not d.get("sqlite"):
                                has_ref = src in tail + chunk
                                tail = chunk[-(len(src) - 1):]
                    if h.hexdigest() != d["sha256"] or size != d["size"]:
                        raise InvalidArchive(f"{rel} : contenu différent du manifeste (SHA-256), restauration interrompue ; "
                                             "les fichiers déjà écrits sont en place, l'existant est dans la sauvegarde")
                    with open(tmp, "rb") as probe:
                        is_db = probe.read(16) == content.SQLITE_MAGIC
                    if is_db:
                        bad = content.sqlite_quick_check(tmp)
                        if bad is not None:
                            _rm(tmp)
                            rep.errors.append({"path": rel, "reason": f"base SQLite non intègre (quick_check) : {bad} ; "
                                                                     "non mise en place, l'existant est conservé"})
                            continue
                    _backup_if_exists(tgt, plan, rep)
                    os.replace(tmp, tgt)
                    os.chmod(tgt, d["mode"] & 0o7777)
                    os.utime(tgt, (d["mtime"], d["mtime"]))
                except BaseException:
                    _rm(tmp)
                    raise
                rep.written += 1
                if has_ref:
                    rep.old_home_refs.append(rel)
                done += size
                if progress:
                    progress(done, total, rel)
        except (tarfile.TarError, EOFError) as exc:
            raise InvalidArchive(f"archive illisible ou interrompue : {exc} ; les fichiers déjà écrits sont "
                                 "conformes au plan, l'existant est dans la sauvegarde") from None
        if not final_seen:
            raise InvalidArchive("archive incomplète : manifeste final absent ; les fichiers déjà écrits sont "
                                 "conformes au plan, l'existant est dans la sauvegarde")
    archive._finish_gpg(proc)
    _apply_dir_modes(manifest, plan)
    rep.duration = time.time() - t0
    return rep


def restore_archive(archive_path, target_home, *, passphrase=None, env=None, verify_first=True,
                    force=False, progress=None, **plan_kw) -> Report:
    """The one-call path of the CLI: verify the whole archive, plan, then write."""
    if verify_first:
        v = archive.verify_archive(archive_path, passphrase, env=env)
        if not v.ok:
            detail = v.error or f"{len(v.mismatches) + len(v.missing) + len(v.extra)} écart(s) avec le manifeste"
            raise InvalidArchive(f"archive invalide, rien n'a été écrit : {detail}")
        manifest = v.manifest
    else:
        manifest = archive.read_manifest(archive_path, passphrase, env=env)
    plan = plan_restore(manifest, target_home, **plan_kw)
    return apply_restore(archive_path, plan, passphrase=passphrase, env=env, force=force, progress=progress)
