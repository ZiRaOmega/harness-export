"""Preflight: is this machine able to export and restore, right now?

Answers the questions that otherwise surface halfway through an operation: is gpg
installed, is HOME readable and writable, is the catalog valid, is there room on
disk, can open files be detected. Read-only and offline.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from . import catalog, liveness, usercatalog

MIN_GB = 512 * 1024 * 1024          # below this, a full export is likely to run out of room


@dataclass
class Check:
    name: str
    status: str                     # ok | warn | error
    detail: str

    def as_dict(self) -> dict:
        return {"name": self.name, "status": self.status, "detail": self.detail}


def _gpg() -> Check:
    binary = shutil.which("gpg")
    if not binary:
        return Check("gpg", "error", "introuvable dans PATH — chiffrement impossible ; installez GnuPG")
    try:
        out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        return Check("gpg", "error", f"{binary} ne répond pas ({exc})")
    first = (out.stdout or "").splitlines()[0] if out.stdout else ""
    version = first.rsplit(" ", 1)[-1] if first.startswith("gpg") else ""
    if out.returncode != 0 or not version:
        return Check("gpg", "error", f"{binary} : sortie inattendue ({first or 'vide'})")
    if version.split(".", 1)[0].isdigit() and int(version.split(".", 1)[0]) < 2:
        return Check("gpg", "warn", f"{version} : GnuPG 2.x est requis pour --pinentry-mode loopback")
    return Check("gpg", "ok", f"{version} ({binary})")


def _home(home: Path) -> Check:
    if not home.exists():
        return Check("HOME", "error", f"{home} n'existe pas")
    if not home.is_dir():
        return Check("HOME", "error", f"{home} n'est pas un dossier")
    if not os.access(home, os.R_OK | os.X_OK):
        return Check("HOME", "error", f"{home} est illisible")
    if not os.access(home, os.W_OK):
        return Check("HOME", "warn", f"{home} est en lecture seule : l'export fonctionne, l'import non")
    return Check("HOME", "ok", str(home))


def _catalog(home: Path) -> Check:
    try:
        harnesses = catalog.harnesses(home)
    except (OSError, ValueError) as exc:
        return Check("catalogue", "error", f"illisible : {exc}")
    roots = sum(len(h.roots) for h in harnesses)
    return Check("catalogue", "ok", f"{len(harnesses)} harness, {roots} emplacements")


def _user_catalog(home: Path) -> Check:
    errors = catalog.user_catalog_errors(home)
    if errors:
        return Check("catalogue utilisateur", "error", "; ".join(errors[:2]))
    path = usercatalog.config_path(home)
    if path.exists():
        if not os.access(path, os.R_OK):
            return Check("catalogue utilisateur", "error", f"{path} est illisible")
        return Check("catalogue utilisateur", "ok", str(path))
    parent = path.parent
    while not parent.exists() and parent.parent != parent:
        parent = parent.parent
    if not os.access(parent, os.W_OK):
        return Check("catalogue utilisateur", "warn",
                     f"{path.parent} n'est pas inscriptible : `catalog add` échouera")
    return Check("catalogue utilisateur", "ok", f"{path} (aucun harness déclaré)")


def _out_dir(path: Path) -> Check:
    if not path.exists():
        return Check("sortie", "error", f"{path} n'existe pas")
    if not path.is_dir():
        return Check("sortie", "error", f"{path} n'est pas un dossier")
    if not os.access(path, os.W_OK):
        return Check("sortie", "error", f"{path} n'est pas inscriptible")
    return Check("sortie", "ok", str(path))


def _disk(path: Path) -> Check:
    try:
        free = shutil.disk_usage(path).free
    except OSError as exc:
        return Check("espace disque", "warn", f"inconnu pour {path} ({exc})")
    if free < MIN_GB:
        return Check("espace disque", "warn", f"{free / 1e9:.2f} Go libres sur {path} : trop peu pour un export complet")
    return Check("espace disque", "ok", f"{free / 1e9:.1f} Go libres sur {path}")


def _python() -> Check:
    ok = sys.version_info >= (3, 10)
    return Check("Python", "ok" if ok else "error",
                 f"{platform.python_version()} ({'≥' if ok else '<'} 3.10)")


def _open_files() -> Check:
    if liveness.available():
        return Check("fichiers ouverts", "ok", "détection active (/proc)")
    return Check("fichiers ouverts", "warn",
                 "indisponible sur cette plateforme : un import peut écraser un fichier utilisé")


def run(home, out_dir=None) -> list:
    home = Path(home)
    out = Path(out_dir) if out_dir else home
    return [
        _python(),
        _gpg(),
        _home(home),
        _out_dir(out),
        _disk(out),
        _catalog(home),
        _user_catalog(home),
        _open_files(),
    ]
