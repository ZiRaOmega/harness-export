"""Private, user-defined harness catalog storage and validation.

The on-disk format is intentionally small and versioned. Reads are non-fatal: a
bad entry is reported and ignored, while a malformed document is rejected as a
whole. Writes use a same-directory replacement so readers never see a partial
JSON document.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

FORMAT_VERSION = 1
_ID_RX = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


def _home_path(home, environ) -> Path:
    if home is not None:
        return Path(home).expanduser()
    return Path(environ.get("HOME") or Path.home()).expanduser()


def _expand_path(value, home: Path) -> Path:
    text = os.fspath(value)
    if text == "~":
        return home
    if text.startswith("~/"):
        return home / text[2:]
    return Path(text).expanduser()


def config_path(home=None, environ=None) -> Path:
    """Return the catalog path.

    An explicit ``HARNESS_EXPORT_CONFIG`` always wins. Otherwise an explicitly
    supplied ``home`` is authoritative (tests, tools, ``--home``), so the ambient
    ``XDG_CONFIG_HOME`` can never redirect a scan of another tree. ``XDG_CONFIG_HOME``
    only applies when the real user's HOME is used.
    """
    env = os.environ if environ is None else environ
    base_home = _home_path(home, env)
    explicit = env.get("HARNESS_EXPORT_CONFIG")
    if explicit:
        return _expand_path(explicit, base_home)
    if home is not None:
        return Path(home).expanduser() / ".config" / "harness-export" / "harnesses.json"
    xdg = env.get("XDG_CONFIG_HOME")
    base = _expand_path(xdg, base_home) if xdg else base_home / ".config"
    return base / "harness-export" / "harnesses.json"


def _catalog_claims():
    # Import lazily: catalog imports this module to merge validated entries.
    from . import catalog
    return catalog._builtin_ids(), catalog._builtin_root_owners()


def _error(message: str) -> ValueError:
    return ValueError(message)


def _clean_relative(value, label: str, *, glob: bool = False) -> str:
    if not isinstance(value, str) or not value:
        raise _error(f"{label} doit être un chemin relatif non vide")
    if "\x00" in value or "\\" in value:
        raise _error(f"{label} doit utiliser un chemin POSIX relatif")
    if value.startswith("/") or value.startswith("~") or re.match(r"^[A-Za-z]:", value):
        raise _error(f"{label} ne peut pas être absolu ni commencer par ~")
    parts = value.split("/")
    if any(part == "" for part in parts):
        raise _error(f"{label} contient un composant vide")
    if any(part in (".", "..") for part in parts):
        raise _error(f"{label} ne peut pas contenir . ou ..")
    if not glob and value in {".", ".."}:
        raise _error(f"{label} doit désigner un chemin sous HOME")
    if str(PurePosixPath(value)) != value:
        raise _error(f"{label} n'est pas normalisé")
    return value


def _validate_entry(raw, *, claimed_ids, claimed_roots) -> dict:
    if not isinstance(raw, dict):
        raise _error("chaque harness doit être un objet JSON")
    allowed = {"id", "name", "roots", "doc_url", "rules"}
    unknown = set(raw) - allowed
    missing = {"id", "name", "roots"} - set(raw)
    if unknown:
        raise _error(f"clé(s) inconnue(s) : {', '.join(sorted(map(str, unknown)))}")
    if missing:
        raise _error(f"champ(s) requis manquant(s) : {', '.join(sorted(missing))}")

    hid = raw["id"]
    if not isinstance(hid, str) or not _ID_RX.fullmatch(hid):
        raise _error("identifiant invalide (attendu : lettres minuscules, chiffres et tirets, 1 à 64 caractères)")
    if hid in claimed_ids:
        raise _error(f"identifiant « {hid} » déjà réservé ou déclaré")

    name = raw["name"]
    if not isinstance(name, str) or not name.strip():
        raise _error("name doit être une chaîne non vide")
    name = name.strip()

    roots = raw["roots"]
    if not isinstance(roots, list) or not 1 <= len(roots) <= 32:
        raise _error("roots doit contenir de 1 à 32 chemins")
    clean_roots = []
    for raw_root in roots:
        root = _clean_relative(raw_root, "racine")
        for other in clean_roots:
            if root == other or root.startswith(other + "/") or other.startswith(root + "/"):
                raise _error(f"les racines « {other} » et « {root} » se chevauchent")
        owner = next((claimed for claimed in claimed_roots
                      if root == claimed or root.startswith(claimed + "/") or claimed.startswith(root + "/")), None)
        if owner is not None:
            raise _error(f"racine « {root} » déjà revendiquée par « {owner} »")
        clean_roots.append(root)

    doc_url = raw.get("doc_url")
    if doc_url is not None:
        if not isinstance(doc_url, str):
            raise _error("doc_url doit être une URL HTTP ou HTTPS")
        parsed = urlsplit(doc_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
            raise _error("doc_url doit être une URL HTTP ou HTTPS valide, sans identifiants")

    raw_rules = raw.get("rules", [])
    if not isinstance(raw_rules, list):
        raise _error("rules doit être une liste de paires [glob, catégorie]")
    from .catalog import CATEGORIES
    rules = []
    for number, rule in enumerate(raw_rules, 1):
        if not isinstance(rule, list) or len(rule) != 2:
            raise _error(f"rules[{number}] doit être une paire [glob, catégorie]")
        pattern = _clean_relative(rule[0], f"rules[{number}].glob", glob=True)
        category = rule[1]
        if not isinstance(category, str) or category not in CATEGORIES:
            raise _error(f"rules[{number}] utilise une catégorie inconnue")
        rules.append([pattern, category])

    return {"id": hid, "name": name, "roots": clean_roots, "doc_url": doc_url, "rules": rules}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"clé JSON dupliquée : {key}")
        result[key] = value
    return result


def _parse_document(path: Path):
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None, None
    except (OSError, UnicodeError) as exc:
        return None, f"lecture impossible de {path} : {exc}"
    try:
        document = json.loads(text, object_pairs_hook=_unique_object)
    except (ValueError, TypeError) as exc:
        return None, f"catalogue illisible : {exc}"
    if not isinstance(document, dict):
        return None, "le catalogue doit être un objet JSON"
    if set(document) != {"version", "harnesses"}:
        return None, "le catalogue doit contenir uniquement version et harnesses"
    if type(document["version"]) is not int or document["version"] != FORMAT_VERSION:
        return None, f"version de catalogue non supportée (attendu : {FORMAT_VERSION})"
    if not isinstance(document["harnesses"], list):
        return None, "harnesses doit être une liste"
    return document, None


def load(path=None, *, home=None, environ=None, builtin_ids=None, claimed_roots=None) -> dict:
    """Load entries, returning ``{"harnesses": [...], "errors": [...]}``.

    A missing file is an empty valid catalog. A malformed top-level document
    produces no entries; invalid individual entries are dropped independently.
    """
    target = Path(path) if path is not None else config_path(home=home, environ=environ)
    document, problem = _parse_document(target)
    if document is None:
        return {"harnesses": [], "errors": [problem] if problem else []}
    if builtin_ids is None or claimed_roots is None:
        reserved_ids, reserved_roots = _catalog_claims()
        builtin_ids = reserved_ids if builtin_ids is None else builtin_ids
        claimed_roots = reserved_roots if claimed_roots is None else claimed_roots
    ids = set(builtin_ids)
    roots = dict(claimed_roots)
    harnesses, errors = [], []
    for number, raw in enumerate(document["harnesses"], 1):
        try:
            entry = _validate_entry(raw, claimed_ids=ids, claimed_roots=roots)
        except (TypeError, ValueError) as exc:
            errors.append(f"Entrée {number} invalide : {exc}")
            continue
        ids.add(entry["id"])
        for root in entry["roots"]:
            roots[root] = entry["id"]
        harnesses.append(entry)
    return {"harnesses": harnesses, "errors": errors}


def _write_atomic(path: Path, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(document, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, path)
        try:
            dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _read_for_update(path: Path) -> list:
    loaded = load(path=path)
    if loaded["errors"]:
        raise _error("catalogue existant invalide : " + "; ".join(loaded["errors"]))
    return loaded["harnesses"]


def add(harness: dict, path=None, *, home=None, environ=None) -> dict:
    """Validate and atomically append one harness; return its normalized entry."""
    target = Path(path) if path is not None else config_path(home=home, environ=environ)
    current = _read_for_update(target)
    builtin_ids, builtin_roots = _catalog_claims()
    claimed_ids = set(builtin_ids)
    claimed_roots = dict(builtin_roots)
    for item in current:
        claimed_ids.add(item["id"])
        for root in item["roots"]:
            claimed_roots[root] = item["id"]
    entry = _validate_entry(harness, claimed_ids=claimed_ids, claimed_roots=claimed_roots)
    _write_atomic(target, {"version": FORMAT_VERSION, "harnesses": current + [entry]})
    return entry


def remove(harness_id: str, path=None, *, home=None, environ=None) -> bool:
    """Remove a user entry by id, returning whether a record was present."""
    target = Path(path) if path is not None else config_path(home=home, environ=environ)
    current = _read_for_update(target)
    retained = [entry for entry in current if entry["id"] != harness_id]
    if len(retained) == len(current):
        return False
    _write_atomic(target, {"version": FORMAT_VERSION, "harnesses": retained})
    return True
