"""harness-export : sauvegarde, inspection, comparaison et restauration des configurations d'agents IA."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
import time
from pathlib import Path

from . import archive, catalog, compare, doctor, restore, usercatalog
from . import __version__ as TOOL_VERSION
from .scan import scan_home

EXIT_OK, EXIT_ERROR, EXIT_INVALID, EXIT_REFUSED, EXIT_PASSPHRASE, EXIT_INCOMPLETE = 0, 1, 2, 3, 4, 5
EXIT_DIFF = 6                       # `diff` found differences (0 would mean identical)
_LOST = {"FILE_VANISHED": "disparu pendant l'export", "FILE_UNREADABLE": "illisible (droits de lecture)"}
ENCRYPTED_SUFFIX = ".tar.gz.gpg"

_TEXT = {
    "en": {
        "menu_title": "What would you like to do?",
        "menu_create": "Create an encrypted backup",
        "menu_restore": "Restore a backup",
        "menu_exit": "Exit",
        "menu_prompt": "Choose [1/2/0]: ",
        "menu_invalid": "Please enter 1, 2, or 0.",
        "archive_prompt": "Path to the backup archive: ",
        "archive_required": "An archive path is required.",
        "goodbye": "Goodbye.",
        "non_tty": "No interactive terminal detected. Run `harness-export --help` or choose a command, for example `harness-export scan`.",
        "language_help": "choose interface language (default: detected from locale)",
        "commands": "Commands",
        "export_description": "Create an encrypted backup archive of your configuration.",
        "passphrase_prompt": "Archive passphrase: ",
        "passphrase_confirm": "Enter the passphrase again: ",
        "replace_prompt": "Replace {count} existing files (backed up first)? [y/N] ",
        "replace_hint": "{count} existing files would be replaced: add --yes to confirm (existing files are backed up first).",
        "description": "Back up and restore AI harness configuration between computers. Archives are encrypted by default and can be verified with SHA-256.",
        "examples": (
            "Examples:\n"
            "  harness-export list                         # known harnesses and their locations\n"
            "  harness-export scan                         # preview what would be included\n"
            "  harness-export export --dry-run             # preview without writing anything\n"
            "  harness-export export                       # encrypted backup; prompts for a passphrase\n"
            "  harness-export verify ARCHIVE --passphrase-file passphrase.txt\n"
            "  harness-export inspect ARCHIVE --files      # what is inside, without restoring\n"
            "  harness-export diff OLD.tar.gz NEW.tar.gz   # what changed between two backups\n"
            "  harness-export diff ARCHIVE --home ~         # does this machine match the archive?\n"
            "  harness-export import ARCHIVE --dry-run     # preview the restore plan\n"
            "  harness-export import ARCHIVE               # restore; existing files are backed up first\n"
            "  harness-export doctor                       # can this machine export and restore?\n"
            "  harness-export --lang fr                    # choose French for this run\n\n"
            "Exit codes: 0 OK · 1 usage error · 2 invalid archive · 3 restore refused · "
            "4 wrong passphrase · 5 incomplete export · 6 differences found"
        ),
        "help_help": "show this help message and exit",
        "version_help": "show the version number",
        "list_help": "list all known harnesses and their locations",
        "markdown_help": "Markdown output (documentation)",
        "home_help": "HOME directory to read or write (default: yours)",
        "ollama_help": "Ollama models directory (default: auto-detected)",
        "only_help": "limit to these harnesses (see `list`)",
        "include_help": "include additional directories or files outside the catalogue",
        "exclude_help": "exclude paths (glob, for example '*/node_modules')",
        "plaintext_help": "create an UNENCRYPTED archive (contains credentials; use only if you understand the risk)",
        "passphrase_file_help": "file whose first line contains the passphrase",
        "passphrase_fd_help": "file descriptor containing the passphrase",
        "assume_tty_help": "allow interactive prompts (tests and scripts)",
        "scan_help": "read-only inventory: what would be included and why",
        "profile_help": "core (settings, skills, hooks, memory), full (default: plus sessions and state), everything",
        "json_help": "JSON output",
        "export_help": "Create an encrypted backup of your configuration",
        "out_help": "archive file to create",
        "dry_run_export_help": "show what would be exported without writing anything",
        "verify_help": "verify an archive (archive SHA-256 and every file)",
        "verify_after_help": "verify the archive just written (reads it back; slower)",
        "inspect_help": "show an archive's contents without extracting it",
        "inspect_description": "Read the archive manifest and print the inventory: harnesses, sizes, warnings, and optionally every file.",
        "files_help": "list every file in the archive",
        "harness_filter_help": "only this harness id",
        "diff_help": "compare two archives, or an archive with this HOME",
        "diff_description": "Archive vs archive compares manifests (both encrypted archives must share the same passphrase). Archive vs HOME hashes the files on this machine. Read-only, never writes.",
        "diff_home_help": "compare the archive with this HOME instead of a second archive",
        "all_help": "show every difference (default: first 20 per category)",
        "doctor_help": "check that this machine can export and restore",
        "doctor_description": "Offline preflight: Python, gpg, HOME permissions, catalog, disk space, open-file detection.",
        "doctor_out_help": "directory where archives will be written (default: HOME)",
        "import_help": "restore an archive into this HOME (existing files are backed up)",
        "yes_help": "do not ask for confirmation before replacing files",
        "force_help": "overwrite files even if an agent is using them",
        "no_overwrite_help": "never replace an existing file",
        "backup_dir_help": "where to save existing files (default: a dated directory in HOME)",
        "allow_external_help": "allow writing outside HOME (absolute files added with --include)",
        "replace_non_tty": "{count} existing files would be replaced: add --yes to confirm (existing files are backed up first).",
        "catalog_help": "declare and manage your own harnesses",
        "catalog_list_help": "show your declared harnesses and any catalog error",
        "catalog_add_help": "declare a custom harness; it is merged with the built-in catalog",
        "catalog_remove_help": "remove one of your declared harnesses",
        "catalog_path_help": "print the path of your catalog file",
        "catalog_id_help": "identifier: lowercase letters, digits and hyphens",
        "catalog_name_help": "display name (default: the identifier)",
        "catalog_roots_help": "comma-separated paths relative to HOME, owned by this harness",
        "catalog_url_help": "documentation URL (http or https)",
        "catalog_rule_help": "classification rule GLOB=CATEGORY (repeatable). Categories: config, skills, hooks, rules, commands, agents, plugins, memories, mcp, credentials, sessions, state, cron, data, cache, logs, workspace, models, runtime, system",
        "catalog_empty": "No user-declared harness yet. Add one with: harness-export catalog add ID --path PATH --name NAME",
        "catalog_file": "User catalog: {path}",
        "catalog_added": "Declared '{id}' -> {roots}",
        "catalog_removed": "Removed '{id}' from the user catalog.",
        "catalog_missing": "No user harness with id '{id}'.",
        "catalog_invalid_rule": "invalid rule '{rule}' (expected GLOB=CATEGORY)",
        "syntax_error": "syntax error (see --help).",
    },
    "fr": {
        "menu_title": "Que souhaitez-vous faire ?",
        "menu_create": "Créer une sauvegarde chiffrée",
        "menu_restore": "Restaurer une sauvegarde",
        "menu_exit": "Quitter",
        "menu_prompt": "Choisissez [1/2/0] : ",
        "menu_invalid": "Saisissez 1, 2 ou 0.",
        "archive_prompt": "Chemin de l'archive de sauvegarde : ",
        "archive_required": "Le chemin de l'archive est obligatoire.",
        "goodbye": "Au revoir.",
        "non_tty": "Aucun terminal interactif détecté. Lancez `harness-export --help` ou choisissez une commande, par exemple `harness-export scan`.",
        "language_help": "choisir la langue de l'interface (défaut : détection selon la locale)",
        "commands": "Commandes",
        "export_description": "Créer une archive chiffrée de votre configuration.",
        "passphrase_prompt": "Passphrase de l'archive : ",
        "passphrase_confirm": "Saisissez à nouveau la passphrase : ",
        "replace_prompt": "Remplacer {count} fichiers existants (sauvegardés avant) ? [o/N] ",
        "replace_hint": "{count} fichiers existants seraient remplacés : ajoutez --yes pour confirmer (ils sont sauvegardés avant).",
        "description": "Sauvegarde et restaure la configuration de vos harness IA entre ordinateurs. Les archives sont chiffrées par défaut et vérifiables par SHA-256.",
        "examples": (
            "Exemples :\n"
            "  harness-export list                         # harness connus et leurs emplacements\n"
            "  harness-export scan                         # aperçu du contenu de la sauvegarde\n"
            "  harness-export export --dry-run             # aperçu sans rien écrire\n"
            "  harness-export export                       # sauvegarde chiffrée ; passphrase demandée\n"
            "  harness-export verify ARCHIVE --passphrase-file passphrase.txt\n"
            "  harness-export inspect ARCHIVE --files      # contenu de l'archive, sans restaurer\n"
            "  harness-export diff ANCIENNE.tar.gz NOUVELLE.tar.gz   # ce qui a changé entre deux sauvegardes\n"
            "  harness-export diff ARCHIVE --home ~        # cette machine correspond-elle à l'archive ?\n"
            "  harness-export import ARCHIVE --dry-run     # aperçu du plan de restauration\n"
            "  harness-export import ARCHIVE               # restaure ; l'existant est sauvegardé avant\n"
            "  harness-export doctor                       # cette machine peut-elle exporter et restaurer ?\n"
            "  harness-export --lang en                    # choisir l'anglais pour cette exécution\n\n"
            "Codes de sortie : 0 OK · 1 erreur de syntaxe · 2 archive invalide · 3 restauration refusée · "
            "4 passphrase erronée · 5 export incomplet · 6 différences trouvées"
        ),
        "help_help": "afficher cette aide",
        "version_help": "afficher le numéro de version",
        "list_help": "lister tous les harness connus et leurs emplacements",
        "markdown_help": "sortie Markdown (documentation)",
        "home_help": "dossier HOME à lire ou écrire (défaut : le vôtre)",
        "ollama_help": "répertoire des modèles Ollama (défaut : détection automatique)",
        "only_help": "limiter à ces harness (voir `list`)",
        "include_help": "ajouter des dossiers ou fichiers hors catalogue",
        "exclude_help": "exclure des chemins (glob, par exemple '*/node_modules')",
        "plaintext_help": "créer une archive NON chiffrée (elle contient vos identifiants ; uniquement si vous connaissez le risque)",
        "passphrase_file_help": "fichier dont la première ligne contient la passphrase",
        "passphrase_fd_help": "descripteur de fichier contenant la passphrase",
        "assume_tty_help": "autoriser les questions interactives (tests et scripts)",
        "scan_help": "inventaire en lecture seule : contenu prévu et raisons",
        "profile_help": "core (réglages, skills, hooks, mémoire), full (défaut : + sessions et état), everything",
        "json_help": "sortie JSON",
        "export_help": "Créer une sauvegarde chiffrée de votre configuration",
        "out_help": "fichier d'archive à créer",
        "dry_run_export_help": "montrer ce qui serait exporté sans rien écrire",
        "verify_help": "vérifier une archive (SHA-256 de l'archive et de chaque fichier)",
        "verify_after_help": "vérifier l'archive qui vient d'être écrite (relit tout ; plus lent)",
        "inspect_help": "afficher le contenu d'une archive sans la restaurer",
        "inspect_description": "Lit le manifeste et affiche l'inventaire : harness, tailles, avertissements, et éventuellement chaque fichier.",
        "files_help": "lister chaque fichier de l'archive",
        "harness_filter_help": "limiter à cet identifiant de harness",
        "diff_help": "comparer deux archives, ou une archive avec ce HOME",
        "diff_description": "Archive contre archive : compare les manifestes (les deux archives chiffrées doivent partager la même passphrase). Archive contre HOME : hache les fichiers de cette machine. Lecture seule, n'écrit rien.",
        "diff_home_help": "comparer l'archive avec ce HOME au lieu d'une seconde archive",
        "all_help": "afficher toutes les différences (défaut : 20 par catégorie)",
        "doctor_help": "vérifier que cette machine peut exporter et restaurer",
        "doctor_description": "Préflight hors ligne : Python, gpg, droits de HOME, catalogue, espace disque, détection des fichiers ouverts.",
        "doctor_out_help": "dossier où les archives seront écrites (défaut : HOME)",
        "import_help": "restaurer une archive dans ce HOME (l'existant est sauvegardé)",
        "yes_help": "ne pas demander confirmation avant de remplacer des fichiers",
        "force_help": "écraser même les fichiers utilisés par un agent",
        "no_overwrite_help": "ne jamais remplacer un fichier existant",
        "backup_dir_help": "où sauvegarder l'existant (défaut : dossier daté dans HOME)",
        "allow_external_help": "autoriser l'écriture hors de HOME (fichiers absolus ajoutés avec --include)",
        "replace_non_tty": "{count} fichiers existants seraient remplacés : ajoutez --yes pour confirmer (ils sont sauvegardés avant).",
        "catalog_help": "déclarer et gérer vos propres harness",
        "catalog_list_help": "afficher vos harness déclarés et les erreurs éventuelles",
        "catalog_add_help": "déclarer un harness personnalisé ; il est fusionné avec le catalogue intégré",
        "catalog_remove_help": "retirer un de vos harness déclarés",
        "catalog_path_help": "afficher le chemin de votre fichier de catalogue",
        "catalog_id_help": "identifiant : lettres minuscules, chiffres et tirets",
        "catalog_name_help": "nom affiché (défaut : l'identifiant)",
        "catalog_roots_help": "chemins relatifs à HOME, séparés par des virgules, possédés par ce harness",
        "catalog_url_help": "URL de documentation (http ou https)",
        "catalog_rule_help": "règle de classement GLOB=CATEGORIE (répétable). Catégories : config, skills, hooks, rules, commands, agents, plugins, memories, mcp, credentials, sessions, state, cron, data, cache, logs, workspace, models, runtime, system",
        "catalog_empty": "Aucun harness déclaré pour l'instant. Ajoutez-en un : harness-export catalog add ID --path CHEMIN --name NOM",
        "catalog_file": "Catalogue utilisateur : {path}",
        "catalog_added": "« {id} » déclaré -> {roots}",
        "catalog_removed": "« {id} » retiré du catalogue utilisateur.",
        "catalog_missing": "Aucun harness utilisateur avec l'identifiant « {id} ».",
        "catalog_invalid_rule": "règle invalide « {rule} » (attendu : GLOB=CATEGORIE)",
        "syntax_error": "erreur de syntaxe (voir --help).",
    },
}


def detect_language(environ=None) -> str:
    """Return French when the effective locale begins with ``fr``, English otherwise."""
    environ = os.environ if environ is None else environ
    for key in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        value = environ.get(key, "").split(":", 1)[0].strip().lower()
        if value:
            return "fr" if value.startswith("fr") else "en"
    return "en"


def _text(language: str, key: str) -> str:
    return _TEXT[language][key]


def _args_language(args=None) -> str:
    return getattr(args, "language", None) or detect_language()


def _is_interactive() -> bool:
    return bool(sys.stdin.isatty() and sys.stdout.isatty())


def _covered_inverse() -> dict:
    """covered harness id -> the harness that exports its files."""
    out = {}
    for h in catalog.harnesses():
        for cid in catalog.covered_by(h.id):
            out[cid] = h.id
    return out


def human(n) -> str:
    n = float(n)
    for unit in ("o", "Kio", "Mio", "Gio", "Tio"):
        if n < 1024 or unit == "Tio":
            return f"{int(n)} {unit}" if unit == "o" else f"{n:.1f} {unit}".replace(".0 ", " ")
        n /= 1024
    return f"{n:.1f} Tio"


def _int(n) -> str:
    return f"{n:,}".replace(",", " ")


def _progress(stream):
    """One line, rewritten in place, when the output is a terminal; nothing otherwise."""
    if not stream.isatty():
        return None
    state = {"t": 0.0, "last": ""}

    def cb(stage, done, total, path):
        now = time.time()
        if now - state["t"] < 0.2 and done != total:
            return
        state["t"] = now
        pct = f"{100 * done / total:5.1f}%" if total else "  100%"
        line = f"  {stage:<6} {pct} {human(done)} / {human(total)}  {path}"
        line = line[:110]
        stream.write("\r" + line + " " * max(0, len(state["last"]) - len(line)))
        stream.flush()
        state["last"] = line

    def end():
        if state["last"]:
            stream.write("\r" + " " * len(state["last"]) + "\r")
            stream.flush()
            state["last"] = ""

    return cb, end


def _passphrase(args, confirm: bool) -> str | None:
    if getattr(args, "plaintext", False):
        return None
    if args.passphrase_file:
        return Path(args.passphrase_file).read_text(encoding="utf-8").splitlines()[0]
    if args.passphrase_fd is not None:
        return os.read(args.passphrase_fd, 4096).decode().splitlines()[0]
    if not sys.stdin.isatty() and not args.assume_tty:
        raise archive.ArchiveError("passphrase requise : --passphrase-file FICHIER (ou lancez dans un terminal)")
    pw = getpass.getpass(_text(_args_language(args), "passphrase_prompt"))
    if confirm:
        if getpass.getpass(_text(_args_language(args), "passphrase_confirm")) != pw:
            raise archive.ArchiveError("les deux passphrases diffèrent")
        if len(pw) < 8:
            raise archive.ArchiveError("passphrase trop courte (8 caractères minimum)")
    return pw


# ---- list ---------------------------------------------------------------------------------------

def cmd_list(args) -> int:
    lang = _args_language(args)
    home = Path(args.home).resolve() if args.home else Path.home()
    harnesses = catalog.harnesses(home)
    rows = catalog.index(home)
    present = {h.id for root, h, _ in rows if os.path.lexists(str(home / root))}
    covered = _covered_inverse()
    if args.markdown:
        if lang == "fr":
            print(f"# Harness connus ({len(harnesses)})\n")
            print("| harness | nom | racines dans $HOME | documentation |")
            print("|---|---|---|---|")
            missing_doc = "outil local : pas de documentation publique"
        else:
            print(f"# Known harnesses ({len(harnesses)})\n")
            print("| harness | name | roots in $HOME | documentation |")
            print("|---|---|---|---|")
            missing_doc = "local tool: no public documentation"
        for h in harnesses:
            roots = "<br>".join(f"`~/{r.path}`" for r in h.roots) or "—"
            print(f"| `{h.id}` | {h.name} | {roots} | "
                  + (f"[doc]({h.doc_url})" if h.doc_url else missing_doc) + " |")
        return EXIT_OK
    shown = 0
    print(f"{len(harnesses)} harness au catalogue ; présents sur cette machine ({home}) : "
          f"{sum(1 for h in harnesses if h.id in present or h.id in covered)}")
    print(f"{'':1} {'harness':<26} {'nom':<34} racines")
    for h in harnesses:
        here = h.id in present or h.id in covered
        shown += here
        roots = ", ".join("~/" + r.path for r in h.roots) or f"(fichiers exportés par « {covered.get(h.id, '?')} »)"
        print(f"{'●' if here else ' '} {h.id:<26} {h.name[:34]:<34} {roots}")
    return EXIT_OK


# ---- user catalog -------------------------------------------------------------------------------

def cmd_catalog(args) -> int:
    """Declare, list and remove harnesses defined by the user (merged with the built-ins)."""
    lang = _args_language(args)
    home = Path(args.home).resolve() if getattr(args, "home", None) else None
    path = usercatalog.config_path(home=home)
    if args.action == "path":
        print(path)
        return EXIT_OK
    if args.action == "list":
        loaded = usercatalog.load(home=home)
        print(_text(lang, "catalog_file").format(path=path))
        if not loaded["harnesses"]:
            print("  " + _text(lang, "catalog_empty"))
        for entry in loaded["harnesses"]:
            roots = ", ".join("~/" + root for root in entry["roots"])
            print(f"  {entry['id']:<24} {entry['name'][:32]:<32} {roots}")
        for error in loaded["errors"]:
            print(f"  ! {error}")
        return EXIT_OK
    if args.action == "add":
        rules = []
        for raw in args.rule or []:
            glob, separator, category = raw.partition("=")
            if not separator or not glob.strip() or not category.strip():
                raise ValueError(_text(lang, "catalog_invalid_rule").format(rule=raw))
            rules.append([glob.strip(), category.strip()])
        roots = [item.strip() for item in (args.path or "").split(",") if item.strip()]
        entry = usercatalog.add(
            {"id": args.id, "name": args.name or args.id, "roots": roots,
             "doc_url": args.url, "rules": rules},
            home=home,
        )
        print(_text(lang, "catalog_added").format(
            id=entry["id"], roots=", ".join("~/" + root for root in entry["roots"])))
        return EXIT_OK
    if args.action == "remove":
        if usercatalog.remove(args.id, home=home):
            print(_text(lang, "catalog_removed").format(id=args.id))
            return EXIT_OK
        print(_text(lang, "catalog_missing").format(id=args.id))
        return EXIT_ERROR
    return EXIT_ERROR


# ---- scan ---------------------------------------------------------------------------------------

def _scan(args):
    return scan_home(args.home, args.profile, only=_ids(args.only), extra_includes=_list(args.include),
                     extra_excludes=_list(args.exclude), ollama_models=args.ollama_models)


def _ids(value):
    return [s.strip() for s in value.split(",") if s.strip()] if value else None


def _list(value):
    return _ids(value) or []


def _print_scan(res, out=None):
    out = out or sys.stdout
    by = res.size_by_harness()
    print(f"profil {res.profile} : {len(res.items)} éléments, {human(res.total_bytes())}", file=out)
    for hid, size in by.items():
        n = sum(1 for i in res.items if i.harness == hid)
        h = catalog.get(hid)
        name = h.name if h else hid
        print(f"  {hid:<26} {_int(n):>7} éléments  {human(size):>10}   {name}", file=out)
    excluded = [e for e in res.excluded if e["size"]]
    if excluded:
        excluded.sort(key=lambda e: -e["size"])
        total = sum(e["size"] for e in excluded)
        print(f"exclus ({human(total)}, {len(res.excluded)} entrées) — les plus gros :", file=out)
        for e in excluded[:8]:
            print(f"  {human(e['size']):>10}  {e['path']}  ({_reason(e['reason'])})", file=out)
    if res.warnings:
        print(f"avertissements : {len(res.warnings)} (détail avec --json)", file=out)
        for w in res.warnings[:5]:
            print(f"  {w['code']} : {w['path']}" + (f" → {w['target']}" if w.get("target") else ""), file=out)
    _print_git_repos(res.git_repos, "dépôts git non exportés", out)


def _git_state(r: dict) -> str:
    if r.get("dirty") is False:
        return "propre"
    if r.get("dirty"):
        return "MODIFIÉ localement : ce travail non versionné ne part pas (--include CHEMIN pour l'emporter)"
    return "état inconnu (git n'a pas répondu)"


def _print_git_repos(repos: list, title: str, out=None, limit: int = 12):
    """Checkouts that are not in the archive. Recreatable, but only at the same commit.
    The ones with unversioned work come first: that is the only part that cannot be rebuilt."""
    if not repos:
        return
    print(f"{title} ({len(repos)}) — recréables à l'identique, le commit est conservé dans le manifeste :", file=out)
    dirty = [r for r in repos if r.get("dirty")]
    ordered = dirty + [r for r in repos if not r.get("dirty")]
    for r in ordered[:limit]:
        branch = f"  ({r['branch']})" if r.get("branch") else ""
        print(f"  {r['path']}  commit {r['head'][:12]}{branch}  [{_git_state(r)}]", file=out)
    if len(ordered) > limit:
        print(f"  … et {len(ordered) - limit} autres ({len(dirty) - sum(1 for r in dirty[:limit])} modifiés) "
              "— liste complète avec --json", file=out)


_REASONS = {
    "never exported (recreated automatically)": "jamais exporté, recréé automatiquement au démarrage",
    "excluded by --exclude": "exclu par --exclude",
    "not a regular file": "ni fichier ni lien (socket, tube, périphérique)",
}


def _reason(r: str) -> str:
    """Manifest reasons are stable English strings; the user reads French."""
    m = re.match(r"not in profile '(\w+)'$", r)
    if m:
        return f"hors profil « {m.group(1)} »"
    return _REASONS.get(r, r)


def cmd_scan(args) -> int:
    res = _scan(args)
    if args.json:
        print(json.dumps({
            "profile": res.profile, "present": res.present, "total_bytes": res.total_bytes(),
            "items": [i.__dict__ for i in res.items], "excluded": res.excluded,
            "warnings": res.warnings, "empty_dirs": res.empty_dirs, "git_repos": res.git_repos,
        }, ensure_ascii=False, indent=1))
        return EXIT_OK
    _print_scan(res)
    return EXIT_OK


# ---- export -------------------------------------------------------------------------------------

def _print_lost(m, verb: str, out=None) -> int:
    """Files the export could not take because they moved while it ran. Never silent: the archive is
    complete and verifiable, but it does not hold them."""
    lost = [w for w in m.warnings if w.get("code") in _LOST]
    if lost:
        print(f"  ⚠ archive INCOMPLÈTE : {len(lost)} fichier(s) {verb} pendant l'export "
              f"(non inclus, l'archive reste intègre) :", file=out)
        for w in lost[:10]:
            print(f"    {w['path']}  ({_LOST[w['code']]})", file=out)
        if len(lost) > 10:
            print(f"    … et {len(lost) - 10} autres (liste complète dans le manifeste)", file=out)
    return len(lost)


def cmd_export(args) -> int:
    res = _scan(args)
    _print_scan(res)
    if args.dry_run:
        print("dry-run : rien n'a été écrit.")
        return EXIT_OK
    if not res.items:
        print("rien à exporter avec ces critères.")
        return EXIT_ERROR
    try:
        pw = _passphrase(args, confirm=True)
    except archive.ArchiveError as exc:
        print(f"erreur : {exc}")
        return EXIT_ERROR
    out = Path(args.out)
    if out.is_dir():
        out = out / f"harness-export-{time.strftime('%Y%m%d-%H%M%S')}{'' if pw else '.tar.gz'}"
    progress, end = _progress(sys.stderr) or (None, None)
    print(f"export de {human(res.total_bytes())} vers {out}{' (chiffrée, AES-256)' if pw else ' (NON chiffrée)'}…")
    try:
        r = archive.write_archive(out, res, pw, plaintext=pw is None, progress=progress, source_home=args.home)
    except archive.ArchiveError as exc:
        if end:
            end()
        print(f"erreur : {exc}")
        return EXIT_ERROR
    if end:
        end()
    m = r.manifest
    warn = {w["code"] for w in m.warnings}
    print(f"archive {'chiffrée' if pw else 'en clair'} : {r.path}")
    print(f"  {m.counts['files']} fichiers, {m.counts['links']} liens, {human(r.size)} sur disque, {r.duration:.0f} s")
    print(f"  SHA-256 : {r.sha256}")
    print(f"  empreinte : {Path(r.path).name}.sha256 (fichier à garder avec l'archive ; le manifeste, "
          "lui, est le dernier membre de l'archive)")
    if pw:
        print("  la passphrase n'est stockée nulle part : sans elle, l'archive est illisible.")
    if warn:
        print(f"  avertissements dans le manifeste : {', '.join(sorted(warn))}")
    if m.git_repos:
        dirty = [r for r in m.git_repos if r.get("dirty")]
        print(f"  dépôts git non exportés : {len(m.git_repos)} (commit conservé dans le manifeste"
              + (f", dont {len(dirty)} MODIFIÉS sur cette machine — travail non transféré" if dirty else "") + ")")
    if args.verify:
        print("vérification complète de l'archive écrite (relecture)…")
        try:
            v = archive.verify_archive(r.path, pw, expected_sha256=r.sha256)
        except archive.ArchiveError as exc:
            print(f"archive INVALIDE : {exc}")
            return EXIT_INVALID
        if not v.ok:
            print(f"archive INVALIDE : {v.error or ''}")
            return EXIT_INVALID
        print(f"  vérifiée : {v.checked} éléments, SHA-256 conforme")
    if _print_lost(m, "n'ont pas pu être pris — ils changeaient"):
        print("  → relancez l'export pour les emporter (code de sortie 5 : export incomplet).")
        return EXIT_INCOMPLETE
    return EXIT_OK


# ---- verify -------------------------------------------------------------------------------------

def cmd_verify(args) -> int:
    expected = _sidecar(args.archive)
    try:
        v = archive.verify_archive(args.archive, _passphrase_for_archive(args), expected_sha256=expected)
    except archive.WrongPassphrase as exc:
        print(f"passphrase erronée : {exc}")
        return EXIT_PASSPHRASE
    except archive.IntegrityError as exc:
        print(f"archive INVALIDE : {exc}")
        return EXIT_INVALID
    except archive.ArchiveError as exc:
        print(f"erreur : {exc}")
        return EXIT_ERROR
    if not v.ok:
        print(f"archive INVALIDE : {v.error or ''}")
        for x in v.mismatches[:10]:
            print(f"  contenu différent : {x['path']}")
        for p in v.missing[:10]:
            print(f"  absent de l'archive : {p}")
        for p in v.extra[:10]:
            print(f"  en trop dans l'archive : {p}")
        return EXIT_INVALID
    m = v.manifest
    assert m is not None
    print(f"OK : {v.checked} éléments vérifiés (SHA-256), archive {'chiffrée' if m.encrypted else 'en clair'}")
    print(f"  créée le {m.created} par {m.source_user}, profil {m.profile}, HOME d'origine {m.source_home}")
    print(f"  {m.counts['files']} fichiers, {human(m.counts['bytes'])}, {len(m.counts['by_harness'])} harness : "
          + ", ".join(m.counts["by_harness"]))
    _print_lost(m, "n'ont pas été pris sur la machine source — ils changeaient")
    return EXIT_OK


# ---- import -------------------------------------------------------------------------------------

def cmd_import(args) -> int:
    try:
        pw = _passphrase_for_archive(args)
        v = archive.verify_archive(args.archive, pw, expected_sha256=_sidecar(args.archive))
    except archive.WrongPassphrase as exc:
        print(f"passphrase erronée : {exc}")
        return EXIT_PASSPHRASE
    except archive.IntegrityError as exc:
        print(f"archive INVALIDE, rien n'a été écrit : {exc}")
        return EXIT_INVALID
    except archive.ArchiveError as exc:
        print(f"erreur : {exc}")
        return EXIT_ERROR
    if not v.ok:
        print(f"archive INVALIDE, rien n'a été écrit : {v.error or ''}")
        return EXIT_INVALID
    m = v.manifest
    assert m is not None
    print(f"archive {'chiffrée' if m.encrypted else 'en clair'} du {m.created} : {m.counts['files']} fichiers, "
          f"{human(m.counts['bytes'])}, {len(m.counts['by_harness'])} harness")
    _print_lost(m, "n'avaient pas été pris sur la machine source — ils changeaient")
    try:
        plan = restore.plan_restore(m, args.home, ollama_models=args.ollama_models, allow_external=args.allow_external,
                                    only=_ids(args.only), backup_root=args.backup_dir, overwrite=not args.no_overwrite)
    except restore.RestoreRefused as exc:
        print(f"refusé : {exc}")
        return EXIT_REFUSED
    s = plan.summary()
    print(f"vers {plan.target_home} : {s['create']} à créer, {s['replace']} à remplacer (l'existant est sauvegardé), "
          f"{s['identical']} déjà identiques, {s['links']} liens, {s['dirs']} dossiers")
    for warning in plan.warnings:
        print(f"⚠ {warning}")
    if plan.backup_root and (s["replace"] or plan.links):
        print(f"  sauvegarde de l'existant remplacé (dossier créé seulement si quelque chose est remplacé) : "
              f"{plan.backup_root}")
    for sk in plan.skipped[:10]:
        print(f"  ignoré : {sk['path']} ({sk['reason']})")
    if len(plan.skipped) > 10:
        print(f"  … et {len(plan.skipped) - 10} autres ignorés")
    for rf in plan.refused[:10]:
        print(f"  REFUSÉ : {rf['path']} ({rf['reason']})")
    if m.git_repos:
        print(f"dépôts git non inclus dans l'archive ({len(m.git_repos)}) — à réinstaller ensuite, "
              "pour retrouver exactement la machine source :")
        for r in m.git_repos:
            print(f"  {r['path']}  commit {r['head'][:12]}" + (f"  ({r['branch']})" if r.get("branch") else "")
                  + (f"  {r['remote']}" if r.get("remote") else "  (pas de distant connu)")
                  + ("  [MODIFIÉ à la source : le travail non versionné n'est pas dans l'archive]"
                     if r.get("dirty") else "  [propre]"))
        print("  recréation : git clone <distant> <chemin> puis, dans ce dossier, git checkout <commit>")
    if plan.live_daemons:
        print(f"⚠ {len(plan.live_daemons)} agent(s) tournent déjà sur cette machine (fichier pid, processus vivant) :")
        for d in plan.live_daemons[:8]:
            print(f"  {d['path']}  (pid {d['pid']})")
        print("  ils peuvent réécrire la configuration restaurée : arrêtez-les avant d'importer, puis relancez-les.")
    units = [p for p in plan.create + plan.replace if p.startswith(".config/systemd/")]
    if units:
        print(f"{len(units)} fichier(s) systemd restauré(s) : pensez à « systemctl --user daemon-reload ».")
    if args.dry_run:
        print("dry-run : rien n'a été écrit. Relancez sans --dry-run pour restaurer.")
        return EXIT_OK
    if plan.open_files and not args.force:
        print("des fichiers à remplacer sont utilisés par un processus en cours :")
        for o in plan.open_files:
            pids = ", ".join(f"{p['name']} (pid {p['pid']})" for p in o["pids"])
            print(f"  {o['path']} ← {pids}")
        print("arrêtez ces agents puis relancez, ou ajoutez --force pour écraser quand même.")
        return EXIT_REFUSED
    if s["replace"] and not args.yes:
        if not (sys.stdin.isatty() or args.assume_tty):
            print(_text(_args_language(args), "replace_non_tty").format(count=s["replace"]))
            return EXIT_REFUSED
        answer = ""
        try:
            prompt = _text(_args_language(args), "replace_prompt").format(count=s["replace"])
            answer = input(prompt)
        except EOFError:
            answer = ""                    # no terminal to answer: same hint as the non-interactive case
            print(_text(_args_language(args), "replace_non_tty").format(count=s["replace"]))
        if answer.strip().lower() not in ("oui", "o", "yes", "y"):
            print("annulé : rien n'a été écrit.")
            return EXIT_REFUSED
    progress, end = _progress(sys.stderr) or (None, None)
    try:
        rep = restore.apply_restore(args.archive, plan, passphrase=pw, force=args.force, progress=progress)
    except restore.RestoreError as exc:
        if end:
            end()
        print(f"restauration interrompue : {exc}")
        return EXIT_INVALID
    finally:
        if end:
            end()
    print(f"restauration {rep}")
    for x in rep.errors[:10]:
        print(f"  erreur : {x['path']} ({x['reason']})")
    for x in rep.skipped[:10]:
        print(f"  ignoré : {x['path']} ({x['reason']})")
    for x in rep.refused[:10]:
        print(f"  refusé : {x['path']} ({x['reason']})")
    if rep.old_home_refs:
        print("  à vérifier : ces fichiers citent l'ancien HOME (" + m.source_home + ")")
    return EXIT_OK if not rep.errors else EXIT_ERROR


def _passphrase_for_archive(args, path=None):
    """Plain gzip archives need no passphrase: sniff the magic bytes before asking."""
    path = path or args.archive
    if args.passphrase_file:
        return Path(args.passphrase_file).read_text(encoding="utf-8").splitlines()[0]
    if args.passphrase_fd is not None:
        return os.read(args.passphrase_fd, 4096).decode().splitlines()[0]
    with open(path, "rb") as f:
        if f.read(2) == archive.GZIP_MAGIC:
            return None
    if not (sys.stdin.isatty() or args.assume_tty):
        raise archive.ArchiveError("l'archive est chiffrée : passphrase requise (--passphrase-file FICHIER, "
                                   "ou lancez la commande dans un terminal)")
    return getpass.getpass(_text(_args_language(args), "passphrase_prompt"))


def _sidecar(path):
    side = Path(str(path) + ".sha256")
    return side.read_text().split()[0] if side.exists() else None


# ---- inspect / diff / doctor --------------------------------------------------------------------

def _pw_for(args, path):
    """(passphrase or None, exit code or None). Plaintext archives never ask."""
    if not archive.is_encrypted(path):
        return None, None
    try:
        return _passphrase_for_archive(args, path), None
    except archive.ArchiveError as exc:
        print(f"erreur : {exc}")
        return None, EXIT_ERROR


def _load_manifest_report(path, pw):
    try:
        return archive.read_manifest(path, pw), None
    except archive.WrongPassphrase as exc:
        print(f"passphrase erronée pour {path} : {exc}")
        return None, EXIT_PASSPHRASE
    except archive.IntegrityError as exc:
        print(f"archive INVALIDE ({path}) : {exc}")
        return None, EXIT_INVALID
    except archive.ArchiveError as exc:
        print(f"erreur ({path}) : {exc}")
        return None, EXIT_ERROR


def cmd_inspect(args) -> int:
    pw, code = _pw_for(args, args.archive)
    if code is not None:
        return code
    m, code = _load_manifest_report(args.archive, pw)
    if code is not None:
        return code
    assert m is not None
    items = m.items
    if args.harness:
        items = [i for i in items if i.get("harness") == args.harness]
        if not items:
            print(f"aucun fichier du harness « {args.harness} » dans cette archive.")
            return EXIT_ERROR
    if args.json:
        data = {"created": m.created, "tool_version": m.tool_version, "profile": m.profile,
                "encrypted": m.encrypted, "source_home": m.source_home, "source_user": m.source_user,
                "counts": m.counts, "warnings": m.warnings, "git_repos": m.git_repos,
                "excluded": m.excluded, "empty_dirs": m.empty_dirs}
        if args.files or args.harness:
            data["items"] = items
        print(json.dumps(data, ensure_ascii=False, indent=1))
        return EXIT_OK
    print(f"archive {'chiffrée' if m.encrypted else 'en clair'} du {m.created} "
          f"(harness-export {m.tool_version}), profil {m.profile}")
    print(f"HOME d'origine : {m.source_home} (utilisateur {m.source_user})")
    print(f"{m.counts.get('files', 0)} fichiers, {human(m.counts.get('bytes', 0))}, "
          f"{len(m.counts.get('by_harness', {}))} harness, {m.counts.get('links', 0)} liens, "
          f"{m.counts.get('empty_dirs', 0)} dossiers vides")
    sizes, counts = {}, {}
    for i in m.items:
        if i.get("kind") != "file":
            continue
        hid = i.get("harness", "?")
        sizes[hid] = sizes.get(hid, 0) + int(i.get("size") or 0)
        counts[hid] = counts.get(hid, 0) + 1
    if counts:
        print("par harness :")
        for hid, n in sorted(counts.items(), key=lambda kv: -sizes.get(kv[0], 0)):
            print(f"  {hid:<26} {n:>6} fichiers  {human(sizes.get(hid, 0)):>10}")
    if m.counts.get("by_category"):
        print("par catégorie : " + ", ".join(
            f"{k} {human(v)}" for k, v in sorted(m.counts["by_category"].items(), key=lambda kv: -kv[1])))
    if m.warnings:
        codes = {}
        for w in m.warnings:
            key = w.get("code", "?")
            codes[key] = codes.get(key, 0) + 1
        print("avertissements : " + ", ".join(f"{k} ×{v}" for k, v in sorted(codes.items())))
        _print_lost(m, "n'ont pas pu être pris — ils changeaient")
    if m.excluded:
        print(f"exclus : {len(m.excluded)} élément(s) (raison dans le manifeste)")
    if m.git_repos:
        _print_git_repos(m.git_repos, "dépôts git non exportés")
    if args.files:
        print(f"fichiers ({len(items)}) :")
        for i in items:
            if i.get("kind") == "link":
                print(f"  {i['path']} -> {i.get('link_target')}")
            else:
                print(f"  {i['path']}  ({human(int(i.get('size') or 0))})")
    return EXIT_OK


_DIFF_REASONS = {"type": "type", "lien": "cible du lien", "taille": "taille",
                 "contenu": "contenu", "droits": "droits"}


def _show_changes(title, changes, prefix, show_all: bool):
    if not changes:
        return
    print(f"  {title} ({len(changes)}) :")
    shown = changes if show_all else changes[:20]
    for c in shown:
        reason = f"  [{_DIFF_REASONS.get(c.reason, c.reason)}]" if c.reason else ""
        size = "" if c.kind == "link" else f"  ({human(c.size)})"
        print(f"    {prefix} {c.path}{reason}{size}")
    if len(changes) > len(shown):
        print(f"    … et {len(changes) - len(shown)} autres (--all pour tout afficher)")


def cmd_diff(args) -> int:
    if not args.right and not args.home:
        print("diff : indiquez une seconde archive, ou --home DOSSIER.")
        return EXIT_ERROR
    if args.right and args.home:
        print("diff : une seule cible à la fois (seconde archive ou --home DOSSIER).")
        return EXIT_ERROR
    if args.home and not Path(args.home).is_dir():
        print(f"diff : {args.home} n'est pas un dossier.")
        return EXIT_ERROR
    pw_left, code = _pw_for(args, args.left)
    if code is not None:
        return code
    left, code = _load_manifest_report(args.left, pw_left)
    if code is not None:
        return code
    assert left is not None
    if args.home:
        cmp = compare.compare_to_home(left, args.home, label=args.home, ollama_models=args.ollama_models)
    else:
        pw_right = pw_left if archive.is_encrypted(args.right) else None
        if archive.is_encrypted(args.right) and pw_right is None:
            pw_right, code = _pw_for(args, args.right)
            if code is not None:
                return code
        right, code = _load_manifest_report(args.right, pw_right)
        if code is not None:
            return code
        assert right is not None
        cmp = compare.compare_manifests(left, right, args.left, args.right)
    if args.json:
        print(json.dumps(cmp.as_dict(), ensure_ascii=False, indent=1))
        return EXIT_DIFF if cmp.changes else EXIT_OK
    if cmp.mode == "home":
        print(f"archive du {left.created} → {cmp.right}")
        print(f"  {len(cmp.removed)} absent(s) de cette machine, {len(cmp.modified)} différent(s), "
              f"{cmp.identical} identique(s), {len(cmp.skipped)} non comparé(s)")
        _show_changes("absents de cette machine", cmp.removed, "-", args.all)
        _show_changes("différents", cmp.modified, "~", args.all)
    else:
        print(f"{cmp.left} → {cmp.right}")
        print(f"  {len(cmp.added)} seulement dans la seconde, {len(cmp.removed)} seulement dans la première, "
              f"{len(cmp.modified)} modifié(s), {cmp.identical} identique(s)")
        _show_changes("seulement dans la seconde", cmp.added, "+", args.all)
        _show_changes("seulement dans la première", cmp.removed, "-", args.all)
        _show_changes("modifiés", cmp.modified, "~", args.all)
    if cmp.skipped:
        print(f"  non comparés ({len(cmp.skipped)}) :")
        for s in cmp.skipped[:5]:
            print(f"    ? {s['path']} ({s['reason']})")
        if len(cmp.skipped) > 5:
            print(f"    … et {len(cmp.skipped) - 5} autres")
    if not cmp.changes:
        print("aucune différence : " + ("cette machine correspond à l'archive." if cmp.mode == "home"
                                         else "les deux inventaires sont identiques."))
    elif cmp.mode == "home":
        print("→ pour aligner cette machine : harness-export import ARCHIVE --dry-run (puis sans --dry-run).")
    return EXIT_DIFF if cmp.changes else EXIT_OK


_CHECK_MARKS = {"ok": "[OK]", "warn": "[AVERTISSEMENT]", "error": "[ERREUR]"}


def cmd_doctor(args) -> int:
    checks = doctor.run(args.home, args.out_dir)
    errors = [c for c in checks if c.status == "error"]
    warns = [c for c in checks if c.status == "warn"]
    if args.json:
        print(json.dumps({"version": TOOL_VERSION, "ok": not errors,
                          "checks": [c.as_dict() for c in checks]}, ensure_ascii=False, indent=1))
    else:
        print(f"harness-export {TOOL_VERSION} — diagnostic de l'environnement")
        for c in checks:
            print(f"{_CHECK_MARKS[c.status]} {c.name} : {c.detail}")
        print(f"{len(errors)} erreur(s), {len(warns)} avertissement(s)")
    return EXIT_OK if not errors else EXIT_ERROR


# ---- parser -------------------------------------------------------------------------------------

class _LocalizedHelp(argparse.Action):
    """Render argparse's standard labels in the selected interface language."""

    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(option_strings, dest, nargs=0, default=argparse.SUPPRESS, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        text = parser.format_help()
        language = parser._help_language
        if language == "fr":
            pairs = (
                ("usage:", "utilisation :"),
                ("options:", "options :"),
                ("positional arguments:", "arguments positionnels :"),
                ("show this help message and exit", "afficher cette aide"),
            )
        else:
            pairs = (
                ("utilisation :", "usage:"),
                ("options :", "options:"),
                ("arguments positionnels :", "positional arguments:"),
                ("afficher cette aide", "show this help message and exit"),
            )
        for source, target in pairs:
            text = text.replace(source, target)
        parser._print_message(text, sys.stdout)
        parser.exit()


def _new_parser(*a, language=None, **kw) -> argparse.ArgumentParser:
    language = language or detect_language()
    kw.setdefault("add_help", False)
    p = argparse.ArgumentParser(*a, **kw)
    p._help_language = language
    p.add_argument("-h", "--help", action=_LocalizedHelp, help=_text(language, "help_help"))
    return p


def _sub_parser(sub, name, language, **kw) -> argparse.ArgumentParser:
    p = sub.add_parser(name, add_help=False, **kw)
    p._help_language = language
    return p


def build_parser(language=None) -> argparse.ArgumentParser:
    language = language or detect_language()
    def t(key):
        return _text(language, key)
    def mv(french, english):
        return french if language == "fr" else english
    p = _new_parser(
        prog="harness-export",
        language=language,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=t("description"),
        epilog=t("examples"),
    )
    p.add_argument("--version", action="version", help=t("version_help"),
                   version=f"harness-export {TOOL_VERSION}")
    p.add_argument("--lang", choices=("en", "fr"), default=argparse.SUPPRESS, help=t("language_help"))
    sub = p.add_subparsers(dest="command", required=True, title=t("commands"),
                           metavar="{list,scan,export,verify,inspect,diff,doctor,import,catalog}")

    def language_option(sp):
        sp.add_argument("--lang", choices=("en", "fr"), default=argparse.SUPPRESS, help=t("language_help"))

    def common(sp, home=True):
        if home:
            sp.add_argument("--home", default=str(Path.home()), help=t("home_help"))
        sp.add_argument("--ollama-models", metavar="DIR", default=None, help=t("ollama_help"))

    def selection(sp):
        sp.add_argument("--only", metavar="ID,…", help=t("only_help"))
        sp.add_argument("--include", metavar=mv("CHEMIN,…", "PATH,…"), help=t("include_help"))
        sp.add_argument("--exclude", metavar=mv("MOTIF,…", "GLOB,…"), help=t("exclude_help"))

    def passphrase(sp, plaintext=False):
        if plaintext:
            sp.add_argument("--plaintext", action="store_true", help=t("plaintext_help"))
        sp.add_argument("--passphrase-file", metavar=mv("FICHIER", "FILE"), help=t("passphrase_file_help"))
        sp.add_argument("--passphrase-fd", metavar="N", type=int, default=None, help=t("passphrase_fd_help"))
        sp.add_argument("--assume-tty", action="store_true", help=t("assume_tty_help"))

    c = _sub_parser(sub, "list", language, help=t("list_help"))
    c.add_argument("--markdown", action="store_true", help=t("markdown_help"))
    c.add_argument("--home", default=str(Path.home()), help=argparse.SUPPRESS)
    c.set_defaults(func=cmd_list)

    c = _sub_parser(sub, "scan", language, help=t("scan_help"))
    common(c)
    c.add_argument("--profile", default="full", choices=catalog.PROFILE_ORDER, help=t("profile_help"))
    selection(c)
    c.add_argument("--json", action="store_true", help=t("json_help"))
    c.set_defaults(func=cmd_scan)

    c = _sub_parser(sub, "export", language, help=t("export_help"), description=t("export_description"))
    common(c)
    c.add_argument("--profile", default="full", choices=catalog.PROFILE_ORDER, help=t("profile_help"))
    selection(c)
    c.add_argument("--out", metavar=mv("FICHIER", "FILE"), default=f"harness-export-{time.strftime('%Y-%m-%d')}.tar.gz",
                   help=t("out_help"))
    c.add_argument("--dry-run", action="store_true", help=t("dry_run_export_help"))
    c.add_argument("--verify", action="store_true", help=t("verify_after_help"))
    passphrase(c, plaintext=True)
    c.set_defaults(func=cmd_export)

    c = _sub_parser(sub, "verify", language, help=t("verify_help"))
    c.add_argument("archive")
    passphrase(c)
    c.set_defaults(func=cmd_verify)

    c = _sub_parser(sub, "inspect", language, help=t("inspect_help"), description=t("inspect_description"))
    c.add_argument("archive")
    c.add_argument("--files", action="store_true", help=t("files_help"))
    c.add_argument("--harness", metavar="ID", help=t("harness_filter_help"))
    c.add_argument("--json", action="store_true", help=t("json_help"))
    passphrase(c)
    c.set_defaults(func=cmd_inspect)

    c = _sub_parser(sub, "diff", language, help=t("diff_help"), description=t("diff_description"))
    c.add_argument("left", metavar="ARCHIVE")
    c.add_argument("right", nargs="?", metavar="ARCHIVE2")
    c.add_argument("--home", metavar="DIR", help=t("diff_home_help"))
    common(c, home=False)
    c.add_argument("--all", action="store_true", help=t("all_help"))
    c.add_argument("--json", action="store_true", help=t("json_help"))
    passphrase(c)
    c.set_defaults(func=cmd_diff)

    c = _sub_parser(sub, "doctor", language, help=t("doctor_help"), description=t("doctor_description"))
    c.add_argument("--home", default=str(Path.home()), help=t("home_help"))
    c.add_argument("--out-dir", metavar="DIR", help=t("doctor_out_help"))
    c.add_argument("--json", action="store_true", help=t("json_help"))
    c.set_defaults(func=cmd_doctor)

    c = _sub_parser(sub, "import", language, help=t("import_help"))
    c.add_argument("archive")
    common(c)
    c.add_argument("--only", metavar="ID,…", help=t("only_help"))
    c.add_argument("--dry-run", action="store_true", help=t("dry_run_export_help"))
    c.add_argument("--yes", action="store_true", help=t("yes_help"))
    c.add_argument("--force", action="store_true", help=t("force_help"))
    c.add_argument("--no-overwrite", action="store_true", help=t("no_overwrite_help"))
    c.add_argument("--backup-dir", metavar="DIR", help=t("backup_dir_help"))
    c.add_argument("--allow-external", action="store_true", help=t("allow_external_help"))
    passphrase(c)
    c.set_defaults(func=cmd_import)

    c = _sub_parser(sub, "catalog", language, help=t("catalog_help"),
                    description=t("catalog_help"))
    c.add_argument("--home", default=str(Path.home()), help=argparse.SUPPRESS)
    cat_sub = c.add_subparsers(dest="action", required=True, title=t("commands"),
                               metavar="{list,add,remove,path}")

    def catalog_home(sp):
        sp.add_argument("--home", default=argparse.SUPPRESS, help=argparse.SUPPRESS)

    a = cat_sub.add_parser("list", add_help=False, help=t("catalog_list_help"))
    a.add_argument("-h", "--help", action=_LocalizedHelp, help=t("help_help"))
    catalog_home(a)
    a.set_defaults(func=cmd_catalog)

    a = cat_sub.add_parser("path", add_help=False, help=t("catalog_path_help"))
    a.add_argument("-h", "--help", action=_LocalizedHelp, help=t("help_help"))
    catalog_home(a)
    a.set_defaults(func=cmd_catalog)

    a = cat_sub.add_parser("add", add_help=False, help=t("catalog_add_help"))
    a.add_argument("-h", "--help", action=_LocalizedHelp, help=t("help_help"))
    a.add_argument("id", help=t("catalog_id_help"))
    a.add_argument("--path", metavar="PATH,…", required=True, help=t("catalog_roots_help"))
    a.add_argument("--name", help=t("catalog_name_help"))
    a.add_argument("--url", help=t("catalog_url_help"))
    a.add_argument("--rule", action="append", metavar="GLOB=CATEGORIE", help=t("catalog_rule_help"))
    catalog_home(a)
    a.set_defaults(func=cmd_catalog)

    a = cat_sub.add_parser("remove", add_help=False, help=t("catalog_remove_help"))
    a.add_argument("-h", "--help", action=_LocalizedHelp, help=t("help_help"))
    a.add_argument("id", help=t("catalog_id_help"))
    catalog_home(a)
    a.set_defaults(func=cmd_catalog)

    for sp in sub.choices.values():
        language_option(sp)
        sp.add_argument("-h", "--help", action=_LocalizedHelp, help=t("help_help"))
    return p


def _extract_language(arguments):
    """Remove --lang from any option position before building localized help."""
    remaining = []
    requested = None
    error = None
    index = 0
    while index < len(arguments):
        item = arguments[index]
        if item == "--":
            remaining.extend(arguments[index:])
            break
        if item == "--lang":
            if index + 1 >= len(arguments) or arguments[index + 1].startswith("--"):
                error = "--lang expects either 'en' or 'fr'"
                index += 1
                continue
            requested = arguments[index + 1]
            index += 2
            continue
        if item.startswith("--lang="):
            requested = item.partition("=")[2]
            index += 1
            continue
        remaining.append(item)
        index += 1
    language = requested if requested in ("en", "fr") else detect_language()
    if requested is not None and requested not in ("en", "fr"):
        error = "--lang must be either 'en' or 'fr'"
    return remaining, language, error


def _interactive_menu(language):
    print(_text(language, "menu_title"))
    print(f"  1) {_text(language, 'menu_create')}")
    print(f"  2) {_text(language, 'menu_restore')}")
    print(f"  0) {_text(language, 'menu_exit')}")
    while True:
        try:
            choice = input(_text(language, "menu_prompt")).strip()
        except EOFError:
            print(_text(language, "goodbye"))
            return None
        if choice == "0":
            print(_text(language, "goodbye"))
            return None
        if choice == "1":
            return ["export"]
        if choice == "2":
            try:
                archive_path = input(_text(language, "archive_prompt")).strip()
            except EOFError:
                print(_text(language, "goodbye"))
                return None
            if archive_path:
                return ["import", archive_path]
            print(_text(language, "archive_required"))
        else:
            print(_text(language, "menu_invalid"))


def main(argv=None) -> int:
    arguments = [str(item) for item in (sys.argv[1:] if argv is None else argv)]
    arguments, language, language_error = _extract_language(arguments)
    parser = build_parser(language)

    if not arguments:
        if not _is_interactive():
            print(_text(language, "non_tty"))
            return EXIT_OK
        arguments = _interactive_menu(language)
        if arguments is None:
            return EXIT_OK

    try:
        if language_error:
            parser.error(language_error)
        args = parser.parse_args(arguments)
    except SystemExit as exc:                       # --help / --version / usage error
        if exc.code in (None, 0):
            return EXIT_OK
        print(_text(language, "syntax_error"), file=sys.stderr)
        return EXIT_ERROR
    args.language = language
    args.home = str(Path(args.home).resolve()) if getattr(args, "home", None) else None
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\ninterrompu.")
        return 130
    except (archive.ArchiveError, restore.RestoreError) as exc:
        print(f"erreur : {exc}")
        return EXIT_ERROR
    except (OSError, ValueError) as exc:
        print(f"erreur : {exc}")
        return EXIT_ERROR
