"""Mutation check: break a behaviour on purpose, prove a test fails, restore.

Run from the repository root. Leaves every file exactly as it found it.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MUTATIONS = [
    (
        "home explicite ignoré (bug XDG)",
        "harness_export/usercatalog.py",
        '    if home is not None:\n        return Path(home).expanduser() / ".config" / "harness-export" / "harnesses.json"\n',
        "",
        ["tests.test_regressions.RegressionTest.test_explicit_home_wins_over_ambient_xdg_for_the_user_catalog"],
    ),
    (
        "avertissement de portabilité non affiché",
        "harness_export/cli.py",
        '    for warning in plan.warnings:\n        print(f"⚠ {warning}")\n',
        "",
        ["tests.test_regressions.RegressionTest.test_restore_plan_warnings_are_actually_shown_to_the_user"],
    ),
    (
        "code de sortie 'archive invalide' décalé",
        "harness_export/cli.py",
        "EXIT_OK, EXIT_ERROR, EXIT_INVALID, EXIT_REFUSED, EXIT_PASSPHRASE, EXIT_INCOMPLETE = 0, 1, 2, 3, 4, 5",
        "EXIT_OK, EXIT_ERROR, EXIT_INVALID, EXIT_REFUSED, EXIT_PASSPHRASE, EXIT_INCOMPLETE = 0, 1, 7, 3, 4, 5",
        ["tests.test_contract.ExitCodeContract"],
    ),
    (
        "archive non reconnue acceptée comme chiffrée",
        "harness_export/archive.py",
        '            if not looks_openpgp:\n                raise IntegrityError(f"{path} n\'est pas une archive harness-export "\n                                     "(ni gzip en clair, ni archive OpenPGP)")\n',
        "",
        ["tests.test_units.ArchiveErrorsTest.test_a_non_archive_file_is_an_integrity_error_not_a_crash"],
    ),
    (
        "sauvegarde de l'existant supprimée avant restauration",
        "harness_export/restore.py",
        '    """Move an existing file/link aside (the link itself, never its target). Reversible."""\n'
        "    if not os.path.lexists(tgt):\n"
        "        return\n",
        '    """Move an existing file/link aside (the link itself, never its target). Reversible."""\n'
        "    return\n",
        ["tests.test_safety.SafetyTest.test_import_backs_up_every_replaced_file_before_writing"],
    ),
    (
        "changement de droits ignoré par diff",
        "harness_export/compare.py",
        '            elif int(item.get("mode") or 0) != _mode(target):\n',
        "            elif False:\n",
        ["tests.test_inspect_diff.DiffHomeTest.test_permission_only_change_is_reported_as_droits"],
    ),
    (
        "export --verify silencieusement ignoré",
        "harness_export/cli.py",
        "    if args.verify:\n",
        "    if False:\n",
        ["tests.test_inspect_diff.ExportVerifyTest.test_a_good_archive_is_read_back_and_checked"],
    ),
    (
        "course gpg/passphrase erronée non départagée",
        "harness_export/archive.py",
        "        if wait and proc.poll() is None:\n",
        "        if False and proc.poll() is None:\n",
        ["tests.test_units.StreamErrorTest.test_a_wrong_passphrase_is_recognised_even_if_gpg_exits_late"],
    ),
]


def run(targets):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, "-m", "unittest", *targets],
                          cwd=ROOT, capture_output=True, text=True, env=env)


def clear_bytecode():
    """A restored file can keep the same size and mtime second as its mutated twin:
    a stale .pyc would then replay the mutation. Never let that happen."""
    for cache in ROOT.glob("**/__pycache__"):
        shutil.rmtree(cache, ignore_errors=True)


def main():
    failures = 0
    for label, relpath, old, new, targets in MUTATIONS:
        path = ROOT / relpath
        original = path.read_bytes()
        try:
            text = original.decode("utf-8")
            if old not in text:
                print(f"SKIP  {label}: pattern not found in {relpath}")
                failures += 1
                continue
            path.write_text(text.replace(old, new, 1), encoding="utf-8")
            result = run(targets)
            detected = result.returncode != 0
            print(f"{'OK   ' if detected else 'MISS '} {label}: "
                  f"{'tests rouges comme attendu' if detected else 'AUCUN test ne détecte la mutation'}")
            if not detected:
                failures += 1
                print(result.stdout[-2000:])
        finally:
            path.write_bytes(original)
            clear_bytecode()
    clean = run(["discover", "-s", "tests", "-t", "."])
    tail = (clean.stdout + clean.stderr).strip().splitlines()
    print(f"\nAprès restauration : {tail[-1] if tail else '(aucune sortie)'} (code {clean.returncode})")
    print("MUTATIONS_DETECTED" if failures == 0 else f"{failures} MUTATION(S) NON DÉTECTÉE(S)")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
