"""Non-regression contracts.

These tests do not exercise a feature: they pin the interfaces and invariants
that must never change silently (exit codes, command surface, catalog shape,
manifest format, generated documentation). A failure here means a downstream
script, an older archive, or a user's habit would break.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness_export import __version__, archive, catalog, cli, manifest
from harness_export.manifest import FORMAT_VERSION, MANIFEST_NAME
from harness_export.scan import scan_home

ROOT = Path(__file__).resolve().parents[1]
PRIVATE_TOOL_IDS = {"codex-rc", "omniga", "gateguard"}


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class ExitCodeContract(unittest.TestCase):
    def test_exit_codes_are_stable(self):
        # Why: scripts branch on these numbers; changing one silently breaks callers.
        self.assertEqual((cli.EXIT_OK, cli.EXIT_ERROR, cli.EXIT_INVALID, cli.EXIT_REFUSED,
                          cli.EXIT_PASSPHRASE, cli.EXIT_INCOMPLETE, cli.EXIT_DIFF), (0, 1, 2, 3, 4, 5, 6))


class CliSurfaceContract(unittest.TestCase):
    def test_command_and_option_surface(self):
        # Why: removing or renaming a command/option is a breaking change.
        parser = cli.build_parser("en")
        sub = next(a for a in parser._actions if isinstance(a, __import__("argparse")._SubParsersAction))
        self.assertEqual(set(sub.choices), {"list", "scan", "export", "verify", "inspect", "diff",
                                            "doctor", "import", "catalog"})
        for name, child in sub.choices.items():
            options = {o for a in child._actions for o in a.option_strings}
            self.assertIn("--help", options, name)
            self.assertIn("--lang", options, name)

    def test_read_only_commands_expose_their_documented_options(self):
        # Why: `inspect`, `diff` and `doctor` are the automation surface; a renamed flag
        # breaks scripts that check a migration.
        parser = cli.build_parser("en")
        sub = next(a for a in parser._actions if isinstance(a, __import__("argparse")._SubParsersAction))
        expected = {
            "inspect": {"--files", "--harness", "--json", "--passphrase-file"},
            "diff": {"--home", "--all", "--json", "--passphrase-file"},
            "doctor": {"--home", "--out-dir", "--json"},
            "export": {"--verify"},
        }
        for command, flags in expected.items():
            options = {o for a in sub.choices[command]._actions for o in a.option_strings}
            self.assertTrue(flags <= options, f"{command} lost {flags - options}")
        catalog_actions = next(a for a in sub.choices["catalog"]._actions
                               if isinstance(a, __import__("argparse")._SubParsersAction))
        self.assertEqual(set(catalog_actions.choices), {"list", "add", "remove", "path"})

    def test_version_string_matches_package(self):
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"harness-export {__version__}")

    def test_pyproject_keeps_the_documented_contract(self):
        # Why: packaging metadata is part of the public contract (name, entry point, no runtime deps).
        try:
            import tomllib
        except ImportError:                      # Python 3.10, still supported by the tool
            self.skipTest("tomllib requires Python 3.11+")
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(data["project"]["name"], "harness-export")
        self.assertEqual(data["project"]["requires-python"], ">=3.10")
        self.assertEqual(data["project"]["dependencies"], [])
        self.assertEqual(data["project"]["scripts"]["harness-export"], "harness_export.cli:main")
        self.assertIn("version", data["project"]["dynamic"])
        self.assertEqual(data["tool"]["setuptools"]["dynamic"]["version"]["attr"], "harness_export.__version__")


class CatalogContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.harnesses = catalog.harnesses()
        cls.ids = [h.id for h in cls.harnesses]

    def test_ids_are_unique_and_valid(self):
        self.assertEqual(len(self.ids), len(set(self.ids)))
        for hid in self.ids:
            self.assertRegex(hid, r"^[a-z0-9][a-z0-9-]{0,63}$")

    def test_no_machine_private_tool_is_shipped(self):
        # Why: these identifiers belong to the author's machine, not to the public catalog.
        self.assertTrue(PRIVATE_TOOL_IDS.isdisjoint(self.ids))
        for path in list(ROOT.glob("**/*.py")) + list(ROOT.glob("**/*.md")):
            if ".git" in path.parts or path.name in {"test_contract.py", "test_regressions.py"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for private in PRIVATE_TOOL_IDS:
                self.assertNotIn(private, text, f"{private} leaked in {path}")

    def test_every_root_is_normalised_and_inside_home(self):
        for harness in self.harnesses:
            for root in harness.roots:
                path = root.path
                self.assertFalse(path.startswith("/"), path)
                self.assertFalse(path.startswith("~"), path)
                self.assertNotIn("..", Path(path).parts)
                self.assertEqual(str(Path(path)), path)
            self.assertTrue(harness.roots or catalog.covered_by(harness.id), harness.id)

    def test_catalog_markdown_is_generated_from_the_catalog(self):
        # Why: CATALOG.md is generated documentation; drift means the docs lie.
        env = {"LANGUAGE": "C", "LC_ALL": "C", "LC_MESSAGES": "C", "LANG": "C"}
        with mock.patch.dict(os.environ, env, clear=False):
            code, out, _ = run("list", "--markdown")
        self.assertEqual(code, 0)
        self.assertEqual(out, (ROOT / "CATALOG.md").read_text(encoding="utf-8"))
        self.assertIn(f"# Known harnesses ({len(self.harnesses)})", out)

    def test_never_export_categories_stay_out_of_every_profile(self):
        for profile, categories in catalog.PROFILE_CATEGORIES.items():
            overlap = set(categories) & set(catalog.NEVER_CATEGORIES)
            self.assertEqual(overlap, set(), profile)


class ManifestContract(unittest.TestCase):
    def _manifest(self):
        return manifest.Manifest(format_version=FORMAT_VERSION, tool_version=__version__,
                                 created="2026-01-01T00:00:00Z", profile="full", encrypted=True,
                                 source_home="/home/source", source_user="source")

    def test_roundtrip_keeps_fields_and_never_serialises_a_digest(self):
        original = self._manifest()
        original.items = [{"path": ".a", "kind": "file", "size": 1}]
        setattr(original, "digest", "deadbeef")
        text = original.to_json()
        self.assertNotIn("digest", text)
        clone = manifest.Manifest.from_json(text)
        self.assertEqual(clone.items, original.items)
        self.assertEqual(clone.source_home, "/home/source")
        self.assertTrue(clone.encrypted)

    def test_unknown_fields_are_ignored_but_version_is_strict(self):
        base = {"format_version": FORMAT_VERSION, "tool_version": "x", "created": "c", "profile": "full",
                "encrypted": True, "source_home": "/h", "source_user": "u", "future_field": 1}
        self.assertEqual(manifest.Manifest.from_json(json.dumps(base)).source_user, "u")
        for version in (FORMAT_VERSION + 1, FORMAT_VERSION - 1):
            with self.assertRaises(ValueError):
                manifest.Manifest.from_json(json.dumps(dict(base, format_version=version)))
        for broken in ("not json", "[]", '{"x": 1}'):
            with self.assertRaises(ValueError):
                manifest.Manifest.from_json(broken)
        # A truncated/corrupted manifest must raise a domain error, not TypeError.
        for incomplete in ('{"format_version": 1}',
                           '{"format_version": 1, "encrypted": true}',
                           '{"format_version": 1, "tool_version": "x", "created": "c", "profile": "full",'
                           ' "encrypted": true, "source_home": "/h", "source_user": "u", "items": {}}'):
            with self.assertRaises(ValueError):
                manifest.Manifest.from_json(incomplete)


class ArchiveFormatContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="hx-contract-")).resolve()
        home = cls.tmp / "home"
        (home / ".hermes" / "skills" / "x").mkdir(parents=True)
        (home / ".hermes" / "config.yaml").write_text("a: 1\n")
        (home / ".hermes" / "skills" / "x" / "SKILL.md").write_text("# x\n")
        cls.home = home
        cls.scan = scan_home(home, "core")
        cls.plain = cls.tmp / "plain.tar.gz"
        cls.result = archive.write_archive(cls.plain, cls.scan, plaintext=True, source_home=home)

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_plaintext_archive_is_gzip_with_data_prefix_and_manifest_last(self):
        import tarfile
        self.assertEqual(self.plain.read_bytes()[:2], b"\x1f\x8b")
        with tarfile.open(self.plain) as tar:
            names = tar.getnames()
        self.assertTrue(all(n.startswith("data/") for n in names[:-1]))
        self.assertEqual(names[-1], MANIFEST_NAME)

    def test_sidecar_is_a_standard_sha256sum_file(self):
        sidecar = Path(str(self.plain) + ".sha256").read_text(encoding="utf-8")
        self.assertRegex(sidecar, r"^[0-9a-f]{64}  plain\.tar\.gz\n$")
        digest, name = sidecar.split()
        self.assertEqual(name, self.plain.name)
        self.assertEqual(digest, self.result.sha256)

    def test_verify_reports_a_tampered_member_without_restoring(self):
        import shutil
        target = self.tmp / "tampered.tar.gz"
        shutil.copyfile(self.plain, target)
        raw = bytearray(target.read_bytes())
        raw[-200] ^= 0x01
        target.write_bytes(bytes(raw))
        # Tampering is always detected: either the stream cannot be read
        # (IntegrityError) or verification reports ok=False. Never a silent pass.
        try:
            result = archive.verify_archive(target)
        except archive.IntegrityError:
            return
        self.assertFalse(result.ok)

    def test_newer_format_is_refused_with_an_actionable_message(self):
        with self.assertRaises(ValueError) as caught:
            manifest.Manifest.from_json(json.dumps({"format_version": FORMAT_VERSION + 1}))
        self.assertIn("mettez à jour", str(caught.exception))


class PackagingContract(unittest.TestCase):
    def test_installer_is_valid_posix_shell_and_links_the_launcher(self):
        installer = ROOT / "install.sh"
        check = subprocess.run(["sh", "-n", str(installer)], capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stderr)
        text = installer.read_text(encoding="utf-8")
        self.assertIn("$HOME/.local/bin", text)
        self.assertIn("bin/harness-export", text)

    def test_launcher_and_module_entry_point_exist(self):
        self.assertTrue((ROOT / "bin" / "harness-export").is_file())
        self.assertTrue((ROOT / "harness_export" / "__main__.py").is_file())


if __name__ == "__main__":
    unittest.main()
