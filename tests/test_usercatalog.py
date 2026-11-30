"""Contracts for the user's private, versioned harness catalog."""
from __future__ import annotations

import json
import stat
import tempfile
import unittest
from pathlib import Path

from harness_export import catalog, usercatalog


def _entry(hid="my-assistant", root=".my-assistant", **extra):
    return {"id": hid, "name": "My Assistant", "roots": [root], **extra}


def _write(path: Path, entries, version=1):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": version, "harnesses": entries}), encoding="utf-8")


class UserCatalogTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hx-usercatalog-test-"))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.path = self.home / ".config" / "harness-export" / "harnesses.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_path_precedence_and_home_injection(self):
        # What: fixes the config-path precedence and HOME injection contract.
        # Side effects: reads only supplied environment values; creates no files.
        # Why: isolated catalogs must never leak across users or touch the real HOME.
        env = {"XDG_CONFIG_HOME": str(self.tmp / "xdg")}
        # An explicit HOME is authoritative: ambient XDG settings must not redirect it.
        self.assertEqual(usercatalog.config_path(home=self.home, environ=env), self.path)
        self.assertEqual(usercatalog.config_path(environ=dict(env, HOME=str(self.home))),
                         self.tmp / "xdg" / "harness-export" / "harnesses.json")
        self.assertEqual(usercatalog.config_path(home=self.home, environ={}), self.path)
        explicit = self.tmp / "explicit.json"
        self.assertEqual(usercatalog.config_path(home=self.home,
                                                environ={"HARNESS_EXPORT_CONFIG": str(explicit)}), explicit)

    def test_missing_file_is_empty_without_errors_and_v1_loads(self):
        # What: loads absent and valid v1 catalogs with their metadata intact.
        # Side effects: writes one file under a temporary HOME.
        # Why: users need a clean default and a stable serialized contract.
        self.assertEqual(usercatalog.load(path=self.path), {"harnesses": [], "errors": []})
        _write(self.path, [_entry(rules=[["skills/**", "skills"]], doc_url="https://example.test/docs")])
        loaded = usercatalog.load(path=self.path)
        self.assertEqual(loaded["errors"], [])
        self.assertEqual(loaded["harnesses"][0]["id"], "my-assistant")
        self.assertEqual(loaded["harnesses"][0]["roots"], [".my-assistant"])
        self.assertEqual(loaded["harnesses"][0]["rules"], [["skills/**", "skills"]])
        self.assertEqual(loaded["harnesses"][0]["doc_url"], "https://example.test/docs")

    def test_malformed_document_or_unsupported_version_drops_all_entries(self):
        # What: rejects a malformed top-level document as a whole.
        # Side effects: writes two temporary config files.
        # Why: partially trusting a broken schema can silently misroute files.
        self.path.parent.mkdir(parents=True)
        self.path.write_text("{broken", encoding="utf-8")
        broken = usercatalog.load(path=self.path)
        self.assertEqual(broken["harnesses"], [])
        self.assertTrue(broken["errors"])
        _write(self.path, [_entry()], version=2)
        newer = usercatalog.load(path=self.path)
        self.assertEqual(newer["harnesses"], [])
        self.assertTrue(newer["errors"])

    def test_invalid_entries_are_dropped_without_discarding_valid_neighbors(self):
        # What: drops only entries with invalid ids, roots, URLs, or rule categories.
        # Side effects: writes one temporary catalog file.
        # Why: bad user entries must not suppress unrelated valid harness definitions.
        entries = [
            _entry("Uppercase", ".upper"),
            _entry("bad-root", "../escape"),
            _entry("bad-url", ".bad-url", doc_url="ftp://example.test/docs"),
            _entry("bad-rule", ".bad-rule", rules=[["**/*.json", "not-a-category"]]),
            _entry("valid", ".valid"),
        ]
        _write(self.path, entries)
        loaded = usercatalog.load(path=self.path)
        self.assertEqual([entry["id"] for entry in loaded["harnesses"]], ["valid"])
        self.assertEqual(len(loaded["errors"]), 4)
        self.assertTrue(all(error.lower().startswith("entrée") for error in loaded["errors"]))

    def test_rejects_non_normalized_or_unsafe_roots_and_invalid_root_counts(self):
        # What: enforces 1–32 clean HOME-relative POSIX roots per harness.
        # Side effects: writes invalid cases under the temporary HOME.
        # Why: unclean roots can escape HOME or make scanner ownership ambiguous.
        bad_roots = [[], ["/absolute"], ["~/expanded"], ["a//b"], ["a/./b"], ["a/../b"], ["a/"],
                     ["C:/windows"], [".same", ".same"]]
        for roots in bad_roots:
            with self.subTest(roots=roots):
                _write(self.path, [{"id": "invalid", "name": "Invalid", "roots": roots}])
                loaded = usercatalog.load(path=self.path)
                self.assertEqual(loaded["harnesses"], [])
                self.assertTrue(loaded["errors"])
        too_many = [f".root-{n}" for n in range(33)]
        _write(self.path, [{"id": "many", "name": "Many", "roots": too_many}])
        self.assertFalse(usercatalog.load(path=self.path)["harnesses"])

    def test_builtin_ids_and_builtin_or_user_claimed_roots_are_rejected(self):
        # What: prevents user entries from shadowing built-ins or earlier user roots.
        # Side effects: writes one temporary catalog with conflicting entries.
        # Why: one path must have a single stable harness owner.
        _write(self.path, [
            _entry("hermes-agent", ".own"),
            _entry("inside-built-in", ".hermes/private"),
            _entry("ancestor-built-in", ".claude"),
            _entry("owner", ".first"),
            _entry("inside-user", ".first/nested"),
            _entry("ancestor-user", ".another"),
            _entry("another", ".another/child"),
        ])
        loaded = usercatalog.load(path=self.path)
        self.assertEqual([entry["id"] for entry in loaded["harnesses"]], ["owner", "ancestor-user"])
        self.assertEqual(len(loaded["errors"]), 5)
        self.assertTrue(all(error.lower().startswith("entrée") for error in loaded["errors"]))

    def test_add_is_atomic_uses_mode_0644_and_remove_returns_presence(self):
        # What: atomically persists one validated entry and removes it by id.
        # Side effects: creates and replaces files only inside a temporary HOME.
        # Why: interrupted updates must not truncate the user's only catalog copy.
        added = usercatalog.add(_entry(rules=[["**/*.json", "config"]]), path=self.path)
        self.assertEqual(added["id"], "my-assistant")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o644)
        self.assertEqual(usercatalog.load(path=self.path)["harnesses"], [added])
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.assertTrue(usercatalog.remove("my-assistant", path=self.path))
        self.assertFalse(usercatalog.remove("my-assistant", path=self.path))
        self.assertEqual(usercatalog.load(path=self.path), {"harnesses": [], "errors": []})

    def test_add_rejects_builtin_id_overlap_and_invalid_entries_in_french(self):
        # What: rejects reserved ids, claimed roots, and malformed additions.
        # Side effects: only an isolated catalog may be created.
        # Why: add() must give actionable French errors instead of corrupting ownership.
        for candidate in (_entry("codex", ".personal"), _entry("custom", ".hermes/custom"),
                          _entry("custom", "../escape")):
            with self.subTest(candidate=candidate):
                with self.assertRaises(ValueError) as caught:
                    usercatalog.add(candidate, path=self.path)
                self.assertTrue(any(word in str(caught.exception).lower()
                                    for word in ("déjà", "réserv", "racine", "chemin", "identifiant")))
        self.assertFalse(self.path.exists())

    def test_catalog_integrates_user_harness_roots_rules_and_never_export(self):
        # What: checks custom harness listing, lookup, classification, and root indexing.
        # Side effects: writes config and sample files only under a temporary HOME.
        # Why: custom definitions must flow through the production catalog without bypassing safety.
        usercatalog.add(_entry("my-assistant", ".my-assistant", rules=[["skills/**", "skills"]]),
                        path=self.path)
        homes = catalog.harnesses(home=self.home)
        custom = next(h for h in homes if h.id == "my-assistant")
        self.assertTrue(custom.custom)
        self.assertIn("personnalis", custom.summary.lower())
        self.assertEqual(custom.roots[0].path, ".my-assistant")
        self.assertTrue(custom.surfaces)
        loc = catalog.locate(".my-assistant/skills/tool/SKILL.md", home=self.home)
        self.assertEqual(loc[0].id, "my-assistant")
        self.assertEqual(catalog.classify("my-assistant", ".my-assistant/skills/tool/SKILL.md", home=self.home),
                         "skills")
        self.assertEqual(catalog.classify("my-assistant", ".my-assistant/.run.lock", home=self.home), "lock")
        self.assertIn(".my-assistant", {root for root, _, _ in catalog.index(home=self.home)})
        self.assertEqual(catalog.user_catalog_errors(home=self.home), [])
        builtin_ids = {h.id for h in homes}
        self.assertTrue({"shared-skills", "system", "claw", "ollama", "lm-studio", "jan"} <= builtin_ids)
        self.assertNotIn("my-assistant", catalog._builtin_ids())

    def test_catalog_cache_isolated_by_home_and_invalidated_by_file_metadata(self):
        # What: separates two HOME catalogs and reloads after an on-disk edit.
        # Side effects: writes two temporary configs and atomically replaces one.
        # Why: cached definitions must never leak between users or stay stale after changes.
        home_b = self.tmp / "home-b"
        home_b.mkdir()
        path_b = home_b / ".config" / "harness-export" / "harnesses.json"
        usercatalog.add(_entry("agent-one", ".agent-one"), path=self.path)
        usercatalog.add(_entry("agent-two", ".agent-two"), path=path_b)
        ids_a = {h.id for h in catalog.harnesses(home=self.home)}
        ids_b = {h.id for h in catalog.harnesses(home=home_b)}
        self.assertIn("agent-one", ids_a)
        self.assertNotIn("agent-two", ids_a)
        self.assertIn("agent-two", ids_b)
        self.assertNotIn("agent-one", ids_b)
        usercatalog.add(_entry("agent-three", ".agent-three"), path=self.path)
        self.assertIn("agent-three", {h.id for h in catalog.harnesses(home=self.home)})

    def test_catalog_exposes_load_errors_without_losing_builtin_harnesses(self):
        # What: exposes invalid-entry diagnostics through the catalog integration.
        # Side effects: writes one invalid config in a temporary HOME.
        # Why: users need to discover dropped definitions while built-ins remain available.
        _write(self.path, [_entry("bad", ".hermes/nested")])
        errors = catalog.user_catalog_errors(home=self.home)
        self.assertTrue(errors)
        self.assertTrue(any(h.id == "hermes-agent" for h in catalog.harnesses(home=self.home)))
        self.assertFalse(any(h.id == "bad" for h in catalog.harnesses(home=self.home)))


if __name__ == "__main__":
    unittest.main()
