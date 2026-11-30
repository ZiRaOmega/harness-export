"""Portability contracts for restore's process-liveness warning."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness_export import liveness, restore
from harness_export.manifest import Manifest


class PortabilityTest(unittest.TestCase):
    def test_available_checks_proc_self_fd_and_returns_false_when_absent(self):
        # What: detects whether /proc/self/fd is available for process inspection.
        # Side effects: mocks one local filesystem probe; no processes are inspected.
        # Why: the restore plan must not claim liveness checks work on non-Linux systems.
        with mock.patch.object(liveness.os.path, "isdir", return_value=False) as isdir:
            self.assertFalse(liveness.available())
        isdir.assert_called_once_with("/proc/self/fd")

    def test_plan_warns_in_french_when_proc_is_unavailable(self):
        # What: records the exact limitation in a restore plan without blocking Linux behavior.
        # Side effects: creates an empty temporary target HOME and builds a dry-run plan.
        # Why: users must know that open-file detection is unavailable on this system.
        with tempfile.TemporaryDirectory(prefix="hx-no-proc-") as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            manifest = Manifest(format_version=1, tool_version="test", created="2026-01-01T00:00:00Z",
                                profile="full", encrypted=False, source_home="/source", source_user="test")
            with mock.patch.object(liveness, "available", return_value=False):
                plan = restore.plan_restore(manifest, home)
        self.assertIn("détection des fichiers utilisés par un agent : indisponible sur ce système (pas de /proc) ; "
                      "arrêtez vos agents avant d'importer", plan.warnings)

    def test_plan_has_no_portability_warning_when_proc_exists(self):
        # What: avoids warning when process-open-file inspection is available.
        # Side effects: creates an empty temporary target HOME and builds a dry-run plan.
        # Why: Linux retains the existing, useful open-file protection without false alarms.
        with tempfile.TemporaryDirectory(prefix="hx-with-proc-") as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            manifest = Manifest(format_version=1, tool_version="test", created="2026-01-01T00:00:00Z",
                                profile="full", encrypted=False, source_home="/source", source_user="test")
            with mock.patch.object(liveness, "available", return_value=True):
                plan = restore.plan_restore(manifest, home)
        self.assertFalse(plan.warnings)


if __name__ == "__main__":
    unittest.main()
