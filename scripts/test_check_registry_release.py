"""Check that the release candidate itself has to pass the registry check."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("check_registry_release.py")
READY = """
[workspace.package]
version = "1.0.1"
[workspace.dependencies]
fluxencrypt = "0.10.3"
"""
PATCHED = READY + """
[patch.crates-io]
fluxencrypt = { git = "https://example.com/fluxencrypt" }
"""


def check(repository, *arguments):
    """Run the check as main has it, and return its result."""
    return subprocess.run(
        [sys.executable, str(repository / "scripts" / SCRIPT.name), *arguments],
        capture_output=True,
        text=True,
        check=False,
    )


class RegistryReleaseTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.main = Path(directory.name) / "main"
        (self.main / "scripts").mkdir(parents=True)
        (self.main / "scripts" / SCRIPT.name).write_bytes(SCRIPT.read_bytes())
        self.candidate = Path(directory.name) / "candidate.toml"

    def test_patched_candidate_is_blocked_after_main_removes_the_patch(self):
        (self.main / "Cargo.toml").write_text(READY, encoding="utf-8")
        self.candidate.write_text(PATCHED, encoding="utf-8")
        self.assertEqual(check(self.main).returncode, 0)
        result = check(self.main, str(self.candidate))
        self.assertEqual(result.returncode, 1)
        self.assertIn("Registry release blocked", result.stderr)

    def test_ready_candidate_passes_whatever_main_holds(self):
        (self.main / "Cargo.toml").write_text(PATCHED, encoding="utf-8")
        self.candidate.write_text(READY, encoding="utf-8")
        self.assertEqual(check(self.main).returncode, 1)
        self.assertEqual(check(self.main, str(self.candidate)).returncode, 0)

    def test_old_or_missing_dependency_is_blocked(self):
        for manifest in (READY.replace("0.10.3", "0.7.9"), "[workspace]\n"):
            with self.subTest(manifest=manifest):
                self.candidate.write_text(manifest, encoding="utf-8")
                self.assertEqual(check(self.main, str(self.candidate)).returncode, 1)


if __name__ == "__main__":
    unittest.main()
