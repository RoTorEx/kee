import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("release", Path(__file__).resolve().parents[1] / "tools/release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
    def test_exact_increasing_version(self):
        release.validate_version("0.1.0", "0.0.0")
        for version in ("v0.1.0", "0.01.0", "0.1", "0.0.0", "0.1.0;id"):
            with self.assertRaises(ValueError):
                release.validate_version(version, "0.0.0")

    def test_changelog_keeps_previous_releases(self):
        before = "# Changelog\n\n## [Unreleased]\n\n- Capture text.\n\n## [0.0.1] - 2026-01-01\n\n- Earlier.\n"
        after = release.changelog_release(before, "0.1.0", "2026-11-13")
        self.assertIn("## [Unreleased]\n\n## [0.1.0] - 2026-11-13", after)
        self.assertIn("- Capture text.", after)
        self.assertIn("## [0.0.1] - 2026-01-01\n\n- Earlier.", after)
        with self.assertRaises(ValueError):
            release.changelog_release("## [Unreleased]\n", "0.1.0", "2026-11-13")
