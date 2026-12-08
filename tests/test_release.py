import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("release", Path(__file__).resolve().parents[1] / "tools/release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

spec = importlib.util.spec_from_file_location("delivery", Path(__file__).resolve().parents[1] / "tools/delivery.py")
delivery = importlib.util.module_from_spec(spec)
spec.loader.exec_module(delivery)


class ReleaseTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "darwin", "macOS release signature")
    def test_artifact_check_rejects_signature_without_hardened_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "kee"
            shutil.copyfile("/usr/bin/true", binary)
            binary.chmod(0o700)
            subprocess.run(
                ["/usr/bin/codesign", "--force", "--sign", "-", str(binary)],
                capture_output=True, check=True,
            )
            with self.assertRaisesRegex(ValueError, "requires macOS Hardened Runtime"):
                delivery.verify_binary(binary)

    def test_artifact_check_rejects_an_embedded_build_home(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "kee"
            binary.write_bytes(b"runtime\0/source/kee/src/main.rs")
            delivery.check_local_paths(binary)
            binary.write_bytes(b"runtime\0/" + b"Users" + b"/test-build/.cargo/registry")
            with self.assertRaisesRegex(ValueError, "local build path"):
                delivery.check_local_paths(binary)

    def test_exact_increasing_version(self):
        release.validate_version("0.1.0", "0.0.0")
        release.validate_version("0.1.0-rc.10", "0.1.0-rc.2")
        release.validate_version("0.1.0", "0.1.0-rc.10")
        for version in ("v0.1.0", "0.01.0", "0.1", "0.0.0", "0.1.0;id", "0.1.0-rc.01"):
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
