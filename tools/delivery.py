#!/usr/bin/env python3
"""Install and publish the single supported Apple Silicon macOS artifact."""
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = re.search(r'^version = "([^"]+)"', (ROOT / "Cargo.toml").read_text(), re.M).group(1)
BUILD = Path(os.environ.get("CARGO_TARGET_DIR", Path.home() / "construction_side/kee/target"))
DIST = Path.home() / "construction_side/kee/dist" / VERSION
REPO = "RoTorEx/kee"


def run(*args, capture=False):
    return subprocess.run(args, cwd=ROOT, check=True, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def install():
    target = Path.home() / ".toolbelt/kee/bin"
    target.mkdir(parents=True, exist_ok=True)
    os.chmod(target.parent, 0o700)
    link = Path.home() / ".local/bin/kee"
    if link.exists() or link.is_symlink():
        if not link.is_symlink() or link.resolve() != (target / "kee").resolve():
            raise ValueError("Existing ~/.local/bin/kee belongs to another installation")
    with tempfile.NamedTemporaryFile(dir=target, delete=False) as staged:
        staged_path = Path(staged.name)
        try:
            staged.write((BUILD / "release/kee").read_bytes())
            staged.flush()
            os.fsync(staged.fileno())
            os.chmod(staged_path, 0o755)
            os.replace(staged_path, target / "kee")
        finally:
            staged_path.unlink(missing_ok=True)
    link.parent.mkdir(parents=True, exist_ok=True)
    if not link.is_symlink():
        link.symlink_to(target / "kee")
    print("Installed " + str(link))


def package():
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise ValueError("The 0.1 release supports Apple Silicon macOS")
    binary = BUILD / "release/kee"
    if run(str(binary), "--version", capture=True).strip() != "kee " + VERSION:
        raise ValueError("Build version mismatch")
    DIST.mkdir(parents=True, exist_ok=True)
    archive = DIST / ("kee_" + VERSION + "_aarch64-apple-darwin.tar.gz")
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(binary, arcname="kee")
        for name in ("README.md", "LICENSE", "CHANGELOG.md"):
            tar.add(ROOT / name, arcname=name)
    sums = DIST / "SHA256SUMS"
    sums.write_text(hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name + "\n")
    with tarfile.open(archive) as tar:
        if set(tar.getnames()) != {"kee", "README.md", "LICENSE", "CHANGELOG.md"}:
            raise ValueError("Unexpected package contents")
    print(str(archive))
    return archive, sums


def publish():
    if run("git", "status", "--porcelain", capture=True).strip():
        raise ValueError("Cannot publish a dirty checkout")
    tag = run("git", "describe", "--exact-match", "--tags", "HEAD", capture=True).strip()
    if tag != "v" + VERSION:
        raise ValueError("HEAD must be the matching release tag")
    if run("gh", "api", "user", "--jq", ".login", capture=True).strip() != "RoTorEx":
        raise ValueError("Expected the RoTorEx GitHub account")
    if run("gh", "repo", "view", REPO, "--json", "visibility", "--jq", ".visibility", capture=True).strip() != "PRIVATE":
        raise ValueError("Expected the private personal repository")
    archive, sums = package()
    text = (ROOT / "CHANGELOG.md").read_text().split("## [" + VERSION + "]", 1)[1]
    notes = text.split("\n", 1)[1].split("\n## [", 1)[0].strip()
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as f:
        f.write(notes + "\n")
        f.flush()
        run("gh", "release", "create", tag, "--repo", REPO, "--verify-tag", "--title", "kee " + VERSION,
            "--notes-file", f.name, "--latest", str(archive), str(sums))
    run("gh", "release", "view", tag, "--repo", REPO, "--json", "url,tagName,assets")


if __name__ == "__main__":
    try:
        {"install": install, "package": package, "publish": publish}[sys.argv[1]]()
    except (ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit("Delivery failed: " + str(error))
