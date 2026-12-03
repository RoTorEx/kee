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
MANIFEST = (ROOT / "Cargo.toml").read_text()
VERSION = re.search(r'^version = "([^"]+)"', MANIFEST, re.M).group(1)
BUILD = Path(os.environ.get("CARGO_TARGET_DIR", Path.home() / "construction_side/kee/target"))
DIST = Path.home() / "construction_side/kee/dist" / VERSION
REPO = re.search(r'^repository = "https://github\.com/([^"]+)"', MANIFEST, re.M).group(1)
LOCAL_HOME_PATH = re.compile(rb"/(?:Users|home)/[^/\s\x00]+/")


def run(*args, capture=False, env=None):
    return subprocess.run(args, cwd=ROOT, check=True, text=True, env=env,
                          stdout=subprocess.PIPE if capture else None).stdout


def state_dir():
    if "KEE_HOME" in os.environ:
        path = Path(os.environ["KEE_HOME"])
        if not path.is_absolute():
            raise ValueError("KEE_HOME must be an absolute path")
        return path
    toolbelt = Path.home() / ".toolbelt/kee"
    return toolbelt if toolbelt.is_dir() else Path.home() / ".kee"


def build():
    env = os.environ.copy()
    home = Path.home().resolve()
    cargo_home = Path(env.get("CARGO_HOME", home / ".cargo")).resolve()
    mappings = [(home, "/build-home"), (cargo_home, "/cargo"), (ROOT, "/source/kee")]
    flags = env.get("CARGO_ENCODED_RUSTFLAGS")
    if flags is None:
        flags = "\x1f".join(env.get("RUSTFLAGS", "").split())
    remap = [f"--remap-path-prefix={path}={logical}" for path, logical in mappings]
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(([flags] if flags else []) + remap)
    run("cargo", "build", "--release", "--locked", env=env)
    check_local_paths(BUILD / "release/kee")


def check_local_paths(path):
    data = path.read_bytes()
    if LOCAL_HOME_PATH.search(data) or any(
        os.fsencode(directory) in data for directory in (Path.home().resolve(), ROOT)
    ):
        raise ValueError(f"{path.name} contains a local build path")


def clear_archive_owner(member):
    member.uid = member.gid = 0
    member.uname = member.gname = ""
    return member


def install():
    target = state_dir() / "bin"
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
    check_local_paths(binary)
    if run(str(binary), "--version", capture=True).strip() != "kee " + VERSION:
        raise ValueError("Build version mismatch")
    documents = [ROOT / name for name in ("README.md", "LICENSE", "CHANGELOG.md")]
    for path in documents:
        check_local_paths(path)
    DIST.mkdir(parents=True, exist_ok=True)
    archive = DIST / ("kee_" + VERSION + "_aarch64-apple-darwin.tar.gz")
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(binary, arcname="kee", filter=clear_archive_owner)
        for path in documents:
            tar.add(path, arcname=path.name, filter=clear_archive_owner)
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
    owner = REPO.split("/", 1)[0]
    if run("gh", "api", "user", "--jq", ".login", capture=True).strip().casefold() != owner.casefold():
        raise ValueError(f"Expected the {owner} GitHub account")
    target = run("gh", "repo", "view", REPO, "--json", "nameWithOwner", "--jq", ".nameWithOwner", capture=True)
    if target.strip().casefold() != REPO.casefold():
        raise ValueError(f"Expected the {REPO} GitHub repository")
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
        {"build": build, "install": install, "package": package, "publish": publish}[sys.argv[1]]()
    except (ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit("Delivery failed: " + str(error))
