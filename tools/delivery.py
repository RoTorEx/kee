#!/usr/bin/env python3
"""Install and publish the single supported Apple Silicon macOS artifact."""
import argparse
import hashlib
import json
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
PACKAGE_DOCS = (
    "README.md", "LICENSE", "CHANGELOG.md", "BUSINESS.md", "examples/access.json",
    "business/read.md", "business/session.md", "business/http.md", "business/workflows.md",
    "docs/research/credential-sessions.md",
)


def run(*args, capture=False, env=None):
    return subprocess.run(args, cwd=ROOT, check=True, text=True, env=env,
                          stdout=subprocess.PIPE if capture else None).stdout


def state_dir(directory=None):
    selected = directory or os.environ.get("KEE_INSTALL_DIR") or os.environ.get("KEE_HOME")
    if selected:
        path = Path(selected)
        if not path.is_absolute():
            raise ValueError("Kee home must be an absolute path")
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
    binary = BUILD / "release/kee"
    if platform.system() == "Darwin":
        run("/usr/bin/codesign", "--force", "--sign", "-", "--options", "runtime",
            "--identifier", "kee", str(binary))
    check_local_paths(binary)


def verify_binary(binary):
    if platform.system() == "Darwin":
        run("/usr/bin/codesign", "--verify", "--strict", str(binary))
        signature = subprocess.run(
            ["/usr/bin/codesign", "--display", "--verbose=4", str(binary)],
            check=True, text=True, capture_output=True,
        ).stderr
        if not re.search(r"^CodeDirectory .* flags=0x[0-9a-f]+\([^)\n]*\bruntime\b", signature, re.M):
            raise ValueError("Kee release requires macOS Hardened Runtime")
    if run(str(binary), "--version", capture=True).strip() != "kee " + VERSION:
        raise ValueError("Build version mismatch")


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


def install(directory=None, update_path=True):
    root = state_dir(directory)
    target = root / "bin"
    binary = BUILD / "release/kee"
    verify_binary(binary)
    link = Path.home() / ".local/bin/kee"
    if update_path and (link.exists() or link.is_symlink()):
        if not link.is_symlink() or link.resolve() != (target / "kee").resolve():
            raise ValueError("Existing ~/.local/bin/kee belongs to another installation. Use --no-path-update for a separate installation.")
    target.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    marker = root / ".kee-install"
    try:
        marker.touch(mode=0o600, exist_ok=False)
    except FileExistsError:
        if marker.is_symlink() or not marker.is_file():
            raise ValueError("Kee installation marker must be a regular file")
    with tempfile.NamedTemporaryFile(dir=target, delete=False) as staged:
        staged_path = Path(staged.name)
        linked = False
        try:
            staged.write(binary.read_bytes())
            staged.flush()
            os.fsync(staged.fileno())
            os.chmod(staged_path, 0o755)
            if update_path and not link.is_symlink():
                link.parent.mkdir(parents=True, exist_ok=True)
                try:
                    link.symlink_to(target / "kee")
                    linked = True
                except FileExistsError:
                    if not link.is_symlink() or link.resolve() != (target / "kee").resolve():
                        raise ValueError("Existing ~/.local/bin/kee belongs to another installation")
            os.replace(staged_path, target / "kee")
        except BaseException:
            if linked and link.is_symlink() and link.readlink() == target / "kee":
                link.unlink()
            raise
        finally:
            staged_path.unlink(missing_ok=True)
    print("Installed " + str(link if update_path else target / "kee"))


def package():
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise ValueError("Kee releases support Apple Silicon macOS")
    binary = BUILD / "release/kee"
    check_local_paths(binary)
    verify_binary(binary)
    for name in PACKAGE_DOCS:
        check_local_paths(ROOT / name)
    DIST.mkdir(parents=True, exist_ok=True)
    archive = DIST / ("kee_" + VERSION + "_aarch64-apple-darwin.tar.gz")
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(binary, arcname="kee", filter=clear_archive_owner)
        for name in PACKAGE_DOCS:
            tar.add(ROOT / name, arcname=name, filter=clear_archive_owner)
    sums = DIST / "SHA256SUMS"
    sums.write_text(hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name + "\n")
    with tarfile.open(archive) as tar:
        if tar.getnames() != ["kee", *PACKAGE_DOCS]:
            raise ValueError("Unexpected package contents")
    print(str(archive))
    return archive, sums


def latest_tag():
    result = subprocess.run(
        ["gh", "api", f"repos/{REPO}/releases/latest", "--jq", ".tag_name"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if result.returncode == 0:
        return result.stdout.strip()
    if "HTTP 404" in result.stderr:
        return None
    result.check_returncode()


def publish():
    from release import version_order

    version_order(VERSION)
    if run("git", "status", "--porcelain", capture=True).strip():
        raise ValueError("Cannot publish a dirty checkout")
    tag = "v" + VERSION
    ref = "refs/tags/" + tag
    if run("git", "cat-file", "-t", ref, capture=True).strip() != "tag":
        raise ValueError("Expected the matching annotated release tag")
    tag_object = run("git", "rev-parse", ref, capture=True).strip()
    head = run("git", "rev-parse", "HEAD", capture=True).strip()
    if run("git", "rev-parse", ref + "^{commit}", capture=True).strip() != head:
        raise ValueError("The release tag must identify HEAD")
    tag_tip = run("git", "ls-remote", "--tags", "origin", ref, ref + "^{}", capture=True)
    if set(tag_tip.splitlines()) != {f"{tag_object}\t{ref}", f"{head}\t{ref}^{{}}"}:
        raise ValueError("The published tag object or commit does not match the reviewed release")
    owner = REPO.split("/", 1)[0]
    if run("gh", "api", "user", "--jq", ".login", capture=True).strip().casefold() != owner.casefold():
        raise ValueError(f"Expected the {owner} GitHub account")
    target = run("gh", "repo", "view", REPO, "--json", "nameWithOwner", "--jq", ".nameWithOwner", capture=True)
    if target.strip().casefold() != REPO.casefold():
        raise ValueError(f"Expected the {REPO} GitHub repository")
    prerelease = "-" in VERSION
    before_latest = latest_tag()
    expected_latest = before_latest if prerelease else tag
    flags = ["--prerelease", "--latest=false"] if prerelease else ["--latest"]
    _, heading, text = (ROOT / "CHANGELOG.md").read_text().partition("## [" + VERSION + "]")
    if not heading:
        raise ValueError("Changelog has no section for " + VERSION)
    notes = text.split("\n", 1)[1].split("\n## [", 1)[0].strip()
    archive, sums = package()
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as f:
        f.write(notes + "\n")
        f.flush()
        run("gh", "release", "create", tag, "--repo", REPO, "--verify-tag", "--title", "kee " + VERSION,
            "--notes-file", f.name, *flags, str(archive), str(sums))
    release = json.loads(run(
        "gh", "release", "view", tag, "--repo", REPO, "--json", "url,tagName,isPrerelease,assets",
        capture=True,
    ))
    if (release["tagName"], release["isPrerelease"]) != (tag, prerelease):
        raise ValueError("The published release channel differs from the reviewed tag")
    if {asset["name"] for asset in release["assets"]} != {archive.name, sums.name}:
        raise ValueError("Unexpected published release assets")
    with tempfile.TemporaryDirectory(prefix="kee-release-check-") as directory:
        run("gh", "release", "download", tag, "--repo", REPO, "--dir", directory)
        for expected in (archive, sums):
            if (Path(directory) / expected.name).read_bytes() != expected.read_bytes():
                raise ValueError("Published asset differs from the local package: " + expected.name)
    if latest_tag() != expected_latest:
        raise ValueError("GitHub Latest does not match the intended channel")
    print(release["url"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("build", "package", "publish"):
        commands.add_parser(command)
    local = commands.add_parser("install")
    local.add_argument("--dir", type=Path)
    local.add_argument("--no-path-update", action="store_true")
    args = parser.parse_args()
    if args.command == "install":
        install(args.dir, not args.no_path_update)
    else:
        {"build": build, "package": package, "publish": publish}[args.command]()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        sys.exit("Delivery failed: " + str(error))
