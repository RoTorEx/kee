#!/usr/bin/env python3
"""Interactive local release; publication remains an explicit separate command."""
import datetime
import os
import re
import subprocess
import sys
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]


def run(*args, capture=False):
    return subprocess.run(args, cwd=ROOT, check=True, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def version_order(version):
    number = r"(0|[1-9][0-9]*)"
    match = re.fullmatch(rf"{number}\.{number}\.{number}(?:-(alpha|beta|rc)\.{number})?", version)
    if not match:
        raise ValueError("Use MAJOR.MINOR.PATCH with an optional alpha, beta or rc suffix")
    major, minor, patch, channel, sequence = match.groups()
    return int(major), int(minor), int(patch), ("alpha", "beta", "rc", None).index(channel), int(sequence or 0)


def validate_version(version, current):
    if version_order(version) <= version_order(current):
        raise ValueError("The release must be newer than the current version")


def changelog_release(text, version, date):
    marker = "## [Unreleased]"
    first = re.search(r"^## .+", text, re.M)
    if not first or first[0] != marker or text.count(marker) != 1:
        raise ValueError("Expected Unreleased as the first release section")
    prefix, body = text.split(marker, 1)
    section, separator, older = body.partition("\n## [")
    notes = re.sub(r"<!--.*?-->", "", section, flags=re.S)
    if not any(line.strip() and not line.lstrip().startswith("#")
               and not re.match(r"^\s*\[[^]]+\]:", line) for line in notes.splitlines()):
        raise ValueError("Describe the release in CHANGELOG.md first")
    return (prefix + marker + "\n\n## [" + version + "] - " + date + "\n"
            + section + separator + older)


def release_version():
    return re.search(r'^version = "([^"]+)"', (ROOT / "Cargo.toml").read_text(), re.M).group(1)


def require_clean_main():
    if run("git", "branch", "--show-current", capture=True).strip() != "main":
        raise ValueError("Release requires main")
    if run("git", "status", "--porcelain", capture=True).strip():
        raise ValueError("Release requires a clean checkout")


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "push":
        require_clean_main()
        upstream = run("git", "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}", capture=True).strip()
        if upstream != "origin/main":
            raise ValueError("Expected the personal origin/main upstream")
        version = release_version()
        version_order(version)
        tag_ref = "refs/tags/v" + version
        if run("git", "cat-file", "-t", tag_ref, capture=True).strip() != "tag":
            raise ValueError(f"{tag_ref} must be annotated")
        head = run("git", "rev-parse", "HEAD", capture=True).strip()
        if run("git", "rev-parse", tag_ref + "^{commit}", capture=True).strip() != head:
            raise ValueError(f"{tag_ref} must identify HEAD")
        run("git", "push", "--atomic", "--no-follow-tags", "origin",
            "refs/heads/main:refs/heads/main", f"{tag_ref}:{tag_ref}")
        return
    if len(sys.argv) != 1:
        raise ValueError("Run make release, or make release-push")
    require_clean_main()
    run("git", "fetch", "--no-tags", "origin", "refs/heads/main")
    if run("git", "rev-parse", "HEAD", capture=True) != run("git", "rev-parse", "FETCH_HEAD", capture=True):
        raise ValueError("Synchronize main with origin/main first")
    cargo = ROOT / "Cargo.toml"
    current = release_version()
    version = os.environ.get("VERSION", "").strip()
    if not version:
        if not sys.stdin.isatty():
            raise ValueError("Set VERSION for a non-interactive release")
        version = input("Release version (MAJOR.MINOR.PATCH with optional alpha, beta or rc suffix): ").strip()
    validate_version(version, current)
    tag = "v" + version
    tag_ref = "refs/tags/" + tag
    if run("git", "tag", "--list", tag, capture=True).strip():
        raise ValueError("Release tag already exists")
    remote = subprocess.run(
        ["git", "ls-remote", "--exit-code", "--refs", "--tags", "origin", tag_ref],
        cwd=ROOT, capture_output=True, text=True,
    )
    if remote.returncode == 0:
        raise ValueError("Release tag already exists on origin")
    if remote.returncode != 2:
        raise ValueError("Could not verify the release tag is absent from origin")
    changelog = ROOT / "CHANGELOG.md"
    updated = changelog_release(changelog.read_text(), version,
                                datetime.datetime.now(ZoneInfo("Europe/Warsaw")).date().isoformat())
    lock = ROOT / "Cargo.lock"
    lock_text = lock.read_text()
    old = 'name = "kee"\nversion = "' + current + '"'
    if lock_text.count(old) != 1:
        raise ValueError("Cannot identify kee in Cargo.lock")
    cargo.write_text(cargo.read_text().replace('version = "' + current + '"', 'version = "' + version + '"', 1))
    lock.write_text(lock_text.replace(old, 'name = "kee"\nversion = "' + version + '"', 1))
    changelog.write_text(updated)
    run("make", "check")
    run("git", "add", "Cargo.toml", "Cargo.lock", "CHANGELOG.md")
    run("git", "diff", "--cached", "--check")
    run("git", "commit", "-m", "chore(release): " + version, "--", "Cargo.toml", "Cargo.lock", "CHANGELOG.md")
    run("git", "tag", "-a", tag, "-m", "kee " + version)
    print("Created " + tag + ". Next: make release-push, then make publish.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, subprocess.CalledProcessError) as error:
        sys.exit("Release failed: " + str(error))
