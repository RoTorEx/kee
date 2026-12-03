#!/usr/bin/env python3
"""Interactive local release; publication remains an explicit separate command."""
import datetime
import re
import subprocess
import sys
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]


def run(*args, capture=False):
    return subprocess.run(args, cwd=ROOT, check=True, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def validate_version(version, current):
    pattern = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    if not re.fullmatch(pattern, version):
        raise ValueError("Use an exact MAJOR.MINOR.PATCH version")
    if tuple(map(int, version.split('.'))) <= tuple(map(int, current.split('.'))):
        raise ValueError("The release must be newer than the current version")


def changelog_release(text, version, date):
    marker = "## [Unreleased]"
    if text.count(marker) != 1:
        raise ValueError("Expected one Unreleased section")
    prefix, body = text.split(marker, 1)
    section, separator, older = body.partition("\n## [")
    if not section.strip():
        raise ValueError("Describe the release in CHANGELOG.md first")
    return (prefix + marker + "\n\n## [" + version + "] - " + date + "\n"
            + section + separator + older)


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "push":
        tag = run("git", "describe", "--exact-match", "--tags", "HEAD", capture=True).strip()
        if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
            raise ValueError("HEAD is not a release tag")
        upstream = run("git", "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}", capture=True).strip()
        if upstream != "origin/main":
            raise ValueError("Expected the personal origin/main upstream")
        tag_ref = "refs/tags/" + tag
        run("git", "push", "--atomic", "--no-follow-tags", "origin", "HEAD:refs/heads/main", f"{tag_ref}:{tag_ref}")
        return
    if len(sys.argv) != 1:
        raise ValueError("Run make release, or make release-push")
    if not sys.stdin.isatty():
        raise ValueError("Run make release in an interactive terminal")
    if run("git", "status", "--porcelain", capture=True).strip():
        raise ValueError("Commit the completed work before releasing")
    cargo = ROOT / "Cargo.toml"
    current = re.search(r'^version = "([^"]+)"', cargo.read_text(), re.M).group(1)
    version = input("Release version (MAJOR.MINOR.PATCH): ").strip()
    validate_version(version, current)
    tag = "v" + version
    if run("git", "tag", "--list", tag, capture=True).strip():
        raise ValueError("Release tag already exists")
    changelog = ROOT / "CHANGELOG.md"
    updated = changelog_release(changelog.read_text(), version,
                                datetime.datetime.now(ZoneInfo("Europe/Warsaw")).date().isoformat())
    run("make", "check")
    cargo.write_text(cargo.read_text().replace('version = "' + current + '"', 'version = "' + version + '"', 1))
    lock = ROOT / "Cargo.lock"
    old = 'name = "kee"\nversion = "' + current + '"'
    if lock.read_text().count(old) != 1:
        raise ValueError("Cannot identify kee in Cargo.lock")
    lock.write_text(lock.read_text().replace(old, 'name = "kee"\nversion = "' + version + '"', 1))
    changelog.write_text(updated)
    run("cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1", capture=True)
    run("git", "add", "Cargo.toml", "Cargo.lock", "CHANGELOG.md")
    run("git", "commit", "-m", "chore(release): " + version)
    run("git", "tag", "-a", tag, "-m", "kee " + version)
    print("Created " + tag + ". Next: make release-push, then make publish.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, subprocess.CalledProcessError) as error:
        sys.exit("Release failed: " + str(error))
