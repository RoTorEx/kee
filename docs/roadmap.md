# Kee Roadmap

This document tracks planned hardening and operational enhancements beyond the current `--user-mode` workflow (`v0.5.0`).

## Planned: Protected Mode Hardening

**Status:** Deferred (currently running in `--user-mode` with `~/.toolbelt/kee`, 4h TTL, `mlock` RAM leases, and macOS sleep/screen-lock auto-wipe).

### Goal
Prevent same-UID local processes (including compromised AI agents or untrusted scripts) from editing Kee policy files (`http-profiles.json`, `access.json`, `config.json`, `session-profiles.json`) to add malicious `allowed_hosts` or rebind aliases.

### Planned Steps
1. Sign release builds with a stable Developer ID (or audited Hardened Runtime CDHash) and install the root-owned policy store under `/Library/Application Support/Kee`:
   - `kee admin install` generates the audited `sudo` installation script (`root:wheel`, `0600` + operator read-only ACL).
2. Switch the LaunchAgent (`com.rotorex.kee.broker`) from `--user-mode` to protected mode (drop `--user-mode` flag so `PolicyBundle::load` enforces `require_protected_file` on binary and all JSON policy files).
3. Require `sudo` only when intentionally adding a new service/host to `http-profiles.json` or binding a new alias in `access.json`.
4. Add an optional broker policy sync helper (`kee admin sync-policy`) that diffs user drafts against `/Library/Application Support/Kee` and prints the exact audited `sudo install` commands.

### Security Scope Note
Protected Mode defends against same-UID software processes (AI agents, npm/pip postinstall scripts, unprivileged shells). It does **not** defend against processes already running as `root` (e.g., corporate RMM agents with root privileges); for workstations with third-party root RMM installed, keep high-value personal/production keys out of the local vault or require `per_request` Touch ID approval.

## Future Ideas
- **Per-group TTL overrides** in `http-profiles.json` (e.g., `daily`: 4h, `infra-read`: 30m).
- **Multipart upload helper** in `kee http call` for Google Drive metadata + media uploads in one command.
- **Linux `systemd` user broker support** (`memfd_secret` / `mlock` + D-Bus screen-lock observer) for non-macOS workstations.
