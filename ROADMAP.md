# Kee Roadmap

Durable product direction for `kee`. Ordered outcomes, entry conditions, and deliberate boundaries.

## Architecture Principle

Move from passing raw secrets into caller-chosen commands toward a **trusted local credential broker and capability proxy** backed by encrypted KeePass (`LIFE.kdbx` / `TECH.kdbx`) databases:

1. **Agents** invoke allowlisted capabilities (`kee http` or registered local tools) and receive scrubbed operation results without reading secret values.
2. **Local services** obtain bounded, revocable leases from a unified local broker (`kee broker` / `kee run`) without per-call password spam.
3. **Remote VPS services** run autonomously with host-encrypted `systemd-creds` delivered, rotated, and drift-checked by `kee transfer`.
4. **Operators** manage requests, active leases, access policies, audit activity, and manual credential matching through a spacious terminal UI (`kee ui`).

## Milestones

| Phase | Outcome | Status | Entry / Boundary |
| --- | --- | --- | --- |
| **1 · Core Contracts & Hygiene** | Structured error codes over `--terminal` IPC, `kee match --terminal` / `--replace` and `unbind`, signal-safe audit logging with filters, sandbox-resilient `doctor`, full consumer command display. | Verified | Preserves existing KDBX4 delta-merge and `read`/`session` invariants. |
| **2 · Unified Multi-Profile Broker & Admin** | Single local `kee broker` serving multiple profiles over a fixed socket with per-profile `mlock` leases, macOS Lock Screen + Touch ID support, `kee run --profile` (mixed env + `/dev/fd` attachment delivery), and `kee admin` (`status`, `install`, `approve`, `launchd`). | Verified | Root-owned `/Library/Application Support/Kee` remains an explicit operator install step. |
| **3 · HTTP Capability Proxy (`kee http`)** | Policy-gated HTTPS execution (`http-profiles.json`) with host/method/path allowlists, header/JSON-body/basic/query injection, no secrets in argv, response secret scrubbing, and provider templates. | Verified | Secrets never enter agent-controlled scripts or responses. |
| **4 · Remote VPS Sync (`kee transfer` v2)** | Declarative `vps-targets.json`, atomic `--rotate` with rollback copy, batch transfer, zero-exposure salted-hash `--verify`, and Docker Compose `systemd-creds` + `tmpfs` templates. | Verified | VPS runtime never depends on an online Mac; live VPS mutations require explicit operator authorization. |
| **5 · Airy Operator TUI (`kee ui`)** | Spacious 4-tab TUI: live Requests & Leases (approve/deny/lock), Policies & Access map, Vault & Manual Match wizard, and live Activity audit log. | Verified | Never displays plaintext secret values in any view. |
