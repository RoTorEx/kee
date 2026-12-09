# Harness integration proposal for Kee

Prepared for separate operator approval under `guides/approvals.md` and
`guides/harness-preflight.md`. No files under `~/.agents/` are modified
automatically.

## Proposed `runtime/tools/kee.md`

```markdown
# Kee

Local credential broker, allowlisted HTTPS capability proxy, encrypted VPS
secret sync, and interactive Control Center TUI backed by `LIFE.kdbx` and
`TECH.kdbx`. Installed at `~/.toolbelt/kee/bin/kee` (`~/.local/bin/kee`), with
an optional root-owned protected install at
`/Library/Application Support/Kee/bin/kee`. Hop resolves the source project
`kee`. Its `README.md` and `business/` contracts own the full CLI specification.

## Standard operating protocol for agents

1. **Never read KDBX databases, `.env` secrets, or plaintext keys directly.**
2. **Inspect available aliases, profiles, and history without unlocking:**
   - `kee mappings --scope tech --json`
   - `kee http list --json`
   - `kee transfer --list-targets --json`
   - `kee audit --tail 20`
3. **Prefer capability execution over raw secret delivery:**
   - For allowlisted REST APIs (Cloudflare, Porkbun, Hetzner, GitHub, Linear,
     OpenRouter): call `kee http call <profile> <METHOD> <URL> [--body ...]`
     so credentials are injected over private `curl` stdin and scrubbed from
     responses (`[REDACTED_BY_KEE]`).
   - For registered local services: run via `kee run --profile <name> -- ...`
     (binary SHA-256 verified; env + `/dev/fd` attachment delivery).
   - For remote VPS services: use `kee transfer` (`--target-group`, `--rotate`,
     `--verify`, `--docker-template`) to manage host-encrypted `systemd-creds`
     under `/etc/credstore.encrypted`.
4. **If an alias is missing**, ask the operator to bind it in `kee` / `kee ui`
   (`3 Vault & Match` tab) or via `kee match --scope tech <alias> --terminal`.
   Never create ad hoc `/tmp/.../access.json` catalogs or AppleScript Terminal
   workarounds.
5. **Handle structured error codes** (`[timeout]`, `[cancelled]`,
   `[wrong_password]`, `[aborted]`, `[interrupted]`, `[lookup_failed]`,
   `[vault_busy]`, `[locked]`, `[policy_denied]`) directly from stderr.
```

## Proposed `runtime/ROUTING.md` row

Add under `## Task destinations`:

```markdown
| Credentials, API tokens, and encrypted VPS secret sync | `tools/kee.md` | Use `kee http call`, `kee run`, `kee transfer`, and `kee mappings`; never read secret values directly. |
```
