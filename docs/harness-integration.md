# Harness integration proposal for Kee

Prepared for separate operator approval under `guides/approvals.md` and
`guides/harness-preflight.md`. No files under `~/.agents/` are modified
automatically.

## Proposed `~/.agents/tools/kee.md`

```markdown
# Kee

Local credential broker, HTTP capability proxy, and encrypted VPS sync backed
by `LIFE.kdbx` and `TECH.kdbx`. Installed at `~/.toolbelt/kee/bin/kee` (and
`/Library/Application Support/Kee/bin/kee` for protected sessions). Source:
`hop path kee`.

## Standard operating protocol for agents

1. **Never read KDBX databases, `.env` secrets, or plaintext keys directly.**
2. **Inspect available aliases and capabilities without unlocking:**
   - `kee mappings --scope tech --json`
   - `kee http list --json`
   - `kee audit --tail 20`
3. **Prefer capability execution over raw secret delivery:**
   - For REST APIs (Cloudflare, Porkbun, Hetzner, GitHub, Linear, OpenRouter):
     use `kee http <profile> <METHOD> <path> [--body-json ...]` so credentials
     are injected inside Kee and scrubbed from responses.
   - For registered local services (`cockpit`, dev tools): call the registered
     service or `kee run --profile <profile> -- ...`.
   - For remote VPS services: use `kee transfer` (with `--rotate` / `verify`)
     to sync host-encrypted `systemd-creds` into `/etc/credstore.encrypted`.
4. **If an alias is missing**, ask the operator to bind it via `kee ui`
   (Vault & Match tab) or `kee match --scope tech <alias> --terminal ...`.
   Do not create temporary `/tmp/.../access.json` catalogs or AppleScript
   Terminal workarounds.
5. **Handle structured error codes** (`[timeout]`, `[cancelled]`,
   `[wrong_password]`, `[entry_not_found]`, `[field_missing]`, `[locked]`,
   `[policy_denied]`) directly from stderr instead of inspecting Terminal windows.
```

## Proposed `ROUTING.md` row

Add under `## Task destinations`:

```markdown
| Credentials, API tokens, and encrypted VPS secret sync | `tools/kee.md` | Use `kee http`, `kee run`, `kee transfer`, and `kee mappings`; never read secret values directly. |
```
