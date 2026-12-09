# HTTP capability proxy and operator TUI

## Purpose

`kee http call PROFILE METHOD URL` lets an AI agent or local script invoke an
allowlisted HTTPS API without receiving the underlying credential value. Kee
resolves the secret inside the local broker (or a one-shot `--terminal` unlock),
injects it directly into `/usr/bin/curl --config -` over private stdin, and
scrubs any echoed secret forms from the HTTP response before returning it.

## Policy contract (`http-profiles.json`)

Each profile in `http-profiles.json` defines an explicit capability boundary:

- `allowed_hosts`: exact hostnames (optional `:port`). HTTPS is required unless
  `allow_http_loopback: true` is explicitly set for local mock tests.
- `allowed_methods`: uppercase HTTP verbs (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`).
- `allowed_path_prefixes`: normalized path prefixes. URL userinfo (`user@host`),
  fragments, CR/LF characters, and dot-segment traversal (`..`) are rejected
  before unlock.
- `inject`: one or more bindings from `access.json` injected via:
  - `header`: sets a protected header (caller cannot override injected headers),
  - `json_body`: parses the caller's JSON object body and inserts credential
    fields (e.g., Porkbun `apikey` and `secretapikey`),
  - `basic_auth`: injects `Authorization: Basic ...`,
  - `query`: appends a URL-encoded query parameter.
- `require_approval`: `session` (uses an active broker lease) or `per_request`
  (requires fresh macOS Touch ID / companion authentication per call).

Use `kee http init-template PROVIDER --name NAME --alias ALIAS` for starter
profiles (`cloudflare`, `cloudflare-write`, `porkbun`, `hetzner`, `github`,
`linear`, `openrouter`) and `kee http list [--json]` to inspect them without
unlocking any vault.

## Response scrubbing and audit

Before returning response bytes to stdout, Kee redacts raw, trimmed,
URL-encoded, and Base64 representations of every injected secret value with
`[REDACTED_BY_KEE]`. Secret values never appear in process arguments, temp
files, or `audit.jsonl`.

## Operator Control Center (`kee` / `kee ui`)

Running `kee` in an interactive terminal (or `kee ui`) opens a spacious 4-tab
TUI that attaches to a running broker or embeds one automatically:

1. **Requests & Leases** — live pending requests and active leases with caller
   metadata, TTL countdowns, approve (`a`), deny (`d`), and lock (`l` / `L`).
2. **Policies & Access** — configured HTTP capability profiles, local service
   profiles, and VPS target groups with pre-unlock (`a`).
3. **Vault & Match** — bound aliases in `access.json`, reverse usage map,
   manual metadata-only vault browsing (`m`) with fuzzy search (`/`), field or
   attachment picker, UUID binding wizard, and unbind (`x`).
4. **Activity** — live tail of `audit.jsonl` with workflow/outcome filters (`f`)
   and text search (`/`).

Vault decryption runs on a background worker thread so desktop lock-screen
monitoring never stalls during Argon2d KDF unlocks.
