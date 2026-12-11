# kee

A short, private dialogue for capturing text/files and delivering selected dev
credentials to commands. Rust, Apple Silicon macOS, KDBX4, and KeePassXC in
/Applications. Personal capture and dev reads use independently configured databases.

```sh
kee add        # native macOS New Entry window with switchable vault tabs (1 · life | 2 · tech)
kee add 1      # open window pre-selected on #1 (life)
kee add tech   # open window pre-selected on tech (or --scope tech)
kee add --tui  # terminal form fallback
kee config --list
```

Type a name and press Enter to save. The draft already shows the destination,
the KeePass field mapping and any additions. Tab moves through the optional
username, URL and entry password. Shift+Tab from Name jumps to the actions.
From the action row, `F` attaches files, `A` adds a protected named attribute
and `N` opens notes. Each change returns to the same draft. Esc goes back from
an optional editor and cancels from the draft.

Edit standard fields in place. The action row offers editing or removing
existing attributes and removing individual attachments. Enter paths or drag
one or more files into the attachment prompt. Files stay whole, including
JSON and `.env`. Removing one from the draft keeps the original file.

Entries go to the root-level `_inbox`. Every add creates a new UUID, even for a
repeated title. Organize entries later in your usual KeePass application.

Enter the database password once at the hidden local prompt. If KeePassXC or
KeePassium is open, Kee continues as soon as the app closes. Pass
`kee add --trash-originals` to move unchanged originals to macOS Trash after
verification. Originals stay in place by default.

To capture and bind a file in one save, run
`kee add --scope tech --bind calendar-client --attachment-name calendar-oauth.json`.
Add the named file in the draft. Kee saves the entry, verifies the source and
records its UUID in the scope catalog. For a text field, use
`--bind NAME --field "API Token" --env API_TOKEN`. See the
[workflow scenarios and field mapping](business/workflows.md).

## Read a dev secret

Configure `tech` and a metadata-only access catalog using
[`examples/access.json`](examples/access.json). Kee reads `access.json` for
`tech` and `access-life.json` for `life` from its home directory. An explicit
`--catalog /path/to/access.json` is also supported.
When combined with `--scope`, the catalog must point to the selected database.

```sh
kee read --scope tech --list
kee read --scope tech --list --details
kee read --scope tech --list --json
kee read --scope tech openrouter-local --identify --terminal
kee read --scope tech openrouter-local another-alias --terminal -- just start
kee read --scope tech hetzner-personal --terminal -- hcloud server list
kee read --scope tech ssh-vps --terminal -- /usr/bin/ssh-add -t 15m -
```

The examples require configured aliases and consumer tools. Read works from
any directory. For secret delivery, put one trusted consumer command after
`--`. Load ordinary settings as usual, for example through a Justfile dotenv
recipe. Kee overlays the mapped environment variables in the consumer process.
Keep the secret variables empty or absent in the project's dotenv file.

Start with the exact entry path in `entry`. Run `--identify` once and replace
`entry` with `entry_uuid` in the catalog. Kee prints only the ID for that
operation. A UUID binding survives moving and renaming the record within the
same database. Keep the requested attribute name exact, for example
`"field": "API Token"`. Keep the app variable stable, for example
`"env": "OPENROUTER_API_KEY"`.

Use the exact entry UUID and filename to bind in one unlock. If the UUID is
unknown, search and select the entry and file in one list.

```sh
kee match                     # native macOS Map Credentials window on tech (0 flags!)
kee match cloudflare-token    # pre-fill alias & search filter in the native window
kee match --scope tech calendar-client --entry-uuid "$entry_id" --attachment-name calendar-oauth.json
kee match --scope tech calendar-client --attachment --query Calendar --tui
kee match --scope tech openrouter-local --entry-uuid "$entry_id" --field "API Token" --env OPENROUTER_API_KEY
```

Select up to eight text aliases for one command. Kee validates and resolves all
of them before starting the consumer. Whole attachments are delivered one at
a time to stdin and preserve exact binary bytes. `--list --details` shows the
database, entry path or UUID, source and delivery channel. `--list --json`
emits the versioned catalog for a script. Listing uses catalog metadata without
unlocking the database.

By default `kee read` prompts in the current local TTY, while `--terminal` and
`kee broker unlock` open a native macOS floating **Unlock Vault** dialog showing
the vault name, caller command/target, and requested aliases (with inline
wrong-password retry and zero `Terminal.app` popups; falls back to Terminal when
headless or when `KEE_FORCE_TERMINAL_WINDOW=1` / `--tui` is set). Each one-shot
read unlocks independently. `--password-stdin` requires a private pipe from a
trusted caller. Exact `match` also supports that flag.

Keep the catalog and consumer trusted. Code running in the consumer can read
its own environment and can disclose received values. See
[the read contract](business/read.md).

## Control Center TUI, local broker, HTTP proxy, and VPS sync

Run `kee` in an interactive terminal (or `kee ui`) to open the 4-tab Control
Center for live requests, active leases, access policies, manual metadata-only
vault matching, and filtered audit history.

```sh
# Interactive operator Control Center (embeds or attaches to the local broker)
kee
kee ui --user-mode

# Multi-profile local broker, settings, and administration
kee broker --user-mode
kee broker status
kee broker config --ttl-seconds 14400 --revoke-on-screen-lock true
kee broker unlock service:workspace
kee broker lock
kee admin status
kee admin approve my-service --binary /path/to/service --alias api-token --alias tls-cert
kee run --profile my-service --user-mode -- --serve

# Allowlisted HTTPS capability proxy (secrets injected via curl stdin, scrubbed from responses)
kee http init-template cloudflare --name cf-read --alias cf-token
kee http group-set infra --profiles cf-read,hetzner
kee http list
kee http call cf-read GET https://api.cloudflare.com/client/v4/zones

# VPS encrypted systemd-creds sync v2 (atomic rotate, drift verify, Docker template)
kee transfer --scope tech --source api-token --target user@vps.example --credential api-token --rotate --reload-unit app.service
kee transfer --scope tech --target-group prod-vps --verify
kee transfer --docker-template prod-vps

# Filtered audit history and catalog maintenance
kee audit --tail 20 --workflow http
kee match --scope tech my-alias --field "API Token" --env API_TOKEN --replace --terminal
kee unbind --scope tech my-alias
```

See [HTTP capability proxy and TUI](business/http.md),
[credential sessions and broker](business/session.md), and
[the read and transfer contract](business/read.md).

## Inspect mappings and request history

```sh
kee mappings
kee mappings --filter report-service --json
kee mappings --scope tech --details
kee audit
```

Mappings show aliases, output variables or stdin, and registered session
profiles. Request history includes the caller, recipient, time and decision.
Kee stores it in a private local file with indefinite retention.

The foreground macOS session authorizes one credential group for
a verified service. Its terminal review shows the reported requester
sessions, selected aliases and verified recipient before password entry.
See the [session setup, fixture and trust boundaries](business/session.md)
and the [research and verification report](docs/research/credential-sessions.md).

## Install and update

Requires Rust 1.89+, Python 3.9+, Git and KeePassXC for building from source:

```sh
make install
make check
make install-local
kee config --scope life --database /path/to/DOT.kdbx
kee config --scope tech --database /path/to/DEV.kdbx
kee doctor --scope life
kee add --scope life
```

Kee stores its executable under `bin/kee` in the Kee home, linked from
`~/.local/bin/kee`. It reuses an existing `~/.toolbelt/kee` directory and otherwise
uses `~/.kee`. Use `make install-local INSTALL_DIR=/absolute/path` or
`tools/delivery.py install --dir /absolute/path` to choose another home.
`--dir` takes precedence over `KEE_INSTALL_DIR`. For a separate copy beside an
existing launcher, use `--no-path-update` or `make install-local NO_PATH_UPDATE=1`.
The installed executable finds its marked home through the symlink.
`KEE_HOME` explicitly selects the runtime home. Keep `~/.local/bin` on PATH.

`config.json` in the Kee home stores database, key file and KeePassXC paths.
Keep all passwords out of this file. Set up each scope explicitly, including
after upgrading from 0.1.0.
Use the lowercase flag value before or after the subcommand. Configure an optional `--key-file /path/to/key` and alternate native
`--cli /path/to/keepassxc-cli` with `kee config`. `kee add --database /path/to/other.kdbx`
overrides the database for one entry; supply its key file explicitly if needed.

GitHub releases contain an Apple Silicon archive and `SHA256SUMS`. Verify
the archive against the checksum from the trusted release, extract `kee` to
the installation path above, and create the same symlink. Kee uses an ad hoc
Hardened Runtime signature. Session mode also requires the
[administrator-managed installation](business/session.md#install-a-protected-session).
To update the ordinary user installation, run

```sh
kee update
```

Kee uses the GitHub CLI (`gh`) to find the latest release. Set `release_repo` to
`OWNER/REPOSITORY` in `config.json` to use a different trusted GitHub repository.
The updater verifies SHA-256 and the executable version before replacing the
binary. Checksums detect corruption, not publisher impersonation.

## Save and recovery

Secrets are never accepted in arguments or saved in configuration. Master
passwords reach native commands through private stdin pipes. Native output and
decrypted XML remain in memory and are not echoed. No vault contents are sent
over the network; no master password is cached.

Rust writes a new encrypted delta with an independent random temporary key.
Native KeePassXC merges it into an encrypted copy of the original database. Rust
never serializes the user's full database. Before replacing it, kee compares
existing groups, records, histories, custom metadata, attachments and encryption
settings. Native XML covers unknown metadata; a separate read-only Rust decode
checks attachment bytes because native KDBX4 XML export omits binary data.

Comparison normalizes map order, binary reference numbering, native generator,
header hash, and the generated CustomData keys `_LAST_MODIFIED` and
`KPXC_RANDOM_SLUG`. KeePassXC classifies those keys as generated in
[CustomData::isAutoGenerated](https://github.com/keepassxreboot/keepassxc/blob/2.8.0/src/core/CustomData.cpp).
User fields and pairing metadata are checked.

A full encrypted pre-save backup is retained under `backups/` in the Kee home.
Backups accumulate; remove older backups after confirming the current vault.
To restore: save and quit the KeePass app, preserve the current file, then copy
the chosen backup over the configured database. Use its original password/key.

Writes use an advisory lock, a source-byte conflict check and an atomic rename
on the database filesystem. After replacement, kee compares the installed
encrypted bytes against the verified stage. This also precedes any opt-in
move to Trash. Keep GUI apps closed during the operation and coordinate
independent sync writers. Trash can retain plaintext originals until emptied.
This tool does not isolate plaintext in memory from a compromised local user
account. Temporary files contain only encrypted databases in a private directory.

## Development and release

`make check` runs formatting, Clippy, synthetic native database tests and release
tool tests. Tests bypass only the GUI guard for isolated synthetic fixtures;
production always checks it. Outputs live under `~/construction_side/kee/`.

```sh
make fmt
make check
# Commit the reviewed implementation, then:
make release
# Enter MAJOR.MINOR.PATCH at the prompt.
make release-push
make publish
make install-local
```

Release requires a clean committed tree, runs checks, updates Cargo and lock
versions, dates the changelog, and creates a dedicated commit and annotated tag.
It does not publish. `release-push` pushes main and that tag atomically. `publish`
uploads the locally built archive and checksums to the GitHub release. The
release build remaps local compiler paths, signs the binary with Hardened
Runtime, and checks the binary and packaged documents for local home paths.
No database migration or background deployment runs during release.

See BUSINESS.md for product boundaries and TASK.md for the accepted, separate
secret-audit and project-environment follow-up.
