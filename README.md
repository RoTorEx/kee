# kee

A short, private dialogue for capturing text/files and delivering selected dev
credentials to commands. Rust, Apple Silicon macOS, KDBX4, and KeePassXC in
/Applications. Personal capture and dev reads use independently configured databases.

```sh
kee add
```

1. **Name** — a short title.
2. **Username** — optional; Enter skips it.
3. **Input** — paste text or drag one or more files, then press Enter.

Text is hidden and stored in the protected Advanced field `Input`. Bracketed
multiline paste works. Files, including JSON and `.env`, are always attached
whole; no file contents are parsed. Dragged shell quoting, spaces and Unicode
names are supported. Prefix path-like literal text with `text:` to store it as
text; that prefix is removed.

Entries go to the root-level `_inbox`. Every add creates a new UUID, even for a
repeated title. Organize entries later in your usual KeePass application.

Save and quit KeePassXC/KeePassium when prompted, then enter the database password
once at the hidden local prompt. After verified save, unchanged source files go
to **macOS Trash**. Changed files or failed Trash operations leave originals in
place and report that the entry was already saved. Do not repeat the add to retry
cleanup. Esc or Ctrl+C cancels before saving.

## Read a dev secret

Configure a separate dev KDBX and a metadata-only access catalog using
[`examples/access.json`](examples/access.json). Store the catalog at
`~/.toolbelt/kee/access.json` or pass `--catalog /absolute/path/access.json`.
No access catalog or actual dev database is created automatically. Existing
`kee config`/`kee add` configuration is unchanged; capture into a dev database
explicitly with `kee add --database /path/to/developer-secrets.kdbx`.

```sh
kee read --list
kee read hetzner-personal --terminal -- hcloud server list
kee read ssh-vps --terminal -- /usr/bin/ssh-add -t 15m -
```

These examples require your configured aliases and consumer tools. Read works
from any directory. A consumer command after `--` is required: kee never prints
the selected value. Text goes to the mapped environment variable; a whole
attachment goes to stdin with exact binary bytes preserved. Duplicate entry
paths fail. Names/descriptions can be referenced from AGENTS without values.

Without `--terminal`, the password prompt appears in your current local TTY.
With it, native Terminal displays the target and accepts the password locally;
the calling process receives only the chosen value over a private socket.
Temporary launcher files contain paths only. The master is not placed in argv,
environment, logs or a plaintext file. There is no persistent unlock cache.
Explicit `--password-stdin` supports private-pipe automation; never pass real
masters via agent calls, shell command text or environment variables.

The consumer can disclose its value. This is model-output hygiene, not isolation
from malicious same-user code or per-entry authorization. The trusted helper and
KeePassXC handle the master in memory. See [the read contract](business/read.md).

Read is currently an **unreleased source feature**. A local `make install-local`
build includes it; `kee update` restores the latest published release, currently
0.1.0 without read, until a release is explicitly requested and published.

## Install and update

Requires Rust 1.89+, Python 3.9+, Git and KeePassXC for building from source:

```sh
make install
make check
make install-local
kee config --database /path/to/database.kdbx
kee doctor
kee add
```

The executable lives at `~/.toolbelt/kee/bin/kee`, linked from `~/.local/bin/kee`.
Keep `~/.local/bin` on PATH. `~/.toolbelt/kee/config.json` stores paths only, never
passwords. Configure an optional `--key-file /path/to/key` and alternate native
`--cli /path/to/keepassxc-cli` with `kee config`. `kee add --database /path/to/other.kdbx`
overrides the database for one entry; supply its key file explicitly if needed.

Private GitHub releases contain an Apple Silicon archive and `SHA256SUMS`. Verify
the archive, extract `kee` to the installation path above, and create the same
symlink. This release is not Apple-notarized. Updating the installed binary:

```sh
kee update
```

This requires an authenticated GitHub CLI (`gh`) with access to `RoTorEx/kee`.
It downloads the latest release, checks SHA-256 and executable version, and
replaces only the binary. Checksums detect corruption, not publisher impersonation.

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

A full encrypted pre-save backup is retained under `~/.toolbelt/kee/backups/`.
Backups accumulate in 0.1; remove older backups after confirming the current vault.
To restore: save and quit the KeePass app, preserve the current file, then copy
the chosen backup over the configured database. Use its original password/key.

Writes use an advisory lock, a source-byte conflict check and an atomic rename
on the database filesystem. A final read-back precedes Trash. Keep GUI apps
closed during the operation and coordinate independent sync writers. Trash can
retain plaintext originals until emptied. This tool does not isolate plaintext
in memory from a compromised local user account. Temporary files contain only
encrypted databases in a private directory.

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
uploads the locally built archive and checksums to the private GitHub release.
No database migration or background deployment runs during release.

See BUSINESS.md for product boundaries and TASK.md for the accepted, separate
secret-audit and project-environment follow-up.
