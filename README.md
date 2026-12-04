# kee

A short, private dialogue for capturing text/files and delivering selected dev
credentials to commands. Rust, Apple Silicon macOS, KDBX4, and KeePassXC in
/Applications. Personal capture and dev reads use independently configured databases.

```sh
kee add --scope life
```

1. **Name** goes to `Title`.
2. **Username** goes to `UserName`.
3. **URL** goes to `URL`.
4. **Entry password** goes to the protected `Password` field.
5. **Notes** go to the entry’s `Notes` field.
6. **Additional attributes** each have a name and a protected value. Use
   `Input` when the consumer expects the existing default attribute.
7. **Attachments** accepts one or more files in the same entry.

Enter skips any optional step. At the additional attribute name prompt, Enter
finishes the list. The password, notes, attribute values and file input are
masked. Backspace edits, Ctrl+U clears the input, and bracketed multiline paste
works. All files, including JSON and `.env`, are attached whole. The attachment
prompt accepts Finder drag-and-drop quoting, spaces and Unicode names.

Entries go to the root-level `_inbox`. Every add creates a new UUID, even for a
repeated title. Organize entries later in your usual KeePass application.

The entry preview shows the database, group and destination field or attachment
name for each input. It keeps values hidden. The later database password prompt
unlocks the vault for the verified save.

Save and quit KeePassXC/KeePassium when prompted, then enter the database password
once at the hidden local prompt. After verified save, unchanged source files go
to **macOS Trash**. Changed files or failed Trash operations leave originals in
place and report that the entry was already saved. Do not repeat the add to retry
cleanup. Esc or Ctrl+C cancels before saving.

## Read a dev secret

Configure `tech` and a metadata-only access catalog using
[`examples/access.json`](examples/access.json). Kee reads `access.json` for
`tech` and `access-life.json` for `life` from its home directory. An explicit
`--catalog /path/to/access.json` is also supported.
When combined with `--scope`, the catalog must point to the selected database.

```sh
kee read --scope tech --list
kee read --scope tech --list --details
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

Select up to eight text aliases for one command. Kee validates and resolves all
of them before starting the consumer. Whole attachments are delivered one at
a time to stdin and preserve exact binary bytes. `--list --details` shows the
database, entry path or UUID, source field or attachment, and delivery channel.
Both listing modes use catalog metadata without unlocking the database.

By default the hidden password prompt is in the current local TTY.
`--terminal` opens one native Terminal window for the entire selection. Enter
the master password once. Kee holds no unlock cache and the helper exits
after delivery. Temporary launcher files contain paths only. Explicit
`--password-stdin` is intended for private-pipe automation with test fixtures.

Keep the catalog and consumer trusted. Code running in the consumer can read
its own environment and can disclose received values. See
[the read contract](business/read.md).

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
uses `~/.kee`. Set `KEE_HOME` to an absolute path for a different root. Keep
`~/.local/bin` on PATH.

`config.json` in the Kee home stores database, key file and KeePassXC paths.
Keep all passwords out of this file. Set up each scope explicitly, including
after upgrading from 0.1.0.
Use the lowercase flag value before or after the subcommand. Configure an optional `--key-file /path/to/key` and alternate native
`--cli /path/to/keepassxc-cli` with `kee config`. `kee add --database /path/to/other.kdbx`
overrides the database for one entry; supply its key file explicitly if needed.

GitHub releases contain an Apple Silicon archive and `SHA256SUMS`. Verify
the archive, extract `kee` to the installation path above, and create the same
symlink. This release is not Apple-notarized. Updating the installed binary:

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
encrypted bytes against the verified stage before moving files to Trash. Keep GUI apps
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
uploads the locally built archive and checksums to the GitHub release. The
release build remaps local compiler paths and checks the binary and packaged
documents for local home paths before packaging.
No database migration or background deployment runs during release.

See BUSINESS.md for product boundaries and TASK.md for the accepted, separate
secret-audit and project-environment follow-up.
