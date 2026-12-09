# Product contract

## Purpose and actor

The user needs a quick local way to capture secrets and files, then retrieve a
selected dev credential for a project or an administrative command. Personal
passwords and dev credentials should use separate databases. Capture produces a
verified encrypted entry; read delivers a selected value without printing it.

## Flow and concepts

Choose `--scope life` for personal capture or `--scope tech` for developer
credentials. Each label maps to a configured database path. One editable draft
combines capture and review. A title can go straight to Save. Tab visits the
optional username, URL and entry password. The draft shows the destination,
KeePass field names and a summary of pending changes. Optional actions add
protected named attributes, whole attachments and notes, then return to the
draft. The owner can edit fields and remove individual attributes or attachments.
Removing an attachment from the draft keeps its source file in place.
Each add has a new UUID. Root-level `_inbox` is the capture destination and
subsequent organization belongs to the KeePass UI.
There is no filesystem bucket, watcher, automatic parser or daemon.

Save waits for a closed KeePass GUI if necessary, asks for one local unlock,
then verifies and commits the encrypted stage. Originals stay in place by default.
`--trash-originals` opts in to moving unchanged originals to Trash after
verification. Cleanup failure leaves those originals in place and the entry
remains saved. An optional `--bind` records the verified source's UUID after
save and checks the installed database version under the catalog lock. See the
[human and script workflows](business/workflows.md).

## Invariants

- No master passwords in logs, arguments, environment, configuration or Git.
- Selected dev values reach only a requested consumer's environment or stdin;
  kee does not print them. A malicious consumer can still disclose its value.
- No plaintext vault exports or staging files.
- Preserve existing records, histories, attachments, settings and pairing metadata.
- Never overwrite a record based on its title.
- Only native KeePassXC writes the full database; Rust writes the new delta only.
- Keep an encrypted backup before replacement and abort on a source-byte conflict.
- Verification precedes Trash. Never permanently delete original source files.
- Never attach the active database or key file.

## Decisions

| Value | Meaning / rationale | Verification |
| --- | --- | --- |
| `_inbox` | User-chosen root-level capture group. | Existing/new group round trips. |
| `Input`, protected | Default lookup field for existing access bindings. Use this name when adding an attribute for those consumers. | Exact value and protection read-back. |
| One draft | Review and correct the entry in place. Open a separate editor for an optional addition. Save starts one local unlock. | Terminal interaction and mixed entry read-back. |
| Apple Silicon macOS | Initial host and native Trash target; Intel builds deferred. | Host build and installed binary. |
| KDBX4 | Initial supported format; preserve native version and KDF. | Header verification before commit. |
| 2 UUIDv4 values | Independent ephemeral delta key, about 244 random bits; never the master password. | Native delta merge. |

## Code map

`src/main.rs` owns command dispatch and launches the Control Center TUI when
invoked interactively without a subcommand. `draft.rs` owns the capture UI,
`ui.rs` shares terminal interaction and layout, and `tui.rs` owns the 4-tab
operator Control Center (`kee ui`). `input.rs` owns attachment paths and source
identity; `vault.rs` owns merge, preservation, backup, commit and Trash;
`config.rs` owns the Kee home and its database and release settings; `read.rs`
owns the separate dev catalog, selected-value delivery, metadata-only vault
inspection, and native Terminal unlock IPC. `business/read.md` defines read
authentication, VPS transfer v2, and their security boundaries. `session.rs`
owns the single-profile macOS session prototype; `broker.rs` owns the unified
multi-profile local broker, `kee run`, and `kee admin`; `http_proxy.rs` owns the
credential-injecting HTTPS capability proxy (`business/http.md`); `transfer.rs`
owns encrypted systemd VPS delivery, rotation, and drift checks; `mappings.rs`
and `audit.rs` own local mapping and signal-safe history. See
[credential sessions and broker](business/session.md). `update.rs` and `tools/`
own delivery.

The Kee home owns local settings, access catalogs, encrypted backups and the
installed binary. Kee reuses an existing Toolbelt home and supports a separate
home selected by the user. Release builds use remapped compiler paths so
packaged binaries can be shared without publishing machine-specific paths.

## Boundaries

Capture preserves whole files and leaves machine inventory, rotations and
workload isolation with their owners. Each unlock reads the vault with a
fresh password. The caller loads ordinary project configuration and read
overlays selected variables using stable catalog aliases. UUID bindings
survive moving or renaming entries within their database.
It neither migrates the existing personal vault nor creates a real dev vault.
Whole-file capture stays unchanged during the consolidation in TASK.md.
