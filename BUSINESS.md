# Product contract

## Purpose and actor

The user needs a quick local way to capture secrets and files, then retrieve a
selected dev credential for a project or an administrative command. Personal
passwords and dev credentials should use separate databases. Capture produces a
verified encrypted entry; read delivers a selected value without printing it.

## Flow and concepts

Choose `--scope life` for personal capture or `--scope tech` for developer
credentials. Each label maps to a configured database path. An add asks for a
title and optional username, URL and entry password. The overview lists the
destination of each filled field and attachment without revealing its value.
Actions add protected named attributes, whole attachments and notes to the
same draft, then return to the overview. The owner can edit draft fields,
replace protected values and remove individual attributes or attachments.
Removing an attachment from the draft keeps its source file in place.
The capture, review and unlock screens share a database header, left margin
and section spacing. The overview gives direct keys for adding attributes
and files, and displays the full save destination.
Each add has a new UUID. Root-level `_inbox` is the capture destination and
subsequent organization belongs to the KeePass UI.
There is no filesystem bucket, watcher, automatic parser or daemon.

Choose Save entry in the overview, quit the GUI, authenticate locally, then
verify and commit the encrypted stage. Originals stay in place by default.
`--trash-originals` opts in to moving unchanged originals to Trash after
verification. Cleanup failure leaves those originals in place and the entry
remains saved.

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
| 4 capture steps | Name, username, URL and entry password lead to the overview. The owner chooses any further additions and when to save. | Terminal interaction and mixed entry read-back. |
| Apple Silicon macOS | Initial host and native Trash target; Intel builds deferred. | Host build and installed binary. |
| KDBX4 | Initial supported format; preserve native version and KDF. | Header verification before commit. |
| 2 UUIDv4 values | Independent ephemeral delta key, about 244 random bits; never the master password. | Native delta merge. |

## Code map

`src/main.rs` owns the dialogue; `input.rs` owns attachment paths and source
identity; `vault.rs` owns merge, preservation, backup, commit and Trash;
`config.rs` owns the Kee home and its database and release settings; `read.rs` owns the separate dev
catalog, selected-value delivery and native Terminal unlock IPC. `business/read.md`
defines read authentication and its security boundary. `update.rs` and `tools/`
own delivery.

The Kee home owns local settings, access catalogs, encrypted backups and the
installed binary. Kee reuses an existing Toolbelt home and supports a separate
home selected by the user. Release builds use remapped compiler paths so
packaged binaries can be shared without publishing machine-specific paths.

## Boundaries

This CLI does not classify or split captured files, scan the machine, rotate
credentials, cache master passwords or isolate an agent from same-user malware.
The caller loads ordinary project configuration; read overlays selected variables using stable catalog aliases. UUID bindings
survive moving or renaming entries within their database.
It neither migrates the existing personal vault nor creates a real dev vault.
Whole-file capture stays unchanged during the consolidation in TASK.md.
