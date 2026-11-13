# Product contract

## Purpose and actor

Alex needs a quick local way to capture secrets and files in his existing
KeePass vault, then organize them later. A useful result is a verified encrypted
entry after a short dialogue, without manual attachment and Advanced-field editing.

## Flow and concepts

An add asks for a title, optional username and one input. Text becomes protected
`Input`. Paths always mean whole attachments, including `.env` and JSON. Several
dragged files belong to one entry. Each add has a new UUID. Root-level `_inbox`
is the capture destination; subsequent organization belongs to the KeePass UI.
There is no filesystem bucket, watcher, automatic parser or daemon.

Collect draft, save and quit the GUI, authenticate locally, verify and commit
the encrypted stage, then move unchanged originals to Trash. Save failures keep
originals. Cleanup failure is reported as a successful save with originals retained.

## Invariants

- No secrets in logs, reports, arguments, environment configuration or Git.
- No plaintext vault exports or staging files.
- Preserve existing records, histories, attachments, settings and pairing metadata.
- Never overwrite a record based on its title.
- Only native KeePassXC writes the full database; Rust writes the new delta only.
- Keep an encrypted backup before replacement and abort on a source-byte conflict.
- Verification precedes Trash. Never permanently delete original source files.
- Never attach and trash the active database or key file.

## Decisions

| Value | Meaning / rationale | Verification |
| --- | --- | --- |
| `_inbox` | User-chosen root-level capture group. | Existing/new group round trips. |
| `Input`, protected | User-chosen default Advanced field. | Exact value and protection read-back. |
| 3 capture steps | Name, optional username, input; authentication is separate. | Terminal interaction checks. |
| Apple Silicon macOS | Initial host and native Trash target; Intel builds deferred. | Host build and installed binary. |
| KDBX4 | Initial supported format; preserve native version and KDF. | Header verification before commit. |
| 2 UUIDv4 values | Independent ephemeral delta key, about 244 random bits; never the master password. | Native delta merge. |

## Code map

`src/main.rs` owns the dialogue; `input.rs` owns path/text distinction and source
identity; `vault.rs` owns merge, preservation, backup, commit and Trash;
`config.rs` owns path-only settings; `update.rs` and `tools/` own delivery.

## Boundaries

This capture CLI does not classify or split files, scan the machine, rotate
credentials, cache master passwords, supply project environments, or isolate an
agent from all secrets. Whole-file capture stays unchanged during the separate
secret consolidation described in TASK.md.
