# Selected dev credential delivery

## Purpose and identity

`kee read --scope tech NAME -- COMMAND ...` reads a configured dev credential and gives it to
one consumer. A metadata-only catalog maps an alias to an exact KDBX entry path,
description and protected field/environment name, or a whole attachment for
stdin delivery. Paths must be unique; neither partial search nor first-match
selection is allowed. Moving/renaming a record requires updating its mapping.

The default catalog is `~/.toolbelt/kee/access.json` for `tech` and
`~/.toolbelt/kee/access-life.json` for `life`. The selected scope supplies the
database, key file and CLI. The catalog must point to that database.
Standalone `--catalog` uses the database, key file and CLI declared in the
catalog. `--list` shows aliases and descriptions without opening a database.
No real catalog is installed automatically. See `examples/access.json`.

Only names and descriptions belong in AGENTS/config maps. Secret values remain
in KDBX, with runtime plaintext limited to readers, pipes and the consumer.
There is no plaintext value cache or database export on disk. A catalog is a
selection map, not a per-entry access-control policy.

## Authentication and consumer behavior

- Default: a hidden prompt in the local controlling terminal. Without a TTY,
  fail and suggest `--terminal`. There is no echoing fallback.
- `--terminal`: open the same installed kee as a helper in native Terminal. It
  displays the database, alias, entry and purpose before hidden password input.
  The helper receives path-only metadata and returns only the selected value
  over a private Unix socket, never the master. Unique request identifiers let
  tests select the correct window without touching unrelated tabs.
- Explicit `--password-stdin`: private-pipe automation. Do not put actual masters
  in shell arguments, environment, plaintext files or agent tool calls. Tests
  use only publicly documented synthetic passwords.
- The master goes to native KeePassXC over stdin. Captured native errors are
  replaced by value-free messages. Core dumps are disabled for read/helper.
  Secret transport/output buffers use zeroization, without claiming complete
  secure memory erasure or protection from swap/debuggers/privileged malware.
- Native CLI checks entry uniqueness and reads text fields. Whole binary
  attachments use native file-export into a private FIFO: KeePassXC 2.8.0
  attachment-export stdout changes non-UTF-8 bytes. The FIFO carries bytes only
  in kernel memory, not a regular plaintext file. Binary regression tests include
  NUL, 0xff, absent attachments and oversize rejection without writer deadlock.
- Ciphertext source digests before and after reading must match. This detects
  ordinary concurrent saves, not an atomic transaction against an adversary.
- Environment bindings exec the command, preserving ordinary inherited config
  and overriding only the selected variable. The master sentinel is removed.
  Other caller variables remain inherited; this is not an environment sanitizer.
- Attachment bindings write the exact bytes into the consumer's stdin and close
  it. Exit codes are propagated; broken pipes fail. No default stdout/reveal mode
  exists. The consumer may intentionally print its received value.

## Numbers and lifetime

| Value | Meaning / source | Consequence and verification |
|---|---|---|
| 1 alias/value per read | User's minimal project/administrative scenario | No bulk plaintext export; selected-env/stdin integration tests |
| 300 seconds default, 1–900 configurable | Native prompt wait budget, not credential TTL | Expired/failed unlock starts no consumer; timeout is bounded |
| 65536 bytes | Selected value ceiling; ample for a token/private key | Reject empty or oversized value; binary tests |
| 1048576 bytes | IPC frame allocation ceiling, accounting for JSON byte arrays | Oversized frame rejected before allocation |

No master cache, background unlock service or persistent mounted vault is used.
The helper exits after delivery. A running consumer retains its token; closing
Terminal or expiry of the prompt budget does not revoke an issued token.

## Trust and threat boundary

Password entry occurs in trusted software, not outside all software. The helper
and native CLI necessarily handle the master in memory. Code and binaries
writable by the agent/user can be replaced. Absolute native paths and a private
socket do not prevent malicious same-UID access; no OS sandbox, ACL boundary,
signed-helper verification or per-entry authorization is established here.

Excluding secrets from normal model-visible output is demonstrated. Preventing
arbitrary agent-controlled code from reading its delivered token is explicitly
disproved by the POC. Access to the master allows reading the entire dev vault.
A copied locked database still requires its unlock factors, but offline guessing
and capture during a future unlock remain relevant. Do not promise that a
compromised computer cannot steal credentials.

Read never migrates real credentials, rewrites SSH keys, changes the user's
ssh-agent or configures a provider. A future split of personal/dev databases must
follow the migration checks independently. Metadata synchronization and automatic
SSOT rollout into already-running consumers remain future work.

## SSH use

The sandbox demonstrates two patterns: encrypted key file + passphrase from KDBX
through a private askpass pipe, or private key attachment + `ssh-add -t LIFE -`.
An isolated ssh-agent receives a time-limited identity. OpenSSH `ssh-add -T`
proves signing denied before, available during and denied after expiry.

This proves local signing availability, not a live VPS login. Existing SSH
connections, ControlMaster sessions, other keys, passwords and other auth methods
can still grant access. Key expiry does not close existing connections. Anyone
with appropriate access to an unlocked agent socket may request signatures while
the grant is active. Avoid agent forwarding unless independently justified.
