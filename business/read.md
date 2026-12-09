# Selected dev credential delivery

## Purpose and identity

`kee read --scope tech NAME [NAME ...] -- COMMAND ...` delivers selected dev
credentials to one consumer. A metadata-only catalog maps each alias to one
exact KDBX entry locator, a description, and either a field/environment name or
a whole attachment for stdin. Give projects stable environment variable names.
Use `--identify` with a unique existing path to print its UUID and then replace
`entry` with `entry_uuid` in the catalog. UUIDs survive title and folder changes
in the same database. A replacement entry with a new UUID requires rebinding.

To bind a known source, supply `--entry-uuid` and either `--env` with the exact
field or `--attachment-name` with the exact filename. Kee unlocks once and
validates the selected value before recording the mapping. `--attachment`
with a UUID can use the sole attachment. With several attachments Kee asks
which one to use. Without a UUID, `match` opens a filterable list of entry and
source pairs. `--query` seeds the filter. Paths, UUIDs, names and the delivery
channel are visible in the picker. Binding preserves KDBX and existing aliases.

`kee add --bind` uses the just-verified entry and creates the mapping without
another unlock. For both binding paths Kee checks the source version while it
holds the catalog lock before saving the mapping.

The default catalog is `~/.toolbelt/kee/access.json` for `tech` and
`~/.toolbelt/kee/access-life.json` for `life`. The selected scope supplies the
database, key file and CLI. The catalog must point to that database.
Standalone `--catalog` uses the database, key file and CLI declared in the
catalog. `--list` shows aliases and descriptions without opening a database.
`--list --details` also shows the database, entry locator, exact field or
attachment name, and the environment variable or stdin destination.
`--list --json` emits the versioned metadata catalog.
No real catalog is installed automatically. See `examples/access.json`.

Only names and descriptions belong in AGENTS/config maps. Secret values remain
in KDBX, with runtime plaintext limited to readers, pipes and the consumer.
There is no plaintext value cache or database export on disk. A catalog is a
selection map, not a per-entry access-control policy.

## Encrypted VPS transfer

```sh
kee transfer --scope tech --source iragnes-release-digest --target alex@vps.example \
  --credential github-token --file iragnes-github-token.cred
kee transfer --scope tech --source iragnes-release-digest --target alex@vps.example \
  --credential github-token --rotate --reload-unit iragnes.service
kee transfer --scope tech --target-group prod-vps --verify
kee transfer --docker-template prod-vps
```

Single-credential mode takes `--source`, `--target`, and `--credential`; batch
mode uses declarative groups in `vps-targets.json` via `--target-group` (list
with `--list-targets [--json]`). Kee writes selected values directly to SSH
stdin on hosts whose SSH host keys are already pinned, encrypts and verifies
them with `systemd-creds`, and installs them under `/etc/credstore.encrypted`.
By default an existing destination is never overwritten; `--rotate` atomically
replaces it while preserving a `0600` `.cred.prev` rollback copy, and
`--reload-unit` reloads or restarts a validated systemd unit afterward.
`--verify` runs a zero-exposure salted SHA-256 comparison (`MATCH`, `DRIFT`, or
`MISSING`) without returning plaintext over SSH. `--docker-template` emits a
`systemd` `LoadCredentialEncrypted=` plus Docker Compose `tmpfs` `/run/secrets`
snippet. Add `--terminal` when the caller has no controlling TTY.

## Authentication and consumer behavior

- Default unlock uses the hidden prompt in the local controlling terminal. Without a TTY,
  fail and suggest `--terminal`. There is no echoing fallback.
- `--terminal` opens the same installed kee as a helper in native Terminal. It
  displays the database, aliases, locators, delivery channel and consumer
  command (executable, script/arguments, and full path) before the hidden
  password prompt. Both `read --terminal` and `match --terminal` return
  structured error codes (`timeout`, `cancelled`, `wrong_password`, `aborted`,
  `interrupted`, `lookup_failed`, `vault_busy`, `policy_denied`) on failure.
  The helper receives path-only metadata and returns only the selected values
  over a private Unix socket, never the master. Unique request identifiers let
  tests select the correct window without touching unrelated tabs.
- `kee match` accepts `--replace` to update an existing alias and `--terminal`
  when called without a TTY. `kee unbind ALIAS` removes a catalog entry without
  touching the underlying KDBX vault.
- Interactive credential reads retry an incorrect database password in the same
  terminal. A separate Terminal request shares its original wait budget across
  attempts. Lookup failures after a valid unlock stop delivery with the cause.
- Explicit `--password-stdin` accepts one line from a private pipe and rejects a
  TTY before reading. For `match`, it requires a UUID and either the exact field
  or filename. For `read`, one or more catalog aliases supply the selection.
  The caller owns the unlock factors and must keep them out of arguments,
  environment, plaintext files and tool calls.
- UUID and batch reads open KDBX once with the existing Rust KeePass reader
  and close it before starting the consumer. The selected field is literal and
  case-sensitive. The reader does not expand KeePass field references. Missing,
  ambiguous or recycled entries stop delivery. The legacy single-path command
  retains native KeePassXC behavior. Use UUID for titles containing slashes.
- Core dumps are disabled for read and helper processes. The CLI zeroizes its
  plaintext transport buffers. The trusted reader handles unlock factors and
  database contents in memory.
- A whole attachment is delivered byte for byte. The legacy path uses a private
  FIFO because native KeePassXC attachment-export stdout can alter non-UTF-8
  bytes. The UUID path reads the attachment directly in memory.
- Ciphertext source digests before and after reading must match. This detects
  ordinary concurrent saves, not an atomic transaction against an adversary.
- Environment bindings exec the command, preserving ordinary inherited config
  and overriding only the selected variables. No consumer starts if any selected
  value fails validation. The master sentinel is removed.
  Other caller variables remain inherited; this is not an environment sanitizer.
- Attachment bindings write the exact bytes into the consumer's stdin and close
  it. Exit codes are propagated; broken pipes fail. No default stdout/reveal mode
  exists. The consumer may intentionally print its received value.

## Numbers and lifetime

| Value | Meaning / source | Consequence and verification |
|---|---|---|
| 1–8 aliases per read | Text values in one consumer environment | Distinct aliases and destination variables, one attachment by itself |
| 300 seconds default, 1–900 configurable | Native prompt wait budget, not credential TTL | Expired/failed unlock starts no consumer; timeout is bounded |
| 65536 bytes | Selected value ceiling; ample for a token/private key | Reject empty or oversized value; binary tests |
| 131072 bytes | Combined selected values | Fail before spawning the consumer |
| 1048576 bytes | IPC frame allocation ceiling, accounting for JSON byte arrays | Oversized frame rejected before allocation |

The one-shot helper exits after delivery. A running consumer retains its
issued token across Terminal closure and prompt expiry. The [foreground
session prototype](session.md) has its own lifetime and recipient check.

## Local lookup benchmark

Apple Silicon Mac, release build, warm filesystem cache and a 1.8 KiB synthetic
KDBX4 vault generated by PyKeePass. It uses Argon2d with 64 MiB, 14 iterations
and two lanes. Each case has 15 timed repetitions after one warm-up. Timing
includes process launch, the unlock over private stdin and execution of
`/usr/bin/true`. It excludes human entry, native Terminal startup and API work.

| Selection | Median | Range |
|---|---:|---:|
| One legacy path | 535 ms | 513–716 ms |
| One UUID | 305 ms | 285–370 ms |
| Two separate legacy path calls | 1060 ms | 1022–1256 ms |
| Two UUIDs in one call | 303 ms | 291–395 ms |

The batch took about 29% of the time of two separate legacy calls. Peak summed
process-tree RSS, sampled in three additional runs, was 71 MiB for the two-UUID
batch and 90–91 MiB for a single legacy path. Larger KDBX files and different
KDF settings change these measurements. In particular, the reader still pays
the database's KDF cost once per launch.

## Trust and threat boundary

Password entry occurs in trusted software, not outside all software. The helper
and trusted reader necessarily handle the master in memory. Code and binaries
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
