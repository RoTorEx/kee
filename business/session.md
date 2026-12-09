# Credential sessions and request history

## Install a protected session

Kee owns the session. A service uses the same local acquisition protocol
regardless of which agent or other caller requested its operation. The service
can return the operation's result to that caller.

Use the signed `kee` from the Apple Silicon release archive or `make build`.
In a trusted terminal, verify the signature of that build and of the native
recipient. Read each `CDHash` with `/usr/bin/codesign --display --verbose=4 PATH`.
The recipient needs Kee's CDHash in its own protected configuration.

Prepare these three files in a private directory. Use absolute paths to the
same `tech` database and an optional `key_file` in `config.json`.

- `config.json` selects the vault, for example
  `{"scopes":{"tech":{"database":"/path/to/dev.kdbx"}}}`.
- `access.json` binds each session alias by `entry_uuid` and names its field or
  attachment. An existing `tech` catalog can serve as the starting point.
  [Catalog example](../examples/access.json)
- `session-profiles.json` pins the recipient's CDHash and the exact group it
  may request. The key in `profiles` is the name used on the command line.

```json
{
  "version": 1,
  "profiles": {
    "report-service": {
      "cdhash": "<40 hexadecimal digits from the verified consumer build>",
      "aliases": ["report-token", "report-signing-key"]
    }
  }
}
```

From the directory with the reviewed `kee` binary and policy files, an
administrator can install them for the current desktop user. The read-only
ACL lets that user read the policy files while keeping their metadata private
from other non-admin accounts.

```sh
/usr/bin/codesign --verify --strict ./kee
kee_system='/Library/Application Support/Kee'
kee_operator=$(/usr/bin/id -un)
sudo /usr/bin/install -d -o root -g wheel -m 0755 "$kee_system/bin"
sudo /usr/bin/install -o root -g wheel -m 0755 ./kee "$kee_system/bin/kee"
for file in config.json access.json session-profiles.json; do
  sudo /usr/bin/install -o root -g wheel -m 0600 "./$file" "$kee_system/$file" || break
  sudo /bin/chmod +a "user:$kee_operator allow read,readattr,readsecurity" "$kee_system/$file" || break
done
```

Install the recipient using its own setup instructions. Both executables,
the policy files, and all their path components require root ownership, safe
modes, and ACLs that grant no writes. Compare the installed executable's
CDHash with the reviewed build before the first unlock. Stop the session and
update the peer's pin when either executable changes. The ordinary `kee update`
manages the user installation. Use the administrator installation steps for
the protected binary and policy.

## Use the session

Run the protected executable as the active desktop user in a trusted local
terminal. Kee 0.3.0 sessions use macOS 12 or later.

```sh
"/Library/Application Support/Kee/bin/kee" mappings \
  --policy-dir '/Library/Application Support/Kee' --filter report-service
"/Library/Application Support/Kee/bin/kee" session report-service
```

Use `--policy-dir PATH` on `session` to select another protected directory.
Use `--ttl-seconds` to set a shorter approval window. Kee prints the session
ID and a temporary socket path. Give the socket path to the configured
recipient so it can request the profile's aliases in their configured order.
The first request returns `pending`. Repeated requests create audit entries
and show as one pending requester per reported session label.

Type `unlock` to review the requested aliases, their source metadata, the
verified recipient's profile and CDHash, and each reported requester session
with the recipient's kernel PID and UID. Entering the database password
approves the recipient and group until expiry or lock. The session label
comes from the service. Permission follows the verified recipient, so
subsequent callers of that service can use its approved operations until lock.

Native consumers can use `kee::session::acquire` for the verified local
exchange and `require_protected_file` to validate their protected executable
and policy paths. The debug example can seed an alternative profile and alias
group with `seed --profile NAME --alias NAME`. It reads the synthetic vault
password and the selected values from private stdin.

Both ends validate running code using the peer's Darwin audit token. Session
executables require Hardened Runtime and an empty entitlement set. An ad hoc
CDHash identifies one exact build. The installation administrator controls the
executable and policy. The operator uses the known installed path. The recipient
still needs protected code, configuration, and dependencies. Approval still
depends on the operator's trusted input path.

The unlock closes the database after extracting the selected values. The
session stores them in a fixed-size, memory-locked buffer and clears it on
expiry or lock. The reader and recipient also handle temporary plaintext in
their own memory. Core dumps are disabled for the broker and synthetic
consumer. Verify the complete unlock and consumer path with a test vault
before approving any real credential group.

## Session lifetime

| Value | Meaning | Verification |
|---|---|---|
| 7,200 seconds by default, up to 14,400 | Work session duration counted from unlock on a monotonic clock that includes sleep | Synthetic short-expiry session |
| 500 milliseconds | Maximum age of the desktop state sample. The broker revokes an existing grant after a stale sample even if the desktop is active when sampling resumes. | Observer stall test |
| One profile and one to eight text aliases, or one attachment | One approved recipient and bounded selection per foreground process | Approved group and refused alias tests |
| 16 pending requester labels | Bound the review list while the session is locked | Repeated labels share a review row and retain their individual audit entries |

`status` displays the live window or a pending count. `lock` clears the group
and queue. The next request waits for explicit local unlock. `quit`, EOF and
process termination end the session. A newly started process starts locked.
Logout ends a session when its controlling terminal closes.

A local graphical security session and recent active desktop state are
required to approve a request and send values. AppKit observes protected-data
availability, system and display sleep and wake, and user session switches.
Kee revokes the grant when an observed desktop transition changes its
generation. The same check applies before and after password entry. Returning
to the desktop requires a new unlock. Screen-lock coverage follows the
protected-data and workspace signals that macOS actually delivers.
A credential already delivered has the lifetime its provider and consumer give it.
[Verification limits](../docs/research/credential-sessions.md#follow-up-hardening)

The macOS fixture uses its own encrypted KDBX and two synthetic credentials.
A separate signed process confirms the received values and returns a status.
The checks cover the terminal prompt, multiple callers, denied peers and
aliases, lock, expiry, process restart, and auditing before delivery.

## Metadata views

`kee mappings` reads the `tech` catalog by default. It shows each alias,
destination environment variable or stdin, and registered session profiles
using the default catalog. Use `--filter` for a case-insensitive alias,
destination or profile search. `--scope life` and `--catalog PATH` select
other catalogs. Use `--policy-dir PATH` to see the aliases and recipients from
a protected session policy. In a one-shot read the caller supplies the executable.

`--details` adds entry locators and exact field or attachment names.
`--json` emits the selected columns for scripting. These views read catalog
metadata without opening a vault.

Aliases and destination names can reveal internal services and how they
authenticate. Detailed mapping can expose entry structure and filenames.
Treat these views as private operational metadata. Review their contents
before sharing them outside the local workflow.

## Unified multi-profile broker, `kee run`, and `kee admin`

`kee broker` extends the single-profile foreground session into a unified local
broker on a fixed Unix socket (`run/broker.sock`) that serves multiple
`session-profiles.json` service profiles and `http-profiles.json` capability
profiles with independent `mlock`-backed leases.

- **Lock Screen and Touch ID**: macOS `com.apple.screenIsLocked` /
  `com.apple.screenIsUnlocked` distributed notifications and
  `CGSessionCopyCurrentDictionary` (`CGSSessionScreenIsLocked`) revoke active
  leases on screen lock in addition to sleep/wake and console switch signals.
  `per_request` HTTP profiles invoke `LocalAuthentication` (Touch ID / Apple
  Watch companion) before each call.
- **Local services (`kee run`)**: `kee run --profile NAME -- [ARGS...]` acquires
  a profile's approved text and attachment credentials from the running broker
  (or unlocks one-shot with `--oneshot`), verifies the configured binary's
  SHA-256 digest before launch, injects env bindings, and delivers attachment
  bytes via inherited `/dev/fd/<N>` pipes (`KEE_FILE_<ALIAS>`) without writing
  plaintext files.
- **Administration (`kee admin`)**:
  - `kee admin status` reports protected installation state, Touch ID
    availability, current binary CDHash, and running broker status.
  - `kee admin approve PROFILE --binary PATH --alias ALIAS...` records the
    binary's SHA-256 and CDHash into `session-profiles.json`.
  - `kee admin install` prints the audited `sudo` installation script for
    `/Library/Application Support/Kee`.
  - `kee admin launchd [--user-mode]` prints a `LaunchAgent` plist.
- **Interactive Control Center (`kee` / `kee ui`)**: embeds or attaches to the
  broker so the operator can review pending requests, approve or lock leases,
  browse policies, manually match vault entries by UUID, and filter `audit.jsonl`.
  See [HTTP capability proxy and TUI](http.md).

## Request history

`kee audit [--tail N] [--workflow NAME] [--outcome NAME]` prints the local
`audit.jsonl` as JSON lines with optional filtering. Kee installs a `SIGTERM`
handler so terminated waits record an `interrupted` outcome rather than leaving
hanging `requested` entries. Kee retains it in
the selected Kee home without automatic expiry or rotation. Each record
has a UTC timestamp, request ID, workflow, scope, aliases, recipient,
caller metadata, and outcome. Session records include the Kee session ID
and the verified CDHash where available. Denied peer records contain the
kernel peer identity when available. Kee counts unmatched names without
recording the supplied text.

One-shot `read` and `transfer` record a request and its authorization or abort.
The executable name for `read` comes from the requested command. Session
requests record pending, authorized, and denied decisions. Authorization
records are appended before handing off credential bytes. Their receipt
describes the decision at Kee, while the consumer owns the operation result.
Metadata-only lookups use the catalog.

The file is owned by the current user with mode `0600`. Readers and writers
serialize through a file lock. The history includes labels, times and
recipients. Credential values, passwords and full command arguments stay
outside it. Any process operating with this user's file permissions can
read or alter the history. Treat it as sensitive local history, and use only
session-label metadata in `KEE_REQUESTER`.
