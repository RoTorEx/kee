# Credential sessions and request history

## Session prototype

Kee owns the session. A service uses the same local acquisition protocol
regardless of which agent or other caller requested its operation. The service
can return the operation's result to that caller.

The session serves one profile from `session-profiles.json` in a protected
policy directory. The default is `/Library/Application Support/Kee`. This
directory also provides `config.json` for the `tech` vault and `access.json`
for its catalog. Use `--policy-dir PATH` for a different protected directory.
A profile names a recipient, pins the CDHash of its native executable, and
lists the exact aliases it can request from that catalog. Bind each session
alias by entry UUID so the in-process reader can extract it. The profile name
is the key in the `profiles` object.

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

Start `kee session report-service` using the executable from the protected
installation in a trusted local terminal. Kee checks the executable, the
three policy files, and their path components for root ownership, safe modes,
and writable ACL grants. The active console user runs the broker. Kee prints
the session ID and a temporary socket path. The recipient checks the broker's
pinned CDHash and requests the profile's aliases in their configured order.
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
consumer. Verify protection of the complete unlock and consumer path before
using this prototype with real credentials.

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

## Request history

`kee audit` prints the local `audit.jsonl` as JSON lines. Kee retains it in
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
