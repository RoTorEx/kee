# Research on Kee credential sessions

Research and verification on 8 December 2026. The prototype was committed
locally as `2c5288e`. [Session commands and behavior](../../business/session.md)

## What the session needs to solve

An operator should be able to review which sessions requested access, which
service will receive it, and which secret aliases it covers. One password
entry should authorize repeated use of that group for a fixed period. A
locked Kee instance should leave requests pending until the operator chooses
to review them.

Kee owns the credential session. Cockpit can use the same interface as other
consumers later. The first experiment uses a standalone service with its own
synthetic vault entries. [VPM-130](https://linear.app/posaas-labs/issue/VPM-130/add-a-time-limited-in-memory-kee-session-on-macos)

## Prior art and design implications

| Pattern | What the source shows | Implication for Kee | Source |
|---|---|---|---|
| Authorization cached by a desktop password manager | 1Password CLI authorizes an account for a terminal session. Its 10-minute inactivity timeout has a 12-hour hard cap. Locking the app revokes prior authorizations for new invocations. | Make approval explicit, give it a clear scope, and keep a hard deadline. | [1Password CLI security](https://www.1password.dev/cli/app-integration-security) |
| Local agent with bounded cache entries | GnuPG separates the idle lifetime of a cache entry from its maximum lifetime. | A fixed deadline is sufficient for the prototype. Repeated work can reuse the grant without extending it. | [GnuPG Agent Options](https://www.gnupg.org/documentation/manuals/gnupg/Agent-Options.html) |
| Unlock token held by the caller | Bitwarden CLI issues a session key that can decrypt vault data for later CLI calls. | Possession of that session key conveys vault authority. Kee's selected-value grant can stay inside the local broker and reach a specific recipient. | [Bitwarden CLI unlock](https://bitwarden.com/help/cli/#unlock) |
| Desktop reauthentication | KeePassXC Quick Unlock supports Touch ID and Apple Watch on macOS. | Local reauthentication can reduce typing when an operator is present. A session supports repeated service calls inside a previously approved window. | [KeePassXC User Guide](https://keepassxc.org/docs/KeePassXC_UserGuide) |
| Service with its own identity | Vault checks a client's identity and applies its policy when granting access. | A running Kee consumer can ask for its approved group. Bind approval to the verified process identity and the exact aliases. | [How Vault works](https://developer.hashicorp.com/vault/docs/about-vault/how-vault-works) |
| Credential delivery to a configured child | Vault Agent can inject selected credentials into an executable configured in advance. | Kee can reuse this pattern for existing scripts. The recipe and its input handling belong to the trusted side. | [Vault Agent process supervisor](https://developer.hashicorp.com/vault/docs/agent-and-proxy/agent/process-supervisor) |
| Operation performed where the secret lives | 1Password SSH Agent authorizes a client to use a private key and performs the signing operation. | An agent can invoke a service operation and receive its result. The trusted service handles the credential. | [1Password SSH Agent security](https://www.1password.dev/ssh/agent/security) |

Kee already supports a batch of aliases in one one-shot read. That works
when the operator already knows every value a single command will need.
Independent calls at different times need a session. The one-shot command
accepts a receiver from the caller, so authorization for session reuse needs
to bind the recipient itself. [One-shot read contract](../../business/read.md)

## Prototype design

1. A local operator starts Kee with a registered recipient profile and an
   exact alias group. A signed service requests that group over a Unix socket.
2. Kee checks the running service's CDHash using the Darwin peer audit token
   and Security.framework. The service checks Kee's CDHash before requesting
   credentials. Both executables use Hardened Runtime and an empty
   entitlement set. An ad hoc CDHash identifies a particular build.
3. Before the hidden password prompt, the console shows the Kee session ID,
   reported requester labels, recipient profile and CDHash, recipient PID and
   UID, and exact aliases. The signature authenticates the recipient.
   The service supplies the requester label for operator review. Authorization
   applies to that recipient and group, so subsequent callers of the service
   can invoke its approved operations until lock.
4. Kee closes the vault after extraction and stores only selected values in
   a fixed-size, memory-locked buffer. The default lifetime is 2 hours and
   the cap is 4 hours. Manual lock and expiry clear the buffer. A fresh
   process starts locked.

The service owns the operation and its return data. The prototype authenticates
the socket peer through Security.framework using the kernel audit token,
which identifies the running guest. Apple also documents code requirements
for an XPC service when packaged service discovery is needed.
[Darwin signing implementation](https://github.com/RoTorEx/kee/blob/main/src/session/signing.rs) ·
[Apple guest code validation](https://developer.apple.com/documentation/security/seccodecopyguestwithattributes%28_%3A_%3A_%3A_%3A%29) ·
[Apple code-signing requirements](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements)

## Mapping and audit exposure

`kee mappings` reads catalog metadata without unlocking the vault. Its
compact view shows alias, output variable or stdin, and registered session
profiles. Those names can disclose which services have access. `--details`
adds entry locators and exact field or attachment names, which can disclose
vault structure. Use the compact view locally and review the specific rows
before sharing them externally. [Mapping and audit contract](../../business/session.md#metadata-views)

The JSON Lines audit is kept without automatic deletion. It records
request time, known aliases, requester information, recipient and Kee's
decision. Unmatched alias inputs are counted without recording their text.
A recorded authorization describes Kee's decision, while the service owns
the downstream result. Mode `0600` keeps the file private to its OS user.
Processes running as that user can read or edit the history. Treat it as
sensitive operational metadata. [Request history contract](../../business/session.md#request-history)

## Verification

The live trial used Apple Silicon macOS 27.0.1 and freshly generated synthetic
KDBX data. A signed test service validated both received values internally
and exposed its operation status to callers. Two Codex subagents made
independent calls. The operator supplied the synthetic password once in the
test terminal.

| Check | Observed result |
|---|---|
| Before unlock | Both subagents received `pending`. The unlock review showed their two reported labels, the verified recipient, and both requested aliases. |
| After one hidden password entry | The first subagent made two independent calls and the second made one. All three returned only `ok`. |
| After manual lock | A repeat call from the first subagent returned `pending`. The audit recorded both requesters, three authorizations, and the lock. |
| Automatic expiry and restart | The automated check recorded expiry during a three-second idle window. Requests after expiry and in a new process returned `pending`. |
| Recipient and alias denials | A different process under the same macOS user and a request for an unapproved alias were each refused. |
| Audit and metadata | Tests checked private file mode, refusal when the audit could not be written securely, and absence of the synthetic password and credential values in the transcript and generated files. The legacy one-shot audit also excludes unmatched input text. |

The committed prototype passed `make check` with 27 Rust tests and 9 Python
tests plus formatting, lint and whitespace checks. The test service and
temporary vault were removed after the trials.
[Automated macOS checks](https://github.com/RoTorEx/kee/blob/main/tests/test_session.py) ·
[Synthetic service](https://github.com/RoTorEx/kee/blob/main/examples/session_fixture.rs)

## Limits of the initial prototype

- The verified boundary is the tested IPC path. A deployment needs a trusted
  installation, a recipient identity that survives legitimate updates, and
  protection for the operator's prompt and the recipient's dependencies.
  The reported label remains advisory unless the caller adds an authenticated
  session identity.
- The timer includes time spent asleep. In the initial experiment, screen
  lock left the session's TTL running.
  Apple's guidance discusses GUI-session protected-data availability as a
  possible signal with its own semantics. [Apple Developer Technical Support](https://developer.apple.com/forums/thread/850327)
- Page locking covers the cache buffer. Unlock and recipient code also handle
  temporary plaintext, so whole-flow inspection of live memory and crash
  diagnostics remains open. Credentials already handed to a recipient have
  their own lifetime under the provider and consumer.

## Follow-up hardening

The regular session command now validates a root-owned executable and
policy hierarchy. It rejects symlinks, group or other write bits, and ACLs
that grant mutation. The protected policy binds each alias by UUID and
keeps vault selection separate from the user's writable Kee home. The
operator still needs to launch the known installed binary from a trusted
terminal.

The AppKit monitor uses the local graphical security session and current
console UID. It tracks protected-data availability, sleep and wake, and
user-session changes. The broker revokes a grant when the state changes or
observations go stale. A transition during password entry invalidates that
approval. Protected-data state describes the keybag, so the exact response
to physical screen lock still needs verification on the deployment Mac.
[Apple security session attributes](https://developer.apple.com/documentation/security/sessionattributebits) ·
[AppKit protected-data notification](https://developer.apple.com/documentation/appkit/nsapplicationprotecteddatawillbecomeunavailablenotification) ·
[AppKit sleep notification](https://developer.apple.com/documentation/appkit/nsworkspace/willsleepnotification)

- The normal session command refused a user-owned build before displaying the
  password prompt. Tests also checked a system-owned executable, a symlink,
  and a file with a write grant in its ACL.
- Synthetic desktop events exercised loss of availability, return to the
  desktop, a transition while password entry was in progress, and a delayed
  sample. Each invalidated prior approval.
- On the live Apple Silicon GUI session, the native AppKit monitor supported
  a synthetic Gmail unread-headers read. The existing Cockpit read handler
  ran against a fake HTTP transport gated by the signed Kee fixture. It waited
  while locked, returned one test header through two GET calls after unlock,
  and waited again after manual lock. Suspending only the fixture process
  for 800 milliseconds also revoked its prior authorization on resume.

The hardened Kee checkout passed `make check` with 30 Rust and 11 Python
tests. Cockpit's existing suite passed 34 tests.

The live trial used the debug fixture and the active desktop. A run through
an installed root-owned broker, physical screen lock and sleep/wake, and
protection of a deployed consumer remain open. Cockpit has a separate native
recipient for Gmail metadata through this protocol. Its mock-provider test
passed, and the production reader refused to run from a user-owned build
directory. A live read needs the protected installation and the limited Gmail
consent. [Current session contract](../../business/session.md)
