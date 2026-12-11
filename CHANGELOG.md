# Changelog

## [Unreleased]

## [0.7.0] - 2026-12-11


- Add a native macOS AppKit **Map Credentials** GUI window as the default for `kee match` (zero flags needed: bare `kee match` opens the window on `tech`, or `kee match <alias>` pre-fills fields): unlock vault metadata once (0 secret values), live-search entries/folders/fields, pick any text field or attachment from a dropdown, edit alias/ENV/description, and bind multiple aliases in one session (`⌘↩`). Pass `--tui` or `--password-stdin` for CLI/TUI workflows.
- Add a native macOS AppKit floating **Unlock Vault** password dialog replacing `Terminal.app` popups for `--terminal` (`kee read --terminal`, `kee http --terminal`, `kee transfer --terminal`) and as the default interactive prompt for `kee broker unlock` (including `svc unlock`): clearly shows the target vault, caller action, and requested aliases with inline wrong-password retry and zero Terminal window clutter. Pass `--tui` or `KEE_FORCE_TERMINAL_WINDOW=1` to fall back to Terminal.

## [0.6.0] - 2026-12-11


- Add a fast, lightweight native macOS AppKit GUI window as the default for `kee add` (no extra dependencies, single binary): segmented vault tabs (`1 · life`, `2 · tech`, switchable anytime by click or `⌘1`/`⌘2`, pre-selected by `kee add 1` / `kee add life` / `kee add --scope tech`), native Name/Username/URL/Password (with Show/Hide + 24-char generator)/multi-line Notes, Finder picker & drag-and-drop file attachments, custom protected attributes, full `⌘C`/`⌘V`/`⌘A`/`⌘Z` Edit menu, and async inline-validated saving (retains typed fields if master password is wrong or KeePassXC is open). Pass `--tui` for the terminal form.

## [0.5.4] - 2026-12-11


- Redesign `kee add` entry form with clean visual sections (`FIELDS`, `EXTRAS`, highlighted action buttons `[ Save entry ]` / `[ + Files ]` / `[ + Attribute ]`), visible non-secret values (keeping `Password` masked with `•`), full `↑`/`↓` + `←`/`→` keyboard navigation across fields and buttons, `Enter` stepping field-by-field to `[ Save entry ]`, and `Ctrl+S` quick-save.

## [0.5.3] - 2026-12-11


- Support instant first-letter selection (e.g. `l` for `life`, `t` for `tech`) inside the interactive `kee add` database picker in addition to `1-9` and arrow keys.
- Add the standard KeePass `Notes` field directly as the 5th inline `Tab` step in the `kee add` entry draft (`Name` → `Username` → `URL` → `Password` → `Notes`), while keeping `N · Notes` for hidden multi-line editing.

## [0.5.2] - 2026-12-11


- Add Hop-style database selection to `kee add`: `kee add 1` / `kee add 2` / `kee add life` / `kee add l` jump straight into the target vault, and plain `kee add` opens an instant 1-keystroke numbered picker (`1-9` or `↑↓` + `Enter`).
- Support an extensible list of named vaults in `config.json` via `kee config --vault <name> --database <path>` and `kee config --list` (default ordering: `1 life`, `2 tech`, then any additional vaults alphabetically; broker and agents stay strictly isolated to `tech`).

## [0.5.1] - 2026-12-10


- Keep `kee` strictly focused on KeePass vaults, the local RAM broker, and generic HTTP/service delivery: remove the `kee oauth` subcommand, `oauth2_bearer` injection, and app-specific templates (`linear`, `todoist`, `notion`, `google`) so per-machine OAuth lives outside `TECH.kdbx`.
- Add declarative `broker` settings in `config.json` (`ttl_seconds` up to 12h / `43200`, `revoke_on_screen_lock`, `touch_id_for_per_request`) with `kee broker config` CLI and live hot-reload (no broker restart or LaunchAgent XML edits needed).
- Add metadata-only `kee read --scope tech --browse --json` so external TUI setup wizards can search vault entries, UUIDs, and field names without exposing secret values.

## [0.5.0] - 2026-12-10


- Add declarative HTTP profile groups (`groups` in `http-profiles.json`, `kee http group-set`, `kee http group-list`, and `GRP` rows in `kee ui`) so unlocking a bundle like `group:daily` decrypts `TECH.kdbx` once and issues per-profile `mlock` leases for all member profiles together.
- Add `kee broker unlock <group|http|service>:<name>` and remote approve/deny over the owner-only broker socket so background LaunchAgent (`--headless`) brokers can be unlocked from the CLI or an attached `kee ui` without restarting.
- Enable macOS desktop sleep/screen-lock monitoring in `--headless` LaunchAgent mode whenever an Aqua GUI session is present so RAM leases and cached OAuth2 access tokens are wiped automatically on Mac lock/sleep.
- Add native OAuth2 refresh-token support (`target: "oauth2_bearer"`) inside `kee http` with RAM-cached access tokens (wiped on lock/expiry), scrubbing of `client_secret`, `refresh_token`, and `access_token`, `static_headers` defaults, and `kee oauth google` loopback PKCE setup saving refresh tokens directly into `TECH.kdbx`.
- Add built-in `kee http init-template` providers for `todoist`, `notion`, `google`, and `google-readonly`, plus `--body -` (stdin), `--body-file PATH`, and `--out PATH` binary download support on `kee http call`.
- Document the simplified `kee v0.5.0` architecture (`docs/architecture.html`) and record Protected Mode hardening in `docs/roadmap.md`.

## [0.4.1] - 2026-12-10


- Hot-reload `access.json`, `session-profiles.json`, and `http-profiles.json`
  in the running local broker before `approve`, `acquire`, `http call`, and
  `status` so newly added profiles and rebound aliases work immediately without
  restarting the background broker.

## [0.4.0] - 2026-12-09


- Add the interactive 4-tab operator Control Center TUI (`kee` in a TTY or
  `kee ui`) with live pending requests and lease controls, policy explorer,
  manual metadata-only vault browsing and UUID matching wizard, and filtered
  live audit activity.
- Add a unified multi-profile local broker (`kee broker`, `kee broker status`,
  `kee broker lock`) with independent `mlock`-backed per-profile leases, macOS
  Lock Screen revocation (`com.apple.screenIsLocked` and
  `CGSessionCopyCurrentDictionary`), and `LocalAuthentication` Touch ID checks.
- Add `kee run --profile` for verified local services (binary SHA-256 checks
  plus mixed env and `/dev/fd/<N>` attachment delivery) and `kee admin`
  (`status`, `approve`, `install`, `launchd`).
- Add `kee http` (`list`, `init-template`, `call`) credential-injecting HTTPS
  capability proxy with strict host/method/path allowlists, 4 injection modes
  (`header`, `json_body`, `basic_auth`, `query`), stdin-only `curl` config,
  and response secret scrubbing (`[REDACTED_BY_KEE]`).
- Upgrade `kee transfer` with declarative `vps-targets.json` groups
  (`--target-group`, `--list-targets`), atomic `--rotate` with `0600`
  `.cred.prev` rollback copies, optional `--reload-unit`, zero-exposure salted
  SHA-256 `--verify` (`MATCH`/`DRIFT`/`MISSING`), and `--docker-template`.
- Add structured `--terminal` error codes, `kee match --terminal` and
  `--replace`, `kee unbind`, `kee audit --tail/--workflow/--outcome`,
  `SIGTERM`-safe `interrupted` audit logging, sandbox-safe `kee doctor`, and
  explicit consumer script/argument display in unlock prompts.

## [0.3.0] - 2026-12-08


- Add a foreground macOS credential session with review of requester
  labels and aliases before one unlock for a verified service.
- Require a protected macOS session installation and revoke approvals on
  desktop transitions or stale desktop observations.
- Expose the protected path check to native recipients and let the synthetic
  fixture seed a selected profile and alias group.
- Show binding destinations and registered recipients with `kee mappings`.
- Record credential requests and authorization decisions in private local
  history, available through `kee audit`.
- Sign macOS release binaries with Hardened Runtime and include the session
  setup instructions and catalog example in the archive.

## [0.2.6] - 2026-12-05


- Use -V for version, -v for diagnostics on stderr, and --help for help.

## [0.2.5] - 2026-12-04


- Prompt again in the same Terminal after an incorrect password during an
  interactive credential read.

## [0.2.4] - 2026-12-04


- Mark public and custom Kee homes and keep each installation's database references and updater together.
- Require the reviewed annotated tag and validate the stable or prerelease assets and GitHub Latest after publishing.

- Capture and review in one editable draft. Press Enter to save or use `A`, `F`
  and `N` on the action row to add attributes, files or notes.
- Create an alias during verified save with `kee add --bind`.
- Bind an exact entry UUID and field or filename with `kee match`. Search a
  single list of entry and source pairs when the UUID is unknown.
- Inspect the alias mapping as metadata-only JSON with `kee read --list --json`.
  See the consumer executable in the interactive unlock prompt.

## [0.2.3] - 2026-12-04


- Collect the title, username, URL and optional entry password before showing
  an overview. Add notes, protected named attributes and multiple whole
  attachments from the overview.
- Edit draft fields and protected values, and remove individual attributes or
  attachments before saving.
- Keep original attachment files by default. `--trash-originals` opts in to
  moving unchanged originals to Trash after verified save.
- Show each catalog binding's source and delivery channel with
  `kee read --list --details`.

## [0.2.2] - 2026-12-03


- Keep installation settings under the Kee home, with support for `KEE_HOME`
  and existing Toolbelt installations. Read an optional update repository from
  `config.json`.
- Remove local compiler paths from release binaries and reject packages that
  contain them.

- Add `kee transfer` to install a selected alias as an encrypted systemd
  credential over a pinned SSH connection.

- Add interactive `kee match` to find an entry by title or group and save a
  metadata-only alias without revealing its values.

- Bind read aliases to entry UUIDs that survive moving or renaming entries.
  Use `kee read NAME --identify` to discover the UUID for a path binding.
- Deliver up to eight selected environment values to one command with one
  unlock. Start the command only after all selections resolve and validate.

## [0.2.1] - 2026-11-21


- Add an optional URL field and show an editable mask while entering protected
  input.
- Show the KeePass quit prompt once and report elapsed save and verification
  time separately from dialogue time.
- Compare the installed encrypted bytes to the verified stage after atomic
  replacement, avoiding two redundant database unlocks.

- Rename the two database selectors to `life` for personal credentials and
  `tech` for developer credentials. Existing database paths and access
  catalogs carry forward. Update commands to use the new selector names.

## [0.2.0] - 2026-11-21


- Select the personal (`one`) or developer (`rest`) database explicitly with
  `--scope`. A scoped read checks that its alias catalog belongs to that database.
  Register the database paths with `kee config --scope one` and
  `kee config --scope rest` when upgrading.

- Add kee read with a separate metadata-only dev catalog, exact unique entry
  lookup, selected environment/stdin delivery and no default secret output.
- Add a native Terminal unlock helper that keeps master input out of caller
  output, with request identifiers, bounded waits and private in-memory IPC.
- Preserve binary attachment bytes through native export into a private FIFO;
  attachment-export stdout can alter non-UTF-8 bytes. No regular plaintext
  attachment file is created.
- Document project, repo-independent agent and time-limited SSH POC boundaries.

## [0.1.0] - 2026-11-13


- Add a readable three-step kee add dialogue with optional username and hidden
  multiline text stored in a protected Advanced field named Input.
- Attach multiple dragged files whole into root-level _inbox; move unchanged
  originals to macOS Trash after verified save. JSON and .env are never parsed.
- Preserve existing records, histories, attachments, pairing metadata and
  encryption settings through a native staged KeePassXC merge and encrypted backup.
- Add path-only configuration, doctor, local installation, checked updates and
  versioned private Apple Silicon macOS release archives.
