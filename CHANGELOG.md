# Changelog

## [Unreleased]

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
