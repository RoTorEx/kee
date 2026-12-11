mod draft;
mod update;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use console::style;
use crossterm::{
    cursor::MoveToColumn,
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind,
        KeyModifiers,
    },
    execute, queue,
    terminal::{Clear, ClearType},
};
use kee::{
    audit::{self, Attempt},
    broker,
    config::{self, Config, Scope},
    gui_add, gui_dialogs, http_proxy, mappings, read, transfer, ui, vault,
};
use std::{
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "Local capture and selected credential delivery for KeePass",
    after_help = "Secrets are entered locally and hidden. Attachments are copied whole and originals are kept by default."
)]
#[command(
    disable_help_flag = true,
    arg(clap::Arg::new("help").long("help").global(true).action(clap::ArgAction::Help).help("Print help"))
)]
struct Cli {
    /// Show diagnostic context on stderr.
    #[arg(short = 'v', long, global = true)]
    verbose: bool,
    /// Select the personal (life) or developer (tech) database
    #[arg(long, global = true, value_enum)]
    scope: Option<Scope>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Open the spacious interactive Kee Control Center (default when run in a terminal)
    #[cfg(target_os = "macos")]
    Ui {
        /// Policy directory (defaults to /Library/Application Support/Kee or Kee home)
        #[arg(long)]
        policy_dir: Option<PathBuf>,
        /// Explicit broker Unix socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Use current user's Kee home (~/.toolbelt/kee) instead of root-owned /Library
        #[arg(long)]
        user_mode: bool,
        /// Optional lease lifetime override for an embedded broker, in seconds (defaults to config.json)
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=broker::MAX_TTL_SECONDS))]
        ttl_seconds: Option<u64>,
    },
    /// Show which credential aliases are bound to outputs and session recipients
    Mappings {
        /// Explicit metadata-only alias map (default: the scope's catalog)
        #[arg(long)]
        catalog: Option<PathBuf>,
        /// Read metadata from a credential session policy directory
        #[arg(long, conflicts_with = "catalog")]
        policy_dir: Option<PathBuf>,
        /// Match an alias, destination, or session profile
        #[arg(long)]
        filter: Option<String>,
        /// Include source entry locators and field or attachment names
        #[arg(long)]
        details: bool,
        /// Emit metadata as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show the local credential request history as JSON lines
    Audit {
        /// Show only the last N matching events
        #[arg(long)]
        tail: Option<usize>,
        /// Filter by workflow (read, session, broker, http, transfer, run)
        #[arg(long)]
        workflow: Option<String>,
        /// Filter by outcome (requested, authorized, denied, aborted, interrupted, pending)
        #[arg(long)]
        outcome: Option<String>,
    },
    /// Start a foreground credential session for one registered macOS recipient
    #[cfg(target_os = "macos")]
    Session {
        /// Profile in the protected session-profiles.json
        profile: String,
        /// Root-owned directory with the vault selection, catalog, and profiles
        #[arg(long, default_value = kee::session::DEFAULT_POLICY_DIR)]
        policy_dir: PathBuf,
        /// Maximum time after a successful unlock, in seconds
        #[arg(long, default_value_t = kee::session::DEFAULT_TTL_SECONDS,
              value_parser = clap::value_parser!(u64).range(1..=kee::session::MAX_TTL_SECONDS))]
        ttl_seconds: u64,
    },
    /// Run or control the unified multi-profile local credential broker
    #[cfg(target_os = "macos")]
    Broker {
        #[command(subcommand)]
        action: Option<BrokerAction>,
        /// Policy directory (defaults to /Library/Application Support/Kee or Kee home in --user-mode)
        #[arg(long)]
        policy_dir: Option<PathBuf>,
        /// Explicit Unix socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Run using the current user's Kee home (~/.toolbelt/kee) instead of root-owned /Library
        #[arg(long)]
        user_mode: bool,
        /// Optional lease lifetime override, in seconds (defaults to config.json broker.ttl_seconds)
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=broker::MAX_TTL_SECONDS))]
        ttl_seconds: Option<u64>,
        /// Serve without an interactive console (for launchd or TUI attachment)
        #[arg(long)]
        headless: bool,
    },
    /// Launch a registered local service with its approved env and attachment credentials
    #[cfg(target_os = "macos")]
    Run {
        /// Service profile name from session-profiles.json
        #[arg(long)]
        profile: String,
        /// Policy directory
        #[arg(long)]
        policy_dir: Option<PathBuf>,
        /// Explicit broker socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Use user-owned Kee home policy instead of protected /Library
        #[arg(long)]
        user_mode: bool,
        /// Unlock directly in this terminal instead of acquiring from a running broker
        #[arg(long)]
        oneshot: bool,
        #[arg(last = true)]
        args: Vec<OsString>,
    },
    /// Invoke an allowlisted HTTPS API through Kee without exposing secrets to the caller
    Http {
        #[command(subcommand)]
        action: HttpAction,
    },
    /// Inspect protected installation, approve binaries, and generate install/launchd setup
    #[cfg(target_os = "macos")]
    Admin {
        #[command(subcommand)]
        action: AdminAction,
    },
    /// Deliver named secrets to one command, without printing values
    Read {
        #[arg(value_name = "NAME", num_args = 1..=8, required_unless_present_any = ["list", "browse"], conflicts_with_all = ["list", "browse"])]
        names: Vec<String>,
        /// Explicit metadata-only alias map
        #[arg(long)]
        catalog: Option<PathBuf>,
        /// List configured names and descriptions without unlocking a database
        #[arg(long)]
        list: bool,
        /// Unlock once to list vault entry titles, UUIDs, field names and attachment names (0 secret values)
        #[arg(long, conflicts_with_all = ["list", "identify", "details"])]
        browse: bool,
        /// Show where each listed alias reads from and delivers its value
        #[arg(long, requires = "list")]
        details: bool,
        /// Emit metadata as JSON (with --list or --browse)
        #[arg(long, conflicts_with = "details")]
        json: bool,
        /// Print only the selected entry UUID for a stable catalog binding
        #[arg(long, conflicts_with = "list")]
        identify: bool,
        /// Request the password in a native macOS unlock window (falls back to Terminal if headless)
        #[arg(long, conflicts_with = "password_stdin")]
        terminal: bool,
        /// Explicit private-stdin automation; never put passwords in shell commands
        #[arg(long)]
        password_stdin: bool,
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=900))]
        timeout_seconds: u64,
        #[arg(last = true)]
        command: Vec<OsString>,
    },
    /// Install, rotate, or drift-verify encrypted systemd credentials over SSH
    Transfer {
        /// Credential alias in the scope catalog (single-credential mode)
        #[arg(long)]
        source: Option<String>,
        /// SSH host or user@host (host key must already be trusted)
        #[arg(long)]
        target: Option<String>,
        /// systemd credential ID expected by the service
        #[arg(long)]
        credential: Option<String>,
        /// Filename in the remote encrypted credential store
        #[arg(long)]
        file: Option<String>,
        /// Declarative target group name from vps-targets.json (batch mode)
        #[arg(long, conflicts_with_all = ["source", "target", "credential"])]
        target_group: Option<String>,
        /// Atomically replace an existing .cred file (keeping a 0600 .cred.prev rollback copy)
        #[arg(long)]
        rotate: bool,
        /// Optional systemd unit to reload-or-restart after verified install/rotate
        #[arg(long)]
        reload_unit: Option<String>,
        /// Zero-exposure salted-hash drift check (MATCH / DRIFT / MISSING) instead of installing
        #[arg(long, conflicts_with = "rotate")]
        verify: bool,
        /// List configured VPS target groups from vps-targets.json without unlocking
        #[arg(long)]
        list_targets: bool,
        /// Emit target list as JSON (with --list-targets)
        #[arg(long, requires = "list_targets")]
        json: bool,
        /// Print a systemd LoadCredentialEncrypted + Docker Compose tmpfs template for a target group
        #[arg(long)]
        docker_template: Option<String>,
        /// Request the password in a native macOS unlock window (falls back to Terminal if headless)
        #[arg(long)]
        terminal: bool,
    },
    /// Find a vault entry by title or group and bind a persistent alias (opens native macOS window by default)
    #[command(name = "match")]
    Match {
        /// Optional alias name to pre-fill (required in --tui / --password-stdin mode)
        alias: Option<String>,
        /// Exact KeePass attribute name (defaults to Input)
        #[arg(long, conflicts_with_all = ["attachment", "attachment_name"])]
        field: Option<String>,
        /// Environment variable supplied to the consumer
        #[arg(long, conflicts_with_all = ["attachment", "attachment_name"])]
        env: Option<String>,
        /// Select a whole attachment to deliver to stdin
        #[arg(long)]
        attachment: bool,
        /// Bind an exact entry by UUID
        #[arg(long, value_parser = entry_uuid, conflicts_with = "query")]
        entry_uuid: Option<uuid::Uuid>,
        /// Exact attachment name in the selected UUID
        #[arg(long, requires = "entry_uuid", conflicts_with = "attachment")]
        attachment_name: Option<String>,
        /// Start the interactive picker with this metadata filter
        #[arg(long)]
        query: Option<String>,
        /// Read the master password from a private pipe for an exact binding
        #[arg(long, requires = "entry_uuid")]
        password_stdin: bool,
        /// Replace an existing alias in the catalog
        #[arg(long)]
        replace: bool,
        /// Use the terminal picker instead of the native macOS window
        #[arg(long, conflicts_with = "terminal")]
        tui: bool,
        /// Open the native macOS mapping window even from a non-interactive caller
        #[arg(long, conflicts_with = "password_stdin")]
        terminal: bool,
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=900))]
        timeout_seconds: u64,
        /// Metadata-only access catalog (defaults to the scope catalog)
        #[arg(long)]
        catalog: Option<PathBuf>,
    },
    /// Remove an alias from the metadata-only access catalog (keeps the vault entry)
    Unbind {
        alias: String,
        /// Metadata-only access catalog (defaults to the scope catalog)
        #[arg(long)]
        catalog: Option<PathBuf>,
    },
    #[command(name = "__read-unlock", hide = true)]
    ReadUnlock {
        #[arg(long)]
        socket: PathBuf,
    },
    #[command(name = "__match-unlock", hide = true)]
    MatchUnlock {
        #[arg(long)]
        socket: PathBuf,
    },
    /// Add an entry with optional fields and attachments
    Add {
        /// Hop-style database selector: number (`1`, `2`), name (`life`, `tech`), or unique prefix (`l`, `t`)
        #[arg(value_name = "TARGET", conflicts_with_all = ["scope", "database", "key_file"])]
        target: Option<String>,
        /// Use another database for this entry
        #[arg(long)]
        database: Option<PathBuf>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Move attached originals to Trash after a verified save
        #[arg(long)]
        trash_originals: bool,
        /// Use the terminal form instead of the native macOS window
        #[arg(long)]
        tui: bool,
        /// Bind the verified entry in the selected scope's catalog after Save
        #[arg(long, requires = "scope", conflicts_with_all = ["database", "key_file", "target"])]
        bind: Option<String>,
        /// Bind this exact attachment instead of the sole attachment
        #[arg(long, requires = "bind", conflicts_with_all = ["field", "env"])]
        attachment_name: Option<String>,
        /// Bind this field (defaults to Input when --env is supplied)
        #[arg(long, requires = "env")]
        field: Option<String>,
        /// Bind a field to this environment variable instead of an attachment
        #[arg(long, requires = "bind")]
        env: Option<String>,
    },
    /// Register or list configured KeePass databases; no passwords are saved
    Config {
        /// Path to an existing .kdbx database
        #[arg(long, required_unless_present = "list")]
        database: Option<PathBuf>,
        /// Custom vault name (alternative to --scope life|tech, e.g. --vault aveni)
        #[arg(long, conflicts_with = "scope")]
        vault: Option<String>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long, default_value = config::DEFAULT_CLI)]
        cli: PathBuf,
        /// List configured databases with their Hop-style numbers without unlocking
        #[arg(long, conflicts_with_all = ["database", "key_file", "vault"])]
        list: bool,
    },
    /// Check the configured database and KeePassXC installation without unlocking
    Doctor,
    /// Install the latest GitHub release using gh
    Update,
}

#[cfg(target_os = "macos")]
#[derive(Subcommand)]
enum BrokerAction {
    /// Print status of a running Kee broker
    Status {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Unlock a profile or group on a running broker (`group:daily`, `http:cf-read`, `service:name`)
    Unlock {
        /// Target to unlock: `group:<name>`, `http:<name>`, or `service:<name>`
        target: String,
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Optional lease TTL override, in seconds
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=broker::MAX_TTL_SECONDS))]
        ttl_seconds: Option<u64>,
        /// Use terminal password prompt instead of the native macOS unlock window
        #[arg(long, conflicts_with = "password_stdin")]
        tui: bool,
        /// Explicit private-stdin automation; never put passwords in shell commands
        #[arg(long)]
        password_stdin: bool,
    },
    /// Show or update broker settings in config.json (hot-reloaded by running broker)
    Config {
        /// Default lease lifetime in seconds (1..=43200, e.g. 14400 = 4h)
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=broker::MAX_TTL_SECONDS))]
        ttl_seconds: Option<u64>,
        /// Auto-wipe RAM leases on macOS sleep or screen lock
        #[arg(long)]
        revoke_on_screen_lock: Option<bool>,
        /// Require Touch ID on per_request HTTP profiles
        #[arg(long)]
        touch_id: Option<bool>,
        #[arg(long)]
        policy_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Lock one active lease (e.g. http:cloudflare) or all leases on a running broker
    Lock {
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Specific lease key (`service:<name>` or `http:<name>`); omit to lock all
        #[arg(long)]
        key: Option<String>,
    },
}

#[derive(Subcommand)]
enum HttpAction {
    /// List configured HTTP capability profiles without unlocking the vault
    List {
        #[arg(long)]
        policy_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List configured HTTP profile groups
    GroupList {
        #[arg(long)]
        policy_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create or update an HTTP profile group (unlocks all member profiles with 1 password)
    GroupSet {
        /// Group name (e.g. infra)
        name: String,
        /// Member HTTP profile names (comma-separated or repeatable)
        #[arg(long = "profiles", value_delimiter = ',', required = true)]
        profiles: Vec<String>,
        /// Human-readable group description
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        policy_dir: Option<PathBuf>,
    },
    /// Create a starter HTTP profile from a built-in infrastructure template
    InitTemplate {
        /// Provider: cloudflare, cloudflare-write, porkbun, hetzner, github, openrouter
        provider: String,
        /// Profile name to save in http-profiles.json
        #[arg(long)]
        name: String,
        /// Primary credential alias in access.json
        #[arg(long)]
        alias: String,
        /// Secondary alias (required for porkbun secret API key)
        #[arg(long)]
        second_alias: Option<String>,
        #[arg(long)]
        policy_dir: Option<PathBuf>,
    },
    /// Execute an allowlisted HTTPS request through Kee (via running broker or one-shot)
    Call {
        /// Profile name in http-profiles.json
        profile: String,
        /// HTTP method (GET, POST, PUT, PATCH, DELETE)
        method: String,
        /// Full HTTPS URL (must match the profile's host and path allowlist)
        url: String,
        /// Extra request header (`Name: Value`), repeatable
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        /// Request body string, or `-` to read raw bytes from stdin
        #[arg(long, conflicts_with = "body_file")]
        body: Option<String>,
        /// Read raw request body bytes from a local file
        #[arg(long, conflicts_with = "body")]
        body_file: Option<PathBuf>,
        /// Write raw response body bytes to a file and print a JSON receipt to stdout
        #[arg(long)]
        out: Option<PathBuf>,
        /// Broker socket path (auto-detected if omitted)
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Policy directory for standalone --terminal / --password-stdin mode
        #[arg(long)]
        policy_dir: Option<PathBuf>,
        /// Unlock in a separate native Terminal window if broker is not used
        #[arg(long, conflicts_with = "password_stdin")]
        terminal: bool,
        /// Private pipe unlock for standalone automated tests
        #[arg(long)]
        password_stdin: bool,
    },
}

#[cfg(target_os = "macos")]
#[derive(Subcommand)]
enum AdminAction {
    /// Inspect protected installation, Touch ID, CDHash, and running broker status
    Status,
    /// Print the audited sudo installation script for /Library/Application Support/Kee
    Install,
    /// Compute SHA-256 and CDHash of a local binary/script and register a service profile
    Approve {
        profile: String,
        #[arg(long)]
        binary: PathBuf,
        #[arg(long = "alias", required = true)]
        aliases: Vec<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        policy_dir: Option<PathBuf>,
    },
    /// Print a macOS LaunchAgent plist for running `kee broker` on login
    Launchd {
        #[arg(long)]
        user_mode: bool,
    },
}

fn entry_uuid(value: &str) -> std::result::Result<uuid::Uuid, &'static str> {
    let id = uuid::Uuid::parse_str(value).map_err(|_| "Invalid entry UUID")?;
    if id.is_nil() {
        Err("Entry UUID must be nonzero")
    } else {
        Ok(id)
    }
}

struct PasteGuard;
impl Drop for PasteGuard {
    fn drop(&mut self) {
        let _ = execute!(io::stderr(), DisableBracketedPaste);
    }
}

fn render_input(
    out: &mut impl Write,
    prompt: &str,
    display: &str,
    cursor: Option<usize>,
) -> Result<()> {
    let width = ui::Frame::columns();
    let text = format!("{prompt}{display}");
    queue!(out, MoveToColumn(0), Clear(ClearType::UntilNewLine))?;
    write!(out, "{}", console::truncate_str(&text, width, ""))?;
    if let Some(cursor) = cursor {
        let column = (console::measure_text_width(prompt) + cursor).min(width);
        queue!(out, MoveToColumn(column as u16))?;
    }
    out.flush()?;
    Ok(())
}

fn prompt_input(label: &str, masked: bool) -> Result<Option<Zeroizing<String>>> {
    let raw_mode = ui::RawMode::enter()?;
    let paste = PasteGuard;
    let mut out = io::stderr().lock();
    execute!(out, EnableBracketedPaste)?;
    let prompt = ui::prompt(label);
    render_input(&mut out, &prompt, "", None)?;
    let mut text = Zeroizing::new(String::new());
    let mut cursor = 0;
    let accepted = loop {
        match event::read()? {
            Event::Paste(value) => {
                let value = Zeroizing::new(value);
                if !masked && value.chars().any(char::is_control) {
                    render_input(&mut out, &prompt, "[paste one line]", None)?;
                    continue;
                }
                text.insert_str(cursor, &value);
                cursor += value.len();
            }
            Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
                KeyCode::Enter => break true,
                KeyCode::Esc => break false,
                KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    bail!("Cancelled; nothing was saved")
                }
                _ => ui::edit_line(&mut text, &mut cursor, key),
            },
            Event::Resize(_, _) => (),
            _ => continue,
        }
        if masked {
            let count = text.chars().count();
            let mut display = "*".repeat(count.min(16));
            if count > 16 {
                display.push_str(&format!(" ({count} characters)"));
            }
            let position = text[..cursor].chars().take(16).count();
            render_input(&mut out, &prompt, &display, Some(position))?;
        } else {
            let width = ui::Frame::columns().saturating_sub(console::measure_text_width(&prompt));
            let (display, position) = ui::edit_window(&text, cursor, width);
            render_input(&mut out, &prompt, &display, Some(position))?;
        }
    };
    let indicator = match (accepted, masked) {
        (true, true) => "[hidden]",
        (true, false) => "",
        (false, _) => "[cancelled]",
    };
    render_input(&mut out, &prompt, indicator, None)?;
    drop(out);
    drop(paste);
    drop(raw_mode);
    eprintln!();
    Ok(accepted.then_some(text))
}

fn run() -> Result<()> {
    ensure!(cfg!(target_os = "macos"), "kee supports macOS only");
    audit::install_signal_handlers();
    let Cli {
        scope,
        command,
        verbose,
    } = Cli::parse();
    if verbose && let Ok(path) = config::state_dir() {
        eprintln!("Kee state directory: {}", path.display());
    }
    let required_scope = || scope.context("Choose a database with --scope life or --scope tech");
    let Some(command) = command else {
        if io::IsTerminal::is_terminal(&io::stdin()) && io::IsTerminal::is_terminal(&io::stderr()) {
            #[cfg(target_os = "macos")]
            {
                return kee::tui::run(None, None, false, None);
            }
        }
        use clap::CommandFactory;
        Cli::command().print_help()?;
        println!();
        return Ok(());
    };
    match command {
        #[cfg(target_os = "macos")]
        Commands::Ui {
            policy_dir,
            socket,
            user_mode,
            ttl_seconds,
        } => kee::tui::run(
            policy_dir.as_deref(),
            socket.as_deref(),
            user_mode,
            ttl_seconds,
        )?,
        Commands::Mappings {
            catalog,
            policy_dir,
            filter,
            details,
            json,
        } => {
            mappings::print(
                scope.unwrap_or(Scope::Tech),
                catalog.as_deref(),
                policy_dir.as_deref(),
                filter.as_deref(),
                details,
                json,
            )?;
        }
        Commands::Audit {
            tail,
            workflow,
            outcome,
        } => audit::Log::local()?.print_filtered(&audit::Filter {
            tail,
            workflow,
            outcome,
        })?,
        #[cfg(target_os = "macos")]
        Commands::Session {
            profile,
            policy_dir,
            ttl_seconds,
        } => {
            ensure!(
                !matches!(scope, Some(Scope::Life)),
                "Kee sessions use the tech scope"
            );
            kee::session::serve(&profile, ttl_seconds, &policy_dir)?;
        }
        #[cfg(target_os = "macos")]
        Commands::Broker {
            action,
            policy_dir,
            socket,
            user_mode,
            ttl_seconds,
            headless,
        } => match action {
            Some(BrokerAction::Status { socket: s, json }) => {
                let path = match s.or(socket) {
                    Some(p) => p,
                    None => broker::auto_socket()?,
                };
                let snap = broker::client_status(&path)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&snap)?);
                } else {
                    println!(
                        "Kee broker ONLINE ({}) · {}",
                        if snap.protected_mode {
                            "protected"
                        } else {
                            "user mode"
                        },
                        snap.socket_path
                    );
                    println!(
                        "  Desktop: {} · Touch ID: {} · TTL: {}s · Screen-lock wipe: {} · Active leases: {} · Pending: {}",
                        if snap.desktop_active {
                            "active"
                        } else {
                            "locked"
                        },
                        if snap.touch_id_available { "yes" } else { "no" },
                        snap.ttl_seconds,
                        if snap.revoke_on_screen_lock {
                            "on"
                        } else {
                            "off"
                        },
                        snap.leases.len(),
                        snap.pending.len()
                    );
                    for lease in &snap.leases {
                        println!(
                            "  ● {} ({}s left) · aliases: {}",
                            lease.key,
                            lease.remaining_seconds,
                            lease.aliases.join(", ")
                        );
                    }
                    for req in &snap.pending {
                        println!(
                            "  ⏳ {}:{} from {} (pid={}) · {}",
                            req.kind, req.profile, req.requester, req.pid, req.detail
                        );
                    }
                }
            }
            Some(BrokerAction::Unlock {
                target,
                socket: s,
                ttl_seconds: ttl_override,
                tui,
                password_stdin,
            }) => {
                read::disable_core_dumps()?;
                let path = match s.or(socket) {
                    Some(p) => p,
                    None => broker::auto_socket()?,
                };
                let (kind, name) = target.split_once(':').context(
                    "Target must use `group:<name>`, `http:<name>`, or `service:<name>`",
                )?;
                let unlocked = if !password_stdin && !tui && gui_dialogs::enabled() {
                    let vault_file = Config::load(Scope::Tech)
                        .ok()
                        .and_then(|c| {
                            c.database
                                .file_name()
                                .map(|f| f.to_string_lossy().into_owned())
                        })
                        .unwrap_or_else(|| "TECH.kdbx".to_owned());
                    gui_dialogs::unlock_broker(&vault_file, &target, |pw| {
                        broker::client_approve(&path, kind, name, pw, ttl_override)
                    })?
                } else {
                    let password = read::prompt(password_stdin)?;
                    broker::client_approve(&path, kind, name, &password, ttl_override)?
                };
                println!("Unlocked {unlocked}");
            }
            Some(BrokerAction::Config {
                ttl_seconds: new_ttl,
                revoke_on_screen_lock,
                touch_id,
                policy_dir: cfg_dir,
                json,
            }) => {
                let dir = match cfg_dir.or(policy_dir) {
                    Some(p) => p,
                    None => config::state_dir()?,
                };
                let mut settings = config::BrokerSettings::load_from(&dir)?;
                let mut changed = false;
                if let Some(secs) = new_ttl {
                    settings.ttl_seconds = secs;
                    changed = true;
                }
                if let Some(flag) = revoke_on_screen_lock {
                    settings.revoke_on_screen_lock = flag;
                    changed = true;
                }
                if let Some(flag) = touch_id {
                    settings.touch_id_for_per_request = flag;
                    changed = true;
                }
                if changed {
                    settings.save_to(&dir)?;
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&settings)?);
                } else {
                    println!("Kee broker settings ({}/config.json):", dir.display());
                    println!(
                        "  ttl_seconds              · {} ({:.1}h)",
                        settings.ttl_seconds,
                        settings.ttl_seconds as f64 / 3600.0
                    );
                    println!(
                        "  revoke_on_screen_lock    · {}",
                        settings.revoke_on_screen_lock
                    );
                    println!(
                        "  touch_id_for_per_request · {}",
                        settings.touch_id_for_per_request
                    );
                    if changed {
                        println!(
                            "Saved. Running broker picks up changes automatically on next unlock."
                        );
                    }
                }
            }
            Some(BrokerAction::Lock { socket: s, key }) => {
                let path = match s.or(socket) {
                    Some(p) => p,
                    None => broker::auto_socket()?,
                };
                let cleared = broker::client_lock(&path, key)?;
                println!("Locked {cleared} active lease(s).");
            }
            None => {
                broker::serve(
                    policy_dir.as_deref(),
                    socket.as_deref(),
                    user_mode,
                    ttl_seconds,
                    headless,
                )?;
            }
        },
        #[cfg(target_os = "macos")]
        Commands::Run {
            profile,
            policy_dir,
            socket,
            user_mode,
            oneshot,
            args,
        } => {
            let code = broker::run_profile(
                &profile,
                policy_dir.as_deref(),
                socket.as_deref(),
                user_mode,
                oneshot,
                &args,
            )?;
            std::process::exit(code);
        }
        Commands::Http { action } => match action {
            HttpAction::List { policy_dir, json } => {
                let dir = match policy_dir {
                    Some(p) => p,
                    None => config::state_dir()?,
                };
                let (profiles, groups) = http_proxy::profiles_and_groups_from(&dir)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&profiles)?);
                } else if profiles.is_empty() && groups.is_empty() {
                    println!(
                        "No HTTP capability profiles configured in {}",
                        dir.display()
                    );
                } else {
                    if !groups.is_empty() {
                        println!("Groups:");
                        for (name, g) in &groups {
                            println!(
                                "  group:{name} · {} · profiles=[{}]",
                                g.description,
                                g.profiles.join(", ")
                            );
                        }
                        println!();
                    }
                    for (name, p) in &profiles {
                        println!(
                            "{name} · {} · hosts=[{}] · methods=[{}]",
                            p.description,
                            p.allowed_hosts.join(", "),
                            p.allowed_methods.join(", ")
                        );
                        for inj in &p.inject {
                            println!("  inject: {}", inj.summary());
                        }
                    }
                }
            }
            HttpAction::GroupList { policy_dir, json } => {
                let dir = match policy_dir {
                    Some(p) => p,
                    None => config::state_dir()?,
                };
                let groups = http_proxy::groups_from(&dir)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&groups)?);
                } else if groups.is_empty() {
                    println!("No HTTP profile groups configured in {}", dir.display());
                } else {
                    for (name, g) in &groups {
                        println!(
                            "group:{name} · {} · profiles=[{}]",
                            g.description,
                            g.profiles.join(", ")
                        );
                    }
                }
            }
            HttpAction::GroupSet {
                name,
                profiles,
                description,
                policy_dir,
            } => {
                let dir = match policy_dir {
                    Some(p) => p,
                    None => config::state_dir()?,
                };
                let desc = description
                    .unwrap_or_else(|| format!("HTTP profile bundle ({})", profiles.join(", ")));
                let path = http_proxy::save_group(
                    &dir,
                    &name,
                    http_proxy::HttpGroup {
                        description: desc,
                        profiles: profiles.clone(),
                    },
                )?;
                println!(
                    "Saved HTTP group 'group:{name}' ({}) to {}",
                    profiles.join(", "),
                    path.display()
                );
            }
            HttpAction::InitTemplate {
                provider,
                name,
                alias,
                second_alias,
                policy_dir,
            } => {
                let dir = match policy_dir {
                    Some(p) => p,
                    None => config::state_dir()?,
                };
                let profile =
                    http_proxy::template_profile(&provider, &alias, second_alias.as_deref())?;
                let path = http_proxy::save_profile(&dir, &name, profile)?;
                println!(
                    "Saved HTTP profile '{name}' ({provider}) to {}",
                    path.display()
                );
            }
            HttpAction::Call {
                profile,
                method,
                url,
                headers,
                body,
                body_file,
                out,
                socket,
                policy_dir,
                terminal,
                password_stdin,
            } => {
                read::disable_core_dumps()?;
                ensure!(
                    !(body.as_deref() == Some("-") && password_stdin),
                    "Cannot combine --body - with --password-stdin"
                );
                let parsed_headers = headers
                    .into_iter()
                    .map(|raw| {
                        let (k, v) = raw
                            .split_once(':')
                            .context("Headers must use 'Name: Value' format")?;
                        Ok((k.trim().to_owned(), v.trim().to_owned()))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let body_bytes = match (body, body_file) {
                    (Some(raw), None) if raw == "-" => {
                        let mut buf = Vec::new();
                        io::stdin()
                            .read_to_end(&mut buf)
                            .context("Cannot read HTTP request body from stdin")?;
                        Some(buf)
                    }
                    (Some(raw), None) => Some(raw.into_bytes()),
                    (None, Some(path)) => Some(
                        fs::read(&path)
                            .with_context(|| format!("Cannot read body file {}", path.display()))?,
                    ),
                    _ => None,
                };
                let req = http_proxy::HttpRequest {
                    method: method.to_ascii_uppercase(),
                    url,
                    headers: parsed_headers,
                    body: body_bytes,
                };
                let use_standalone = terminal || password_stdin || policy_dir.is_some();
                let response = if !use_standalone {
                    let sock = match socket {
                        Some(p) => p,
                        None => broker::auto_socket()?,
                    };
                    let requester = audit::Caller::local()
                        .reported_session
                        .unwrap_or_else(|| format!("kee-http:{}", std::process::id()));
                    match broker::client_http_call(&sock, &profile, &requester, req)? {
                        broker::HttpCallResult::Response(resp) => resp,
                        broker::HttpCallResult::Pending(msg) => bail!("[locked] {msg}"),
                    }
                } else {
                    let dir = match policy_dir {
                        Some(p) => p,
                        None => config::state_dir()?,
                    };
                    let cfg = Config::load_from(&dir, Scope::Tech)?;
                    let catalog = read::Catalog::load(&dir.join("access.json"))?;
                    let http_profile = http_proxy::profiles_from(&dir)?
                        .remove(&profile)
                        .with_context(|| format!("Unknown HTTP profile '{profile}'"))?;
                    http_proxy::validate_request(&http_profile, &req)?;
                    let selection = http_profile.selection(&catalog)?;
                    let audit_req = audit::Request::new(
                        "http",
                        "tech".into(),
                        http_profile.aliases(),
                        format!("http:{profile} {} {}", req.method, req.url),
                    );
                    let mut attempt = Attempt::begin(audit_req)?;
                    let values_res = if terminal {
                        read::terminal_values(
                            cfg,
                            selection.clone(),
                            false,
                            Some(format!("kee http {profile} {} {}", req.method, req.url)),
                            Duration::from_secs(300),
                        )
                    } else if password_stdin {
                        let pw = read::prompt(true)?;
                        read::selected_values(&cfg, &selection, false, &pw)
                    } else {
                        read::show_unlock(
                            &cfg,
                            &selection,
                            false,
                            Some(&format!("kee http {profile} {} {}", req.method, req.url)),
                        );
                        read::interactive_values(&cfg, &selection, false)
                    };
                    let values = match values_res {
                        Ok(v) => v,
                        Err(e) => {
                            let (code, _) = read::classify_error(&e);
                            attempt.set_error_code(code);
                            return Err(e);
                        }
                    };
                    attempt.authorize()?;
                    http_proxy::execute_http(&http_profile, &selection, &values, &req)?
                };
                if response.scrubbed_count > 0 {
                    eprintln!(
                        "Kee scrubbed {} secret occurrence(s) from the HTTP response.",
                        response.scrubbed_count
                    );
                }
                if let Some(out_path) = out {
                    if !(200..300).contains(&response.status) {
                        io::stderr().write_all(&response.body)?;
                        eprintln!("\nHTTP status: {}", response.status);
                        std::process::exit(1);
                    }
                    fs::write(&out_path, &response.body).with_context(|| {
                        format!("Cannot write HTTP response to {}", out_path.display())
                    })?;
                    println!(
                        "{}",
                        serde_json::to_string(&serde_json::json!({
                            "status": response.status,
                            "saved_to": out_path.display().to_string(),
                            "bytes": response.body.len(),
                            "scrubbed": response.scrubbed_count,
                        }))?
                    );
                } else {
                    io::stdout().write_all(&response.body)?;
                    if !(200..300).contains(&response.status) {
                        eprintln!("\nHTTP status: {}", response.status);
                        std::process::exit(1);
                    }
                }
            }
        },
        #[cfg(target_os = "macos")]
        Commands::Admin { action } => match action {
            AdminAction::Status => broker::admin_status()?,
            AdminAction::Install => broker::admin_install_script()?,
            AdminAction::Approve {
                profile,
                binary,
                aliases,
                description,
                policy_dir,
            } => broker::admin_approve(
                &profile,
                &binary,
                aliases,
                description,
                policy_dir.as_deref(),
            )?,
            AdminAction::Launchd { user_mode } => broker::admin_launchd_plist(user_mode)?,
        },
        Commands::Read {
            names,
            catalog,
            list,
            browse,
            details,
            json,
            identify,
            terminal,
            password_stdin,
            timeout_seconds,
            command,
        } => {
            read::disable_core_dumps()?;
            if browse {
                ensure!(
                    command.is_empty(),
                    "--browse does not accept a consumer command"
                );
                let cfg = Config::load(required_scope()?)?;
                cfg.validate_vault()?;
                let password = read::prompt(password_stdin)?;
                let overview = read::vault_overview(&cfg, &password)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "database": cfg.database.display().to_string(),
                            "entries": overview.entries,
                        }))?
                    );
                } else {
                    for entry in &overview.entries {
                        println!(
                            "{}\t{}\tfields=[{}]\tattachments=[{}]",
                            entry.uuid,
                            entry.path,
                            entry.fields.join(","),
                            entry.attachments.join(",")
                        );
                    }
                }
                return Ok(());
            }
            let loaded = (|| -> Result<_> {
                if let Some(scope) = scope {
                    let config = Config::load(scope)?;
                    let path = match catalog {
                        Some(path) => path,
                        None => scope.catalog_path()?,
                    };
                    let catalog = read::Catalog::load(&path)?;
                    ensure!(
                        catalog.database == config.database
                            || catalog
                                .database
                                .canonicalize()
                                .is_ok_and(|path| path == config.database),
                        "Access catalog database does not match --scope {scope}"
                    );
                    Ok((catalog, config))
                } else {
                    let path = catalog
                        .context("Choose --scope life, --scope tech, or an explicit --catalog")?;
                    let catalog = read::Catalog::load(&path)?;
                    let config = catalog.config();
                    Ok((catalog, config))
                }
            })();
            let mut attempt = if list || identify || command.is_empty() {
                None
            } else {
                let mut request = audit::Request::new(
                    "read",
                    scope.map_or_else(|| "catalog".to_owned(), |scope| scope.to_string()),
                    Vec::new(),
                    audit::program_name(Path::new(&command[0])),
                );
                request.record_aliases(&names, |name| {
                    loaded
                        .as_ref()
                        .is_ok_and(|(catalog, _)| catalog.secrets.contains_key(name))
                });
                Some(Attempt::begin(request)?)
            };
            let (catalog, config) = loaded?;
            if list {
                ensure!(
                    command.is_empty(),
                    "--list does not accept a consumer command"
                );
                if json {
                    println!("{}", serde_json::to_string(&catalog)?);
                } else if details {
                    catalog.list_details();
                } else {
                    catalog.list();
                }
                return Ok(());
            }
            if identify {
                ensure!(
                    command.is_empty(),
                    "--identify does not accept a consumer command"
                );
            } else {
                ensure!(
                    !command.is_empty(),
                    "A consumer command is required after --; kee read never prints secrets"
                );
            }
            let selection = names
                .into_iter()
                .map(|name| {
                    let binding = catalog.secrets.get(&name).context(
                        "Unknown secret name; use --list with the same scope or catalog",
                    )?;
                    Ok((name, binding.clone()))
                })
                .collect::<Result<read::Selection>>()?;
            read::validate_selection(&selection, identify)?;
            config.validate()?;
            let consumer = (!command.is_empty()).then(|| read::format_consumer_command(&command));
            let values_result = if terminal {
                read::terminal_values(
                    config,
                    selection.clone(),
                    identify,
                    consumer,
                    Duration::from_secs(timeout_seconds),
                )
            } else if password_stdin {
                let password = read::prompt(true)?;
                read::selected_values(&config, &selection, identify, &password)
            } else {
                read::show_unlock(&config, &selection, identify, consumer.as_deref());
                read::interactive_values(&config, &selection, identify)
            };
            let data = match values_result {
                Ok(data) => data,
                Err(error) => {
                    if let Some(attempt) = attempt.as_mut() {
                        let (code, _) = read::classify_error(&error);
                        attempt.set_error_code(code);
                    }
                    return Err(error);
                }
            };
            if identify {
                let id = uuid::Uuid::parse_str(std::str::from_utf8(&data[0])?)
                    .context("Unexpected entry identifier")?;
                println!("{id}");
            } else {
                attempt
                    .context("Missing credential request receipt")?
                    .authorize()?;
                std::process::exit(read::execute(&selection, data, &command)?);
            }
        }
        Commands::Transfer {
            source,
            target,
            credential,
            file,
            target_group,
            rotate,
            reload_unit,
            verify,
            list_targets,
            json,
            docker_template,
            terminal,
        } => {
            if list_targets {
                let targets = transfer::targets_from(&config::state_dir()?)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&targets)?);
                } else if targets.is_empty() {
                    println!("No VPS target groups configured in vps-targets.json");
                } else {
                    for (name, t) in &targets {
                        println!("{name} · {} · host={}", t.description, t.host);
                        for c in &t.credentials {
                            println!(
                                "  {} → {} ({:?})",
                                c.alias,
                                c.file
                                    .clone()
                                    .unwrap_or_else(|| format!("{}.cred", c.credential)),
                                c.mode
                            );
                        }
                    }
                }
                return Ok(());
            }
            if let Some(group_name) = docker_template {
                let targets = transfer::targets_from(&config::state_dir()?)?;
                let group = targets
                    .get(&group_name)
                    .with_context(|| format!("Unknown VPS target group '{group_name}'"))?;
                let creds: Vec<(String, String)> = group
                    .credentials
                    .iter()
                    .map(|c| {
                        let f = c
                            .file
                            .clone()
                            .unwrap_or_else(|| format!("{}.cred", c.credential));
                        (c.credential.clone(), f)
                    })
                    .collect();
                println!("{}", transfer::render_docker_template(&group_name, &creds)?);
                return Ok(());
            }
            let scope = required_scope()?;
            let loaded = (|| -> Result<_> {
                let config = Config::load(scope)?;
                let catalog = read::Catalog::load(&scope.catalog_path()?)?;
                ensure!(
                    catalog.database.canonicalize()? == config.database.canonicalize()?,
                    "Access catalog belongs to a different database"
                );
                Ok((config, catalog))
            })();
            let (plan, effective_reload) = if let Some(group_name) = target_group {
                let targets = transfer::targets_from(&config::state_dir()?)?;
                let group = targets
                    .get(&group_name)
                    .with_context(|| format!("Unknown VPS target group '{group_name}'"))?;
                let items = group
                    .credentials
                    .iter()
                    .map(|c| {
                        let dest = transfer::Destination::new(
                            group.host.clone(),
                            c.credential.clone(),
                            c.file.clone(),
                        )?;
                        Ok((c.alias.clone(), dest))
                    })
                    .collect::<Result<Vec<_>>>()?;
                (items, reload_unit.or_else(|| group.reload_unit.clone()))
            } else {
                let source = source.context("Provide --source or --target-group")?;
                let target = target.context("Provide --target or --target-group")?;
                let credential = credential.context("Provide --credential or --target-group")?;
                let dest = transfer::Destination::new(target, credential, file)?;
                (vec![(source, dest)], reload_unit)
            };
            let workflow = if verify {
                "transfer_verify"
            } else if rotate {
                "transfer_rotate"
            } else {
                "transfer"
            };
            let alias_names: Vec<String> = plan.iter().map(|(a, _)| a.clone()).collect();
            let recipient_desc = plan
                .iter()
                .map(|(_, d)| d.description())
                .collect::<Vec<_>>()
                .join("; ");
            let mut request =
                audit::Request::new(workflow, scope.to_string(), Vec::new(), recipient_desc);
            request.record_aliases(&alias_names, |name| {
                loaded
                    .as_ref()
                    .is_ok_and(|(_, catalog)| catalog.secrets.contains_key(name))
            });
            let mut attempt = Attempt::begin(request)?;
            let (config, catalog) = loaded?;
            let mut selection = Vec::with_capacity(plan.len());
            for (alias, dest) in &plan {
                let mut binding = catalog
                    .secrets
                    .get(alias)
                    .with_context(|| {
                        format!("Unknown source alias '{alias}'; use kee read --list")
                    })?
                    .clone();
                binding.description = format!(
                    "{} encrypted credential at {}",
                    if verify {
                        "Verify"
                    } else if rotate {
                        "Rotate"
                    } else {
                        "Install"
                    },
                    dest.description()
                );
                selection.push((alias.clone(), binding));
            }
            read::disable_core_dumps()?;
            for (alias, dest) in &plan {
                eprintln!(
                    "{} {} → {}",
                    if verify {
                        "Verify"
                    } else if rotate {
                        "Rotate"
                    } else {
                        "Transfer"
                    },
                    alias,
                    dest.description()
                );
            }
            let values_res = if terminal {
                read::terminal_values(config, selection, false, None, Duration::from_secs(300))
            } else {
                read::interactive_values(&config, &selection, false)
            };
            let data = match values_res {
                Ok(v) => v,
                Err(e) => {
                    let (code, _) = read::classify_error(&e);
                    attempt.set_error_code(code);
                    return Err(e);
                }
            };
            attempt.authorize()?;
            let mut drift_found = false;
            for (idx, ((alias, dest), value)) in plan.iter().zip(data.iter()).enumerate() {
                if verify {
                    let status = dest.verify_drift(value)?;
                    println!("{status}\t{alias}\t{}", dest.description());
                    if status != transfer::DriftStatus::Match {
                        drift_found = true;
                    }
                } else {
                    let unit_for_step = if idx + 1 == plan.len() {
                        effective_reload.as_deref()
                    } else {
                        None
                    };
                    dest.install_opts(value, rotate, unit_for_step)?;
                    println!(
                        "{} encrypted credential at {}",
                        if rotate { "Rotated" } else { "Installed" },
                        dest.description()
                    );
                }
            }
            if drift_found {
                std::process::exit(2);
            }
        }
        Commands::Match {
            alias,
            field,
            env,
            attachment,
            entry_uuid,
            attachment_name,
            query,
            password_stdin,
            replace,
            tui,
            terminal,
            timeout_seconds,
            catalog,
        } => {
            read::disable_core_dumps()?;
            let force_tui = tui || password_stdin || entry_uuid.is_some();
            let use_gui = !force_tui
                && gui_dialogs::enabled()
                && (terminal || io::IsTerminal::is_terminal(&io::stdin()));
            if use_gui {
                let effective_scope = scope.unwrap_or(Scope::Tech);
                let config = Config::load(effective_scope)?;
                config.validate()?;
                let path = match catalog {
                    Some(path) => path,
                    None => effective_scope.catalog_path()?,
                };
                let bound = gui_dialogs::run_match(
                    config,
                    path,
                    gui_dialogs::MatchGuiOpts {
                        alias,
                        env,
                        field,
                        query,
                        replace,
                    },
                )?;
                if bound.is_empty() {
                    eprintln!("Cancelled; no bindings saved.");
                } else {
                    for (name, id) in bound {
                        println!("Bound {name} → {id}");
                    }
                }
                return Ok(());
            }

            let alias = alias.context(
                "Supply an alias name in CLI/TUI mode, or run `kee match` in a graphical macOS session",
            )?;
            ensure!(
                env.is_some() || attachment || attachment_name.is_some(),
                "Provide --env <VAR>, --attachment, or --attachment-name in CLI/TUI mode"
            );
            let scope = required_scope()?;
            let config = Config::load(scope)?;
            config.validate()?;
            let path = match catalog {
                Some(path) => path,
                None => scope.catalog_path()?,
            };
            let source =
                read::BindSource::new(field.clone(), env.clone(), attachment_name.clone())?;
            ensure!(
                !password_stdin || source.is_exact(),
                "A piped binding needs an exact field or --attachment-name"
            );
            read::Catalog::check_alias_opts(&path, &config, &alias, replace)?;
            if terminal {
                let id = read::terminal_match(
                    config,
                    path,
                    alias.clone(),
                    field,
                    env,
                    attachment_name,
                    entry_uuid,
                    query,
                    replace,
                    Duration::from_secs(timeout_seconds),
                )?;
                println!("Bound {alias} → {id}");
                return Ok(());
            }
            let header = [
                "  Kee · Bind credential".to_owned(),
                format!(
                    "  Database · {}",
                    ui::one_line(&config.database.to_string_lossy())
                ),
                format!("  Alias · {alias} · {}", source.description()),
            ];
            if !password_stdin {
                ui::screen("Bind credential", &config.database);
                ui::line(&format!("Alias · {alias} · {}", source.description()));
                if let Some(id) = entry_uuid {
                    ui::line(&format!("Entry UUID · {id}"));
                }
                eprintln!();
            }
            let matches = {
                let password = read::prompt(password_stdin)?;
                read::match_bindings(&config, &password, &alias, entry_uuid, &source)?
            };
            ensure!(
                !matches.choices.is_empty(),
                "No deliverable sources matched"
            );
            let choice = if matches.automatic {
                0
            } else {
                let labels: Vec<_> = matches
                    .choices
                    .iter()
                    .map(|choice| choice.label.as_str())
                    .collect();
                ui::pick(
                    &header,
                    &labels,
                    query.as_deref().unwrap_or(""),
                    "Bind",
                    "Cancel",
                )?
                .context("Cancelled; no binding saved")?
            };
            let id = matches.bind_opts(choice, &path, &config, &alias, replace)?;
            println!("Bound {alias} → {id}");
        }
        Commands::Unbind { alias, catalog } => {
            let scope = required_scope()?;
            let config = Config::load(scope)?;
            let path = match catalog {
                Some(path) => path,
                None => scope.catalog_path()?,
            };
            let removed = read::Catalog::unbind(&path, &config, &alias)?;
            println!("Unbound {alias} (was {})", removed.locator());
        }
        Commands::ReadUnlock { socket } => read::unlock_helper(&socket)?,
        Commands::MatchUnlock { socket } => read::match_unlock_helper(&socket)?,
        Commands::Config {
            database,
            vault,
            key_file,
            cli,
            list,
        } => {
            if list {
                let vaults = config::list_vaults()?;
                if vaults.is_empty() {
                    println!(
                        "No databases configured. Run: kee config --scope life --database /path/to/LIFE.kdbx"
                    );
                } else {
                    for (i, v) in vaults.iter().enumerate() {
                        println!("{}  {:<12}  {}", i + 1, v.name, v.config.database.display());
                    }
                }
                return Ok(());
            }
            let database = database.context("Supply --database /path/to/database.kdbx")?;
            let mut c = Config {
                database,
                key_file,
                cli,
            };
            if let Some(name) = vault {
                c.save_named(&name)?;
                eprintln!(
                    "{} Vault {} configured: {}",
                    style("✓").green(),
                    name.trim().to_ascii_lowercase(),
                    c.database.display()
                );
            } else {
                let scope = required_scope()?;
                c.save(scope)?;
                eprintln!(
                    "{} Scope {} configured: {}",
                    style("✓").green(),
                    scope,
                    c.database.display()
                );
            }
        }
        Commands::Add {
            target,
            database,
            key_file,
            trash_originals,
            tui,
            bind,
            attachment_name,
            field,
            env,
        } => {
            let force_tui = tui || std::env::var_os("KEE_ADD_TUI").is_some_and(|v| v == "1");
            let use_gui =
                !force_tui && gui_add::available() && io::IsTerminal::is_terminal(&io::stdin());

            if use_gui {
                let (vaults, initial_idx, allow_tab_switch) = if let Some(database) = database {
                    ensure!(scope.is_none(), "Use either --scope or --database for add");
                    let c = Config {
                        database,
                        key_file,
                        cli: config::DEFAULT_CLI.into(),
                    };
                    (vec![gui_add::single_vault(c)], 0, false)
                } else {
                    let mut vaults = config::list_vaults()?;
                    ensure!(
                        !vaults.is_empty(),
                        "No databases configured yet. Run: kee config --scope life --database /path/to/LIFE.kdbx"
                    );
                    let initial_idx = if let Some(ref target) = target {
                        let resolved = config::resolve_vault(target)?;
                        vaults
                            .iter()
                            .position(|v| v.name == resolved.name)
                            .unwrap_or(0)
                    } else if let Some(scope) = scope {
                        let wanted = scope.to_string();
                        if let Some(pos) = vaults.iter().position(|v| v.name == wanted) {
                            if let Some(kf) = key_file {
                                vaults[pos].config.key_file = Some(kf);
                            }
                            pos
                        } else {
                            let mut c = Config::load(scope)?;
                            if key_file.is_some() {
                                c.key_file = key_file;
                            }
                            vaults.push(config::NamedVault {
                                name: wanted,
                                config: c,
                            });
                            vaults.len() - 1
                        }
                    } else {
                        0
                    };
                    (vaults, initial_idx, bind.is_none())
                };

                let gui_alias = if let Some(name) = bind {
                    let scope = required_scope()?;
                    let path = scope.catalog_path()?;
                    let source = read::BindSource::new(field, env, attachment_name)?;
                    read::Catalog::check_alias(&path, &vaults[initial_idx].config, &name)?;
                    Some(gui_add::GuiAlias {
                        scope,
                        path,
                        name,
                        source,
                    })
                } else {
                    None
                };

                match gui_add::run(
                    vaults,
                    initial_idx,
                    allow_tab_switch,
                    trash_originals,
                    gui_alias,
                )? {
                    Some(receipt) => {
                        println!(
                            "{} Saved to {} (_inbox) in {:.1}s",
                            style("✓").green(),
                            receipt.vault_name,
                            receipt.elapsed_secs
                        );
                        println!("  Entry  · {}", receipt.saved.entry_id);
                        println!("  Backup · {}", receipt.saved.backup.display());
                        if let Some(alias) = receipt.bound_alias {
                            println!("  Bound  · {alias} → {}", receipt.saved.entry_id);
                        }
                        if receipt.retained_originals > 0 {
                            println!(
                                "  Kept {} original(s) (changed or Trash failed)",
                                receipt.retained_originals
                            );
                        }
                    }
                    None => {
                        eprintln!("Cancelled; nothing was saved.");
                    }
                }
                return Ok(());
            }

            let c = if let Some(database) = database {
                ensure!(scope.is_none(), "Use either --scope or --database for add");
                Config {
                    database,
                    key_file,
                    cli: config::DEFAULT_CLI.into(),
                }
            } else if let Some(target) = target {
                config::resolve_vault(&target)?.config
            } else if let Some(scope) = scope {
                let mut c = Config::load(scope)?;
                if key_file.is_some() {
                    c.key_file = key_file;
                }
                c
            } else {
                ensure!(
                    io::IsTerminal::is_terminal(&io::stdin())
                        && io::IsTerminal::is_terminal(&io::stderr()),
                    "Choose a database (`kee add 1`, --scope life, --scope tech) or run `kee add` in an interactive Terminal"
                );
                let vaults = config::list_vaults()?;
                ensure!(
                    !vaults.is_empty(),
                    "No databases configured yet. Run: kee config --scope life --database /path/to/LIFE.kdbx"
                );
                if vaults.len() == 1 {
                    vaults[0].config.clone()
                } else {
                    let items: Vec<(String, String)> = vaults
                        .iter()
                        .map(|v| {
                            let fname = v
                                .config
                                .database
                                .file_name()
                                .map(|f| f.to_string_lossy().into_owned())
                                .unwrap_or_else(|| v.config.database.display().to_string());
                            (v.name.clone(), fname)
                        })
                        .collect();
                    let Some(idx) = ui::pick_numbered("Add entry — pick database", &items)?
                    else {
                        bail!("Cancelled; nothing was saved");
                    };
                    vaults[idx].config.clone()
                }
            };
            let alias = if let Some(name) = bind {
                let scope = required_scope()?;
                let path = scope.catalog_path()?;
                let source = read::BindSource::new(field, env, attachment_name)?;
                read::Catalog::check_alias(&path, &c, &name)?;
                Some(draft::Alias {
                    scope,
                    path,
                    name,
                    source,
                })
            } else {
                None
            };
            draft::add(&c, trash_originals, alias)?;
        }
        Commands::Doctor => {
            let c = Config::load(required_scope()?)?;
            c.validate()?;
            let status = std::process::Command::new(&c.cli)
                .arg("--version")
                .stdout(std::process::Stdio::null())
                .status()
                .context("Cannot run KeePassXC CLI")?;
            ensure!(status.success(), "KeePassXC CLI failed to start");
            println!(
                "kee {} · macOS {}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::ARCH
            );
            println!("Database: {}", c.database.display());
            println!("KeePassXC CLI: available");
            println!(
                "GUI: {}",
                match vault::gui_status() {
                    vault::GuiStatus::Running => "open; save and quit before adding",
                    vault::GuiStatus::Closed => "closed",
                    vault::GuiStatus::Unknown => "unknown (process check restricted)",
                }
            );
            println!("No database unlock or secret reads performed.");
        }
        Commands::Update => update::run()?,
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("\n  {} {error:#}\n", style("Error").red().bold());
        std::process::exit(1);
    }
}
