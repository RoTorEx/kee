mod draft;
mod transfer;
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
    config::{self, Config, Scope},
    mappings, read, ui, vault,
};
use std::{
    ffi::OsString,
    io::{self, Write},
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
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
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
    Audit,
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
    /// Deliver named secrets to one command, without printing values
    Read {
        #[arg(value_name = "NAME", num_args = 1..=8, required_unless_present = "list", conflicts_with = "list")]
        names: Vec<String>,
        /// Explicit metadata-only alias map
        #[arg(long)]
        catalog: Option<PathBuf>,
        /// List configured names and descriptions without unlocking a database
        #[arg(long)]
        list: bool,
        /// Show where each listed alias reads from and delivers its value
        #[arg(long, requires = "list")]
        details: bool,
        /// Emit the metadata-only catalog as JSON
        #[arg(long, requires = "list", conflicts_with = "details")]
        json: bool,
        /// Print only the selected entry UUID for a stable catalog binding
        #[arg(long, conflicts_with = "list")]
        identify: bool,
        /// Request the password in a separate native Terminal window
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
    /// Install one Kee alias as an encrypted systemd credential over SSH
    Transfer {
        /// Credential alias in the scope catalog
        #[arg(long)]
        source: String,
        /// SSH host or user@host (host key must already be trusted)
        #[arg(long)]
        target: String,
        /// systemd credential ID expected by the service
        #[arg(long)]
        credential: String,
        /// Filename in the remote encrypted credential store
        #[arg(long)]
        file: Option<String>,
        /// Request the password in a separate native Terminal window
        #[arg(long)]
        terminal: bool,
    },
    /// Find a vault entry by title or group and bind a persistent alias
    #[command(name = "match")]
    Match {
        alias: String,
        /// Exact KeePass attribute name (defaults to Input)
        #[arg(long, conflicts_with_all = ["attachment", "attachment_name"])]
        field: Option<String>,
        /// Environment variable supplied to the consumer
        #[arg(
            long,
            required_unless_present_any = ["attachment", "attachment_name"],
            conflicts_with_all = ["attachment", "attachment_name"]
        )]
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
        /// Metadata-only access catalog (defaults to the scope catalog)
        #[arg(long)]
        catalog: Option<PathBuf>,
    },
    #[command(name = "__read-unlock", hide = true)]
    ReadUnlock {
        #[arg(long)]
        socket: PathBuf,
    },
    /// Add an entry with optional fields and attachments
    Add {
        /// Use another database for this entry
        #[arg(long)]
        database: Option<PathBuf>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Move attached originals to Trash after a verified save
        #[arg(long)]
        trash_originals: bool,
        /// Bind the verified entry in the selected scope's catalog after Save
        #[arg(long, requires = "scope", conflicts_with_all = ["database", "key_file"])]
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
    /// Choose the existing database; no passwords are saved
    Config {
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long, default_value = config::DEFAULT_CLI)]
        cli: PathBuf,
    },
    /// Check the configured database and KeePassXC installation without unlocking
    Doctor,
    /// Install the latest GitHub release using gh
    Update,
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
    let Cli {
        scope,
        command,
        verbose,
    } = Cli::parse();
    if verbose && let Ok(path) = config::state_dir() {
        eprintln!("Kee state directory: {}", path.display());
    }
    let required_scope = || scope.context("Choose a database with --scope life or --scope tech");
    match command {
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
        Commands::Audit => audit::Log::local()?.print()?,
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
        Commands::Read {
            names,
            catalog,
            list,
            details,
            json,
            identify,
            terminal,
            password_stdin,
            timeout_seconds,
            command,
        } => {
            read::disable_core_dumps()?;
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
            let attempt = if list || identify || command.is_empty() {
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
            let consumer = command.first().map(|program| {
                Path::new(program)
                    .file_name()
                    .unwrap_or(program)
                    .to_string_lossy()
                    .into_owned()
            });
            let data = if terminal {
                read::terminal_values(
                    config,
                    selection.clone(),
                    identify,
                    consumer,
                    Duration::from_secs(timeout_seconds),
                )?
            } else if password_stdin {
                let password = read::prompt(true)?;
                read::selected_values(&config, &selection, identify, &password)?
            } else {
                read::show_unlock(&config, &selection, identify, consumer.as_deref());
                read::interactive_values(&config, &selection, identify)?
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
            terminal,
        } => {
            let destination = transfer::Destination::new(target, credential, file)?;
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
            let mut request = audit::Request::new(
                "transfer",
                scope.to_string(),
                Vec::new(),
                destination.description(),
            );
            request.record_aliases(std::slice::from_ref(&source), |name| {
                loaded
                    .as_ref()
                    .is_ok_and(|(_, catalog)| catalog.secrets.contains_key(name))
            });
            let attempt = Attempt::begin(request)?;
            let (config, catalog) = loaded?;
            let mut binding = catalog
                .secrets
                .get(&source)
                .context("Unknown source alias; use kee read --list")?
                .clone();
            binding.description = format!(
                "Install encrypted credential at {}",
                destination.description()
            );
            read::disable_core_dumps()?;
            eprintln!("Transfer {} → {}", source, destination.description());
            let selection = vec![(source, binding)];
            let data = if terminal {
                read::terminal_values(config, selection, false, None, Duration::from_secs(300))?
            } else {
                read::interactive_values(&config, &selection, false)?
            };
            attempt.authorize()?;
            destination.install(&data[0])?;
            println!(
                "Installed encrypted credential at {}",
                destination.description()
            );
        }
        Commands::Match {
            alias,
            field,
            env,
            attachment: _,
            entry_uuid,
            attachment_name,
            query,
            password_stdin,
            catalog,
        } => {
            read::disable_core_dumps()?;
            let scope = required_scope()?;
            let config = Config::load(scope)?;
            config.validate()?;
            let path = match catalog {
                Some(path) => path,
                None => scope.catalog_path()?,
            };
            let source = read::BindSource::new(field, env, attachment_name)?;
            ensure!(
                !password_stdin || source.is_exact(),
                "A piped binding needs an exact field or --attachment-name"
            );
            read::Catalog::check_alias(&path, &config, &alias)?;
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
            let id = matches.bind(choice, &path, &config, &alias)?;
            println!("Bound {alias} → {id}");
        }
        Commands::ReadUnlock { socket } => read::unlock_helper(&socket)?,
        Commands::Config {
            database,
            key_file,
            cli,
        } => {
            let mut c = Config {
                database,
                key_file,
                cli,
            };
            let scope = required_scope()?;
            c.save(scope)?;
            eprintln!(
                "{} Scope {} configured: {}",
                style("✓").green(),
                scope,
                c.database.display()
            );
        }
        Commands::Add {
            database,
            key_file,
            trash_originals,
            bind,
            attachment_name,
            field,
            env,
        } => {
            let c = if let Some(database) = database {
                ensure!(scope.is_none(), "Use either --scope or --database for add");
                Config {
                    database,
                    key_file,
                    cli: config::DEFAULT_CLI.into(),
                }
            } else {
                let mut c = Config::load(required_scope()?)?;
                if key_file.is_some() {
                    c.key_file = key_file;
                }
                c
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
                if vault::gui_running()? {
                    "open; save and quit before adding"
                } else {
                    "closed"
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
