mod transfer;
mod update;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use console::{Term, style};
use crossterm::{
    cursor::MoveToColumn,
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind,
        KeyModifiers,
    },
    execute, queue,
    terminal::{Clear, ClearType, disable_raw_mode, enable_raw_mode, size},
};
use dialoguer::{Input, Select, theme::ColorfulTheme};
use kee::{
    config::{self, Config, Scope},
    input::{self, Payload},
    read,
    vault::{self, Draft},
};
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Write},
    path::PathBuf,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Parser)]
#[command(
    version,
    about = "Local capture and selected credential delivery for KeePass",
    after_help = "Secrets are entered locally and hidden. Files are attached whole, then moved to Trash after verified save."
)]
struct Cli {
    /// Select the personal (life) or developer (tech) database
    #[arg(long, global = true, value_enum)]
    scope: Option<Scope>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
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
        /// Exact KeePass attribute name
        #[arg(long, default_value = "Input")]
        field: String,
        /// Environment variable supplied to the consumer
        #[arg(long)]
        env: String,
        /// Metadata-only access catalog (defaults to the scope catalog)
        #[arg(long)]
        catalog: Option<PathBuf>,
    },
    #[command(name = "__read-unlock", hide = true)]
    ReadUnlock {
        #[arg(long)]
        socket: PathBuf,
    },
    /// Add protected text or file attachments through a short dialogue
    Add {
        /// Use another database for this entry
        #[arg(long)]
        database: Option<PathBuf>,
        #[arg(long)]
        key_file: Option<PathBuf>,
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
    /// Install the latest private GitHub release (requires authenticated gh)
    Update,
}

struct TerminalGuard;
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stderr(), DisableBracketedPaste);
    }
}

fn render_input(out: &mut impl Write, indicator: &str) -> Result<()> {
    let width = size()?.0.saturating_sub(1) as usize;
    let prompt = format!(
        "  {} {} {indicator}",
        style("4/4").cyan(),
        style("Input ›").bold()
    );
    queue!(out, MoveToColumn(0), Clear(ClearType::UntilNewLine))?;
    write!(out, "{}", console::truncate_str(&prompt, width, ""))?;
    out.flush()?;
    Ok(())
}

fn hidden_input() -> Result<Zeroizing<String>> {
    enable_raw_mode()?;
    let guard = TerminalGuard;
    let mut out = io::stderr().lock();
    execute!(out, EnableBracketedPaste)?;
    render_input(&mut out, "")?;
    let mut text = Zeroizing::new(String::new());
    loop {
        match event::read()? {
            Event::Paste(value) => {
                let value = Zeroizing::new(value);
                text.push_str(&value);
            }
            Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
                KeyCode::Enter => break,
                KeyCode::Esc => bail!("Cancelled; nothing was saved"),
                KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    bail!("Cancelled; nothing was saved")
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    text.zeroize()
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => text.push(c),
                KeyCode::Backspace => {
                    text.pop();
                }
                _ => continue,
            },
            Event::Resize(_, _) => (),
            _ => continue,
        }
        let count = text.chars().count();
        let mut mask = "*".repeat(count.min(16));
        if count > 16 {
            mask.push_str(&format!(" ({count} characters)"));
        }
        render_input(&mut out, &mask)?;
    }
    render_input(&mut out, "[hidden]")?;
    drop(out);
    drop(guard);
    eprintln!();
    Ok(text)
}

fn add(config: &Config) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "kee add needs an interactive Terminal. Secret arguments and piped input are not accepted"
    );
    config.validate()?;
    let theme = ColorfulTheme::default();
    eprintln!(
        "\n  {} {}\n",
        style("kee").bold().cyan(),
        style("· add to _inbox").dim()
    );
    eprintln!("  {}\n", style(config.database.display()).dim());
    let title: String = Input::with_theme(&theme)
        .with_prompt("1/4  Name")
        .validate_with(|s: &String| -> Result<(), &str> {
            if s.trim().is_empty() || s.chars().any(char::is_control) {
                Err("Enter a short name without control characters")
            } else {
                Ok(())
            }
        })
        .interact_text()?;
    let username: String = Input::with_theme(&theme)
        .with_prompt("2/4  Username · optional")
        .allow_empty(true)
        .interact_text()?;
    let url: String = Input::with_theme(&theme)
        .with_prompt("3/4  URL · optional")
        .allow_empty(true)
        .validate_with(|url: &String| -> Result<(), &str> {
            if url.chars().any(char::is_control) {
                Err("Enter a URL without control characters")
            } else {
                Ok(())
            }
        })
        .interact_text()?;
    eprintln!(
        "\n  {}",
        style("Paste text or drag one or more files, then press Enter.").dim()
    );
    eprintln!(
        "  {}\n",
        style("Input is masked. Backspace edits, Ctrl+U clears, Esc cancels.").dim()
    );
    let payload = loop {
        match input::parse(hidden_input()?) {
            Ok(value) => break value,
            Err(error) => eprintln!("  {} {error}\n", style("!").yellow()),
        }
    };
    let draft = Draft {
        title: title.trim().to_owned(),
        username,
        url: url.trim().to_owned(),
        payload,
    };
    eprintln!();
    match &draft.payload {
        Payload::Text(_) => eprintln!("  {} Protected field: Input", style("✓").green()),
        Payload::Files(files) => eprintln!(
            "  {} {} attachment(s) · originals go to Trash after verification",
            style("✓").green(),
            files.len()
        ),
    }
    if vault::gui_running()? {
        eprintln!("\n  Save and quit KeePassXC/KeePassium (Cmd+Q). Press Enter to continue.");
        loop {
            Term::stderr().read_line()?;
            if !vault::gui_running()? {
                break;
            }
        }
    }
    eprintln!();
    let password = Zeroizing::new(rpassword::prompt_password("  Database password › ")?);
    ensure!(!password.is_empty(), "Password is empty; nothing was saved");
    eprintln!("\n  {}", style("Saving and verifying…").dim());
    let started = Instant::now();
    let saved = vault::save(
        config,
        &draft,
        &password,
        &config::state_dir()?.join("backups"),
    )?;
    let elapsed = started.elapsed().as_secs_f64();
    let retained = vault::trash_sources(&draft);
    eprintln!(
        "\n  {} {} {}\n",
        style("Saved").bold().green(),
        style("→ _inbox").bold(),
        style(format!("· {elapsed:.1}s to save and verify")).dim()
    );
    eprintln!("  {} {}", style("Entry").dim(), saved.entry_id);
    eprintln!(
        "  {} {}",
        style("Encrypted backup").dim(),
        saved.backup.display()
    );
    if !retained.is_empty() {
        eprintln!(
            "\n  {} Saved successfully; {} source file(s) were kept because they changed or Trash failed.",
            style("!").yellow(),
            retained.len()
        );
        eprintln!("  Review the attachments and move originals manually. Do not repeat the add.");
    }
    eprintln!();
    Ok(())
}

fn run() -> Result<()> {
    ensure!(cfg!(target_os = "macos"), "kee supports macOS only");
    let Cli { scope, command } = Cli::parse();
    let required_scope = || scope.context("Choose a database with --scope life or --scope tech");
    match command {
        Commands::Read {
            names,
            catalog,
            list,
            identify,
            terminal,
            password_stdin,
            timeout_seconds,
            command,
        } => {
            read::disable_core_dumps()?;
            let (catalog, config) = if let Some(scope) = scope {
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
                (catalog, config)
            } else {
                let path = catalog
                    .context("Choose --scope life, --scope tech, or an explicit --catalog")?;
                let catalog = read::Catalog::load(&path)?;
                let config = catalog.config();
                (catalog, config)
            };
            if list {
                ensure!(
                    command.is_empty(),
                    "--list does not accept a consumer command"
                );
                catalog.list();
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
            let data = if terminal {
                read::terminal_values(
                    config,
                    selection.clone(),
                    identify,
                    Duration::from_secs(timeout_seconds),
                )?
            } else {
                let password = read::prompt(password_stdin)?;
                read::selected_values(&config, &selection, identify, &password)?
            };
            if identify {
                let id = uuid::Uuid::parse_str(std::str::from_utf8(&data[0])?)
                    .context("Unexpected entry identifier")?;
                println!("{id}");
            } else {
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
            let config = Config::load(scope)?;
            let catalog = read::Catalog::load(&scope.catalog_path()?)?;
            ensure!(
                catalog.database.canonicalize()? == config.database.canonicalize()?,
                "Access catalog belongs to a different database"
            );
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
                read::terminal_values(config, selection, false, Duration::from_secs(300))?
            } else {
                let password = read::prompt(false)?;
                read::selected_values(&config, &selection, false, &password)?
            };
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
            catalog,
        } => {
            read::disable_core_dumps()?;
            let scope = required_scope()?;
            let config = Config::load(scope)?;
            let path = match catalog {
                Some(path) => path,
                None => scope.catalog_path()?,
            };
            let theme = ColorfulTheme::default();
            let query: String = Input::with_theme(&theme)
                .with_prompt("Search entry titles and groups")
                .allow_empty(true)
                .interact_text()?;
            let entries = {
                let password = read::prompt(false)?;
                read::matching_entries(&config, &password, &query, &field)?
            };
            ensure!(
                !entries.is_empty(),
                "No matching entries with the requested field"
            );
            let labels: Vec<_> = entries
                .iter()
                .map(|entry| format!("{}  [{}]", entry.path, entry.id))
                .collect();
            let choice = Select::with_theme(&theme)
                .with_prompt("Choose the entry to bind")
                .items(&labels)
                .interact_opt()?
                .context("Cancelled; no binding saved")?;
            let entry = &entries[choice];
            read::Catalog::bind(
                &path,
                &config,
                &alias,
                read::Binding {
                    entry: String::new(),
                    entry_uuid: Some(entry.id.to_string()),
                    field,
                    description: format!("Credential for {alias}"),
                    env: Some(env),
                    attachment: None,
                },
            )?;
            println!("Bound {alias} → {}", entry.id);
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
        Commands::Add { database, key_file } => {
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
            add(&c)?;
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
