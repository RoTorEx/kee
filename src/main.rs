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
    input, read,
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
    after_help = "Secrets are entered locally and hidden. Attachments are copied whole and originals are kept by default."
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
        /// Show where each listed alias reads from and delivers its value
        #[arg(long, requires = "list")]
        details: bool,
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

struct TerminalGuard;
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stderr(), DisableBracketedPaste);
    }
}

fn render_input(out: &mut impl Write, label: &str, indicator: &str) -> Result<()> {
    let width = size()?.0.saturating_sub(1) as usize;
    let prompt = format!("  {} {indicator}", style(label).bold());
    queue!(out, MoveToColumn(0), Clear(ClearType::UntilNewLine))?;
    write!(out, "{}", console::truncate_str(&prompt, width, ""))?;
    out.flush()?;
    Ok(())
}

fn hidden_input(label: &str) -> Result<Option<Zeroizing<String>>> {
    enable_raw_mode()?;
    let guard = TerminalGuard;
    let mut out = io::stderr().lock();
    execute!(out, EnableBracketedPaste)?;
    render_input(&mut out, label, "")?;
    let mut text = Zeroizing::new(String::new());
    let accepted = loop {
        match event::read()? {
            Event::Paste(value) => {
                let value = Zeroizing::new(value);
                text.push_str(&value);
            }
            Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
                KeyCode::Enter => break true,
                KeyCode::Esc => break false,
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
        render_input(&mut out, label, &mask)?;
    };
    let indicator = if accepted { "[hidden]" } else { "[cancelled]" };
    render_input(&mut out, label, indicator)?;
    drop(out);
    drop(guard);
    eprintln!();
    Ok(accepted.then_some(text))
}

fn entry_overview(config: &Config, draft: &Draft, trash_originals: bool) -> String {
    let mut lines = vec![
        "Entry overview".into(),
        format!("  {} → _inbox → {}", config.database.display(), draft.title),
    ];
    for (field, value, protected) in draft.fields() {
        if field == "UserName" && value.is_empty() {
            continue;
        }
        let source = match field {
            "Title" => "Name",
            "UserName" => "Username",
            "URL" => "URL",
            "Password" => "Entry password",
            "Notes" => "Notes",
            _ => "Additional attribute",
        };
        let protection = if protected { " (protected)" } else { "" };
        lines.push(format!("  {source} → {field}{protection}"));
    }
    for file in &draft.attachments {
        lines.push(format!("  File {} → Attachments", file.name));
    }
    if !draft.attachments.is_empty() {
        lines.push(if trash_originals {
            "  Originals go to Trash after verification.".into()
        } else {
            "  Originals stay in place.".into()
        });
    }
    lines.join("\n")
}

fn name_input(theme: &ColorfulTheme, prompt: &str, initial: &str) -> Result<String> {
    let name: String = Input::with_theme(theme)
        .with_prompt(prompt)
        .with_initial_text(initial)
        .report(false)
        .validate_with(|name: &String| {
            if name.trim().is_empty() || name.chars().any(char::is_control) {
                Err("Enter a short name without control characters")
            } else {
                Ok(())
            }
        })
        .interact_text()?;
    Ok(name.trim().to_owned())
}

fn username_input(theme: &ColorfulTheme, prompt: &str, initial: &str) -> Result<String> {
    Ok(Input::with_theme(theme)
        .with_prompt(prompt)
        .with_initial_text(initial)
        .allow_empty(true)
        .report(false)
        .interact_text()?)
}

fn url_input(theme: &ColorfulTheme, prompt: &str, initial: &str) -> Result<String> {
    let url: String = Input::with_theme(theme)
        .with_prompt(prompt)
        .with_initial_text(initial)
        .allow_empty(true)
        .report(false)
        .validate_with(|url: &String| {
            if url.chars().any(char::is_control) {
                Err("Enter a URL without control characters")
            } else {
                Ok(())
            }
        })
        .interact_text()?;
    Ok(url.trim().to_owned())
}

fn select_draft_item(
    theme: &ColorfulTheme,
    prompt: &str,
    items: impl IntoIterator<Item = impl ToString>,
) -> Result<Option<usize>> {
    Ok(Select::with_theme(theme)
        .with_prompt(prompt)
        .item("Back")
        .items(items)
        .default(0)
        .report(false)
        .interact_opt()?
        .and_then(|index| index.checked_sub(1)))
}

fn edit_draft_field(theme: &ColorfulTheme, draft: &mut Draft) -> Result<()> {
    let standard = ["Name", "Username", "URL", "Entry password"];
    let items = standard.into_iter().map(str::to_owned).chain(
        draft
            .attributes
            .keys()
            .map(|name| format!("Attribute · {name}")),
    );
    match select_draft_item(theme, "Edit which field?", items)? {
        Some(0) => draft.title = name_input(theme, "Edit name", &draft.title)?,
        Some(1) => draft.username = username_input(theme, "Edit username", &draft.username)?,
        Some(2) => draft.url = url_input(theme, "Edit URL", &draft.url)?,
        Some(3) => {
            eprintln!("  Enter a new password. Enter on an empty field clears it and Esc returns.");
            if let Some(password) = hidden_input("New entry password ›")? {
                draft.password = password;
            }
        }
        Some(index) => {
            let (name, value) = draft
                .attributes
                .iter_mut()
                .nth(index - standard.len())
                .context("Selected attribute is unavailable")?;
            eprintln!("  Attribute · {name}");
            if let Some(replacement) = hidden_input("New protected value ›")? {
                *value = replacement;
            }
        }
        None => (),
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ReviewAction {
    Save,
    AddAttribute,
    AddFiles,
    EditNotes,
    EditField,
    RemoveAttribute,
    RemoveFile,
    Cancel,
}

fn review(config: &Config, draft: &mut Draft, trash_originals: bool) -> Result<()> {
    use ReviewAction::*;

    let theme = ColorfulTheme::default();
    loop {
        let mut actions = vec![
            (Save, "Save entry"),
            (AddAttribute, "Add additional attribute"),
            (AddFiles, "Add attachments"),
            (EditNotes, "Add or edit notes"),
            (EditField, "Edit field"),
        ];
        if !draft.attributes.is_empty() {
            actions.push((RemoveAttribute, "Remove attribute"));
        }
        if !draft.attachments.is_empty() {
            actions.push((RemoveFile, "Remove attachment"));
        }
        actions.push((Cancel, "Cancel"));
        let action = Select::with_theme(&theme)
            .with_prompt(entry_overview(config, draft, trash_originals))
            .items(actions.iter().map(|(_, label)| label))
            .default(0)
            .report(false)
            .interact_opt()?;
        match action.map(|index| actions[index].0) {
            Some(Save) => return Ok(()),
            Some(AddAttribute) => {
                let name: String = Input::with_theme(&theme)
                    .with_prompt("Attribute name · Enter to return")
                    .allow_empty(true)
                    .validate_with(|value: &String| -> Result<(), &str> {
                        let name = value.trim();
                        if name.is_empty()
                            || (vault::is_attribute_name(name)
                                && !draft.attributes.contains_key(name))
                        {
                            Ok(())
                        } else {
                            Err("Choose a unique name outside the standard KeePass fields")
                        }
                    })
                    .interact_text()?;
                let name = name.trim();
                if !name.is_empty()
                    && let Some(value) = hidden_input("Protected value ›")?
                {
                    draft.attributes.insert(name.into(), value);
                }
            }
            Some(AddFiles) => {
                eprintln!(
                    "  Type paths or drag one or more files. Enter adds them and Esc returns."
                );
                if let Some(paths) = hidden_input("Attachments ›")?
                    && let Err(error) = input::add_attachments(&mut draft.attachments, &paths)
                {
                    eprintln!("  {} {error}", style("!").yellow());
                }
            }
            Some(EditNotes) => {
                eprintln!("  Paste notes. Enter on an empty field clears them and Esc returns.");
                if let Some(notes) = hidden_input("Notes ›")? {
                    draft.notes = notes;
                }
            }
            Some(EditField) => edit_draft_field(&theme, draft)?,
            Some(RemoveAttribute) => {
                if let Some(index) =
                    select_draft_item(&theme, "Remove which attribute?", draft.attributes.keys())?
                {
                    let name = draft.attributes.keys().nth(index).cloned();
                    if let Some(name) = name {
                        draft.attributes.remove(&name);
                    }
                }
            }
            Some(RemoveFile) => {
                if let Some(index) = select_draft_item(
                    &theme,
                    "Remove which attachment from the draft?",
                    draft.attachments.iter().map(|file| &file.name),
                )? {
                    draft.attachments.remove(index);
                }
            }
            Some(Cancel) | None => bail!("Cancelled; nothing was saved"),
        }
    }
}

fn add(config: &Config, trash_originals: bool) -> Result<()> {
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
    let title = name_input(&theme, "1/4  Name", "")?;
    let username = username_input(&theme, "2/4  Username · optional", "")?;
    let url = url_input(&theme, "3/4  URL · optional", "")?;
    eprintln!(
        "\n  {}",
        style("Press Enter to skip the entry password.").dim()
    );
    eprintln!(
        "  {}\n",
        style("Input is masked. Backspace edits, Ctrl+U clears, Esc cancels.").dim()
    );
    let password =
        hidden_input("4/4  Entry password ›")?.context("Cancelled; nothing was saved")?;
    let mut draft = Draft {
        title,
        username,
        url,
        password,
        ..Draft::default()
    };
    review(config, &mut draft, trash_originals)?;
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
    if trash_originals {
        let retained = vault::trash_sources(&draft);
        if !retained.is_empty() {
            eprintln!(
                "\n  {} Saved successfully. Kept {} originals because they changed or Trash failed.",
                style("!").yellow(),
                retained.len()
            );
            eprintln!("  Review the saved attachments before moving originals manually.");
        }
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
            details,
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
                if details {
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
        Commands::Add {
            database,
            key_file,
            trash_originals,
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
            add(&c, trash_originals)?;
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
