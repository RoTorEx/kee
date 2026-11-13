mod update;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use console::{Term, style};
use crossterm::{
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind,
        KeyModifiers,
    },
    execute,
    terminal::{disable_raw_mode, enable_raw_mode},
};
use dialoguer::{Input, theme::ColorfulTheme};
use kee::{
    config::{self, Config},
    input::{self, Payload},
    vault::{self, Draft},
};
use std::{
    io::{self, IsTerminal, Write},
    path::PathBuf,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "A small, private inbox for your KeePass database",
    after_help = "Secrets are entered locally and hidden. Files are attached whole, then moved to Trash after verified save."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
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

fn hidden_input() -> Result<Zeroizing<String>> {
    eprint!("  {} {} ", style("3/3").cyan(), style("Input ›").bold());
    io::stderr().flush()?;
    enable_raw_mode()?;
    let guard = TerminalGuard;
    execute!(io::stderr(), EnableBracketedPaste)?;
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
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => text.clear(),
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => text.push(c),
                KeyCode::Backspace => {
                    text.pop();
                }
                _ => (),
            },
            _ => (),
        }
    }
    drop(guard);
    eprintln!("{}", style("[hidden]").dim());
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
        .with_prompt("1/3  Name")
        .validate_with(|s: &String| -> Result<(), &str> {
            if s.trim().is_empty() || s.chars().any(char::is_control) {
                Err("Enter a short name without control characters")
            } else {
                Ok(())
            }
        })
        .interact_text()?;
    let username: String = Input::with_theme(&theme)
        .with_prompt("2/3  Username · optional")
        .allow_empty(true)
        .interact_text()?;
    eprintln!(
        "\n  {}",
        style("Paste text or drag one or more files, then press Enter.").dim()
    );
    eprintln!(
        "  {}\n",
        style("Input is hidden. Pasted multiline text is supported. Esc cancels.").dim()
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
    while vault::gui_running()? {
        eprintln!("\n  Save and quit KeePassXC/KeePassium (Cmd+Q). Press Enter to continue.");
        Term::stderr().read_line()?;
    }
    eprintln!();
    let password = Zeroizing::new(rpassword::prompt_password("  Database password › ")?);
    ensure!(!password.is_empty(), "Password is empty; nothing was saved");
    eprintln!("\n  {}", style("Saving and verifying…").dim());
    let saved = vault::save(
        config,
        &draft,
        &password,
        &config::state_dir()?.join("backups"),
    )?;
    let retained = vault::trash_sources(&draft);
    eprintln!(
        "\n  {} {}\n",
        style("Saved").bold().green(),
        style("→ _inbox").bold()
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
    match Cli::parse().command {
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
            c.save()?;
            eprintln!(
                "{} Database configured: {}",
                style("✓").green(),
                c.database.display()
            );
        }
        Commands::Add { database, key_file } => {
            let c = if let Some(database) = database {
                Config {
                    database,
                    key_file,
                    cli: config::DEFAULT_CLI.into(),
                }
            } else {
                let mut c = Config::load()?;
                if key_file.is_some() {
                    c.key_file = key_file;
                }
                c
            };
            add(&c)?;
        }
        Commands::Doctor => {
            let c = Config::load()?;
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
