#[cfg(target_os = "macos")]
mod macos {
    use anyhow::{Context, Result, ensure};
    use clap::{Parser, Subcommand};
    use kee::{
        read,
        session::{self, Acquisition, Query},
    };
    use keepass::{Database, DatabaseKey, config::KdfConfig};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{
        fs::{self, File},
        io::{BufRead, BufReader, Read, Write},
        os::unix::net::{UnixListener, UnixStream},
        path::{Path, PathBuf},
        time::Duration,
    };

    const ALIASES: [&str; 2] = ["report-token", "report-signing-key"];
    const TIMEOUT: Duration = Duration::from_secs(5);

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    #[derive(Subcommand)]
    enum Command {
        #[cfg(debug_assertions)]
        Broker {
            profile: String,
            #[arg(long)]
            ttl_seconds: u64,
            #[arg(long)]
            desktop_state: Option<PathBuf>,
        },
        Seed {
            root: PathBuf,
            cdhash: String,
            #[arg(long, default_value = "report-service")]
            profile: String,
            #[arg(long = "alias")]
            aliases: Vec<String>,
        },
        Serve {
            socket: PathBuf,
            kee: PathBuf,
            kee_cdhash: String,
            expected: PathBuf,
        },
        Request {
            socket: PathBuf,
            requester: String,
            #[arg(long = "alias")]
            aliases: Vec<String>,
        },
    }

    fn write_json(path: &Path, value: serde_json::Value) -> Result<()> {
        serde_json::to_writer_pretty(File::create_new(path)?, &value)?;
        Ok(())
    }

    fn fingerprint(values: impl IntoIterator<Item = impl AsRef<[u8]>>) -> String {
        let mut digest = Sha256::new();
        for value in values {
            let value = value.as_ref();
            digest.update((value.len() as u64).to_be_bytes());
            digest.update(value);
        }
        format!("{:x}", digest.finalize())
    }

    fn seed(root: &Path, cdhash: &str, profile: &str, aliases: Vec<String>) -> Result<()> {
        let root = root.canonicalize()?;
        let vault = root.join("synthetic.kdbx");
        let password = read::prompt(true)?;
        let mut db = Database::new();
        db.config.kdf_config = KdfConfig::Aes { rounds: 10_000 };
        let mut secrets = serde_json::Map::new();
        let mut values = Vec::new();
        let aliases = if aliases.is_empty() {
            ALIASES.iter().map(|alias| (*alias).to_owned()).collect()
        } else {
            aliases
        };
        for (index, alias) in aliases.iter().enumerate() {
            let value = read::prompt(true)?;
            let mut root_group = db.root_mut();
            let mut entry = root_group.add_entry();
            entry.set_unprotected("Title", alias);
            entry.set_protected("Input", value.as_str());
            secrets.insert(
                alias.to_string(),
                json!({
                    "entry_uuid": entry.id().uuid().to_string(),
                    "env": format!("REPORT_TOKEN_{index}"),
                    "description": "Synthetic session credential"
                }),
            );
            values.push(value);
        }
        db.save(
            &mut File::create_new(&vault)?,
            DatabaseKey::new().with_password(password.as_str()),
        )?;
        writeln!(
            File::create_new(root.join("expected"))?,
            "{}",
            fingerprint(values.iter().map(|value| value.as_bytes()))
        )?;
        write_json(
            &root.join("config.json"),
            json!({
                "scopes": {"tech": {"database": vault, "cli": "/usr/bin/true"}}
            }),
        )?;
        write_json(
            &root.join("access.json"),
            json!({"version": 1, "database": vault, "secrets": secrets}),
        )?;
        write_json(
            &root.join("session-profiles.json"),
            json!({
                "version": 1,
                "profiles": {(profile): {"cdhash": cdhash, "aliases": aliases}}
            }),
        )
    }

    fn read_line(stream: &UnixStream) -> Result<String> {
        let mut line = String::new();
        BufReader::new(stream.take(4096)).read_line(&mut line)?;
        ensure!(line.ends_with('\n'), "Incomplete fixture request");
        Ok(line)
    }

    fn serve(socket: &Path, kee: &Path, kee_cdhash: &str, expected: &Path) -> Result<()> {
        let expected = fs::read_to_string(expected)?;
        let listener = UnixListener::bind(socket)?;
        for connection in listener.incoming() {
            let mut socket = connection?;
            socket.set_read_timeout(Some(TIMEOUT))?;
            socket.set_write_timeout(Some(TIMEOUT))?;
            let result = read_line(&socket)
                .and_then(|line| Ok(serde_json::from_str::<Query>(&line)?))
                .and_then(|query| session::acquire(kee, kee_cdhash, &query));
            let response = match result {
                Ok(Acquisition::Pending) => "pending",
                Ok(Acquisition::Denied) => "denied",
                Ok(Acquisition::Ready(values))
                    if fingerprint(values.iter().map(|value| value.as_slice()))
                        == expected.trim() =>
                {
                    "ok"
                }
                Ok(Acquisition::Ready(_)) | Err(_) => "unavailable",
            };
            let _ = writeln!(socket, "{response}");
        }
        Ok(())
    }

    pub fn run() -> Result<()> {
        read::disable_core_dumps()?;
        match Cli::parse().command {
            #[cfg(debug_assertions)]
            Command::Broker {
                profile,
                ttl_seconds,
                desktop_state,
            } => session::serve_fixture(&profile, ttl_seconds, desktop_state.as_deref()),
            Command::Seed {
                root,
                cdhash,
                profile,
                aliases,
            } => seed(&root, &cdhash, &profile, aliases),
            Command::Serve {
                socket,
                kee,
                kee_cdhash,
                expected,
            } => serve(&socket, &kee, &kee_cdhash, &expected),
            Command::Request {
                socket,
                requester,
                aliases,
            } => {
                let mut socket = UnixStream::connect(socket).context("Fixture is unavailable")?;
                socket.set_read_timeout(Some(TIMEOUT))?;
                socket.set_write_timeout(Some(TIMEOUT))?;
                let aliases = if aliases.is_empty() {
                    ALIASES.iter().map(|alias| (*alias).to_owned()).collect()
                } else {
                    aliases
                };
                serde_json::to_writer(&mut socket, &Query { requester, aliases })?;
                socket.write_all(b"\n")?;
                print!("{}", read_line(&socket)?);
                Ok(())
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn main() -> anyhow::Result<()> {
    macos::run()
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("The Kee session fixture requires macOS.");
}
