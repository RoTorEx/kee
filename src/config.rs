use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

pub const DEFAULT_CLI: &str = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli";

#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    pub database: PathBuf,
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    #[serde(default = "default_cli")]
    pub cli: PathBuf,
}

fn default_cli() -> PathBuf {
    DEFAULT_CLI.into()
}

pub fn home() -> Result<PathBuf> {
    Ok(std::env::var_os("HOME").context("HOME is not set")?.into())
}

pub fn state_dir() -> Result<PathBuf> {
    Ok(home()?.join(".toolbelt/kee"))
}

pub fn private_dir(path: &std::path::Path) -> Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

impl Config {
    pub fn load() -> Result<Self> {
        let raw = fs::read(state_dir()?.join("config.json"))
            .context("Choose a database first: kee config --database /path/to/database.kdbx")?;
        serde_json::from_slice(&raw).context("Invalid kee configuration")
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.database.is_file(), "Database file does not exist");
        ensure!(
            self.cli.is_file(),
            "Install KeePassXC in /Applications or set --cli"
        );
        if let Some(path) = &self.key_file {
            ensure!(path.is_file(), "Key file does not exist");
        }
        Ok(())
    }

    pub fn save(&mut self) -> Result<()> {
        self.validate()?;
        self.database = self.database.canonicalize()?;
        if let Some(path) = &self.key_file {
            self.key_file = Some(path.canonicalize()?);
        }
        self.cli = self.cli.canonicalize()?;
        let dir = state_dir()?;
        private_dir(&dir)?;
        let mut file = tempfile::NamedTempFile::new_in(&dir)?;
        serde_json::to_writer_pretty(&mut file, self)?;
        file.as_file().sync_all()?;
        file.persist(dir.join("config.json"))?;
        Ok(())
    }
}
