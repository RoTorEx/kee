use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    fmt, fs, io,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub const DEFAULT_CLI: &str = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli";
pub const DEFAULT_BROKER_TTL_SECONDS: u64 = 14_400;
pub const MAX_BROKER_TTL_SECONDS: u64 = 43_200;

fn default_broker_ttl() -> u64 {
    DEFAULT_BROKER_TTL_SECONDS
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BrokerSettings {
    #[serde(default = "default_broker_ttl")]
    pub ttl_seconds: u64,
    #[serde(default = "default_true")]
    pub revoke_on_screen_lock: bool,
    #[serde(default = "default_true")]
    pub touch_id_for_per_request: bool,
}

impl Default for BrokerSettings {
    fn default() -> Self {
        Self {
            ttl_seconds: DEFAULT_BROKER_TTL_SECONDS,
            revoke_on_screen_lock: true,
            touch_id_for_per_request: true,
        }
    }
}

impl BrokerSettings {
    pub fn load_from(dir: &Path) -> Result<Self> {
        let document = config_document_from(dir)?;
        let Some(raw) = document.get("broker") else {
            return Ok(Self::default());
        };
        let settings: Self = serde_json::from_value(raw.clone())
            .context("Invalid broker settings in config.json")?;
        ensure!(
            (1..=MAX_BROKER_TTL_SECONDS).contains(&settings.ttl_seconds),
            "broker.ttl_seconds must be between 1 and {MAX_BROKER_TTL_SECONDS}"
        );
        Ok(settings)
    }

    pub fn save_to(&self, dir: &Path) -> Result<PathBuf> {
        ensure!(
            (1..=MAX_BROKER_TTL_SECONDS).contains(&self.ttl_seconds),
            "broker.ttl_seconds must be between 1 and {MAX_BROKER_TTL_SECONDS}"
        );
        private_dir(dir)?;
        let lock = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(dir.join(".config.lock"))?;
        FileExt::lock_exclusive(&lock)?;
        let mut document = config_document_from(dir)?;
        document.insert("broker".into(), serde_json::to_value(self)?);
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer_pretty(&mut file, &document)?;
        file.as_file().sync_all()?;
        let path = dir.join("config.json");
        file.persist(&path)?;
        Ok(path)
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Scope {
    Life,
    Tech,
}

impl Scope {
    fn label(self) -> &'static str {
        match self {
            Self::Life => "life",
            Self::Tech => "tech",
        }
    }

    fn previous_label(self) -> &'static str {
        match self {
            Self::Life => "one",
            Self::Tech => "rest",
        }
    }

    pub fn catalog_path(self) -> Result<PathBuf> {
        let dir = state_dir()?;
        match self {
            Self::Life => {
                let path = dir.join("access-life.json");
                let previous = dir.join("access-one.json");
                if !path.try_exists()? && previous.try_exists()? {
                    return Ok(previous);
                }
                Ok(path)
            }
            Self::Tech => Ok(dir.join("access.json")),
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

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
    if let Some(path) = std::env::var_os("KEE_HOME").filter(|path| !path.is_empty()) {
        let path = PathBuf::from(path);
        ensure!(path.is_absolute(), "KEE_HOME must be an absolute path");
        return Ok(path);
    }
    let home = home()?;
    let public = home.join(".kee");
    let toolbelt = home.join(".toolbelt/kee");
    if let Ok(executable) = std::env::current_exe().and_then(|path| path.canonicalize())
        && let Some(bin) = executable.parent().filter(|dir| dir.ends_with("bin"))
        && let Some(root) = bin.parent()
        && (root == public
            || root == toolbelt
            || root
                .join(".kee-install")
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.is_file()))
    {
        return Ok(root.to_path_buf());
    }
    if toolbelt.is_dir() {
        return Ok(toolbelt);
    }
    Ok(public)
}

pub fn private_dir(path: &std::path::Path) -> Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn config_document() -> Result<Map<String, Value>> {
    config_document_from(&state_dir()?)
}

fn config_document_from(dir: &Path) -> Result<Map<String, Value>> {
    match fs::read(dir.join("config.json")) {
        Ok(raw) => serde_json::from_slice(&raw).context("Invalid kee configuration"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Map::new()),
        Err(error) => Err(error).context("Cannot read kee configuration"),
    }
}

pub fn release_repo() -> Result<String> {
    let document = config_document()?;
    let repo = match document.get("release_repo") {
        Some(value) => value.as_str().context("release_repo must be a string")?,
        None => env!("CARGO_PKG_REPOSITORY")
            .strip_prefix("https://github.com/")
            .context("Missing GitHub release repository in Cargo.toml")?,
    };
    let valid_component = |part: &str| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    ensure!(
        repo.split_once('/')
            .is_some_and(|(owner, name)| valid_component(owner) && valid_component(name)),
        "release_repo must be a GitHub OWNER/REPOSITORY"
    );
    Ok(repo.to_owned())
}

impl Config {
    pub fn load(scope: Scope) -> Result<Self> {
        Self::load_from(&state_dir()?, scope)
    }

    pub fn load_from(dir: &Path, scope: Scope) -> Result<Self> {
        let document = config_document_from(dir)?;
        let selected = document
            .get("scopes")
            .and_then(|scopes| {
                scopes
                    .get(scope.label())
                    .or_else(|| scopes.get(scope.previous_label()))
            })
            .with_context(|| {
                format!("Configure this scope first with kee config --scope {scope} --database /path/to/database.kdbx")
            })?;
        serde_json::from_value(selected.clone()).context("Invalid database scope configuration")
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_vault()?;
        ensure!(
            self.cli.is_file(),
            "Install KeePassXC in /Applications or set --cli"
        );
        Ok(())
    }

    pub fn validate_vault(&self) -> Result<()> {
        ensure!(self.database.is_file(), "Database file does not exist");
        if let Some(path) = &self.key_file {
            ensure!(path.is_file(), "Key file does not exist");
        }
        Ok(())
    }

    pub fn save(&mut self, scope: Scope) -> Result<()> {
        self.validate()?;
        self.database = self.database.canonicalize()?;
        if let Some(path) = &self.key_file {
            self.key_file = Some(path.canonicalize()?);
        }
        self.cli = self.cli.canonicalize()?;
        let dir = state_dir()?;
        private_dir(&dir)?;
        let lock = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(dir.join(".config.lock"))?;
        FileExt::lock_exclusive(&lock)?;
        let mut document = config_document()?;
        let scopes = document
            .entry("scopes")
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .context("Invalid database scopes configuration")?;
        scopes.insert(scope.label().into(), serde_json::to_value(&*self)?);
        scopes.remove(scope.previous_label());
        let mut file = tempfile::NamedTempFile::new_in(&dir)?;
        serde_json::to_writer_pretty(&mut file, &document)?;
        file.as_file().sync_all()?;
        file.persist(dir.join("config.json"))?;
        Ok(())
    }
}
