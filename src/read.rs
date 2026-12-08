//! Read-only selected-secret delivery. This is not a per-entry authorization boundary.

use crate::{
    config::{self, Config},
    vault,
};
use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use keepass::{
    Database, DatabaseKey,
    db::{EntryId, EntryRef},
    error::{DatabaseKeyError, DatabaseOpenError},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, OsString},
    fs::{self, File},
    io::{self, IsTerminal, Read, Write},
    os::fd::AsFd,
    os::unix::{
        ffi::OsStrExt,
        fs::{OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const MAX_FRAME: usize = 1_048_576;
pub(crate) const MAX_VALUE: usize = 65_536;
pub(crate) const MAX_TOTAL: usize = 128 * 1024;
const MAX_BINDINGS: usize = 8;
pub(crate) type Values = Vec<Zeroizing<Vec<u8>>>;
pub type Selection = Vec<(String, Binding)>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    #[serde(default)]
    pub entry: String,
    #[serde(default)]
    pub entry_uuid: Option<String>,
    #[serde(default = "default_field")]
    pub field: String,
    pub description: String,
    #[serde(default)]
    pub env: Option<String>,
    #[serde(default)]
    pub attachment: Option<String>,
}

fn default_field() -> String {
    "Input".into()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub version: u32,
    pub database: PathBuf,
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    #[serde(default = "default_cli")]
    pub cli: PathBuf,
    pub secrets: BTreeMap<String, Binding>,
}

fn default_cli() -> PathBuf {
    config::DEFAULT_CLI.into()
}

fn attachment_bytes(
    config: &Config,
    binding: &Binding,
    password: &str,
    name: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    // --stdout passes binary bytes through QTextStream in KeePassXC 2.8.0.
    // Its file-export path preserves bytes. A private FIFO uses that path but
    // carries payload only in kernel memory, never in a regular plaintext file.
    let dir = tempfile::Builder::new()
        .prefix("kee-attachment-")
        .tempdir_in("/private/tmp")?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let pipe = dir.path().join("payload.pipe");
    let path = CString::new(pipe.as_os_str().as_bytes())?;
    ensure!(
        unsafe { libc::mkfifo(path.as_ptr(), 0o600) } == 0,
        "Cannot create private attachment pipe"
    );
    // Hold one writer until the native process exits, including on lookup error,
    // so reader startup and EOF cannot race an unsuccessful native open.
    let keeper = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&pipe)?;
    let input = fs::File::open(&pipe)?;
    let reader = thread::spawn(move || -> Result<Zeroizing<Vec<u8>>> {
        let mut input = input;
        let mut value = Zeroizing::new(Vec::new());
        let mut buffer = Zeroizing::new([0u8; 4096]);
        let mut oversized = false;
        loop {
            let n = input.read(&mut *buffer)?;
            if n == 0 {
                break;
            }
            if value.len() + n <= MAX_VALUE && !oversized {
                value.extend_from_slice(&buffer[..n]);
            } else {
                // Continue draining: stopping could block the native writer.
                oversized = true;
            }
        }
        ensure!(!oversized, "Selected attachment is too large");
        Ok(value)
    });
    let native = vault::native(
        config,
        "attachment-export",
        &[
            config.database.as_os_str(),
            binding.entry.as_ref(),
            name.as_ref(),
            pipe.as_os_str(),
        ],
        password,
    );
    drop(keeper);
    let data = reader
        .join()
        .map_err(|_| anyhow::anyhow!("Attachment pipe reader failed"))?;
    native?;
    data
}

fn clean(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(char::is_control)
}

fn valid_env_name(env: &str) -> bool {
    !env.is_empty()
        && env
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
}

impl Catalog {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fs::read(path)
            .with_context(|| format!("Cannot read access catalog {}", path.display()))?;
        let catalog: Self = serde_json::from_slice(&bytes).context("Invalid access catalog")?;
        ensure!(catalog.version == 1, "Unsupported dev catalog version");
        ensure!(
            catalog.database.is_absolute() && catalog.cli.is_absolute(),
            "Database and native CLI paths must be absolute"
        );
        if let Some(key) = &catalog.key_file {
            ensure!(key.is_absolute(), "Key file path must be absolute");
        }
        for (name, item) in &catalog.secrets {
            ensure!(
                clean(name) && clean(&item.field) && clean(&item.description),
                "Catalog metadata must be nonempty and contain no control characters"
            );
            if let Some(id) = &item.entry_uuid {
                ensure!(
                    item.entry.is_empty(),
                    "Choose an entry path or UUID, not both"
                );
                parse_id(id)?;
            } else {
                ensure!(
                    clean(&item.entry)
                        && !item.entry.starts_with('/')
                        && !item.entry.ends_with('/')
                        && !item.entry.contains("//"),
                    "Use an exact relative entry path or an entry UUID"
                );
            }
            if let Some(env) = &item.env {
                ensure!(valid_env_name(env), "Invalid environment variable name");
            }
            ensure!(
                item.env.is_some() != item.attachment.is_some(),
                "Choose an env field or a whole attachment-to-stdin binding"
            );
            if let Some(name) = &item.attachment {
                ensure!(clean(name), "Invalid attachment name");
            }
        }
        Ok(catalog)
    }

    pub fn bind_saved(
        path: &Path,
        config: &Config,
        alias: &str,
        mut binding: Binding,
        saved: &vault::Saved,
    ) -> Result<()> {
        binding.entry_uuid = Some(saved.entry_id.to_string());
        Self::bind_verified(path, config, alias, binding, saved.installed_digest)
    }

    pub fn check_alias(path: &Path, config: &Config, alias: &str) -> Result<()> {
        ensure!(
            clean(alias) && !alias.starts_with('-'),
            "Alias must be nonempty, contain no control characters and start without a hyphen"
        );
        ensure!(
            catalog_parent(path).is_dir(),
            "Access catalog directory is missing"
        );
        let lock_path = path.with_extension("json.lock");
        ensure!(
            !lock_path.try_exists()? || lock_path.is_file(),
            "Access catalog lock path must be a regular file"
        );
        if path.try_exists()? {
            Self::load_for_binding(path, config, alias)?;
        }
        Ok(())
    }

    fn load_for_binding(path: &Path, config: &Config, alias: &str) -> Result<Self> {
        let catalog = Self::load(path)?;
        ensure!(
            catalog.database.canonicalize()? == config.database.canonicalize()?,
            "Access catalog belongs to a different database"
        );
        ensure!(!catalog.secrets.contains_key(alias), "Alias already exists");
        Ok(catalog)
    }

    fn bind_verified(
        path: &Path,
        config: &Config,
        alias: &str,
        binding: Binding,
        database_digest: sha2::digest::Output<Sha256>,
    ) -> Result<()> {
        let lock = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path.with_extension("json.lock"))?;
        FileExt::lock_exclusive(&lock)?;
        let mut catalog = if path.try_exists()? {
            Self::load_for_binding(path, config, alias)?
        } else {
            Self {
                version: 1,
                database: config.database.clone(),
                key_file: config.key_file.clone(),
                cli: config.cli.clone(),
                secrets: BTreeMap::new(),
            }
        };
        catalog.secrets.insert(alias.to_owned(), binding);
        let mut file = tempfile::NamedTempFile::new_in(catalog_parent(path))?;
        serde_json::to_writer_pretty(&mut file, &catalog)?;
        Self::load(file.path())?;
        file.as_file().sync_all()?;
        ensure!(
            database_digest == Sha256::digest(fs::read(&config.database)?),
            "Database changed after the source was verified; check the current entry and retry the binding"
        );
        file.persist(path)?;
        Ok(())
    }

    pub fn config(&self) -> Config {
        Config {
            database: self.database.clone(),
            key_file: self.key_file.clone(),
            cli: self.cli.clone(),
        }
    }

    pub fn list(&self) {
        for (name, item) in &self.secrets {
            println!("{name}\t{}\t{}", item.locator(), item.description);
        }
    }

    pub fn list_details(&self) {
        println!("Database {}", self.database.display());
        for (name, binding) in &self.secrets {
            println!("\n{name} · {}", binding.description);
            println!("  Entry {}", binding.locator());
            if let Some(delivery) = binding.delivery() {
                println!("  {delivery}");
            }
        }
    }
}

fn catalog_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

impl Binding {
    pub(crate) fn locator(&self) -> &str {
        self.entry_uuid.as_deref().unwrap_or(&self.entry)
    }

    fn delivery(&self) -> Option<String> {
        if let Some(attachment) = &self.attachment {
            Some(format!("Attachment {attachment} → stdin"))
        } else {
            self.env
                .as_ref()
                .map(|env| format!("Field {} → env {env}", self.field))
        }
    }
}

fn parse_id(id: &str) -> Result<EntryId> {
    let uuid = Uuid::parse_str(id).map_err(|_| anyhow::anyhow!("Invalid entry UUID"))?;
    ensure!(!uuid.is_nil(), "Invalid entry UUID");
    Ok(EntryId::from_uuid(uuid))
}

pub fn validate_selection(selection: &Selection, identify: bool) -> Result<()> {
    ensure!(
        (1..=MAX_BINDINGS).contains(&selection.len()),
        "Select one to eight aliases"
    );
    if identify {
        ensure!(selection.len() == 1, "Identify one alias at a time");
        return Ok(());
    }
    let mut names = BTreeSet::new();
    let mut envs = BTreeSet::new();
    for (name, binding) in selection {
        ensure!(
            names.insert(name),
            "A selected alias appears more than once"
        );
        if let Some(env) = &binding.env {
            ensure!(
                envs.insert(env),
                "Selected aliases must use distinct environment variables"
            );
        } else {
            ensure!(
                selection.len() == 1,
                "An attachment must be delivered alone to stdin"
            );
        }
    }
    Ok(())
}

fn matches_path(database: &Database, entry: &EntryRef<'_>, path: &str) -> bool {
    let mut parts = path.rsplit('/');
    if entry.get_title() != parts.next() {
        return false;
    }
    let mut group_id = entry.parent().id();
    while group_id != database.root().id() {
        let Some(group) = database.group(group_id) else {
            return false;
        };
        if parts.next() != Some(group.name.as_str()) {
            return false;
        }
        let Some(parent) = group.parent() else {
            return false;
        };
        group_id = parent.id();
    }
    parts.next().is_none()
}

fn resolve<'a>(database: &'a Database, binding: &Binding) -> Result<EntryRef<'a>> {
    let entry = if let Some(uuid) = &binding.entry_uuid {
        database
            .entry(parse_id(uuid)?)
            .context("Entry UUID is missing")?
    } else {
        let mut candidates = database
            .iter_all_entries()
            .filter(|entry| matches_path(database, entry, &binding.entry));
        let found = candidates.next().context("Entry path is missing")?;
        ensure!(candidates.next().is_none(), "Entry path is ambiguous");
        found
    };
    ensure!(
        !is_recycled(database, &entry),
        "Entry is in the recycle bin"
    );
    Ok(entry)
}

fn is_recycled(database: &Database, entry: &EntryRef<'_>) -> bool {
    let Some(recycle) = database.recycle_bin() else {
        return false;
    };
    let mut group = Some(entry.parent().id());
    while let Some(parent) = group.and_then(|id| database.group(id)) {
        if parent.id() == recycle.id() {
            return true;
        }
        group = parent.parent().map(|group| group.id());
    }
    false
}

pub enum BindSource {
    Field { field: String, env: String },
    Attachment(Option<String>),
}

impl BindSource {
    pub fn new(
        field: Option<String>,
        env: Option<String>,
        attachment: Option<String>,
    ) -> Result<Self> {
        if let Some(env) = env {
            let field = field.unwrap_or_else(default_field);
            ensure!(
                attachment.is_none() && clean(&field),
                "Choose an exact field name for environment delivery"
            );
            ensure!(valid_env_name(&env), "Invalid environment variable name");
            Ok(Self::Field { field, env })
        } else {
            ensure!(field.is_none(), "A field binding requires --env");
            ensure!(
                attachment.as_ref().is_none_or(|name| clean(name)),
                "Invalid attachment name"
            );
            Ok(Self::Attachment(attachment))
        }
    }

    pub fn description(&self) -> String {
        match self {
            Self::Field { field, env } => format!("Field {field} → env {env}"),
            Self::Attachment(Some(name)) => format!("Attachment {name} → stdin"),
            Self::Attachment(None) => "Attachment → stdin".into(),
        }
    }

    pub fn is_exact(&self) -> bool {
        !matches!(self, Self::Attachment(None))
    }

    fn binding(&self, alias: &str, id: Option<Uuid>, file: Option<&str>) -> Binding {
        let (field, env, attachment) = match self {
            Self::Field { field, env } => (field.clone(), Some(env.clone()), None),
            Self::Attachment(_) => (default_field(), None, file.map(str::to_owned)),
        };
        Binding {
            entry: String::new(),
            entry_uuid: id.map(|id| id.to_string()),
            field,
            description: format!("Credential for {alias}"),
            env,
            attachment,
        }
    }

    pub fn draft_binding(&self, alias: &str, draft: &vault::Draft) -> Result<Binding> {
        let (file, value) = match self {
            Self::Field { field, .. } => {
                let (_, value, _) = draft
                    .fields()
                    .find(|(name, _, _)| *name == field)
                    .context("Fill the field selected for the alias before saving")?;
                (None, value.as_bytes())
            }
            Self::Attachment(name) => {
                let file = if let Some(name) = name {
                    draft
                        .attachments
                        .iter()
                        .find(|file| file.name == *name)
                        .context("Add the named attachment before saving")?
                } else {
                    ensure!(
                        draft.attachments.len() == 1,
                        "Add one attachment or specify --attachment-name for the alias"
                    );
                    &draft.attachments[0]
                };
                (Some(file.name.as_str()), file.bytes.as_slice())
            }
        };
        let binding = self.binding(alias, None, file);
        validate_value(&binding, value)?;
        Ok(binding)
    }
}

pub struct BindChoice {
    pub label: String,
    id: Uuid,
    binding: Binding,
}

pub struct BindMatches {
    pub choices: Vec<BindChoice>,
    pub automatic: bool,
    before: sha2::digest::Output<Sha256>,
}

impl BindMatches {
    pub fn bind(&self, index: usize, path: &Path, config: &Config, alias: &str) -> Result<Uuid> {
        let choice = self
            .choices
            .get(index)
            .context("Select a matching source")?;
        Catalog::bind_verified(path, config, alias, choice.binding.clone(), self.before)?;
        Ok(choice.id)
    }
}

fn entry_path(database: &Database, entry: &EntryRef<'_>) -> Result<String> {
    let mut parts = vec![entry.get_title().unwrap_or("(untitled)").to_owned()];
    let mut group_id = entry.parent().id();
    while group_id != database.root().id() {
        let group = database.group(group_id).context("Missing entry group")?;
        parts.push(group.name.clone());
        group_id = group.parent().context("Missing parent group")?.id();
    }
    parts.reverse();
    Ok(parts
        .join(" / ")
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect())
}

fn choice(binding: Binding, id: Uuid, path: &str) -> BindChoice {
    let target = binding.delivery().unwrap_or_default();
    BindChoice {
        label: format!("{path} · {target}  [{id}]"),
        id,
        binding,
    }
}

fn choices_for_entry(
    source: &BindSource,
    alias: &str,
    path: &str,
    entry: &EntryRef<'_>,
    strict: bool,
) -> Result<Vec<BindChoice>> {
    let id = entry.id().uuid();
    if let BindSource::Field { field, .. } = source {
        let Some(value) = entry.get(field) else {
            ensure!(!strict, "Selected field is missing");
            return Ok(Vec::new());
        };
        let binding = source.binding(alias, Some(id), None);
        if let Err(error) = validate_value(&binding, value.as_bytes()) {
            if strict {
                return Err(error);
            }
            return Ok(Vec::new());
        }
        return Ok(vec![choice(binding, id, path)]);
    }
    if let BindSource::Attachment(Some(name)) = source {
        let file = entry
            .attachment_by_name(name)
            .context("Selected attachment is missing")?;
        let binding = source.binding(alias, Some(id), Some(name));
        validate_value(&binding, file.data.as_slice())?;
        return Ok(vec![choice(binding, id, path)]);
    }
    Ok(entry
        .attachments_named()
        .filter_map(|(name, file)| {
            if !clean(name) {
                return None;
            }
            let binding = source.binding(alias, Some(id), Some(name));
            validate_value(&binding, file.data.as_slice()).ok()?;
            Some(choice(binding, id, path))
        })
        .collect())
}

pub fn match_bindings(
    config: &Config,
    password: &str,
    alias: &str,
    id: Option<Uuid>,
    source: &BindSource,
) -> Result<BindMatches> {
    let (database, before) = open_database(config, password)?;
    let (mut choices, automatic) = if let Some(id) = id {
        let entry = database
            .entry(parse_id(&id.to_string())?)
            .context("Entry UUID is missing")?;
        ensure!(
            !is_recycled(&database, &entry),
            "Entry is in the recycle bin"
        );
        let automatic = source.is_exact() || entry.attachments_named().count() == 1;
        (
            choices_for_entry(source, alias, &entry_path(&database, &entry)?, &entry, true)?,
            automatic,
        )
    } else {
        let mut choices = Vec::new();
        for entry in database
            .iter_all_entries()
            .filter(|entry| !is_recycled(&database, entry))
        {
            choices.extend(choices_for_entry(
                source,
                alias,
                &entry_path(&database, &entry)?,
                &entry,
                false,
            )?);
        }
        (choices, false)
    };
    choices.sort_by(|left, right| left.label.cmp(&right.label));
    ensure!(
        before == Sha256::digest(fs::read(&config.database)?),
        "Database changed during lookup; retry"
    );
    Ok(BindMatches {
        choices,
        automatic,
        before,
    })
}

fn open_database(
    config: &Config,
    password: &str,
) -> Result<(Database, sha2::digest::Output<Sha256>)> {
    config.validate()?;
    let bytes = fs::read(&config.database)?;
    let digest = Sha256::digest(&bytes);
    let mut key = DatabaseKey::new().with_password(password);
    if let Some(path) = &config.key_file {
        key = key
            .with_keyfile(&mut File::open(path)?)
            .map_err(|_| anyhow::anyhow!("Cannot read key file"))?;
    }
    let database = Database::open(&mut bytes.as_slice(), key).map_err(|error| match error {
        DatabaseOpenError::Key(error @ DatabaseKeyError::IncorrectKey) => anyhow::Error::new(error)
            .context("Cannot open database with the supplied unlock factors"),
        _ => anyhow::anyhow!("Cannot open database with the supplied unlock factors"),
    })?;
    Ok((database, digest))
}

fn incorrect_unlock_factors(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<DatabaseKeyError>(),
        Some(DatabaseKeyError::IncorrectKey)
    )
}

fn validate_value(binding: &Binding, value: &[u8]) -> Result<()> {
    ensure!(
        !value.is_empty() && value.len() <= MAX_VALUE,
        "Selected value is empty or too large"
    );
    if binding.env.is_some() {
        ensure!(
            !value.contains(&0),
            "Environment values cannot contain NUL bytes"
        );
        std::str::from_utf8(value).context("Environment value is not UTF-8")?;
    }
    Ok(())
}

pub fn selected_values(
    config: &Config,
    selection: &Selection,
    identify: bool,
    password: &str,
) -> Result<Values> {
    validate_selection(selection, identify)?;
    if !identify && selection.len() == 1 && selection[0].1.entry_uuid.is_none() {
        return Ok(vec![value(config, &selection[0].1, password)?]);
    }
    let (database, before) = open_database(config, password)?;
    let mut total = 0;
    let mut values = Vec::with_capacity(selection.len());
    for (alias, binding) in selection {
        let entry =
            resolve(&database, binding).with_context(|| format!("Cannot resolve alias {alias}"))?;
        if identify {
            values.push(Zeroizing::new(entry.id().uuid().to_string().into_bytes()));
            continue;
        }
        let data = if let Some(name) = &binding.attachment {
            let binary = entry
                .attachment_by_name(name)
                .context("Selected attachment is missing")?;
            let bytes = binary.data.as_slice();
            validate_value(binding, bytes)?;
            Zeroizing::new(bytes.to_vec())
        } else {
            let text = entry
                .get(&binding.field)
                .context("Selected field is missing")?;
            validate_value(binding, text.as_bytes())?;
            Zeroizing::new(text.as_bytes().to_vec())
        };
        total += data.len();
        ensure!(
            total <= MAX_TOTAL,
            "Selected values exceed the combined size limit"
        );
        values.push(data);
    }
    drop(database);
    ensure!(
        before == Sha256::digest(fs::read(&config.database)?),
        "Database changed during lookup; retry"
    );
    Ok(values)
}

pub fn interactive_values(
    config: &Config,
    selection: &Selection,
    identify: bool,
) -> Result<Values> {
    read_with_password_retry(config, selection, identify, None, || prompt(false))
}

pub(crate) fn read_with_password_retry(
    config: &Config,
    selection: &Selection,
    identify: bool,
    deadline: Option<Instant>,
    mut request_password: impl FnMut() -> Result<Zeroizing<String>>,
) -> Result<Values> {
    let within_deadline = || deadline.is_none_or(|deadline| Instant::now() < deadline);
    loop {
        ensure!(
            within_deadline(),
            "Local unlock timed out; no value delivered"
        );
        let result = {
            let password = request_password()?;
            ensure!(
                within_deadline(),
                "Local unlock timed out; no value delivered"
            );
            selected_values(config, selection, identify, &password)
        };
        ensure!(
            within_deadline(),
            "Local unlock timed out; no value delivered"
        );
        match result {
            Err(error) if incorrect_unlock_factors(&error) => {
                crate::ui::line("The password or key file did not unlock the database. Try again.");
            }
            result => return result,
        }
    }
}

pub fn disable_core_dumps() -> Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // No pointer escapes; the OS copies this fixed-size limit immediately.
    ensure!(
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } == 0,
        "Cannot disable core dumps"
    );
    Ok(())
}

pub fn prompt(stdin_password: bool) -> Result<Zeroizing<String>> {
    let password = if stdin_password {
        ensure!(
            !io::stdin().is_terminal(),
            "--password-stdin requires private non-terminal input"
        );
        let mut bytes = Zeroizing::new(Vec::new());
        // Read from the descriptor directly. Rust's Stdin buffers even one-byte
        // reads and would otherwise swallow input meant for the consumer after exec.
        let mut input = File::from(io::stdin().as_fd().try_clone_to_owned()?);
        loop {
            let mut byte = [0u8];
            ensure!(
                input.read(&mut byte)? == 1,
                "Password input ended before a newline"
            );
            if byte[0] == b'\n' {
                break;
            }
            ensure!(bytes.len() < 4096, "Password transport is too long");
            bytes.push(byte[0]);
        }
        Zeroizing::new(
            std::str::from_utf8(&bytes)
                .context("Password must be UTF-8")?
                .to_owned(),
        )
    } else {
        ensure!(
            io::stdin().is_terminal() && io::stderr().is_terminal(),
            "Use --terminal for a separate local password window; no hidden input is available here"
        );
        // Arm no-echo before rpassword displays the prompt.
        let _raw = crate::ui::RawMode::enter()?;
        Zeroizing::new(rpassword::prompt_password(crate::ui::prompt(
            "Database password",
        ))?)
    };
    ensure!(
        !password.is_empty() && !password.contains(['\r', '\n', '\0']),
        "Empty or unsupported password input"
    );
    Ok(password)
}

pub fn value(config: &Config, binding: &Binding, password: &str) -> Result<Zeroizing<Vec<u8>>> {
    config.validate()?;
    let before = Sha256::digest(fs::read(&config.database)?);
    let listing = match vault::native(
        config,
        "ls",
        &[
            "--recursive".as_ref(),
            "--flatten".as_ref(),
            config.database.as_os_str(),
        ],
        password,
    ) {
        Ok(listing) => listing,
        Err(error) => {
            // KeePassXC does not distinguish an incorrect key from other failures
            // by exit status. Check the key only after a failed native lookup.
            if let Err(unlock_error) = open_database(config, password)
                && incorrect_unlock_factors(&unlock_error)
            {
                return Err(unlock_error);
            }
            return Err(error);
        }
    };
    let listing = std::str::from_utf8(&listing).context("Invalid native entry listing")?;
    ensure!(
        listing
            .lines()
            .filter(|line| *line == binding.entry)
            .count()
            == 1,
        "Entry path is missing or ambiguous; no secret delivered"
    );
    let mut data = if let Some(attachment) = &binding.attachment {
        attachment_bytes(config, binding, password, attachment)?
    } else {
        let mut data = vault::native(
            config,
            "show",
            &[
                "--attributes".as_ref(),
                binding.field.as_ref(),
                config.database.as_os_str(),
                binding.entry.as_ref(),
            ],
            password,
        )?;
        ensure!(
            data.last() == Some(&b'\n'),
            "Unexpected native field output"
        );
        data.pop();
        data
    };
    ensure!(
        before == Sha256::digest(fs::read(&config.database)?),
        "Database changed during lookup; retry"
    );
    validate_value(binding, &data)?;
    // Shrink oversized spare capacity left by the native stdout reader.
    data.shrink_to_fit();
    Ok(data)
}

#[derive(Serialize, Deserialize)]
struct Request {
    config: Config,
    selection: Selection,
    identify: bool,
    #[serde(default)]
    consumer: Option<String>,
    #[serde(default)]
    remaining: Option<Duration>,
}

#[derive(Serialize, Deserialize)]
struct Reply {
    ok: bool,
    values: Vec<Vec<u8>>,
}

impl Drop for Reply {
    fn drop(&mut self) {
        self.values.zeroize();
    }
}

fn send<T: Serialize>(stream: &mut UnixStream, message: &T) -> Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(message)?);
    ensure!(bytes.len() <= MAX_FRAME, "Private message is too large");
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()?;
    Ok(())
}

fn receive<T: for<'a> Deserialize<'a>>(stream: &mut UnixStream) -> Result<T> {
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .context("Private unlock channel closed")?;
    let length = u32::from_be_bytes(header) as usize;
    ensure!(length <= MAX_FRAME, "Private message is too large");
    let mut bytes = Zeroizing::new(vec![0; length]);
    stream.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("Invalid private unlock response"))
}

fn quote(path: &Path) -> Result<String> {
    let text = path
        .to_str()
        .context("Terminal launcher requires a UTF-8 path")?;
    Ok(format!("'{}'", text.replace('\'', "'\\''")))
}

pub fn terminal_values(
    config: Config,
    selection: Selection,
    identify: bool,
    consumer: Option<String>,
    timeout: Duration,
) -> Result<Values> {
    let count = selection.len();
    // A short path avoids the macOS Unix socket path-length limit. The private
    // directory is metadata-only; no password or selected value is stored in it.
    let dir = tempfile::Builder::new()
        .prefix("kee-read-")
        .tempdir_in("/private/tmp")?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let socket = dir.path().join("unlock.sock");
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let launcher = dir.path().join("Unlock dev secret.command");
    fs::write(
        &launcher,
        format!(
            "#!/bin/sh\nexec {} __read-unlock --socket {}\n",
            quote(&std::env::current_exe()?)?,
            quote(&socket)?
        ),
    )?;
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700))?;
    ensure!(
        Command::new("/usr/bin/open")
            .args(["-a", "/System/Applications/Utilities/Terminal.app"])
            .arg(&launcher)
            .status()?
            .success(),
        "Cannot open local Terminal"
    );
    eprintln!("Unlock in the separate Terminal window. No password is accepted in this output.");
    eprintln!(
        "Request: {}",
        dir.path().file_name().unwrap_or_default().to_string_lossy()
    );
    let deadline = Instant::now() + timeout;
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                ensure!(
                    Instant::now() < deadline,
                    "Local unlock timed out; no command started"
                );
                thread::sleep(Duration::from_millis(100));
            }
            Err(_) => bail!("Cannot establish private unlock channel"),
        }
    };
    // On macOS an accepted socket inherits the listener's nonblocking flag.
    // The password reply must wait for the user, not fail immediately with EAGAIN.
    stream.set_nonblocking(false)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    ensure!(
        !remaining.is_zero(),
        "Local unlock timed out; no command started"
    );
    stream.set_read_timeout(Some(remaining))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    send(
        &mut stream,
        &Request {
            config,
            selection,
            identify,
            consumer,
            remaining: Some(remaining),
        },
    )?;
    let mut reply: Reply = receive(&mut stream)?;
    ensure!(
        reply.ok,
        "Unlock failed or was cancelled; no command started"
    );
    ensure!(
        reply.values.len() == count
            && reply
                .values
                .iter()
                .all(|value| !value.is_empty() && value.len() <= MAX_VALUE)
            && reply.values.iter().map(Vec::len).sum::<usize>() <= MAX_TOTAL,
        "Invalid private secret payload"
    );
    Ok(std::mem::take(&mut reply.values)
        .into_iter()
        .map(Zeroizing::new)
        .collect())
}

pub fn show_unlock(config: &Config, selection: &Selection, identify: bool, consumer: Option<&str>) {
    crate::ui::screen("Unlock database", &config.database);
    crate::ui::line(&format!("Database path · {}", config.database.display()));
    crate::ui::section(if identify {
        "Identify entry"
    } else {
        "Requested credentials"
    });
    for (alias, binding) in selection {
        crate::ui::line(&format!("{alias} · {}", binding.description));
        crate::ui::line(&format!("Entry · {}", binding.locator()));
        if let Some(delivery) = binding.delivery() {
            crate::ui::line(&delivery);
        }
    }
    if let Some(consumer) = consumer {
        crate::ui::line(&format!("Consumer · {consumer}"));
    }
    eprintln!();
}

pub fn unlock_helper(socket: &Path) -> Result<()> {
    disable_core_dumps()?;
    let mut stream =
        UnixStream::connect(socket).context("Unlock request expired or is unavailable")?;
    stream.set_read_timeout(Some(Duration::from_secs(300)))?;
    let request: Request = receive(&mut stream)?;
    let deadline = request
        .remaining
        .map(|remaining| {
            Instant::now()
                .checked_add(remaining)
                .context("Invalid unlock timeout")
        })
        .transpose()?;
    show_unlock(
        &request.config,
        &request.selection,
        request.identify,
        request.consumer.as_deref(),
    );
    crate::ui::line(&format!(
        "Request: {}",
        socket
            .parent()
            .and_then(Path::file_name)
            .unwrap_or_default()
            .to_string_lossy()
    ));
    let result = read_with_password_retry(
        &request.config,
        &request.selection,
        request.identify,
        deadline,
        || prompt(false),
    );
    match result {
        Ok(data) => {
            let reply = Reply {
                ok: true,
                values: data
                    .into_iter()
                    .map(|mut value| std::mem::take(&mut *value))
                    .collect(),
            };
            send(&mut stream, &reply)?;
            eprintln!();
            crate::ui::line("Done. Private delivery complete. You can close this window.");
        }
        Err(error) => {
            // All reader errors above are value-free; native stdout/stderr is
            // never included. Keep the local cause visible for a failed unlock.
            eprintln!("Unlock failed: {error}");
            send(
                &mut stream,
                &Reply {
                    ok: false,
                    values: Vec::new(),
                },
            )?;
            bail!("Unlock failed or cancelled; no value delivered");
        }
    }
    Ok(())
}

pub fn execute(selection: &Selection, mut data: Values, command: &[OsString]) -> Result<i32> {
    ensure!(
        !command.is_empty(),
        "A consumer command is required after --; secrets are never printed by kee read"
    );
    let mut child = Command::new(&command[0]);
    child.args(&command[1..]).env_remove("MASTER_PASSWORD");
    validate_selection(selection, false)?;
    ensure!(
        data.len() == selection.len(),
        "Unexpected number of selected values"
    );
    for ((_, binding), value) in selection.iter().zip(&data) {
        validate_value(binding, value)?;
        if let Some(env) = &binding.env {
            child.env(env, std::str::from_utf8(value)?);
        }
    }
    if selection[0].1.env.is_some() {
        let error = child.exec();
        return Err(error).context("Cannot start consumer command");
    }
    let mut process = child
        .stdin(Stdio::piped())
        .spawn()
        .context("Cannot start stdin consumer")?;
    let mut data = data.pop().context("Missing attachment data")?;
    let written = process
        .stdin
        .take()
        .context("Missing consumer pipe")?
        .write_all(&data);
    data.zeroize();
    let status = process.wait()?;
    written.context("Consumer rejected private stdin")?;
    use std::os::unix::process::ExitStatusExt;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_frames_preserve_binary_payload_and_reject_oversized_input() {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let thread = thread::spawn(move || {
            send(
                &mut sender,
                &Reply {
                    ok: true,
                    values: vec![vec![0, 10, 255]],
                },
            )
            .unwrap()
        });
        let reply: Reply = receive(&mut receiver).unwrap();
        assert!(reply.ok);
        assert_eq!(reply.values, [vec![0, 10, 255]]);
        thread.join().unwrap();
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        sender
            .write_all(&((MAX_FRAME + 1) as u32).to_be_bytes())
            .unwrap();
        assert!(receive::<Reply>(&mut receiver).is_err());
    }
}
