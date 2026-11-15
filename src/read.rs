//! Read-only selected-secret delivery. This is not a per-entry authorization boundary.

use crate::{
    config::{self, Config},
    vault,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::{CString, OsString},
    fs,
    io::{self, IsTerminal, Read, Write},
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
use zeroize::{Zeroize, Zeroizing};

const MAX_FRAME: usize = 1_048_576;
const MAX_VALUE: usize = 65_536;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub entry: String,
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

impl Catalog {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let default = config::state_dir()?.join("access.json");
        let bytes = fs::read(path.unwrap_or(&default))
            .context("Create a metadata-only dev catalog, or pass --catalog /absolute/path.json")?;
        let catalog: Self = serde_json::from_slice(&bytes).context("Invalid dev access catalog")?;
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
                clean(name) && clean(&item.entry) && clean(&item.field) && clean(&item.description),
                "Catalog metadata must be nonempty and contain no control characters"
            );
            ensure!(
                !item.entry.starts_with('/')
                    && !item.entry.ends_with('/')
                    && !item.entry.contains("//"),
                "Use an exact relative entry path"
            );
            if let Some(env) = &item.env {
                ensure!(
                    !env.is_empty()
                        && env.bytes().enumerate().all(|(i, b)| b == b'_'
                            || b.is_ascii_alphabetic()
                            || (i > 0 && b.is_ascii_digit())),
                    "Invalid environment variable name"
                );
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

    pub fn config(&self) -> Config {
        Config {
            database: self.database.clone(),
            key_file: self.key_file.clone(),
            cli: self.cli.clone(),
        }
    }

    pub fn list(&self) {
        for (name, item) in &self.secrets {
            println!("{name}\t{}\t{}", item.entry, item.description);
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
        let mut bytes = Zeroizing::new(Vec::new());
        // Read one line without buffering additional consumer input.
        loop {
            let mut byte = [0u8];
            ensure!(
                io::stdin().read(&mut byte)? == 1,
                "Password input ended before a newline"
            );
            if byte[0] == b'\n' {
                break;
            }
            ensure!(bytes.len() < 4096, "Password transport is too long");
            bytes.push(byte[0]);
        }
        Zeroizing::new(
            String::from_utf8(std::mem::take(&mut *bytes))
                .map_err(|_| anyhow::anyhow!("Password must be UTF-8"))?,
        )
    } else {
        ensure!(
            io::stdin().is_terminal() && io::stderr().is_terminal(),
            "Use --terminal for a separate local password window; no hidden input is available here"
        );
        Zeroizing::new(rpassword::prompt_password(
            "  Dev database password (hidden) › ",
        )?)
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
    let listing = vault::native(
        config,
        "ls",
        &[
            "--recursive".as_ref(),
            "--flatten".as_ref(),
            config.database.as_os_str(),
        ],
        password,
    )?;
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
    ensure!(
        !data.is_empty() && data.len() <= MAX_VALUE,
        "Selected value is empty or too large"
    );
    if binding.env.is_some() {
        ensure!(
            !data.contains(&0),
            "Environment values cannot contain NUL bytes"
        );
        std::str::from_utf8(&data).context("Environment value is not UTF-8")?;
    }
    // Shrink oversized spare capacity left by the native stdout reader.
    data.shrink_to_fit();
    Ok(data)
}

#[derive(Serialize, Deserialize)]
struct Request {
    config: Config,
    binding: Binding,
    alias: String,
}

#[derive(Serialize, Deserialize)]
struct Reply {
    ok: bool,
    value: Vec<u8>,
}

impl Drop for Reply {
    fn drop(&mut self) {
        self.value.zeroize();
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

pub fn terminal_value(
    config: Config,
    binding: Binding,
    alias: String,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>> {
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
    stream.set_read_timeout(Some(
        deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1)),
    ))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    send(
        &mut stream,
        &Request {
            config,
            binding,
            alias,
        },
    )?;
    let mut reply: Reply = receive(&mut stream)?;
    ensure!(
        reply.ok,
        "Unlock failed or was cancelled; no command started"
    );
    ensure!(
        !reply.value.is_empty() && reply.value.len() <= MAX_VALUE,
        "Invalid private secret payload"
    );
    Ok(Zeroizing::new(std::mem::take(&mut reply.value)))
}

pub fn unlock_helper(socket: &Path) -> Result<()> {
    disable_core_dumps()?;
    let mut stream =
        UnixStream::connect(socket).context("Unlock request expired or is unavailable")?;
    stream.set_read_timeout(Some(Duration::from_secs(300)))?;
    let request: Request = receive(&mut stream)?;
    eprintln!(
        "Request: {}",
        socket
            .parent()
            .and_then(Path::file_name)
            .unwrap_or_default()
            .to_string_lossy()
    );
    eprintln!(
        "\nkee · unlock one dev secret\nDatabase: {}\nAlias: {}\nEntry: {}\nPurpose: {}\n",
        request.config.database.display(),
        request.alias,
        request.binding.entry,
        request.binding.description
    );
    let result =
        prompt(false).and_then(|password| value(&request.config, &request.binding, &password));
    match result {
        Ok(mut data) => {
            let reply = Reply {
                ok: true,
                value: std::mem::take(&mut *data),
            };
            send(&mut stream, &reply)?;
            eprintln!("Done. Selected value delivered privately; this window can be closed.");
        }
        Err(error) => {
            // All reader errors above are value-free; native stdout/stderr is
            // never included. Keep the local cause visible for a failed unlock.
            eprintln!("Unlock failed: {error}");
            send(
                &mut stream,
                &Reply {
                    ok: false,
                    value: Vec::new(),
                },
            )?;
            bail!("Unlock failed or cancelled; no value delivered");
        }
    }
    Ok(())
}

pub fn execute(
    binding: &Binding,
    mut data: Zeroizing<Vec<u8>>,
    command: &[OsString],
) -> Result<i32> {
    ensure!(
        !command.is_empty(),
        "A consumer command is required after --; secrets are never printed by kee read"
    );
    let mut child = Command::new(&command[0]);
    child.args(&command[1..]).env_remove("MASTER_PASSWORD");
    if let Some(env) = &binding.env {
        let text = Zeroizing::new(
            String::from_utf8(std::mem::take(&mut *data))
                .map_err(|_| anyhow::anyhow!("Invalid environment value"))?,
        );
        ensure!(
            !text.contains('\0'),
            "Environment values cannot contain NUL bytes"
        );
        child.env(env, &*text);
        let error = child.exec();
        return Err(error).context("Cannot start consumer command");
    }
    let mut process = child
        .stdin(Stdio::piped())
        .spawn()
        .context("Cannot start stdin consumer")?;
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
                    value: vec![0, 10, 255],
                },
            )
            .unwrap()
        });
        let reply: Reply = receive(&mut receiver).unwrap();
        assert!(reply.ok);
        assert_eq!(reply.value, [0, 10, 255]);
        thread.join().unwrap();
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        sender
            .write_all(&((MAX_FRAME + 1) as u32).to_be_bytes())
            .unwrap();
        assert!(receive::<Reply>(&mut receiver).is_err());
    }
}
