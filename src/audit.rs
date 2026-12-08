use crate::config;
use anyhow::{Context, Result, ensure};
use chrono::{SecondsFormat, Utc};
use fs2::FileExt;
use serde::Serialize;
use std::{
    fs::{DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Clone, Serialize)]
pub struct Caller {
    pub uid: u32,
    pub pid: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_pid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_session: Option<String>,
}

impl Caller {
    pub fn local() -> Self {
        Self {
            // These calls report the credentials of this CLI process.
            uid: unsafe { libc::geteuid() },
            pid: unsafe { libc::getpid() },
            parent_pid: Some(unsafe { libc::getppid() }),
            reported_session: std::env::var("KEE_REQUESTER")
                .or_else(|_| std::env::var("CODEX_THREAD_ID"))
                .ok()
                .filter(|value| valid_label(value)),
        }
    }
}

pub(crate) fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b':')
        })
}

#[derive(Clone, Serialize)]
pub struct Request {
    pub request_id: String,
    pub workflow: &'static str,
    pub scope: String,
    pub aliases: Vec<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pub unmatched_alias_count: usize,
    pub recipient: String,
    pub caller: Option<Caller>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kee_session: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_cdhash: Option<String>,
}

impl Request {
    pub fn new(
        workflow: &'static str,
        scope: String,
        aliases: Vec<String>,
        recipient: String,
    ) -> Self {
        Self {
            request_id: Uuid::new_v4().to_string(),
            workflow,
            scope,
            aliases,
            unmatched_alias_count: 0,
            recipient,
            caller: Some(Caller::local()),
            kee_session: None,
            recipient_cdhash: None,
        }
    }

    pub fn record_aliases(&mut self, names: &[String], is_known: impl Fn(&str) -> bool) {
        self.aliases = names
            .iter()
            .filter(|name| is_known(name))
            .cloned()
            .collect();
        self.unmatched_alias_count = names.len() - self.aliases.len();
    }
}

fn is_zero(number: &usize) -> bool {
    *number == 0
}

#[derive(Serialize)]
struct Event<'a> {
    at: String,
    outcome: &'a str,
    #[serde(flatten)]
    request: &'a Request,
}

pub struct Log(PathBuf);

impl Log {
    pub fn local() -> Result<Self> {
        Ok(Self(config::state_dir()?.join("audit.jsonl")))
    }

    fn check(file: &File) -> Result<()> {
        let metadata = file.metadata()?;
        // Check the opened file, including its owner, before reading or writing.
        ensure!(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o077 == 0
                && metadata.nlink() == 1,
            "Kee audit log must be a private regular file owned by the current user"
        );
        Ok(())
    }

    pub fn append(&self, request: &Request, outcome: &str) -> Result<()> {
        let directory = self.0.parent().expect("Kee audit log has a parent");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.0)
            .context("Cannot open Kee audit log for append")?;
        Self::check(&file)?;
        FileExt::lock_exclusive(&file)?;
        let mut line = serde_json::to_vec(&Event {
            at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            outcome,
            request,
        })?;
        line.push(b'\n');
        file.write_all(&line)?;
        file.sync_data()?;
        Ok(())
    }

    pub fn print(&self) -> Result<()> {
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.0)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error).context("Cannot read Kee audit log"),
        };
        Self::check(&file)?;
        FileExt::lock_shared(&file)?;
        io::copy(&mut file, &mut io::stdout().lock())?;
        Ok(())
    }
}

pub fn program_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| name.len() <= 128 && !name.chars().any(char::is_control))
        .unwrap_or("(unavailable)")
        .to_owned()
}

pub struct Attempt {
    log: Log,
    request: Request,
    authorized: bool,
}

impl Attempt {
    pub fn begin(request: Request) -> Result<Self> {
        let log = Log::local()?;
        log.append(&request, "requested")?;
        Ok(Self {
            log,
            request,
            authorized: false,
        })
    }

    pub fn authorize(mut self) -> Result<()> {
        self.log.append(&self.request, "authorized")?;
        self.authorized = true;
        Ok(())
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.authorized && self.log.append(&self.request, "aborted").is_err() {
            eprintln!("Kee could not record the incomplete credential request.");
        }
    }
}
