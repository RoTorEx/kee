use crate::config;
use anyhow::{Context, Result, ensure};
use chrono::{SecondsFormat, Utc};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    fs::{DirBuilder, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicI32, Ordering},
};
use uuid::Uuid;

static SIGNAL_RECEIVED: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_termination_signal(signal: libc::c_int) {
    SIGNAL_RECEIVED.store(signal, Ordering::SeqCst);
}

/// Install lightweight SIGTERM/SIGINT handlers so blocked waits can record
/// an interrupted audit outcome instead of leaving an orphaned `requested` line.
pub fn install_signal_handlers() {
    SIGNAL_RECEIVED.store(0, Ordering::SeqCst);
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_termination_signal as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        // Omit SA_RESTART so blocking syscalls return EINTR promptly on signal.
        action.sa_flags = 0;
        let _ = libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
    }
}

pub fn received_signal() -> Option<i32> {
    match SIGNAL_RECEIVED.load(Ordering::SeqCst) {
        0 => None,
        sig => Some(sig),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    pub request_id: String,
    pub workflow: String,
    pub scope: String,
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unmatched_alias_count: usize,
    pub recipient: String,
    #[serde(default)]
    pub caller: Option<Caller>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kee_session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_cdhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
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
            workflow: workflow.to_owned(),
            scope,
            aliases,
            unmatched_alias_count: 0,
            recipient,
            caller: Some(Caller::local()),
            kee_session: None,
            recipient_cdhash: None,
            error_code: None,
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventRecord {
    pub at: String,
    pub outcome: String,
    #[serde(flatten)]
    pub request: Request,
}

#[derive(Default, Clone)]
pub struct Filter {
    pub tail: Option<usize>,
    pub workflow: Option<String>,
    pub outcome: Option<String>,
}

pub struct Log(PathBuf);

impl Log {
    pub fn local() -> Result<Self> {
        Ok(Self(config::state_dir()?.join("audit.jsonl")))
    }

    pub fn at(path: PathBuf) -> Self {
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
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
        self.print_filtered(&Filter::default())
    }

    pub fn print_filtered(&self, filter: &Filter) -> Result<()> {
        if filter.tail.is_none() && filter.workflow.is_none() && filter.outcome.is_none() {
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
            return Ok(());
        }
        let records = self.read_filtered(filter)?;
        let mut out = io::stdout().lock();
        for record in records {
            let mut line = serde_json::to_vec(&record)?;
            line.push(b'\n');
            out.write_all(&line)?;
        }
        Ok(())
    }

    pub fn read_filtered(&self, filter: &Filter) -> Result<Vec<EventRecord>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.0)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error).context("Cannot read Kee audit log"),
        };
        Self::check(&file)?;
        FileExt::lock_shared(&file)?;
        let mut records = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let Ok(record) = serde_json::from_str::<EventRecord>(&line) else {
                continue;
            };
            if let Some(workflow) = &filter.workflow
                && !record.request.workflow.eq_ignore_ascii_case(workflow)
            {
                continue;
            }
            if let Some(outcome) = &filter.outcome
                && !record.outcome.eq_ignore_ascii_case(outcome)
            {
                continue;
            }
            records.push(record);
        }
        if let Some(tail) = filter.tail
            && records.len() > tail
        {
            records.drain(..records.len() - tail);
        }
        Ok(records)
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
    finished: bool,
}

impl Attempt {
    pub fn begin(request: Request) -> Result<Self> {
        let log = Log::local()?;
        log.append(&request, "requested")?;
        Ok(Self {
            log,
            request,
            finished: false,
        })
    }

    pub fn set_error_code(&mut self, code: impl Into<String>) {
        self.request.error_code = Some(code.into());
    }

    pub fn authorize(mut self) -> Result<()> {
        self.log.append(&self.request, "authorized")?;
        self.finished = true;
        Ok(())
    }

    pub fn finish_interrupted(mut self) {
        self.request.error_code = Some("signal".to_owned());
        let _ = self.log.append(&self.request, "interrupted");
        self.finished = true;
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.finished {
            let outcome = if received_signal().is_some() {
                if self.request.error_code.is_none() {
                    self.request.error_code = Some("signal".to_owned());
                }
                "interrupted"
            } else {
                "aborted"
            };
            if self.log.append(&self.request, outcome).is_err() {
                eprintln!("Kee could not record the incomplete credential request.");
            }
        }
    }
}
