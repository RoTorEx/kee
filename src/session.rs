pub(crate) mod desktop;
pub(crate) mod policy;
pub(crate) mod signing;

use crate::{
    audit::{self, Caller, Log, Request, valid_label},
    config::Config,
    read,
};
use anyhow::{Context, Result, anyhow, ensure};
use desktop::{Desktop, Gate};
use policy::Policy;
pub use policy::require_protected_file;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use signing::Peer;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, IsTerminal, Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const IO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_METADATA: usize = 4096;
const MAX_PENDING: usize = 16;
pub const DEFAULT_TTL_SECONDS: u64 = 7200;
pub const MAX_TTL_SECONDS: u64 = 14_400;
pub const DEFAULT_POLICY_DIR: &str = policy::DEFAULT_DIR;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub requester: String,
    pub aliases: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Pending,
    Denied,
    Ready,
}

pub enum Acquisition {
    Pending,
    Denied,
    Ready(Vec<Zeroizing<Vec<u8>>>),
}

fn write_frame(socket: &mut UnixStream, bytes: &[u8]) -> Result<()> {
    socket.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    socket.write_all(bytes)?;
    Ok(())
}

fn read_frame(socket: &mut UnixStream, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut size = [0; 4];
    socket.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    ensure!(size <= limit, "Kee session message exceeds its size limit");
    let mut bytes = Zeroizing::new(vec![0; size]);
    socket.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn send(socket: &mut UnixStream, message: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(message)?;
    ensure!(
        bytes.len() <= MAX_METADATA,
        "Kee session metadata is too large"
    );
    write_frame(socket, &bytes)
}

fn receive<T: DeserializeOwned>(socket: &mut UnixStream) -> Result<T> {
    serde_json::from_slice(&read_frame(socket, MAX_METADATA)?)
        .map_err(|_| anyhow!("Invalid Kee session metadata"))
}

fn bound_io(socket: &UnixStream) -> io::Result<()> {
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))
}

/// Request the named group from a Kee broker whose running binary is pinned.
/// The returned values belong to the trusted consumer and its local operation.
pub fn acquire(path: &Path, kee_cdhash: &str, query: &Query) -> Result<Acquisition> {
    signing::check_self()?;
    let mut socket = UnixStream::connect(path).context("Kee session socket is unavailable")?;
    bound_io(&socket)?;
    Peer::from_socket(&socket)?.verify(kee_cdhash)?;
    send(&mut socket, query)?;
    match receive(&mut socket)? {
        Status::Pending => Ok(Acquisition::Pending),
        Status::Denied => Ok(Acquisition::Denied),
        Status::Ready => {
            let mut values = Vec::with_capacity(query.aliases.len());
            let mut total = 0;
            for _ in &query.aliases {
                let value = read_frame(&mut socket, read::MAX_VALUE)?;
                total += value.len();
                ensure!(
                    !value.is_empty() && total <= read::MAX_TOTAL,
                    "Invalid Kee credential size"
                );
                values.push(value);
            }
            Ok(Acquisition::Ready(values))
        }
    }
}

fn tick() -> Result<Duration> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // Darwin's monotonic-raw clock advances during system sleep.
    let status = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut time) };
    ensure!(status == 0, "Cannot read the Kee session clock");
    Ok(Duration::new(time.tv_sec as u64, time.tv_nsec as u32))
}

struct Lease {
    expires: Duration,
    generation: u64,
    bytes: Zeroizing<Vec<u8>>,
    lengths: Vec<usize>,
}

impl Lease {
    fn new(values: read::Values, ttl: Duration, generation: u64) -> Result<Self> {
        let length = values.iter().map(|value| value.len()).sum();
        let expires = tick()? + ttl;
        let mut bytes = Zeroizing::new(vec![0; length]);
        // Pin the cache before placing any values in its fixed-size buffer.
        ensure!(
            unsafe { libc::mlock(bytes.as_ptr().cast(), length) } == 0,
            "Cannot pin selected credential pages in memory"
        );
        let mut lengths = Vec::with_capacity(values.len());
        let mut offset = 0;
        for value in values {
            let end = offset + value.len();
            bytes[offset..end].copy_from_slice(&value);
            lengths.push(value.len());
            offset = end;
        }
        Ok(Self {
            expires,
            generation,
            bytes,
            lengths,
        })
    }

    fn send(&self, socket: &mut UnixStream) -> Result<()> {
        send(socket, &Status::Ready)?;
        let mut offset = 0;
        for length in &self.lengths {
            let end = offset + length;
            write_frame(socket, &self.bytes[offset..end])?;
            offset = end;
        }
        Ok(())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.bytes.as_mut_slice().zeroize();
        // The fixed-size allocation remains valid until after this call.
        unsafe { libc::munlock(self.bytes.as_ptr().cast(), self.bytes.len()) };
    }
}

#[derive(Default)]
struct State {
    pending: BTreeMap<String, Caller>,
    lease: Option<Lease>,
}

struct Broker {
    log: Log,
    lifecycle: Request,
    cdhash: String,
    state: Mutex<State>,
    desktop: Mutex<Gate>,
}

impl Broker {
    fn state(&self) -> Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| anyhow!("Kee session state is unavailable"))
    }

    fn expire(&self, state: &mut State) -> Result<()> {
        let Some(lease) = &state.lease else {
            return Ok(());
        };
        let outcome = if self.active_generation() != Some(lease.generation) {
            Some("revoked_desktop")
        } else if tick()? >= lease.expires {
            Some("expired")
        } else {
            None
        };
        if let Some(outcome) = outcome {
            state.lease = None;
            self.log.append(&self.lifecycle, outcome)?;
        }
        Ok(())
    }

    fn active_generation(&self) -> Option<u64> {
        self.desktop.lock().ok()?.active_generation(tick().ok()?)
    }

    fn sample_desktop(&self, sample: (u64, bool)) {
        if let (Ok(mut desktop), Ok(now)) = (self.desktop.lock(), tick()) {
            desktop.record(sample, now);
        }
    }

    fn confirm_generation(&self, generation: u64) -> Result<()> {
        ensure!(
            self.active_generation() == Some(generation),
            "The macOS desktop changed during approval. Review the request again."
        );
        Ok(())
    }

    fn close(&self, outcome: &str) -> Result<()> {
        let mut state = self.state()?;
        *state = State::default();
        self.log.append(&self.lifecycle, outcome)
    }

    fn request(&self, socket: &mut UnixStream) -> Result<()> {
        bound_io(socket)?;
        let mut request = Request::new(
            "session",
            "tech".to_owned(),
            Vec::new(),
            self.lifecycle.recipient.clone(),
        );
        request.kee_session.clone_from(&self.lifecycle.kee_session);
        let peer = Peer::from_socket(socket).ok();
        request.caller = peer.as_ref().map(|peer| peer.caller.clone());
        if peer
            .as_ref()
            .is_none_or(|peer| peer.verify(&self.cdhash).is_err())
        {
            self.log.append(&request, "denied_peer")?;
            return send(socket, &Status::Denied);
        }
        request.recipient_cdhash = Some(self.cdhash.clone());
        let Ok(Query { requester, aliases }) = receive(socket) else {
            self.log.append(&request, "invalid_request")?;
            return send(socket, &Status::Denied);
        };
        if !valid_label(&requester) || !aliases.iter().all(|alias| valid_label(alias)) {
            self.log.append(&request, "invalid_request")?;
            return send(socket, &Status::Denied);
        }
        let allowed = aliases == self.lifecycle.aliases;
        request.record_aliases(&aliases, |name| {
            self.lifecycle.aliases.iter().any(|alias| alias == name)
        });
        let caller = request
            .caller
            .as_mut()
            .expect("Verified socket peer has credentials");
        caller.reported_session = Some(requester.clone());
        if !allowed {
            self.log.append(&request, "denied_aliases")?;
            return send(socket, &Status::Denied);
        }

        let mut state = self.state()?;
        self.expire(&mut state)?;
        if state.lease.is_some() {
            self.log.append(&request, "authorized")?;
            self.expire(&mut state)?;
            if let Some(lease) = &state.lease {
                return lease.send(socket);
            }
        }
        if state.pending.len() >= MAX_PENDING && !state.pending.contains_key(&requester) {
            self.log.append(&request, "denied_pending_limit")?;
            return send(socket, &Status::Denied);
        }
        self.log.append(&request, "pending")?;
        state
            .pending
            .insert(requester, request.caller.expect("Verified caller"));
        send(socket, &Status::Pending)
    }

    fn listen(&self, listener: &UnixListener, stop: &AtomicBool) -> Result<()> {
        while !stop.load(Ordering::Acquire) {
            self.expire(&mut *self.state()?)?;
            match listener.accept() {
                Ok((mut socket, _)) => {
                    if self.request(&mut socket).is_err() {
                        eprintln!("Kee session could not complete a credential request.");
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(40));
                }
                Err(error) => return Err(error).context("Kee session listener failed"),
            }
        }
        Ok(())
    }

    fn console(&self, config: &Config, selection: &read::Selection, ttl: Duration) -> Result<()> {
        loop {
            eprint!("Kee session [status / unlock / lock / quit] > ");
            io::stderr().flush()?;
            let mut line = String::new();
            if io::stdin().read_line(&mut line)? == 0 {
                return Ok(());
            }
            match line.trim() {
                "status" => {
                    let mut state = self.state()?;
                    self.expire(&mut state)?;
                    if let Some(lease) = &state.lease {
                        let remaining = lease.expires.saturating_sub(tick()?);
                        eprintln!("Unlocked · {}s remaining", remaining.as_secs());
                    } else {
                        eprintln!("Locked · {} requesting sessions", state.pending.len());
                    }
                }
                "unlock" => {
                    if let Err(error) = self.unlock(config, selection, ttl) {
                        self.log.append(&self.lifecycle, "unlock_aborted")?;
                        eprintln!("Could not open Kee session: {error}");
                    }
                }
                "lock" => {
                    self.close("locked")?;
                    eprintln!("Locked");
                }
                "quit" => return Ok(()),
                "" => {}
                _ => eprintln!("Use status, unlock, lock, or quit."),
            }
        }
    }

    fn unlock(&self, config: &Config, selection: &read::Selection, ttl: Duration) -> Result<()> {
        let generation = self
            .active_generation()
            .context("Unlock requires the active macOS desktop with protected data available")?;
        let pending = {
            let mut state = self.state()?;
            self.expire(&mut state)?;
            ensure!(state.lease.is_none(), "This session is already unlocked");
            ensure!(
                !state.pending.is_empty(),
                "No verified consumer has requested this group"
            );
            state.pending.clone()
        };
        read::show_unlock(config, selection, false, Some(&self.lifecycle.recipient));
        eprintln!(
            "Kee session · {}",
            self.lifecycle.kee_session.as_deref().unwrap_or_default()
        );
        eprintln!("Verified recipient CDHash · {}", self.cdhash);
        for (requester, caller) in pending {
            eprintln!(
                "Requester session (reported) · {requester} · recipient pid={} uid={}",
                caller.pid, caller.uid
            );
        }
        eprintln!(
            "Approve this recipient and group for {} seconds by entering the vault password.",
            ttl.as_secs()
        );
        let values = read::read_with_password_retry(config, selection, false, None, || {
            self.confirm_generation(generation)?;
            read::prompt(false)
        })?;
        let mut state = self.state()?;
        self.confirm_generation(generation)?;
        let lease = Lease::new(values, ttl, generation)?;
        self.log.append(&self.lifecycle, "unlocked")?;
        self.confirm_generation(generation)?;
        state.pending.clear();
        state.lease = Some(lease);
        eprintln!("Unlocked · {}s", ttl.as_secs());
        Ok(())
    }
}

pub fn serve(profile_name: &str, ttl_seconds: u64, policy_dir: &Path) -> Result<()> {
    check_launch(ttl_seconds)?;
    let policy = Policy::load(policy_dir, profile_name)?;
    let desktop = Desktop::start()?;
    serve_with_desktop(profile_name, ttl_seconds, policy, || desktop.sample())
}

/// Exercise the broker with synthetic inputs in the separately signed debug fixture.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn serve_fixture(
    profile_name: &str,
    ttl_seconds: u64,
    desktop_state: Option<&Path>,
) -> Result<()> {
    check_launch(ttl_seconds)?;
    let policy = Policy::read(&crate::config::state_dir()?, profile_name)?;
    if let Some(path) = desktop_state {
        serve_with_desktop(profile_name, ttl_seconds, policy, || {
            fs::read_to_string(path)
                .ok()
                .and_then(|line| {
                    let (generation, active) = line.trim().split_once(' ')?;
                    Some((generation.parse().ok()?, active == "active"))
                })
                .unwrap_or_default()
        })
    } else {
        let desktop = Desktop::start()?;
        serve_with_desktop(profile_name, ttl_seconds, policy, || desktop.sample())
    }
}

fn check_launch(ttl_seconds: u64) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "Start Kee session in a local terminal"
    );
    ensure!(
        (1..=MAX_TTL_SECONDS).contains(&ttl_seconds),
        "Invalid Kee session lifetime"
    );
    read::disable_core_dumps()?;
    signing::check_self()
}

fn serve_with_desktop(
    profile_name: &str,
    ttl_seconds: u64,
    Policy {
        config,
        selection,
        profile,
    }: Policy,
    mut sample: impl FnMut() -> (u64, bool),
) -> Result<()> {
    let session_id = Uuid::new_v4().to_string();
    let cdhash = profile
        .cdhash
        .as_deref()
        .context("Kee session requires a pinned 40-hex CDHash in session-profiles.json")?
        .to_owned();
    let mut lifecycle = audit::Request::new(
        "session",
        "tech".to_owned(),
        profile.aliases,
        profile_name.to_owned(),
    );
    lifecycle.kee_session = Some(session_id.clone());
    lifecycle.recipient_cdhash = Some(cdhash.clone());
    let broker = Broker {
        log: Log::local()?,
        lifecycle,
        cdhash,
        state: Mutex::default(),
        desktop: Mutex::default(),
    };
    let directory = tempfile::Builder::new()
        .prefix("kee-session-")
        .tempdir_in("/private/tmp")?;
    let path = directory.path().join("session.sock");
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    broker.log.append(&broker.lifecycle, "started")?;
    eprintln!("Kee session · {session_id}");
    eprintln!("Session socket · {}", path.display());
    eprintln!("Recipient · {profile_name}");
    broker.sample_desktop(sample());
    let stop = AtomicBool::new(false);
    thread::scope(|thread| {
        let worker = thread.spawn(|| {
            let result = broker.listen(&listener, &stop);
            if result.is_err() {
                let _ = broker.close("listener_failed");
                eprintln!("Kee session listener failed. Quit and start a new session.");
            }
            result
        });
        let console =
            thread.spawn(|| broker.console(&config, &selection, Duration::from_secs(ttl_seconds)));
        while !console.is_finished() {
            broker.sample_desktop(sample());
            thread::sleep(Duration::from_millis(20));
        }
        stop.store(true, Ordering::Release);
        let worker = worker
            .join()
            .map_err(|_| anyhow!("Kee session listener panicked"));
        let cleanup = broker.close("stopped");
        console
            .join()
            .map_err(|_| anyhow!("Kee session console panicked"))?
            .and(cleanup)
            .and(worker?)
    })
}
