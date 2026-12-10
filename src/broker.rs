use crate::{
    audit::{self, Caller, Log, Request, valid_label},
    config::{self, Config, Scope},
    http_proxy::{self, ApprovalMode, HttpGroup, HttpProfile, HttpRequest, HttpResponse},
    mappings::{self, Profile},
    read::{self, Catalog, Selection},
    session::{
        desktop::{Desktop, Gate},
        policy::{DEFAULT_DIR, require_protected_file},
        signing::{self, Peer},
    },
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::{self, IsTerminal, Read, Write},
    os::fd::AsRawFd,
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_TTL_SECONDS: u64 = config::DEFAULT_BROKER_TTL_SECONDS;
pub const MAX_TTL_SECONDS: u64 = config::MAX_BROKER_TTL_SECONDS;
const IO_TIMEOUT: Duration = Duration::from_secs(35);
const MAX_FRAME: usize = 8 * 1024 * 1024;
const MAX_PENDING: usize = 64;

pub fn default_socket(policy_dir: Option<&Path>, user_mode: bool) -> Result<PathBuf> {
    if let Some(env_path) = std::env::var_os("KEE_SOCKET").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(env_path);
        ensure!(path.is_absolute(), "KEE_SOCKET must be an absolute path");
        return Ok(path);
    }
    if user_mode {
        return Ok(config::state_dir()?.join("run/broker.sock"));
    }
    let dir = policy_dir.unwrap_or_else(|| Path::new(DEFAULT_DIR));
    Ok(dir.join("run/broker.sock"))
}

pub fn auto_socket() -> Result<PathBuf> {
    if let Some(env_path) = std::env::var_os("KEE_SOCKET").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(env_path);
        ensure!(path.is_absolute(), "KEE_SOCKET must be an absolute path");
        return Ok(path);
    }
    let protected = PathBuf::from(DEFAULT_DIR).join("run/broker.sock");
    if protected.exists() {
        return Ok(protected);
    }
    Ok(config::state_dir()?.join("run/broker.sock"))
}

fn tick() -> Result<Duration> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let status = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut time) };
    ensure!(status == 0, "Cannot read monotonic clock");
    Ok(Duration::new(time.tv_sec as u64, time.tv_nsec as u32))
}

fn write_frame(socket: &mut UnixStream, bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() <= MAX_FRAME, "Broker frame exceeds limit");
    socket.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    socket.write_all(bytes)?;
    socket.flush()?;
    Ok(())
}

fn read_frame(socket: &mut UnixStream, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut size = [0u8; 4];
    socket.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    ensure!(size <= limit, "Broker frame exceeds size limit");
    let mut bytes = Zeroizing::new(vec![0; size]);
    socket.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn send_json(socket: &mut UnixStream, msg: &impl Serialize) -> Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(msg)?);
    write_frame(socket, &bytes)
}

fn recv_json<T: DeserializeOwned>(socket: &mut UnixStream) -> Result<T> {
    let bytes = read_frame(socket, MAX_FRAME)?;
    serde_json::from_slice(&bytes).context("Invalid Kee broker message")
}

struct MlockLease {
    expires: Duration,
    generation: u64,
    bytes: Zeroizing<Vec<u8>>,
    lengths: Vec<usize>,
    selection: Selection,
    approved_at: String,
    requesters: Vec<String>,
}

impl MlockLease {
    fn new(
        selection: Selection,
        values: read::Values,
        ttl: Duration,
        generation: u64,
        requesters: Vec<String>,
    ) -> Result<Self> {
        let length: usize = values.iter().map(|v| v.len()).sum();
        let expires = tick()? + ttl;
        let mut bytes = Zeroizing::new(vec![0u8; length]);
        if length > 0 {
            ensure!(
                unsafe { libc::mlock(bytes.as_ptr().cast(), length) } == 0,
                "Cannot pin credential lease pages in memory"
            );
        }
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
            selection,
            approved_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            requesters,
        })
    }

    fn values(&self) -> read::Values {
        let mut out = Vec::with_capacity(self.lengths.len());
        let mut offset = 0;
        for length in &self.lengths {
            let end = offset + length;
            out.push(Zeroizing::new(self.bytes[offset..end].to_vec()));
            offset = end;
        }
        out
    }

    fn remaining_seconds(&self) -> u64 {
        tick()
            .ok()
            .map(|now| self.expires.saturating_sub(now).as_secs())
            .unwrap_or(0)
    }
}

impl Drop for MlockLease {
    fn drop(&mut self) {
        self.bytes.as_mut_slice().zeroize();
        if !self.bytes.is_empty() {
            unsafe { libc::munlock(self.bytes.as_ptr().cast(), self.bytes.len()) };
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingRequest {
    pub id: String,
    pub kind: String,
    pub profile: String,
    pub requester: String,
    pub pid: i32,
    pub uid: u32,
    pub aliases: Vec<String>,
    pub detail: String,
    pub at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseSummary {
    pub key: String,
    pub kind: String,
    pub profile: String,
    pub aliases: Vec<String>,
    pub remaining_seconds: u64,
    pub approved_at: String,
    pub requesters: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrokerSnapshot {
    pub session_id: String,
    pub protected_mode: bool,
    pub socket_path: String,
    pub desktop_active: bool,
    pub touch_id_available: bool,
    #[serde(default = "default_snapshot_ttl")]
    pub ttl_seconds: u64,
    #[serde(default = "default_snapshot_true")]
    pub revoke_on_screen_lock: bool,
    #[serde(default = "default_snapshot_true")]
    pub touch_id_for_per_request: bool,
    pub leases: Vec<LeaseSummary>,
    pub pending: Vec<PendingRequest>,
    pub service_profiles: BTreeMap<String, Profile>,
    pub http_profiles: BTreeMap<String, HttpProfile>,
    #[serde(default)]
    pub http_groups: BTreeMap<String, HttpGroup>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ClientMsg {
    Status,
    Acquire {
        profile: String,
        requester: String,
        aliases: Vec<String>,
    },
    HttpCall {
        profile: String,
        requester: String,
        request: HttpRequest,
    },
    Approve {
        kind: String,
        profile: String,
        #[serde(default)]
        ttl_seconds: Option<u64>,
    },
    ApprovePending {
        id: String,
    },
    DenyPending {
        id: String,
    },
    Lock {
        key: Option<String>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum BrokerMsg {
    Status { snapshot: BrokerSnapshot },
    Pending { request_id: String, message: String },
    Denied { code: String, message: String },
    Ready { count: usize },
    HttpOk { response: HttpResponse },
    Approved { key: String },
    Ok,
    Locked { cleared: usize },
}

pub struct PolicyBundle {
    pub dir: PathBuf,
    pub protected: bool,
    pub config: Config,
    pub settings: config::BrokerSettings,
    pub catalog: Catalog,
    pub service_profiles: BTreeMap<String, Profile>,
    pub http_profiles: BTreeMap<String, HttpProfile>,
    pub http_groups: BTreeMap<String, HttpGroup>,
}

fn default_snapshot_ttl() -> u64 {
    DEFAULT_TTL_SECONDS
}

fn default_snapshot_true() -> bool {
    true
}

impl PolicyBundle {
    pub fn load(policy_dir: Option<&Path>, user_mode: bool) -> Result<Self> {
        let dir = if user_mode {
            policy_dir.map_or_else(config::state_dir, |p| Ok(p.to_path_buf()))?
        } else {
            policy_dir
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_DIR))
        };
        if !user_mode {
            ensure!(
                unsafe { libc::geteuid() } != 0,
                "Run Kee broker as the desktop user"
            );
            require_protected_file(&std::env::current_exe()?)
                .context("Kee executable is outside a trusted installation (or use --user-mode)")?;
            for name in ["config.json", "access.json"] {
                require_protected_file(&dir.join(name))?;
            }
            for optional in ["session-profiles.json", "http-profiles.json"] {
                let candidate = dir.join(optional);
                if candidate.exists() {
                    require_protected_file(&candidate)?;
                }
            }
        }
        let config = Config::load_from(&dir, Scope::Tech)?;
        config.validate_vault()?;
        let settings = config::BrokerSettings::load_from(&dir)?;
        let catalog = Catalog::load(&dir.join("access.json"))?;
        ensure!(
            catalog.database.canonicalize()? == config.database.canonicalize()?,
            "Broker access catalog belongs to a different database"
        );
        let service_profiles = mappings::profiles_from(&dir)?;
        let (http_profiles, http_groups) = http_proxy::profiles_and_groups_from(&dir)?;
        Ok(Self {
            dir,
            protected: !user_mode,
            config,
            settings,
            catalog,
            service_profiles,
            http_profiles,
            http_groups,
        })
    }
}

#[derive(Default)]
struct EngineState {
    leases: BTreeMap<String, MlockLease>,
    pending: Vec<PendingRequest>,
}

pub struct BrokerEngine {
    session_id: String,
    socket_path: PathBuf,
    bundle: Mutex<PolicyBundle>,
    log: Log,
    state: Mutex<EngineState>,
    desktop: Mutex<Gate>,
    require_desktop: bool,
    ttl_override: Option<Duration>,
}

impl BrokerEngine {
    pub fn new(
        bundle: PolicyBundle,
        socket_path: PathBuf,
        ttl_override: Option<Duration>,
        require_desktop: bool,
    ) -> Result<Self> {
        let log = Log::local()?;
        Ok(Self {
            session_id: Uuid::new_v4().to_string(),
            socket_path,
            bundle: Mutex::new(bundle),
            log,
            state: Mutex::default(),
            desktop: Mutex::default(),
            require_desktop,
            ttl_override,
        })
    }

    fn effective_ttl(&self) -> Duration {
        if let Some(d) = self.ttl_override {
            return d;
        }
        self.bundle
            .lock()
            .ok()
            .map(|b| Duration::from_secs(b.settings.ttl_seconds))
            .unwrap_or_else(|| Duration::from_secs(DEFAULT_TTL_SECONDS))
    }

    fn revoke_on_lock_enabled(&self) -> bool {
        self.bundle
            .lock()
            .ok()
            .is_none_or(|b| b.settings.revoke_on_screen_lock)
    }

    fn touch_id_enabled(&self) -> bool {
        self.bundle
            .lock()
            .ok()
            .is_none_or(|b| b.settings.touch_id_for_per_request)
    }

    pub fn reload_policies(&self) -> Result<()> {
        let (dir, user_mode) = {
            let bundle = self
                .bundle
                .lock()
                .map_err(|_| anyhow!("Broker policy lock poisoned"))?;
            (bundle.dir.clone(), !bundle.protected)
        };
        let refreshed = PolicyBundle::load(Some(&dir), user_mode)?;
        let mut bundle = self
            .bundle
            .lock()
            .map_err(|_| anyhow!("Broker policy lock poisoned"))?;
        *bundle = refreshed;
        Ok(())
    }

    pub fn sample_desktop(&self, sample: (u64, bool)) {
        if let (Ok(mut gate), Ok(now)) = (self.desktop.lock(), tick()) {
            gate.record(sample, now);
        }
    }

    fn active_generation(&self) -> Option<u64> {
        if !self.require_desktop || !self.revoke_on_lock_enabled() {
            return Some(1);
        }
        self.desktop.lock().ok()?.active_generation(tick().ok()?)
    }

    pub fn expire_all(&self) -> Result<()> {
        let now = tick()?;
        let active_gen = self.active_generation();
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("Broker state lock poisoned"))?;
        let mut revoked = Vec::new();
        for (key, lease) in &state.leases {
            if active_gen != Some(lease.generation) {
                revoked.push((key.clone(), "revoked_desktop", lease.selection.clone()));
            } else if now >= lease.expires {
                revoked.push((key.clone(), "expired", lease.selection.clone()));
            }
        }
        for (key, outcome, selection) in revoked {
            state.leases.remove(&key);
            let aliases = selection.into_iter().map(|(a, _)| a).collect();
            let mut req = Request::new("broker", "tech".into(), aliases, key);
            req.kee_session = Some(self.session_id.clone());
            let _ = self.log.append(&req, outcome);
        }
        Ok(())
    }

    pub fn snapshot(&self) -> Result<BrokerSnapshot> {
        let _ = self.reload_policies();
        self.expire_all()?;
        let desktop_active = self.active_generation().is_some();
        let state = self
            .state
            .lock()
            .map_err(|_| anyhow!("Broker state lock poisoned"))?;
        let bundle = self
            .bundle
            .lock()
            .map_err(|_| anyhow!("Broker policy lock poisoned"))?;
        let leases = state
            .leases
            .iter()
            .map(|(key, lease)| {
                let (kind, profile) = key
                    .split_once(':')
                    .map_or(("service", key.as_str()), |(k, p)| (k, p));
                LeaseSummary {
                    key: key.clone(),
                    kind: kind.to_owned(),
                    profile: profile.to_owned(),
                    aliases: lease.selection.iter().map(|(a, _)| a.clone()).collect(),
                    remaining_seconds: lease.remaining_seconds(),
                    approved_at: lease.approved_at.clone(),
                    requesters: lease.requesters.clone(),
                }
            })
            .collect();
        Ok(BrokerSnapshot {
            session_id: self.session_id.clone(),
            protected_mode: bundle.protected,
            socket_path: self.socket_path.display().to_string(),
            desktop_active,
            touch_id_available: crate::session::desktop::touch_id_available(),
            ttl_seconds: self
                .ttl_override
                .map_or(bundle.settings.ttl_seconds, |d| d.as_secs()),
            revoke_on_screen_lock: bundle.settings.revoke_on_screen_lock,
            touch_id_for_per_request: bundle.settings.touch_id_for_per_request,
            leases,
            pending: state.pending.clone(),
            service_profiles: bundle.service_profiles.clone(),
            http_profiles: bundle.http_profiles.clone(),
            http_groups: bundle.http_groups.clone(),
        })
    }

    pub fn approve_profile(
        &self,
        kind: &str,
        profile_name: &str,
        password: &str,
        ttl: Option<Duration>,
    ) -> Result<String> {
        let _ = self.reload_policies();
        let generation = self
            .active_generation()
            .context("Unlock requires an active unlocked macOS desktop session")?;
        if kind == "group" {
            let (config, members, union_selection) = {
                let bundle = self
                    .bundle
                    .lock()
                    .map_err(|_| anyhow!("Broker policy lock poisoned"))?;
                let group = bundle
                    .http_groups
                    .get(profile_name)
                    .with_context(|| format!("Unknown HTTP group {profile_name}"))?;
                let mut members: Vec<(String, Selection)> =
                    Vec::with_capacity(group.profiles.len());
                let mut union_selection: Selection = Vec::new();
                let mut seen = std::collections::BTreeSet::new();
                for member_name in &group.profiles {
                    let profile = bundle.http_profiles.get(member_name).with_context(|| {
                        format!(
                            "Group {profile_name} references unknown HTTP profile {member_name}"
                        )
                    })?;
                    let sel = profile.selection(&bundle.catalog)?;
                    for (alias, binding) in &sel {
                        if seen.insert(alias.clone()) {
                            union_selection.push((alias.clone(), binding.clone()));
                        }
                    }
                    members.push((member_name.clone(), sel));
                }
                (bundle.config.clone(), members, union_selection)
            };
            let union_values = read::selected_values_mixed(&config, &union_selection, password)?;
            ensure!(
                self.active_generation() == Some(generation),
                "Desktop state changed during approval; retry"
            );
            let mut value_map: BTreeMap<String, Zeroizing<Vec<u8>>> = BTreeMap::new();
            for ((alias, _), val) in union_selection.into_iter().zip(union_values) {
                value_map.insert(alias, val);
            }
            let ttl = ttl.unwrap_or_else(|| self.effective_ttl());
            let mut state = self
                .state
                .lock()
                .map_err(|_| anyhow!("Broker state lock poisoned"))?;
            let count = members.len();
            for (member_name, member_sel) in members {
                let mut member_vals = Vec::with_capacity(member_sel.len());
                for (alias, _) in &member_sel {
                    let val = value_map
                        .get(alias)
                        .with_context(|| format!("Missing decrypted value for alias {alias}"))?;
                    member_vals.push(val.clone());
                }
                let mut requesters: Vec<String> = state
                    .pending
                    .iter()
                    .filter(|item| item.kind == "http" && item.profile == member_name)
                    .map(|item| item.requester.clone())
                    .collect();
                requesters.sort();
                requesters.dedup();
                let aliases: Vec<String> = member_sel.iter().map(|(a, _)| a.clone()).collect();
                let key = format!("http:{member_name}");
                let lease = MlockLease::new(member_sel, member_vals, ttl, generation, requesters)?;
                state
                    .pending
                    .retain(|item| !(item.kind == "http" && item.profile == member_name));
                state.leases.insert(key.clone(), lease);
                let mut req = Request::new("broker", "tech".into(), aliases, key);
                req.kee_session = Some(self.session_id.clone());
                self.log.append(&req, "unlocked")?;
            }
            return Ok(format!("group:{profile_name} ({count} profiles)"));
        }
        let (config, selection, key) = {
            let bundle = self
                .bundle
                .lock()
                .map_err(|_| anyhow!("Broker policy lock poisoned"))?;
            let selection = match kind {
                "service" => {
                    let profile = bundle
                        .service_profiles
                        .get(profile_name)
                        .with_context(|| format!("Unknown service profile {profile_name}"))?;
                    profile.run_selection(&bundle.catalog)?
                }
                "http" => {
                    let profile = bundle
                        .http_profiles
                        .get(profile_name)
                        .with_context(|| format!("Unknown HTTP profile {profile_name}"))?;
                    profile.selection(&bundle.catalog)?
                }
                _ => bail!("Unknown profile kind {kind}"),
            };
            (
                bundle.config.clone(),
                selection,
                format!("{kind}:{profile_name}"),
            )
        };
        let values = read::selected_values_mixed(&config, &selection, password)?;
        ensure!(
            self.active_generation() == Some(generation),
            "Desktop state changed during approval; retry"
        );
        let ttl = ttl.unwrap_or_else(|| self.effective_ttl());
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("Broker state lock poisoned"))?;
        let mut requesters: Vec<String> = state
            .pending
            .iter()
            .filter(|item| item.kind == kind && item.profile == profile_name)
            .map(|item| item.requester.clone())
            .collect();
        requesters.sort();
        requesters.dedup();
        let aliases: Vec<String> = selection.iter().map(|(a, _)| a.clone()).collect();
        let lease = MlockLease::new(selection, values, ttl, generation, requesters)?;
        state
            .pending
            .retain(|item| !(item.kind == kind && item.profile == profile_name));
        state.leases.insert(key.clone(), lease);
        let mut req = Request::new("broker", "tech".into(), aliases, key.clone());
        req.kee_session = Some(self.session_id.clone());
        self.log.append(&req, "unlocked")?;
        Ok(key)
    }

    pub fn approve_pending(&self, pending_id: &str, password: &str) -> Result<String> {
        let (kind, profile) = {
            let state = self
                .state
                .lock()
                .map_err(|_| anyhow!("Broker state lock poisoned"))?;
            let item = state
                .pending
                .iter()
                .find(|item| item.id == pending_id)
                .context("Pending request no longer exists")?;
            (item.kind.clone(), item.profile.clone())
        };
        self.approve_profile(&kind, &profile, password, None)
    }

    pub fn deny_pending(&self, pending_id: &str) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("Broker state lock poisoned"))?;
        let Some(pos) = state.pending.iter().position(|item| item.id == pending_id) else {
            bail!("Pending request not found");
        };
        let removed = state.pending.remove(pos);
        let mut req = Request::new(
            "broker",
            "tech".into(),
            removed.aliases,
            format!("{}:{}", removed.kind, removed.profile),
        );
        req.kee_session = Some(self.session_id.clone());
        req.caller = Some(Caller {
            uid: removed.uid,
            pid: removed.pid,
            parent_pid: None,
            reported_session: Some(removed.requester),
        });
        self.log.append(&req, "denied_operator")?;
        Ok(())
    }

    pub fn lock(&self, key: Option<&str>) -> Result<usize> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("Broker state lock poisoned"))?;
        let cleared = if let Some(key) = key {
            usize::from(state.leases.remove(key).is_some())
        } else {
            let count = state.leases.len();
            state.leases.clear();
            state.pending.clear();
            count
        };
        let mut req = Request::new(
            "broker",
            "tech".into(),
            Vec::new(),
            key.unwrap_or("all").to_owned(),
        );
        req.kee_session = Some(self.session_id.clone());
        self.log.append(&req, "locked")?;
        Ok(cleared)
    }

    fn enqueue_pending(&self, item: PendingRequest) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("Broker state lock poisoned"))?;
        if let Some(existing) = state.pending.iter_mut().find(|p| {
            p.kind == item.kind
                && p.profile == item.profile
                && p.requester == item.requester
                && p.detail == item.detail
        }) {
            existing.at = item.at;
            existing.pid = item.pid;
            return Ok(());
        }
        if state.pending.len() >= MAX_PENDING {
            state.pending.remove(0);
        }
        state.pending.push(item);
        Ok(())
    }

    pub fn handle_connection(&self, socket: &mut UnixStream) -> Result<()> {
        socket.set_read_timeout(Some(IO_TIMEOUT))?;
        socket.set_write_timeout(Some(IO_TIMEOUT))?;
        let peer = Peer::from_socket(socket).ok();
        let peer_uid = peer.as_ref().map(|p| p.caller.uid);
        let peer_pid = peer.as_ref().map_or(0, |p| p.caller.pid);
        let my_uid = unsafe { libc::geteuid() };
        if peer_uid != Some(my_uid) {
            return send_json(
                socket,
                &BrokerMsg::Denied {
                    code: "denied_peer".into(),
                    message: "Peer UID does not match broker owner".into(),
                },
            );
        }
        let msg: ClientMsg = match recv_json(socket) {
            Ok(msg) => msg,
            Err(_) => {
                return send_json(
                    socket,
                    &BrokerMsg::Denied {
                        code: "invalid_request".into(),
                        message: "Malformed broker request".into(),
                    },
                );
            }
        };
        match msg {
            ClientMsg::Status => {
                let snapshot = self.snapshot()?;
                send_json(socket, &BrokerMsg::Status { snapshot })
            }
            ClientMsg::Lock { key } => {
                let cleared = self.lock(key.as_deref())?;
                send_json(socket, &BrokerMsg::Locked { cleared })
            }
            ClientMsg::Approve {
                kind,
                profile,
                ttl_seconds,
            } => {
                let raw_pw = read_frame(socket, 4096)?;
                let password = Zeroizing::new(
                    String::from_utf8(raw_pw.to_vec())
                        .map_err(|_| anyhow!("Password must be valid UTF-8"))?,
                );
                if !matches!(kind.as_str(), "service" | "http" | "group") || !valid_label(&profile)
                {
                    return send_json(
                        socket,
                        &BrokerMsg::Denied {
                            code: "invalid_request".into(),
                            message: "Invalid profile kind or name".into(),
                        },
                    );
                }
                if let Some(secs) = ttl_seconds
                    && !(1..=MAX_TTL_SECONDS).contains(&secs)
                {
                    return send_json(
                        socket,
                        &BrokerMsg::Denied {
                            code: "invalid_request".into(),
                            message: "Invalid TTL seconds".into(),
                        },
                    );
                }
                match self.approve_profile(
                    &kind,
                    &profile,
                    &password,
                    ttl_seconds.map(Duration::from_secs),
                ) {
                    Ok(key) => send_json(socket, &BrokerMsg::Approved { key }),
                    Err(error) => send_json(
                        socket,
                        &BrokerMsg::Denied {
                            code: "approve_failed".into(),
                            message: format!("{error:#}"),
                        },
                    ),
                }
            }
            ClientMsg::ApprovePending { id } => {
                let raw_pw = read_frame(socket, 4096)?;
                let password = Zeroizing::new(
                    String::from_utf8(raw_pw.to_vec())
                        .map_err(|_| anyhow!("Password must be valid UTF-8"))?,
                );
                match self.approve_pending(&id, &password) {
                    Ok(key) => send_json(socket, &BrokerMsg::Approved { key }),
                    Err(error) => send_json(
                        socket,
                        &BrokerMsg::Denied {
                            code: "approve_failed".into(),
                            message: format!("{error:#}"),
                        },
                    ),
                }
            }
            ClientMsg::DenyPending { id } => match self.deny_pending(&id) {
                Ok(()) => send_json(socket, &BrokerMsg::Ok),
                Err(error) => send_json(
                    socket,
                    &BrokerMsg::Denied {
                        code: "deny_failed".into(),
                        message: format!("{error:#}"),
                    },
                ),
            },
            ClientMsg::Acquire {
                profile,
                requester,
                aliases,
            } => {
                if !valid_label(&profile) || !valid_label(&requester) {
                    return send_json(
                        socket,
                        &BrokerMsg::Denied {
                            code: "invalid_request".into(),
                            message: "Invalid profile or requester label".into(),
                        },
                    );
                }
                let _ = self.reload_policies();
                let (expected_aliases, expected_cdhash, protected) = {
                    let bundle = self
                        .bundle
                        .lock()
                        .map_err(|_| anyhow!("Broker policy lock poisoned"))?;
                    let Some(def) = bundle.service_profiles.get(&profile) else {
                        return send_json(
                            socket,
                            &BrokerMsg::Denied {
                                code: "unknown_profile".into(),
                                message: format!("Unknown service profile {profile}"),
                            },
                        );
                    };
                    (def.aliases.clone(), def.cdhash.clone(), bundle.protected)
                };
                if let Some(cdhash) = &expected_cdhash
                    && protected
                    && peer.as_ref().is_none_or(|p| p.verify(cdhash).is_err())
                {
                    let mut req = Request::new("broker", "tech".into(), Vec::new(), profile);
                    req.kee_session = Some(self.session_id.clone());
                    req.caller = peer.map(|p| p.caller);
                    let _ = self.log.append(&req, "denied_peer");
                    return send_json(
                        socket,
                        &BrokerMsg::Denied {
                            code: "denied_peer".into(),
                            message: "Peer code signature does not match pinned CDHash".into(),
                        },
                    );
                }
                if !aliases.is_empty() && aliases != expected_aliases {
                    return send_json(
                        socket,
                        &BrokerMsg::Denied {
                            code: "denied_aliases".into(),
                            message: "Requested aliases do not match profile".into(),
                        },
                    );
                }
                self.expire_all()?;
                let key = format!("service:{profile}");
                let maybe_values = {
                    let state = self
                        .state
                        .lock()
                        .map_err(|_| anyhow!("Broker state lock poisoned"))?;
                    state.leases.get(&key).map(MlockLease::values)
                };
                let mut audit_req = Request::new(
                    "broker",
                    "tech".into(),
                    expected_aliases.clone(),
                    key.clone(),
                );
                audit_req.kee_session = Some(self.session_id.clone());
                audit_req.caller = Some(Caller {
                    uid: my_uid,
                    pid: peer_pid,
                    parent_pid: None,
                    reported_session: Some(requester.clone()),
                });
                if let Some(values) = maybe_values {
                    self.log.append(&audit_req, "authorized")?;
                    send_json(
                        socket,
                        &BrokerMsg::Ready {
                            count: values.len(),
                        },
                    )?;
                    for val in values {
                        write_frame(socket, &val)?;
                    }
                    Ok(())
                } else {
                    self.log.append(&audit_req, "pending")?;
                    let id = audit_req.request_id.clone();
                    self.enqueue_pending(PendingRequest {
                        id: id.clone(),
                        kind: "service".into(),
                        profile,
                        requester,
                        pid: peer_pid,
                        uid: my_uid,
                        aliases: expected_aliases,
                        detail: "Service lease acquisition".into(),
                        at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                    })?;
                    send_json(
                        socket,
                        &BrokerMsg::Pending {
                            request_id: id,
                            message: "Profile is locked; approve it in Kee UI or broker console"
                                .into(),
                        },
                    )
                }
            }
            ClientMsg::HttpCall {
                profile,
                requester,
                request,
            } => {
                if !valid_label(&profile) || !valid_label(&requester) {
                    return send_json(
                        socket,
                        &BrokerMsg::Denied {
                            code: "invalid_request".into(),
                            message: "Invalid HTTP profile or requester label".into(),
                        },
                    );
                }
                let _ = self.reload_policies();
                let http_profile = {
                    let bundle = self
                        .bundle
                        .lock()
                        .map_err(|_| anyhow!("Broker policy lock poisoned"))?;
                    let Some(def) = bundle.http_profiles.get(&profile) else {
                        return send_json(
                            socket,
                            &BrokerMsg::Denied {
                                code: "unknown_profile".into(),
                                message: format!("Unknown HTTP profile {profile}"),
                            },
                        );
                    };
                    def.clone()
                };
                let mut audit_req = Request::new(
                    "http",
                    "tech".into(),
                    http_profile.aliases(),
                    format!("http:{profile} {} {}", request.method, request.url),
                );
                audit_req.kee_session = Some(self.session_id.clone());
                audit_req.caller = Some(Caller {
                    uid: my_uid,
                    pid: peer_pid,
                    parent_pid: None,
                    reported_session: Some(requester.clone()),
                });
                if let Err(error) = http_proxy::validate_request(&http_profile, &request) {
                    audit_req.error_code = Some("policy_denied".into());
                    let _ = self.log.append(&audit_req, "denied_policy");
                    return send_json(
                        socket,
                        &BrokerMsg::Denied {
                            code: "policy_denied".into(),
                            message: format!("{error:#}"),
                        },
                    );
                }
                self.expire_all()?;
                let key = format!("http:{profile}");
                let leased = {
                    let state = self
                        .state
                        .lock()
                        .map_err(|_| anyhow!("Broker state lock poisoned"))?;
                    state
                        .leases
                        .get(&key)
                        .map(|lease| (lease.selection.clone(), lease.values()))
                };
                let Some((selection, values)) = leased else {
                    self.log.append(&audit_req, "pending")?;
                    let id = audit_req.request_id.clone();
                    self.enqueue_pending(PendingRequest {
                        id: id.clone(),
                        kind: "http".into(),
                        profile,
                        requester,
                        pid: peer_pid,
                        uid: my_uid,
                        aliases: http_profile.aliases(),
                        detail: format!("{} {}", request.method, request.url),
                        at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                    })?;
                    return send_json(
                        socket,
                        &BrokerMsg::Pending {
                            request_id: id,
                            message: "HTTP profile is locked; approve it in Kee UI or broker"
                                .into(),
                        },
                    );
                };
                if http_profile.require_approval == ApprovalMode::PerRequest
                    && self.touch_id_enabled()
                    && crate::session::desktop::touch_id_available()
                    && self.require_desktop
                {
                    let reason = format!(
                        "Kee: approve {} {} via profile {}",
                        request.method, request.url, profile
                    );
                    if !crate::session::desktop::touch_id_authenticate(&reason).unwrap_or(false) {
                        audit_req.error_code = Some("biometric_denied".into());
                        let _ = self.log.append(&audit_req, "denied_operator");
                        return send_json(
                            socket,
                            &BrokerMsg::Denied {
                                code: "denied_operator".into(),
                                message: "Touch ID approval declined".into(),
                            },
                        );
                    }
                }
                self.log.append(&audit_req, "authorized")?;
                match http_proxy::execute_http(&http_profile, &selection, &values, &request) {
                    Ok(response) => send_json(socket, &BrokerMsg::HttpOk { response }),
                    Err(error) => send_json(
                        socket,
                        &BrokerMsg::Denied {
                            code: "http_failed".into(),
                            message: format!("{error:#}"),
                        },
                    ),
                }
            }
        }
    }
}

pub fn bind_listener(socket_path: &Path) -> Result<UnixListener> {
    if let Some(parent) = socket_path.parent() {
        config::private_dir(parent)?;
    }
    if socket_path.exists() {
        // Remove stale socket only if no live broker responds.
        if UnixStream::connect(socket_path).is_ok() {
            bail!(
                "Another Kee broker is already listening on {}",
                socket_path.display()
            );
        }
        let _ = fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("Cannot bind broker socket {}", socket_path.display()))?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

pub fn serve(
    policy_dir: Option<&Path>,
    socket_override: Option<&Path>,
    user_mode: bool,
    ttl_seconds: Option<u64>,
    headless: bool,
) -> Result<()> {
    read::disable_core_dumps()?;
    if let Some(secs) = ttl_seconds {
        ensure!((1..=MAX_TTL_SECONDS).contains(&secs), "Invalid broker TTL");
    }
    let bundle = PolicyBundle::load(policy_dir, user_mode)?;
    let socket_path = match socket_override {
        Some(p) => p.to_path_buf(),
        None => default_socket(policy_dir, user_mode)?,
    };
    let desktop = Desktop::start().ok();
    let require_desktop = desktop.is_some();
    let engine = Arc::new(BrokerEngine::new(
        bundle,
        socket_path.clone(),
        ttl_seconds.map(Duration::from_secs),
        require_desktop,
    )?);
    let listener = bind_listener(&socket_path)?;
    if let Some(ref d) = desktop {
        engine.sample_desktop(d.sample());
    }
    eprintln!(
        "Kee broker · {} ({})",
        engine.session_id,
        if user_mode {
            "user mode"
        } else {
            "protected mode"
        }
    );
    eprintln!("Socket · {}", socket_path.display());

    let stop = Arc::new(AtomicBool::new(false));
    let worker_engine = Arc::clone(&engine);
    let worker_stop = Arc::clone(&stop);
    let worker = thread::spawn(move || {
        while !worker_stop.load(Ordering::Acquire) {
            if audit::received_signal().is_some() {
                worker_stop.store(true, Ordering::Release);
                break;
            }
            let _ = worker_engine.expire_all();
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = worker_engine.handle_connection(&mut stream);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(35));
                }
                Err(_) => break,
            }
        }
    });

    if headless || !io::stdin().is_terminal() {
        while !stop.load(Ordering::Acquire) && audit::received_signal().is_none() {
            if let Some(ref d) = desktop {
                engine.sample_desktop(d.sample());
            }
            thread::sleep(Duration::from_millis(40));
        }
    } else {
        let console_engine = Arc::clone(&engine);
        let console_stop = Arc::clone(&stop);
        let console = thread::spawn(move || {
            loop {
                if console_stop.load(Ordering::Acquire) {
                    break;
                }
                eprint!("Kee broker [status / approve <kind:profile> / lock / quit] > ");
                let _ = io::stderr().flush();
                let mut line = String::new();
                match io::stdin().read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let trimmed = line.trim();
                if trimmed == "quit" || trimmed == "q" {
                    break;
                } else if trimmed == "status" {
                    if let Ok(snap) = console_engine.snapshot() {
                        eprintln!(
                            "Active leases: {} · Pending: {} · Desktop: {}",
                            snap.leases.len(),
                            snap.pending.len(),
                            if snap.desktop_active {
                                "active"
                            } else {
                                "locked"
                            }
                        );
                        for lease in snap.leases {
                            eprintln!(
                                "  ● {} ({}s left) · aliases: {}",
                                lease.key,
                                lease.remaining_seconds,
                                lease.aliases.join(", ")
                            );
                        }
                        for p in snap.pending {
                            eprintln!(
                                "  ⏳ [{}] {}:{} from {} (pid={}) · {}",
                                &p.id[..8.min(p.id.len())],
                                p.kind,
                                p.profile,
                                p.requester,
                                p.pid,
                                p.detail
                            );
                        }
                    }
                } else if trimmed == "lock" {
                    let _ = console_engine.lock(None);
                    eprintln!("Locked all active leases.");
                } else if let Some(target) = trimmed.strip_prefix("approve ") {
                    let target = target.trim();
                    let (kind, name) = target.split_once(':').unwrap_or(("service", target));
                    match read::prompt(false)
                        .and_then(|pw| console_engine.approve_profile(kind, name, &pw, None))
                    {
                        Ok(key) => eprintln!("Unlocked {key}"),
                        Err(err) => eprintln!("Approve failed: {err:#}"),
                    }
                } else if !trimmed.is_empty() {
                    eprintln!("Commands: status, approve <group|http|service>:<name>, lock, quit");
                }
            }
        });
        while !console.is_finished() && audit::received_signal().is_none() {
            if let Some(ref d) = desktop {
                engine.sample_desktop(d.sample());
            }
            thread::sleep(Duration::from_millis(25));
        }
        stop.store(true, Ordering::Release);
        let _ = console.join();
    }
    stop.store(true, Ordering::Release);
    let _ = worker.join();
    let _ = engine.lock(None);
    let _ = fs::remove_file(&socket_path);
    Ok(())
}

// --- Client APIs ---

pub fn client_status(socket_path: &Path) -> Result<BrokerSnapshot> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Kee broker is not running at {}", socket_path.display()))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    send_json(&mut stream, &ClientMsg::Status)?;
    match recv_json(&mut stream)? {
        BrokerMsg::Status { snapshot } => Ok(snapshot),
        BrokerMsg::Denied { code, message } => bail!("[{code}] {message}"),
        _ => bail!("Unexpected broker response"),
    }
}

pub fn client_lock(socket_path: &Path, key: Option<String>) -> Result<usize> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Kee broker is not running at {}", socket_path.display()))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    send_json(&mut stream, &ClientMsg::Lock { key })?;
    match recv_json(&mut stream)? {
        BrokerMsg::Locked { cleared } => Ok(cleared),
        BrokerMsg::Denied { code, message } => bail!("[{code}] {message}"),
        _ => bail!("Unexpected broker response"),
    }
}

pub fn client_approve(
    socket_path: &Path,
    kind: &str,
    profile: &str,
    password: &str,
    ttl_seconds: Option<u64>,
) -> Result<String> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Kee broker is not running at {}", socket_path.display()))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    send_json(
        &mut stream,
        &ClientMsg::Approve {
            kind: kind.to_owned(),
            profile: profile.to_owned(),
            ttl_seconds,
        },
    )?;
    write_frame(&mut stream, password.as_bytes())?;
    match recv_json(&mut stream)? {
        BrokerMsg::Approved { key } => Ok(key),
        BrokerMsg::Denied { code, message } => bail!("[{code}] {message}"),
        _ => bail!("Unexpected broker response"),
    }
}

pub fn client_approve_pending(socket_path: &Path, id: &str, password: &str) -> Result<String> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Kee broker is not running at {}", socket_path.display()))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    send_json(
        &mut stream,
        &ClientMsg::ApprovePending { id: id.to_owned() },
    )?;
    write_frame(&mut stream, password.as_bytes())?;
    match recv_json(&mut stream)? {
        BrokerMsg::Approved { key } => Ok(key),
        BrokerMsg::Denied { code, message } => bail!("[{code}] {message}"),
        _ => bail!("Unexpected broker response"),
    }
}

pub fn client_deny_pending(socket_path: &Path, id: &str) -> Result<()> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Kee broker is not running at {}", socket_path.display()))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    send_json(&mut stream, &ClientMsg::DenyPending { id: id.to_owned() })?;
    match recv_json(&mut stream)? {
        BrokerMsg::Ok => Ok(()),
        BrokerMsg::Denied { code, message } => bail!("[{code}] {message}"),
        _ => bail!("Unexpected broker response"),
    }
}

pub enum AcquireResult {
    Ready(read::Values),
    Pending(String),
}

pub fn client_acquire(
    socket_path: &Path,
    profile: &str,
    requester: &str,
    aliases: Vec<String>,
) -> Result<AcquireResult> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Kee broker is not running at {}", socket_path.display()))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    send_json(
        &mut stream,
        &ClientMsg::Acquire {
            profile: profile.to_owned(),
            requester: requester.to_owned(),
            aliases,
        },
    )?;
    match recv_json(&mut stream)? {
        BrokerMsg::Ready { count } => {
            let mut values = Vec::with_capacity(count);
            for _ in 0..count {
                values.push(read_frame(&mut stream, read::MAX_VALUE)?);
            }
            Ok(AcquireResult::Ready(values))
        }
        BrokerMsg::Pending { message, .. } => Ok(AcquireResult::Pending(message)),
        BrokerMsg::Denied { code, message } => bail!("[{code}] {message}"),
        _ => bail!("Unexpected broker response"),
    }
}

pub enum HttpCallResult {
    Response(HttpResponse),
    Pending(String),
}

pub fn client_http_call(
    socket_path: &Path,
    profile: &str,
    requester: &str,
    request: HttpRequest,
) -> Result<HttpCallResult> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Kee broker is not running at {}", socket_path.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    send_json(
        &mut stream,
        &ClientMsg::HttpCall {
            profile: profile.to_owned(),
            requester: requester.to_owned(),
            request,
        },
    )?;
    match recv_json(&mut stream)? {
        BrokerMsg::HttpOk { response } => Ok(HttpCallResult::Response(response)),
        BrokerMsg::Pending { message, .. } => Ok(HttpCallResult::Pending(message)),
        BrokerMsg::Denied { code, message } => bail!("[{code}] {message}"),
        _ => bail!("Unexpected broker response"),
    }
}

// --- Supervised local service runner: `kee run` ---

pub fn file_sha256_hex(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("Cannot read {}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn run_profile(
    profile_name: &str,
    policy_dir: Option<&Path>,
    socket_override: Option<&Path>,
    user_mode: bool,
    oneshot: bool,
    extra_args: &[OsString],
) -> Result<i32> {
    read::disable_core_dumps()?;
    let bundle = PolicyBundle::load(policy_dir, user_mode)?;
    let profile = bundle
        .service_profiles
        .get(profile_name)
        .with_context(|| format!("Unknown service profile '{profile_name}'"))?;
    let selection = profile.run_selection(&bundle.catalog)?;
    let binary = profile
        .binary_path
        .as_ref()
        .context("Profile requires binary_path to run via `kee run`")?;
    if let Some(expected_sha) = &profile.binary_sha256 {
        let actual = file_sha256_hex(binary)?;
        ensure!(
            actual.eq_ignore_ascii_case(expected_sha),
            "[policy_denied] Binary SHA-256 mismatch for {}; re-approve with `kee admin approve`",
            binary.display()
        );
    }
    let values = if oneshot {
        read::show_unlock(
            &bundle.config,
            &selection,
            false,
            Some(&binary.display().to_string()),
        );
        read::interactive_values(&bundle.config, &selection, false)?
    } else {
        let socket = match socket_override {
            Some(p) => p.to_path_buf(),
            None => default_socket(policy_dir, user_mode)?,
        };
        let requester = Caller::local()
            .reported_session
            .unwrap_or_else(|| format!("kee-run:{}", std::process::id()));
        match client_acquire(&socket, profile_name, &requester, profile.aliases.clone())? {
            AcquireResult::Ready(values) => values,
            AcquireResult::Pending(msg) => bail!("[locked] {msg}"),
        }
    };
    execute_mixed(&selection, values, binary, extra_args)
}

/// Deliver BOTH env bindings and attachment bindings simultaneously.
/// Attachments are exposed via private memory-backed pipes (`/dev/fd/<N>`)
/// named in `KEE_FILE_<ALIAS_UPPER>` so zero plaintext files touch disk.
pub fn execute_mixed(
    selection: &Selection,
    values: read::Values,
    binary: &Path,
    args: &[OsString],
) -> Result<i32> {
    ensure!(
        selection.len() == values.len(),
        "Selection and value count mismatch"
    );
    let mut cmd = Command::new(binary);
    cmd.args(args).env_remove("MASTER_PASSWORD");

    let mut pipe_readers: Vec<fs::File> = Vec::new();
    let mut writer_threads = Vec::new();
    let mut single_stdin_payload: Option<Zeroizing<Vec<u8>>> = None;
    let has_env = selection.iter().any(|(_, b)| b.env.is_some());
    let attachment_count = selection
        .iter()
        .filter(|(_, b)| b.attachment.is_some())
        .count();

    for ((alias, binding), value) in selection.iter().zip(values) {
        if let Some(env_name) = &binding.env {
            cmd.env(env_name, std::str::from_utf8(&value)?);
        } else if !has_env && attachment_count == 1 {
            single_stdin_payload = Some(value);
        } else {
            let mut fds = [0i32; 2];
            ensure!(unsafe { libc::pipe(fds.as_mut_ptr()) } == 0, "pipe failed");
            // Keep read end inheritable across exec, close write end on exec.
            unsafe {
                libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
                libc::fcntl(fds[0], libc::F_SETFD, 0);
            }
            use std::os::fd::FromRawFd;
            let reader = unsafe { fs::File::from_raw_fd(fds[0]) };
            let mut writer = unsafe { fs::File::from_raw_fd(fds[1]) };
            let env_key = format!(
                "KEE_FILE_{}",
                alias
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() {
                        c.to_ascii_uppercase()
                    } else {
                        '_'
                    })
                    .collect::<String>()
            );
            cmd.env(env_key, format!("/dev/fd/{}", reader.as_raw_fd()));
            pipe_readers.push(reader);
            writer_threads.push(thread::spawn(move || {
                let _ = writer.write_all(&value);
            }));
        }
    }

    if let Some(mut payload) = single_stdin_payload {
        let mut child = cmd.stdin(Stdio::piped()).spawn()?;
        let written = child
            .stdin
            .take()
            .context("Missing stdin pipe")?
            .write_all(&payload);
        payload.zeroize();
        let status = child.wait()?;
        written?;
        use std::os::unix::process::ExitStatusExt;
        return Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)));
    }
    if pipe_readers.is_empty() {
        let err = cmd.exec();
        return Err(err).context("Cannot exec service binary");
    }
    let mut child = cmd.spawn().context("Cannot spawn service binary")?;
    drop(pipe_readers);
    for handle in writer_threads {
        let _ = handle.join();
    }
    let status = child.wait()?;
    use std::os::unix::process::ExitStatusExt;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

// --- Admin subcommands (`kee admin`) ---

pub fn binary_cdhash(path: &Path) -> Option<String> {
    let out = Command::new("/usr/bin/codesign")
        .args(["--display", "--verbose=4"])
        .arg(path)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stderr);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("CDHash=") {
            let trimmed = rest.trim();
            if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

pub fn admin_status() -> Result<()> {
    let exe = std::env::current_exe()?;
    let protected_dir = Path::new(DEFAULT_DIR);
    let protected_bin = protected_dir.join("bin/kee");
    let state_dir = config::state_dir()?;
    println!("Kee Admin Status");
    println!("  Executable      · {}", exe.display());
    println!(
        "  Current CDHash  · {}",
        binary_cdhash(&exe).unwrap_or_else(|| "(unsigned / unavailable)".into())
    );
    println!(
        "  Self runtime    · {}",
        if signing::check_self().is_ok() {
            "Hardened Runtime verified"
        } else {
            "not Hardened Runtime"
        }
    );
    println!(
        "  Touch ID        · {}",
        if crate::session::desktop::touch_id_available() {
            "available"
        } else {
            "unavailable"
        }
    );
    println!("  User home       · {}", state_dir.display());
    println!(
        "  Protected home  · {} ({})",
        protected_dir.display(),
        if require_protected_file(&protected_bin).is_ok() {
            "installed & root-verified"
        } else if protected_dir.exists() {
            "exists, fails root/ACL check"
        } else {
            "not installed yet — run `kee admin install` for setup script"
        }
    );
    let user_sock = default_socket(None, true)?;
    let prot_sock = default_socket(None, false)?;
    for (label, sock) in [("Protected broker", prot_sock), ("User broker", user_sock)] {
        match client_status(&sock) {
            Ok(snap) => println!(
                "  {label:<16}· ONLINE ({} leases, {} pending) · {}",
                snap.leases.len(),
                snap.pending.len(),
                sock.display()
            ),
            Err(_) => println!("  {label:<16}· offline ({})", sock.display()),
        }
    }
    Ok(())
}

pub fn admin_install_script() -> Result<()> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let state_dir = config::state_dir()?;
    let cdhash = binary_cdhash(&exe).unwrap_or_else(|| "<re-sign with Hardened Runtime>".into());
    println!("#!/bin/sh");
    println!("# Audited Kee protected installation script (requires sudo)");
    println!("# Binary CDHash: {cdhash}");
    println!("set -eu");
    println!("kee_system='{DEFAULT_DIR}'");
    println!("kee_operator=$(/usr/bin/id -un)");
    println!("/usr/bin/codesign --verify --strict '{}'", exe.display());
    println!("sudo /usr/bin/install -d -o root -g wheel -m 0755 \"$kee_system/bin\"");
    println!("sudo /usr/bin/install -d -o \"$kee_operator\" -g staff -m 0700 \"$kee_system/run\"");
    println!(
        "sudo /usr/bin/install -o root -g wheel -m 0755 '{}' \"$kee_system/bin/kee\"",
        exe.display()
    );
    println!("for file in config.json access.json session-profiles.json http-profiles.json; do");
    println!("  if [ -f '{}/'\"$file\" ]; then", state_dir.display());
    println!(
        "    sudo /usr/bin/install -o root -g wheel -m 0600 '{}/'\"$file\" \"$kee_system/$file\"",
        state_dir.display()
    );
    println!(
        "    sudo /bin/chmod +a \"user:$kee_operator allow read,readattr,readsecurity\" \"$kee_system/$file\""
    );
    println!("  fi");
    println!("done");
    println!("echo 'Protected Kee installed. Verify with: kee admin status'");
    Ok(())
}

pub fn admin_launchd_plist(user_mode: bool) -> Result<()> {
    let bin = if user_mode {
        std::env::current_exe()?.canonicalize()?
    } else {
        PathBuf::from(DEFAULT_DIR).join("bin/kee")
    };
    let mode_arg = if user_mode {
        "    <string>--user-mode</string>\n"
    } else {
        ""
    };
    println!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.rotorex.kee.broker</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>broker</string>
{mode_arg}    <string>--headless</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
</dict>
</plist>"#,
        bin.display()
    );
    Ok(())
}

pub fn admin_approve(
    profile_name: &str,
    binary: &Path,
    aliases: Vec<String>,
    description: Option<String>,
    dir_override: Option<&Path>,
) -> Result<()> {
    let binary = binary
        .canonicalize()
        .with_context(|| format!("Cannot resolve binary {}", binary.display()))?;
    let dir = match dir_override {
        Some(p) => p.to_path_buf(),
        None => config::state_dir()?,
    };
    let catalog = Catalog::load(&dir.join("access.json"))?;
    for alias in &aliases {
        let binding = catalog
            .secrets
            .get(alias)
            .with_context(|| format!("Alias '{alias}' is not in {}/access.json", dir.display()))?;
        ensure!(
            binding.entry_uuid.is_some(),
            "Alias '{alias}' must be bound by entry_uuid before approving in a profile"
        );
    }
    let sha = file_sha256_hex(&binary)?;
    let cdhash = binary_cdhash(&binary);
    let profile = Profile {
        cdhash: cdhash.clone(),
        binary_path: Some(binary.clone()),
        binary_sha256: Some(sha.clone()),
        description,
        aliases: aliases.clone(),
    };
    let saved = mappings::save_profile(&dir, profile_name, profile)?;
    println!("Approved profile '{profile_name}' in {}", saved.display());
    println!("  Binary  · {}", binary.display());
    println!("  SHA-256 · {sha}");
    if let Some(cd) = cdhash {
        println!("  CDHash  · {cd}");
    }
    println!("  Aliases · {}", aliases.join(", "));
    Ok(())
}
