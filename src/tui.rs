use crate::{
    audit::{EventRecord, Filter, Log},
    broker::{self, BrokerEngine, BrokerSnapshot, LeaseSummary, PendingRequest, PolicyBundle},
    config::{self, Config, Scope},
    http_proxy::{self, HttpGroup, HttpProfile},
    mappings::{self, Profile},
    read::{self, BindSource, Binding, Catalog, VaultEntryMeta, VaultOverview},
    session::desktop::Desktop,
    transfer::{self, VpsTarget},
    ui::{RawMode, edit_line, one_line},
};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Local};
use console::{measure_text_width, style, truncate_str};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
        KeyModifiers,
    },
    execute, queue,
    style::Print,
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Requests,
    Policies,
    Vault,
    Activity,
}

impl Tab {
    const ALL: [Self; 4] = [Self::Requests, Self::Policies, Self::Vault, Self::Activity];

    fn next(self) -> Self {
        match self {
            Self::Requests => Self::Policies,
            Self::Policies => Self::Vault,
            Self::Vault => Self::Activity,
            Self::Activity => Self::Requests,
        }
    }

    fn prev(self) -> Self {
        match self {
            Self::Requests => Self::Activity,
            Self::Policies => Self::Requests,
            Self::Vault => Self::Policies,
            Self::Activity => Self::Vault,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Requests => "1 Requests & Leases",
            Self::Policies => "2 Policies & Access",
            Self::Vault => "3 Vault & Match",
            Self::Activity => "4 Activity",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActivityFilter {
    All,
    Authorized,
    Pending,
    Denied,
    Aborted,
    Http,
    Transfer,
}

impl ActivityFilter {
    fn next(self) -> Self {
        match self {
            Self::All => Self::Authorized,
            Self::Authorized => Self::Pending,
            Self::Pending => Self::Denied,
            Self::Denied => Self::Aborted,
            Self::Aborted => Self::Http,
            Self::Http => Self::Transfer,
            Self::Transfer => Self::All,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Authorized => "Authorized",
            Self::Pending => "Pending",
            Self::Denied => "Denied",
            Self::Aborted => "Aborted",
            Self::Http => "HTTP",
            Self::Transfer => "Transfer",
        }
    }

    fn matches(self, rec: &EventRecord) -> bool {
        match self {
            Self::All => true,
            Self::Authorized => rec.outcome == "authorized" || rec.outcome == "unlocked",
            Self::Pending => rec.outcome == "pending" || rec.outcome == "requested",
            Self::Denied => rec.outcome.starts_with("denied"),
            Self::Aborted => rec.outcome == "aborted" || rec.outcome == "interrupted",
            Self::Http => rec.request.workflow == "http",
            Self::Transfer => rec.request.workflow.starts_with("transfer"),
        }
    }
}

#[derive(Clone)]
enum RequestRow {
    Pending(PendingRequest),
    Lease(LeaseSummary),
}

#[derive(Clone)]
enum PolicyRow {
    Group { name: String, group: HttpGroup },
    Http { name: String, profile: HttpProfile },
    Service { name: String, profile: Profile },
    Vps { name: String, target: VpsTarget },
}

#[derive(Clone, Debug)]
enum SourceChoice {
    Field(String),
    Attachment(String),
}

impl SourceChoice {
    fn label(&self) -> String {
        match self {
            Self::Field(f) => format!("Field · {f}  →  env"),
            Self::Attachment(a) => format!("Attachment · {a}  →  stdin"),
        }
    }
}

enum Modal {
    /// Masked password prompt for approving a broker request/profile or unlocking vault metadata.
    Password {
        title: String,
        subtitle: String,
        target: PasswordTarget,
        input: Zeroizing<String>,
        cursor: usize,
    },
    /// Step 2 of manual match: choose a field or attachment on the selected KDBX entry.
    PickSource {
        entry: VaultEntryMeta,
        choices: Vec<SourceChoice>,
        selected: usize,
    },
    /// Step 3 of manual match: edit alias, target env (if field), and description.
    BindForm {
        entry: VaultEntryMeta,
        source: SourceChoice,
        alias: String,
        alias_cursor: usize,
        env_var: String,
        env_cursor: usize,
        description: String,
        desc_cursor: usize,
        focus_field: usize, // 0 = alias, 1 = env (only for Field), 2 = description
    },
    /// Confirm unbinding an alias from access.json.
    ConfirmUnbind { alias: String },
}

enum PasswordTarget {
    ApprovePending { id: String },
    ApproveProfile { kind: String, profile: String },
    UnlockVaultBrowse,
}

#[derive(Clone)]
struct Toast {
    text: String,
    is_error: bool,
}

struct AppState {
    tab: Tab,
    scope: Scope,
    user_mode: bool,
    policy_dir: PathBuf,
    socket_path: PathBuf,
    snapshot: Option<BrokerSnapshot>,
    catalog: Option<Catalog>,
    service_profiles: BTreeMap<String, Profile>,
    http_profiles: BTreeMap<String, HttpProfile>,
    http_groups: BTreeMap<String, HttpGroup>,
    vps_targets: BTreeMap<String, VpsTarget>,
    events: Vec<EventRecord>,
    vault_overview: Option<VaultOverview>,
    vault_browse_mode: bool,
    vault_filter: String,
    vault_filter_cursor: usize,
    vault_filtering: bool,
    activity_filter: ActivityFilter,
    activity_search: String,
    activity_search_cursor: usize,
    activity_searching: bool,
    sel_requests: usize,
    sel_policies: usize,
    sel_vault: usize,
    sel_activity: usize,
    modal: Option<Modal>,
    toast: Option<Toast>,
}

impl AppState {
    fn new(policy_dir: PathBuf, socket_path: PathBuf, user_mode: bool) -> Self {
        Self {
            tab: Tab::Requests,
            scope: Scope::Tech,
            user_mode,
            policy_dir,
            socket_path,
            snapshot: None,
            catalog: None,
            service_profiles: BTreeMap::new(),
            http_profiles: BTreeMap::new(),
            http_groups: BTreeMap::new(),
            vps_targets: BTreeMap::new(),
            events: Vec::new(),
            vault_overview: None,
            vault_browse_mode: false,
            vault_filter: String::new(),
            vault_filter_cursor: 0,
            vault_filtering: false,
            activity_filter: ActivityFilter::All,
            activity_search: String::new(),
            activity_search_cursor: 0,
            activity_searching: false,
            sel_requests: 0,
            sel_policies: 0,
            sel_vault: 0,
            sel_activity: 0,
            modal: None,
            toast: None,
        }
    }

    fn refresh(&mut self, engine: Option<&Arc<BrokerEngine>>) {
        if let Some(eng) = engine {
            self.snapshot = eng.snapshot().ok();
        } else {
            self.snapshot = broker::client_status(&self.socket_path).ok();
        }
        let catalog_path = self.active_catalog_path();
        self.catalog = catalog_path.and_then(|p| Catalog::load(&p).ok());
        self.service_profiles = mappings::profiles_from(&self.policy_dir).unwrap_or_default();
        let (http_profiles, http_groups) =
            http_proxy::profiles_and_groups_from(&self.policy_dir).unwrap_or_default();
        self.http_profiles = http_profiles;
        self.http_groups = http_groups;
        self.vps_targets = transfer::targets_from(&self.policy_dir).unwrap_or_default();
        if let Ok(log) = Log::local()
            && let Ok(mut records) = log.read_filtered(&Filter {
                tail: Some(200),
                ..Filter::default()
            })
        {
            records.reverse();
            self.events = records;
        }
        self.clamp_selections();
    }

    fn active_catalog_path(&self) -> Option<PathBuf> {
        match self.scope {
            Scope::Tech => Some(self.policy_dir.join("access.json")),
            Scope::Life => Scope::Life.catalog_path().ok(),
        }
    }

    fn active_config(&self) -> Result<Config> {
        match self.scope {
            Scope::Tech => Config::load_from(&self.policy_dir, Scope::Tech)
                .or_else(|_| Config::load(Scope::Tech)),
            Scope::Life => Config::load(Scope::Life),
        }
    }

    fn request_rows(&self) -> Vec<RequestRow> {
        let mut rows = Vec::new();
        if let Some(snap) = &self.snapshot {
            for p in &snap.pending {
                rows.push(RequestRow::Pending(p.clone()));
            }
            for l in &snap.leases {
                rows.push(RequestRow::Lease(l.clone()));
            }
        }
        rows
    }

    fn policy_rows(&self) -> Vec<PolicyRow> {
        let mut rows = Vec::new();
        for (name, group) in &self.http_groups {
            rows.push(PolicyRow::Group {
                name: name.clone(),
                group: group.clone(),
            });
        }
        for (name, profile) in &self.http_profiles {
            rows.push(PolicyRow::Http {
                name: name.clone(),
                profile: profile.clone(),
            });
        }
        for (name, profile) in &self.service_profiles {
            rows.push(PolicyRow::Service {
                name: name.clone(),
                profile: profile.clone(),
            });
        }
        for (name, target) in &self.vps_targets {
            rows.push(PolicyRow::Vps {
                name: name.clone(),
                target: target.clone(),
            });
        }
        rows
    }

    fn filtered_vault_entries(&self) -> Vec<&VaultEntryMeta> {
        let Some(overview) = &self.vault_overview else {
            return Vec::new();
        };
        let q = self.vault_filter.to_lowercase();
        overview
            .entries
            .iter()
            .filter(|e| {
                if q.is_empty() {
                    return true;
                }
                let hay = format!(
                    "{} {} {} {}",
                    e.path,
                    e.uuid,
                    e.fields.join(" "),
                    e.attachments.join(" ")
                )
                .to_lowercase();
                q.split_whitespace().all(|w| hay.contains(w))
            })
            .collect()
    }

    fn catalog_rows(&self) -> Vec<(String, Binding)> {
        let Some(cat) = &self.catalog else {
            return Vec::new();
        };
        let q = self.vault_filter.to_lowercase();
        cat.secrets
            .iter()
            .filter(|(alias, b)| {
                if q.is_empty() {
                    return true;
                }
                let hay = format!(
                    "{alias} {} {} {}",
                    b.description,
                    b.env.as_deref().unwrap_or(""),
                    b.attachment.as_deref().unwrap_or("")
                )
                .to_lowercase();
                q.split_whitespace().all(|w| hay.contains(w))
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    fn filtered_events(&self) -> Vec<&EventRecord> {
        let q = self.activity_search.to_lowercase();
        self.events
            .iter()
            .filter(|rec| {
                if !self.activity_filter.matches(rec) {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                let hay = format!(
                    "{} {} {} {} {} {}",
                    rec.outcome,
                    rec.request.workflow,
                    rec.request.recipient,
                    rec.request.aliases.join(" "),
                    rec.request
                        .caller
                        .as_ref()
                        .and_then(|c| c.reported_session.as_deref())
                        .unwrap_or(""),
                    rec.request.error_code.as_deref().unwrap_or("")
                )
                .to_lowercase();
                q.split_whitespace().all(|w| hay.contains(w))
            })
            .collect()
    }

    fn clamp_selections(&mut self) {
        let r_len = self.request_rows().len();
        self.sel_requests = self.sel_requests.min(r_len.saturating_sub(1));
        let p_len = self.policy_rows().len();
        self.sel_policies = self.sel_policies.min(p_len.saturating_sub(1));
        let v_len = if self.vault_browse_mode {
            self.filtered_vault_entries().len()
        } else {
            self.catalog_rows().len()
        };
        self.sel_vault = self.sel_vault.min(v_len.saturating_sub(1));
        let a_len = self.filtered_events().len();
        self.sel_activity = self.sel_activity.min(a_len.saturating_sub(1));
    }

    fn set_toast(&mut self, text: impl Into<String>, is_error: bool) {
        self.toast = Some(Toast {
            text: one_line(&text.into()),
            is_error,
        });
    }
}

fn slugify(input: &str, uppercase: bool) -> String {
    let mut out = String::new();
    let sep = if uppercase { '_' } else { '-' };
    let mut prev_sep = true;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(if uppercase {
                ch.to_ascii_uppercase()
            } else {
                ch.to_ascii_lowercase()
            });
            prev_sep = false;
        } else if !prev_sep {
            out.push(sep);
            prev_sep = true;
        }
    }
    let trimmed = out.trim_matches(sep);
    if trimmed.is_empty() {
        if uppercase {
            "API_TOKEN".to_owned()
        } else {
            "credential".to_owned()
        }
    } else if uppercase && trimmed.as_bytes()[0].is_ascii_digit() {
        format!("K_{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

fn format_duration_short(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

fn format_local_time(iso: &str) -> String {
    DateTime::parse_from_rfc3339(iso)
        .map(|dt| dt.with_timezone(&Local).format("%H:%M:%S").to_string())
        .unwrap_or_else(|_| iso.chars().take(19).collect())
}

fn pad_column(text: &str, width: usize) -> String {
    let truncated = truncate_str(text, width, "…");
    let vis = measure_text_width(&truncated);
    if vis < width {
        format!("{truncated}{}", " ".repeat(width - vis))
    } else {
        truncated.into_owned()
    }
}

fn combine_columns(
    left: &[String],
    right: &[String],
    left_w: usize,
    right_w: usize,
    rows: usize,
) -> Vec<String> {
    let divider = format!("  {}  ", style("│").dim());
    let mut out = Vec::with_capacity(rows);
    for i in 0..rows {
        let l = left.get(i).map(String::as_str).unwrap_or("");
        let r = right.get(i).map(String::as_str).unwrap_or("");
        out.push(format!(
            "   {}{}{}",
            pad_column(l, left_w),
            divider,
            pad_column(r, right_w)
        ));
    }
    out
}

fn render_header(state: &AppState, cols: usize) -> Vec<String> {
    let brand = format!(
        "   {}  {}",
        style("Kee").bold().cyan(),
        style("Control Center").dim()
    );
    let status_pill = match &state.snapshot {
        Some(snap) => {
            let mode = if snap.protected_mode {
                style("protected").green()
            } else {
                style("user mode").cyan()
            };
            let pending_badge = if !snap.pending.is_empty() {
                format!(
                    "   {}",
                    style(format!("⏳ {} pending", snap.pending.len()))
                        .yellow()
                        .bold()
                )
            } else {
                String::new()
            };
            let lock_dot = if snap.desktop_active {
                style("●").green()
            } else {
                style("○").red()
            };
            format!(
                "{lock_dot} Broker ({mode}) · {} lease(s){pending_badge}",
                snap.leases.len()
            )
        }
        None => {
            let mode = if state.user_mode {
                "user mode"
            } else {
                "protected"
            };
            format!("{} Broker offline ({mode})", style("○").dim())
        }
    };
    let brand_w = measure_text_width(&brand);
    let pill_w = measure_text_width(&status_pill);
    let gap = cols.saturating_sub(brand_w + pill_w + 3).max(2);
    let top_line = format!("{brand}{}{status_pill}", " ".repeat(gap));

    let mut tab_parts = Vec::new();
    for tab in Tab::ALL {
        let mut label = tab.label().to_owned();
        if tab == Tab::Requests
            && let Some(snap) = &state.snapshot
            && !snap.pending.is_empty()
        {
            label.push_str(&format!(" ({})", snap.pending.len()));
        }
        if tab == state.tab {
            tab_parts.push(format!(
                "{}",
                style(format!(" {label} ")).bold().cyan().underlined()
            ));
        } else {
            tab_parts.push(format!("{}", style(format!(" {label} ")).dim()));
        }
    }
    let tab_line = format!("   {}", tab_parts.join("   "));
    let rule = format!("   {}", style("─".repeat(cols.saturating_sub(6))).dim());
    vec![
        String::new(),
        top_line,
        String::new(),
        tab_line,
        rule,
        String::new(),
    ]
}

fn render_requests_tab(
    state: &AppState,
    left_w: usize,
    right_w: usize,
    body_h: usize,
) -> Vec<String> {
    let rows = state.request_rows();
    let mut left = Vec::new();
    let mut right = Vec::new();

    if rows.is_empty() {
        left.push(format!("{}", style("PENDING & ACTIVE ACCESS").bold().dim()));
        left.push(String::new());
        left.push(format!(
            "  {}  No pending requests or active leases.",
            style("○").dim()
        ));
        left.push(String::new());
        left.push(format!(
            "  {}",
            style("When an agent or local service calls Kee,").dim()
        ));
        left.push(format!(
            "  {}",
            style("its request appears here for review.").dim()
        ));
        left.push(String::new());
        left.push(format!(
            "  {}",
            style("Tip: Switch to [2 Policies] to pre-approve a profile.").cyan()
        ));

        right.push(format!("{}", style("BROKER STATUS").bold().dim()));
        right.push(String::new());
        if let Some(snap) = &state.snapshot {
            right.push(format!("Socket      {}", style(&snap.socket_path).dim()));
            right.push(format!(
                "Security    {}",
                if snap.protected_mode {
                    style("Root-owned /Library policy").green()
                } else {
                    style("User mode (~/.toolbelt/kee)").yellow()
                }
            ));
            right.push(format!(
                "Desktop     {}",
                if snap.desktop_active {
                    style("Unlocked & active").green()
                } else {
                    style("Locked / inactive").red()
                }
            ));
            right.push(format!(
                "Touch ID    {}",
                if snap.touch_id_available {
                    style("Available").green()
                } else {
                    style("Password only").dim()
                }
            ));
            right.push(String::new());
            right.push(format!(
                "Configured  {} group · {} HTTP · {} service · {} VPS",
                state.http_groups.len(),
                state.http_profiles.len(),
                state.service_profiles.len(),
                state.vps_targets.len()
            ));
        } else {
            right.push(format!("{}", style("No live broker attached.").dim()));
            right.push(String::new());
            right.push("Start one with: kee broker --user-mode".into());
        }
    } else {
        left.push(format!(
            "{}",
            style("REQUESTS & ACTIVE LEASES").bold().dim()
        ));
        left.push(String::new());
        for (idx, item) in rows.iter().enumerate() {
            let sel = idx == state.sel_requests;
            let ptr = if sel {
                style("›").cyan().bold()
            } else {
                style(" ")
            };
            let line = match item {
                RequestRow::Pending(p) => {
                    let badge = style("⏳").yellow();
                    let label = format!("{}:{}", p.kind, p.profile);
                    let styled = if sel {
                        style(label).bold()
                    } else {
                        style(label)
                    };
                    format!("{ptr} {badge} {styled}  {}", style(&p.requester).dim())
                }
                RequestRow::Lease(l) => {
                    let badge = style("●").green();
                    let ttl = format_duration_short(l.remaining_seconds);
                    let styled = if sel {
                        style(&l.key).bold()
                    } else {
                        style(&l.key)
                    };
                    format!("{ptr} {badge} {styled}  {}", style(ttl).dim())
                }
            };
            left.push(line);
        }

        if let Some(selected) = rows.get(state.sel_requests) {
            match selected {
                RequestRow::Pending(p) => {
                    right.push(format!(
                        "{}  {}",
                        style("PENDING REQUEST").bold().yellow(),
                        style(&p.id[..8.min(p.id.len())]).dim()
                    ));
                    right.push(String::new());
                    right.push(format!("Profile     {}:{}", p.kind, p.profile));
                    right.push(format!("Requester   {}", p.requester));
                    right.push(format!("Process     pid={} · uid={}", p.pid, p.uid));
                    right.push(format!("Requested   {}", format_local_time(&p.at)));
                    right.push(String::new());
                    right.push(format!("{}", style("SCOPE & ACTION").bold().dim()));
                    right.push(format!("Action      {}", p.detail));
                    right.push(format!("Aliases     {}", p.aliases.join(", ")));
                    right.push(String::new());
                    if state.snapshot.is_some() {
                        right.push(format!(
                            "{} Approve (unlock)    {} Deny",
                            style("[a]").green().bold(),
                            style("[d]").red().bold()
                        ));
                    } else {
                        right.push(format!(
                            "{}",
                            style("Broker offline: start `kee broker --user-mode` first.").dim()
                        ));
                    }
                }
                RequestRow::Lease(l) => {
                    right.push(format!(
                        "{}",
                        style("ACTIVE LEASE (MLOCK MEMORY)").bold().green()
                    ));
                    right.push(String::new());
                    right.push(format!("Profile     {}", l.key));
                    right.push(format!(
                        "Remaining   {}",
                        style(format_duration_short(l.remaining_seconds)).green()
                    ));
                    right.push(format!("Approved    {}", format_local_time(&l.approved_at)));
                    right.push(String::new());
                    right.push(format!("{}", style("GRANTED CREDENTIALS").bold().dim()));
                    for alias in &l.aliases {
                        right.push(format!("  · {alias}"));
                    }
                    if !l.requesters.is_empty() {
                        right.push(String::new());
                        right.push(format!("Requesters  {}", l.requesters.join(", ")));
                    }
                    right.push(String::new());
                    right.push(format!(
                        "{} Lock this lease    {} Lock ALL",
                        style("[l]").yellow().bold(),
                        style("[L]").red().bold()
                    ));
                }
            }
        }
    }

    if left_w > 0 && right_w > 0 {
        combine_columns(&left, &right, left_w, right_w, body_h)
    } else {
        left.into_iter()
            .chain(std::iter::once(String::new()))
            .chain(right)
            .take(body_h)
            .map(|l| format!("   {l}"))
            .collect()
    }
}

fn render_policies_tab(
    state: &AppState,
    left_w: usize,
    right_w: usize,
    body_h: usize,
) -> Vec<String> {
    let rows = state.policy_rows();
    let mut left = Vec::new();
    let mut right = Vec::new();

    left.push(format!(
        "{}",
        style("ACCESS POLICIES & TARGETS").bold().dim()
    ));
    left.push(String::new());

    if rows.is_empty() {
        left.push(format!(
            "  {}  No profiles configured yet.",
            style("○").dim()
        ));
        left.push(String::new());
        left.push(format!(
            "  {}",
            style("HTTP:    kee http init-template cloudflare --name cf --alias ...").dim()
        ));
        left.push(format!(
            "  {}",
            style("Service: kee admin approve cockpit --binary ... --alias ...").dim()
        ));
    } else {
        for (idx, row) in rows.iter().enumerate() {
            let sel = idx == state.sel_policies;
            let ptr = if sel {
                style("›").cyan().bold()
            } else {
                style(" ")
            };
            let line = match row {
                PolicyRow::Group { name, group } => {
                    let total = group.profiles.len();
                    let active_count = state.snapshot.as_ref().map_or(0, |s| {
                        group
                            .profiles
                            .iter()
                            .filter(|p| s.leases.iter().any(|l| l.key == format!("http:{p}")))
                            .count()
                    });
                    let dot = if total > 0 && active_count == total {
                        style("●").green()
                    } else if active_count > 0 {
                        style("◐").yellow()
                    } else {
                        style("○").dim()
                    };
                    let tag = style("GRP ").green().bold();
                    let label = if sel { style(name).bold() } else { style(name) };
                    format!(
                        "{ptr} {dot} {tag}  {label}  {}",
                        style(format!("({active_count}/{total})")).dim()
                    )
                }
                PolicyRow::Http { name, .. } => {
                    let active = state
                        .snapshot
                        .as_ref()
                        .is_some_and(|s| s.leases.iter().any(|l| l.key == format!("http:{name}")));
                    let dot = if active {
                        style("●").green()
                    } else {
                        style("○").dim()
                    };
                    let tag = style("HTTP").cyan();
                    let label = if sel { style(name).bold() } else { style(name) };
                    format!("{ptr} {dot} {tag:<4}  {label}")
                }
                PolicyRow::Service { name, .. } => {
                    let active = state.snapshot.as_ref().is_some_and(|s| {
                        s.leases.iter().any(|l| l.key == format!("service:{name}"))
                    });
                    let dot = if active {
                        style("●").green()
                    } else {
                        style("○").dim()
                    };
                    let tag = style("SVC ").magenta();
                    let label = if sel { style(name).bold() } else { style(name) };
                    format!("{ptr} {dot} {tag}  {label}")
                }
                PolicyRow::Vps { name, .. } => {
                    let tag = style("VPS ").yellow();
                    let label = if sel { style(name).bold() } else { style(name) };
                    format!("{ptr} · {tag}  {label}")
                }
            };
            left.push(line);
        }

        if let Some(selected) = rows.get(state.sel_policies) {
            match selected {
                PolicyRow::Group { name, group } => {
                    right.push(format!(
                        "{}  {}",
                        style("HTTP PROFILE GROUP").bold().green(),
                        name
                    ));
                    right.push(String::new());
                    right.push(group.description.clone());
                    right.push(String::new());
                    right.push(format!("{}", style("MEMBER PROFILES").bold().dim()));
                    for member in &group.profiles {
                        let active = state.snapshot.as_ref().is_some_and(|s| {
                            s.leases.iter().any(|l| l.key == format!("http:{member}"))
                        });
                        let dot = if active {
                            style("●").green()
                        } else {
                            style("○").dim()
                        };
                        let hosts = state
                            .http_profiles
                            .get(member)
                            .map(|p| p.allowed_hosts.join(", "))
                            .unwrap_or_default();
                        right.push(format!("  {dot} {member}  {}", style(hosts).dim()));
                    }
                    if state.snapshot.is_some() {
                        right.push(String::new());
                        right.push(format!(
                            "{} Unlock all {} profiles (1 password)",
                            style("[a]").green().bold(),
                            group.profiles.len()
                        ));
                    }
                }
                PolicyRow::Http { name, profile } => {
                    right.push(format!(
                        "{}  {}",
                        style("HTTP CAPABILITY").bold().cyan(),
                        name
                    ));
                    right.push(String::new());
                    right.push(profile.description.clone());
                    right.push(String::new());
                    right.push(format!("Hosts       {}", profile.allowed_hosts.join(", ")));
                    right.push(format!(
                        "Methods     {}",
                        profile.allowed_methods.join(", ")
                    ));
                    right.push(format!(
                        "Paths       {}",
                        profile.allowed_path_prefixes.join(", ")
                    ));
                    right.push(format!("Approval    {:?}", profile.require_approval));
                    right.push(String::new());
                    right.push(format!("{}", style("CREDENTIAL INJECTIONS").bold().dim()));
                    for inj in &profile.inject {
                        right.push(format!("  · {}", inj.summary()));
                    }
                    if state.snapshot.is_some() {
                        right.push(String::new());
                        right.push(format!(
                            "{} Pre-unlock this HTTP profile",
                            style("[a]").green().bold()
                        ));
                    }
                }
                PolicyRow::Service { name, profile } => {
                    right.push(format!(
                        "{}  {}",
                        style("LOCAL SERVICE").bold().magenta(),
                        name
                    ));
                    right.push(String::new());
                    if let Some(desc) = &profile.description {
                        right.push(desc.clone());
                        right.push(String::new());
                    }
                    if let Some(path) = &profile.binary_path {
                        right.push(format!("Binary      {}", path.display()));
                    }
                    if let Some(cd) = &profile.cdhash {
                        right.push(format!("CDHash      {}", &cd[..16.min(cd.len())]));
                    }
                    if let Some(sha) = &profile.binary_sha256 {
                        right.push(format!("SHA-256     {}…", &sha[..16.min(sha.len())]));
                    }
                    right.push(String::new());
                    right.push(format!("{}", style("BOUND ALIASES").bold().dim()));
                    for alias in &profile.aliases {
                        right.push(format!("  · {alias}"));
                    }
                    if state.snapshot.is_some() {
                        right.push(String::new());
                        right.push(format!(
                            "{} Pre-unlock this service profile",
                            style("[a]").green().bold()
                        ));
                    }
                }
                PolicyRow::Vps { name, target } => {
                    right.push(format!(
                        "{}  {}",
                        style("REMOTE VPS TARGET").bold().yellow(),
                        name
                    ));
                    right.push(String::new());
                    right.push(target.description.clone());
                    right.push(String::new());
                    right.push(format!("SSH host    {}", target.host));
                    if let Some(unit) = &target.reload_unit {
                        right.push(format!("Reload unit {unit}"));
                    }
                    right.push(String::new());
                    right.push(format!("{}", style("ENCRYPTED CREDENTIALS").bold().dim()));
                    for cred in &target.credentials {
                        let file = cred
                            .file
                            .clone()
                            .unwrap_or_else(|| format!("{}.cred", cred.credential));
                        right.push(format!(
                            "  · {} → /etc/credstore.encrypted/{file}",
                            cred.alias
                        ));
                    }
                    right.push(String::new());
                    right.push(format!(
                        "{}",
                        style(format!(
                            "Sync: kee transfer --scope tech --target-group {name} --rotate"
                        ))
                        .dim()
                    ));
                }
            }
        }
    }

    if left_w > 0 && right_w > 0 {
        combine_columns(&left, &right, left_w, right_w, body_h)
    } else {
        left.into_iter()
            .chain(std::iter::once(String::new()))
            .chain(right)
            .take(body_h)
            .map(|l| format!("   {l}"))
            .collect()
    }
}

fn render_vault_tab(state: &AppState, left_w: usize, right_w: usize, body_h: usize) -> Vec<String> {
    let mut left = Vec::new();
    let mut right = Vec::new();

    let mode_label = if state.vault_browse_mode {
        format!(
            "{}  {}",
            style("VAULT ENTRIES (MANUAL MATCH)").bold().cyan(),
            style(format!("[scope: {}]", state.scope)).dim()
        )
    } else {
        format!(
            "{}  {}",
            style("CATALOG BINDINGS").bold().dim(),
            style(format!("[scope: {}]", state.scope)).dim()
        )
    };
    left.push(mode_label);
    if state.vault_filtering || !state.vault_filter.is_empty() {
        let marker = if state.vault_filtering { "› " } else { "  " };
        left.push(format!(
            "{}Filter: {}",
            style(marker).cyan(),
            state.vault_filter
        ));
    } else {
        left.push(String::new());
    }

    if state.vault_browse_mode {
        let entries = state.filtered_vault_entries();
        if entries.is_empty() {
            left.push(format!("  {}", style("No matching vault entries.").dim()));
        } else {
            let max_rows = body_h.saturating_sub(3).max(1);
            let start = state.sel_vault.saturating_sub(max_rows / 2);
            for (idx, entry) in entries.iter().enumerate().skip(start).take(max_rows) {
                let sel = idx == state.sel_vault;
                let ptr = if sel {
                    style("›").cyan().bold()
                } else {
                    style(" ")
                };
                let label = if sel {
                    style(&entry.path).bold()
                } else {
                    style(&entry.path)
                };
                left.push(format!("{ptr} {label}"));
            }
            if let Some(entry) = entries.get(state.sel_vault) {
                right.push(format!(
                    "{}",
                    style("ENTRY METADATA (VALUES HIDDEN)").bold().cyan()
                ));
                right.push(String::new());
                right.push(format!("Title       {}", entry.title));
                right.push(format!("Path        {}", entry.path));
                right.push(format!("UUID        {}", style(entry.uuid).dim()));
                right.push(String::new());
                right.push(format!("{}", style("AVAILABLE FIELDS").bold().dim()));
                if entry.fields.is_empty() {
                    right.push("  (none)".into());
                } else {
                    for f in &entry.fields {
                        right.push(format!("  · {f}"));
                    }
                }
                if !entry.attachments.is_empty() {
                    right.push(String::new());
                    right.push(format!("{}", style("ATTACHMENTS").bold().dim()));
                    for a in &entry.attachments {
                        right.push(format!("  · {a}"));
                    }
                }
                right.push(String::new());
                right.push(format!(
                    "{} Bind field/file    {} Filter    {} Back to catalog",
                    style("[Enter]").green().bold(),
                    style("[/]").cyan(),
                    style("[b]").dim()
                ));
            }
        }
    } else {
        let rows = state.catalog_rows();
        if rows.is_empty() {
            left.push(format!(
                "  {}",
                style("No aliases bound in this scope yet.").dim()
            ));
            left.push(String::new());
            left.push(format!(
                "  {} Unlock vault & match entries manually",
                style("[m]").green().bold()
            ));
        } else {
            let max_rows = body_h.saturating_sub(3).max(1);
            let start = state.sel_vault.saturating_sub(max_rows / 2);
            for (idx, (alias, binding)) in rows.iter().enumerate().skip(start).take(max_rows) {
                let sel = idx == state.sel_vault;
                let ptr = if sel {
                    style("›").cyan().bold()
                } else {
                    style(" ")
                };
                let dest = binding.env.as_deref().unwrap_or("stdin");
                let label = if sel {
                    style(alias).bold()
                } else {
                    style(alias)
                };
                left.push(format!(
                    "{ptr} {label}  {}",
                    style(format!("→ {dest}")).dim()
                ));
            }
            if let Some((alias, binding)) = rows.get(state.sel_vault) {
                right.push(format!(
                    "{}  {}",
                    style("ALIAS BINDING").bold().cyan(),
                    alias
                ));
                right.push(String::new());
                right.push(binding.description.clone());
                right.push(String::new());
                right.push(format!("Locator     {}", binding.locator()));
                if let Some(att) = &binding.attachment {
                    right.push(format!("Channel     Attachment {att} → stdin"));
                } else {
                    right.push(format!(
                        "Channel     Field {} → env {}",
                        binding.field,
                        binding.env.as_deref().unwrap_or("(unset)")
                    ));
                }
                let used_by: Vec<String> = state
                    .http_profiles
                    .iter()
                    .filter(|(_, p)| p.aliases().iter().any(|a| a == alias))
                    .map(|(n, _)| format!("http:{n}"))
                    .chain(
                        state
                            .service_profiles
                            .iter()
                            .filter(|(_, p)| p.aliases.iter().any(|a| a == alias))
                            .map(|(n, _)| format!("svc:{n}")),
                    )
                    .chain(
                        state
                            .vps_targets
                            .iter()
                            .filter(|(_, t)| t.credentials.iter().any(|c| c.alias == *alias))
                            .map(|(n, _)| format!("vps:{n}")),
                    )
                    .collect();
                right.push(String::new());
                right.push(format!(
                    "Used by     {}",
                    if used_by.is_empty() {
                        "(unassigned)".to_owned()
                    } else {
                        used_by.join(", ")
                    }
                ));
                right.push(String::new());
                right.push(format!(
                    "{} Manual match from vault    {} Unbind    {} Switch scope",
                    style("[m]").green().bold(),
                    style("[x]").red(),
                    style("[s]").cyan()
                ));
            }
        }
    }

    if left_w > 0 && right_w > 0 {
        combine_columns(&left, &right, left_w, right_w, body_h)
    } else {
        left.into_iter()
            .chain(std::iter::once(String::new()))
            .chain(right)
            .take(body_h)
            .map(|l| format!("   {l}"))
            .collect()
    }
}

fn render_activity_tab(
    state: &AppState,
    left_w: usize,
    right_w: usize,
    body_h: usize,
) -> Vec<String> {
    let events = state.filtered_events();
    let mut left = Vec::new();
    let mut right = Vec::new();

    left.push(format!(
        "{}  {}",
        style("LIVE AUDIT ACTIVITY").bold().dim(),
        style(format!("[filter: {}]", state.activity_filter.label())).cyan()
    ));
    if state.activity_searching || !state.activity_search.is_empty() {
        let marker = if state.activity_searching {
            "› "
        } else {
            "  "
        };
        left.push(format!(
            "{}Search: {}",
            style(marker).cyan(),
            state.activity_search
        ));
    } else {
        left.push(String::new());
    }

    if events.is_empty() {
        left.push(format!("  {}", style("No matching audit events.").dim()));
    } else {
        let max_rows = body_h.saturating_sub(3).max(1);
        let start = state.sel_activity.saturating_sub(max_rows / 2);
        for (idx, rec) in events.iter().enumerate().skip(start).take(max_rows) {
            let sel = idx == state.sel_activity;
            let ptr = if sel {
                style("›").cyan().bold()
            } else {
                style(" ")
            };
            let icon = match rec.outcome.as_str() {
                "authorized" | "unlocked" => style("✓").green(),
                "pending" | "requested" => style("⏳").yellow(),
                o if o.starts_with("denied") => style("✗").red(),
                "locked" | "expired" | "revoked_desktop" => style("⊘").dim(),
                _ => style("·").yellow(),
            };
            let time = format_local_time(&rec.at);
            let wf = rec.request.workflow.to_uppercase();
            let aliases = if rec.request.aliases.is_empty() {
                rec.request.recipient.clone()
            } else {
                rec.request.aliases.join(",")
            };
            let line = format!("{ptr} {} {icon} {:<8} {}", style(time).dim(), wf, aliases);
            left.push(line);
        }

        if let Some(rec) = events.get(state.sel_activity) {
            right.push(format!(
                "{}  {}",
                style("EVENT DETAILS").bold().dim(),
                style(&rec.outcome.to_uppercase()).bold()
            ));
            right.push(String::new());
            right.push(format!("Time (UTC)  {}", rec.at));
            right.push(format!("Workflow    {}", rec.request.workflow));
            right.push(format!("Scope       {}", rec.request.scope));
            right.push(format!("Recipient   {}", rec.request.recipient));
            if !rec.request.aliases.is_empty() {
                right.push(format!("Aliases     {}", rec.request.aliases.join(", ")));
            }
            if rec.request.unmatched_alias_count > 0 {
                right.push(format!(
                    "Unmatched   {} alias(es)",
                    rec.request.unmatched_alias_count
                ));
            }
            if let Some(code) = &rec.request.error_code {
                right.push(format!("Error code  {}", style(code).red()));
            }
            if let Some(caller) = &rec.request.caller {
                right.push(String::new());
                right.push(format!(
                    "Caller      pid={} · uid={}",
                    caller.pid, caller.uid
                ));
                if let Some(sess) = &caller.reported_session {
                    right.push(format!("Session     {sess}"));
                }
            }
            if let Some(cd) = &rec.request.recipient_cdhash {
                right.push(format!("CDHash      {}", &cd[..16.min(cd.len())]));
            }
        }
    }

    if left_w > 0 && right_w > 0 {
        combine_columns(&left, &right, left_w, right_w, body_h)
    } else {
        left.into_iter()
            .chain(std::iter::once(String::new()))
            .chain(right)
            .take(body_h)
            .map(|l| format!("   {l}"))
            .collect()
    }
}

fn render_modal(modal: &Modal, cols: usize, body_h: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let pad = "      ";
    lines.push(String::new());
    match modal {
        Modal::Password {
            title,
            subtitle,
            input,
            ..
        } => {
            lines.push(format!("{pad}{}", style(title).bold().cyan()));
            lines.push(String::new());
            lines.push(format!("{pad}{}", style(subtitle).dim()));
            lines.push(String::new());
            let mask = "*".repeat(input.chars().count().min(28));
            lines.push(format!(
                "{pad}{}  {}",
                style("Database password ›").bold(),
                style(if mask.is_empty() {
                    "(hidden input)"
                } else {
                    &mask
                })
                .dim()
            ));
            lines.push(String::new());
            lines.push(format!("{pad}{}", style("Enter Unlock · Esc Cancel").dim()));
        }
        Modal::PickSource {
            entry,
            choices,
            selected,
        } => {
            lines.push(format!(
                "{pad}{}  {}",
                style("SELECT FIELD OR ATTACHMENT").bold().cyan(),
                style(&entry.path).dim()
            ));
            lines.push(String::new());
            for (idx, choice) in choices.iter().enumerate() {
                let sel = idx == *selected;
                let ptr = if sel {
                    style("›").cyan().bold()
                } else {
                    style(" ")
                };
                let text = choice.label();
                let styled = if sel { style(text).bold() } else { style(text) };
                lines.push(format!("{pad}{ptr} {styled}"));
            }
            lines.push(String::new());
            lines.push(format!(
                "{pad}{}",
                style("↑↓ Select · Enter Continue · Esc Back").dim()
            ));
        }
        Modal::BindForm {
            entry,
            source,
            alias,
            env_var,
            description,
            focus_field,
            ..
        } => {
            lines.push(format!(
                "{pad}{}  {}",
                style("BIND CREDENTIAL ALIAS").bold().cyan(),
                style(&entry.title).dim()
            ));
            lines.push(format!("{pad}{}", style(source.label()).dim()));
            lines.push(String::new());
            let is_field = matches!(source, SourceChoice::Field(_));
            let f0 = if *focus_field == 0 { "›" } else { " " };
            lines.push(format!(
                "{pad}{} Alias name    : {}",
                style(f0).cyan().bold(),
                alias
            ));
            if is_field {
                let f1 = if *focus_field == 1 { "›" } else { " " };
                lines.push(format!(
                    "{pad}{} ENV variable  : {}",
                    style(f1).cyan().bold(),
                    env_var
                ));
            }
            let f2 = if *focus_field == 2 { "›" } else { " " };
            lines.push(format!(
                "{pad}{} Description   : {}",
                style(f2).cyan().bold(),
                description
            ));
            lines.push(String::new());
            lines.push(format!(
                "{pad}{}",
                style("Tab Next field · Enter Save UUID binding · Esc Cancel").dim()
            ));
        }
        Modal::ConfirmUnbind { alias } => {
            lines.push(format!(
                "{pad}{}",
                style(format!("Remove alias '{alias}' from access catalog?"))
                    .bold()
                    .yellow()
            ));
            lines.push(String::new());
            lines.push(format!(
                "{pad}{}",
                style("The KeePass vault entry itself will NOT be modified.").dim()
            ));
            lines.push(String::new());
            lines.push(format!(
                "{pad}{} Yes, unbind    {} Cancel",
                style("[y]").red().bold(),
                style("[n / Esc]").dim()
            ));
        }
    }
    while lines.len() < body_h {
        lines.push(String::new());
    }
    let _ = cols;
    lines
}

fn render_footer(state: &AppState, cols: usize) -> Vec<String> {
    let rule = format!("   {}", style("─".repeat(cols.saturating_sub(6))).dim());
    let toast_line = match &state.toast {
        Some(t) if t.is_error => format!("   {} {}", style("✗").red().bold(), style(&t.text).red()),
        Some(t) => format!(
            "   {} {}",
            style("✓").green().bold(),
            style(&t.text).green()
        ),
        None => String::new(),
    };
    let hints = match state.tab {
        Tab::Requests => {
            "   1-4 / Tab Switch   ·   ↑↓ Move   ·   a Approve   ·   d Deny   ·   l/L Lock   ·   q Quit"
        }
        Tab::Policies => {
            "   1-4 / Tab Switch   ·   ↑↓ Move   ·   a Pre-unlock   ·   r Refresh   ·   q Quit"
        }
        Tab::Vault if state.vault_browse_mode => {
            "   ↑↓ Move   ·   Enter Match entry   ·   / Filter   ·   b Back to catalog   ·   q Quit"
        }
        Tab::Vault => {
            "   1-4 / Tab Switch   ·   ↑↓ Move   ·   m Manual match   ·   x Unbind   ·   s Scope   ·   / Filter   ·   q Quit"
        }
        Tab::Activity => {
            "   1-4 / Tab Switch   ·   ↑↓ Move   ·   f Cycle filter   ·   / Search   ·   q Quit"
        }
    };
    vec![rule, toast_line, format!("{}", style(hints).dim())]
}

fn render_frame(state: &AppState, cols: usize, rows: usize) -> Vec<String> {
    let header = render_header(state, cols);
    let footer = render_footer(state, cols);
    let body_h = rows.saturating_sub(header.len() + footer.len()).max(4);
    let body = if let Some(modal) = &state.modal {
        render_modal(modal, cols, body_h)
    } else {
        let usable = cols.saturating_sub(6);
        let (left_w, right_w) = if usable >= 84 {
            let lw = (usable * 44) / 100;
            let rw = usable.saturating_sub(lw + 5);
            (lw, rw)
        } else {
            (0, 0)
        };
        match state.tab {
            Tab::Requests => render_requests_tab(state, left_w, right_w, body_h),
            Tab::Policies => render_policies_tab(state, left_w, right_w, body_h),
            Tab::Vault => render_vault_tab(state, left_w, right_w, body_h),
            Tab::Activity => render_activity_tab(state, left_w, right_w, body_h),
        }
    };
    let mut all = Vec::with_capacity(rows);
    all.extend(header);
    all.extend(body.into_iter().take(body_h));
    while all.len() + footer.len() < rows {
        all.push(String::new());
    }
    all.extend(footer);
    all
}

enum AsyncOutcome {
    Approve(Result<String>),
    VaultBrowse(Result<VaultOverview>),
}

fn handle_key(
    state: &mut AppState,
    engine: Option<&Arc<BrokerEngine>>,
    tx: &mpsc::Sender<AsyncOutcome>,
    key: KeyEvent,
) -> Result<bool> {
    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return Ok(true);
    }
    if let Some(mut modal) = state.modal.take() {
        match &mut modal {
            Modal::Password {
                target,
                input,
                cursor,
                ..
            } => match key.code {
                KeyCode::Esc => {
                    state.set_toast("Cancelled", false);
                    return Ok(false);
                }
                KeyCode::Enter => {
                    let pw = Zeroizing::new(input.to_string());
                    match target {
                        PasswordTarget::ApprovePending { id } => {
                            let id = id.clone();
                            let tx = tx.clone();
                            state.set_toast("Unlocking vault…", false);
                            if let Some(eng) = engine {
                                let eng = Arc::clone(eng);
                                thread::spawn(move || {
                                    let res = eng.approve_pending(&id, &pw);
                                    let _ = tx.send(AsyncOutcome::Approve(res));
                                });
                            } else {
                                let sock = state.socket_path.clone();
                                thread::spawn(move || {
                                    let res = broker::client_approve_pending(&sock, &id, &pw);
                                    let _ = tx.send(AsyncOutcome::Approve(res));
                                });
                            }
                        }
                        PasswordTarget::ApproveProfile { kind, profile } => {
                            let kind = kind.clone();
                            let profile = profile.clone();
                            let tx = tx.clone();
                            state.set_toast("Unlocking vault…", false);
                            if let Some(eng) = engine {
                                let eng = Arc::clone(eng);
                                thread::spawn(move || {
                                    let res = eng.approve_profile(&kind, &profile, &pw, None);
                                    let _ = tx.send(AsyncOutcome::Approve(res));
                                });
                            } else {
                                let sock = state.socket_path.clone();
                                thread::spawn(move || {
                                    let res =
                                        broker::client_approve(&sock, &kind, &profile, &pw, None);
                                    let _ = tx.send(AsyncOutcome::Approve(res));
                                });
                            }
                        }
                        PasswordTarget::UnlockVaultBrowse => match state.active_config() {
                            Ok(cfg) => {
                                let tx = tx.clone();
                                state.set_toast("Unlocking vault metadata…", false);
                                thread::spawn(move || {
                                    let res = read::vault_overview(&cfg, &pw);
                                    let _ = tx.send(AsyncOutcome::VaultBrowse(res));
                                });
                            }
                            Err(err) => state.set_toast(format!("{err:#}"), true),
                        },
                    }
                    return Ok(false);
                }
                _ => {
                    edit_line(input, cursor, key);
                    state.modal = Some(modal);
                    return Ok(false);
                }
            },
            Modal::PickSource {
                entry,
                choices,
                selected,
            } => match key.code {
                KeyCode::Esc => return Ok(false),
                KeyCode::Up => {
                    *selected = selected.saturating_sub(1);
                    state.modal = Some(modal);
                    return Ok(false);
                }
                KeyCode::Down => {
                    if *selected + 1 < choices.len() {
                        *selected += 1;
                    }
                    state.modal = Some(modal);
                    return Ok(false);
                }
                KeyCode::Enter => {
                    if let Some(choice) = choices.get(*selected).cloned() {
                        let alias = slugify(&entry.title, false);
                        let env_var = slugify(&entry.title, true);
                        let description = format!("Credential for {}", entry.title);
                        state.modal = Some(Modal::BindForm {
                            entry: entry.clone(),
                            source: choice,
                            alias_cursor: alias.len(),
                            alias,
                            env_cursor: env_var.len(),
                            env_var,
                            desc_cursor: description.len(),
                            description,
                            focus_field: 0,
                        });
                    }
                    return Ok(false);
                }
                _ => {
                    state.modal = Some(modal);
                    return Ok(false);
                }
            },
            Modal::BindForm {
                entry,
                source,
                alias,
                alias_cursor,
                env_var,
                env_cursor,
                description,
                desc_cursor,
                focus_field,
            } => {
                let is_field = matches!(source, SourceChoice::Field(_));
                match key.code {
                    KeyCode::Esc => return Ok(false),
                    KeyCode::Tab => {
                        *focus_field = match (*focus_field, is_field) {
                            (0, true) => 1,
                            (0, false) => 2,
                            (1, _) => 2,
                            _ => 0,
                        };
                        state.modal = Some(modal);
                        return Ok(false);
                    }
                    KeyCode::BackTab => {
                        *focus_field = match (*focus_field, is_field) {
                            (2, true) => 1,
                            (2, false) => 0,
                            (1, _) => 0,
                            _ => 2,
                        };
                        state.modal = Some(modal);
                        return Ok(false);
                    }
                    KeyCode::Enter => {
                        let bind_res = (|| -> Result<Uuid> {
                            let overview = state
                                .vault_overview
                                .as_ref()
                                .context("Vault metadata session expired; press [m] to unlock")?;
                            let cfg = state.active_config()?;
                            let cat_path = state
                                .active_catalog_path()
                                .context("Catalog path unavailable")?;
                            let bind_source = match source {
                                SourceChoice::Field(f) => {
                                    BindSource::new(Some(f.clone()), Some(env_var.clone()), None)?
                                }
                                SourceChoice::Attachment(a) => {
                                    BindSource::new(None, None, Some(a.clone()))?
                                }
                            };
                            read::bind_from_overview(
                                overview,
                                &cat_path,
                                &cfg,
                                alias,
                                entry.uuid,
                                &bind_source,
                                Some(description.as_str()),
                                true,
                            )
                        })();
                        match bind_res {
                            Ok(id) => {
                                if let Some(eng) = engine {
                                    let _ = eng.reload_policies();
                                }
                                state.vault_browse_mode = false;
                                state.set_toast(format!("Bound '{alias}' → {id}"), false);
                                state.refresh(engine);
                            }
                            Err(err) => {
                                state.set_toast(format!("{err:#}"), true);
                                state.modal = Some(modal);
                            }
                        }
                        return Ok(false);
                    }
                    _ => {
                        match *focus_field {
                            0 => edit_line(alias, alias_cursor, key),
                            1 if is_field => edit_line(env_var, env_cursor, key),
                            _ => edit_line(description, desc_cursor, key),
                        }
                        state.modal = Some(modal);
                        return Ok(false);
                    }
                }
            }
            Modal::ConfirmUnbind { alias } => match key.code {
                KeyCode::Char('y' | 'Y') => {
                    let res = (|| -> Result<()> {
                        let cfg = state.active_config()?;
                        let cat_path = state
                            .active_catalog_path()
                            .context("Catalog path unavailable")?;
                        Catalog::unbind(&cat_path, &cfg, alias)?;
                        Ok(())
                    })();
                    match res {
                        Ok(()) => {
                            if let Some(eng) = engine {
                                let _ = eng.reload_policies();
                            }
                            state.set_toast(format!("Unbound '{alias}'"), false);
                            state.refresh(engine);
                        }
                        Err(err) => state.set_toast(format!("{err:#}"), true),
                    }
                    return Ok(false);
                }
                KeyCode::Char('n' | 'N') | KeyCode::Esc => return Ok(false),
                _ => {
                    state.modal = Some(modal);
                    return Ok(false);
                }
            },
        }
    }

    // Inline search capture on Vault or Activity tabs
    if state.tab == Tab::Vault && state.vault_filtering {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => {
                state.vault_filtering = false;
            }
            _ => {
                edit_line(&mut state.vault_filter, &mut state.vault_filter_cursor, key);
                state.sel_vault = 0;
            }
        }
        return Ok(false);
    }
    if state.tab == Tab::Activity && state.activity_searching {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => {
                state.activity_searching = false;
            }
            _ => {
                edit_line(
                    &mut state.activity_search,
                    &mut state.activity_search_cursor,
                    key,
                );
                state.sel_activity = 0;
            }
        }
        return Ok(false);
    }

    // Global navigation
    match key.code {
        KeyCode::Char('q') => return Ok(true),
        KeyCode::Char('1') => state.tab = Tab::Requests,
        KeyCode::Char('2') => state.tab = Tab::Policies,
        KeyCode::Char('3') => state.tab = Tab::Vault,
        KeyCode::Char('4') => state.tab = Tab::Activity,
        KeyCode::Tab | KeyCode::Right => state.tab = state.tab.next(),
        KeyCode::BackTab | KeyCode::Left => state.tab = state.tab.prev(),
        KeyCode::Char('r') => {
            if let Some(eng) = engine {
                let _ = eng.reload_policies();
            }
            state.refresh(engine);
            state.set_toast("Refreshed", false);
        }
        KeyCode::Up | KeyCode::Char('k') => match state.tab {
            Tab::Requests => state.sel_requests = state.sel_requests.saturating_sub(1),
            Tab::Policies => state.sel_policies = state.sel_policies.saturating_sub(1),
            Tab::Vault => state.sel_vault = state.sel_vault.saturating_sub(1),
            Tab::Activity => state.sel_activity = state.sel_activity.saturating_sub(1),
        },
        KeyCode::Down | KeyCode::Char('j') => {
            match state.tab {
                Tab::Requests => state.sel_requests += 1,
                Tab::Policies => state.sel_policies += 1,
                Tab::Vault => state.sel_vault += 1,
                Tab::Activity => state.sel_activity += 1,
            }
            state.clamp_selections();
        }
        _ => match state.tab {
            Tab::Requests => match key.code {
                KeyCode::Char('a') => {
                    if let Some(RequestRow::Pending(p)) =
                        state.request_rows().get(state.sel_requests).cloned()
                    {
                        if state.snapshot.is_some() {
                            state.modal = Some(Modal::Password {
                                title: format!("Approve {}:{}", p.kind, p.profile),
                                subtitle: format!(
                                    "Requester: {} (pid={}) · {}",
                                    p.requester, p.pid, p.detail
                                ),
                                target: PasswordTarget::ApprovePending { id: p.id },
                                input: Zeroizing::new(String::new()),
                                cursor: 0,
                            });
                        } else {
                            state.set_toast("Broker offline", true);
                        }
                    }
                }
                KeyCode::Char('d') => {
                    if let Some(RequestRow::Pending(p)) =
                        state.request_rows().get(state.sel_requests).cloned()
                    {
                        let res = if let Some(eng) = engine {
                            eng.deny_pending(&p.id)
                        } else {
                            broker::client_deny_pending(&state.socket_path, &p.id)
                        };
                        match res {
                            Ok(()) => {
                                state.set_toast(format!("Denied {}:{}", p.kind, p.profile), false);
                                state.refresh(engine);
                            }
                            Err(err) => state.set_toast(format!("{err:#}"), true),
                        }
                    }
                }
                KeyCode::Char('l') => {
                    if let Some(RequestRow::Lease(l)) =
                        state.request_rows().get(state.sel_requests).cloned()
                    {
                        let res = if let Some(eng) = engine {
                            eng.lock(Some(&l.key))
                        } else {
                            broker::client_lock(&state.socket_path, Some(l.key.clone()))
                        };
                        match res {
                            Ok(_) => {
                                state.set_toast(format!("Locked {}", l.key), false);
                                state.refresh(engine);
                            }
                            Err(err) => state.set_toast(format!("{err:#}"), true),
                        }
                    }
                }
                KeyCode::Char('L') => {
                    let res = if let Some(eng) = engine {
                        eng.lock(None)
                    } else {
                        broker::client_lock(&state.socket_path, None)
                    };
                    match res {
                        Ok(n) => {
                            state.set_toast(format!("Locked {n} active lease(s)"), false);
                            state.refresh(engine);
                        }
                        Err(err) => state.set_toast(format!("{err:#}"), true),
                    }
                }
                _ => {}
            },
            Tab::Policies => {
                if key.code == KeyCode::Char('a') && state.snapshot.is_some() {
                    match state.policy_rows().get(state.sel_policies).cloned() {
                        Some(PolicyRow::Group { name, group }) => {
                            state.modal = Some(Modal::Password {
                                title: format!("Unlock HTTP group '{name}'"),
                                subtitle: format!(
                                    "{} profiles: {}",
                                    group.profiles.len(),
                                    group.profiles.join(", ")
                                ),
                                target: PasswordTarget::ApproveProfile {
                                    kind: "group".into(),
                                    profile: name,
                                },
                                input: Zeroizing::new(String::new()),
                                cursor: 0,
                            });
                        }
                        Some(PolicyRow::Http { name, profile }) => {
                            state.modal = Some(Modal::Password {
                                title: format!("Unlock HTTP profile '{name}'"),
                                subtitle: format!(
                                    "Hosts: {} · Aliases: {}",
                                    profile.allowed_hosts.join(", "),
                                    profile.aliases().join(", ")
                                ),
                                target: PasswordTarget::ApproveProfile {
                                    kind: "http".into(),
                                    profile: name,
                                },
                                input: Zeroizing::new(String::new()),
                                cursor: 0,
                            });
                        }
                        Some(PolicyRow::Service { name, profile }) => {
                            state.modal = Some(Modal::Password {
                                title: format!("Unlock service profile '{name}'"),
                                subtitle: format!("Aliases: {}", profile.aliases.join(", ")),
                                target: PasswordTarget::ApproveProfile {
                                    kind: "service".into(),
                                    profile: name,
                                },
                                input: Zeroizing::new(String::new()),
                                cursor: 0,
                            });
                        }
                        _ => {}
                    }
                }
            }
            Tab::Vault => match key.code {
                KeyCode::Char('/') => {
                    state.vault_filtering = true;
                }
                KeyCode::Char('s') => {
                    state.scope = match state.scope {
                        Scope::Tech => Scope::Life,
                        Scope::Life => Scope::Tech,
                    };
                    state.vault_overview = None;
                    state.vault_browse_mode = false;
                    state.sel_vault = 0;
                    state.refresh(engine);
                    state.set_toast(format!("Switched scope to {}", state.scope), false);
                }
                KeyCode::Char('m' | 'u') => {
                    if state.vault_overview.is_some() {
                        state.vault_browse_mode = true;
                        state.sel_vault = 0;
                    } else {
                        state.modal = Some(Modal::Password {
                            title: format!("Unlock {} vault for manual matching", state.scope),
                            subtitle: "Reads entry titles, UUIDs, field names and filenames only. Values stay hidden.".into(),
                            target: PasswordTarget::UnlockVaultBrowse,
                            input: Zeroizing::new(String::new()),
                            cursor: 0,
                        });
                    }
                }
                KeyCode::Char('b') => {
                    state.vault_browse_mode = false;
                    state.sel_vault = 0;
                }
                KeyCode::Char('x') if !state.vault_browse_mode => {
                    if let Some((alias, _)) = state.catalog_rows().get(state.sel_vault).cloned() {
                        state.modal = Some(Modal::ConfirmUnbind { alias });
                    }
                }
                KeyCode::Enter if state.vault_browse_mode => {
                    if let Some(entry) = state
                        .filtered_vault_entries()
                        .get(state.sel_vault)
                        .copied()
                        .cloned()
                    {
                        let mut choices = Vec::new();
                        for f in &entry.fields {
                            choices.push(SourceChoice::Field(f.clone()));
                        }
                        for a in &entry.attachments {
                            choices.push(SourceChoice::Attachment(a.clone()));
                        }
                        if choices.is_empty() {
                            state.set_toast(
                                "This entry has no deliverable fields or attachments",
                                true,
                            );
                        } else {
                            state.modal = Some(Modal::PickSource {
                                entry,
                                choices,
                                selected: 0,
                            });
                        }
                    }
                }
                _ => {}
            },
            Tab::Activity => match key.code {
                KeyCode::Char('f') => {
                    state.activity_filter = state.activity_filter.next();
                    state.sel_activity = 0;
                }
                KeyCode::Char('/') => {
                    state.activity_searching = true;
                }
                _ => {}
            },
        },
    }
    Ok(false)
}

pub fn run(
    policy_dir: Option<&Path>,
    socket_override: Option<&Path>,
    user_mode: bool,
    ttl_seconds: Option<u64>,
) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "Start `kee ui` in an interactive terminal"
    );
    read::disable_core_dumps()?;

    let dir = if user_mode {
        policy_dir.map_or_else(config::state_dir, |p| Ok(p.to_path_buf()))?
    } else if let Some(p) = policy_dir {
        p.to_path_buf()
    } else if Path::new(crate::session::DEFAULT_POLICY_DIR)
        .join("config.json")
        .exists()
    {
        PathBuf::from(crate::session::DEFAULT_POLICY_DIR)
    } else {
        config::state_dir()?
    };
    let effective_user_mode = user_mode || dir != Path::new(crate::session::DEFAULT_POLICY_DIR);
    let socket_path = match socket_override {
        Some(p) => p.to_path_buf(),
        None => broker::default_socket(Some(&dir), effective_user_mode)?,
    };

    // Attach to an already-running broker if online; otherwise embed a live BrokerEngine!
    let desktop = Desktop::start().ok();
    let mut embedded_engine: Option<Arc<BrokerEngine>> = None;
    let stop = Arc::new(AtomicBool::new(false));
    let mut worker_handle = None;

    if broker::client_status(&socket_path).is_err()
        && let Ok(bundle) = PolicyBundle::load(Some(&dir), effective_user_mode)
        && let Ok(eng) = BrokerEngine::new(
            bundle,
            socket_path.clone(),
            ttl_seconds.map(Duration::from_secs),
            desktop.is_some(),
        )
        && let Ok(listener) = broker::bind_listener(&socket_path)
    {
        let eng = Arc::new(eng);
        if let Some(ref d) = desktop {
            eng.sample_desktop(d.sample());
        }
        let w_eng = Arc::clone(&eng);
        let w_stop = Arc::clone(&stop);
        worker_handle = Some(thread::spawn(move || {
            while !w_stop.load(Ordering::Acquire) {
                let _ = w_eng.expire_all();
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = w_eng.handle_connection(&mut stream);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(35));
                    }
                    Err(_) => break,
                }
            }
        }));
        embedded_engine = Some(eng);
    }

    let mut state = AppState::new(dir, socket_path.clone(), effective_user_mode);
    state.refresh(embedded_engine.as_ref());

    let _raw = RawMode::enter()?;
    let mut out = io::stderr();
    execute!(out, EnterAlternateScreen, EnableBracketedPaste, Hide)?;

    let (tx, rx) = mpsc::channel::<AsyncOutcome>();
    let mut last_refresh = Instant::now();
    let loop_result = (|| -> Result<()> {
        loop {
            if let (Some(d), Some(eng)) = (&desktop, &embedded_engine) {
                eng.sample_desktop(d.sample());
            }
            while let Ok(outcome) = rx.try_recv() {
                match outcome {
                    AsyncOutcome::Approve(Ok(key)) => {
                        state.set_toast(format!("Unlocked {key}"), false);
                    }
                    AsyncOutcome::Approve(Err(err)) => {
                        state.set_toast(format!("{err:#}"), true);
                    }
                    AsyncOutcome::VaultBrowse(Ok(overview)) => {
                        let count = overview.entries.len();
                        state.vault_overview = Some(overview);
                        state.vault_browse_mode = true;
                        state.sel_vault = 0;
                        state.vault_filter.clear();
                        state.vault_filter_cursor = 0;
                        state.set_toast(
                            format!("Loaded {count} vault entries (metadata only)"),
                            false,
                        );
                    }
                    AsyncOutcome::VaultBrowse(Err(err)) => {
                        state.set_toast(format!("{err:#}"), true);
                    }
                }
                state.refresh(embedded_engine.as_ref());
                last_refresh = Instant::now();
            }
            if last_refresh.elapsed() >= Duration::from_millis(500) {
                state.refresh(embedded_engine.as_ref());
                last_refresh = Instant::now();
            }
            let (w, h) = terminal::size().unwrap_or((100, 30));
            let cols = usize::from(w).max(40);
            let rows = usize::from(h).max(12);
            let lines = render_frame(&state, cols, rows);
            queue!(out, Hide, MoveTo(0, 0), Clear(ClearType::All))?;
            for (row, line) in lines.iter().enumerate() {
                queue!(
                    out,
                    MoveTo(0, row as u16),
                    Print(truncate_str(line, cols.saturating_sub(1), "…"))
                )?;
            }
            out.flush()?;

            if event::poll(Duration::from_millis(60))? {
                match event::read()? {
                    Event::Key(key) if key.kind != KeyEventKind::Release => {
                        if handle_key(&mut state, embedded_engine.as_ref(), &tx, key)? {
                            break;
                        }
                    }
                    Event::Resize(_, _) => {}
                    _ => {}
                }
            }
        }
        Ok(())
    })();

    let _ = execute!(out, Show, DisableBracketedPaste, LeaveAlternateScreen);
    stop.store(true, Ordering::Release);
    if let Some(h) = worker_handle {
        let _ = h.join();
    }
    if let Some(eng) = embedded_engine {
        let _ = eng.lock(None);
        let _ = fs::remove_file(&socket_path);
    }
    loop_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tui_renders_spacious_layouts_across_all_tabs_without_panicking() {
        let mut state = AppState::new(
            PathBuf::from("/tmp/nonexistent-kee"),
            PathBuf::from("/tmp/nonexistent-kee/run/broker.sock"),
            true,
        );
        for tab in Tab::ALL {
            state.tab = tab;
            let wide = render_frame(&state, 120, 34);
            assert_eq!(wide.len(), 34);
            assert!(wide.iter().any(|l| l.contains("Kee")));
            let narrow = render_frame(&state, 64, 22);
            assert_eq!(narrow.len(), 22);
        }
        assert_eq!(
            slugify("Cloudflare 42nd-floor.com DNS", false),
            "cloudflare-42nd-floor-com-dns"
        );
        assert_eq!(
            slugify("Cloudflare 42nd-floor.com DNS", true),
            "CLOUDFLARE_42ND_FLOOR_COM_DNS"
        );
    }
}
