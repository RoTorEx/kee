use crate::{
    audit::valid_label,
    config,
    read::{Catalog, Selection, Values},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs,
    io::{self, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Mutex, OnceLock},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const STATUS_MARKER: &[u8] = b"\n__KEE_HTTP_STATUS__:";
const OAUTH_REFRESH_MARGIN: Duration = Duration::from_secs(120);

struct CachedOAuthToken {
    access_token: Zeroizing<String>,
    expires_at: Instant,
}

fn oauth_cache() -> &'static Mutex<BTreeMap<[u8; 32], CachedOAuthToken>> {
    static CACHE: OnceLock<Mutex<BTreeMap<[u8; 32], CachedOAuthToken>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Immediately zeroize and drop all cached OAuth2 access tokens in RAM.
pub fn clear_oauth_cache() {
    if let Ok(mut guard) = oauth_cache().lock() {
        guard.clear();
    }
}

fn default_google_token_url() -> String {
    "https://oauth2.googleapis.com/token".to_owned()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    Session,
    PerRequest,
}

fn default_approval() -> ApprovalMode {
    ApprovalMode::Session
}

fn default_value_template() -> String {
    "{value}".to_owned()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "snake_case")]
pub enum Injection {
    Header {
        alias: String,
        name: String,
        #[serde(default = "default_value_template")]
        template: String,
    },
    JsonBody {
        alias: String,
        name: String,
    },
    BasicAuth {
        username_alias: String,
        password_alias: String,
    },
    Query {
        alias: String,
        name: String,
    },
    #[serde(rename = "oauth2_bearer")]
    OAuth2Bearer {
        client_id_alias: String,
        client_secret_alias: String,
        refresh_token_alias: String,
        #[serde(default = "default_google_token_url")]
        token_url: String,
        #[serde(default)]
        allow_http_loopback: bool,
    },
}

impl Injection {
    pub fn aliases(&self) -> Vec<&str> {
        match self {
            Self::Header { alias, .. }
            | Self::JsonBody { alias, .. }
            | Self::Query { alias, .. } => vec![alias.as_str()],
            Self::BasicAuth {
                username_alias,
                password_alias,
            } => vec![username_alias.as_str(), password_alias.as_str()],
            Self::OAuth2Bearer {
                client_id_alias,
                client_secret_alias,
                refresh_token_alias,
                ..
            } => vec![
                client_id_alias.as_str(),
                client_secret_alias.as_str(),
                refresh_token_alias.as_str(),
            ],
        }
    }

    pub fn summary(&self) -> String {
        match self {
            Self::Header { alias, name, .. } => format!("{alias} → header {name}"),
            Self::JsonBody { alias, name } => format!("{alias} → json.{name}"),
            Self::BasicAuth {
                username_alias,
                password_alias,
            } => format!("{username_alias}+{password_alias} → Basic Auth"),
            Self::Query { alias, name } => format!("{alias} → ?{name}"),
            Self::OAuth2Bearer {
                refresh_token_alias,
                ..
            } => format!("{refresh_token_alias} → OAuth2 Bearer (auto-refresh)"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpProfile {
    pub description: String,
    pub allowed_hosts: Vec<String>,
    pub allowed_methods: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
    pub inject: Vec<Injection>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub static_headers: BTreeMap<String, String>,
    #[serde(default = "default_approval")]
    pub require_approval: ApprovalMode,
    #[serde(default)]
    pub allow_http_loopback: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpGroup {
    pub description: String,
    pub profiles: Vec<String>,
}

impl HttpProfile {
    pub fn aliases(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut list = Vec::new();
        for item in &self.inject {
            for alias in item.aliases() {
                if seen.insert(alias.to_owned()) {
                    list.push(alias.to_owned());
                }
            }
        }
        list
    }

    pub fn selection(&self, catalog: &Catalog) -> Result<Selection> {
        let aliases = self.aliases();
        ensure!(
            !aliases.is_empty() && aliases.len() <= 8,
            "HTTP profile must reference one to eight aliases"
        );
        let mut selection = Vec::with_capacity(aliases.len());
        for alias in aliases {
            let binding = catalog
                .secrets
                .get(&alias)
                .with_context(|| format!("Unknown HTTP profile alias {alias}"))?;
            ensure!(
                binding.attachment.is_none(),
                "HTTP profile alias {alias} must be a text field, not an attachment"
            );
            selection.push((alias, binding.clone()));
        }
        Ok(selection)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpProfilesDoc {
    version: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    groups: BTreeMap<String, HttpGroup>,
    profiles: BTreeMap<String, HttpProfile>,
}

fn validate_group(
    name: &str,
    group: &HttpGroup,
    profiles: &BTreeMap<String, HttpProfile>,
) -> Result<()> {
    ensure!(valid_label(name), "Invalid HTTP group name");
    ensure!(
        !group.description.trim().is_empty() && !group.description.chars().any(char::is_control),
        "HTTP group description must be non-empty single-line text"
    );
    ensure!(
        !group.profiles.is_empty(),
        "HTTP group {name} must list at least one profile"
    );
    for profile_name in &group.profiles {
        ensure!(
            profiles.contains_key(profile_name),
            "HTTP group {name} references unknown profile {profile_name}"
        );
    }
    Ok(())
}

fn validate_profile(name: &str, profile: &HttpProfile) -> Result<()> {
    ensure!(valid_label(name), "Invalid HTTP profile name");
    ensure!(
        !profile.description.trim().is_empty()
            && !profile.description.chars().any(char::is_control),
        "HTTP profile description must be non-empty single-line text"
    );
    ensure!(
        !profile.allowed_hosts.is_empty(),
        "HTTP profile {name} must declare at least one allowed host"
    );
    for host in &profile.allowed_hosts {
        ensure!(
            !host.is_empty()
                && !host.contains(['/', '@', '\\', ' '])
                && !host.chars().any(char::is_control),
            "Invalid allowed host in HTTP profile {name}"
        );
    }
    ensure!(
        !profile.allowed_methods.is_empty(),
        "HTTP profile {name} must declare at least one allowed method"
    );
    for method in &profile.allowed_methods {
        ensure!(
            matches!(
                method.to_ascii_uppercase().as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"
            ),
            "Unsupported HTTP method {method} in profile {name}"
        );
    }
    ensure!(
        !profile.allowed_path_prefixes.is_empty(),
        "HTTP profile {name} must declare at least one allowed path prefix"
    );
    for prefix in &profile.allowed_path_prefixes {
        ensure!(
            prefix.starts_with('/')
                && !prefix.contains("..")
                && !prefix.chars().any(char::is_control),
            "Invalid path prefix {prefix} in HTTP profile {name}"
        );
    }
    ensure!(
        !profile.inject.is_empty(),
        "HTTP profile {name} must declare at least one credential injection"
    );
    for item in &profile.inject {
        for alias in item.aliases() {
            ensure!(
                valid_label(alias),
                "Invalid alias name in HTTP profile {name}"
            );
        }
        if let Injection::Header {
            name: header,
            template,
            ..
        } = item
        {
            ensure!(
                valid_header_name(header),
                "Invalid injected header name {header}"
            );
            ensure!(
                template.contains("{value}") && !template.chars().any(char::is_control),
                "Header template must contain {{value}} and no control characters"
            );
        }
        if let Injection::OAuth2Bearer {
            token_url,
            allow_http_loopback,
            ..
        } = item
        {
            let parsed = parse_url(token_url)?;
            let is_loopback = parsed.host == "127.0.0.1" || parsed.host == "localhost";
            if parsed.scheme != "https" {
                ensure!(
                    parsed.scheme == "http" && *allow_http_loopback && is_loopback,
                    "OAuth2 token_url in profile {name} must use HTTPS"
                );
            }
        }
    }
    for (hname, hval) in &profile.static_headers {
        ensure!(
            valid_header_name(hname),
            "Invalid static header name {hname}"
        );
        ensure!(
            !hval.chars().any(char::is_control),
            "Static header {hname} must not contain control characters"
        );
    }
    Ok(())
}

pub fn profiles_and_groups_from(
    dir: &Path,
) -> Result<(BTreeMap<String, HttpProfile>, BTreeMap<String, HttpGroup>)> {
    let path = dir.join("http-profiles.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((BTreeMap::new(), BTreeMap::new()));
        }
        Err(error) => return Err(error).context("Cannot read Kee HTTP profiles"),
    };
    let document: HttpProfilesDoc =
        serde_json::from_slice(&bytes).context("Invalid Kee HTTP profiles")?;
    ensure!(document.version == 1, "Unsupported HTTP profiles version");
    for (name, profile) in &document.profiles {
        validate_profile(name, profile)?;
    }
    for (name, group) in &document.groups {
        validate_group(name, group, &document.profiles)?;
    }
    Ok((document.profiles, document.groups))
}

pub fn profiles_from(dir: &Path) -> Result<BTreeMap<String, HttpProfile>> {
    Ok(profiles_and_groups_from(dir)?.0)
}

pub fn groups_from(dir: &Path) -> Result<BTreeMap<String, HttpGroup>> {
    Ok(profiles_and_groups_from(dir)?.1)
}

fn write_profiles_doc(dir: &Path, doc: &HttpProfilesDoc) -> Result<PathBuf> {
    config::private_dir(dir)?;
    let path = dir.join("http-profiles.json");
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut tmp, doc)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path)?;
    Ok(path)
}

pub fn save_profile(dir: &Path, name: &str, profile: HttpProfile) -> Result<PathBuf> {
    validate_profile(name, &profile)?;
    let (mut profiles, groups) = profiles_and_groups_from(dir)?;
    profiles.insert(name.to_owned(), profile);
    write_profiles_doc(
        dir,
        &HttpProfilesDoc {
            version: 1,
            groups,
            profiles,
        },
    )
}

pub fn save_group(dir: &Path, name: &str, group: HttpGroup) -> Result<PathBuf> {
    let (profiles, mut groups) = profiles_and_groups_from(dir)?;
    validate_group(name, &group, &profiles)?;
    groups.insert(name.to_owned(), group);
    write_profiles_doc(
        dir,
        &HttpProfilesDoc {
            version: 1,
            groups,
            profiles,
        },
    )
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub scrubbed_count: usize,
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedUrl {
    scheme: String,
    authority: String,
    host: String,
    path: String,
    query: Option<String>,
}

fn parse_url(raw: &str) -> Result<ParsedUrl> {
    ensure!(
        !raw.is_empty() && !raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()),
        "URL must not contain whitespace or control characters"
    );
    ensure!(!raw.contains('#'), "URL fragments are not permitted");
    ensure!(!raw.contains('\\'), "URL backslashes are not permitted");
    let (scheme, rest) = raw
        .split_once("://")
        .context("URL must start with https://")?;
    let scheme = scheme.to_ascii_lowercase();
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    ensure!(!authority.is_empty(), "URL is missing a host");
    ensure!(
        !authority.contains('@'),
        "URL userinfo (@) is rejected by Kee HTTP policy"
    );
    let host = authority
        .split_once(':')
        .map_or(authority, |(h, _)| h)
        .to_ascii_lowercase();
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (path_and_query.to_owned(), None),
    };
    Ok(ParsedUrl {
        scheme,
        authority: authority.to_ascii_lowercase(),
        host,
        path,
        query,
    })
}

fn path_has_traversal(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return true;
    }
    path.split('/').any(|seg| seg == ".." || seg == ".")
}

pub fn validate_request(profile: &HttpProfile, req: &HttpRequest) -> Result<()> {
    let method = req.method.to_ascii_uppercase();
    ensure!(
        profile
            .allowed_methods
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&method)),
        "[policy_denied] HTTP method {method} is not allowed by this profile"
    );
    let parsed = parse_url(&req.url)?;
    let is_loopback = parsed.host == "127.0.0.1" || parsed.host == "localhost";
    if parsed.scheme != "https" {
        ensure!(
            parsed.scheme == "http" && profile.allow_http_loopback && is_loopback,
            "[policy_denied] Only HTTPS URLs are permitted by Kee HTTP policy"
        );
    }
    let host_allowed = profile.allowed_hosts.iter().any(|allowed| {
        let allowed_low = allowed.to_ascii_lowercase();
        allowed_low == parsed.host || allowed_low == parsed.authority
    });
    ensure!(
        host_allowed,
        "[policy_denied] Host {} is outside the profile allowlist",
        parsed.host
    );
    ensure!(
        parsed.path.starts_with('/') && !path_has_traversal(&parsed.path),
        "[policy_denied] Path traversal or encoded separators are forbidden"
    );
    ensure!(
        profile
            .allowed_path_prefixes
            .iter()
            .any(|prefix| parsed.path.starts_with(prefix)),
        "[policy_denied] Path {} is outside the profile allowlist",
        parsed.path
    );
    let mut reserved_headers = BTreeSet::new();
    for item in &profile.inject {
        match item {
            Injection::Header { name, .. } => {
                reserved_headers.insert(name.to_ascii_lowercase());
            }
            Injection::BasicAuth { .. } | Injection::OAuth2Bearer { .. } => {
                reserved_headers.insert("authorization".to_owned());
            }
            _ => {}
        }
    }
    for (name, value) in &req.headers {
        ensure!(valid_header_name(name), "Invalid HTTP header name");
        ensure!(
            !value.chars().any(char::is_control),
            "HTTP header values must not contain control characters"
        );
        ensure!(
            !reserved_headers.contains(&name.to_ascii_lowercase()),
            "[policy_denied] Caller cannot override Kee-injected header {name}"
        );
    }
    Ok(())
}

fn curl_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn scrub_bytes(input: &[u8], secrets: &[Zeroizing<Vec<u8>>]) -> (Vec<u8>, usize) {
    let mut patterns: Vec<Vec<u8>> = Vec::new();
    for secret in secrets {
        if secret.len() >= 4 {
            patterns.push(secret.to_vec());
        }
        if let Ok(text) = std::str::from_utf8(secret) {
            let trimmed = text.trim();
            if trimmed.len() >= 4 && trimmed.as_bytes() != secret.as_slice() {
                patterns.push(trimmed.as_bytes().to_vec());
            }
            let encoded = percent_encode(trimmed);
            if encoded.len() >= 4 && encoded.as_bytes() != trimmed.as_bytes() {
                patterns.push(encoded.into_bytes());
            }
            let b64 = STANDARD.encode(trimmed.as_bytes());
            if b64.len() >= 6 {
                patterns.push(b64.into_bytes());
            }
        }
    }
    // Sort longest-first so partial matches don't break longer secret scrubbing.
    patterns.sort_by_key(|p| std::cmp::Reverse(p.len()));
    patterns.dedup();
    let replacement = b"[REDACTED_BY_KEE]";
    let mut buf = input.to_vec();
    let mut count = 0usize;
    for pat in &patterns {
        if pat.is_empty() {
            continue;
        }
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;
        while i < buf.len() {
            if i + pat.len() <= buf.len() && &buf[i..i + pat.len()] == pat.as_slice() {
                out.extend_from_slice(replacement);
                i += pat.len();
                count += 1;
            } else {
                out.push(buf[i]);
                i += 1;
            }
        }
        buf = out;
    }
    (buf, count)
}

fn resolve_oauth2_bearer(
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
    allow_http_loopback: bool,
) -> Result<Zeroizing<String>> {
    let mut hasher = Sha256::new();
    hasher.update(token_url.as_bytes());
    hasher.update([0]);
    hasher.update(client_id.as_bytes());
    hasher.update([0]);
    hasher.update(refresh_token.as_bytes());
    let key: [u8; 32] = hasher.finalize().into();

    let now = Instant::now();
    if let Ok(guard) = oauth_cache().lock()
        && let Some(cached) = guard.get(&key)
        && cached.expires_at > now + OAUTH_REFRESH_MARGIN
    {
        return Ok(cached.access_token.clone());
    }

    let parsed = parse_url(token_url)?;
    let is_loopback = parsed.host == "127.0.0.1" || parsed.host == "localhost";
    if parsed.scheme != "https" {
        ensure!(
            parsed.scheme == "http" && allow_http_loopback && is_loopback,
            "[policy_denied] OAuth2 token_url must use HTTPS"
        );
    }

    let form = Zeroizing::new(format!(
        "grant_type=refresh_token&client_id={}&client_secret={}&refresh_token={}",
        percent_encode(client_id),
        percent_encode(client_secret),
        percent_encode(refresh_token),
    ));
    let mut cfg = Zeroizing::new(String::new());
    cfg.push_str("request = \"POST\"\n");
    cfg.push_str(&format!("url = {}\n", curl_escape(token_url)));
    cfg.push_str("header = \"Content-Type: application/x-www-form-urlencoded\"\n");
    cfg.push_str(&format!("data-raw = {}\n", curl_escape(&form)));

    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "--disable",
        "--silent",
        "--show-error",
        "--noproxy",
        "*",
        "--max-redirs",
        "0",
        "--connect-timeout",
        "10",
        "--max-time",
        "20",
        "--write-out",
        "\n__KEE_HTTP_STATUS__:%{http_code}",
        "--config",
        "-",
    ]);
    if !allow_http_loopback {
        cmd.args(["--proto", "=https", "--proto-redir", "=https"]);
    } else {
        cmd.args(["--proto", "=http,https", "--proto-redir", "=http,https"]);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Cannot start /usr/bin/curl for OAuth2 refresh")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(cfg.as_bytes())?;
    }
    let output = child.wait_with_output()?;

    let scrub_list = vec![
        Zeroizing::new(client_secret.as_bytes().to_vec()),
        Zeroizing::new(refresh_token.as_bytes().to_vec()),
    ];
    if !output.status.success() {
        let (clean_err, _) = scrub_bytes(&output.stderr, &scrub_list);
        bail!(
            "OAuth2 token refresh failed: {}",
            crate::ui::one_line(String::from_utf8_lossy(&clean_err).trim())
        );
    }
    let pos = output
        .stdout
        .windows(STATUS_MARKER.len())
        .rposition(|w| w == STATUS_MARKER)
        .context("Missing HTTP status marker from OAuth2 token refresh")?;
    let raw_body = &output.stdout[..pos];
    let status_text = std::str::from_utf8(&output.stdout[pos + STATUS_MARKER.len()..])?.trim();
    let status: u16 = status_text
        .parse()
        .context("Invalid HTTP status code from OAuth2 token refresh")?;
    if !(200..300).contains(&status) {
        let (clean_body, _) = scrub_bytes(raw_body, &scrub_list);
        bail!(
            "OAuth2 token refresh returned HTTP {status}: {}",
            crate::ui::one_line(String::from_utf8_lossy(&clean_body).trim())
        );
    }

    #[derive(Deserialize)]
    struct TokenResp {
        access_token: String,
        #[serde(default)]
        expires_in: Option<u64>,
    }
    let parsed_resp: TokenResp =
        serde_json::from_slice(raw_body).context("Invalid JSON from OAuth2 token endpoint")?;
    let token = Zeroizing::new(parsed_resp.access_token.trim().to_owned());
    ensure!(
        !token.is_empty() && !token.chars().any(|c| c.is_control() || c.is_whitespace()),
        "OAuth2 token endpoint returned an invalid access_token"
    );
    let ttl_secs = parsed_resp.expires_in.unwrap_or(3600).clamp(60, 7200);
    let expires_at = Instant::now() + Duration::from_secs(ttl_secs);
    if let Ok(mut guard) = oauth_cache().lock() {
        guard.insert(
            key,
            CachedOAuthToken {
                access_token: token.clone(),
                expires_at,
            },
        );
    }
    Ok(token)
}

/// Execute an allowlisted HTTPS request via `/usr/bin/curl --config -`,
/// injecting secrets strictly in memory/pipes (zero secrets in argv or disk)
/// and scrubbing any echoed secrets from the response.
pub fn execute_http(
    profile: &HttpProfile,
    selection: &Selection,
    values: &Values,
    req: &HttpRequest,
) -> Result<HttpResponse> {
    validate_request(profile, req)?;
    ensure!(
        selection.len() == values.len(),
        "Credential selection and value count mismatch"
    );
    let mut secret_map: BTreeMap<&str, &Zeroizing<Vec<u8>>> = BTreeMap::new();
    for ((alias, _), val) in selection.iter().zip(values.iter()) {
        secret_map.insert(alias.as_str(), val);
    }

    let mut headers: Vec<(String, Zeroizing<String>)> = req
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
        .collect();
    let mut url = Zeroizing::new(req.url.clone());
    let mut json_injections: Vec<(String, Zeroizing<String>)> = Vec::new();
    let mut extra_scrub: Vec<Zeroizing<Vec<u8>>> = Vec::new();

    for item in &profile.inject {
        match item {
            Injection::Header {
                alias,
                name,
                template,
            } => {
                let raw = secret_map
                    .get(alias.as_str())
                    .with_context(|| format!("Missing resolved secret for alias {alias}"))?;
                let text = std::str::from_utf8(raw)?.trim();
                let rendered = Zeroizing::new(template.replace("{value}", text));
                headers.push((name.clone(), rendered));
            }
            Injection::BasicAuth {
                username_alias,
                password_alias,
            } => {
                let user = std::str::from_utf8(
                    secret_map
                        .get(username_alias.as_str())
                        .with_context(|| format!("Missing alias {username_alias}"))?,
                )?
                .trim();
                let pass = std::str::from_utf8(
                    secret_map
                        .get(password_alias.as_str())
                        .with_context(|| format!("Missing alias {password_alias}"))?,
                )?
                .trim();
                let combined = Zeroizing::new(format!("{user}:{pass}"));
                let b64 = Zeroizing::new(STANDARD.encode(combined.as_bytes()));
                extra_scrub.push(Zeroizing::new(b64.as_bytes().to_vec()));
                headers.push((
                    "Authorization".to_owned(),
                    Zeroizing::new(format!("Basic {}", b64.as_str())),
                ));
            }
            Injection::JsonBody { alias, name } => {
                let raw = secret_map
                    .get(alias.as_str())
                    .with_context(|| format!("Missing resolved secret for alias {alias}"))?;
                let text = Zeroizing::new(std::str::from_utf8(raw)?.trim().to_owned());
                json_injections.push((name.clone(), text));
            }
            Injection::Query { alias, name } => {
                let raw = secret_map
                    .get(alias.as_str())
                    .with_context(|| format!("Missing resolved secret for alias {alias}"))?;
                let text = std::str::from_utf8(raw)?.trim();
                let sep = if url.contains('?') { '&' } else { '?' };
                url.push(sep);
                url.push_str(&percent_encode(name));
                url.push('=');
                url.push_str(&percent_encode(text));
            }
            Injection::OAuth2Bearer {
                client_id_alias,
                client_secret_alias,
                refresh_token_alias,
                token_url,
                allow_http_loopback,
            } => {
                let cid = std::str::from_utf8(
                    secret_map
                        .get(client_id_alias.as_str())
                        .with_context(|| format!("Missing alias {client_id_alias}"))?,
                )?
                .trim();
                let csec = std::str::from_utf8(
                    secret_map
                        .get(client_secret_alias.as_str())
                        .with_context(|| format!("Missing alias {client_secret_alias}"))?,
                )?
                .trim();
                let rtok = std::str::from_utf8(
                    secret_map
                        .get(refresh_token_alias.as_str())
                        .with_context(|| format!("Missing alias {refresh_token_alias}"))?,
                )?
                .trim();
                let access_token =
                    resolve_oauth2_bearer(token_url, cid, csec, rtok, *allow_http_loopback)?;
                extra_scrub.push(Zeroizing::new(access_token.as_bytes().to_vec()));
                headers.push((
                    "Authorization".to_owned(),
                    Zeroizing::new(format!("Bearer {}", access_token.as_str())),
                ));
            }
        }
    }
    for (hname, hval) in &profile.static_headers {
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(hname)) {
            headers.push((hname.clone(), Zeroizing::new(hval.clone())));
        }
    }

    let final_body: Option<Zeroizing<Vec<u8>>> = if !json_injections.is_empty() {
        let mut obj: serde_json::Map<String, serde_json::Value> = match &req.body {
            Some(raw) if !raw.is_empty() => serde_json::from_slice(raw)
                .context("Request body must be a JSON object when using json_body injection")?,
            _ => serde_json::Map::new(),
        };
        for (field, value) in &json_injections {
            obj.insert(field.clone(), serde_json::Value::String(value.to_string()));
        }
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        {
            headers.push((
                "Content-Type".to_owned(),
                Zeroizing::new("application/json".to_owned()),
            ));
        }
        Some(Zeroizing::new(serde_json::to_vec(&obj)?))
    } else {
        req.body.clone().map(Zeroizing::new)
    };

    let mut cfg = Zeroizing::new(String::new());
    cfg.push_str(&format!(
        "request = {}\n",
        curl_escape(&req.method.to_ascii_uppercase())
    ));
    cfg.push_str(&format!("url = {}\n", curl_escape(&url)));
    for (name, val) in &headers {
        let line = Zeroizing::new(format!("{name}: {}", val.as_str()));
        cfg.push_str(&format!("header = {}\n", curl_escape(&line)));
    }
    let mut _fifo_dir = None;
    let mut fifo_path_for_unblock: Option<PathBuf> = None;
    let mut body_writer_thread = None;
    if let Some(body_bytes) = final_body {
        if let Ok(text) = std::str::from_utf8(&body_bytes)
            && !text.contains('\0')
        {
            // Deliver UTF-8 / JSON bodies directly inside curl's private stdin config:
            // zero temp files, zero FIFOs, zero argv exposure.
            cfg.push_str(&format!("data-raw = {}\n", curl_escape(text)));
        } else {
            let dir = tempfile::Builder::new()
                .prefix("kee-http-")
                .tempdir_in("/private/tmp")?;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
            let fifo = dir.path().join("body.pipe");
            let c_fifo = CString::new(fifo.as_os_str().as_bytes())?;
            ensure!(
                unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) } == 0,
                "Cannot create private HTTP body pipe"
            );
            cfg.push_str(&format!(
                "data-binary = {}\n",
                curl_escape(&format!("@{}", fifo.display()))
            ));
            let fifo_clone = fifo.clone();
            body_writer_thread = Some(thread::spawn(move || {
                let mut body_bytes = body_bytes;
                let res = fs::OpenOptions::new()
                    .write(true)
                    .open(&fifo_clone)
                    .and_then(|mut f| f.write_all(&body_bytes));
                body_bytes.clear();
                res
            }));
            fifo_path_for_unblock = Some(fifo);
            _fifo_dir = Some(dir);
        }
    }

    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "--disable",
        "--silent",
        "--show-error",
        "--noproxy",
        "*",
        "--max-redirs",
        "0",
        "--connect-timeout",
        "10",
        "--max-time",
        "30",
        "--write-out",
        "\n__KEE_HTTP_STATUS__:%{http_code}",
        "--config",
        "-",
    ]);
    if !profile.allow_http_loopback {
        cmd.args(["--proto", "=https", "--proto-redir", "=https"]);
    } else {
        cmd.args(["--proto", "=http,https", "--proto-redir", "=http,https"]);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Cannot start /usr/bin/curl")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(cfg.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if let Some(fifo) = fifo_path_for_unblock {
        let _ = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(fifo);
    }
    if let Some(handle) = body_writer_thread {
        let _ = handle.join();
    }
    let mut all_secrets: Vec<Zeroizing<Vec<u8>>> = values.clone();
    all_secrets.extend(extra_scrub);
    if !output.status.success() {
        let (clean_err, _) = scrub_bytes(&output.stderr, &all_secrets);
        let msg = String::from_utf8_lossy(&clean_err);
        bail!("HTTP transport failed: {}", crate::ui::one_line(msg.trim()));
    }
    ensure!(
        output.stdout.len() <= MAX_RESPONSE_BYTES,
        "HTTP response exceeded size limit"
    );
    let pos = output
        .stdout
        .windows(STATUS_MARKER.len())
        .rposition(|w| w == STATUS_MARKER)
        .context("Missing HTTP status marker from curl")?;
    let raw_body = &output.stdout[..pos];
    let status_text = std::str::from_utf8(&output.stdout[pos + STATUS_MARKER.len()..])?.trim();
    let status: u16 = status_text.parse().context("Invalid HTTP status code")?;
    let (body, scrubbed_count) = scrub_bytes(raw_body, &all_secrets);
    Ok(HttpResponse {
        status,
        body,
        scrubbed_count,
    })
}

/// Built-in starter templates for common API providers.
pub fn template_profile(
    provider: &str,
    alias: &str,
    second_alias: Option<&str>,
) -> Result<HttpProfile> {
    template_profile_opts(provider, alias, second_alias, None, None)
}

/// Built-in starter templates with optional OAuth2 client aliases.
pub fn template_profile_opts(
    provider: &str,
    alias: &str,
    second_alias: Option<&str>,
    client_id_alias: Option<&str>,
    client_secret_alias: Option<&str>,
) -> Result<HttpProfile> {
    match provider.to_ascii_lowercase().as_str() {
        "cloudflare" | "cloudflare-read" => Ok(HttpProfile {
            description: format!("Read-only Cloudflare API using alias {alias}"),
            allowed_hosts: vec!["api.cloudflare.com".into()],
            allowed_methods: vec!["GET".into()],
            allowed_path_prefixes: vec![
                "/client/v4/zones".into(),
                "/client/v4/user/tokens/verify".into(),
            ],
            inject: vec![Injection::Header {
                alias: alias.to_owned(),
                name: "Authorization".into(),
                template: "Bearer {value}".into(),
            }],
            static_headers: BTreeMap::new(),
            require_approval: ApprovalMode::Session,
            allow_http_loopback: false,
        }),
        "cloudflare-write" => Ok(HttpProfile {
            description: format!("Cloudflare DNS/zone write API using alias {alias}"),
            allowed_hosts: vec!["api.cloudflare.com".into()],
            allowed_methods: vec![
                "GET".into(),
                "POST".into(),
                "PUT".into(),
                "PATCH".into(),
                "DELETE".into(),
            ],
            allowed_path_prefixes: vec!["/client/v4/zones".into()],
            inject: vec![Injection::Header {
                alias: alias.to_owned(),
                name: "Authorization".into(),
                template: "Bearer {value}".into(),
            }],
            static_headers: BTreeMap::new(),
            require_approval: ApprovalMode::PerRequest,
            allow_http_loopback: false,
        }),
        "porkbun" => {
            let secret_alias = second_alias
                .context("Porkbun template requires --second-alias for the secret API key")?;
            Ok(HttpProfile {
                description: format!("Porkbun DNS v3 API using {alias} + {secret_alias}"),
                allowed_hosts: vec!["api.porkbun.com".into()],
                allowed_methods: vec!["POST".into()],
                allowed_path_prefixes: vec!["/api/json/v3/dns/".into(), "/api/json/v3/ping".into()],
                inject: vec![
                    Injection::JsonBody {
                        alias: alias.to_owned(),
                        name: "apikey".into(),
                    },
                    Injection::JsonBody {
                        alias: secret_alias.to_owned(),
                        name: "secretapikey".into(),
                    },
                ],
                static_headers: BTreeMap::new(),
                require_approval: ApprovalMode::PerRequest,
                allow_http_loopback: false,
            })
        }
        "hetzner" => Ok(HttpProfile {
            description: format!("Hetzner Cloud API using alias {alias}"),
            allowed_hosts: vec!["api.hetzner.cloud".into()],
            allowed_methods: vec!["GET".into(), "POST".into()],
            allowed_path_prefixes: vec!["/v1/".into()],
            inject: vec![Injection::Header {
                alias: alias.to_owned(),
                name: "Authorization".into(),
                template: "Bearer {value}".into(),
            }],
            static_headers: BTreeMap::new(),
            require_approval: ApprovalMode::Session,
            allow_http_loopback: false,
        }),
        "github" => Ok(HttpProfile {
            description: format!("GitHub REST API using alias {alias}"),
            allowed_hosts: vec!["api.github.com".into()],
            allowed_methods: vec!["GET".into(), "POST".into(), "PATCH".into()],
            allowed_path_prefixes: vec!["/".into()],
            inject: vec![Injection::Header {
                alias: alias.to_owned(),
                name: "Authorization".into(),
                template: "Bearer {value}".into(),
            }],
            static_headers: BTreeMap::new(),
            require_approval: ApprovalMode::Session,
            allow_http_loopback: false,
        }),
        "linear" => Ok(HttpProfile {
            description: format!("Linear GraphQL API using alias {alias}"),
            allowed_hosts: vec!["api.linear.app".into()],
            allowed_methods: vec!["POST".into()],
            allowed_path_prefixes: vec!["/graphql".into()],
            inject: vec![Injection::Header {
                alias: alias.to_owned(),
                name: "Authorization".into(),
                template: "{value}".into(),
            }],
            static_headers: BTreeMap::from([(
                "Content-Type".to_owned(),
                "application/json".to_owned(),
            )]),
            require_approval: ApprovalMode::Session,
            allow_http_loopback: false,
        }),
        "todoist" => Ok(HttpProfile {
            description: format!("Todoist REST API v1 using alias {alias}"),
            allowed_hosts: vec!["api.todoist.com".into()],
            allowed_methods: vec!["GET".into(), "POST".into(), "DELETE".into()],
            allowed_path_prefixes: vec!["/api/v1/".into()],
            inject: vec![Injection::Header {
                alias: alias.to_owned(),
                name: "Authorization".into(),
                template: "Bearer {value}".into(),
            }],
            static_headers: BTreeMap::new(),
            require_approval: ApprovalMode::Session,
            allow_http_loopback: false,
        }),
        "notion" => Ok(HttpProfile {
            description: format!("Notion REST API v1 using alias {alias}"),
            allowed_hosts: vec!["api.notion.com".into()],
            allowed_methods: vec!["GET".into(), "POST".into(), "PATCH".into()],
            allowed_path_prefixes: vec!["/v1/".into()],
            inject: vec![Injection::Header {
                alias: alias.to_owned(),
                name: "Authorization".into(),
                template: "Bearer {value}".into(),
            }],
            static_headers: BTreeMap::from([(
                "Notion-Version".to_owned(),
                "2022-06-28".to_owned(),
            )]),
            require_approval: ApprovalMode::Session,
            allow_http_loopback: false,
        }),
        "google" | "google-readonly" => {
            let readonly = provider.eq_ignore_ascii_case("google-readonly");
            let cid = client_id_alias.unwrap_or("google-client-id").to_owned();
            let csec = client_secret_alias
                .unwrap_or("google-client-secret")
                .to_owned();
            let methods = if readonly {
                vec!["GET".into()]
            } else {
                vec![
                    "GET".into(),
                    "POST".into(),
                    "PATCH".into(),
                    "PUT".into(),
                    "DELETE".into(),
                ]
            };
            Ok(HttpProfile {
                description: format!(
                    "Google {}API (Gmail/Calendar/Drive) using refresh alias {alias}",
                    if readonly { "read-only " } else { "" }
                ),
                allowed_hosts: vec!["gmail.googleapis.com".into(), "www.googleapis.com".into()],
                allowed_methods: methods,
                allowed_path_prefixes: vec![
                    "/gmail/v1/".into(),
                    "/calendar/v3/".into(),
                    "/drive/v3/".into(),
                    "/upload/drive/v3/".into(),
                ],
                inject: vec![Injection::OAuth2Bearer {
                    client_id_alias: cid,
                    client_secret_alias: csec,
                    refresh_token_alias: alias.to_owned(),
                    token_url: default_google_token_url(),
                    allow_http_loopback: false,
                }],
                static_headers: BTreeMap::new(),
                require_approval: ApprovalMode::Session,
                allow_http_loopback: false,
            })
        }
        "openrouter" => Ok(HttpProfile {
            description: format!("OpenRouter API using alias {alias}"),
            allowed_hosts: vec!["openrouter.ai".into()],
            allowed_methods: vec!["GET".into(), "POST".into()],
            allowed_path_prefixes: vec!["/api/v1/".into()],
            inject: vec![Injection::Header {
                alias: alias.to_owned(),
                name: "Authorization".into(),
                template: "Bearer {value}".into(),
            }],
            static_headers: BTreeMap::new(),
            require_approval: ApprovalMode::Session,
            allow_http_loopback: false,
        }),
        _ => bail!(
            "Unknown provider template '{provider}'. Choose: cloudflare, cloudflare-write, porkbun, hetzner, github, linear, todoist, notion, google, google-readonly, openrouter"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_blocks_ssrf_userinfo_traversal_and_header_override() {
        let profile = template_profile("cloudflare", "cf-token", None).unwrap();
        let ok = HttpRequest {
            method: "GET".into(),
            url: "https://api.cloudflare.com/client/v4/zones/123/dns_records".into(),
            headers: vec![("Accept".into(), "application/json".into())],
            body: None,
        };
        validate_request(&profile, &ok).unwrap();

        // Reject non-allowlisted host
        let bad_host = HttpRequest {
            url: "https://evil.example/client/v4/zones/123".into(),
            ..ok.clone()
        };
        assert!(validate_request(&profile, &bad_host).is_err());

        // Reject userinfo spoofing
        let userinfo = HttpRequest {
            url: "https://api.cloudflare.com@evil.example/client/v4/zones/123".into(),
            ..ok.clone()
        };
        assert!(validate_request(&profile, &userinfo).is_err());

        // Reject path traversal and encoded dot traversal
        for bad_path in [
            "https://api.cloudflare.com/client/v4/zones/../../accounts",
            "https://api.cloudflare.com/client/v4/zones/%2e%2e/accounts",
            "http://api.cloudflare.com/client/v4/zones/123",
        ] {
            let req = HttpRequest {
                url: bad_path.into(),
                ..ok.clone()
            };
            assert!(validate_request(&profile, &req).is_err(), "{bad_path}");
        }

        // Reject disallowed HTTP method
        let bad_method = HttpRequest {
            method: "DELETE".into(),
            ..ok.clone()
        };
        assert!(validate_request(&profile, &bad_method).is_err());

        // Reject caller trying to override injected Authorization header
        let bad_header = HttpRequest {
            headers: vec![("authorization".into(), "Bearer spoof".into())],
            ..ok
        };
        assert!(validate_request(&profile, &bad_header).is_err());
    }

    #[test]
    fn response_scrubber_redacts_raw_encoded_and_base64_secrets() {
        let secret = Zeroizing::new(b"cf_live_super_secret_token_9876".to_vec());
        let b64 = STANDARD.encode(secret.as_slice());
        let body = format!(
            "echo raw={} b64={} clean=ok",
            String::from_utf8_lossy(&secret),
            b64
        );
        let (clean, count) = scrub_bytes(body.as_bytes(), &[secret]);
        let rendered = String::from_utf8(clean).unwrap();
        assert_eq!(count, 2);
        assert!(!rendered.contains("cf_live_super_secret_token_9876"));
        assert!(!rendered.contains(&b64));
        assert!(rendered.contains("[REDACTED_BY_KEE]"));
        assert!(rendered.contains("clean=ok"));
    }

    #[test]
    fn groups_and_new_templates_validate_and_persist() {
        let dir = tempfile::tempdir().unwrap();
        let linear = template_profile("linear", "linear-key", None).unwrap();
        let todoist = template_profile("todoist", "todoist-key", None).unwrap();
        let notion = template_profile("notion", "notion-key", None).unwrap();
        let google = template_profile("google-readonly", "google-main", None).unwrap();
        assert_eq!(
            notion
                .static_headers
                .get("Notion-Version")
                .map(String::as_str),
            Some("2022-06-28")
        );
        assert_eq!(google.allowed_methods, vec!["GET"]);
        assert_eq!(
            google.aliases(),
            vec!["google-client-id", "google-client-secret", "google-main"]
        );

        save_profile(dir.path(), "linear", linear).unwrap();
        save_profile(dir.path(), "todoist", todoist).unwrap();
        save_profile(dir.path(), "notion", notion).unwrap();
        save_profile(dir.path(), "google-main", google).unwrap();

        save_group(
            dir.path(),
            "daily",
            HttpGroup {
                description: "Daily workspace APIs".into(),
                profiles: vec!["linear".into(), "todoist".into(), "notion".into()],
            },
        )
        .unwrap();

        // Saving another profile must preserve groups.
        let cf = template_profile("cloudflare", "cf-token", None).unwrap();
        save_profile(dir.path(), "cf-read", cf).unwrap();

        let (profiles, groups) = profiles_and_groups_from(dir.path()).unwrap();
        assert_eq!(profiles.len(), 5);
        assert_eq!(groups.len(), 1);
        assert_eq!(
            groups["daily"].profiles,
            vec!["linear", "todoist", "notion"]
        );

        // Reject group referencing an unknown profile.
        let bad = save_group(
            dir.path(),
            "broken",
            HttpGroup {
                description: "Bad".into(),
                profiles: vec!["does-not-exist".into()],
            },
        );
        assert!(bad.is_err());
    }

    #[test]
    fn oauth2_bearer_refreshes_caches_scrubs_and_clears() {
        use std::io::Read;
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        clear_oauth_cache();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&token_hits);

        // Expect 4 HTTP requests: /token #1, /gmail #1, /gmail #2 (cached), /token #2 (after clear), /gmail #3 = 5 total.
        let server = thread::spawn(move || {
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let (status, body) = if req_text.starts_with("POST /token ") {
                    let count = hits_bg.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        "200 OK",
                        format!(
                            r#"{{"access_token":"ya29_mock_access_token_{count}","expires_in":3600}}"#
                        ),
                    )
                } else {
                    let has_bearer = req_text.lines().any(|l| {
                        l.to_ascii_lowercase()
                            .starts_with("authorization: bearer ya29_mock_access_token_")
                    });
                    let has_static = req_text
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case("x-custom-static: keep-me"));
                    assert!(has_bearer, "missing bearer header: {req_text}");
                    assert!(has_static, "missing static header: {req_text}");
                    (
                        "200 OK",
                        r#"{"email":"alex@example.com","echo":"ya29_mock_access_token_1","rt":"1//refresh_secret_999"}"#.to_owned(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let profile = HttpProfile {
            description: "Mock Google OAuth".into(),
            allowed_hosts: vec![format!("127.0.0.1:{port}")],
            allowed_methods: vec!["GET".into()],
            allowed_path_prefixes: vec!["/gmail/v1/".into()],
            inject: vec![Injection::OAuth2Bearer {
                client_id_alias: "cid".into(),
                client_secret_alias: "csec".into(),
                refresh_token_alias: "rtok".into(),
                token_url: format!("http://127.0.0.1:{port}/token"),
                allow_http_loopback: true,
            }],
            static_headers: BTreeMap::from([("X-Custom-Static".into(), "keep-me".into())]),
            require_approval: ApprovalMode::Session,
            allow_http_loopback: true,
        };
        let dummy = crate::read::Binding {
            entry: String::new(),
            entry_uuid: Some("00000000-0000-0000-0000-000000000000".into()),
            field: "Password".into(),
            attachment: None,
            env: Some("UNUSED".into()),
            description: "mock".into(),
        };
        let selection = vec![
            ("cid".into(), dummy.clone()),
            ("csec".into(), dummy.clone()),
            ("rtok".into(), dummy),
        ];
        let values = vec![
            Zeroizing::new(b"mock-client-id.apps.googleusercontent.com".to_vec()),
            Zeroizing::new(b"GOCSPX-mock_client_secret".to_vec()),
            Zeroizing::new(b"1//refresh_secret_999".to_vec()),
        ];
        let req = HttpRequest {
            method: "GET".into(),
            url: format!("http://127.0.0.1:{port}/gmail/v1/users/me/profile"),
            headers: vec![],
            body: None,
        };

        let r1 = execute_http(&profile, &selection, &values, &req).unwrap();
        assert_eq!(r1.status, 200);
        let text1 = String::from_utf8(r1.body).unwrap();
        assert!(text1.contains("alex@example.com"));
        assert!(!text1.contains("ya29_mock_access_token_1"));
        assert!(!text1.contains("1//refresh_secret_999"));
        assert!(r1.scrubbed_count >= 2);
        assert_eq!(token_hits.load(Ordering::SeqCst), 1);

        // 2nd call hits RAM cache (no second /token POST).
        let r2 = execute_http(&profile, &selection, &values, &req).unwrap();
        assert_eq!(r2.status, 200);
        assert_eq!(token_hits.load(Ordering::SeqCst), 1);

        // Clearing cache forces fresh OAuth2 refresh.
        clear_oauth_cache();
        let r3 = execute_http(&profile, &selection, &values, &req).unwrap();
        assert_eq!(r3.status, 200);
        assert_eq!(token_hits.load(Ordering::SeqCst), 2);

        server.join().unwrap();
        clear_oauth_cache();
    }
}
