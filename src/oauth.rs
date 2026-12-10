use crate::{
    audit::valid_label,
    config::{self, Config, Scope},
    http_proxy,
    read::{self, BindSource, Catalog},
    vault::{self, Draft},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_USERINFO_URL: &str = "https://openidconnect.googleapis.com/v1/userinfo";
const STATUS_MARKER: &[u8] = b"\n__KEE_OAUTH_STATUS__:";
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(180);

pub struct GoogleOAuthOpts {
    pub alias: String,
    pub profile: Option<String>,
    pub services: Vec<String>,
    pub readonly: bool,
    pub no_browser: bool,
    pub client_id_alias: String,
    pub client_secret_alias: String,
    pub title: Option<String>,
    pub replace: bool,
    pub password_stdin: bool,
    pub policy_dir: Option<PathBuf>,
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

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Ok(hi), Ok(lo)) = (
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 2]).unwrap_or(""), 16),
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 2..i + 3]).unwrap_or(""), 16),
            )
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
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

fn random_url_token() -> Zeroizing<String> {
    let mut raw = [0u8; 32];
    raw[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    raw[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    Zeroizing::new(URL_SAFE_NO_PAD.encode(raw))
}

fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

pub fn google_scopes(services: &[String], readonly: bool) -> Result<Vec<String>> {
    let mut scopes = vec!["openid".to_owned(), "email".to_owned()];
    let items: Vec<String> = if services.is_empty() {
        vec!["gmail".into(), "calendar".into(), "drive".into()]
    } else {
        services
            .iter()
            .flat_map(|s| s.split(','))
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    };
    ensure!(!items.is_empty(), "Specify at least one Google service");
    for svc in items {
        let scope = match (svc.as_str(), readonly) {
            ("gmail", true) => "https://www.googleapis.com/auth/gmail.readonly",
            ("gmail", false) => "https://www.googleapis.com/auth/gmail.modify",
            ("calendar", true) => "https://www.googleapis.com/auth/calendar.readonly",
            ("calendar", false) => "https://www.googleapis.com/auth/calendar",
            ("drive", true) => "https://www.googleapis.com/auth/drive.readonly",
            ("drive", false) => "https://www.googleapis.com/auth/drive",
            _ => bail!("Unknown Google service '{svc}'. Choose from: gmail, calendar, drive"),
        };
        if !scopes.iter().any(|s| s == scope) {
            scopes.push(scope.to_owned());
        }
    }
    Ok(scopes)
}

fn parse_callback_query(http_request_line: &str) -> Result<BTreeMap<String, String>> {
    let mut parts = http_request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    ensure!(method == "GET", "Unexpected callback method");
    let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(percent_decode(k), percent_decode(v));
    }
    Ok(params)
}

fn wait_for_oauth_code(listener: &TcpListener, expected_state: &str) -> Result<Zeroizing<String>> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + CALLBACK_TIMEOUT;
    loop {
        if Instant::now() > deadline {
            bail!("Timed out waiting for Google OAuth browser callback (180s)");
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]);
                let first_line = text.lines().next().unwrap_or("");
                // Ignore browser favicon probes.
                if first_line.contains("/favicon.ico") {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }
                let params = parse_callback_query(first_line)?;
                if let Some(err) = params.get("error") {
                    let html = "<!doctype html><html><body style='font-family:system-ui;padding:2rem'><h2>Authorization cancelled</h2><p>You can close this tab.</p></body></html>";
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                        html.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    bail!("Google OAuth returned error: {err}");
                }
                let state = params.get("state").map(String::as_str).unwrap_or("");
                if state != expected_state {
                    let html = "<!doctype html><html><body style='font-family:system-ui;padding:2rem'><h2>Invalid OAuth state</h2></body></html>";
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                        html.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    bail!("OAuth state mismatch; aborting");
                }
                let code = params
                    .get("code")
                    .filter(|c| !c.is_empty())
                    .context("OAuth callback did not contain an authorization code")?;
                let html = "<!doctype html><html><body style='font-family:system-ui;padding:2rem'><h2>Kee received Google OAuth authorization</h2><p>Saving refresh token into TECH.kdbx. You may close this tab.</p></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                    html.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                return Ok(Zeroizing::new(code.clone()));
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(err).context("OAuth callback listener failed"),
        }
    }
}

fn curl_https(cfg: &Zeroizing<String>, scrub: &[Zeroizing<Vec<u8>>]) -> Result<(u16, Vec<u8>)> {
    let mut child = Command::new("/usr/bin/curl")
        .args([
            "--disable",
            "--silent",
            "--show-error",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "0",
            "--connect-timeout",
            "10",
            "--max-time",
            "25",
            "--write-out",
            "\n__KEE_OAUTH_STATUS__:%{http_code}",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Cannot start /usr/bin/curl")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(cfg.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let (clean_err, _) = http_proxy::scrub_bytes(&output.stderr, scrub);
        bail!(
            "OAuth HTTPS request failed: {}",
            crate::ui::one_line(String::from_utf8_lossy(&clean_err).trim())
        );
    }
    let pos = output
        .stdout
        .windows(STATUS_MARKER.len())
        .rposition(|w| w == STATUS_MARKER)
        .context("Missing status marker from curl")?;
    let raw_body = output.stdout[..pos].to_vec();
    let status_text = std::str::from_utf8(&output.stdout[pos + STATUS_MARKER.len()..])?.trim();
    let status: u16 = status_text.parse().context("Invalid HTTP status code")?;
    Ok((status, raw_body))
}

fn alias_to_env(alias: &str) -> String {
    let mut out = String::new();
    for ch in alias.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        format!("KEE_{out}_REFRESH_TOKEN")
    } else {
        format!("{out}_REFRESH_TOKEN")
    }
}

pub fn run_google_oauth(opts: GoogleOAuthOpts) -> Result<()> {
    read::disable_core_dumps()?;
    ensure!(valid_label(&opts.alias), "Invalid alias name");
    if let Some(p) = &opts.profile {
        ensure!(valid_label(p), "Invalid HTTP profile name");
    }
    ensure!(
        !vault::gui_running()?,
        "KeePass GUI is open; save and quit it before running `kee oauth google`"
    );
    let scopes = google_scopes(&opts.services, opts.readonly)?;
    let dir = match opts.policy_dir {
        Some(p) => p,
        None => config::state_dir()?,
    };
    let config = Config::load_from(&dir, Scope::Tech)?;
    config.validate()?;
    let catalog_path = dir.join("access.json");
    let catalog = Catalog::load(&catalog_path)?;
    Catalog::check_alias_opts(&catalog_path, &config, &opts.alias, opts.replace)?;

    let cid_binding = catalog
        .secrets
        .get(&opts.client_id_alias)
        .with_context(|| {
            format!(
                "Missing OAuth client ID alias '{}' in {}. Bind it first with `kee match --scope tech {}`",
                opts.client_id_alias,
                catalog_path.display(),
                opts.client_id_alias
            )
        })?
        .clone();
    let csec_binding = catalog
        .secrets
        .get(&opts.client_secret_alias)
        .with_context(|| {
            format!(
                "Missing OAuth client secret alias '{}' in {}. Bind it first with `kee match --scope tech {}`",
                opts.client_secret_alias,
                catalog_path.display(),
                opts.client_secret_alias
            )
        })?
        .clone();
    let selection = vec![
        (opts.client_id_alias.clone(), cid_binding),
        (opts.client_secret_alias.clone(), csec_binding),
    ];

    eprintln!(
        "Kee · Google OAuth setup ({})",
        if opts.readonly {
            "read-only"
        } else {
            "read-write"
        }
    );
    eprintln!("  Vault   · {}", config.database.display());
    eprintln!("  Alias   · {}", opts.alias);
    eprintln!("  Scopes  · {}", scopes.join(", "));
    let password = read::prompt(opts.password_stdin)?;
    let values = read::selected_values_mixed(&config, &selection, &password)?;
    let client_id = Zeroizing::new(std::str::from_utf8(&values[0])?.trim().to_owned());
    let client_secret = Zeroizing::new(std::str::from_utf8(&values[1])?.trim().to_owned());
    ensure!(!client_id.is_empty(), "OAuth client ID is empty");
    ensure!(!client_secret.is_empty(), "OAuth client secret is empty");

    let listener = TcpListener::bind("127.0.0.1:0").context("Cannot bind loopback callback")?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let verifier = random_url_token();
    let challenge = pkce_challenge(&verifier);
    let state = random_url_token();

    let auth_url = format!(
        "{GOOGLE_AUTH_URL}?client_id={}&redirect_uri={}&response_type=code&scope={}&access_type=offline&prompt=consent&code_challenge={}&code_challenge_method=S256&state={}",
        percent_encode(&client_id),
        percent_encode(&redirect_uri),
        percent_encode(&scopes.join(" ")),
        percent_encode(&challenge),
        percent_encode(&state),
    );
    eprintln!();
    if opts.no_browser {
        eprintln!("Open this URL in your browser to authorize Google access:");
        println!("{auth_url}");
    } else {
        eprintln!("Opening browser for Google OAuth consent (waiting up to 3m)…");
        let opened = Command::new("/usr/bin/open")
            .arg(&auth_url)
            .status()
            .is_ok_and(|s| s.success());
        if !opened {
            eprintln!("Could not launch browser automatically. Open this URL:");
            eprintln!("{auth_url}");
        }
    }

    let code = wait_for_oauth_code(&listener, &state)?;
    let form = Zeroizing::new(format!(
        "grant_type=authorization_code&code={}&client_id={}&client_secret={}&redirect_uri={}&code_verifier={}",
        percent_encode(&code),
        percent_encode(&client_id),
        percent_encode(&client_secret),
        percent_encode(&redirect_uri),
        percent_encode(&verifier),
    ));
    let mut cfg = Zeroizing::new(String::new());
    cfg.push_str("request = \"POST\"\n");
    cfg.push_str(&format!("url = {}\n", curl_escape(GOOGLE_TOKEN_URL)));
    cfg.push_str("header = \"Content-Type: application/x-www-form-urlencoded\"\n");
    cfg.push_str(&format!("data-raw = {}\n", curl_escape(&form)));

    let scrub = vec![
        Zeroizing::new(client_secret.as_bytes().to_vec()),
        Zeroizing::new(code.as_bytes().to_vec()),
        Zeroizing::new(verifier.as_bytes().to_vec()),
    ];
    let (status, raw_body) = curl_https(&cfg, &scrub)?;
    if !(200..300).contains(&status) {
        let (clean, _) = http_proxy::scrub_bytes(&raw_body, &scrub);
        bail!(
            "Google token exchange returned HTTP {status}: {}",
            crate::ui::one_line(String::from_utf8_lossy(&clean).trim())
        );
    }

    #[derive(Deserialize)]
    struct ExchangeResp {
        access_token: String,
        #[serde(default)]
        refresh_token: Option<String>,
    }
    let tokens: ExchangeResp =
        serde_json::from_slice(&raw_body).context("Invalid JSON from Google token exchange")?;
    let refresh_token = Zeroizing::new(
        tokens
            .refresh_token
            .filter(|t| !t.trim().is_empty())
            .context(
                "Google did not return a refresh_token. Revoke previous access for this OAuth app at https://myaccount.google.com/permissions and retry.",
            )?
            .trim()
            .to_owned(),
    );
    let access_token = Zeroizing::new(tokens.access_token.trim().to_owned());

    // Fetch verified email from Google OpenID userinfo (best-effort).
    let mut ui_cfg = Zeroizing::new(String::new());
    ui_cfg.push_str("request = \"GET\"\n");
    ui_cfg.push_str(&format!("url = {}\n", curl_escape(GOOGLE_USERINFO_URL)));
    ui_cfg.push_str(&format!(
        "header = {}\n",
        curl_escape(&format!("Authorization: Bearer {}", access_token.as_str()))
    ));
    let ui_scrub = vec![Zeroizing::new(access_token.as_bytes().to_vec())];
    let email = match curl_https(&ui_cfg, &ui_scrub) {
        Ok((200..=299, body)) => {
            #[derive(Deserialize)]
            struct UserInfo {
                email: Option<String>,
            }
            serde_json::from_slice::<UserInfo>(&body)
                .ok()
                .and_then(|u| u.email)
                .unwrap_or_else(|| opts.alias.clone())
        }
        _ => opts.alias.clone(),
    };

    let draft = Draft {
        title: opts
            .title
            .unwrap_or_else(|| format!("Google OAuth · {email}")),
        username: email.clone(),
        url: "https://accounts.google.com".into(),
        password: refresh_token,
        notes: Zeroizing::new(format!(
            "Managed by `kee oauth google`\nAlias: {}\nScopes: {}",
            opts.alias,
            scopes.join(" ")
        )),
        ..Draft::default()
    };
    let backup_dir = dir.join("backups");
    eprintln!("Saving refresh token into TECH.kdbx (verified)…");
    let saved = vault::save(&config, &draft, &password, &backup_dir)?;
    drop(password);

    if opts.replace && catalog.secrets.contains_key(&opts.alias) {
        let _ = Catalog::unbind(&catalog_path, &config, &opts.alias);
    }
    let env_name = alias_to_env(&opts.alias);
    let source = BindSource::new(Some("Password".into()), Some(env_name), None)?;
    let binding = source.draft_binding(&opts.alias, &draft)?;
    Catalog::bind_saved(&catalog_path, &config, &opts.alias, binding, &saved)?;

    println!("Google OAuth authorized and saved:");
    println!("  Account · {email}");
    println!("  Entry   · {} (saved in _inbox)", saved.entry_id);
    println!("  Backup  · {}", saved.backup.display());
    println!("  Alias   · {} → {}", opts.alias, saved.entry_id);

    if let Some(profile_name) = opts.profile {
        let provider = if opts.readonly {
            "google-readonly"
        } else {
            "google"
        };
        let profile = http_proxy::template_profile_opts(
            provider,
            &opts.alias,
            None,
            Some(&opts.client_id_alias),
            Some(&opts.client_secret_alias),
        )?;
        let saved_prof = http_proxy::save_profile(&dir, &profile_name, profile)?;
        println!(
            "  Profile · '{profile_name}' ({provider}) saved to {}",
            saved_prof.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_scopes_handles_readonly_and_readwrite() {
        let rw = google_scopes(&["gmail,calendar".into(), "drive".into()], false).unwrap();
        assert!(rw.contains(&"openid".to_owned()));
        assert!(rw.contains(&"https://www.googleapis.com/auth/gmail.modify".to_owned()));
        assert!(rw.contains(&"https://www.googleapis.com/auth/calendar".to_owned()));
        assert!(rw.contains(&"https://www.googleapis.com/auth/drive".to_owned()));

        let ro = google_scopes(&[], true).unwrap();
        assert!(ro.contains(&"https://www.googleapis.com/auth/gmail.readonly".to_owned()));
        assert!(ro.contains(&"https://www.googleapis.com/auth/calendar.readonly".to_owned()));
        assert!(ro.contains(&"https://www.googleapis.com/auth/drive.readonly".to_owned()));

        assert!(google_scopes(&["unknown".into()], false).is_err());
    }

    #[test]
    fn callback_parser_and_pkce_work() {
        let params =
            parse_callback_query("GET /callback?state=abc123&code=4%2F0AX4XfWh_test HTTP/1.1")
                .unwrap();
        assert_eq!(params.get("state").map(String::as_str), Some("abc123"));
        assert_eq!(
            params.get("code").map(String::as_str),
            Some("4/0AX4XfWh_test")
        );
        // RFC 7636 Appendix B test vector
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
