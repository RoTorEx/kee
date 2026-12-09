use crate::{audit::valid_label, config};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use uuid::Uuid;

pub const STORE: &str = "/etc/credstore.encrypted";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetMode {
    Systemd,
    DockerTmpfs,
}

fn default_mode() -> TargetMode {
    TargetMode::Systemd
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpsCredential {
    pub alias: String,
    pub credential: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default = "default_mode")]
    pub mode: TargetMode,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpsTarget {
    pub description: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reload_unit: Option<String>,
    pub credentials: Vec<VpsCredential>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VpsTargetsDoc {
    version: u32,
    targets: BTreeMap<String, VpsTarget>,
}

pub fn targets_from(dir: &Path) -> Result<BTreeMap<String, VpsTarget>> {
    let path = dir.join("vps-targets.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).context("Cannot read Kee VPS targets"),
    };
    let doc: VpsTargetsDoc = serde_json::from_slice(&bytes).context("Invalid Kee VPS targets")?;
    ensure!(doc.version == 1, "Unsupported VPS targets version");
    for (name, target) in &doc.targets {
        validate_target(name, target)?;
    }
    Ok(doc.targets)
}

pub fn save_target(dir: &Path, name: &str, target: VpsTarget) -> Result<PathBuf> {
    validate_target(name, &target)?;
    config::private_dir(dir)?;
    let path = dir.join("vps-targets.json");
    let mut targets = targets_from(dir)?;
    targets.insert(name.to_owned(), target);
    let doc = VpsTargetsDoc {
        version: 1,
        targets,
    };
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut tmp, &doc)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path)?;
    Ok(path)
}

fn validate_target(name: &str, target: &VpsTarget) -> Result<()> {
    ensure!(valid_label(name), "Invalid VPS target group name");
    ensure!(
        !target.description.trim().is_empty() && !target.description.chars().any(char::is_control),
        "VPS target description must be non-empty single-line text"
    );
    ensure!(
        !target.credentials.is_empty() && target.credentials.len() <= 8,
        "VPS target {name} must list one to eight credentials"
    );
    if let Some(unit) = &target.reload_unit {
        ensure!(safe_unit_name(unit), "Invalid systemd unit name '{unit}'");
    }
    for cred in &target.credentials {
        ensure!(
            valid_label(&cred.alias),
            "Invalid alias in VPS target {name}"
        );
        Destination::new(
            target.host.clone(),
            cred.credential.clone(),
            cred.file.clone(),
        )?;
    }
    Ok(())
}

pub struct Destination {
    pub host: String,
    pub credential: String,
    pub file: String,
}

fn safe_name(value: &str) -> bool {
    !value.starts_with('-')
        && !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        && !matches!(value, "." | "..")
}

pub fn safe_unit_name(value: &str) -> bool {
    !value.starts_with('-')
        && !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-@".contains(&byte))
        && !value.contains("..")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftStatus {
    Match,
    Drift,
    Missing,
}

impl std::fmt::Display for DriftStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Match => f.write_str("MATCH"),
            Self::Drift => f.write_str("DRIFT"),
            Self::Missing => f.write_str("MISSING"),
        }
    }
}

pub fn salted_hash_hex(nonce: &str, secret: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(nonce.as_bytes());
    hasher.update(secret);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Destination {
    pub fn new(host: String, credential: String, file: Option<String>) -> Result<Self> {
        let (user, hostname) = host
            .rsplit_once('@')
            .map_or((None, host.as_str()), |(user, hostname)| {
                (Some(user), hostname)
            });
        ensure!(
            user.is_none_or(safe_name) && safe_name(hostname),
            "Use an SSH hostname, IPv4 address, or SSH alias, optionally prefixed by user@"
        );
        ensure!(safe_name(&credential), "Invalid systemd credential ID");
        let file = file.unwrap_or_else(|| format!("{credential}.cred"));
        ensure!(safe_name(&file), "Use a filename, without directories");
        Ok(Self {
            host,
            credential,
            file,
        })
    }

    pub fn description(&self) -> String {
        format!(
            "{}:{STORE}/{} (systemd credential {})",
            self.host, self.file, self.credential
        )
    }

    pub fn install_script(&self, rotate: bool, reload_unit: Option<&str>) -> Result<String> {
        if let Some(unit) = reload_unit {
            ensure!(safe_unit_name(unit), "Invalid systemd unit name '{unit}'");
        }
        let existing_guard = if rotate {
            r#"if [ -L "$target" ]; then
    printf '%s\n' 'Refusing to rotate a symlink destination' >&2
    exit 1
fi
if [ -f "$target" ]; then
    cp -p "$target" "$target.prev"
    chmod 0600 "$target.prev"
fi"#
        } else {
            r#"if [ -e "$target" ] || [ -L "$target" ]; then
    printf '%s\n' 'Credential already exists (pass --rotate to replace atomically)' >&2
    exit 1
fi"#
        };
        let commit_line = if rotate {
            r#"mv -f "$tmp" "$target""#
        } else {
            r#"ln -T "$tmp" "$target""#
        };
        let reload_line = match reload_unit {
            Some(unit) => format!("systemctl reload-or-restart {unit}\n"),
            None => String::new(),
        };
        Ok(format!(
            r#"set -eu
umask 077
dir={STORE}
target="$dir/{file}"
mkdir -p -m 0700 "$dir"
{existing_guard}
tmp=$(mktemp "$dir/.kee-credential.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT
systemd-creds encrypt --with-key=host --name={credential} - - >"$tmp"
chmod 0600 "$tmp"
systemd-creds decrypt --name={credential} "$tmp" - >/dev/null
{commit_line}
{reload_line}"#,
            file = self.file,
            credential = self.credential,
        ))
    }

    pub fn install(&self, secret: &[u8]) -> Result<()> {
        self.install_opts(secret, false, None)
    }

    pub fn install_opts(
        &self,
        secret: &[u8],
        rotate: bool,
        reload_unit: Option<&str>,
    ) -> Result<()> {
        let script = self.install_script(rotate, reload_unit)?;
        let quoted = shlex::try_quote(&script).context("Invalid remote installation command")?;
        let mut child = Command::new("/usr/bin/ssh")
            .args([
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ForwardAgent=no",
                "-o",
                "ControlPath=none",
                "-o",
                "ConnectTimeout=10",
            ])
            .arg(&self.host)
            .arg(format!("sudo -n /bin/sh -c {quoted}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .context("Cannot start SSH")?;
        let written = child
            .stdin
            .take()
            .context("Missing SSH stdin")?
            .write_all(secret);
        let status = child.wait().context("Cannot wait for SSH")?;
        ensure!(status.success(), "Encrypted credential installation failed");
        written.context("Could not send the credential completely")
    }

    pub fn verify_script(&self) -> String {
        format!(
            r#"set -eu
dir={STORE}
target="$dir/{file}"
if [ ! -f "$target" ] || [ -L "$target" ]; then
    printf 'MISSING\n'
    exit 0
fi
IFS= read -r nonce
{{ printf '%s' "$nonce"; systemd-creds decrypt --name={credential} "$target" -; }} | sha256sum | awk '{{print $1}}'
"#,
            file = self.file,
            credential = self.credential,
        )
    }

    /// Zero-exposure drift check: compares a salted SHA-256 hash of the vault
    /// secret against the decrypted remote systemd credential without ever
    /// exposing plaintext over SSH stdout or logs.
    pub fn verify_drift(&self, secret: &[u8]) -> Result<DriftStatus> {
        let nonce = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let expected = salted_hash_hex(&nonce, secret);
        let script = self.verify_script();
        let quoted = shlex::try_quote(&script).context("Invalid remote verification command")?;
        let mut child = Command::new("/usr/bin/ssh")
            .args([
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ForwardAgent=no",
                "-o",
                "ControlPath=none",
                "-o",
                "ConnectTimeout=10",
            ])
            .arg(&self.host)
            .arg(format!("sudo -n /bin/sh -c {quoted}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("Cannot start SSH")?;
        if let Some(mut stdin) = child.stdin.take() {
            writeln!(stdin, "{nonce}")?;
        }
        let output = child.wait_with_output().context("Cannot wait for SSH")?;
        ensure!(
            output.status.success(),
            "Remote credential verification failed"
        );
        let response = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if response == "MISSING" {
            Ok(DriftStatus::Missing)
        } else if response.eq_ignore_ascii_case(&expected) {
            Ok(DriftStatus::Match)
        } else {
            Ok(DriftStatus::Drift)
        }
    }
}

/// Generate a systemd + Docker Compose template that keeps encrypted credentials
/// under `/etc/credstore.encrypted` and exposes them to containers strictly via
/// memory-backed `tmpfs` `/run/credentials/<unit>/...` mounted read-only under
/// `/run/secrets/...` (zero plaintext `.env` files on VPS disk).
pub fn render_docker_template(
    service_name: &str,
    credentials: &[(String, String)],
) -> Result<String> {
    ensure!(
        safe_name(service_name),
        "Service name must contain only ASCII letters, digits, dots, hyphens, or underscores"
    );
    ensure!(
        !credentials.is_empty(),
        "Provide at least one credential for the Docker template"
    );
    let mut load_lines = String::new();
    let mut secret_mounts = String::new();
    let mut secret_defs = String::new();
    for (cred_id, file) in credentials {
        ensure!(
            safe_name(cred_id) && safe_name(file),
            "Invalid credential name"
        );
        load_lines.push_str(&format!(
            "LoadCredentialEncrypted={cred_id}:{STORE}/{file}\n"
        ));
        secret_mounts.push_str(&format!("      - {cred_id}\n"));
        secret_defs.push_str(&format!(
            "  {cred_id}:\n    file: ${{CREDENTIALS_DIRECTORY}}/{cred_id}\n"
        ));
    }
    Ok(format!(
        r#"# 1) /etc/systemd/system/{service_name}.service
# Decrypts host-encrypted credentials into memory-backed tmpfs ($CREDENTIALS_DIRECTORY)
# and starts Docker Compose with zero plaintext secrets stored on disk.
[Unit]
Description={service_name} (Kee encrypted credentials)
After=docker.service network-online.target
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=/srv/{service_name}
{load_lines}ExecStart=/usr/bin/docker compose up -d --remove-orphans
ExecStop=/usr/bin/docker compose down

[Install]
WantedBy=multi-user.target

# 2) /srv/{service_name}/compose.yaml (excerpt)
# Container reads each secret from /run/secrets/<credential_id> (read-only tmpfs).
services:
  app:
    secrets:
{secret_mounts}
secrets:
{secret_defs}"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destination_bounds_the_remote_target_and_rejects_shell_syntax() {
        let dest =
            Destination::new("alex@vps.example".into(), "github-token".into(), None).unwrap();
        assert_eq!(dest.file, "github-token.cred");
        for host in ["-F", "user@-F", "a@b@host", "host;ls"] {
            assert!(Destination::new(host.into(), "token".into(), None).is_err());
        }
        for file in ["../token", "/token", "..", "token;ls"] {
            assert!(Destination::new("vps".into(), "token".into(), Some(file.into())).is_err());
        }
        assert!(Destination::new("vps".into(), "token\n".into(), None).is_err());
    }

    #[test]
    fn rotate_script_backs_up_previous_credential_and_replaces_atomically() {
        let dest = Destination::new("hetzner-vps".into(), "cf-dns".into(), None).unwrap();
        let initial = dest.install_script(false, None).unwrap();
        assert!(initial.contains("ln -T"));
        assert!(!initial.contains("mv -f"));
        let rotated = dest
            .install_script(true, Some("web-gateway-certbot.timer"))
            .unwrap();
        assert!(rotated.contains("cp -p \"$target\" \"$target.prev\""));
        assert!(rotated.contains("mv -f \"$tmp\" \"$target\""));
        assert!(rotated.contains("systemctl reload-or-restart web-gateway-certbot.timer"));
        assert!(dest.install_script(true, Some("bad;rm -rf /")).is_err());
    }

    #[test]
    fn salted_drift_hash_and_docker_template_follow_contracts() {
        let h1 = salted_hash_hex("nonce-1", b"secret-a");
        let h2 = salted_hash_hex("nonce-1", b"secret-a");
        let h3 = salted_hash_hex("nonce-2", b"secret-a");
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(h1.len(), 64);

        let tpl = render_docker_template("tracker-web", &[("cf-dns".into(), "cf-dns.cred".into())])
            .unwrap();
        assert!(
            tpl.contains("LoadCredentialEncrypted=cf-dns:/etc/credstore.encrypted/cf-dns.cred")
        );
        assert!(tpl.contains("file: ${CREDENTIALS_DIRECTORY}/cf-dns"));
    }
}
