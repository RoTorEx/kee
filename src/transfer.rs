use anyhow::{Context, Result, ensure};
use std::{
    io::Write,
    process::{Command, Stdio},
};

const STORE: &str = "/etc/credstore.encrypted";

pub struct Destination {
    host: String,
    credential: String,
    file: String,
}

fn safe_name(value: &str) -> bool {
    !value.starts_with('-')
        && !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        && !matches!(value, "." | "..")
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

    pub fn install(&self, secret: &[u8]) -> Result<()> {
        // The interpolated components are restricted to unquoted-safe ASCII names.
        let script = format!(
            r#"set -eu
umask 077
dir={STORE}
target="$dir/{file}"
mkdir -p -m 0700 "$dir"
if [ -e "$target" ] || [ -L "$target" ]; then
    printf '%s\n' 'Credential already exists' >&2
    exit 1
fi
tmp=$(mktemp "$dir/.kee-credential.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT
systemd-creds encrypt --with-key=host --name={credential} - - >"$tmp"
systemd-creds decrypt --name={credential} "$tmp" - >/dev/null
ln -T "$tmp" "$target"
"#,
            file = self.file,
            credential = self.credential,
        );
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
}
