use anyhow::{Context, Result, ensure};
use kee::config;
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

fn gh(args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("gh")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .context("Install GitHub CLI to download Kee releases")?;
    ensure!(
        output.status.success(),
        "GitHub request failed; check gh auth status and access to the release repository"
    );
    Ok(output.stdout)
}

pub fn run() -> Result<()> {
    ensure!(
        std::env::consts::OS == "macos" && std::env::consts::ARCH == "aarch64",
        "This release supports Apple Silicon Macs"
    );
    let root = config::state_dir()?;
    let install = root.join("bin/kee");
    if std::env::var_os("KEE_HOME").is_none_or(|value| value.is_empty()) {
        ensure!(
            std::env::current_exe()?.canonicalize()? == install.canonicalize()?,
            "Run the installed Kee binary to update, or use make install-local"
        );
    }
    let current =
        binary_version(&install).context("Cannot inspect the selected Kee installation")?;
    let repo = config::release_repo()?;
    let endpoint = format!("repos/{repo}/releases/latest");
    let json: serde_json::Value = serde_json::from_slice(&gh(&["api", &endpoint])?)?;
    let tag = json["tag_name"]
        .as_str()
        .context("Release has no version")?;
    let version = tag.strip_prefix('v').context("Invalid release tag")?;
    ensure!(
        json["prerelease"].as_bool() == Some(false)
            && version.split('.').count() == 3
            && version.split('.').all(|s| !s.is_empty()
                && (s.len() == 1 || !s.starts_with('0'))
                && s.bytes().all(|c| c.is_ascii_digit())),
        "Invalid release version"
    );
    if current == format!("kee {version}") {
        println!("kee {version} is current.");
        return Ok(());
    }
    let archive = format!("kee_{version}_aarch64-apple-darwin.tar.gz");
    let bin_dir = install
        .parent()
        .context("Cannot locate Kee's bin directory")?;
    let dir = tempfile::tempdir_in(bin_dir)?;
    gh(&[
        "release",
        "download",
        tag,
        "--repo",
        &repo,
        "--pattern",
        &archive,
        "--pattern",
        "SHA256SUMS",
        "--dir",
        dir.path().to_str().context("Invalid install path")?,
    ])?;
    let sums = fs::read_to_string(dir.path().join("SHA256SUMS"))?;
    let expected = sums
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let hash = parts.next()?;
            (parts.next()? == archive).then_some(hash)
        })
        .context("Archive checksum missing")?;
    ensure!(
        format!("{:x}", Sha256::digest(fs::read(dir.path().join(&archive))?)) == expected,
        "Release checksum mismatch; installation was not changed"
    );
    ensure!(
        Command::new("/usr/bin/tar")
            .args(["-xzf"])
            .arg(dir.path().join(&archive))
            .arg("-C")
            .arg(dir.path())
            .arg("kee")
            .status()?
            .success(),
        "Cannot unpack release"
    );
    let binary = dir.path().join("kee");
    ensure!(
        fs::symlink_metadata(&binary)?.is_file(),
        "Invalid release binary"
    );
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755))?;
    ensure!(
        binary_version(&binary)? == format!("kee {version}"),
        "Release binary version mismatch"
    );
    fs::rename(binary, install)?;
    println!("Updated kee to {version}.");
    Ok(())
}

fn binary_version(binary: &Path) -> Result<String> {
    let output = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .output()?;
    ensure!(output.status.success(), "Kee failed its version check");
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}
