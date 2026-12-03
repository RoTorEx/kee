use anyhow::{Context, Result, ensure};
use kee::config;
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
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
        std::env::consts::ARCH == "aarch64",
        "This release supports Apple Silicon Macs"
    );
    let root = config::state_dir()?;
    let install = root.join("bin/kee");
    ensure!(
        std::env::current_exe()?.canonicalize()? == install.canonicalize()?,
        "Run the installed Kee binary to update, or use make install-local"
    );
    let repo = config::release_repo()?;
    let endpoint = format!("repos/{repo}/releases/latest");
    let json: serde_json::Value = serde_json::from_slice(&gh(&["api", &endpoint])?)?;
    let tag = json["tag_name"]
        .as_str()
        .context("Release has no version")?;
    let version = tag.strip_prefix('v').context("Invalid release tag")?;
    ensure!(
        version.split('.').count() == 3
            && version
                .split('.')
                .all(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())),
        "Invalid release version"
    );
    if version == env!("CARGO_PKG_VERSION") {
        println!("kee {version} is current.");
        return Ok(());
    }
    let archive = format!("kee_{version}_aarch64-apple-darwin.tar.gz");
    let dir = tempfile::tempdir_in(&root)?;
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
    let output = Command::new(&binary).arg("--version").output()?;
    ensure!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).trim() == format!("kee {version}"),
        "Release binary version mismatch"
    );
    fs::rename(binary, install)?;
    println!("Updated kee to {version}.");
    Ok(())
}
