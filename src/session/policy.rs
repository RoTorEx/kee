use crate::{
    config::{Config, Scope},
    mappings,
    read::{Catalog, Selection},
};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::{CString, c_char},
    fs,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path},
};

pub const DEFAULT_DIR: &str = "/Library/Application Support/Kee";

unsafe extern "C" {
    fn kee_writable_acl(path: *const c_char) -> i32;
}

/// Require a root-owned regular file and an ancestor chain protected from writes.
pub fn require_protected_file(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute() && !path.components().any(|part| part == Component::ParentDir),
        "Trusted Kee paths must be absolute and avoid parent traversal"
    );
    for item in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let metadata = fs::symlink_metadata(item)
            .with_context(|| format!("Cannot inspect trusted Kee path {}", item.display()))?;
        ensure!(
            metadata.uid() == 0
                && metadata.mode() & 0o022 == 0
                && if item == path {
                    metadata.is_file()
                } else {
                    metadata.is_dir()
                },
            "Trusted Kee path must be root-owned and non-writable by group or others: {}",
            item.display()
        );
        let native = CString::new(item.as_os_str().as_bytes())?;
        // The native helper inspects the ACL at this exact path without following a link.
        ensure!(
            unsafe { kee_writable_acl(native.as_ptr()) } == 0,
            "Trusted Kee path has an unsafe or unreadable access list: {}",
            item.display()
        );
    }
    Ok(())
}

pub(super) struct Policy {
    pub config: Config,
    pub selection: Selection,
    pub profile: mappings::Profile,
}

impl Policy {
    pub fn load(dir: &Path, name: &str) -> Result<Self> {
        ensure!(
            unsafe { libc::geteuid() } != 0,
            "Run Kee as the desktop user"
        );
        require_protected_file(&std::env::current_exe()?)
            .context("Kee executable is outside a trusted installation")?;
        for file in ["config.json", "access.json", "session-profiles.json"] {
            require_protected_file(&dir.join(file))?;
        }
        Self::read(dir, name)
    }

    pub(super) fn read(dir: &Path, name: &str) -> Result<Self> {
        let config = Config::load_from(dir, Scope::Tech)?;
        ensure!(
            config.database.is_absolute()
                && config
                    .key_file
                    .as_ref()
                    .is_none_or(|path| path.is_absolute()),
            "Session policy requires absolute database and key file paths"
        );
        config.validate_vault()?;
        let catalog = Catalog::load(&dir.join("access.json"))?;
        ensure!(
            catalog.database.canonicalize()? == config.database.canonicalize()?,
            "Session catalog belongs to a different database"
        );
        let profile = mappings::profiles_from(dir)?
            .remove(name)
            .context("Unknown Kee session profile")?;
        let selection = profile.selection(&catalog)?;
        ensure!(
            selection
                .iter()
                .all(|(alias, binding)| crate::audit::valid_label(alias)
                    && binding.entry_uuid.is_some()),
            "Session policy requires valid aliases bound by entry UUID"
        );
        Ok(Self {
            config,
            selection,
            profile,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_paths_require_system_ownership_and_reject_links() {
        require_protected_file(Path::new("/usr/bin/true")).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let policy = scratch.path().join("config.json");
        fs::write(&policy, "{}").unwrap();
        assert!(require_protected_file(&policy).is_err());
        std::os::unix::fs::symlink("/usr/bin/true", scratch.path().join("link")).unwrap();
        assert!(require_protected_file(&scratch.path().join("link")).is_err());
    }

    #[test]
    fn rejects_acl_write_grants_even_when_the_mode_does_not_grant_them() {
        let scratch = tempfile::tempdir().unwrap();
        let file = scratch.path().join("policy.json");
        fs::write(&file, "{}").unwrap();
        let native = CString::new(file.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { kee_writable_acl(native.as_ptr()) }, 0);
        assert!(
            std::process::Command::new("/bin/chmod")
                .args(["+a", "everyone allow write"])
                .arg(&file)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(unsafe { kee_writable_acl(native.as_ptr()) }, 1);
    }
}
