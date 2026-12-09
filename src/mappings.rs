use crate::{
    audit::valid_label,
    config::{self, Scope},
    read::{Catalog, Selection, validate_selection},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub aliases: Vec<String>,
}

impl Profile {
    pub fn selection(&self, catalog: &Catalog) -> Result<Selection> {
        let selection = self
            .aliases
            .iter()
            .map(|alias| {
                let binding = catalog
                    .secrets
                    .get(alias)
                    .with_context(|| format!("Unknown profile alias {alias}"))?;
                Ok((alias.clone(), binding.clone()))
            })
            .collect::<Result<Selection>>()?;
        validate_selection(&selection, false)?;
        Ok(selection)
    }

    /// Selection validator for multi-channel `kee run` profiles, which may combine
    /// up to 8 env aliases with one or more attachment aliases delivered over FDs.
    pub fn run_selection(&self, catalog: &Catalog) -> Result<Selection> {
        ensure!(
            !self.aliases.is_empty() && self.aliases.len() <= 12,
            "Select one to twelve aliases for a service profile"
        );
        let mut seen = std::collections::BTreeSet::new();
        let mut envs = std::collections::BTreeSet::new();
        let mut selection = Vec::with_capacity(self.aliases.len());
        for alias in &self.aliases {
            ensure!(seen.insert(alias), "Profile alias appears more than once");
            let binding = catalog
                .secrets
                .get(alias)
                .with_context(|| format!("Unknown profile alias {alias}"))?;
            if let Some(env) = &binding.env {
                ensure!(
                    envs.insert(env),
                    "Profile aliases must use distinct environment variables"
                );
            }
            selection.push((alias.clone(), binding.clone()));
        }
        Ok(selection)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profiles {
    version: u32,
    profiles: BTreeMap<String, Profile>,
}

fn validate_profile(name: &str, profile: &Profile) -> Result<()> {
    ensure!(valid_label(name), "Invalid session profile name");
    ensure!(
        profile.cdhash.is_some()
            || (profile.binary_path.is_some() && profile.binary_sha256.is_some()),
        "Profile {name} must pin a cdhash or binary_path + binary_sha256"
    );
    if let Some(cdhash) = &profile.cdhash {
        ensure!(
            cdhash.len() == 40 && cdhash.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "Session profile CDHash must contain 40 hexadecimal digits"
        );
    }
    if let Some(sha) = &profile.binary_sha256 {
        ensure!(
            sha.len() == 64 && sha.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "Session profile binary_sha256 must contain 64 hexadecimal digits"
        );
    }
    if let Some(path) = &profile.binary_path {
        ensure!(
            path.is_absolute(),
            "Session profile binary_path must be absolute"
        );
    }
    ensure!(
        !profile.aliases.is_empty(),
        "Profile {name} must list at least one alias"
    );
    Ok(())
}

pub fn profiles_from(dir: &Path) -> Result<BTreeMap<String, Profile>> {
    let path = dir.join("session-profiles.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).context("Cannot read Kee session profiles"),
    };
    let document: Profiles =
        serde_json::from_slice(&bytes).context("Invalid Kee session profiles")?;
    ensure!(document.version == 1, "Unsupported session profile version");
    for (name, profile) in &document.profiles {
        validate_profile(name, profile)?;
    }
    Ok(document.profiles)
}

pub fn save_profile(dir: &Path, name: &str, profile: Profile) -> Result<PathBuf> {
    validate_profile(name, &profile)?;
    config::private_dir(dir)?;
    let path = dir.join("session-profiles.json");
    let mut profiles = profiles_from(dir)?;
    profiles.insert(name.to_owned(), profile);
    let document = Profiles {
        version: 1,
        profiles,
    };
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut tmp, &document)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path)?;
    Ok(path)
}

#[derive(Serialize)]
struct Mapping<'a> {
    alias: &'a str,
    destination: &'a str,
    session_profiles: Vec<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entry: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'a str>,
}

pub fn print(
    scope: Scope,
    explicit_catalog: Option<&Path>,
    policy_dir: Option<&Path>,
    filter: Option<&str>,
    details: bool,
    json: bool,
) -> Result<()> {
    let default_catalog = if let Some(dir) = policy_dir {
        ensure!(
            matches!(scope, Scope::Tech),
            "Session policies use the tech scope"
        );
        dir.join("access.json")
    } else {
        scope.catalog_path()?
    };
    let catalog_path = explicit_catalog.unwrap_or(&default_catalog);
    let catalog = Catalog::load(catalog_path)?;
    let profiles = if matches!(scope, Scope::Tech)
        && (catalog_path == default_catalog
            || default_catalog.canonicalize().is_ok_and(|default| {
                catalog_path
                    .canonicalize()
                    .is_ok_and(|path| path == default)
            })) {
        profiles_from(&policy_dir.map_or_else(config::state_dir, |dir| Ok(dir.to_path_buf()))?)?
    } else {
        BTreeMap::new()
    };
    let mut recipients = BTreeMap::<_, Vec<_>>::new();
    for (name, profile) in &profiles {
        profile.run_selection(&catalog)?;
        for alias in &profile.aliases {
            recipients
                .entry(alias.as_str())
                .or_default()
                .push(name.as_str());
        }
    }
    let filter = filter.map(str::to_lowercase);
    let mappings = catalog
        .secrets
        .iter()
        .filter_map(|(alias, binding)| {
            let destination = binding.env.as_deref().unwrap_or("stdin");
            let session_profiles = recipients.remove(alias.as_str()).unwrap_or_default();
            let matched = filter.as_ref().is_none_or(|filter| {
                [alias.as_str(), destination]
                    .into_iter()
                    .chain(session_profiles.iter().copied())
                    .any(|value| value.to_lowercase().contains(filter))
            });
            matched.then(|| Mapping {
                alias,
                destination,
                session_profiles,
                entry: details.then_some(binding.locator()),
                source: details.then_some(binding.attachment.as_deref().unwrap_or(&binding.field)),
            })
        })
        .collect::<Vec<_>>();
    if json {
        println!("{}", serde_json::to_string_pretty(&mappings)?);
    } else {
        for item in mappings {
            print!("{} → {}", item.alias, item.destination);
            if !item.session_profiles.is_empty() {
                print!(" · Session profiles {}", item.session_profiles.join(", "));
            }
            println!();
            if let (Some(entry), Some(source)) = (item.entry, item.source) {
                println!("  {entry} · {source}");
            }
        }
    }
    Ok(())
}
