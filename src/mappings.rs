use crate::{
    audit::valid_label,
    config::{self, Scope},
    read::{Catalog, Selection, validate_selection},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Profile {
    pub cdhash: String,
    pub aliases: Vec<String>,
}

impl Profile {
    pub(crate) fn selection(&self, catalog: &Catalog) -> Result<Selection> {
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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profiles {
    version: u32,
    profiles: BTreeMap<String, Profile>,
}

pub(crate) fn profiles_from(dir: &Path) -> Result<BTreeMap<String, Profile>> {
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
        ensure!(valid_label(name), "Invalid session profile name");
        ensure!(
            profile.cdhash.len() == 40
                && profile.cdhash.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "Session profile CDHash must contain 40 hexadecimal digits"
        );
    }
    Ok(document.profiles)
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
        profile.selection(&catalog)?;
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
