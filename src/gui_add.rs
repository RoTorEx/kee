use crate::{
    config::{self, Config, NamedVault, Scope},
    input, read,
    vault::{self, Draft, Saved},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString, c_char, c_int, c_void},
    path::PathBuf,
    time::Instant,
};
use zeroize::Zeroizing;

type KeeSaveCallback =
    extern "C" fn(vault_index: usize, json_utf8: *const c_char, ctx: *mut c_void) -> *mut c_char;
type KeeFreeCallback = extern "C" fn(ptr: *mut c_char);

unsafe extern "C" {
    fn kee_gui_available() -> c_int;
    fn kee_gui_add_run(
        vaults_json_utf8: *const c_char,
        initial_index: usize,
        allow_tab_switch: c_int,
        save_cb: KeeSaveCallback,
        free_cb: KeeFreeCallback,
        ctx: *mut c_void,
    ) -> c_int;
}

pub fn available() -> bool {
    unsafe { kee_gui_available() == 1 }
}

pub struct GuiAlias {
    pub scope: Scope,
    pub path: PathBuf,
    pub name: String,
    pub source: read::BindSource,
}

#[derive(Deserialize)]
struct GuiPayload {
    title: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    attachments: Vec<String>,
    #[serde(default)]
    attributes: BTreeMap<String, String>,
    master_password: String,
}

pub struct GuiSaveReceipt {
    pub vault_name: String,
    pub saved: Saved,
    pub elapsed_secs: f64,
    pub bound_alias: Option<String>,
    pub retained_originals: usize,
}

struct CallbackState {
    vaults: Vec<NamedVault>,
    trash_originals: bool,
    alias: Option<GuiAlias>,
    receipt: Option<GuiSaveReceipt>,
}

fn save_payload(
    vault: &NamedVault,
    json_bytes: &[u8],
    trash_originals: bool,
    alias: Option<&GuiAlias>,
) -> Result<GuiSaveReceipt> {
    save_payload_in(
        vault,
        json_bytes,
        trash_originals,
        alias,
        &config::state_dir()?.join("backups"),
    )
}

fn save_payload_in(
    vault: &NamedVault,
    json_bytes: &[u8],
    trash_originals: bool,
    alias: Option<&GuiAlias>,
    backup_dir: &std::path::Path,
) -> Result<GuiSaveReceipt> {
    let payload: GuiPayload =
        serde_json::from_slice(json_bytes).context("Invalid entry payload")?;
    let title = payload.title.trim().to_owned();
    ensure!(!title.is_empty(), "Name is required");
    ensure!(
        !title.chars().any(char::is_control),
        "Name must be a single line"
    );
    let master_pw = Zeroizing::new(payload.master_password);
    ensure!(!master_pw.is_empty(), "Vault master password is required");

    let mut draft = Draft {
        title,
        username: payload.username,
        url: payload.url,
        password: Zeroizing::new(payload.password),
        notes: Zeroizing::new(payload.notes),
        ..Draft::default()
    };
    for (k, v) in payload.attributes {
        let k = k.trim().to_owned();
        ensure!(
            vault::is_attribute_name(&k),
            "Invalid custom field name '{k}' (avoid standard KeePass field names)"
        );
        draft.attributes.insert(k, Zeroizing::new(v));
    }
    if !payload.attachments.is_empty() {
        let joined = shlex::try_join(payload.attachments.iter().map(String::as_str))
            .context("Invalid attachment file path")?;
        input::add_attachments(&mut draft.attachments, &joined)?;
    }

    let binding = alias
        .map(|a| {
            read::Catalog::check_alias(&a.path, &vault.config, &a.name)?;
            a.source.draft_binding(&a.name, &draft)
        })
        .transpose()?;

    vault.config.validate()?;
    #[cfg(not(test))]
    ensure!(
        !vault::gui_running()?,
        "KeePassXC / KeePassium is open — save and quit it first, then click Save again"
    );

    let started = Instant::now();
    #[cfg(not(test))]
    let saved = vault::save(&vault.config, &draft, &master_pw, backup_dir)?;
    #[cfg(test)]
    let saved = vault::save_fixture(&vault.config, &draft, &master_pw, backup_dir)?;
    drop(master_pw);

    let mut bound_alias = None;
    if let (Some(alias_cfg), Some(binding)) = (alias, binding) {
        read::Catalog::bind_saved(
            &alias_cfg.path,
            &vault.config,
            &alias_cfg.name,
            binding,
            &saved,
        )?;
        bound_alias = Some(alias_cfg.name.clone());
    }

    let retained_originals = if trash_originals {
        vault::trash_sources(&draft).len()
    } else {
        0
    };

    Ok(GuiSaveReceipt {
        vault_name: vault.name.clone(),
        saved,
        elapsed_secs: started.elapsed().as_secs_f64(),
        bound_alias,
        retained_originals,
    })
}

extern "C" fn save_trampoline(
    vault_index: usize,
    json_utf8: *const c_char,
    ctx: *mut c_void,
) -> *mut c_char {
    let state = unsafe { &mut *(ctx as *mut CallbackState) };
    let res = (|| -> Result<()> {
        let vault = state
            .vaults
            .get(vault_index)
            .context("Selected vault index out of range")?;
        ensure!(!json_utf8.is_null(), "Missing payload");
        let bytes = Zeroizing::new(unsafe { CStr::from_ptr(json_utf8) }.to_bytes().to_vec());
        let receipt = save_payload(vault, &bytes, state.trash_originals, state.alias.as_ref())?;
        state.receipt = Some(receipt);
        Ok(())
    })();
    match res {
        Ok(()) => std::ptr::null_mut(),
        Err(err) => {
            let clean = crate::ui::one_line(&format!("{err:#}"));
            CString::new(clean)
                .unwrap_or_else(|_| CString::new("Save failed").expect("static"))
                .into_raw()
        }
    }
}

extern "C" fn free_trampoline(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

/// Open the native macOS AppKit `New Entry` window with vault tabs.
pub fn run(
    vaults: Vec<NamedVault>,
    initial_index: usize,
    allow_tab_switch: bool,
    trash_originals: bool,
    alias: Option<GuiAlias>,
) -> Result<Option<GuiSaveReceipt>> {
    read::disable_core_dumps()?;
    ensure!(!vaults.is_empty(), "No vaults configured");
    let meta: Vec<serde_json::Value> = vaults
        .iter()
        .map(|v| {
            let file = v
                .config
                .database
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_else(|| v.config.database.display().to_string());
            serde_json::json!({
                "name": v.name,
                "file": file,
                "path": v.config.database.display().to_string(),
            })
        })
        .collect();
    let vaults_json = CString::new(serde_json::to_string(&meta)?)?;

    let mut state = CallbackState {
        vaults,
        trash_originals,
        alias,
        receipt: None,
    };
    let rc = unsafe {
        kee_gui_add_run(
            vaults_json.as_ptr(),
            initial_index,
            i32::from(allow_tab_switch),
            save_trampoline,
            free_trampoline,
            (&mut state as *mut CallbackState).cast(),
        )
    };
    match rc {
        0 => Ok(state.receipt),
        1 => Ok(None),
        _ => bail!("macOS graphical session is unavailable; retry with --tui"),
    }
}

/// Build a single-vault list when the user explicitly passed `--database`.
pub fn single_vault(config: Config) -> NamedVault {
    let name = config
        .database
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".into());
    NamedVault { name, config }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_payload_writes_standard_notes_and_attrs_to_real_kdbx4() {
        let kpcli = config::DEFAULT_CLI;
        if !std::path::Path::new(kpcli).is_file() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("LIFE.kdbx");
        let master = "gui-test-master-pass-99";
        {
            let mut kdb = keepass::Database::new();
            kdb.config.kdf_config = keepass::config::KdfConfig::Aes { rounds: 10000 };
            kdb.meta.database_name = Some("Life".into());
            kdb.meta.database_name_changed = Some(keepass::db::Times::epoch());
            kdb.root_mut().name = "Life".into();
            kdb.root_mut().times.expiry = Some(keepass::db::Times::epoch());
            {
                let mut root = kdb.root_mut();
                let mut seed = root.add_entry();
                seed.times.expiry = Some(keepass::db::Times::epoch());
                seed.set_unprotected("Title", "Seed");
            }
            let mut file = std::fs::File::create(&db).unwrap();
            kdb.save(&mut file, keepass::DatabaseKey::new().with_password(master))
                .unwrap();
            use std::io::Write;
            let mut norm = std::process::Command::new(kpcli)
                .args(["edit", "--quiet", "--notes", "normalized"])
                .arg(&db)
                .arg("Seed")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            norm.stdin
                .take()
                .unwrap()
                .write_all(format!("{master}\n").as_bytes())
                .unwrap();
            assert!(norm.wait().unwrap().success());
        }

        let cfg = Config {
            database: db.clone(),
            key_file: None,
            cli: kpcli.into(),
        };
        let nv = NamedVault {
            name: "life".into(),
            config: cfg.clone(),
        };
        let payload = serde_json::json!({
            "title": "Spotify Family",
            "username": "alex@example.com",
            "url": "https://spotify.com",
            "password": "super-secret-entry-pw",
            "notes": "Line 1\nLine 2 note",
            "attachments": [],
            "attributes": { "PIN": "4321" },
            "master_password": master,
        });
        let receipt = save_payload_in(
            &nv,
            payload.to_string().as_bytes(),
            false,
            None,
            &dir.path().join("backups"),
        )
        .unwrap();
        assert_eq!(receipt.vault_name, "life");
        assert!(receipt.saved.backup.is_file());

        // Verify saved entry exists with Notes and PIN inside _inbox
        let ov = read::vault_overview(&cfg, master).unwrap();
        let entry = ov
            .entries
            .iter()
            .find(|e| e.uuid == receipt.saved.entry_id)
            .expect("saved entry in vault");
        assert_eq!(entry.title, "Spotify Family");
        assert!(entry.fields.iter().any(|f| f == "Notes"));
        assert!(entry.fields.iter().any(|f| f == "PIN"));
    }
}
