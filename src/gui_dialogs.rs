use crate::{
    config::Config,
    gui_add,
    read::{self, BindSource, Selection, Values, VaultOverview},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{
    ffi::{CStr, CString, OsStr, c_char, c_int, c_void},
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

type KeeUnlockCallback =
    extern "C" fn(password_utf8: *const c_char, ctx: *mut c_void) -> *mut c_char;
type KeeMatchUnlockCallback = extern "C" fn(
    password_utf8: *const c_char,
    ctx: *mut c_void,
    out_entries_json: *mut *mut c_char,
) -> *mut c_char;
type KeeMatchBindCallback = extern "C" fn(
    bind_json_utf8: *const c_char,
    ctx: *mut c_void,
    out_message: *mut *mut c_char,
) -> *mut c_char;
type KeeDialogFreeCallback = extern "C" fn(ptr: *mut c_char);

unsafe extern "C" {
    fn kee_gui_unlock_run(
        meta_json_utf8: *const c_char,
        unlock_cb: KeeUnlockCallback,
        free_cb: KeeDialogFreeCallback,
        ctx: *mut c_void,
    ) -> c_int;

    fn kee_gui_match_run(
        meta_json_utf8: *const c_char,
        unlock_cb: KeeMatchUnlockCallback,
        bind_cb: KeeMatchBindCallback,
        free_cb: KeeDialogFreeCallback,
        ctx: *mut c_void,
    ) -> c_int;
}

/// Returns true when native macOS AppKit dialogs are available and not disabled by test/TUI env flags.
pub fn enabled() -> bool {
    std::env::var_os("KEE_FORCE_TERMINAL_WINDOW").as_deref() != Some(OsStr::new("1"))
        && std::env::var_os("KEE_ADD_TUI").as_deref() != Some(OsStr::new("1"))
        && gui_add::available()
}

fn c_err(err: &anyhow::Error, fallback: &str) -> *mut c_char {
    let clean = crate::ui::one_line(&format!("{err:#}"));
    CString::new(clean)
        .unwrap_or_else(|_| CString::new(fallback).expect("static fallback"))
        .into_raw()
}

extern "C" fn free_trampoline(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

fn vault_label(path: &Path) -> String {
    path.file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

// ============================================================================
// 1. Native Unlock Dialog (`kee read --terminal`, `kee http --terminal`,
//    `kee transfer --terminal`, `kee broker unlock`)
// ============================================================================

type VerifyFn<'a> = Box<dyn FnMut(&str) -> Result<()> + 'a>;

struct GenericUnlockState<'a> {
    verify: VerifyFn<'a>,
}

extern "C" fn generic_unlock_trampoline(
    password_utf8: *const c_char,
    ctx: *mut c_void,
) -> *mut c_char {
    let state = unsafe { &mut *(ctx as *mut GenericUnlockState<'_>) };
    let res = (|| -> Result<()> {
        ensure!(!password_utf8.is_null(), "Missing password");
        let pw = Zeroizing::new(
            unsafe { CStr::from_ptr(password_utf8) }
                .to_str()
                .context("Password must be valid UTF-8")?
                .to_owned(),
        );
        (state.verify)(&pw)
    })();
    match res {
        Ok(()) => std::ptr::null_mut(),
        Err(err) => c_err(&err, "Unlock failed"),
    }
}

fn run_unlock_dialog(
    title: &str,
    vault_file: &str,
    action: &str,
    items: &[String],
    verify: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    read::disable_core_dumps()?;
    let meta = serde_json::json!({
        "title": title,
        "vault": vault_file,
        "action": action,
        "items": items,
    });
    let meta_c = CString::new(serde_json::to_string(&meta)?)?;
    let mut state = GenericUnlockState {
        verify: Box::new(verify),
    };
    let rc = unsafe {
        kee_gui_unlock_run(
            meta_c.as_ptr(),
            generic_unlock_trampoline,
            free_trampoline,
            (&mut state as *mut GenericUnlockState<'_>).cast(),
        )
    };
    match rc {
        0 => Ok(()),
        1 => bail!("[cancelled] Unlock cancelled by operator"),
        _ => bail!("macOS graphical session is unavailable"),
    }
}

/// Show the native macOS floating Unlock Vault dialog for `kee read --terminal`,
/// `kee http --terminal`, or `kee transfer --terminal`.
pub(crate) fn unlock_values(
    config: &Config,
    selection: &Selection,
    identify: bool,
    consumer: Option<&str>,
) -> Result<Values> {
    let title = if identify {
        "Identify Entry UUID"
    } else {
        "Unlock Vault"
    };
    let vault = vault_label(&config.database);
    let action = consumer.unwrap_or("Credential delivery");
    let items: Vec<String> = selection
        .iter()
        .map(|(alias, binding)| {
            if let Some(att) = &binding.attachment {
                format!("{alias}  (File: {att} → stdin)")
            } else if let Some(env) = &binding.env {
                format!("{alias}  ({} → {env})", binding.field)
            } else {
                alias.clone()
            }
        })
        .collect();

    let mut result: Option<Values> = None;
    run_unlock_dialog(title, &vault, action, &items, |pw| {
        let vals = read::selected_values(config, selection, identify, pw)?;
        result = Some(vals);
        Ok(())
    })?;
    result.context("Unlock completed without secret payload")
}

/// Show the native macOS floating Unlock Vault dialog for `kee broker unlock`.
pub fn unlock_broker<F>(vault_file: &str, target_label: &str, mut approve_fn: F) -> Result<String>
where
    F: FnMut(&str) -> Result<String>,
{
    let action = format!("Load lease {target_label} into locked RAM (mlock)");
    let items = vec![format!("Target: {target_label}")];
    let mut unlocked: Option<String> = None;
    run_unlock_dialog("Unlock Broker Lease", vault_file, &action, &items, |pw| {
        let receipt = approve_fn(pw)?;
        unlocked = Some(receipt);
        Ok(())
    })?;
    unlocked.context("Unlock completed without broker confirmation")
}

// ============================================================================
// 2. Native Credential Mapping Window (`kee match`)
// ============================================================================

#[derive(Default)]
pub struct MatchGuiOpts {
    pub alias: Option<String>,
    pub env: Option<String>,
    pub field: Option<String>,
    pub query: Option<String>,
    pub replace: bool,
}

#[derive(Deserialize)]
struct BindGuiPayload {
    uuid: String,
    alias: String,
    kind: String,
    source_name: String,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    replace: bool,
}

struct MatchCallbackState {
    config: Config,
    catalog_path: PathBuf,
    overview: Option<VaultOverview>,
    bound: Vec<(String, Uuid)>,
}

fn apply_bind_payload(
    overview: &VaultOverview,
    catalog_path: &Path,
    config: &Config,
    json_bytes: &[u8],
) -> Result<(String, Uuid)> {
    let payload: BindGuiPayload =
        serde_json::from_slice(json_bytes).context("Invalid bind request payload")?;
    let entry_uuid = Uuid::parse_str(payload.uuid.trim()).context("Invalid entry UUID")?;
    let alias = payload.alias.trim().to_owned();
    ensure!(!alias.is_empty(), "Alias name is required");
    let source = match payload.kind.as_str() {
        "field" => {
            let env = payload
                .env
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .context("ENV variable name is required for text fields")?;
            BindSource::new(Some(payload.source_name), Some(env), None)?
        }
        "attachment" => BindSource::new(None, None, Some(payload.source_name))?,
        other => bail!("Unsupported source kind '{other}'"),
    };
    let desc = payload
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    read::Catalog::check_alias_opts(catalog_path, config, &alias, payload.replace)?;
    let id = read::bind_from_overview(
        overview,
        catalog_path,
        config,
        &alias,
        entry_uuid,
        &source,
        desc,
        payload.replace,
    )?;
    Ok((alias, id))
}

extern "C" fn match_unlock_trampoline(
    password_utf8: *const c_char,
    ctx: *mut c_void,
    out_entries_json: *mut *mut c_char,
) -> *mut c_char {
    let state = unsafe { &mut *(ctx as *mut MatchCallbackState) };
    let res = (|| -> Result<CString> {
        ensure!(!password_utf8.is_null(), "Missing password");
        let pw = Zeroizing::new(
            unsafe { CStr::from_ptr(password_utf8) }
                .to_str()
                .context("Password must be valid UTF-8")?
                .to_owned(),
        );
        let overview = read::vault_overview(&state.config, &pw)?;
        let entries_json = serde_json::to_string(&overview.entries)?;
        state.overview = Some(overview);
        Ok(CString::new(entries_json)?)
    })();
    match res {
        Ok(json_c) => {
            if !out_entries_json.is_null() {
                unsafe {
                    *out_entries_json = json_c.into_raw();
                }
            }
            std::ptr::null_mut()
        }
        Err(err) => c_err(&err, "Unlock failed"),
    }
}

extern "C" fn match_bind_trampoline(
    bind_json_utf8: *const c_char,
    ctx: *mut c_void,
    out_message: *mut *mut c_char,
) -> *mut c_char {
    let state = unsafe { &mut *(ctx as *mut MatchCallbackState) };
    let res = (|| -> Result<CString> {
        ensure!(!bind_json_utf8.is_null(), "Missing bind payload");
        let overview = state
            .overview
            .as_ref()
            .context("Unlock the vault before binding")?;
        let bytes = unsafe { CStr::from_ptr(bind_json_utf8) }.to_bytes();
        let (alias, id) = apply_bind_payload(overview, &state.catalog_path, &state.config, bytes)?;
        state.bound.push((alias.clone(), id));
        Ok(CString::new(format!("Bound {alias} → {id}"))?)
    })();
    match res {
        Ok(msg_c) => {
            if !out_message.is_null() {
                unsafe {
                    *out_message = msg_c.into_raw();
                }
            }
            std::ptr::null_mut()
        }
        Err(err) => c_err(&err, "Bind failed"),
    }
}

/// Open the native macOS AppKit `Map Credentials` window.
/// Returns all `(alias, entry_uuid)` bindings created during the session (empty if cancelled).
pub fn run_match(
    config: Config,
    catalog_path: PathBuf,
    opts: MatchGuiOpts,
) -> Result<Vec<(String, Uuid)>> {
    read::disable_core_dumps()?;
    config.validate()?;
    let meta = serde_json::json!({
        "vault": vault_label(&config.database),
        "alias": opts.alias.unwrap_or_default(),
        "env": opts.env.unwrap_or_default(),
        "field": opts.field.unwrap_or_default(),
        "query": opts.query.unwrap_or_default(),
        "replace": opts.replace,
    });
    let meta_c = CString::new(serde_json::to_string(&meta)?)?;
    let mut state = MatchCallbackState {
        config,
        catalog_path,
        overview: None,
        bound: Vec::new(),
    };
    let rc = unsafe {
        kee_gui_match_run(
            meta_c.as_ptr(),
            match_unlock_trampoline,
            match_bind_trampoline,
            free_trampoline,
            (&mut state as *mut MatchCallbackState).cast(),
        )
    };
    match rc {
        0 | 1 => Ok(state.bound),
        _ => bail!("macOS graphical session is unavailable; retry with --tui"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_bind_payload_binds_field_and_attachment_to_access_catalog() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("TECH.kdbx");
        let catalog_path = dir.path().join("access.json");
        let master = "dialog-match-master-pass-77";

        let entry_uuid = {
            let mut kdb = keepass::Database::new();
            kdb.config.kdf_config = keepass::config::KdfConfig::Aes { rounds: 10000 };
            kdb.meta.database_name = Some("Tech".into());
            kdb.meta.database_name_changed = Some(keepass::db::Times::epoch());
            kdb.root_mut().name = "Tech".into();
            kdb.root_mut().times.expiry = Some(keepass::db::Times::epoch());
            let id = {
                let mut root = kdb.root_mut();
                let mut entry = root.add_entry();
                entry.times.expiry = Some(keepass::db::Times::epoch());
                entry.set_unprotected("Title", "Cloudflare Agent");
                entry.set_protected("API Key", "cf_super_secret_value_12345");
                entry.add_attachment(
                    "cert.pem",
                    keepass::db::Value::Unprotected(b"---BEGIN KEY---\nsecret\n".to_vec()),
                );
                entry.id().uuid()
            };
            let mut file = std::fs::File::create(&db).unwrap();
            kdb.save(&mut file, keepass::DatabaseKey::new().with_password(master))
                .unwrap();
            id
        };

        let cfg = Config {
            database: db,
            key_file: None,
            cli: crate::config::DEFAULT_CLI.into(),
        };
        let overview = read::vault_overview(&cfg, master).unwrap();

        // 1. Bind custom text field
        let field_req = serde_json::json!({
            "uuid": entry_uuid.to_string(),
            "alias": "cloudflare-agent-smith",
            "kind": "field",
            "source_name": "API Key",
            "env": "CLOUDFLARE_API_TOKEN",
            "description": "Cloudflare token",
            "replace": false,
        });
        let (alias1, id1) = apply_bind_payload(
            &overview,
            &catalog_path,
            &cfg,
            field_req.to_string().as_bytes(),
        )
        .unwrap();
        assert_eq!(alias1, "cloudflare-agent-smith");
        assert_eq!(id1, entry_uuid);

        // 2. Duplicate bind without replace fails
        assert!(
            apply_bind_payload(
                &overview,
                &catalog_path,
                &cfg,
                field_req.to_string().as_bytes(),
            )
            .is_err()
        );

        // 3. Bind attachment in the same unlock session
        let att_req = serde_json::json!({
            "uuid": entry_uuid.to_string(),
            "alias": "cloudflare-cert",
            "kind": "attachment",
            "source_name": "cert.pem",
            "description": "Client cert",
            "replace": false,
        });
        let (alias2, id2) = apply_bind_payload(
            &overview,
            &catalog_path,
            &cfg,
            att_req.to_string().as_bytes(),
        )
        .unwrap();
        assert_eq!(alias2, "cloudflare-cert");
        assert_eq!(id2, entry_uuid);

        // Verify catalog on disk has zero secret values and both aliases
        let raw = std::fs::read_to_string(&catalog_path).unwrap();
        assert!(!raw.contains("cf_super_secret_value_12345"));
        assert!(!raw.contains("BEGIN KEY"));
        let loaded = read::Catalog::load(&catalog_path).unwrap();
        assert_eq!(loaded.secrets["cloudflare-agent-smith"].field, "API Key");
        assert_eq!(
            loaded.secrets["cloudflare-agent-smith"].env.as_deref(),
            Some("CLOUDFLARE_API_TOKEN")
        );
        assert_eq!(
            loaded.secrets["cloudflare-cert"].attachment.as_deref(),
            Some("cert.pem")
        );
    }
}
