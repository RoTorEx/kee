use crate::{
    config::{Config, private_dir},
    input::SourceFile,
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use fs2::FileExt;
use keepass::{
    Database, DatabaseKey,
    db::{EntryId, GroupId, Times, Value},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use uuid::Uuid;
use xmltree::{Element, XMLNode};
use zeroize::Zeroizing;

#[derive(Default)]
pub struct Draft {
    pub title: String,
    pub username: String,
    pub url: String,
    pub password: Zeroizing<String>,
    pub notes: Zeroizing<String>,
    pub attributes: BTreeMap<String, Zeroizing<String>>,
    pub attachments: Vec<SourceFile>,
}

impl Draft {
    pub fn fields(&self) -> impl Iterator<Item = (&str, &str, bool)> {
        [
            ("Title", self.title.as_str(), false),
            ("UserName", self.username.as_str(), false),
            ("URL", self.url.as_str(), false),
            ("Password", self.password.as_str(), true),
            ("Notes", self.notes.as_str(), false),
        ]
        .into_iter()
        .filter(|(name, value, _)| !value.is_empty() || matches!(*name, "Title" | "UserName"))
        .chain(
            self.attributes
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str(), true)),
        )
    }
}

pub fn is_attribute_name(name: &str) -> bool {
    !name.is_empty()
        && name == name.trim()
        && !name.chars().any(char::is_control)
        && !["Title", "UserName", "URL", "Password", "Notes"]
            .iter()
            .any(|field| field.eq_ignore_ascii_case(name))
}

pub struct Saved {
    pub entry_id: Uuid,
    pub backup: PathBuf,
    pub(crate) installed_digest: sha2::digest::Output<Sha256>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuiStatus {
    Running,
    Closed,
    Unknown,
}

pub fn gui_status() -> GuiStatus {
    for name in ["KeePassXC", "KeePassium", "KeePassium Pro"] {
        let Ok(status) = Command::new("/usr/bin/pgrep")
            .args(["-x", name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        else {
            return GuiStatus::Unknown;
        };
        match status.code() {
            Some(0) => return GuiStatus::Running,
            Some(1) => (),
            _ => return GuiStatus::Unknown,
        }
    }
    GuiStatus::Closed
}

pub fn gui_running() -> Result<bool> {
    match gui_status() {
        GuiStatus::Running => Ok(true),
        GuiStatus::Closed => Ok(false),
        GuiStatus::Unknown => bail!("Cannot check whether KeePass is open"),
    }
}

pub(crate) fn native(
    config: &Config,
    verb: &str,
    args: &[&std::ffi::OsStr],
    password: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut cmd = Command::new(&config.cli);
    cmd.arg(verb).arg("--quiet");
    if let Some(key) = &config.key_file {
        cmd.arg("--key-file").arg(key);
    }
    let mut child = cmd
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Cannot start KeePassXC CLI")?;
    let written = (|| -> std::io::Result<()> {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(password.as_bytes())?;
        stdin.write_all(b"\n")
    })();
    let output = child.wait_with_output()?;
    // Native errors can contain database content: never forward stdout or stderr.
    let stdout = Zeroizing::new(output.stdout);
    let _stderr = Zeroizing::new(output.stderr);
    ensure!(
        output.status.success() && written.is_ok(),
        "KeePassXC {verb} failed; check the password, key file, and database access"
    );
    Ok(stdout)
}

pub struct Snapshot {
    pub tree: Element,
    pub database: Database,
}

pub fn export(config: &Config, password: &str) -> Result<Snapshot> {
    let bytes = native(
        config,
        "export",
        &[
            "--format".as_ref(),
            "xml".as_ref(),
            config.database.as_os_str(),
        ],
        password,
    )?;
    let tree = Element::parse(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("KeePassXC returned invalid XML"))?;
    let mut key = DatabaseKey::new().with_password(password);
    if let Some(path) = &config.key_file {
        key = key
            .with_keyfile(&mut File::open(path)?)
            .map_err(|_| anyhow::anyhow!("Cannot read key file"))?;
    }
    // XML export omits KDBX4 binary data. Read attachment bytes independently,
    // without ever using this parsed representation to rewrite the source.
    let database = Database::open(&mut File::open(&config.database)?, key)
        .map_err(|_| anyhow::anyhow!("Cannot verify encrypted attachment data"))?;
    Ok(Snapshot { tree, database })
}

fn elements(node: &Element) -> impl Iterator<Item = &Element> {
    node.children.iter().filter_map(XMLNode::as_element)
}

fn value(node: &Element, name: &str) -> String {
    node.get_child(name)
        .and_then(Element::get_text)
        .unwrap_or_default()
        .to_string()
}

fn root(tree: &Element) -> Result<&Element> {
    tree.get_child("Root")
        .and_then(|r| r.get_child("Group"))
        .context("Database root group is missing")
}

fn uuid(node: &Element) -> Result<Uuid> {
    let bytes = STANDARD
        .decode(value(node, "UUID"))
        .context("Invalid object identifier")?;
    Uuid::from_slice(&bytes).context("Invalid object identifier")
}

fn inbox(tree: &Element) -> Result<Option<&Element>> {
    let matches: Vec<_> = elements(root(tree)?)
        .filter(|e| e.name == "Group" && value(e, "Name") == "_inbox")
        .collect();
    ensure!(
        matches.len() <= 1,
        "Multiple top-level _inbox groups; resolve them in KeePass first"
    );
    Ok(matches.first().copied())
}

fn delta(snapshot: &Snapshot, draft: &Draft, path: &Path, password: &str) -> Result<Uuid> {
    let tree = &snapshot.tree;
    let group = inbox(tree)?;
    let mut db = Database::new_with_root_id(GroupId::from_uuid(uuid(root(tree)?)?));
    db.meta.custom_data = snapshot.database.meta.custom_data.clone();
    db.root_mut().name = value(root(tree)?, "Name");
    let mut old = Times::new();
    old.creation = Some(Times::epoch());
    old.last_modification = Some(Times::epoch());
    old.last_access = Some(Times::epoch());
    old.location_changed = Some(Times::epoch());
    old.expiry = Some(Times::epoch());
    db.root_mut().times = old.clone();
    let id = group.map(uuid).transpose()?.unwrap_or_else(Uuid::new_v4);
    let entry_id = Uuid::new_v4();
    {
        let mut root = db.root_mut();
        let mut inbox = root.add_group_with_id(GroupId::from_uuid(id))?;
        inbox.name = "_inbox".into();
        if group.is_some() {
            inbox.times = old;
        }
        let mut entry = inbox.add_entry_with_id(EntryId::from_uuid(entry_id))?;
        for (name, value, protected) in draft.fields() {
            let value = if protected {
                Value::protected(value.to_owned())
            } else {
                Value::unprotected(value.to_owned())
            };
            entry.fields.insert(name.into(), value);
        }
        for file in &draft.attachments {
            entry.add_attachment(file.name.clone(), Value::protected(file.bytes.to_vec()));
        }
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    // Rust only writes this new, controlled delta. It never rewrites the user's database.
    db.save(&mut file, DatabaseKey::new().with_password(password))
        .map_err(|_| anyhow::anyhow!("Cannot encrypt the new entry"))?;
    file.sync_all()?;
    Ok(entry_id)
}

#[derive(PartialEq, Eq)]
struct Canonical {
    name: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<Canonical>,
}

fn difference(a: &Canonical, b: &Canonical) -> String {
    if a.name != b.name || a.attrs != b.attrs || a.text != b.text {
        return a.name.clone();
    }
    for (a, b) in a.children.iter().zip(&b.children) {
        if a != b {
            return format!("{}/{}", a.name, difference(a, b));
        }
    }
    format!("{} child count", a.name)
}

fn canonical(node: &Element) -> Result<Canonical> {
    let mut attrs: BTreeMap<_, _> = node.attributes.clone().into_iter().collect();
    let mut text = node.get_text().unwrap_or_default().to_string();
    if attrs.remove("Ref").is_some() {
        text.clear();
    }
    // KeePassXC explicitly classifies these two CustomData keys as generated
    // bookkeeping (CustomData::isAutoGenerated), not user or pairing data.
    let mut children = elements(node)
        .filter(|e| {
            node.name != "CustomData"
                || !["_LAST_MODIFIED", "KPXC_RANDOM_SLUG"].contains(&value(e, "Key").as_str())
        })
        .map(canonical)
        .collect::<Result<Vec<_>>>()?;
    children.retain(|e| e.name != "CustomData" || !e.children.is_empty());
    if ["Entry", "CustomData", "CustomIcons"].contains(&node.name.as_str()) {
        // Field order is not significant; history order and group order are significant.
        children.sort_by_key(|e| {
            (
                e.name.clone(),
                e.children
                    .iter()
                    .find(|c| c.name == "Key" || c.name == "UUID")
                    .map(|c| c.text.clone()),
            )
        });
    }
    Ok(Canonical {
        name: node.name.clone(),
        attrs,
        text,
        children,
    })
}

fn group_map<'a>(node: &'a Element, out: &mut HashMap<String, &'a Element>) {
    out.insert(value(node, "UUID"), node);
    for group in elements(node).filter(|e| e.name == "Group") {
        group_map(group, out);
    }
}

pub fn verify_preserved(
    old_snapshot: &Snapshot,
    new_snapshot: &Snapshot,
    new_entry: Uuid,
) -> Result<()> {
    let before = &old_snapshot.tree;
    let after = &new_snapshot.tree;
    let mut old_groups = HashMap::new();
    let mut new_groups = HashMap::new();
    group_map(root(before)?, &mut old_groups);
    group_map(root(after)?, &mut new_groups);
    let added_group = if inbox(before)?.is_none() {
        Some(value(
            inbox(after)?.context("_inbox was not created")?,
            "UUID",
        ))
    } else {
        None
    };
    ensure!(
        new_groups.len() == old_groups.len() + usize::from(added_group.is_some()),
        "Unexpected group count; database was not replaced"
    );
    let entry_id = STANDARD.encode(new_entry.as_bytes());
    let mut found_entry = false;
    for (id, old) in old_groups {
        let new = new_groups
            .get(&id)
            .context("An existing group disappeared; database was not replaced")?;
        let props = |g: &Element| {
            let mut g = g.clone();
            g.children.retain(|n| {
                n.as_element()
                    .is_none_or(|e| e.name != "Group" && e.name != "Entry")
            });
            g
        };
        let a = canonical(&props(old))?;
        let b = canonical(&props(new))?;
        ensure!(
            a == b,
            "Existing group metadata changed at {}; database was not replaced",
            difference(&a, &b)
        );
        let ids = |g: &Element, skip_new: bool| -> Vec<(String, String)> {
            elements(g)
                .filter(|e| e.name == "Group" || e.name == "Entry")
                .filter_map(|e| {
                    let id = value(e, "UUID");
                    if skip_new && (id == entry_id || added_group.as_ref() == Some(&id)) {
                        None
                    } else {
                        Some((e.name.clone(), id))
                    }
                })
                .collect()
        };
        ensure!(
            ids(old, false) == ids(new, true),
            "Existing group or entry order changed; database was not replaced"
        );
        for entry in elements(old).filter(|e| e.name == "Entry") {
            let matched = elements(new)
                .find(|e| e.name == "Entry" && value(e, "UUID") == value(entry, "UUID"))
                .context("An existing entry disappeared")?;
            ensure!(
                canonical(entry)? == canonical(matched)?,
                "An existing entry or its history changed; database was not replaced"
            );
        }
        if elements(new).any(|e| e.name == "Entry" && value(e, "UUID") == entry_id) {
            found_entry = true;
        }
    }
    if let Some(id) = &added_group {
        let new = new_groups.get(id).context("Missing new group")?;
        ensure!(
            elements(new).filter(|e| e.name == "Entry").count() == 1
                && elements(new).all(|e| e.name != "Group"),
            "Unexpected content in new _inbox"
        );
        found_entry = elements(new).any(|e| e.name == "Entry" && value(e, "UUID") == entry_id);
    }
    ensure!(found_entry, "New entry missing; database was not replaced");
    let meta = |t: &Element| -> Result<Element> {
        let mut m = t
            .get_child("Meta")
            .context("Missing database metadata")?
            .clone();
        m.children.retain(|n| {
            n.as_element()
                .is_none_or(|e| !["Generator", "HeaderHash", "Binaries"].contains(&e.name.as_str()))
        });
        Ok(m)
    };
    let a = canonical(&meta(before)?)?;
    let b = canonical(&meta(after)?)?;
    ensure!(
        a == b,
        "Database settings or custom metadata changed at {}; database was not replaced",
        difference(&a, &b)
    );
    let deleted = |t: &Element| {
        t.get_child("Root")
            .and_then(|r| r.get_child("DeletedObjects"))
            .cloned()
    };
    ensure!(
        deleted(before).map(|e| canonical(&e)).transpose()?
            == deleted(after).map(|e| canonical(&e)).transpose()?,
        "Deleted-object history changed"
    );
    let attachments = |entry: &keepass::db::EntryRef<'_>| -> BTreeMap<String, Vec<u8>> {
        entry
            .attachments_named()
            .map(|(name, a)| (name.to_owned(), a.data.get().clone()))
            .collect()
    };
    for old in old_snapshot.database.iter_all_entries() {
        let new = new_snapshot
            .database
            .entry(old.id())
            .context("Existing attachment owner missing")?;
        ensure!(
            attachments(&old) == attachments(&new),
            "Existing attachment bytes changed"
        );
        for i in 0..old.history.as_ref().map_or(0, |h| h.get_entries().len()) {
            let a = old.historical(i).context("History missing")?;
            let b = new.historical(i).context("Attachment history missing")?;
            ensure!(
                attachments(&a) == attachments(&b),
                "Historical attachment bytes changed"
            );
        }
    }
    Ok(())
}

pub fn verify_added(snapshot: &Snapshot, id: Uuid, draft: &Draft) -> Result<()> {
    let tree = &snapshot.tree;
    let group = inbox(tree)?.context("_inbox is missing")?;
    let entry = elements(group)
        .find(|e| e.name == "Entry" && uuid(e).ok() == Some(id))
        .context("New entry missing from _inbox")?;
    let stored = snapshot
        .database
        .entry(EntryId::from_uuid(id))
        .context("Stored entry missing")?;
    for (name, expected, protected) in draft.fields() {
        ensure!(
            stored.get(name).unwrap_or_default() == expected,
            "Entry field verification failed"
        );
        ensure!(
            !protected || stored.fields.get(name).is_some_and(Value::is_protected),
            "Secret field is not protected"
        );
    }
    ensure!(
        elements(entry).filter(|e| e.name == "Binary").count() == draft.attachments.len(),
        "Attachment count verification failed"
    );
    for file in &draft.attachments {
        let binary = elements(entry)
            .find(|e| e.name == "Binary" && value(e, "Key") == file.name)
            .context("Attachment missing")?;
        ensure!(
            binary.get_child("Value").is_some(),
            "Missing attachment reference"
        );
        ensure!(
            stored
                .attachment_by_name(&file.name)
                .is_some_and(|b| b.data.get().as_slice() == file.bytes.as_slice()),
            "Attachment bytes did not match"
        );
    }
    Ok(())
}

// Compare native KDBX4 header settings, excluding per-save random seeds and IVs.
fn header_settings(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    ensure!(
        bytes.len() >= 12 && &bytes[..8] == b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5",
        "Not a KDBX database"
    );
    ensure!(
        u16::from_le_bytes(bytes[10..12].try_into()?) == 4,
        "kee 0.1 supports KDBX4 databases"
    );
    let mut out = BTreeMap::from([("version".to_owned(), bytes[8..12].to_vec())]);
    let mut pos = 12;
    while pos + 5 <= bytes.len() {
        let id = bytes[pos];
        let len = u32::from_le_bytes(bytes[pos + 1..pos + 5].try_into()?) as usize;
        pos += 5;
        let data = bytes
            .get(pos..pos + len)
            .context("Invalid database header")?;
        pos += len;
        if id == 0 {
            return Ok(out);
        }
        if [4, 7].contains(&id) {
            continue;
        }
        if id != 11 {
            out.insert(format!("header-{id}"), data.to_vec());
            continue;
        }
        let mut cur = 2;
        out.insert(
            "kdf-version".into(),
            data.get(..2).context("Invalid KDF settings")?.to_vec(),
        );
        while cur < data.len() {
            let kind = data[cur];
            cur += 1;
            if kind == 0 {
                break;
            }
            let klen = u32::from_le_bytes(
                data.get(cur..cur + 4)
                    .context("Invalid KDF settings")?
                    .try_into()?,
            ) as usize;
            cur += 4;
            let key =
                std::str::from_utf8(data.get(cur..cur + klen).context("Invalid KDF settings")?)?;
            cur += klen;
            let vlen = u32::from_le_bytes(
                data.get(cur..cur + 4)
                    .context("Invalid KDF settings")?
                    .try_into()?,
            ) as usize;
            cur += 4;
            let val = data.get(cur..cur + vlen).context("Invalid KDF settings")?;
            cur += vlen;
            if key != "S" {
                let mut v = vec![kind];
                v.extend(val);
                out.insert(format!("kdf-{key}"), v);
            }
        }
    }
    bail!("Incomplete database header")
}

pub fn save(config: &Config, draft: &Draft, password: &str, backup_dir: &Path) -> Result<Saved> {
    save_guarded(config, draft, password, backup_dir, gui_running)
}

#[cfg(test)]
pub(crate) fn save_fixture(
    config: &Config,
    draft: &Draft,
    password: &str,
    backup_dir: &Path,
) -> Result<Saved> {
    save_guarded(config, draft, password, backup_dir, || Ok(false))
}

pub fn validate_draft(config: &Config, draft: &Draft) -> Result<()> {
    ensure!(
        !draft.title.trim().is_empty() && !draft.title.chars().any(char::is_control),
        "Title is required and cannot contain control characters"
    );
    ensure!(
        draft.attributes.keys().all(|name| is_attribute_name(name)),
        "Additional attribute names must be distinct from standard fields"
    );
    config.validate()?;
    let database = config.database.canonicalize()?;
    let key_file = config
        .key_file
        .as_ref()
        .map(|path| path.canonicalize())
        .transpose()?;
    ensure!(
        draft
            .attachments
            .iter()
            .all(|file| file.path != database && Some(&file.path) != key_file.as_ref()),
        "Cannot attach the active database or key file"
    );
    Ok(())
}

fn save_guarded(
    config: &Config,
    draft: &Draft,
    password: &str,
    backup_dir: &Path,
    gui_check: fn() -> Result<bool>,
) -> Result<Saved> {
    ensure!(
        !password.contains(['\n', '\r']),
        "Newlines in master passwords are not supported by KeePassXC CLI"
    );
    validate_draft(config, draft)?;
    ensure!(
        !gui_check()?,
        "Save and quit KeePassXC/KeePassium, then run kee add again"
    );
    let database = config.database.canonicalize()?;
    let parent = database.parent().context("Database directory missing")?;
    let lock_path = parent.join(format!(
        ".{}.kee.lock",
        database
            .file_name()
            .context("Missing filename")?
            .to_string_lossy()
    ));
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(lock_path)?;
    lock.try_lock_exclusive()
        .context("Another kee process is writing to this database")?;
    let original = fs::read(&database).context("Cannot read database")?;
    let header = header_settings(&original)?;
    let before = export(config, password)?;
    let work = tempfile::Builder::new()
        .prefix(".kee-")
        .tempdir_in(parent)?;
    let delta_path = work.path().join("entry.kdbx");
    let delta_password = Zeroizing::new(format!("{}{}", Uuid::new_v4(), Uuid::new_v4()));
    let entry_id = delta(&before, draft, &delta_path, &delta_password)?;
    let stage = work.path().join("database.kdbx");
    fs::write(&stage, &original)?;
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o600))?;
    // Native merge reads the destination and source passwords in that order.
    // The delta has an independent random key, never the user's master password.
    let passwords = Zeroizing::new(format!("{password}\n{}", delta_password.as_str()));
    native(
        config,
        "merge",
        &[stage.as_os_str(), delta_path.as_os_str()],
        &passwords,
    )?;
    let staged_config = Config {
        database: stage.clone(),
        ..config.clone()
    };
    let after = export(&staged_config, password)?;
    verify_preserved(&before, &after, entry_id)?;
    verify_added(&after, entry_id, draft)?;
    let verified_stage = fs::read(&stage)?;
    ensure!(
        header == header_settings(&verified_stage)?,
        "Database encryption settings changed; database was not replaced"
    );
    ensure!(
        !gui_check()?,
        "KeePass was opened during the operation; database was not replaced"
    );
    ensure!(
        fs::read(&database)? == original,
        "Database changed during the operation; try again"
    );
    private_dir(backup_dir)?;
    let backup = backup_dir.join(format!(
        "{}-{}.kdbx",
        chrono::Utc::now().format("%Y%m%dT%H%M%SZ"),
        Uuid::new_v4()
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&backup)?;
    file.write_all(&original)?;
    file.sync_all()?;
    File::open(&stage)?.sync_all()?;
    ensure!(
        fs::read(&database)? == original,
        "Database changed before commit; try again"
    );
    fs::rename(&stage, &database)
        .context("Cannot replace database; the original remains unchanged")?;
    File::open(parent)?.sync_all()?;
    // The installed encrypted bytes must be identical to the logically verified
    // stage. Comparing ciphertext avoids opening the same database two more times.
    let installed = fs::read(&database).context("Database saved, but read-back failed. Original files were kept; do not repeat the add blindly")?;
    ensure!(
        installed == verified_stage,
        "Database saved, but final verification failed. Original files were kept"
    );
    Ok(Saved {
        entry_id,
        backup,
        installed_digest: Sha256::digest(&installed),
    })
}

pub fn trash_sources(draft: &Draft) -> Vec<String> {
    let mut retained = Vec::new();
    #[cfg(target_os = "macos")]
    use trash::macos::{DeleteMethod, TrashContextExtMacos};
    let mut context = trash::TrashContext::new();
    #[cfg(target_os = "macos")]
    context.set_delete_method(DeleteMethod::NsFileManager);
    for file in &draft.attachments {
        if !file.unchanged() || context.delete(&file.path).is_err() {
            retained.push(file.name.clone());
        }
    }
    retained
}
