use crate::{
    config::{Config, DEFAULT_CLI},
    input::SourceFile,
    vault::{self, Draft},
};
use anyhow::{Context, Result};
use keepass::{
    Database, DatabaseKey,
    config::KdfConfig,
    db::{CustomDataItem, CustomDataValue, History, Times, Value},
};
use std::{
    fs::{self, File},
    os::unix::fs::PermissionsExt,
};
use zeroize::Zeroizing;

const PASSWORD: &str = "synthetic-fixture-password";

fn fixture(dir: &std::path::Path, existing_inbox: bool) -> Result<Config> {
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 10000 };
    db.meta.database_name = Some("Synthetic vault".into());
    db.meta.database_name_changed = Some(Times::epoch());
    db.meta.custom_data.insert(
        "KeePassXC-Browser Settings".into(),
        CustomDataItem {
            value: Some(CustomDataValue::String("synthetic pairing metadata".into())),
            last_modification_time: None,
        },
    );
    db.root_mut().name = "Synthetic root".into();
    db.root_mut().times.expiry = Some(Times::epoch());
    {
        let mut root = db.root_mut();
        let mut group = root.add_group();
        group.name = "Existing".into();
        group.times.expiry = Some(Times::epoch());
        group.notes = Some("Group notes must survive".into());
        group.custom_data.insert(
            "KeeShare".into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("synthetic shared settings".into())),
                last_modification_time: None,
            },
        );
        let mut entry = group.add_entry();
        entry.times.expiry = Some(Times::epoch());
        entry.set_unprotected("Title", "Original entry");
        entry.set_protected("Password", "synthetic-password-before");
        entry.set_protected("Custom secret", "synthetic custom field");
        entry.add_attachment(
            "original.txt",
            Value::protected(b"synthetic original attachment".to_vec()),
        );
        let historical = (*entry).clone();
        let mut history = History::default();
        history.add_entry(historical);
        entry.history = Some(history);
        entry.set_protected("Password", "synthetic-password-after");
    }
    if existing_inbox {
        let mut root = db.root_mut();
        let mut group = root.add_group();
        group.name = "_inbox".into();
        group.times.expiry = Some(Times::epoch());
        group.notes = Some("Keep inbox metadata".into());
        group
            .add_entry()
            .set_unprotected("Title", "Already captured");
    }
    let database = dir.join("vault.kdbx");
    db.save(
        &mut File::create(&database)?,
        DatabaseKey::new().with_password(PASSWORD),
    )?;
    fs::set_permissions(&database, fs::Permissions::from_mode(0o600))?;
    // Normalize the synthetic database through its native owner, as real vaults are saved.
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut child = Command::new(DEFAULT_CLI)
        .args(["edit", "--quiet", "--notes", "Native fixture normalized"])
        .arg(&database)
        .arg("Existing/Original entry")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSWORD}\n").as_bytes())?;
    assert!(child.wait()?.success());
    Ok(Config {
        database,
        key_file: None,
        cli: DEFAULT_CLI.into(),
    })
}

#[test]
fn native_add_preserves_existing_entries_histories_metadata_and_attachments() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = fixture(dir.path(), true)?;
    let draft = Draft {
        title: "New synthetic secret".into(),
        username: "test@example.invalid".into(),
        url: "https://example.invalid/admin?source=kee&mode=demo".into(),
        attributes: [(
            "Input".into(),
            Zeroizing::new("synthetic\nmultiline secret".into()),
        )]
        .into(),
        ..Draft::default()
    };
    let saved = vault::save_fixture(&config, &draft, PASSWORD, &dir.path().join("backups"))?;
    assert!(saved.backup.is_file());
    vault::verify_added(&vault::export(&config, PASSWORD)?, saved.entry_id, &draft)?;
    let db = Database::open(
        &mut File::open(&config.database)?,
        DatabaseKey::new().with_password(PASSWORD),
    )?;
    let new = db
        .iter_all_entries()
        .find(|e| e.id().uuid() == saved.entry_id)
        .unwrap();
    assert_eq!(new.get("URL"), Some(draft.url.as_str()));
    assert!(new.fields["Input"].is_protected());
    assert_eq!(new.get("Input"), Some("synthetic\nmultiline secret"));
    assert_eq!(db.num_entries(), 3);
    Ok(())
}

#[test]
fn native_add_saves_password_notes_attributes_and_whole_files_together() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = fixture(dir.path(), false)?;
    let a = dir.path().join("synthetic.env");
    let b = dir.path().join("synthetic.json");
    fs::write(&a, "TOKEN=synthetic\nDEBUG=true")?;
    fs::write(&b, "{not even valid JSON}")?;
    let draft = Draft {
        title: "Attachments".into(),
        password: Zeroizing::new("synthetic entry password".into()),
        notes: Zeroizing::new("First line\n/a/path/in/a/note".into()),
        attributes: [
            ("API Token".into(), Zeroizing::new("synthetic token".into())),
            (
                "Secret URL".into(),
                Zeroizing::new("https://example.invalid".into()),
            ),
        ]
        .into(),
        attachments: vec![SourceFile::read(&a)?, SourceFile::read(&b)?],
        ..Draft::default()
    };
    let ambiguous = crate::read::BindSource::new(None, None, None)?;
    assert!(ambiguous.draft_binding("client", &draft).is_err());
    let exact = crate::read::BindSource::new(None, None, Some("synthetic.json".into()))?;
    let binding = exact.draft_binding("client", &draft)?;
    let saved = vault::save_fixture(&config, &draft, PASSWORD, &dir.path().join("backups"))?;
    let catalog_path = dir.path().join("access.json");
    crate::read::Catalog::bind_saved(&catalog_path, &config, "client", binding.clone(), &saved)?;
    let catalog = crate::read::Catalog::load(&catalog_path)?;
    let selection = vec![("client".into(), catalog.secrets["client"].clone())];
    let payload = crate::read::selected_values(&config, &selection, false, PASSWORD)?;
    assert_eq!(payload[0].as_slice(), b"{not even valid JSON}");
    assert!(a.exists() && b.exists()); // Save never deletes; Trash is a separate post-verification step.
    vault::verify_added(&vault::export(&config, PASSWORD)?, saved.entry_id, &draft)?;
    let db = Database::open(
        &mut File::open(&config.database)?,
        DatabaseKey::new().with_password(PASSWORD),
    )?;
    assert_eq!(db.num_entries(), 2);
    let new = db
        .iter_all_entries()
        .find(|e| e.id().uuid() == saved.entry_id)
        .unwrap();
    assert!(!new.fields.contains_key("Input"));
    assert_eq!(new.get("Password"), Some("synthetic entry password"));
    assert_eq!(new.get("Notes"), Some("First line\n/a/path/in/a/note"));
    assert_eq!(new.get("API Token"), Some("synthetic token"));
    assert_eq!(new.get("Secret URL"), Some("https://example.invalid"));
    assert!(new.fields["Password"].is_protected());
    assert!(new.fields["API Token"].is_protected());
    assert!(new.fields["Secret URL"].is_protected());
    assert_eq!(new.attachments().count(), 2);

    // Simulate sync restoring the previous encrypted version before a second binding.
    let catalog_before = fs::read(&catalog_path)?;
    fs::copy(&saved.backup, &config.database)?;
    let error = crate::read::Catalog::bind_saved(&catalog_path, &config, "stale", binding, &saved)
        .unwrap_err();
    assert!(error.to_string().contains("Database changed"));
    assert_eq!(fs::read(&catalog_path)?, catalog_before);
    assert!(a.exists() && b.exists());
    Ok(())
}

#[test]
fn wrong_password_and_invalid_input_preserve_database_and_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = fixture(dir.path(), true)?;
    let source = dir.path().join("source");
    fs::write(&source, "synthetic")?;
    let draft = Draft {
        title: "Test".into(),
        attachments: vec![SourceFile::read(&source)?],
        ..Draft::default()
    };
    let original = fs::read(&config.database)?;
    let error = vault::save_fixture(&config, &draft, "incorrect", &dir.path().join("backups"))
        .err()
        .unwrap();
    assert!(!format!("{error:#}").contains(PASSWORD));
    assert_eq!(fs::read(&config.database)?, original);
    assert!(source.exists());
    let draft = Draft {
        title: "Database".into(),
        attachments: vec![SourceFile::read(&config.database)?],
        ..Draft::default()
    };
    assert!(vault::save_fixture(&config, &draft, PASSWORD, &dir.path().join("backups")).is_err());
    assert_eq!(fs::read(&config.database)?, original);
    Ok(())
}

#[test]
fn changed_attachment_is_retained_after_save() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = fixture(dir.path(), true)?;
    let file = dir.path().join("changed.txt");
    fs::write(&file, "before")?;
    let draft = Draft {
        title: "Changed file".into(),
        attachments: vec![SourceFile::read(&file)?],
        ..Draft::default()
    };
    vault::save_fixture(&config, &draft, PASSWORD, &dir.path().join("backups"))?;
    fs::write(&file, "after")?;
    assert_eq!(vault::trash_sources(&draft), vec!["changed.txt"]);
    assert_eq!(fs::read_to_string(&file)?, "after");
    Ok(())
}

#[test]
fn key_file_database_round_trip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut config = fixture(dir.path(), true)?;
    let key_file = dir.path().join("fixture.key");
    fs::write(&key_file, b"synthetic key file used only in isolated tests")?;
    let mut db = Database::open(
        &mut File::open(&config.database)?,
        DatabaseKey::new().with_password(PASSWORD),
    )?;
    db.config.version = keepass::config::DatabaseVersion::KDB4(1);
    let key = DatabaseKey::new()
        .with_password(PASSWORD)
        .with_keyfile(&mut File::open(&key_file)?)?;
    db.save(&mut File::create(&config.database)?, key)
        .context("Synthetic key-file fixture save")?;
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut child = Command::new(DEFAULT_CLI)
        .args([
            "edit",
            "--quiet",
            "--notes",
            "Native key file fixture",
            "--key-file",
        ])
        .arg(&key_file)
        .arg(&config.database)
        .arg("Existing/Original entry")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSWORD}\n").as_bytes())?;
    assert!(child.wait()?.success());
    config.key_file = Some(key_file);
    let draft = Draft {
        title: "Key file fixture".into(),
        notes: Zeroizing::new("synthetic".into()),
        ..Draft::default()
    };
    let saved = vault::save_fixture(&config, &draft, PASSWORD, &dir.path().join("backups"))?;
    vault::verify_added(&vault::export(&config, PASSWORD)?, saved.entry_id, &draft)?;
    Ok(())
}

#[test]
fn preservation_verifier_rejects_modified_existing_fields() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = fixture(dir.path(), true)?;
    let before = vault::export(&config, PASSWORD)?;
    let draft = Draft {
        title: "Verifier fixture".into(),
        notes: Zeroizing::new("synthetic".into()),
        ..Draft::default()
    };
    let saved = vault::save_fixture(&config, &draft, PASSWORD, &dir.path().join("backups"))?;
    let mut after = vault::export(&config, PASSWORD)?;
    let group = after
        .tree
        .get_mut_child("Root")
        .unwrap()
        .get_mut_child("Group")
        .unwrap()
        .children
        .iter_mut()
        .filter_map(xmltree::XMLNode::as_mut_element)
        .find(|e| e.name == "Group")
        .unwrap();
    let entry = group.get_mut_child("Entry").unwrap();
    let string = entry.get_mut_child("String").unwrap();
    string.get_mut_child("Value").unwrap().children =
        vec![xmltree::XMLNode::Text("synthetic tampering".into())];
    assert!(vault::verify_preserved(&before, &after, saved.entry_id).is_err());
    Ok(())
}

#[test]
fn verified_attachment_goes_to_native_macos_trash() -> Result<()> {
    let base = crate::config::home()?.join("construction_side/kee");
    fs::create_dir_all(&base)?;
    let dir = tempfile::tempdir_in(base)?;
    let config = fixture(dir.path(), false)?;
    let name = format!("kee-synthetic-trash-{}.txt", uuid::Uuid::new_v4());
    let source = dir.path().join(&name);
    fs::write(&source, b"synthetic disposable attachment")?;
    let draft = Draft {
        title: "Trash fixture".into(),
        attachments: vec![SourceFile::read(&source)?],
        ..Draft::default()
    };
    vault::save_fixture(&config, &draft, PASSWORD, &dir.path().join("backups"))?;
    assert!(
        vault::trash_sources(&draft).is_empty(),
        "Native Trash failed for synthetic fixture"
    );
    assert!(!source.exists());
    let trashed = crate::config::home()?.join(".Trash").join(name);
    if trashed.exists() {
        assert_eq!(fs::read(&trashed)?, b"synthetic disposable attachment");
        fs::remove_file(trashed)?;
    }
    Ok(())
}
