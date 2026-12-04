use crate::{
    config::{Config, DEFAULT_CLI},
    read::{self, Binding},
};
use keepass::{Database, DatabaseKey, config::KdfConfig, db::Value};
use std::{
    fs::{self, File},
    path::Path,
    time::Instant,
};
use zeroize::Zeroizing;

const PASSWORD: &str = "synthetic-read-only-master";

fn fixture(path: &Path, duplicate: bool) -> Config {
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 10000 };
    {
        let mut root = db.root_mut();
        let mut group = root.add_group();
        group.name = "dev".into();
        for _ in 0..if duplicate { 2 } else { 1 } {
            let mut entry = group.add_entry();
            entry.set_unprotected("Title", "service");
            entry.set_protected("Input", "synthetic\nmultiline-value\n");
            entry.add_attachment("whole.bin", Value::protected(vec![0, 1, 2, 255]));
            entry.add_attachment("oversized.bin", Value::protected(vec![7; 70000]));
        }
    }
    db.save(
        &mut File::create(path).unwrap(),
        DatabaseKey::new().with_password(PASSWORD),
    )
    .unwrap();
    Config {
        database: path.into(),
        key_file: None,
        cli: DEFAULT_CLI.into(),
    }
}

fn binding() -> Binding {
    Binding {
        entry: "dev/service".into(),
        entry_uuid: None,
        field: "Input".into(),
        env: Some("API_TOKEN".into()),
        description: "Synthetic test".into(),
        attachment: None,
    }
}

#[test]
fn native_read_preserves_multiline_field_attachment_bytes_and_source() {
    let dir = tempfile::tempdir().unwrap();
    let config = fixture(&dir.path().join("read.kdbx"), false);
    let original = fs::read(&config.database).unwrap();
    let field = read::value(&config, &binding(), PASSWORD).unwrap();
    assert_eq!(&*field, b"synthetic\nmultiline-value\n");
    let mut attachment = binding();
    attachment.env = None;
    attachment.attachment = Some("whole.bin".into());
    assert_eq!(
        &*read::value(&config, &attachment, PASSWORD).unwrap(),
        &[0, 1, 2, 255]
    );
    assert_eq!(fs::read(&config.database).unwrap(), original);
}

#[test]
fn native_read_refuses_duplicate_missing_field_and_wrong_master() {
    let dir = tempfile::tempdir().unwrap();
    let duplicate = fixture(&dir.path().join("duplicates.kdbx"), true);
    assert!(read::value(&duplicate, &binding(), PASSWORD).is_err());
    let config = fixture(&dir.path().join("single.kdbx"), false);
    assert!(read::value(&config, &binding(), "wrong").is_err());
    let mut missing = binding();
    missing.field = "Missing".into();
    assert!(read::value(&config, &missing, PASSWORD).is_err());
    missing.entry = "missing/service".into();
    assert!(read::value(&config, &missing, PASSWORD).is_err());
    let mut attachment = binding();
    attachment.env = None;
    attachment.attachment = Some("absent.bin".into());
    assert!(read::value(&config, &attachment, PASSWORD).is_err());
    attachment.attachment = Some("oversized.bin".into());
    assert!(read::value(&config, &attachment, PASSWORD).is_err());
}

#[test]
fn interactive_read_retries_an_incorrect_password_for_single_and_batch_reads() {
    let dir = tempfile::tempdir().unwrap();
    let config = fixture(&dir.path().join("single.kdbx"), false);
    let first = ("first".into(), binding());
    let mut second = binding();
    second.env = Some("SECOND_API_TOKEN".into());
    for selection in [vec![first.clone()], vec![first, ("second".into(), second)]] {
        let mut passwords = ["wrong", PASSWORD].into_iter();
        let values = read::read_with_password_retry(&config, &selection, false, None, || {
            Ok(Zeroizing::new(passwords.next().unwrap().into()))
        })
        .unwrap();
        assert!(passwords.next().is_none());
        assert_eq!(values.len(), selection.len());
        assert_eq!(&*values[0], b"synthetic\nmultiline-value\n");
    }
}

#[test]
fn interactive_read_stops_on_a_missing_entry_or_expired_request() {
    let dir = tempfile::tempdir().unwrap();
    let config = fixture(&dir.path().join("single.kdbx"), false);
    let mut missing = binding();
    missing.entry = "dev/missing".into();
    let mut other = binding();
    other.env = Some("OTHER_API_TOKEN".into());
    let selection = vec![("missing".into(), missing), ("other".into(), other)];
    let mut prompts = 0;
    let error = read::read_with_password_retry(&config, &selection, false, None, || {
        prompts += 1;
        assert_eq!(prompts, 1);
        Ok(Zeroizing::new(PASSWORD.into()))
    })
    .unwrap_err();
    assert_eq!(prompts, 1);
    assert!(error.to_string().contains("Cannot resolve alias"));

    let error =
        read::read_with_password_retry(&config, &selection, false, Some(Instant::now()), || {
            panic!("An expired request must not prompt for a password")
        })
        .unwrap_err();
    assert!(error.to_string().contains("timed out"));
}

#[test]
fn match_catalog_records_only_metadata_and_preserves_existing_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let config = fixture(&dir.path().join("read.kdbx"), true);
    let before = fs::read(&config.database).unwrap();
    let path = dir.path().join("catalog.json");
    let field = read::BindSource::new(None, Some("API_TOKEN".into()), None).unwrap();
    let entries = read::match_bindings(&config, PASSWORD, "selected", None, &field).unwrap();
    assert_eq!(entries.choices.len(), 2);
    assert_ne!(entries.choices[0].label, entries.choices[1].label);
    assert!(!entries.automatic);
    let id = entries.bind(0, &path, &config, "selected").unwrap();
    assert!(entries.bind(1, &path, &config, "selected").is_err());
    assert!(read::Catalog::check_alias(&path, &config, "selected").is_err());

    let file = read::BindSource::new(None, None, None).unwrap();
    let matches = read::match_bindings(&config, PASSWORD, "file", Some(id), &file).unwrap();
    assert_eq!(matches.choices.len(), 1);
    assert!(matches.choices[0].label.contains("whole.bin"));
    assert!(
        !matches.automatic,
        "An oversized sibling still makes the choice ambiguous"
    );
    let exact = read::BindSource::new(None, None, Some("whole.bin".into())).unwrap();
    let verified = read::match_bindings(&config, PASSWORD, "file", Some(id), &exact).unwrap();
    assert!(verified.automatic);
    verified.bind(0, &path, &config, "file").unwrap();
    for name in ["absent.bin", "oversized.bin"] {
        let invalid = read::BindSource::new(None, None, Some(name.into())).unwrap();
        assert!(read::match_bindings(&config, PASSWORD, "other", Some(id), &invalid).is_err());
    }
    let catalog = read::Catalog::load(&path).unwrap();
    assert_eq!(catalog.secrets.len(), 2);
    let files = vec![("file".into(), catalog.secrets["file"].clone())];
    let payload = read::selected_values(&config, &files, false, PASSWORD).unwrap();
    assert_eq!(payload[0].as_slice(), &[0, 1, 2, 255]);
    assert_eq!(catalog.secrets["selected"].entry_uuid, Some(id.to_string()));
    assert!(
        !fs::read_to_string(path)
            .unwrap()
            .contains("multiline-value")
    );
    assert_eq!(fs::read(&config.database).unwrap(), before);
}

#[test]
fn match_refuses_a_stale_picker_before_catalog_commit() {
    let dir = tempfile::tempdir().unwrap();
    let config = fixture(&dir.path().join("read.kdbx"), false);
    let target = read::BindSource::new(None, Some("API_TOKEN".into()), None).unwrap();
    let matches = read::match_bindings(&config, PASSWORD, "selected", None, &target).unwrap();
    let catalog = dir.path().join("catalog.json");
    fs::write(&config.database, "changed after the picker opened").unwrap();
    let error = matches.bind(0, &catalog, &config, "selected").unwrap_err();
    assert!(error.to_string().contains("Database changed"));
    assert!(!catalog.exists());
}

#[test]
fn uuid_follows_rename_and_move_and_rejects_recycled_entries() {
    let dir = tempfile::tempdir().unwrap();
    let config = fixture(&dir.path().join("read.kdbx"), false);
    let identify = vec![("demo".into(), binding())];
    let uuid = read::selected_values(&config, &identify, true, PASSWORD).unwrap();
    let mut stable = binding();
    stable.entry.clear();
    stable.entry_uuid = Some(String::from_utf8(uuid[0].to_vec()).unwrap());
    let mut db = Database::open(
        &mut File::open(&config.database).unwrap(),
        DatabaseKey::new().with_password(PASSWORD),
    )
    .unwrap();
    let id = db.iter_all_entries().next().unwrap().id();
    let destination = db.root_mut().add_group().id();
    {
        let mut entry = db.entry_mut(id).unwrap();
        entry.set_unprotected("Title", "Moved / ℹ");
        entry.move_to(destination).unwrap();
        entry.set_protected("API Token", "synthetic-α\n");
        entry.set_protected("Empty", "");
        entry.set_protected("Nul", "synthetic\0value");
        entry.set_protected("Large", "a".repeat(65_537));
        entry.set_protected("Max", "a".repeat(65_536));
    }
    let save = |db: &Database| {
        db.save(
            &mut File::create(&config.database).unwrap(),
            DatabaseKey::new().with_password(PASSWORD),
        )
        .unwrap();
    };
    save(&db);
    stable.field = "API Token".into();
    let resolve = |item: Binding, password: &str| {
        read::selected_values(&config, &vec![("demo".into(), item)], false, password)
    };
    assert_eq!(
        &*resolve(stable.clone(), PASSWORD).unwrap()[0],
        "synthetic-α\n".as_bytes()
    );
    assert!(resolve(stable.clone(), "wrong").is_err());
    assert!(read::selected_values(&config, &identify, true, PASSWORD).is_err());

    for field in ["api token", "Empty", "Nul", "Large"] {
        let mut invalid = stable.clone();
        invalid.field = field.into();
        assert!(resolve(invalid, PASSWORD).is_err(), "{field}");
    }
    let mut max = stable.clone();
    max.field = "Max".into();
    let batch = (0..3)
        .map(|i| {
            let mut item = max.clone();
            item.env = Some(format!("TOKEN_{i}"));
            (format!("alias-{i}"), item)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        read::selected_values(&config, &batch[..2].to_vec(), false, PASSWORD)
            .unwrap()
            .len(),
        2
    );
    assert!(read::selected_values(&config, &batch, false, PASSWORD).is_err());

    let mut attachment = stable.clone();
    attachment.env = None;
    attachment.attachment = Some("whole.bin".into());
    assert_eq!(
        &*resolve(attachment.clone(), PASSWORD).unwrap()[0],
        &[0, 1, 2, 255]
    );
    attachment.attachment = Some("oversized.bin".into());
    assert!(resolve(attachment, PASSWORD).is_err());

    db.meta.recyclebin_uuid = Some(destination.uuid());
    save(&db);
    assert!(resolve(stable, PASSWORD).is_err());
}

#[test]
fn batch_requires_both_database_unlock_factors() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = fixture(&dir.path().join("read.kdbx"), false);
    let path = dir.path().join("synthetic.key");
    fs::write(&path, b"synthetic second factor").unwrap();
    let db = Database::open(
        &mut File::open(&config.database).unwrap(),
        DatabaseKey::new().with_password(PASSWORD),
    )
    .unwrap();
    let key = DatabaseKey::new()
        .with_password(PASSWORD)
        .with_keyfile(&mut File::open(&path).unwrap())
        .unwrap();
    db.save(&mut File::create(&config.database).unwrap(), key)
        .unwrap();
    let mut another = binding();
    another.env = Some("ANOTHER_TOKEN".into());
    let selected = vec![("one".into(), binding()), ("two".into(), another)];
    assert!(read::selected_values(&config, &selected, false, PASSWORD).is_err());
    config.key_file = Some(path.clone());
    assert!(read::selected_values(&config, &selected, false, "wrong").is_err());
    assert_eq!(
        read::selected_values(&config, &selected, false, PASSWORD)
            .unwrap()
            .len(),
        2
    );
    fs::write(&path, b"wrong synthetic factor").unwrap();
    assert!(read::selected_values(&config, &selected, false, PASSWORD).is_err());
}

// Made with PyKeePass 4.x: its AutoType element separates standard String
// fields from the protected custom String. Native KeePassXC reads this layout.
#[test]
fn reads_interleaved_fields_from_an_independent_kdbx_writer() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("interleaved.kdbx");
    fs::write(&database, include_bytes!("../fixtures/interleaved.kdbx")).unwrap();
    let config = Config {
        database,
        key_file: None,
        cli: DEFAULT_CLI.into(),
    };
    let mut item = binding();
    item.entry = "dev/Interleaved fixture".into();
    item.field = "API Token".into();
    let identified = read::selected_values(
        &config,
        &vec![("demo".into(), item.clone())],
        true,
        PASSWORD,
    )
    .unwrap();
    item.entry.clear();
    item.entry_uuid = Some(String::from_utf8(identified[0].to_vec()).unwrap());
    let selected =
        read::selected_values(&config, &vec![("demo".into(), item)], false, PASSWORD).unwrap();
    assert_eq!(&*selected[0], b"synthetic-interleaved");
}
