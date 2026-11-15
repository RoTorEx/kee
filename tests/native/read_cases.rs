use crate::{
    config::{Config, DEFAULT_CLI},
    read::{self, Binding},
};
use keepass::{Database, DatabaseKey, config::KdfConfig, db::Value};
use std::{
    fs::{self, File},
    path::Path,
};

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
