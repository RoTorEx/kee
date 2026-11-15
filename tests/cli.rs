use std::{
    fs,
    process::{Command, Stdio},
};

#[test]
fn refuses_noninteractive_add_before_reading_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("synthetic.kdbx");
    let original = b"synthetic placeholder: no unlock allowed";
    fs::write(&path, original).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_kee"))
        .args(["add", "--database"])
        .arg(&path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("interactive Terminal"));
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn read_catalog_is_metadata_only_and_cannot_fall_back_to_personal_config() {
    let dir = tempfile::tempdir().unwrap();
    let catalog = dir.path().join("access.json");
    fs::write(&catalog, r#"{"version":1,"database":"/unavailable/dev.kdbx","secrets":{"cloud-demo":{"entry":"infra/cloud/demo","description":"Configure a synthetic service","env":"API_TOKEN"}}}"#).unwrap();
    let list = Command::new(env!("CARGO_BIN_EXE_kee"))
        .args(["read", "--list", "--catalog"])
        .arg(&catalog)
        .output()
        .unwrap();
    assert!(list.status.success());
    assert!(String::from_utf8_lossy(&list.stdout).contains("cloud-demo"));
    let missing_command = Command::new(env!("CARGO_BIN_EXE_kee"))
        .args(["read", "cloud-demo", "--catalog"])
        .arg(&catalog)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!missing_command.status.success());
    assert!(missing_command.stdout.is_empty());
    assert!(String::from_utf8_lossy(&missing_command.stderr).contains("consumer command"));
}
