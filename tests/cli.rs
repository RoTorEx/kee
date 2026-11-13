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
