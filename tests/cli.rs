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

#[test]
fn scope_selects_the_configured_database_and_rejects_a_cross_vault_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kee"));
        command.env("HOME", dir.path()).stdin(Stdio::null());
        command
    };
    let state = dir.path().join(".toolbelt/kee");
    let personal = dir.path().join("DOT.kdbx");
    let developer = dir.path().join("DEV.kdbx");
    let cli = dir.path().join("synthetic-cli");
    for path in [&personal, &developer, &cli] {
        fs::write(path, b"synthetic placeholder").unwrap();
    }
    fs::create_dir_all(&state).unwrap();
    let legacy = serde_json::json!({
        "database": developer,
        "scopes": {
            "one": {"database": personal, "cli": cli},
            "rest": {"database": developer, "cli": cli}
        }
    });
    fs::write(state.join("config.json"), legacy.to_string()).unwrap();
    fs::write(
        state.join("access-one.json"),
        serde_json::json!({"version": 1, "database": personal, "secrets": {}}).to_string(),
    )
    .unwrap();
    let upgrade = command()
        .args(["read", "--scope", "life", "--list"])
        .output()
        .unwrap();
    assert!(upgrade.status.success(), "{:?}", upgrade);

    let explicit = command().arg("add").output().unwrap();
    assert!(!explicit.status.success());
    assert!(String::from_utf8_lossy(&explicit.stderr).contains("--scope life"));

    for (scope, database) in [("life", &personal), ("tech", &developer)] {
        let result = command()
            .args(["config", "--scope", scope, "--database"])
            .arg(database)
            .arg("--cli")
            .arg(&cli)
            .output()
            .unwrap();
        assert!(result.status.success(), "{:?}", result);
    }
    let saved: serde_json::Value =
        serde_json::from_slice(&fs::read(state.join("config.json")).unwrap()).unwrap();
    assert_eq!(saved["database"], legacy["database"]);
    assert!(saved["scopes"].get("one").is_none());
    assert!(saved["scopes"].get("rest").is_none());
    assert_eq!(
        saved["scopes"]["life"]["database"],
        personal.canonicalize().unwrap().to_str().unwrap()
    );
    assert_eq!(
        saved["scopes"]["tech"]["database"],
        developer.canonicalize().unwrap().to_str().unwrap()
    );
    let catalog = state.join("access.json");
    fs::write(
        &catalog,
        serde_json::json!({
            "version": 1,
            "database": developer,
            "secrets": {
                "demo": {"entry": "mock/demo", "description": "Synthetic alias", "env": "API_TOKEN"}
            }
        })
        .to_string(),
    )
    .unwrap();
    for args in [
        ["--scope", "tech", "read", "--list"],
        ["read", "--list", "--scope", "tech"],
    ] {
        let result = command().args(args).output().unwrap();
        assert!(result.status.success(), "{:?}", result);
        assert!(String::from_utf8_lossy(&result.stdout).contains("demo"));
    }
    let result = command()
        .args(["read", "--scope", "life", "--list", "--catalog"])
        .arg(catalog)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("does not match --scope life"));
}
