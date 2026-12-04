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
    fs::write(
        &catalog,
        serde_json::json!({
            "version": 1,
            "database": "/unavailable/dev.kdbx",
            "secrets": {
                "cloud-demo": {
                    "entry": "infra/cloud/demo",
                    "field": "Password",
                    "description": "Configure a synthetic service",
                    "env": "API_TOKEN"
                },
                "file-demo": {
                    "entry_uuid": "11111111-1111-4111-8111-111111111111",
                    "attachment": "synthetic.json",
                    "description": "Deliver a synthetic file"
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let list = Command::new(env!("CARGO_BIN_EXE_kee"))
        .args(["read", "--list", "--catalog"])
        .arg(&catalog)
        .output()
        .unwrap();
    assert!(list.status.success());
    assert!(String::from_utf8_lossy(&list.stdout).contains("cloud-demo"));
    let details = Command::new(env!("CARGO_BIN_EXE_kee"))
        .args(["read", "--list", "--details", "--catalog"])
        .arg(&catalog)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(details.status.success());
    let details = String::from_utf8_lossy(&details.stdout);
    assert!(details.contains("Database /unavailable/dev.kdbx"));
    assert!(details.contains("Entry infra/cloud/demo\n  Field Password → env API_TOKEN"));
    assert!(details.contains("Attachment synthetic.json → stdin"));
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
        command
            .env("HOME", dir.path())
            .env_remove("KEE_HOME")
            .stdin(Stdio::null());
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

#[test]
fn new_installation_and_explicit_home_store_config_at_the_tool_root() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("synthetic.kdbx");
    fs::write(&database, b"synthetic placeholder").unwrap();

    for (override_home, root) in [
        (None, dir.path().join(".kee")),
        (
            Some(dir.path().join("custom home")),
            dir.path().join("custom home"),
        ),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kee"));
        command.env("HOME", dir.path()).env_remove("KEE_HOME");
        if let Some(home) = override_home {
            command.env("KEE_HOME", home);
        }
        let output = command
            .args(["config", "--scope", "life", "--database"])
            .arg(&database)
            .args(["--cli", "/usr/bin/true"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let config: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("config.json")).unwrap()).unwrap();
        assert_eq!(
            config["scopes"]["life"]["database"],
            database.canonicalize().unwrap().to_str().unwrap()
        );
    }
}

#[test]
fn read_batch_starts_one_consumer_only_after_all_values_resolve() {
    use keepass::{Database, DatabaseKey, config::KdfConfig};
    use std::io::Write;

    const MASTER: &str = "synthetic-batch-master";
    let dir = tempfile::tempdir().unwrap();
    let catalog = dir.path().join("access.json");
    let vault = dir.path().join("synthetic.kdbx");
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 10_000 };
    let uuid = {
        let mut root = db.root_mut();
        let mut first = root.add_entry();
        first.set_unprotected("Title", "Readable title");
        first.set_protected("API Token", "synthetic-first");
        let uuid = first.id().uuid().to_string();
        let mut second = root.add_entry();
        second.set_unprotected("Title", "Second");
        second.set_protected("Input", "synthetic-second");
        uuid
    };
    db.save(
        &mut fs::File::create(&vault).unwrap(),
        DatabaseKey::new().with_password(MASTER),
    )
    .unwrap();
    let source = fs::read(&vault).unwrap();
    fs::write(
        &catalog,
        serde_json::json!({
            "version": 1, "database": vault,
            "secrets": {
                "first": {"entry_uuid": uuid, "field": "API Token", "env": "TOKEN_FIRST", "description": "First"},
                "second": {"entry": "Second", "env": "TOKEN_SECOND", "description": "Second"},
                "missing": {"entry": "Missing", "env": "TOKEN_MISSING", "description": "Missing"},
                "conflict": {"entry": "Second", "env": "TOKEN_FIRST", "description": "Conflict"},
                "binary": {"entry": "Second", "attachment": "demo", "description": "Attachment"}
            }
        }).to_string(),
    ).unwrap();
    let run = |args: &[&str], input: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_kee"))
            .args(["read", "--catalog"])
            .arg(&catalog)
            .args(["--password-stdin"])
            .args(args)
            .env("TOKEN_FIRST", "old-value")
            .env("UNRELATED_CONFIG", "retained")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    };
    let input = format!("{MASTER}\nleftover\n");
    let read = run(
        &[
            "first",
            "second",
            "--",
            "/bin/sh",
            "-c",
            r#"read -r line && [ "$line" = leftover ] && [ "$TOKEN_FIRST" = synthetic-first ] && [ "$TOKEN_SECOND" = synthetic-second ] && [ "$UNRELATED_CONFIG" = retained ] || exit 17; echo consumer-started; exit 23"#,
        ],
        input.as_bytes(),
    );
    assert_eq!(read.status.code(), Some(23), "{:?}", read);
    assert_eq!(read.stdout, b"consumer-started\n");
    assert!(read.stderr.is_empty());

    for (alias, message) in [
        ("missing", "Cannot resolve alias missing"),
        ("first", "appears more than once"),
        ("conflict", "distinct environment variables"),
        ("binary", "delivered alone"),
    ] {
        let input = if alias == "missing" {
            input.as_bytes()
        } else {
            b""
        };
        let rejected = run(&["first", alias, "--", "/bin/echo", "unexpected"], input);
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains(message),
            "{:?}",
            rejected
        );
    }
    let unknown = run(&["synthetic-unmapped-value", "--", "/usr/bin/true"], b"");
    assert!(!unknown.status.success());
    assert!(unknown.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&unknown.stderr).contains("synthetic-unmapped-value"));

    let identified = run(&["--identify", "second"], input.as_bytes());
    assert!(identified.status.success(), "{:?}", identified);
    assert!(uuid::Uuid::parse_str(std::str::from_utf8(&identified.stdout).unwrap().trim()).is_ok());
    assert!(identified.stderr.is_empty());
    assert_eq!(fs::read(&vault).unwrap(), source);
}
