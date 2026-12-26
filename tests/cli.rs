//! Public CLI tests. A disposable home and a local Surge fixture keep the tests offline.
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn run(home: &Path, cwd: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_surgelens"))
        .current_dir(cwd)
        .env("HOME", home)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn marks_apply_across_directories_without_hiding_similar_suffixes() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let other = home.join("other");
    fs::create_dir(&other).unwrap();
    let fixture = home.join("fixture");
    fs::write(
        &fixture,
        r#"#!/bin/sh
case "$2 $3" in
 'dump request') echo '{"recent-requests":[
 {"id":1,"remoteHost":"cdn.example.com","rule":"FINAL","policyName":"Proxy"},
 {"id":2,"remoteHost":"notexample.com","rule":"FINAL","policyName":"Proxy"}
 ]}' ;;
 'dump dns') echo '{"dnsCache":[]}' ;;
 *) exit 2 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&fixture, fs::Permissions::from_mode(0o700)).unwrap();
    let args = [
        "audit",
        "--offline",
        "--surge-cli",
        fixture.to_str().unwrap(),
    ];
    for action in ["keep-proxy", "added-direct", "ignore"] {
        run(home, home, &["mark", "Example.com.", action]);
        assert!(run(home, &other, &["mark", "--list"]).contains("example.com"));
        let result = run(home, &other, &args);
        assert!(!result.contains("cdn.example.com"));
        assert!(result.contains("notexample.com"));
        run(home, &other, &["mark", "example.com", "--remove"]);
        assert!(run(home, home, &args).contains("cdn.example.com"));
    }
    let db = home.join("Library/Application Support/SurgeLens/marks.db");
    assert_eq!(
        fs::metadata(db).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!home.join("data").exists() && !other.join("data").exists());
    assert!(!home.join("Library/Caches/SurgeLens").exists());
}

#[test]
fn explicit_database_stays_separate_from_the_default() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    run(
        home,
        home,
        &["mark", "example.com", "ignore", "--db", "custom.db"],
    );
    assert!(run(home, home, &["mark", "--list"]).trim().is_empty());
    assert!(run(home, home, &["mark", "--list", "--db", "custom.db"]).contains("example.com"));
}
