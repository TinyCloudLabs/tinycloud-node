//! Argument routing of the released `tinycloud-node` binary (TC-1442).
//!
//! Only two invocations may reach the server start: no arguments (container
//! entrypoint) and exactly `--validate-config` (deploy preflight). Everything
//! else is the clap CLI, which must never boot a server. These tests run the
//! built binary with default features.
//!
//! Every run uses a scrubbed environment and an empty HOME. A server start
//! with no key configuration generates a node identity and serves, so the
//! timeout turns an accidental server start into a test failure instead of a
//! hang.

use std::{
    io::Read,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Throwaway 32-byte secret for config validation; never used as a real key.
const TEST_SECRET: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY";

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run_tinycloud(args: &[&str], env: &[(&str, &str)]) -> Run {
    let home = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tinycloud-node"))
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("xdg-config"))
        .env("XDG_DATA_HOME", home.path().join("xdg-data"))
        .env("XDG_STATE_HOME", home.path().join("xdg-state"))
        .env(
            "TINYCLOUD_NODE_CONFIG_ROOT",
            home.path().join("node-config"),
        )
        .envs(env.iter().copied())
        .current_dir(home.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    let mut stdout = String::new();
    let mut stderr = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(
        status.is_some(),
        "tinycloud-node {args:?} did not exit within 20s (server started?)\nstdout: {stdout}\nstderr: {stderr}"
    );
    Run {
        code: status.and_then(|status| status.code()),
        stdout,
        stderr,
    }
}

/// The run was answered by the CLI, not by the server start path.
fn assert_cli_handled(args: &[&str], run: &Run) {
    assert!(
        !run.stderr.contains("Failed to start tinycloud-node")
            && !run.stderr.contains("runtime configuration is"),
        "tinycloud-node {args:?} fell through to the server start\nstderr: {}",
        run.stderr
    );
}

#[test]
fn node_help_lists_subcommands_without_starting_the_server() {
    let args = ["node", "--help"];
    let run = run_tinycloud(&args, &[]);
    assert_cli_handled(&args, &run);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    for subcommand in [
        "service", "status", "logs", "doctor", "key", "link", "tunnel",
    ] {
        assert!(
            run.stdout
                .lines()
                .any(|line| line.trim_start().starts_with(subcommand)),
            "`tinycloud-node node --help` does not list `{subcommand}`:\n{}",
            run.stdout
        );
    }
}

#[test]
fn top_level_help_lists_serve_and_node() {
    let args = ["--help"];
    let run = run_tinycloud(&args, &[]);
    assert_cli_handled(&args, &run);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    for subcommand in ["serve", "node"] {
        assert!(
            run.stdout
                .lines()
                .any(|line| line.trim_start().starts_with(subcommand)),
            "`tinycloud-node --help` does not list `{subcommand}`:\n{}",
            run.stdout
        );
    }
}

#[test]
fn version_prints_the_package_version() {
    let args = ["--version"];
    let run = run_tinycloud(&args, &[]);
    assert_cli_handled(&args, &run);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert_eq!(
        run.stdout.trim(),
        format!("tinycloud-node {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn node_status_json_on_an_empty_home_reports_that_no_service_is_installed() {
    // The empty HOME has no service manifest. The CLI reports that on stderr
    // and exits 1 with nothing on stdout, so a caller parsing stdout as JSON
    // sees an empty document, never a half-started node.
    let args = ["node", "status", "--json"];
    let run = run_tinycloud(&args, &[]);
    assert_cli_handled(&args, &run);
    assert_eq!(run.code, Some(1), "stderr: {}", run.stderr);
    assert!(run.stdout.is_empty(), "stdout: {}", run.stdout);
    assert!(
        run.stderr.contains("service is not installed"),
        "stderr: {}",
        run.stderr
    );
}

#[test]
fn unrecognised_arguments_are_a_usage_error_and_never_start_a_server() {
    for args in [
        &["help"][..],
        &["-v"],
        &["-x", "-h"],
        &["--config", "x"],
        &["servee"],
        &["--validate-config", "--help"],
        &["--bogus"],
    ] {
        let run = run_tinycloud(args, &[]);
        assert_cli_handled(args, &run);
        assert_eq!(run.code, Some(2), "{args:?} stderr: {}", run.stderr);
        assert!(
            run.stderr.contains("Usage:"),
            "{args:?} stderr: {}",
            run.stderr
        );
        assert!(run.stdout.is_empty(), "{args:?} stdout: {}", run.stdout);
    }
}

#[test]
fn sql_store_restore_check_is_a_node_subcommand() {
    let args = ["node", "sql-store", "restore-check", "--help"];
    let run = run_tinycloud(&args, &[]);
    assert_cli_handled(&args, &run);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    for flag in [
        "--config",
        "--sample",
        "--seed",
        "--scratch-dir",
        "--scratch-bytes",
        "--metrics-file",
        "--json",
    ] {
        assert!(run.stdout.contains(flag), "{flag} missing:\n{}", run.stdout);
    }
}

#[test]
fn sql_store_restore_check_refuses_an_empty_allowlist_before_connecting() {
    let args = ["node", "sql-store", "restore-check", "--json"];
    let run = run_tinycloud(
        &args,
        &[
            ("TINYCLOUD_KEYS__TYPE", "static"),
            ("TINYCLOUD_KEYS__SECRET", TEST_SECRET),
        ],
    );
    assert_cli_handled(&args, &run);
    assert_eq!(run.code, Some(1), "stderr: {}", run.stderr);
    assert!(
        run.stderr.contains("[sql_store] spaces is empty"),
        "stderr: {}",
        run.stderr
    );
    assert!(run.stdout.is_empty(), "stdout: {}", run.stdout);
}

#[test]
fn validate_config_still_checks_the_configuration_without_the_cli() {
    let args = ["--validate-config"];
    let valid = run_tinycloud(
        &args,
        &[
            ("TINYCLOUD_KEYS__TYPE", "static"),
            ("TINYCLOUD_KEYS__SECRET", TEST_SECRET),
        ],
    );
    assert_eq!(valid.code, Some(0), "stderr: {}", valid.stderr);
    assert!(
        valid.stderr.contains("runtime configuration is valid"),
        "stderr: {}",
        valid.stderr
    );

    // Share email enabled without a trust bundle is rejected before any
    // socket or key is opened.
    let invalid = run_tinycloud(
        &args,
        &[
            ("TINYCLOUD_KEYS__TYPE", "static"),
            ("TINYCLOUD_KEYS__SECRET", TEST_SECRET),
            ("TINYCLOUD_SHARE_EMAIL__ENABLED", "true"),
        ],
    );
    assert_eq!(invalid.code, Some(1), "stderr: {}", invalid.stderr);
    assert!(
        invalid.stderr.contains("runtime configuration is invalid"),
        "stderr: {}",
        invalid.stderr
    );
}

#[test]
fn no_arguments_keep_the_server_start_path() {
    // Share email enabled without a trust bundle, so the server start path
    // refuses the configuration and exits before opening a key or binding
    // anything. The CLI would answer with a usage error.
    let run = run_tinycloud(&[], &[("TINYCLOUD_SHARE_EMAIL__ENABLED", "true")]);
    assert_eq!(run.code, Some(1), "stderr: {}", run.stderr);
    assert!(
        run.stderr.contains("Failed to start tinycloud-node"),
        "stderr: {}",
        run.stderr
    );
    assert!(!run.stderr.contains("Usage:"), "stderr: {}", run.stderr);
}

#[test]
fn link_and_tunnel_help_expose_openkey_subcommands_and_flags() {
    let link_top = run_tinycloud(&["node", "link", "--help"], &[]);
    assert_cli_handled(&["node", "link", "--help"], &link_top);
    assert_eq!(link_top.code, Some(0), "stderr: {}", link_top.stderr);
    for sub in [
        "enable",
        "disable",
        "status",
        "renew",
        "start-url",
        "wait-auth",
        "auth",
        "revoke",
    ] {
        assert!(
            link_top
                .stdout
                .lines()
                .any(|line| line.trim_start().starts_with(sub)),
            "`tinycloud-node node link --help` missing `{sub}`:\n{}",
            link_top.stdout
        );
    }

    let link_help = run_tinycloud(&["node", "link", "enable", "--help"], &[]);
    assert_cli_handled(&["node", "link", "enable", "--help"], &link_help);
    assert_eq!(link_help.code, Some(0), "stderr: {}", link_help.stderr);
    for expected in [
        "--config",
        "[NAME]",
        "--days",
        "1-3650",
        "default: 365",
        "--no-wait",
    ] {
        assert!(
            link_help.stdout.contains(expected),
            "{expected} missing:\n{}",
            link_help.stdout
        );
    }

    let start_url_help = run_tinycloud(&["node", "link", "start-url", "--help"], &[]);
    assert_eq!(start_url_help.code, Some(0));
    for expected in [
        "--name",
        "--days",
        "1-3650",
        "default: 365",
        "--renew",
        "--service-url",
        "--config",
        "--json",
    ] {
        assert!(
            start_url_help.stdout.contains(expected),
            "{expected} missing:\n{}",
            start_url_help.stdout
        );
    }

    let wait_auth_help = run_tinycloud(&["node", "link", "wait-auth", "--help"], &[]);
    assert_eq!(wait_auth_help.code, Some(0));
    for expected in [
        "--service-url",
        "--previous-cid",
        "--timeout",
        "--config",
        "--json",
    ] {
        assert!(
            wait_auth_help.stdout.contains(expected),
            "{expected} missing:\n{}",
            wait_auth_help.stdout
        );
    }

    let auth_help = run_tinycloud(&["node", "link", "auth", "--help"], &[]);
    assert_eq!(auth_help.code, Some(0));
    for expected in [
        "--name",
        "--days",
        "1-3650",
        "default: 365",
        "--renew",
        "--no-wait",
        "--timeout",
        "--service-url",
        "--config",
        "--json",
    ] {
        assert!(
            auth_help.stdout.contains(expected),
            "{expected} missing:\n{}",
            auth_help.stdout
        );
    }

    let revoke_help = run_tinycloud(&["node", "link", "revoke", "--help"], &[]);
    assert_eq!(revoke_help.code, Some(0));
    for expected in ["--service-url", "--config", "--json"] {
        assert!(
            revoke_help.stdout.contains(expected),
            "{expected} missing:\n{}",
            revoke_help.stdout
        );
    }

    let tunnel_enable_help = run_tinycloud(&["node", "tunnel", "enable", "--help"], &[]);
    assert_eq!(tunnel_enable_help.code, Some(0));
    for expected in [
        "--service-url",
        "--days",
        "1-3650",
        "default: 365",
        "--no-wait",
        "--config",
        "--json",
    ] {
        assert!(
            tunnel_enable_help.stdout.contains(expected),
            "{expected} missing:\n{}",
            tunnel_enable_help.stdout
        );
    }

    let tunnel_help = run_tinycloud(&["node", "tunnel", "status", "--help"], &[]);
    assert_cli_handled(&["node", "tunnel", "status", "--help"], &tunnel_help);
    assert_eq!(tunnel_help.code, Some(0), "stderr: {}", tunnel_help.stderr);
    assert!(
        tunnel_help.stdout.contains("--config"),
        "{}",
        tunnel_help.stdout
    );

    for bad_days in ["0", "3651"] {
        let bad = run_tinycloud(&["node", "link", "enable", "--days", bad_days], &[]);
        assert_cli_handled(&["node", "link", "enable", "--days", bad_days], &bad);
        assert_eq!(bad.code, Some(2), "stderr: {}", bad.stderr);
        assert!(
            bad.stderr.contains("3650"),
            "expected max 3650 in stderr: {}",
            bad.stderr
        );
    }
}

#[test]
fn link_start_url_json_emits_the_canonical_report_offline() {
    let data = tempfile::tempdir().unwrap();
    let datadir = data.path().to_str().unwrap();
    let args = [
        "node",
        "link",
        "start-url",
        "--json",
        "--name",
        "office",
        "--service-url",
        "http://127.0.0.1:9",
    ];
    let run = run_tinycloud(
        &args,
        &[
            ("TINYCLOUD_KEYS__TYPE", "static"),
            ("TINYCLOUD_KEYS__SECRET", TEST_SECRET),
            ("TINYCLOUD_STORAGE__DATADIR", datadir),
        ],
    );
    assert_cli_handled(&args, &run);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);

    let report: serde_json::Value = serde_json::from_str(run.stdout.trim()).unwrap();
    let mut keys: Vec<&str> = report
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    let mut expected = vec![
        "alreadyApproved",
        "startUrl",
        "nodeDid",
        "nodeCode",
        "serviceUrl",
        "name",
        "linkName",
        "renew",
        "expiresInSecs",
        "delegationStatus",
    ];
    expected.sort_unstable();
    assert_eq!(keys, expected, "stdout: {}", run.stdout);
    assert_eq!(report["alreadyApproved"], serde_json::json!(false));
    assert_eq!(report["renew"], serde_json::json!(false));
    assert_eq!(report["delegationStatus"], serde_json::json!("missing"));
    assert_eq!(report["linkName"], serde_json::json!("office"));
    let start_url = report["startUrl"].as_str().unwrap();
    assert!(start_url.starts_with("http://127.0.0.1:9/start?node=did%3Akey%3A"));
    assert!(start_url.contains("&req="));

    for days_str in ["365", "3650"] {
        let days_args = [
            "node",
            "link",
            "start-url",
            "--json",
            "--name",
            "office",
            "--days",
            days_str,
            "--service-url",
            "http://127.0.0.1:9",
        ];
        let days_run = run_tinycloud(
            &days_args,
            &[
                ("TINYCLOUD_KEYS__TYPE", "static"),
                ("TINYCLOUD_KEYS__SECRET", TEST_SECRET),
                ("TINYCLOUD_STORAGE__DATADIR", datadir),
            ],
        );
        assert_cli_handled(&days_args, &days_run);
        assert_eq!(days_run.code, Some(0), "stderr: {}", days_run.stderr);
        let days_report: serde_json::Value = serde_json::from_str(days_run.stdout.trim()).unwrap();
        let expected_days: u64 = days_str.parse().unwrap();
        assert_eq!(days_report["days"], serde_json::json!(expected_days));
        let days_url = days_report["startUrl"].as_str().unwrap();
        assert!(
            days_url.contains(&format!("&days={days_str}")),
            "url: {days_url}"
        );
    }
}

#[test]
fn deletion_ledger_backup_verify_and_restore_cli_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let ledger_path = dir.path().join("ledger/deletions.jsonl");
    std::fs::create_dir_all(ledger_path.parent().unwrap()).unwrap();
    std::fs::write(
        &ledger_path,
        concat!(
            r#"{"op":"op1","networkId":"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK:default","keys":[{"keyPath":"apps/a/k","keyVersion":1}],"deletedAt":"2026-12-14T18:00:00Z"}"#,
            "\n",
            r#"{"committed":"op1"}"#,
            "\n"
        ),
    )
    .unwrap();
    let backup_dir = dir.path().join("backup-store");
    let config_path = dir.path().join("tinycloud.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"[global.keys]
type = "Static"
secret = "{TEST_SECRET}"

[global.storage]
datadir = "{datadir}"

[global.encryption_network]
named_keys_v1 = true
deletion_ledger_path = "{ledger}"

[global.encryption_network.deletion_ledger_backup]
type = "Local"
path = "{backup}"
encryption_key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
            datadir = dir.path().join("data").display(),
            ledger = ledger_path.display(),
            backup = backup_dir.display(),
        ),
    )
    .unwrap();

    let cfg_arg = config_path.to_str().unwrap();
    let backup_run = run_tinycloud(
        &[
            "node",
            "deletion-ledger",
            "backup",
            "--config",
            cfg_arg,
            "--json",
        ],
        &[],
    );
    assert_cli_handled(&["node", "deletion-ledger", "backup"], &backup_run);
    assert_eq!(backup_run.code, Some(0), "stderr: {}", backup_run.stderr);
    let receipt: serde_json::Value = serde_json::from_str(&backup_run.stdout).unwrap();
    assert_eq!(receipt["lines"], 2);
    assert_eq!(receipt["operations"], 1);
    assert_eq!(receipt["committed"], 1);
    let snapshot_key = receipt["snapshotKey"].as_str().unwrap();
    let manifest_key = receipt["manifestKey"].as_str().unwrap();
    let sealed = std::fs::read(backup_dir.join(snapshot_key)).unwrap();
    assert!(sealed.starts_with(b"TDLB"));
    assert!(!sealed.windows(4).any(|w| w == b"did:"));
    let manifest_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(backup_dir.join(manifest_key)).unwrap()).unwrap();
    assert!(manifest_json["hmacSha256"].as_str().unwrap().len() == 64);

    let verify_run = run_tinycloud(
        &[
            "node",
            "deletion-ledger",
            "verify-backup",
            "--config",
            cfg_arg,
            "--json",
        ],
        &[],
    );
    assert_eq!(verify_run.code, Some(0), "stderr: {}", verify_run.stderr);
    let verified: serde_json::Value = serde_json::from_str(&verify_run.stdout).unwrap();
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["sha256"], receipt["sha256"]);

    let restored_path = dir.path().join("restored/deletions.jsonl");
    let restore_run = run_tinycloud(
        &[
            "node",
            "deletion-ledger",
            "restore-backup",
            "--config",
            cfg_arg,
            "--output",
            restored_path.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(restore_run.code, Some(0), "stderr: {}", restore_run.stderr);
    assert_eq!(
        std::fs::read(&restored_path).unwrap(),
        std::fs::read(&ledger_path).unwrap()
    );
}
