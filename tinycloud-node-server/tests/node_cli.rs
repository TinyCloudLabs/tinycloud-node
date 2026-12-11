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
fn node_service_install_help_documents_owner_did() {
    let args = ["node", "service", "install", "--help"];
    let run = run_tinycloud(&args, &[]);
    assert_cli_handled(&args, &run);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(
        run.stdout.contains("--owner-did"),
        "`tinycloud-node node service install --help` missing --owner-did:\n{}",
        run.stdout
    );
}

#[test]
fn node_hosting_help_lists_all_subcommands() {
    let args = ["node", "hosting", "--help"];
    let run = run_tinycloud(&args, &[]);
    assert_cli_handled(&args, &run);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    for subcommand in ["allow", "deny", "quota", "list", "evict", "purge", "limit"] {
        assert!(
            run.stdout
                .lines()
                .any(|line| line.trim_start().starts_with(subcommand)),
            "`tinycloud-node node hosting --help` does not list `{subcommand}`:\n{}",
            run.stdout
        );
    }
}

#[test]
fn node_hosting_cli_manages_limits_owners_quotas_eviction_and_purge() {
    let dir = tempfile::tempdir().unwrap();
    let datadir = dir.path().join("data");
    std::fs::create_dir_all(&datadir).unwrap();
    let config_path = dir.path().join("tinycloud.toml");
    let config_str = config_path.to_string_lossy().to_string();
    let owner_a = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
    let owner_b = "did:key:z6Mkw5Qu5aN9S5wJ3sH2sU1g8tS2K6hN9L1J2D3K4P5Q6R7S";

    let toml = format!(
        "[global.storage]\ndatadir = \"{}\"\ndatabase = \"sqlite://{}/tinycloud.db?mode=rwc\"\n\n[global.keys]\ntype = \"static\"\nsecret = \"{TEST_SECRET}\"\n",
        datadir.display(),
        datadir.display()
    );
    std::fs::write(&config_path, toml).unwrap();

    // 1. `hosting limit` writes config and reports resolved hosting configuration.
    let limit = run_tinycloud(
        &[
            "node",
            "hosting",
            "limit",
            "--config",
            &config_str,
            "--mode",
            "allowlist",
            "--machine",
            "1GiB",
            "--default-owner",
            "100MiB",
            "--default-spaces",
            "3",
            "--json",
        ],
        &[],
    );
    assert_eq!(limit.code, Some(0), "stderr: {}", limit.stderr);
    let limit_json: serde_json::Value = serde_json::from_str(&limit.stdout).unwrap();
    assert_eq!(limit_json["mode"], "allowlist");
    assert_eq!(limit_json["machineStorageLimit"], 1_073_741_824u64);
    assert_eq!(limit_json["defaultOwnerStorageBytes"], 104_857_600u64);
    assert_eq!(limit_json["defaultOwnerMaxSpaces"], 3);

    // 2. `hosting allow` adds owner_a with label and quotas.
    let allow = run_tinycloud(
        &[
            "node",
            "hosting",
            "allow",
            owner_a,
            "--label",
            "Friend A",
            "--storage",
            "50MiB",
            "--spaces",
            "2",
            "--config",
            &config_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(allow.code, Some(0), "stderr: {}", allow.stderr);
    let allow_json: serde_json::Value = serde_json::from_str(&allow.stdout).unwrap();
    assert_eq!(allow_json["ownerDid"], owner_a);
    assert_eq!(allow_json["status"], "active");
    assert_eq!(allow_json["maxStorageBytes"], 52_428_800u64);
    assert_eq!(allow_json["maxSpaces"], 2);

    // 3. `hosting quota` updates owner_a's quota.
    let quota = run_tinycloud(
        &[
            "node",
            "hosting",
            "quota",
            owner_a,
            "--storage",
            "60MiB",
            "--config",
            &config_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(quota.code, Some(0), "stderr: {}", quota.stderr);
    let quota_json: serde_json::Value = serde_json::from_str(&quota.stdout).unwrap();
    assert_eq!(quota_json["maxStorageBytes"], 62_914_560u64);

    // 4. `hosting deny` marks owner_b denied.
    let deny = run_tinycloud(
        &[
            "node",
            "hosting",
            "deny",
            owner_b,
            "--config",
            &config_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(deny.code, Some(0), "stderr: {}", deny.stderr);
    let deny_json: serde_json::Value = serde_json::from_str(&deny.stdout).unwrap();
    assert_eq!(deny_json["status"], "denied");

    // 5. `hosting list` enumerates owners and resolved limits.
    let list = run_tinycloud(
        &["node", "hosting", "list", "--config", &config_str, "--json"],
        &[],
    );
    assert_eq!(list.code, Some(0), "stderr: {}", list.stderr);
    let list_json: serde_json::Value = serde_json::from_str(&list.stdout).unwrap();
    assert_eq!(list_json["mode"], "allowlist");
    assert_eq!(list_json["owners"].as_array().unwrap().len(), 2);

    // 6. `hosting evict` transitions owner_a to evicting and signs eviction notice.
    let evict = run_tinycloud(
        &[
            "node",
            "hosting",
            "evict",
            owner_a,
            "--grace-days",
            "7",
            "--reason",
            "operator cleanup",
            "--config",
            &config_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(evict.code, Some(0), "stderr: {}", evict.stderr);
    let evict_json: serde_json::Value = serde_json::from_str(&evict.stdout).unwrap();
    assert_eq!(evict_json["owner"]["status"], "evicting");
    assert_eq!(
        evict_json["eviction"]["kind"],
        "tinycloud.hosting.eviction.v1"
    );
    assert!(evict_json["eviction"]["signature"].as_str().is_some());

    // 6b. `hosting purge` refuses to run without `--yes` and zero limits fail without corrupting config.
    let bad_limit = run_tinycloud(
        &[
            "node",
            "hosting",
            "limit",
            "--machine",
            "0",
            "--config",
            &config_str,
        ],
        &[],
    );
    assert_ne!(bad_limit.code, Some(0));

    let list_still_ok = run_tinycloud(
        &["node", "hosting", "list", "--config", &config_str, "--json"],
        &[],
    );
    assert_eq!(
        list_still_ok.code,
        Some(0),
        "stderr: {}",
        list_still_ok.stderr
    );

    let purge_without_yes = run_tinycloud(
        &["node", "hosting", "purge", owner_a, "--config", &config_str],
        &[],
    );
    assert_ne!(purge_without_yes.code, Some(0));
    assert!(
        purge_without_yes.stderr.contains("--yes"),
        "expected `--yes` guidance in stderr, got: {}",
        purge_without_yes.stderr
    );

    // 7. `hosting purge` marks owner_a evicted.
    let purge = run_tinycloud(
        &[
            "node",
            "hosting",
            "purge",
            owner_a,
            "--yes",
            "--config",
            &config_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(purge.code, Some(0), "stderr: {}", purge.stderr);
    let purge_json: serde_json::Value = serde_json::from_str(&purge.stdout).unwrap();
    assert_eq!(purge_json["ownerDid"], owner_a);

    let list_after = run_tinycloud(
        &["node", "hosting", "list", "--config", &config_str, "--json"],
        &[],
    );
    assert_eq!(list_after.code, Some(0), "stderr: {}", list_after.stderr);
    let after_json: serde_json::Value = serde_json::from_str(&list_after.stdout).unwrap();
    let owner_a_after = after_json["owners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["ownerDid"] == owner_a)
        .unwrap();
    assert_eq!(owner_a_after["status"], "evicted");
}
