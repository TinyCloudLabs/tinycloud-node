//! TC-887: the production compose as the node reads it at boot in a CVM: the
//! real `docker-compose.dstack-postgres.yaml` inside dstack's
//! `app-compose.json`, with the node image pinned as the deploy job pins it.
//! It must satisfy `at_rest.root_source = "env"`'s check of the measured
//! compose, and pin every image by digest.

use std::collections::BTreeSet;

use sha2::{Digest as _, Sha256};
use tinycloud::at_rest::check_measured_env_root;
use tinycloud_at_rest_escrow::compose::AppCompose;

const NODE_IMAGE: &str = "ghcr.io/tinycloudlabs/tinycloud-node@sha256:";

fn repo_file(path: &str) -> String {
    let path = format!("{}/../{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

/// The compose with its one node image line moved to `digest`, which is the
/// only change docker.yml makes to the committed file before it deploys it.
fn deployed_compose(digest: &str) -> String {
    let compose = repo_file("docker-compose.dstack-postgres.yaml");
    let line = format!("    image: {NODE_IMAGE}");
    let mut pinned = 0;
    let lines: Vec<String> = compose
        .split('\n')
        .map(|current| match current.strip_prefix(&line) {
            Some(old) => {
                assert_eq!(old.len(), 64, "the committed node image has a digest pin");
                pinned += 1;
                format!("{line}{digest}")
            }
            None => current.to_owned(),
        })
        .collect();
    assert_eq!(pinned, 1, "the compose has one node image line");
    lines.join("\n")
}

/// Every variable the compose reads from the sealed environment.
fn sealed_names(compose: &str) -> BTreeSet<&str> {
    compose
        .split("${")
        .skip(1)
        .map(|rest| {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .expect("a closed reference");
            &rest[..end]
        })
        .collect()
}

/// `app-compose.json` with the fields a production deploy has.
fn app_compose(compose: &str) -> String {
    serde_json::json!({
        "manifest_version": 2,
        "name": "tinycloud-node",
        "runner": "docker-compose",
        "docker_compose_file": compose,
        "kms_enabled": true,
        "features": ["kms", "tproxy-net"],
        "allowed_envs": sealed_names(compose),
        "pre_launch_script": repo_file("scripts/ci/phala-prelaunch.sh"),
    })
    .to_string()
}

fn compose_hash(app_compose: &str) -> String {
    hex::encode(Sha256::digest(app_compose))
}

#[test]
fn the_production_compose_passes_the_measured_env_root_check() {
    let digest = "5a".repeat(32);
    let compose = deployed_compose(&digest);
    let measured = app_compose(&compose);
    check_measured_env_root(&measured, &compose_hash(&measured))
        .unwrap_or_else(|e| panic!("the measured production compose: {e:#}"));

    let names = sealed_names(&compose);
    for name in [
        "TINYCLOUD_AT_REST_ROOT_KEY",
        "READ_AUDIT_ARCHIVE_AWS_KEY",
        "READ_AUDIT_ARCHIVE_AWS_SECRET",
    ] {
        assert!(names.contains(name), "{name} comes from the sealed env");
    }
}

#[test]
fn every_image_of_the_production_compose_is_pinned_by_digest() {
    let digest = "5a".repeat(32);
    let measured = app_compose(&deployed_compose(&digest));
    let images = AppCompose::parse(measured.as_bytes())
        .and_then(|compose| compose.pinned_images())
        .unwrap_or_else(|e| panic!("the images of the production compose: {e}"));
    let node = format!("{NODE_IMAGE}{digest}");
    assert!(
        images
            .iter()
            .any(|(service, image)| service == "tinycloud" && *image == node),
        "{images:?}"
    );
}

#[test]
fn the_measured_check_reads_printable_ascii_only() {
    let compose = deployed_compose(&"5a".repeat(32));
    let changed = compose.replacen("# ", "# \u{2014} ", 1);
    assert_ne!(changed, compose);
    let measured = app_compose(&changed);
    let refused = check_measured_env_root(&measured, &compose_hash(&measured));
    assert!(refused.is_err(), "a non-ASCII comment is refused");
}
