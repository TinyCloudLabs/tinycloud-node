//! TC-961: production logs are publicly readable, so the node must never write
//! a signed-KV ticket id, a space id (which embeds a wallet address) or any
//! other raw request path to them.
//!
//! This runs the real `tinycloud` binary with the production log setting
//! (`TINYCLOUD_LOG_LEVEL=normal`, telemetry on), drives requests carrying
//! unique markers through it over HTTP, and checks everything the process
//! wrote to stdout and stderr.

use std::{
    fs::File,
    net::TcpListener,
    path::Path,
    process::{Child, Command, Stdio},
    sync::Mutex,
    time::{Duration, Instant},
};

const STATIC_SECRET: &str =
    "VEMtOTYxIHJlcXVlc3QgbG9nIHJlZGFjdGlvbiB0ZXN0IHNlY3JldCBrZXkgbWF0ZXJpYWw";

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Ports already handed out in this test binary. The three tests run in
/// parallel and each drops its probe listener before its server binds, so the
/// kernel could give one port to two of them (TC-4520); each port is used once.
fn free_port() -> u16 {
    static HANDED_OUT: Mutex<Vec<u16>> = Mutex::new(Vec::new());
    let mut handed_out = HANDED_OUT.lock().unwrap();
    loop {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        if !handed_out.contains(&port) {
            handed_out.push(port);
            return port;
        }
    }
}

fn marker(prefix: &str) -> String {
    format!("{prefix}{}", uuid::Uuid::new_v4().simple())
}

/// Drop ANSI escape sequences so a colored field name can't split a match.
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn read_logs(dir: &Path) -> String {
    let stdout = std::fs::read_to_string(dir.join("stdout.log")).unwrap();
    let stderr = std::fs::read_to_string(dir.join("stderr.log")).unwrap();
    strip_ansi(&format!("{stdout}{stderr}"))
}

fn wait_until_healthy(
    client: &reqwest::blocking::Client,
    base: &str,
    server: &mut Child,
    dir: &Path,
) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if let Some(status) = server.try_wait().unwrap() {
            // The child's own last words: without them an early exit (a port
            // already taken, a config error) cannot be told apart in CI.
            let stderr = std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default();
            let tail: String = stderr
                .chars()
                .rev()
                .take(2000)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            panic!(
                "tinycloud exited before becoming healthy: {status}\n--- stderr tail ---\n{tail}"
            );
        }
        if let Ok(response) = client.get(format!("{base}/healthz")).send() {
            if response.status().is_success() {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("tinycloud did not become healthy within 60s");
}

/// Production runs `TINYCLOUD_LOG_LEVEL=normal`.
#[test]
fn production_logs_carry_neither_signed_kv_tickets_nor_space_ids() {
    assert_request_data_stays_out_of_logs(&[]);
}

#[test]
fn debug_logs_carry_no_request_data() {
    assert_request_data_stays_out_of_logs(&[("TINYCLOUD_LOG_LEVEL", "debug")]);
}

#[test]
fn trace_logs_carry_no_request_data() {
    assert_request_data_stays_out_of_logs(&[("RUST_LOG", "trace")]);
}

fn assert_request_data_stays_out_of_logs(extra_env: &[(&str, &str)]) {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");

    let ticket = marker("tc961ticket");
    let wallet = uuid::Uuid::new_v4().simple().to_string() + "00000000";
    let space = format!("tinycloud:pkh:eip155:1:0x{wallet}:default");
    let key = marker("tc961key");
    let hook_ticket = marker("tc961hookticket");
    let bearer = marker("tc961bearer");
    let webhook_secret = marker("tc3123secret");
    let header_value = marker("tc3123header");

    let mut command = Command::new(env!("CARGO_BIN_EXE_tinycloud-node"));
    // Start from no inherited node configuration, so the child can only touch
    // the temporary directory (an inherited TINYCLOUD_STORAGE__DATABASE would
    // otherwise be migrated) and only the log settings below apply.
    for (name, _) in std::env::vars_os() {
        let name_str = name.to_string_lossy();
        if name_str.starts_with("TINYCLOUD_")
            || name_str.starts_with("ROCKET_")
            || name_str == "RUST_LOG"
        {
            command.env_remove(&name);
        }
    }
    let server = command
        .current_dir(dir.path())
        .env("TINYCLOUD_CONFIG_FILE", dir.path().join("absent.toml"))
        .env("TINYCLOUD_ADDRESS", "127.0.0.1")
        .env("TINYCLOUD_PORT", port.to_string())
        .env("TINYCLOUD_LOG_LEVEL", "normal")
        .env("TINYCLOUD_LOG__FORMAT", "Json")
        .envs(extra_env.iter().copied())
        .env("TINYCLOUD_TELEMETRY__ENABLED", "true")
        .env("TINYCLOUD_PROMETHEUS__PORT", free_port().to_string())
        .env("TINYCLOUD_STORAGE__DATADIR", dir.path().join("data"))
        .env("TINYCLOUD_KEYS__TYPE", "static")
        .env("TINYCLOUD_KEYS__SECRET", STATIC_SECRET)
        .stdin(Stdio::null())
        .stdout(File::create(dir.path().join("stdout.log")).unwrap())
        .stderr(File::create(dir.path().join("stderr.log")).unwrap())
        .spawn()
        .unwrap();
    let mut server = KillOnDrop(server);

    let client = reqwest::blocking::Client::new();
    wait_until_healthy(&client, &base, &mut server.0, dir.path());

    // Matched routes, query strings, and paths no route matches (Rocket logs
    // those separately, at ERROR). The third value is the expected request
    // line: the method as sent and the route template. Rocket answers the
    // HEAD on /signed/kv with the GET route.
    let requests = [
        (
            "GET",
            format!("/signed/kv/{ticket}"),
            "/signed/kv/<ticket_id>",
        ),
        (
            "HEAD",
            format!("/signed/kv/{ticket}"),
            "/signed/kv/<ticket_id>",
        ),
        (
            "GET",
            format!("/signed/kv/{ticket}/unmatched"),
            "<unmatched>",
        ),
        (
            "GET",
            format!("/public/{space}/kv/{key}"),
            "/public/<space_id>/kv/<key..>",
        ),
        (
            "HEAD",
            format!("/public/{space}/kv/{key}"),
            "/public/<space_id>/kv/<key..>",
        ),
        (
            "GET",
            format!("/public/{space}/kv?prefix={key}"),
            "/public/<space_id>/kv?<prefix>",
        ),
        (
            "GET",
            format!("/public/{space}/unmatched/{key}"),
            "<unmatched>",
        ),
        (
            "GET",
            format!("/hooks/events?ticket={hook_ticket}"),
            "/hooks/events?<ticket>",
        ),
    ];
    for (method, path, _) in &requests {
        let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let response = client
            .request(method.clone(), format!("{base}{path}"))
            .bearer_auth(&bearer)
            .send()
            .unwrap();
        assert!(
            !response.status().is_success(),
            "{method} {path} unexpectedly succeeded"
        );
    }

    // TC-3123: webhook registrations whose bodies fail to parse. Rocket's
    // route code logs a failed data guard with the whole raw body, which here
    // holds the webhook secret and custom header values. The body is only
    // parsed once the Authorization header decodes, so each request carries
    // a well-formed (never delegated) invocation; a 422 shows the data guard
    // itself refused the body.
    let invocation = webhook_invocation();
    let webhook_bodies = [
        serde_json::json!({
            "space": space,
            "service": "kv",
            "callbackUrl": "https://example.com/hook",
            "secret": webhook_secret,
            "headers": format!("Bearer {header_value}"),
        }),
        serde_json::json!({
            "space": space,
            "service": "kv",
            "callbackUrl": "https://example.com/hook",
            "secret": webhook_secret,
            "headers": {"Authorization": 5, "X-Api-Key": header_value},
        }),
        serde_json::json!({
            "space": space,
            "service": "kv",
            "abilities": "tinycloud.kv/put",
            "callbackUrl": "https://example.com/hook",
            "secret": webhook_secret,
            "headers": {"Authorization": format!("Bearer {header_value}")},
        }),
    ];
    for body in &webhook_bodies {
        let response = client
            .post(format!("{base}/hooks/webhooks"))
            .header("Authorization", &invocation)
            .json(body)
            .send()
            .unwrap();
        assert_eq!(
            response.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
            "the webhook body must reach the data guard and fail there"
        );
    }

    // Rocket and the request-logging fairing both write before the response
    // is sent; a short pause covers any stdout buffering.
    std::thread::sleep(Duration::from_millis(200));
    drop(server);
    let logs = read_logs(dir.path());

    for (what, needle) in [
        ("signed-KV ticket id", ticket.as_str()),
        ("hook ticket", hook_ticket.as_str()),
        ("space id", space.as_str()),
        ("wallet address", wallet.as_str()),
        ("KV key", key.as_str()),
        ("Authorization header", bearer.as_str()),
        ("webhook secret", webhook_secret.as_str()),
        ("webhook header value", header_value.as_str()),
    ] {
        let leaked: Vec<&str> = logs.lines().filter(|line| line.contains(needle)).collect();
        assert!(
            leaked.is_empty(),
            "the {what} reached the log:\n{}",
            leaked.join("\n")
        );
    }

    // Every request is still logged once, by its method and route template.
    let request_events: Vec<serde_json::Value> = logs
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| {
            event["target"] == "tinycloud::request" && event["fields"]["route"] != "/healthz"
        })
        .map(|event| event["fields"].clone())
        .collect();
    for (method, path, route) in &requests {
        assert!(
            request_events
                .iter()
                .any(|event| event["method"] == *method && event["route"] == *route),
            "missing {method} {route} event for {path}: {request_events:?}"
        );
    }
    let webhook_events = request_events
        .iter()
        .filter(|event| {
            event["method"] == "POST"
                && event["route"] == "/hooks/webhooks"
                && event["status"] == 422
        })
        .count();
    assert_eq!(
        webhook_events,
        webhook_bodies.len(),
        "missing POST /hooks/webhooks events: {request_events:?}"
    );
    assert_eq!(
        request_events.len(),
        requests.len() + webhook_bodies.len(),
        "expected one event per request: {request_events:?}"
    );
}

/// A well-formed `Authorization` invocation from a fixed synthetic key. Only
/// the request guard decodes it, so the node never needs its delegation.
fn webhook_invocation() -> String {
    use k256::ecdsa::SigningKey;
    use sha3::{Digest, Keccak256};
    use tinycloud_auth::{resource::SpaceId, ssi::dids::DIDBuf};
    use tinycloud_sdk_wasm::session::{
        complete_session_setup, prepare_session, SessionConfig, SignedSession,
    };

    let key = SigningKey::from_bytes(&[7; 32].into()).unwrap();
    let public = key.verifying_key().to_encoded_point(false);
    let address: [u8; 20] = Keccak256::digest(&public.as_bytes()[1..])[12..]
        .try_into()
        .unwrap();
    let lower = hex::encode(address);
    let hash = Keccak256::digest(lower.as_bytes());
    let checksummed: String = lower
        .chars()
        .enumerate()
        .map(|(i, c)| {
            let nibble = (hash[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0x0f;
            if c.is_ascii_alphabetic() && nibble >= 8 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect();
    let did: DIDBuf = format!("did:pkh:eip155:1:0x{checksummed}").parse().unwrap();
    let space = SpaceId::new(did, "default".parse().unwrap()).unwrap();
    let now = time::OffsetDateTime::now_utc();
    let prepared = prepare_session(SessionConfig {
        abilities: std::collections::HashMap::from([(
            "kv".parse().unwrap(),
            std::collections::HashMap::from([(
                "".parse().unwrap(),
                vec!["tinycloud.kv/get".parse().unwrap()],
            )]),
        )]),
        space_abilities: None,
        raw_abilities: std::collections::HashMap::new(),
        address,
        chain_id: 1,
        domain: "localhost".parse().unwrap(),
        issued_at: now.into(),
        space_id: space,
        additional_spaces: None,
        not_before: None,
        expiration_time: (now + time::Duration::hours(1)).into(),
        parents: None,
        jwk: None,
        delegate_uri: None,
        nonce: None,
        invocation_ttl_secs: None,
    })
    .unwrap();
    let (signature, recovery) = key
        .sign_prehash_recoverable(&prepared.siwe.eip191_hash().unwrap())
        .unwrap();
    let mut bytes = [0; 65];
    bytes[..64].copy_from_slice(signature.to_bytes().as_ref());
    bytes[64] = u8::from(recovery) + 27;
    let session = complete_session_setup(SignedSession {
        session: prepared,
        signature: bytes.into(),
    })
    .unwrap();
    session
        .invoke(
            [(
                "kv".parse().unwrap(),
                "".parse().unwrap(),
                None,
                None,
                ["tinycloud.kv/get".parse().unwrap()],
            )],
            None,
        )
        .unwrap()
        .encode()
        .unwrap()
}
