//! Two real nodes that become peers because the owner approved both to host
//! the same space: no static peers, no node registry.
mod common;

use anyhow::{Context, Result};
use k256::ecdsa::SigningKey;
use rocket::figment::{providers::Serialized, Figment};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use time::OffsetDateTime;
use tinycloud::config::{Config, StaticPeerConfig};
use tinycloud_auth::{
    authorization::{HeaderEncode, TinyCloudDelegation, TinyCloudRevocation},
    cacaos::{
        siwe::{encode_eip55, Message},
        siwe_cacao::{self, Signature},
    },
    ipld_core::cid::Cid,
    resolver::DID_METHODS,
    resource::SpaceId,
    ssi::{
        claims::jwt::NumericDate,
        jwk::{Algorithm, Base64urlUInt, OctetParams, Params, JWK},
        ucan::Payload as UcanPayload,
    },
    ucan_capabilities_object::Capabilities,
};
use tinycloud_core::{
    hash::hash,
    hlc::{now_ms, HlcStamp},
    host_log::{
        append_host_log_entry, compute_auth_op_hash, sign_peer_pull_ucan,
        sign_peer_registration_ucan, AuthLogPayload, HostSigner, HOST_LOG_KIND_AUTH,
    },
    keys::StaticSecret,
    sea_orm::{ConnectionTrait, Database, DbBackend, Statement},
};
use tinycloud_sdk_wasm::{
    host::{generate_host_siwe_message, siwe_to_delegation_headers, SignedMessage},
    session::{complete_session_setup, prepare_session, SignedSession},
};

/// What the node's own code logs at the production level, from every test in
/// this file.
#[derive(Clone, Default)]
struct Logs(std::sync::Arc<Mutex<Vec<u8>>>);

static LOGS: LazyLock<Logs> = LazyLock::new(|| {
    let logs = Logs::default();
    let collector = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter("off,tinycloud=info,tinycloud_core=info")
        .with_writer(logs.clone())
        .finish();
    tracing::subscriber::set_global_default(collector).expect("the first subscriber");
    logs
});

impl Logs {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logs {
    type Writer = Logs;

    fn make_writer(&'a self) -> Logs {
        self.clone()
    }
}

const HOST: &str = "tinycloud.space/host";
const PEERS: &str = "tinycloud.space/peers";

fn did_and_vm(key: &JWK) -> (String, String) {
    let did = DID_METHODS.generate(key, "key").unwrap().to_string();
    let vm = format!("{did}#{}", did.rsplit(':').next().unwrap());
    (did, vm)
}

fn sign(
    issuer: &JWK,
    audience: &str,
    grants: &[(&str, &str)],
    parents: &[Cid],
) -> Result<(String, Cid)> {
    sign_between(issuer, audience, grants, parents, -15, 120)
}

/// [`sign`], valid from `start` to `end` seconds from now.
fn sign_between(
    issuer: &JWK,
    audience: &str,
    grants: &[(&str, &str)],
    parents: &[Cid],
    start: i64,
    end: i64,
) -> Result<(String, Cid)> {
    let mut caps = Capabilities::<Value>::new();
    for (resource, ability) in grants {
        caps.with_action(
            resource.parse().unwrap(),
            ability.parse().unwrap(),
            [BTreeMap::new()],
        );
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let token = UcanPayload::<Value> {
        issuer: did_and_vm(issuer).1.parse().unwrap(),
        audience: audience.parse().unwrap(),
        not_before: Some(NumericDate::try_from_seconds((now + start) as f64)?),
        expiration: NumericDate::try_from_seconds((now + end) as f64)?,
        nonce: Some(format!("n-{}", rand::random::<u64>())),
        facts: None,
        proof: parents.to_vec(),
        attenuation: caps,
    }
    .sign(Algorithm::EdDSA, issuer)?
    .encode()?;
    let cid = hash(token.as_bytes()).to_cid(0x55);
    Ok((token, cid))
}

/// A grant below `parent`, inside its time.
fn sign_link(issuer: &JWK, audience: &str, grants: &[(&str, &str)], parent: Cid) -> Result<String> {
    Ok(sign_between(issuer, audience, grants, &[parent], 0, 60)?.0)
}

/// The DID and signer of a node that runs no server in the test.
fn identity() -> (String, HostSigner) {
    let secret = StaticSecret::new(rand::random::<[u8; 32]>().to_vec()).unwrap();
    let signer = HostSigner::from_libp2p_keypair(&secret.node_keypair()).unwrap();
    (secret.node_did(), signer)
}

struct Node {
    url: String,
    did: String,
    signer: HostSigner,
    key: JWK,
    db_url: String,
    http: reqwest::Client,
    shutdown: rocket::Shutdown,
    server: tokio::task::JoinHandle<()>,
    _dir: TempDir,
}

impl Node {
    /// A node that knows no peer. Peers at loopback addresses are allowed,
    /// since that is where the other node of a test runs.
    async fn start(configure: impl FnOnce(&mut Config, &str)) -> Result<Node> {
        Self::start_on("127.0.0.1", configure).await
    }

    async fn start_on(ip: &str, configure: impl FnOnce(&mut Config, &str)) -> Result<Node> {
        LazyLock::force(&LOGS);
        let secret: [u8; 32] = rand::random();
        let port = TcpListener::bind((ip, 0))?.local_addr()?.port();
        let url = format!("http://{ip}:{port}");
        let dir = tempfile::tempdir()?;
        let mut config = Config::default();
        config.storage.datadir = dir.path().into();
        let db_url = format!(
            "sqlite://{}?mode=rwc",
            dir.path().join("node.sqlite").display()
        );
        config.storage.database = Some(db_url.clone());
        config.keys = serde_json::from_value(json!({
            "type": "static",
            "secret": base64::encode_config(secret, base64::URL_SAFE_NO_PAD),
        }))?;
        config.replication.enabled = true;
        config.replication.poll_interval_ms = 120;
        config.replication.allow_private_peer_addresses = true;
        config.replication.public_url = Some(url.clone());
        configure(&mut config, &url);
        let figment = Figment::from(rocket::Config {
            address: ip.parse()?,
            port,
            log_level: rocket::config::LogLevel::Off,
            ..rocket::Config::default()
        })
        .merge(Serialized::defaults(&config));
        let ignited = tinycloud::app_with_control(&figment, &config, None)
            .await?
            .ignite()
            .await?;
        let shutdown = ignited.shutdown();
        let server = tokio::spawn(async move {
            let _ = ignited.launch().await;
        });
        let secret = StaticSecret::new(secret.to_vec()).unwrap();
        let raw = secret.node_keypair().try_into_ed25519().unwrap().to_bytes();
        let node = Node {
            url,
            did: secret.node_did(),
            signer: HostSigner::from_libp2p_keypair(&secret.node_keypair()).unwrap(),
            key: JWK::from(Params::OKP(OctetParams {
                curve: "Ed25519".into(),
                public_key: Base64urlUInt(raw[32..].to_vec()),
                private_key: Some(Base64urlUInt(raw[..32].to_vec())),
            })),
            db_url,
            http: reqwest::Client::new(),
            shutdown,
            server,
            _dir: dir,
        };
        wait_for("the node to answer", || async {
            Ok(node
                .http
                .get(format!("{}/healthz", node.url))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success()))
        })
        .await?;
        Ok(node)
    }

    async fn stop(self) {
        self.shutdown.notify();
        let _ = self.server.await;
    }

    /// The number of rows of `rows`, a table with an optional condition.
    async fn count(&self, rows: &str) -> Result<i64> {
        let conn = Database::connect(&self.db_url).await?;
        let sql = format!("SELECT COUNT(*) AS n FROM {rows}");
        let row = conn
            .query_one(Statement::from_string(DbBackend::Sqlite, sql))
            .await?
            .context("count")?;
        Ok(row.try_get("", "n")?)
    }

    async fn post(&self, path: &str, token: &str) -> Result<(u16, String)> {
        let response = self
            .http
            .post(format!("{}{path}", self.url))
            .header("Authorization", token)
            .send()
            .await?;
        Ok((response.status().as_u16(), response.text().await?))
    }

    async fn delegate(&self, token: &str) -> Result<()> {
        let (status, body) = self.post("/delegate", token).await?;
        anyhow::ensure!(status == 200, "delegate: {status} {body}");
        Ok(())
    }

    /// Register `peer` here the way a node does, with any approval.
    async fn register(&self, owner: &Owner, peer: &Node, approval: &str) -> Result<(u16, String)> {
        self.register_linked(owner, peer, approval, None).await
    }

    async fn register_linked(
        &self,
        owner: &Owner,
        peer: &Node,
        approval: &str,
        link: Option<&str>,
    ) -> Result<(u16, String)> {
        self.register_signer(owner, &peer.signer, Some(&peer.url), approval, link)
            .await
    }

    async fn register_signer(
        &self,
        owner: &Owner,
        peer: &HostSigner,
        peer_url: Option<&str>,
        approval: &str,
        link: Option<&str>,
    ) -> Result<(u16, String)> {
        let token =
            sign_peer_registration_ucan(peer, &self.did, &owner.space, peer_url, &self.url, 60)
                .map_err(anyhow::Error::msg)?;
        self.register_token(owner, &token, approval, link).await
    }

    async fn register_token(
        &self,
        owner: &Owner,
        token: &str,
        approval: &str,
        link: Option<&str>,
    ) -> Result<(u16, String)> {
        let encode = |text| base64::encode_config(text, base64::URL_SAFE_NO_PAD);
        let mut shown = json!({ "owner": encode(approval) });
        if let Some(link) = link {
            shown["link"] = json!(encode(link));
        }
        let response = self
            .http
            .post(format!(
                "{}/replication/spaces/{}/peers/register",
                self.url, owner.space
            ))
            .bearer_auth(token)
            .json(&json!({ "approval": shown }))
            .send()
            .await?;
        Ok((response.status().as_u16(), response.text().await?))
    }

    /// Whether this node lets `peer` read the space's log.
    async fn serves(&self, owner: &Owner, peer: &Node) -> Result<u16> {
        self.serves_signer(owner, &peer.signer).await
    }

    async fn serves_signer(&self, owner: &Owner, peer: &HostSigner) -> Result<u16> {
        let token =
            sign_peer_pull_ucan(peer, &self.did, &owner.space, 60).map_err(anyhow::Error::msg)?;
        self.serves_token(owner, &token).await
    }

    async fn serves_token(&self, owner: &Owner, token: &str) -> Result<u16> {
        Ok(self
            .http
            .get(format!(
                "{}/replication/spaces/{}/head",
                self.url, owner.space
            ))
            .bearer_auth(token)
            .send()
            .await?
            .status()
            .as_u16())
    }
}

/// An owner with one space, calling with its own key or with a session.
struct Owner {
    key: JWK,
    /// The owner's grant to the session, when `key` is one.
    proof: Vec<Cid>,
    space: SpaceId,
    space_resource: String,
}

impl Owner {
    fn new() -> Result<Self> {
        let key = JWK::generate_ed25519()?;
        let (did, _) = did_and_vm(&key);
        let space: SpaceId = format!(
            "tinycloud:{}:applications",
            did.strip_prefix("did:").unwrap()
        )
        .parse()?;
        Ok(Self {
            key,
            proof: vec![],
            space_resource: format!("{space}/space"),
            space,
        })
    }

    fn approval(&self, node: &Node) -> Result<(String, Cid)> {
        sign(&self.key, &node.did, &[(&self.space_resource, HOST)], &[])
    }

    /// Approve `node` to host the space and tell only that node.
    async fn host_on(&self, node: &Node) -> Result<(String, Cid)> {
        let approval = self.approval(node)?;
        node.delegate(&approval.0).await?;
        Ok(approval)
    }

    async fn call(
        &self,
        node: &Node,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value)> {
        let (token, _) = sign(
            &self.key,
            &node.did,
            &[(&self.space_resource, PEERS)],
            &self.proof,
        )?;
        call(node, &self.space, method, path, body, &token).await
    }

    async fn connect(&self, from: &Node, to: &Node) -> Result<(u16, Value)> {
        let body = json!({ "url": to.url, "nodeId": to.did });
        self.call(from, reqwest::Method::POST, "/connect", Some(body))
            .await
    }

    async fn peers(&self, node: &Node) -> Result<Vec<Value>> {
        let (status, body) = self.call(node, reqwest::Method::GET, "", None).await?;
        anyhow::ensure!(status == 200, "peers: {status} {body}");
        Ok(body["peers"].as_array().context("peers")?.clone())
    }

    async fn decide(&self, node: &Node, peer: &Node, decision: &str) -> Result<u16> {
        self.decide_did(node, &peer.did, decision).await
    }

    async fn decide_did(&self, node: &Node, peer_did: &str, decision: &str) -> Result<u16> {
        let path = format!("/{peer_did}/{decision}");
        Ok(self.call(node, reqwest::Method::POST, &path, None).await?.0)
    }

    async fn put(&self, node: &Node, key: &str, value: &str) -> Result<()> {
        let resource = format!("{}/kv/{key}", self.space);
        let (token, _) = sign(
            &self.key,
            &node.did,
            &[(&resource, "tinycloud.kv/put")],
            &self.proof,
        )?;
        let response = node
            .http
            .post(format!("{}/invoke", node.url))
            .header("Authorization", token)
            .body(value.to_string())
            .send()
            .await?;
        let status = response.status();
        anyhow::ensure!(
            status.is_success(),
            "put: {status} {}",
            response.text().await?
        );
        Ok(())
    }

    async fn get(&self, node: &Node, key: &str) -> Result<Option<String>> {
        let resource = format!("{}/kv/{key}", self.space);
        let (token, _) = sign(
            &self.key,
            &node.did,
            &[(&resource, "tinycloud.kv/get")],
            &self.proof,
        )?;
        let (status, body) = node.post("/invoke", &token).await?;
        match status {
            200 => Ok(Some(body)),
            404 => Ok(None),
            _ => anyhow::bail!("get: {status} {body}"),
        }
    }

    async fn arrives(&self, node: &Node, key: &str, value: &str) -> Result<()> {
        wait_for(&format!("{key} to arrive"), || async {
            Ok(self.get(node, key).await?.as_deref() == Some(value))
        })
        .await
    }

    async fn cancel(&self, node: &Node, approval: &Cid) -> Result<()> {
        let resource = format!("urn:cid:{approval}");
        let (token, _) = sign(
            &self.key,
            &node.did,
            &[(&resource, "tinycloud.delegation/revoke")],
            &[],
        )?;
        let (status, body) = node.post("/revoke", &token).await?;
        anyhow::ensure!(status == 200, "revoke: {status} {body}");
        Ok(())
    }
}

async fn call(
    node: &Node,
    space: &SpaceId,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
    token: &str,
) -> Result<(u16, Value)> {
    let mut request = node
        .http
        .request(
            method,
            format!("{}/replication/spaces/{space}/peers{path}", node.url),
        )
        .header("Authorization", token);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await?;
    let status = response.status().as_u16();
    let text = response.text().await?;
    let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    Ok((status, value))
}

async fn wait_for<F, Fut>(what: &str, check: F) -> Result<()>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<bool>>,
{
    for _ in 0..200 {
        if check().await? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    anyhow::bail!("timed out waiting for {what}")
}

/// Long enough for several polls (120 ms each) to have run.
async fn several_polls() {
    tokio::time::sleep(Duration::from_millis(1500)).await;
}

/// The main flow: A has never heard of B. The owner approves B to host the
/// space and asks B to connect to A. Data written on either then reaches the
/// other, and each lists the other as a peer.
#[tokio::test]
async fn an_approved_node_registers_and_both_nodes_work_together() -> Result<()> {
    let (a, b) = tokio::try_join!(Node::start(|_, _| {}), Node::start(|_, _| {}))?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    owner.put(&a, "from-a", "one").await?;
    owner.host_on(&b).await?;
    owner.put(&b, "from-b", "two").await?;

    // Being approved at B alone connects nothing.
    several_polls().await;
    assert_eq!(owner.get(&a, "from-b").await?, None);
    assert_eq!(owner.get(&b, "from-a").await?, None);
    assert_eq!(a.serves(&owner, &b).await?, 403);

    let (status, answer) = owner.connect(&b, &a).await?;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["nodeId"], json!(a.did));
    assert_eq!(answer["status"], json!("active"));
    assert_eq!(answer["twoWay"], json!(true));

    owner.arrives(&b, "from-a", "one").await?;
    owner.arrives(&a, "from-b", "two").await?;
    // And it keeps working for later changes.
    owner.put(&a, "later", "three").await?;
    owner.arrives(&b, "later", "three").await?;

    for (node, other) in [(&a, &b), (&b, &a)] {
        let peers = owner.peers(node).await?;
        assert_eq!(peers.len(), 1, "{peers:?}");
        assert_eq!(peers[0]["nodeId"], json!(other.did));
        assert_eq!(peers[0]["url"], json!(other.url));
        assert_eq!(peers[0]["status"], json!("active"));
        assert_eq!(peers[0]["approvedToHost"], json!(true));
    }

    // Connecting again changes nothing.
    assert_eq!(owner.connect(&b, &a).await?.0, 200);
    assert_eq!(owner.peers(&a).await?.len(), 1);

    a.stop().await;
    b.stop().await;
    Ok(())
}

/// A node without an address of its own still gets the data; the answer says
/// that changes flow one way.
#[tokio::test]
async fn a_node_without_an_address_pulls_only() -> Result<()> {
    let (a, b) = tokio::try_join!(
        Node::start(|_, _| {}),
        Node::start(|config, _| config.replication.public_url = None)
    )?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    owner.host_on(&b).await?;
    owner.put(&a, "from-a", "one").await?;
    owner.put(&b, "from-b", "two").await?;

    let (status, answer) = owner.connect(&b, &a).await?;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["twoWay"], json!(false));
    owner.arrives(&b, "from-a", "one").await?;
    several_polls().await;
    assert_eq!(owner.get(&a, "from-b").await?, None);
    let peers = owner.peers(&a).await?;
    assert_eq!(peers[0]["status"], json!("active"));
    assert!(peers[0].get("url").is_none(), "{peers:?}");

    a.stop().await;
    b.stop().await;
    Ok(())
}

/// Only an approval by the space's owner, for the node that shows it and for
/// this space, is accepted. A refused node is not remembered.
#[tokio::test]
async fn other_approvals_are_refused() -> Result<()> {
    let (a, b, c) = tokio::try_join!(
        Node::start(|_, _| {}),
        Node::start(|_, _| {}),
        Node::start(|_, _| {})
    )?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let stranger = Owner::new()?;

    // Signed by someone else for the owner's space.
    let (forged, _) = sign(&stranger.key, &b.did, &[(&owner.space_resource, HOST)], &[])?;
    // Signed by the owner for another node.
    let (for_c, _) = owner.approval(&c)?;
    // Signed by the stranger for the stranger's space.
    let (other_space, _) = stranger.approval(&b)?;
    // Signed by the owner, but not a hosting approval.
    let (reader, _) = sign(
        &owner.key,
        &b.did,
        &[(&format!("{}/kv/items", owner.space), "tinycloud.kv/get")],
        &[],
    )?;
    // Changed after signing.
    let (good, _) = owner.approval(&b)?;
    let mut tampered = good.clone().into_bytes();
    let last = tampered.len() - 10;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered)?;

    for (name, approval) in [
        ("forged", &forged),
        ("for another node", &for_c),
        ("other space", &other_space),
        ("reader", &reader),
        ("tampered", &tampered),
        ("garbage", &"nonsense".to_string()),
    ] {
        let (status, body) = a.register(&owner, &b, approval).await?;
        assert_eq!(status, 403, "{name}: {body}");
    }
    assert!(owner.peers(&a).await?.is_empty());
    assert_eq!(a.serves(&owner, &b).await?, 403);

    // A space this node does not host is not created by a registration.
    let (status, body) = a.register(&stranger, &b, &other_space).await?;
    assert_eq!(status, 404, "{body}");

    // The same node with the right approval gets in.
    let (status, body) = a.register(&owner, &b, &good).await?;
    assert_eq!(status, 200, "{body}");
    assert_eq!(a.serves(&owner, &b).await?, 200);

    a.stop().await;
    b.stop().await;
    c.stop().await;
    Ok(())
}

/// Cancelling the hosting approval ends the peer relation where the
/// cancellation arrives, and the same approval does not bring it back.
#[tokio::test]
async fn a_cancelled_approval_stops_the_peer() -> Result<()> {
    let (a, b) = tokio::try_join!(Node::start(|_, _| {}), Node::start(|_, _| {}))?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let (approval, cid) = owner.host_on(&b).await?;
    owner.put(&a, "before", "one").await?;
    assert_eq!(owner.connect(&b, &a).await?.0, 200);
    owner.arrives(&b, "before", "one").await?;

    owner.cancel(&a, &cid).await?;
    assert_eq!(a.serves(&owner, &b).await?, 403);
    owner.put(&a, "after", "two").await?;
    several_polls().await;
    assert!(!matches!(owner.get(&b, "after").await, Ok(Some(_))));
    let peers = owner.peers(&a).await?;
    assert_eq!(peers[0]["approvedToHost"], json!(false));
    assert_eq!(peers[0]["status"], json!("cancelled"));

    let (status, body) = a.register(&owner, &b, &approval).await?;
    assert_eq!(status, 403, "{body}");

    a.stop().await;
    b.stop().await;
    Ok(())
}

/// When the owner approved a node's key for the space, as the SDK does, that
/// key's link admits exactly the node it names, and cancelling the approval
/// ends the link.
#[tokio::test]
async fn a_link_admits_only_the_node_the_approved_key_names() -> Result<()> {
    let (a, b, c) = tokio::try_join!(
        Node::start(|_, _| {}),
        Node::start(|_, _| {}),
        Node::start(|_, _| {})
    )?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let host = [(owner.space_resource.as_str(), HOST)];
    let (space_key, other_key) = (JWK::generate_ed25519()?, JWK::generate_ed25519()?);
    let (approval, cid) = sign(&owner.key, &did_and_vm(&space_key).0, &host, &[])?;
    let (_, unrelated) = sign(&owner.key, &did_and_vm(&space_key).0, &host, &[])?;

    let kv = format!("{}/kv/items", owner.space);
    let wide = [host[0], (kv.as_str(), "tinycloud.kv/get")];
    let link = |key, node: &Node, grants, parent| -> Result<String> {
        sign_link(key, &node.did, grants, parent)
    };
    for (name, link) in [
        ("signed by another key", link(&other_key, &b, &host, cid)?),
        ("for another node", link(&space_key, &c, &host, cid)?),
        (
            "for another approval",
            link(&space_key, &b, &host, unrelated)?,
        ),
        ("grants more", link(&space_key, &b, &wide, cid)?),
    ] {
        let (status, body) = a
            .register_linked(&owner, &b, &approval, Some(&link))
            .await?;
        assert_eq!(status, 403, "{name}: {body}");
    }
    assert_eq!(a.register(&owner, &b, &approval).await?.0, 403);
    assert!(owner.peers(&a).await?.is_empty());

    let good = link(&space_key, &b, &host, cid)?;
    let (status, body) = a
        .register_linked(&owner, &b, &approval, Some(&good))
        .await?;
    assert_eq!(status, 200, "{body}");
    assert_eq!(a.serves(&owner, &b).await?, 200);
    assert_eq!(a.serves(&owner, &c).await?, 403);

    owner.cancel(&a, &cid).await?;
    assert_eq!(a.serves(&owner, &b).await?, 403);
    let (status, body) = a
        .register_linked(&owner, &b, &approval, Some(&good))
        .await?;
    assert_eq!(status, 403, "{body}");

    a.stop().await;
    b.stop().await;
    c.stop().await;
    Ok(())
}

/// Cancelling the approval of a node's key for the space ends what this node's
/// own list allows, also when the node never registered here.
#[tokio::test]
async fn a_listed_node_stays_out_after_its_keys_approval_is_cancelled() -> Result<()> {
    let b = Node::start(|_, _| {}).await?;
    let listed = StaticPeerConfig {
        did: b.did.clone(),
        url: b.url.clone(),
        spaces: vec!["*".to_string()],
    };
    let a = Node::start(|config, _| config.replication.peers = vec![listed]).await?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    assert_eq!(a.serves(&owner, &b).await?, 200);

    let host = [(owner.space_resource.as_str(), HOST)];
    let space_key = JWK::generate_ed25519()?;
    let (approval, cid) = sign(&owner.key, &did_and_vm(&space_key).0, &host, &[])?;
    a.delegate(&approval).await?;
    a.delegate(&sign_link(&space_key, &b.did, &host, cid)?)
        .await?;
    owner.cancel(&a, &cid).await?;
    assert_eq!(a.serves(&owner, &b).await?, 403);
    assert_eq!(a.count("replication_peer").await?, 0);

    a.delegate(&owner.approval(&b)?.0).await?;
    assert_eq!(a.serves(&owner, &b).await?, 200);

    a.stop().await;
    b.stop().await;
    Ok(())
}

/// Peers that accept a connection and never answer hold up neither another
/// owner's space nor its peers.
#[tokio::test]
async fn a_silent_peer_does_not_hold_up_other_spaces() -> Result<()> {
    // The listener's backlog accepts connections that nobody ever reads.
    let silent = TcpListener::bind("127.0.0.1:0")?;
    let silent_url = format!("http://{}", silent.local_addr()?);
    let (a, b, dead) = tokio::try_join!(
        Node::start(|_, _| {}),
        Node::start(|_, _| {}),
        Node::start(|_, _| {})
    )?;
    let dead = Node {
        url: silent_url,
        ..dead
    };
    for _ in 0..3 {
        let other = Owner::new()?;
        other.host_on(&a).await?;
        let (approval, _) = other.approval(&dead)?;
        assert_eq!(a.register(&other, &dead, &approval).await?.0, 200);
    }
    several_polls().await;

    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    owner.host_on(&b).await?;
    owner.put(&b, "from-b", "two").await?;
    assert_eq!(owner.connect(&b, &a).await?.0, 200);
    // `arrives` gives up after about 10 s; a silent peer takes 30 s.
    owner.arrives(&a, "from-b", "two").await?;

    a.stop().await;
    b.stop().await;
    dead.stop().await;
    Ok(())
}

/// Two nodes share several spaces. Cancelling some of them, which the other
/// node still asks for, does not slow down the one that stays.
#[tokio::test]
async fn cancelled_spaces_do_not_slow_down_another_one() -> Result<()> {
    let (a, b) = tokio::try_join!(Node::start(|_, _| {}), Node::start(|_, _| {}))?;
    let mut cancelled = Vec::new();
    for _ in 0..6 {
        let owner = Owner::new()?;
        owner.host_on(&a).await?;
        let (_, approval) = owner.host_on(&b).await?;
        assert_eq!(owner.connect(&b, &a).await?.0, 200);
        cancelled.push((owner, approval));
    }
    let stays = Owner::new()?;
    stays.host_on(&a).await?;
    stays.host_on(&b).await?;
    assert_eq!(stays.connect(&b, &a).await?.0, 200);
    stays.put(&a, "before", "one").await?;
    stays.arrives(&b, "before", "one").await?;

    for (owner, approval) in &cancelled {
        owner.cancel(&a, approval).await?;
    }
    // B has been refused for the others several times by now.
    several_polls().await;
    for key in ["first", "second", "third"] {
        stays.put(&a, key, "two").await?;
        // `arrives` gives up after about 10 s.
        stays.arrives(&b, key, "two").await?;
    }

    a.stop().await;
    b.stop().await;
    Ok(())
}

/// The optional second step: B waits at A until the owner accepts it there.
/// B cannot accept itself.
#[tokio::test]
async fn a_node_waits_for_the_owner_when_approval_is_required() -> Result<()> {
    let (a, b) = tokio::try_join!(
        Node::start(|config, _| config.replication.require_peer_approval = true),
        Node::start(|_, _| {})
    )?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let (approval, approval_cid) = owner.host_on(&b).await?;
    owner.put(&a, "from-a", "one").await?;
    owner.put(&b, "from-b", "two").await?;

    let (status, answer) = owner.connect(&b, &a).await?;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["status"], json!("pending"));
    several_polls().await;
    assert_eq!(a.serves(&owner, &b).await?, 403);
    assert_eq!(owner.get(&b, "from-a").await?, None);
    assert_eq!(owner.get(&a, "from-b").await?, None);

    // The owner sees who asked.
    let peers = owner.peers(&a).await?;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0]["nodeId"], json!(b.did));
    assert_eq!(peers[0]["status"], json!("pending"));

    // Asking again does not let B in, and neither does B's own permission to
    // host, with or without the owner's approval behind it.
    let (status, body) = a.register(&owner, &b, &approval).await?;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"pending\""), "{body}");
    for ability in [HOST, PEERS] {
        for proof in [vec![], vec![approval_cid]] {
            let (token, _) = sign(&b.key, &a.did, &[(&owner.space_resource, ability)], &proof)?;
            let path = format!("/{}/approve", b.did);
            let (status, body) =
                call(&a, &owner.space, reqwest::Method::POST, &path, None, &token).await?;
            assert!(status == 401 || status == 403, "{ability}: {status} {body}");
        }
    }
    assert_eq!(owner.peers(&a).await?[0]["status"], json!("pending"));

    // The owner accepts; both directions start.
    assert_eq!(owner.decide(&a, &b, "approve").await?, 204);
    owner.arrives(&b, "from-a", "one").await?;
    owner.arrives(&a, "from-b", "two").await?;

    a.stop().await;
    b.stop().await;
    Ok(())
}

/// A blocked node gets nothing although its hosting approval is still valid,
/// and registering again does not unblock it.
#[tokio::test]
async fn a_blocked_node_stays_out_until_the_owner_accepts_it() -> Result<()> {
    let (a, b) = tokio::try_join!(Node::start(|_, _| {}), Node::start(|_, _| {}))?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let (approval, _) = owner.host_on(&b).await?;
    assert_eq!(owner.connect(&b, &a).await?.0, 200);
    assert_eq!(a.serves(&owner, &b).await?, 200);

    assert_eq!(owner.decide(&a, &b, "block").await?, 204);
    assert_eq!(a.serves(&owner, &b).await?, 403);
    owner.put(&b, "from-b", "two").await?;
    several_polls().await;
    assert_eq!(owner.get(&a, "from-b").await?, None);
    assert_eq!(a.register(&owner, &b, &approval).await?.0, 403);
    assert_eq!(owner.peers(&a).await?[0]["status"], json!("blocked"));

    assert_eq!(owner.decide(&a, &b, "approve").await?, 204);
    owner.arrives(&a, "from-b", "two").await?;

    // Unknown peers and actions are errors.
    assert_eq!(owner.decide(&b, &b, "approve").await?, 404);
    assert_eq!(owner.decide(&a, &b, "promote").await?, 404);

    a.stop().await;
    b.stop().await;
    Ok(())
}

/// B refuses to connect when the address belongs to another node, when it
/// is private and that is not allowed, and when the caller is not the owner.
#[tokio::test]
async fn connect_checks_the_address_and_the_caller() -> Result<()> {
    let (a, b, strict) = tokio::try_join!(
        Node::start(|_, _| {}),
        Node::start(|_, _| {}),
        Node::start(|config, _| {
            config.replication.allow_private_peer_addresses = false;
            config.replication.public_url = None;
        })
    )?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    owner.host_on(&b).await?;
    owner.host_on(&strict).await?;

    let body = json!({ "url": a.url, "nodeId": strict.did });
    let (status, answer) = owner
        .call(&b, reqwest::Method::POST, "/connect", Some(body))
        .await?;
    assert_eq!(status, 409, "{answer}");
    let (status, answer) = owner.connect(&b, &b).await?;
    assert_eq!(status, 400, "{answer}");
    let (status, answer) = owner.connect(&strict, &a).await?;
    assert_eq!(status, 400, "{answer}");

    let stranger = JWK::generate_ed25519()?;
    let (token, _) = sign(&stranger, &b.did, &[(&owner.space_resource, PEERS)], &[])?;
    for (method, path, body) in [
        (reqwest::Method::GET, "", None),
        (
            reqwest::Method::POST,
            "/connect",
            Some(json!({ "url": a.url })),
        ),
    ] {
        let (status, answer) = call(&b, &owner.space, method, path, body, &token).await?;
        assert!(status == 401 || status == 403, "{path}: {status} {answer}");
    }
    assert!(owner.peers(&a).await?.is_empty());
    assert!(owner.peers(&b).await?.is_empty());

    a.stop().await;
    b.stop().await;
    strict.stop().await;
    Ok(())
}

/// Each token does one thing: a registration reads nothing, a read registers
/// nothing, and a stored grant is no request.
#[tokio::test]
async fn a_peer_token_is_good_for_one_purpose() -> Result<()> {
    let a = Node::start(|_, _| {}).await?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let host = [(owner.space_resource.as_str(), HOST)];
    let (did, signer) = identity();
    let (approval, _) = sign(&owner.key, &did, &host, &[])?;
    let (status, body) = a
        .register_signer(&owner, &signer, None, &approval, None)
        .await?;
    assert_eq!(status, 200, "{body}");
    assert_eq!(a.serves_signer(&owner, &signer).await?, 200);

    let registration =
        |to: &str| sign_peer_registration_ucan(&signer, &a.did, &owner.space, None, to, 60);
    let read = sign_peer_pull_ucan(&signer, &a.did, &owner.space, 60).unwrap();
    assert_eq!(
        a.serves_token(&owner, &registration(&a.url).unwrap())
            .await?,
        403
    );
    assert_eq!(
        a.register_token(&owner, &read, &approval, None).await?.0,
        403
    );
    // Sent to another address than A's own.
    let (status, body) = a
        .register_token(
            &owner,
            &registration("https://elsewhere.example").unwrap(),
            &approval,
            None,
        )
        .await?;
    assert_eq!(status, 421, "{body}");

    // A grant from the key the owner approved to this node, as a node stores
    // one, does not read the space, and neither does a long-lived token.
    let key = JWK::generate_ed25519()?;
    let (_, parent) = sign(&owner.key, &did_and_vm(&key).0, &host, &[])?;
    let (grant, _) = sign(&key, &a.did, &host, &[parent])?;
    assert_eq!(a.serves_token(&owner, &grant).await?, 401);
    let (approved_did, _) = did_and_vm(&key);
    a.delegate(&sign(&owner.key, &approved_did, &host, &[])?.0)
        .await?;
    let (short, _) = sign(&key, &a.did, &host, &[])?;
    assert_eq!(a.serves_token(&owner, &short).await?, 200);
    let (long, _) = sign_between(&key, &a.did, &host, &[], -15, 3600)?;
    assert_eq!(a.serves_token(&owner, &long).await?, 401);

    a.stop().await;
    Ok(())
}

/// An approval and its link must both be valid now.
#[tokio::test]
async fn approvals_outside_their_time_are_refused() -> Result<()> {
    let a = Node::start(|_, _| {}).await?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let host = [(owner.space_resource.as_str(), HOST)];
    let (did, signer) = identity();
    for (start, end) in [(-120, -60), (60, 120)] {
        let (approval, _) = sign_between(&owner.key, &did, &host, &[], start, end)?;
        let (status, body) = a
            .register_signer(&owner, &signer, None, &approval, None)
            .await?;
        assert_eq!(status, 403, "{start}..{end}: {body}");

        let key = JWK::generate_ed25519()?;
        let (approval, cid) = sign(&owner.key, &did_and_vm(&key).0, &host, &[])?;
        let (link, _) = sign_between(&key, &did, &host, &[cid], start, end)?;
        let (status, body) = a
            .register_signer(&owner, &signer, None, &approval, Some(&link))
            .await?;
        assert_eq!(status, 403, "link {start}..{end}: {body}");
    }
    assert!(owner.peers(&a).await?.is_empty());

    // It ends by itself, too.
    let (approval, _) = sign_between(&owner.key, &did, &host, &[], -15, 3)?;
    let (status, body) = a
        .register_signer(&owner, &signer, None, &approval, None)
        .await?;
    assert_eq!(status, 200, "{body}");
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(a.serves_signer(&owner, &signer).await?, 403);
    assert_eq!(owner.peers(&a).await?[0]["status"], json!("cancelled"));

    a.stop().await;
    Ok(())
}

#[derive(Clone)]
struct Impostor {
    node_id: String,
    register_answer: Value,
}

#[rocket::get("/info")]
fn impostor_info(state: &rocket::State<Impostor>) -> Value {
    json!({ "nodeId": state.node_id, "features": ["peer-registration-v1"] })
}

#[rocket::post("/replication/spaces/<_>/peers/register")]
fn impostor_register(state: &rocket::State<Impostor>) -> Value {
    state.register_answer.clone()
}

/// B only remembers the node that really runs at the address it was given:
/// neither one that passes messages on to A, nor one that shows A's approval.
#[tokio::test]
async fn nobody_can_stand_in_for_another_node() -> Result<()> {
    let (a, b) = tokio::try_join!(Node::start(|_, _| {}), Node::start(|_, _| {}))?;
    let owner = Owner::new()?;
    let (a_approval, _) = owner.host_on(&a).await?;
    owner.host_on(&b).await?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let between = format!("http://{}", listener.local_addr()?);
    let target = a.url.trim_start_matches("http://").to_string();
    let relay = tokio::spawn(async move {
        while let Ok((mut from, _)) = listener.accept().await {
            let target = target.clone();
            tokio::spawn(async move {
                if let Ok(mut to) = tokio::net::TcpStream::connect(target).await {
                    let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
                }
            });
        }
    });
    let connect = |url: String| {
        let body = json!({ "url": url });
        owner.call(&b, reqwest::Method::POST, "/connect", Some(body))
    };
    let (status, answer) = connect(between).await?;
    assert_eq!(status, 502, "{answer}");
    assert!(answer.to_string().contains("different address"), "{answer}");
    relay.abort();

    let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
    let (_, other) = identity();
    let forged = tinycloud_core::host_log::sign_peer_answer_ucan(
        &other,
        &b.did,
        &owner.space,
        "another registration",
        "active",
        60,
    )
    .map_err(anyhow::Error::msg)?;
    let impostor = rocket::custom(rocket::Config {
        port,
        address: "127.0.0.1".parse()?,
        log_level: rocket::config::LogLevel::Off,
        ..rocket::Config::default()
    })
    .manage(Impostor {
        node_id: a.did.clone(),
        register_answer: json!({
            "nodeId": a.did,
            "status": "active",
            "approval": { "owner": base64::encode_config(&a_approval, base64::URL_SAFE_NO_PAD) },
            "answer": forged,
        }),
    })
    .mount("/", rocket::routes![impostor_info, impostor_register])
    .ignite()
    .await?;
    let shutdown = impostor.shutdown();
    let server = tokio::spawn(impostor.launch());
    let url = format!("http://127.0.0.1:{port}");
    wait_for("the impostor to answer", || async {
        Ok(reqwest::get(format!("{url}/info")).await.is_ok())
    })
    .await?;
    let (status, answer) = connect(url.clone()).await?;
    assert_eq!(status, 502, "{answer}");
    assert!(answer.to_string().contains("not signed"), "{answer}");
    shutdown.notify();
    let _ = server.await;

    assert!(owner.peers(&a).await?.is_empty());
    assert!(owner.peers(&b).await?.is_empty());
    assert_eq!(owner.connect(&b, &a).await?.0, 200);

    a.stop().await;
    b.stop().await;
    Ok(())
}

/// Blocking a node also blocks the key the owner approved for it, so the key
/// lets no other node in. Accepting the node takes both back.
#[tokio::test]
async fn a_block_covers_the_approved_key() -> Result<()> {
    let a = Node::start(|_, _| {}).await?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let host = [(owner.space_resource.as_str(), HOST)];
    let key = JWK::generate_ed25519()?;
    let (key_did, _) = did_and_vm(&key);
    let (approval, cid) = sign(&owner.key, &key_did, &host, &[])?;
    let ((first_did, first), (second_did, second)) = (identity(), identity());
    let link = |did: &str| -> Result<String> { sign_link(&key, did, &host, cid) };
    let (first_link, second_link) = (link(&first_did)?, link(&second_did)?);
    let register = |signer, link| a.register_signer(&owner, signer, None, &approval, link);

    assert_eq!(register(&first, Some(&first_link)).await?.0, 200);
    let peers = owner.peers(&a).await?;
    assert_eq!(peers[0]["nodeId"], json!(first_did));
    assert_eq!(peers[0]["approvedAs"], json!(key_did));

    assert_eq!(owner.decide_did(&a, &first_did, "block").await?, 204);
    let peers = owner.peers(&a).await?;
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0]["status"], json!("blocked"));
    assert_eq!(register(&first, Some(&first_link)).await?.0, 403);
    assert_eq!(register(&second, Some(&second_link)).await?.0, 403);
    // Also when the grant arrives another way.
    a.delegate(&second_link).await?;
    assert_eq!(a.serves_signer(&owner, &second).await?, 403);

    assert_eq!(owner.decide_did(&a, &first_did, "approve").await?, 204);
    assert_eq!(a.serves_signer(&owner, &first).await?, 200);
    assert_eq!(register(&second, Some(&second_link)).await?.0, 200);
    assert_eq!(a.serves_signer(&owner, &second).await?, 200);

    // A node that never showed up can be blocked in advance.
    let (did, signer) = identity();
    assert_eq!(owner.decide_did(&a, &did, "approve").await?, 404);
    assert_eq!(
        owner.decide_did(&a, "did:key:nonsense", "block").await?,
        404
    );
    assert_eq!(owner.decide_did(&a, &did, "block").await?, 204);
    let (direct, _) = sign(&owner.key, &did, &host, &[])?;
    let (status, body) = a
        .register_signer(&owner, &signer, None, &direct, None)
        .await?;
    assert_eq!(status, 403, "{body}");

    a.stop().await;
    Ok(())
}

/// One approval cannot fill the space's peer list or its turn to register,
/// and another space is not affected.
#[tokio::test]
async fn one_approval_gets_a_bounded_share() -> Result<()> {
    let a = Node::start(|_, _| {}).await?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let host = [(owner.space_resource.as_str(), HOST)];
    let key = JWK::generate_ed25519()?;
    let (approval, cid) = sign(&owner.key, &did_and_vm(&key).0, &host, &[])?;
    let mut taken = 0;
    let mut last = String::new();
    // Ten at once, then more only as time passes.
    let refused = loop {
        let (did, signer) = identity();
        let link = sign_link(&key, &did, &host, cid)?;
        let (status, body) = a
            .register_signer(&owner, &signer, None, &approval, Some(&link))
            .await?;
        if status != 200 {
            break (status, body);
        }
        last = did;
        taken += 1;
        assert!(taken < 60, "never refused");
    };
    assert_eq!(refused.0, 429, "after {taken}: {}", refused.1);
    assert!(taken >= 10, "{taken}");
    let peers = owner.peers(&a).await?;
    assert_eq!(peers.len(), 4, "{peers:?}");
    assert!(peers.iter().any(|peer| peer["nodeId"] == json!(last)));

    let other = Owner::new()?;
    other.host_on(&a).await?;
    for owner in [&owner, &other] {
        let (did, signer) = identity();
        let (approval, _) = sign(&owner.key, &did, &[(&owner.space_resource, HOST)], &[])?;
        let (status, body) = a
            .register_signer(owner, &signer, None, &approval, None)
            .await?;
        assert_eq!(status, 200, "{body}");
    }

    a.stop().await;
    Ok(())
}

/// A key the owner approved, with the approval.
struct ApprovedKey {
    key: JWK,
    did: String,
    approval: String,
    cid: Cid,
}

impl ApprovedKey {
    /// A key `owner` approved as a host, known to `node`.
    async fn on(node: &Node, owner: &Owner) -> Result<Self> {
        let key = JWK::generate_ed25519()?;
        let (did, _) = did_and_vm(&key);
        let host = [(owner.space_resource.as_str(), HOST)];
        let (approval, cid) = sign(&owner.key, &did, &host, &[])?;
        node.delegate(&approval).await?;
        Ok(Self {
            key,
            did,
            approval,
            cid,
        })
    }

    /// Passes hosting on to `audience`.
    fn link(&self, owner: &Owner, audience: &str) -> Result<String> {
        let host = [(owner.space_resource.as_str(), HOST)];
        sign_link(&self.key, audience, &host, self.cid)
    }
}

/// Also when a key between the approved one and the node holds a grant that
/// names something else as well.
#[tokio::test]
async fn a_block_covers_the_approved_key_through_any_grant() -> Result<()> {
    let a = Node::start(|_, _| {}).await?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let approved = ApprovedKey::on(&a, &owner).await?;
    let own = format!(
        "tinycloud:{}:own/kv/x",
        approved.did.strip_prefix("did:").unwrap()
    );
    let host = owner.space_resource.as_str();
    let mut nodes = Vec::new();
    for _ in 0..2 {
        let between = JWK::generate_ed25519()?;
        let grants = [(host, HOST), (own.as_str(), "tinycloud.kv/get")];
        let (mixed, mixed_cid) = sign_between(
            &approved.key,
            &did_and_vm(&between).0,
            &grants,
            &[approved.cid],
            0,
            100,
        )?;
        a.delegate(&mixed).await?;
        let (did, signer) = identity();
        a.delegate(&sign_link(&between, &did, &[(host, HOST)], mixed_cid)?)
            .await?;
        assert_eq!(a.serves_signer(&owner, &signer).await?, 200);
        nodes.push((did, signer));
    }
    let peers = owner.peers(&a).await?;
    for (did, _) in &nodes {
        let peer = peers.iter().find(|peer| peer["nodeId"] == json!(did));
        assert_eq!(peer.context("peer")?["approvedAs"], json!(approved.did));
    }

    assert_eq!(owner.decide_did(&a, &nodes[0].0, "block").await?, 204);
    for (_, signer) in &nodes {
        assert_eq!(a.serves_signer(&owner, signer).await?, 403);
    }
    assert_eq!(owner.decide_did(&a, &nodes[0].0, "approve").await?, 204);
    for (_, signer) in &nodes {
        assert_eq!(a.serves_signer(&owner, signer).await?, 200);
    }

    a.stop().await;
    Ok(())
}

/// A node the owner approved itself keeps its place whatever another approved
/// key grants it, and stays when that key is blocked.
#[tokio::test]
async fn a_node_approved_directly_does_not_depend_on_another_key() -> Result<()> {
    let a = Node::start(|_, _| {}).await?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let (did, signer) = identity();
    let host = [(owner.space_resource.as_str(), HOST)];
    let (direct, _) = sign(&owner.key, &did, &host, &[])?;
    let register = || a.register_signer(&owner, &signer, None, &direct, None);
    assert_eq!(register().await?.0, 200);

    // More grants from the key than are checked at a time.
    let other = ApprovedKey::on(&a, &owner).await?;
    for _ in 0..33 {
        a.delegate(&other.link(&owner, &did)?).await?;
    }
    assert_eq!(register().await?.0, 200);
    for _ in 0..5 {
        let (did, signer) = identity();
        let link = other.link(&owner, &did)?;
        let (status, body) = a
            .register_signer(&owner, &signer, None, &other.approval, Some(&link))
            .await?;
        assert_eq!(status, 200, "{body}");
    }
    let listed = || async {
        let peers = owner.peers(&a).await?;
        let peer = peers.iter().find(|peer| peer["nodeId"] == json!(did));
        peer.cloned().context("listed")
    };
    assert_eq!(listed().await?["approvedAs"], Value::Null);

    assert_eq!(owner.decide_did(&a, &other.did, "block").await?, 204);
    assert_eq!(a.serves_signer(&owner, &signer).await?, 200);
    assert_eq!(register().await?.0, 200);
    assert_eq!(listed().await?["status"], json!("active"));

    // Accepting it again leaves the key blocked.
    assert_eq!(owner.decide_did(&a, &did, "approve").await?, 204);
    let (new_did, new) = identity();
    let link = other.link(&owner, &new_did)?;
    let answer = a
        .register_signer(&owner, &new, None, &other.approval, Some(&link))
        .await?;
    assert_eq!(answer.0, 403, "{}", answer.1);

    a.stop().await;
    Ok(())
}

/// A node blocked before it showed up takes the key it comes with along.
#[tokio::test]
async fn a_block_in_advance_covers_the_key_the_node_shows() -> Result<()> {
    let a = Node::start(|_, _| {}).await?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let key = JWK::generate_ed25519()?;
    let host = [(owner.space_resource.as_str(), HOST)];
    let (approval, cid) = sign(&owner.key, &did_and_vm(&key).0, &host, &[])?;
    let ((first_did, first), (second_did, second)) = (identity(), identity());
    assert_eq!(owner.decide_did(&a, &first_did, "block").await?, 204);
    for (did, signer) in [(&first_did, &first), (&second_did, &second)] {
        let link = sign_link(&key, did, &host, cid)?;
        let (status, body) = a
            .register_signer(&owner, signer, None, &approval, Some(&link))
            .await?;
        assert_eq!(status, 403, "{body}");
        assert_eq!(a.serves_signer(&owner, signer).await?, 403);
    }
    let peers = owner.peers(&a).await?;
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0]["status"], json!("blocked"));

    a.stop().await;
    Ok(())
}

/// The peer list is there only for a space the node hosts.
#[tokio::test]
async fn peers_are_listed_only_for_a_hosted_space() -> Result<()> {
    let a = Node::start(|_, _| {}).await?;
    let owner = Owner::new()?;
    let (status, body) = owner.call(&a, reqwest::Method::GET, "", None).await?;
    assert_eq!(status, 404, "{body}");
    a.stop().await;
    Ok(())
}

/// The log a registered peer keeps for a space makes this node host no other
/// space, and its revocations wait only in the peer's own pending set.
#[tokio::test]
async fn a_peers_log_counts_only_for_its_space() -> Result<()> {
    let (a, b) = tokio::try_join!(Node::start(|_, _| {}), Node::start(|_, _| {}))?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let (_, approval) = owner.host_on(&b).await?;
    assert_eq!(owner.connect(&b, &a).await?.0, 200);

    let other = format!(
        "tinycloud:{}:other/space",
        b.did.strip_prefix("did:").unwrap()
    );
    let grants = [
        (owner.space_resource.as_str(), HOST),
        (other.as_str(), HOST),
    ];
    let (both, both_cid) = sign_between(&b.key, &a.did, &grants, &[approval], 0, 90)?;
    b.delegate(&both).await?;

    let conn = Database::connect(&b.db_url).await?;
    conn.execute_unprepared("PRAGMA foreign_keys=OFF").await?;
    let space = owner.space.to_string();
    let stranger = JWK::generate_ed25519()?;
    for n in 0..3 {
        let target = hash(format!("not stored {n}").as_bytes());
        let resource = format!("urn:cid:{}", target.to_cid(0x55));
        let grants = [(resource.as_str(), "tinycloud.delegation/revoke")];
        let (token, cid) = sign(&stranger, &b.did, &grants, &[])?;
        let raw = TinyCloudRevocation::decode(&token)?.1;
        let id = hash(&raw);
        let id_bytes = Vec::<u8>::from(id);
        conn.execute(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO revocation (id, revoker, revoked, serialization) VALUES (?, ?, ?, ?)",
            [
                id_bytes.clone().into(),
                did_and_vm(&stranger).0.into(),
                Vec::<u8>::from(target).into(),
                raw.into(),
            ],
        ))
        .await?;
        let payload = AuthLogPayload {
            auth_kind: "revocation".into(),
            object_id_hex: hex::encode(&id_bytes),
            cid: cid.to_string(),
        };
        let stamp = HlcStamp {
            l: now_ms(),
            c: 0,
            h: compute_auth_op_hash(&space, "revocation", &id),
        };
        let payload = serde_json::to_string(&payload)?;
        append_host_log_entry(&conn, &b.signer, &space, HOST_LOG_KIND_AUTH, stamp, payload).await?;
    }

    wait_for("the revocations to wait", || async {
        Ok(a.count("peer_pending_auth").await? == 3)
    })
    .await?;
    assert_eq!(a.count("pending_revocation").await?, 0);
    let both_id = hex::encode(Vec::<u8>::from(tinycloud_core::hash::Hash::from(both_cid)));
    let stored = format!("delegation WHERE lower(hex(id)) = '{both_id}'");
    assert_eq!(a.count(&stored).await?, 1);
    assert_eq!(b.count("space WHERE id LIKE '%:other'").await?, 1);
    assert_eq!(a.count("space WHERE id LIKE '%:other'").await?, 0);

    a.stop().await;
    b.stop().await;
    Ok(())
}

/// A node that moved registers again; A then reaches it at the new address
/// at once, although the old one failed.
#[tokio::test]
async fn registering_again_updates_the_address() -> Result<()> {
    let (a, b) = tokio::try_join!(Node::start(|_, _| {}), Node::start(|_, _| {}))?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    let (approval, _) = owner.host_on(&b).await?;
    owner.put(&b, "from-b", "two").await?;
    // B lets A in when it has seen A's approval; it does not pull itself.
    let (a_approval, _) = owner.approval(&a)?;
    b.delegate(&a_approval).await?;

    let gone = format!("http://{}", TcpListener::bind("127.0.0.1:0")?.local_addr()?);
    for (url, status) in [(&gone, 200), (&b.url, 200)] {
        let answer = a
            .register_signer(&owner, &b.signer, Some(url), &approval, None)
            .await?;
        assert_eq!(answer.0, status, "{}", answer.1);
        assert_eq!(owner.peers(&a).await?[0]["url"], json!(url));
        several_polls().await;
    }
    owner.arrives(&a, "from-b", "two").await?;

    a.stop().await;
    b.stop().await;
    Ok(())
}

/// What a peer sends counts against the space's storage limit on the node
/// that stores it.
#[tokio::test]
async fn a_peer_cannot_pass_the_storage_limit() -> Result<()> {
    let (a, b) = tokio::try_join!(
        Node::start(|config, _| config.storage.limit = Some(rocket::data::ByteUnit::Byte(1000))),
        Node::start(|_, _| {})
    )?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    owner.host_on(&b).await?;
    owner.put(&b, "small", "one").await?;
    owner.put(&b, "large", &"x".repeat(5000)).await?;
    owner.put(&b, "after", "two").await?;
    assert_eq!(owner.connect(&b, &a).await?.0, 200);
    owner.arrives(&a, "small", "one").await?;
    several_polls().await;
    assert_eq!(owner.get(&a, "large").await?, None);
    // The rest waits for room, in order.
    assert_eq!(owner.get(&a, "after").await?, None);

    a.stop().await;
    b.stop().await;
    Ok(())
}

/// The owner is told what is missing on the other node.
#[tokio::test]
async fn connect_says_why_the_other_node_refused() -> Result<()> {
    let (off, unnamed, empty, b) = tokio::try_join!(
        Node::start(|config, _| config.replication.enabled = false),
        Node::start(|config, _| config.replication.public_url = None),
        Node::start(|_, _| {}),
        Node::start(|_, _| {})
    )?;
    let owner = Owner::new()?;
    for node in [&off, &unnamed, &b] {
        owner.host_on(node).await?;
    }
    for (node, status, reason) in [
        (&off, 409, "replication is off"),
        (&unnamed, 502, "public_url"),
        (&empty, 502, "does not host this space"),
    ] {
        let (answered, answer) = owner.connect(&b, node).await?;
        assert_eq!(answered, status, "{answer}");
        assert!(answer.to_string().contains(reason), "{answer}");
    }
    assert!(owner.peers(&b).await?.is_empty());

    for node in [off, unnamed, empty, b] {
        node.stop().await;
    }
    Ok(())
}

/// Production logs are public (TC-961): registering, a failed connect and a
/// failed sync are logged without the space, a node or an address.
#[tokio::test]
async fn the_log_names_no_space_node_or_address() -> Result<()> {
    let (a, b) = tokio::try_join!(Node::start(|_, _| {}), Node::start(|_, _| {}))?;
    let owner = Owner::new()?;
    owner.host_on(&a).await?;
    owner.host_on(&b).await?;
    let (status, answer) = owner.connect(&b, &a).await?;
    assert_eq!(status, 200, "{answer}");
    owner.put(&a, "from-a", "one").await?;
    owner.arrives(&b, "from-a", "one").await?;

    // Nothing answers at this address.
    let closed = format!("http://{}", TcpListener::bind("127.0.0.1:0")?.local_addr()?);
    let body = json!({ "url": closed });
    let (status, answer) = owner
        .call(&b, reqwest::Method::POST, "/connect", Some(body))
        .await?;
    assert_eq!(status, 502, "{answer}");

    a.stop().await;
    let logged = |line: &str| LOGS.text().contains(line);
    wait_for("the failed sync", || async {
        Ok(logged("remembered peer sync failed kind=\"connection\""))
    })
    .await?;
    assert!(logged("peer registered"));
    assert!(logged("peer node was not reached"));

    // Also in the lines of the tests that ran so far.
    let logs = LOGS.text();
    for private in [
        "tinycloud:key:",
        "tinycloud:pkh:",
        "z6Mk",
        "0x",
        "://",
        "127.0.0",
    ] {
        let line = logs.lines().find(|line| line.contains(private));
        assert!(line.is_none(), "{private} in the log: {line:?}");
    }

    b.stop().await;
    Ok(())
}

fn wallet_signature(key: &SigningKey, message: &Message) -> Result<[u8; 65]> {
    let hash = message
        .eip191_hash()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let (signature, recovery) = key.sign_prehash_recoverable(&hash)?;
    let mut bytes = [0; 65];
    bytes[..64].copy_from_slice(&signature.to_bytes());
    bytes[64] = recovery.to_byte();
    Ok(bytes)
}

fn authorization(headers: &impl serde::Serialize) -> Result<String> {
    serde_json::to_value(headers)?["Authorization"]
        .as_str()
        .map(str::to_owned)
        .context("Authorization header")
}

/// The main flow as a person has it: the owner is an Ethereum wallet, the
/// approvals are the messages the SDK has it sign to host a space (no end
/// date, for the DID the node hands out), and an app session it granted
/// `tinycloud.space/peers` makes the calls.
async fn a_wallet_owner_connects_two_nodes(a: Node, b: Node) -> Result<()> {
    let wallet = SigningKey::from_bytes(&[0x5a; 32].into())?;
    let public = wallet.verifying_key().to_encoded_point(false);
    let address: [u8; 20] = Keccak256::digest(&public.as_bytes()[1..])[12..].try_into()?;
    let address = encode_eip55(&address);
    let space: SpaceId = format!("tinycloud:pkh:eip155:1:0x{address}:secrets").parse()?;
    let rfc3339 = &time::format_description::well_known::Rfc3339;
    let now = OffsetDateTime::now_utc();
    let issued = (now - time::Duration::minutes(1)).format(rfc3339)?;

    let prepared = prepare_session(serde_json::from_value(json!({
        "abilities": {
            "kv": { "": ["tinycloud.kv/put", "tinycloud.kv/get"] },
            "space": { "": [PEERS] },
        },
        "address": format!("0x{address}"),
        "chainId": 1,
        "domain": "localhost",
        "issuedAt": issued,
        "expirationTime": (now + time::Duration::hours(1)).format(rfc3339)?,
        "spaceId": space,
        "jwk": JWK::generate_ed25519()?,
        "nonce": "peersession",
    }))?)?;
    let signature = wallet_signature(&wallet, &prepared.siwe)?;
    let session = complete_session_setup(SignedSession {
        session: prepared,
        signature: Signature::from(signature),
    })?;
    let mut host_approvals = Vec::new();
    for node in [&a, &b] {
        let peer_id = node
            .http
            .get(format!("{}/peer/generate/{space}", node.url))
            .send()
            .await?
            .text()
            .await?;
        let host = generate_host_siwe_message(serde_json::from_value(json!({
            "address": format!("0x{address}"),
            "chainId": 1,
            "domain": "localhost",
            "issuedAt": issued,
            "spaceId": space,
            "peerId": peer_id,
        }))?)?;
        let signature = wallet_signature(&wallet, &host)?;
        let signed: SignedMessage = serde_json::from_value(json!({
            "siwe": host.to_string(),
            "signature": format!("0x{}", hex::encode(signature)),
        }))?;
        let approval = authorization(&siwe_to_delegation_headers(signed))?;
        node.delegate(&approval).await?;
        let bytes = TinyCloudDelegation::decode(&approval)?.1;
        host_approvals.push((host, hash(&bytes).to_cid(0x55)));
        node.delegate(&authorization(&session.delegation_header)?)
            .await?;
    }

    let owner = Owner {
        key: session.jwk.clone(),
        proof: vec![session.delegation_cid],
        space_resource: format!("{space}/space"),
        space,
    };
    owner.put(&a, "from-a", "one").await?;
    owner.put(&b, "from-b", "two").await?;
    let (status, answer) = owner.connect(&b, &a).await?;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["status"], json!("active"));
    owner.arrives(&b, "from-a", "one").await?;
    owner.arrives(&a, "from-b", "two").await?;
    for (node, other) in [(&a, &b), (&b, &a)] {
        let peers = owner.peers(node).await?;
        assert_eq!(peers.len(), 1, "{peers:?}");
        assert_eq!(peers[0]["nodeId"], json!(other.did));
        assert_eq!(peers[0]["approvedToHost"], json!(true));
        // The owner approved the key each node hands out for the space.
        assert!(peers[0]["approvedAs"].is_string(), "{peers:?}");
    }
    assert_eq!(owner.decide(&a, &b, "block").await?, 204);
    assert_eq!(a.serves(&owner, &b).await?, 403);
    let peers = owner.peers(&a).await?;
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0]["status"], json!("blocked"));
    assert_eq!(owner.decide(&a, &b, "approve").await?, 204);
    assert_eq!(a.serves(&owner, &b).await?, 200);

    // The wallet takes its approval for B back.
    let (mut message, cid) = host_approvals.pop().context("the approval for B")?;
    message.uri = format!("ucan:{cid}").parse()?;
    message.statement = None;
    message.resources.clear();
    let signature = Signature::from(wallet_signature(&wallet, &message)?);
    let revocation = TinyCloudRevocation::Cacao(Box::new(
        siwe_cacao::Payload::from(message).sign::<siwe_cacao::Eip191>(signature),
    ));
    let (status, body) = a.post("/revoke", &revocation.encode()?).await?;
    assert_eq!(status, 200, "{body}");
    assert_eq!(a.serves(&owner, &b).await?, 403);
    assert_eq!(owner.peers(&a).await?[0]["status"], json!("cancelled"));

    a.stop().await;
    b.stop().await;
    Ok(())
}

#[tokio::test]
async fn a_wallet_owner_connects_two_nodes_from_an_app_session() -> Result<()> {
    let (a, b) = tokio::try_join!(Node::start(|_, _| {}), Node::start(|_, _| {}))?;
    a_wallet_owner_connects_two_nodes(a, b).await
}

/// The same with node A on PostgreSQL. Needs `TINYCLOUD_TEST_POSTGRES_URL`,
/// where it uses a schema of its own.
#[tokio::test]
async fn a_wallet_owner_connects_a_postgres_node() -> Result<()> {
    let Some(url) = common::postgres_test_url("a_wallet_owner_connects_a_postgres_node") else {
        return Ok(());
    };
    let schema = format!("peers_{:x}", rand::random::<u64>());
    let admin = Database::connect(&url).await?;
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await?;
    let mut node_url = reqwest::Url::parse(&url)?;
    node_url
        .query_pairs_mut()
        .append_pair("options", &format!("-c search_path={schema}"));
    let (a, b) = tokio::try_join!(
        Node::start(|config, _| config.storage.database = Some(node_url.to_string())),
        // A node never calls the host its own database is on.
        Node::start_on("127.0.0.2", |_, _| {})
    )?;
    let result = a_wallet_owner_connects_two_nodes(a, b).await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await?;
    result
}
