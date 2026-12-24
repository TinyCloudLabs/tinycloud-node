//! Which requests and which peers a node accepts for replication.
use rocket::{
    figment::{providers::Serialized, Figment},
    http::{Header, Status},
    local::asynchronous::Client,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use tinycloud::{
    config::{Config, StaticPeerConfig},
    replicator::Replicator,
};
use tinycloud_auth::{
    ipld_core::cid::Cid,
    resolver::DID_METHODS,
    resource::SpaceId,
    ssi::{
        claims::jwt::NumericDate,
        jwk::{Algorithm, JWK},
        ucan::Payload,
    },
    ucan_capabilities_object::Capabilities,
};
use tinycloud_core::{
    hash::hash,
    host_log::{sign_peer_pull_ucan, HostSigner},
    keys::StaticSecret,
};

const HOST: &str = "tinycloud.space/host";

fn did(key: &JWK) -> String {
    DID_METHODS.generate(key, "key").unwrap().to_string()
}

struct Token<'a> {
    issuer: &'a JWK,
    audience: &'a str,
    resource: String,
    ability: &'a str,
    proof: Vec<Cid>,
    start: Option<i64>,
    end: i64,
}

impl<'a> Token<'a> {
    fn host(issuer: &'a JWK, audience: &'a str, space: &SpaceId) -> Self {
        Self {
            issuer,
            audience,
            resource: format!("{space}/space"),
            ability: HOST,
            proof: vec![],
            start: Some(-5),
            end: 600,
        }
    }

    fn sign(self) -> (String, Cid) {
        let mut caps = Capabilities::<Value>::new();
        caps.with_action(
            self.resource.parse().unwrap(),
            self.ability.parse().unwrap(),
            [BTreeMap::new()],
        );
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let time = |offset: i64| NumericDate::try_from_seconds((now + offset) as f64).unwrap();
        let issuer = did(self.issuer);
        let token = Payload::<Value> {
            issuer: format!("{issuer}#{}", issuer.rsplit(':').next().unwrap())
                .parse()
                .unwrap(),
            audience: self.audience.parse().unwrap(),
            not_before: self.start.map(time),
            expiration: time(self.end),
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            facts: None,
            proof: self.proof,
            attenuation: caps,
        }
        .sign(Algorithm::EdDSA, self.issuer)
        .unwrap()
        .encode()
        .unwrap();
        let cid = hash(token.as_bytes()).to_cid(0x55);
        (token, cid)
    }
}

struct Node {
    client: Client,
    did: String,
    _dir: tempfile::TempDir,
}

impl Node {
    async fn new(seed: u8, peers: Vec<StaticPeerConfig>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.storage.datadir = dir.path().into();
        config.storage.database = Some(format!(
            "sqlite://{}?mode=rwc",
            dir.path().join("node.sqlite").display()
        ));
        config.keys = serde_json::from_value(json!({
            "type": "static",
            "secret": base64::encode_config([seed; 32], base64::URL_SAFE_NO_PAD),
        }))
        .unwrap();
        config.replication.enabled = true;
        config.replication.poll_interval_ms = 3_600_000;
        config.replication.peers = peers;
        let figment = Figment::from(rocket::Config {
            log_level: rocket::config::LogLevel::Off,
            ..rocket::Config::default()
        })
        .merge(Serialized::defaults(&config));
        let rocket = tinycloud::app_with_control(&figment, &config, None)
            .await
            .unwrap();
        Self {
            client: Client::tracked(rocket).await.unwrap(),
            did: StaticSecret::new(vec![seed; 32]).unwrap().node_did(),
            _dir: dir,
        }
    }

    async fn post(&self, route: &'static str, token: &str) {
        let response = self
            .client
            .post(route)
            .header(Header::new("Authorization", token.to_string()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok, "{route}");
    }

    async fn head(&self, space: &SpaceId, token: &str) -> (Status, String) {
        self.get(space, "head", token).await
    }

    async fn get(&self, space: &SpaceId, page: &str, token: &str) -> (Status, String) {
        let response = self
            .client
            .get(format!("/replication/spaces/{space}/{page}"))
            .header(Header::new("Authorization", format!("Bearer {token}")))
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    async fn peers(&self, space: &SpaceId) -> Vec<String> {
        let replicator = self.client.rocket().state::<Replicator>().unwrap();
        let peers = replicator.discover_peers(space).await;
        peers.into_iter().map(|(did, _)| did).collect()
    }
}

fn space_of(owner: &JWK) -> SpaceId {
    format!(
        "tinycloud:{}:default",
        did(owner).strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap()
}

/// The owner's session lets this node and itself host the space, so only the
/// form of a token decides below.
#[tokio::test]
async fn a_peer_request_stands_alone_and_is_short() {
    let node = Node::new(0xA1, vec![]).await;
    let owner = JWK::generate_ed25519().unwrap();
    let peer = JWK::generate_ed25519().unwrap();
    let peer_did = did(&peer);
    let space = space_of(&owner);

    let (approval, approval_cid) = Token::host(&owner, &peer_did, &space).sign();
    node.post("/delegate", &approval).await;
    let mut stored = Token::host(&peer, &node.did, &space);
    stored.proof = vec![approval_cid];
    let (stored, _) = stored.sign();
    node.post("/delegate", &stored).await;

    let request = |start, end| {
        let mut token = Token::host(&peer, &node.did, &space);
        (token.start, token.end) = (start, end);
        token.sign().0
    };
    let (status, body) = node.head(&space, &request(Some(-5), 60)).await;
    assert_eq!(status, Status::Ok, "{body}");
    for page in ["head", "log"] {
        let (status, body) = node.get(&space, page, &request(Some(-5), 295)).await;
        assert_eq!(status, Status::Ok, "{page}: {body}");
    }

    let mut with_parent = Token::host(&peer, &node.did, &space);
    with_parent.proof = vec![approval_cid];
    with_parent.end = 60;
    for (token, case) in [
        (stored, "a stored grant"),
        (with_parent.sign().0, "a short grant with a parent"),
        (request(Some(-5), 296), "a request a second too long"),
        (request(Some(-5), 600), "a long request"),
        (request(Some(-600), 60), "a request signed long ago"),
        (request(None, 60), "a request without a start"),
    ] {
        for page in ["head", "log"] {
            let (status, _) = node.get(&space, page, &token).await;
            assert_eq!(status, Status::Unauthorized, "{page}: {case}");
        }
    }
}

/// The owner's word on a peer wins over this node's own list.
#[tokio::test]
async fn a_listed_peer_stays_out_after_its_approval_is_revoked() {
    let signer = HostSigner::from_seed([0xB2; 32]);
    let peer_did = signer.host_did().to_string();
    let node = Node::new(
        0xB1,
        vec![StaticPeerConfig {
            did: peer_did.clone(),
            url: "http://127.0.0.1:9".to_string(),
            spaces: vec!["*".to_string()],
        }],
    )
    .await;
    let owner = JWK::generate_ed25519().unwrap();
    let space = space_of(&owner);
    let request = || sign_peer_pull_ucan(&signer, &node.did, &space, 60).unwrap();

    // Listed, and nothing said about it by the owner.
    let (hosted, _) = Token::host(&owner, &node.did, &space).sign();
    node.post("/delegate", &hosted).await;
    assert_eq!(node.head(&space, &request()).await.0, Status::Ok);
    assert_eq!(node.peers(&space).await, [peer_did.as_str()]);

    let (approval, approval_cid) = Token::host(&owner, &peer_did, &space).sign();
    node.post("/delegate", &approval).await;
    assert_eq!(node.head(&space, &request()).await.0, Status::Ok);

    let owner_did = did(&owner);
    let mut revoke = Token::host(&owner, &owner_did, &space);
    revoke.resource = format!("urn:cid:{approval_cid}");
    revoke.ability = "tinycloud.delegation/revoke";
    let (revocation, _) = revoke.sign();
    node.post("/revoke", &revocation).await;
    assert_eq!(node.head(&space, &request()).await.0, Status::Forbidden);
    // The peer still learns why, and gets nothing else.
    let (status, body) = node.get(&space, "log", &request()).await;
    assert_eq!(status, Status::Forbidden);
    let signed = base64::encode_config(&revocation, base64::URL_SAFE_NO_PAD);
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body, json!({ "revocations": [signed] }));
    assert!(node.peers(&space).await.is_empty());
    // Other spaces of the same peer are not affected.
    let elsewhere = space_of(&JWK::generate_ed25519().unwrap());
    assert_eq!(node.peers(&elsewhere).await, [peer_did.as_str()]);

    let (again, _) = Token::host(&owner, &peer_did, &space).sign();
    node.post("/delegate", &again).await;
    assert_eq!(node.head(&space, &request()).await.0, Status::Ok);
    assert_eq!(node.peers(&space).await, [peer_did.as_str()]);
}
