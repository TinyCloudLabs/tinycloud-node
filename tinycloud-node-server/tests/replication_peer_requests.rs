//! Which requests a node accepts for replication.
use rocket::{
    figment::{providers::Serialized, Figment},
    http::{Header, Status},
    local::asynchronous::Client,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use tinycloud::config::Config;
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
    async fn new(seed: u8) -> Self {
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
        let response = self
            .client
            .get(format!("/replication/spaces/{space}/head"))
            .header(Header::new("Authorization", format!("Bearer {token}")))
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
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

/// The peer is approved for the space throughout, so only the form of a token
/// decides below.
#[tokio::test]
async fn a_peer_request_stands_alone_and_is_short() {
    let node = Node::new(0xA1).await;
    let owner = JWK::generate_ed25519().unwrap();
    let peer = JWK::generate_ed25519().unwrap();
    let peer_did = did(&peer);
    let space = space_of(&owner);

    let (approval, approval_cid) = Token::host(&owner, &peer_did, &space).sign();
    node.post("/delegate", &approval).await;

    let request = |start, end| {
        let mut token = Token::host(&peer, &node.did, &space);
        (token.start, token.end) = (start, end);
        token.sign().0
    };
    let (status, body) = node.head(&space, &request(Some(-5), 60)).await;
    assert_eq!(status, Status::Ok, "{body}");
    let (status, body) = node.head(&space, &request(Some(-5), 290)).await;
    assert_eq!(status, Status::Ok, "{body}");

    // An approved node's own request, signed by the code that pulls.
    let signer = HostSigner::from_seed([0xA2; 32]);
    let (approval, _) = Token::host(&owner, signer.host_did(), &space).sign();
    node.post("/delegate", &approval).await;
    let pull = sign_peer_pull_ucan(&signer, &node.did, &space, 60).unwrap();
    let (status, body) = node.head(&space, &pull).await;
    assert_eq!(status, Status::Ok, "{body}");

    let with_parent = |end| {
        let mut token = Token::host(&peer, &node.did, &space);
        (token.proof, token.end) = (vec![approval_cid], end);
        token.sign().0
    };
    for (token, case) in [
        (with_parent(60), "with a parent"),
        (with_parent(600), "with a parent, long"),
        (request(Some(-5), 600), "long"),
        (request(Some(-600), 60), "started long ago"),
        (request(None, 60), "without a start"),
    ] {
        let (status, _) = node.head(&space, &token).await;
        assert_eq!(status, Status::Unauthorized, "{case}");
    }
}
