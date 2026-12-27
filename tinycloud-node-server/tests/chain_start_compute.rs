//! A compute binding whose owner-signed root cites a grant is made and run
//! from the latest start in that grant's chain until its current end, and one
//! signed by the holder of a grant is made while that chain is in force: real
//! HTTP handlers, worker and databases, with the cache of stored delegations
//! off and on.
// test-ruling: TC-4850 chain_start_compute.rs new test only (2026-12-24)
mod common;
#[allow(dead_code)]
#[path = "support/owner_lease.rs"]
mod setup;

use anyhow::{ensure, Context, Result};
use rocket::{
    figment::{providers::Serialized, Figment},
    http::{ContentType, Header, Status},
    local::asynchronous::Client,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, future::Future, path::PathBuf, time::Duration};
use time::OffsetDateTime;
use tinycloud::{compute::COMPUTE_ROOT_PROFILE_FACT_KEY, config::Config, TinyCloud};
use tinycloud_auth::{
    authorization::{make_invocation_from_uris, InvocationOptions, TinyCloudInvocation},
    ssi::{
        claims::jwt::NumericDate,
        jwk::{Algorithm, JWK},
        ucan::Payload,
    },
    ucan_capabilities_object::Capabilities,
};
use tinycloud_compute::{
    worker::NetworkIsolation, FunctionCid, NodeDid, NodeProfile, OutputSchema,
};
use tinycloud_core::{
    events::Invocation,
    hash::{hash, Hash},
    keys::StaticSecret,
    models::delegation,
    renewal::{StampIssue, RENEWER_KEY_CONTEXT},
    sea_orm::{
        sea_query::Expr, ColumnTrait, ConnectionTrait, Database, DatabaseBackend, EntityTrait,
        QueryFilter, Statement,
    },
};

const OWNER: u8 = 0x11;
const MIDDLE: u8 = 0x22;
const HOLDER: u8 = 0x23;
const MINUTE: i64 = 60;

/// Where the chain of the cited grant is read from before the binding is
/// asked for.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cache {
    Off,
    /// On, and not read yet.
    Cold,
    /// On, and holding the chain.
    Warm,
}

/// Which delegation of the chain has the start, counted from the cited one.
const POSITIONS: [&str; 2] = ["parent", "grandparent"];

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// The window of one request.
fn call_window() -> (Option<i64>, i64) {
    (Some(now() - 1), now() + MINUTE)
}

fn did(seed: u8) -> String {
    setup::key_for_seed(seed).1
}

fn ucan(
    seed: u8,
    audience: &str,
    (resource, action): (&str, &str),
    proof: &[Hash],
    (start, end): (Option<i64>, i64),
    facts: Vec<Value>,
) -> Result<String> {
    let (key, _, method) = setup::key_for_seed(seed);
    let mut attenuation = Capabilities::<Value>::new();
    attenuation.with_action(resource.parse()?, action.parse()?, [BTreeMap::new()]);
    Ok(Payload::<Value> {
        issuer: method.parse()?,
        audience: audience.parse()?,
        not_before: start
            .map(|start| NumericDate::try_from_seconds(start as f64))
            .transpose()?,
        expiration: NumericDate::try_from_seconds(end as f64)?,
        nonce: Some(uuid::Uuid::new_v4().to_string()),
        facts: Some(facts),
        proof: proof.iter().map(|proof| proof.to_cid(0x55)).collect(),
        attenuation,
    }
    .sign(Algorithm::EdDSA, &key)?
    .encode()?)
}

/// A guest that reads its input and answers `{"present":true}`.
fn guest() -> Vec<u8> {
    wat::parse_str(
        r#"
(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 256) "{\"present\":true}")
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 512))
    (i32.store (i32.const 4) (i32.const 1024))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
    (i32.store (i32.const 0) (i32.const 256))
    (i32.store (i32.const 4) (i32.const 16))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))))
"#,
    )
    .unwrap()
}

struct Node {
    client: Client,
    _dir: tempfile::TempDir,
    did: String,
    space: String,
    function: FunctionCid,
}

impl Node {
    async fn boot(url: &str, cache: Cache) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let mut config = Config::default();
        config.storage.datadir = dir.path().into();
        config.storage.database = Some(url.into());
        config.cache.auth_graph_enabled = cache != Cache::Off;
        config.compute.enabled = true;
        config.compute.profile = NodeProfile::Local;
        config.compute.network_isolation = Some(NetworkIsolation::BestEffort);
        config.compute.signing_deletion_ledger_path =
            Some(dir.path().join("signing-deletions.jsonl"));
        config.keys = serde_json::from_value(json!({
            "type": "static",
            "secret": base64::encode_config([0x42; 32], base64::URL_SAFE_NO_PAD),
        }))?;
        let figment = Figment::from(rocket::Config {
            log_level: rocket::config::LogLevel::Off,
            ..Default::default()
        })
        .merge(Serialized::defaults(&config));
        let worker = PathBuf::from(env!("CARGO_BIN_EXE_tinycloud-node"));
        let client =
            Client::tracked(tinycloud::app_with_compute_worker(&figment, &config, worker).await?)
                .await?;
        let info = client.get("/info").dispatch().await.into_string().await;
        let info: Value = serde_json::from_str(&info.context("info")?)?;
        let node = Self {
            client,
            _dir: dir,
            did: info["nodeId"].as_str().context("nodeId")?.to_owned(),
            space: format!(
                "tinycloud:{}:default",
                did(OWNER).strip_prefix("did:").unwrap()
            ),
            function: FunctionCid::of(&guest()),
        };
        let artifact = format!("{}/compute/artifacts/{}", node.space, node.function);
        let (status, body) = node
            .send(
                node.client.put(format!("/{artifact}")).body(guest()),
                (&artifact, "tinycloud.compute/deploy"),
            )
            .await?;
        ensure!(status == Status::Ok, "deploy {status}: {body}");
        Ok(node)
    }

    fn db(&self) -> &TinyCloud {
        self.client.rocket().state().unwrap()
    }

    /// Send a request as the owner.
    async fn send(
        &self,
        request: rocket::local::asynchronous::LocalRequest<'_>,
        cap: (&str, &str),
    ) -> Result<(Status, Value)> {
        let auth = ucan(OWNER, &self.did, cap, &[], call_window(), vec![])?;
        let response = request
            .header(Header::new("Authorization", auth))
            .dispatch()
            .await;
        let status = response.status();
        let text = response.into_string().await.unwrap_or_default();
        Ok((
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        ))
    }

    /// A chain from the owner whose cited, last grant or the one above it has
    /// `start`, stored as from a peer: the ids from the first to the last.
    async fn chain(&self, position: &str, start: i64) -> Result<Vec<Hash>> {
        let resource = format!("{}/kv/public", self.space);
        let cap = (resource.as_str(), "tinycloud.kv/get");
        let end = now() + 30 * MINUTE;
        let mut ids = Vec::new();
        if position == "grandparent" {
            ids.push(
                self.store(ucan(
                    OWNER,
                    &did(MIDDLE),
                    cap,
                    &[],
                    (Some(start), end),
                    vec![],
                )?)
                .await?,
            );
            ids.push(
                self.store(ucan(MIDDLE, &did(HOLDER), cap, &ids, (None, end), vec![])?)
                    .await?,
            );
        } else {
            ids.push(
                self.store(ucan(
                    OWNER,
                    &did(HOLDER),
                    cap,
                    &[],
                    (Some(start), end),
                    vec![],
                )?)
                .await?,
            );
        }
        Ok(ids)
    }

    async fn store(&self, token: String) -> Result<Hash> {
        self.db()
            .apply_replicated_delegation(token.as_bytes())
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        Ok(hash(token.as_bytes()))
    }

    /// Post `token` to `/delegate`.
    async fn register(&self, token: String) -> Result<Hash> {
        let id = hash(token.as_bytes());
        let response = self
            .client
            .post("/delegate")
            .header(Header::new("Authorization", token))
            .dispatch()
            .await;
        ensure!(response.status() == Status::Ok, "{}", response.status());
        Ok(id)
    }

    /// An owner's grant to the holder of the chain, citing `proof`.
    fn grant(&self, proof: &[Hash], window: (Option<i64>, i64)) -> Result<String> {
        let resource = format!("{}/kv/public", self.space);
        let cap = (resource.as_str(), "tinycloud.kv/get");
        ucan(OWNER, &did(HOLDER), cap, proof, window, vec![])
    }

    /// Register a lease on `original`, granted by `grantor`, that ends at
    /// `end`, and renew the grant under it once: the lease and the renewed end.
    async fn renew(&self, grantor: u8, original: Hash, end: i64) -> Result<(Hash, i64)> {
        let identity = self.db().renewal_identity().context("renewal identity")?;
        let original_cid = original.to_cid(0x55);
        let resource = format!("urn:cid:{original_cid}");
        let action = "tinycloud.delegation/renew";
        let lease = self
            .register(ucan(
                grantor,
                &identity.renewer_did,
                (&resource, action),
                &[],
                (Some(now() - 1), end),
                vec![],
            )?)
            .await?;
        let seed = StaticSecret::new(vec![0x42; 32])
            .unwrap()
            .derive_key(RENEWER_KEY_CONTEXT);
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let renewer: JWK = serde_json::from_value(json!({
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
            "x": base64::encode_config(signing.verifying_key().to_bytes(), base64::URL_SAFE_NO_PAD),
            "d": base64::encode_config(seed, base64::URL_SAFE_NO_PAD),
        }))?;
        let did = &identity.renewer_did;
        let expires_at = now() + MINUTE;
        let signed = make_invocation_from_uris(
            [(resource.parse()?, [action.parse()?])],
            &lease.to_cid(0x55),
            &renewer,
            &format!("{did}#{}", did.rsplit(':').next().unwrap()),
            expires_at as f64,
            InvocationOptions {
                nonce: Some(uuid::Uuid::new_v4().to_string()),
                ..Default::default()
            },
        )?
        .encode()?;
        let invocation = Invocation::from_header_ser::<TinyCloudInvocation>(&signed)
            .map_err(|error| anyhow::anyhow!("{error:?}"))?;
        let replay_hash = invocation.content_hash();
        let stamp = self
            .db()
            .issue_renewal_stamp(StampIssue {
                invocation: invocation.0,
                original_cid: original_cid.to_string(),
                lease_cid: lease.to_cid(0x55).to_string(),
                replay_hash,
                replay_expires_at: expires_at,
            })
            .await?;
        Ok((lease, stamp.new_end))
    }

    /// The owner revokes `id` through `/revoke`.
    async fn revoke(&self, id: Hash) -> Result<()> {
        let resource = format!("urn:cid:{}", id.to_cid(0x55));
        let cap = (resource.as_str(), "tinycloud.delegation/revoke");
        let auth = ucan(OWNER, &self.did, cap, &[], call_window(), vec![])?;
        let response = self
            .client
            .post("/revoke")
            .header(Header::new("Authorization", auth))
            .dispatch()
            .await;
        ensure!(response.status() == Status::Ok, "{}", response.status());
        Ok(())
    }

    /// A read by the holder of the chain, which goes through the cache.
    async fn read(&self, leaf: Hash) -> Result<Status> {
        let resource = format!("{}/kv/public/a", self.space);
        let auth = ucan(
            HOLDER,
            &self.did,
            (&resource, "tinycloud.kv/get"),
            &[leaf],
            call_window(),
            vec![],
        )?;
        Ok(self
            .client
            .post("/invoke")
            .header(Header::new("Authorization", auth))
            .dispatch()
            .await
            .status())
    }

    /// Bring the cache to the state the test is named for.
    async fn prepare(&self, cache: Cache, leaf: Hash) -> Result<()> {
        if cache != Cache::Warm {
            return Ok(());
        }
        self.read(leaf).await?;
        let before = self.db().auth_graph_cache_stats();
        self.read(leaf).await?;
        let after = self.db().auth_graph_cache_stats();
        ensure!(
            after.hits > before.hits && after.misses == before.misses,
            "{before:?} {after:?}"
        );
        Ok(())
    }

    fn root(&self, signer: u8, binding: &str, cited: Hash) -> Result<String> {
        ucan(
            signer,
            &self.did,
            (&format!("{}/kv/public", self.space), "tinycloud.kv/get"),
            &[cited],
            (Some(now() - MINUTE), now() + 20 * MINUTE),
            vec![json!({
                COMPUTE_ROOT_PROFILE_FACT_KEY: {
                    "profile": "compute-binding-root/v1",
                    "space": self.space,
                    "bindingId": binding,
                    "functionCid": self.function.to_string(),
                    "outputSchemaHashHex": schema_hash()?,
                    "nonTransferable": true,
                }
            })],
        )
    }

    /// Make a binding with an owner-signed root that cites `cited`.
    async fn create(&self, binding: &str, cited: Hash) -> Result<(Status, Value)> {
        self.create_signed(OWNER, binding, cited).await
    }

    /// Make a binding whose root is signed by `signer` and cites `cited`. Only
    /// the owner of the space can confirm custom code.
    async fn create_signed(
        &self,
        signer: u8,
        binding: &str,
        cited: Hash,
    ) -> Result<(Status, Value)> {
        let primary: NodeDid = self.did.parse()?;
        let mut body = json!({
            "manifest": {
                "space": self.space,
                "bindingId": binding,
                "functionCid": self.function.to_string(),
                "outputSchema": schema(),
                "provenance": { "kind": "custom" },
                "routing": { "mode": "pinned-primary", "primary": primary.as_str() },
                "resourceLimits": {},
                "readsPresentation": false,
            },
            "bindingRoot": self.root(signer, binding, cited)?,
        });
        if signer == OWNER {
            body["confirmation"] = json!({
                "functionCid": self.function.to_string(),
                "outputSchemaHashHex": schema_hash()?,
                "confirmedBy": did(OWNER),
            });
        }
        let resource = format!("{}/compute/bindings/{binding}", self.space);
        self.send(
            self.client
                .put(format!("/{resource}"))
                .header(ContentType::JSON)
                .body(body.to_string()),
            (&resource, "tinycloud.compute/bind"),
        )
        .await
    }

    async fn run(&self, binding: &str) -> Result<(Status, Value)> {
        let resource = format!("{}/compute/bindings/{binding}", self.space);
        self.send(
            self.client
                .post(format!("/{resource}/invoke"))
                .header(ContentType::JSON)
                .body("{}"),
            (&resource, "tinycloud.compute/execute"),
        )
        .await
    }

    async fn set_start(&self, id: Hash, start: i64) -> Result<()> {
        let updated = delegation::Entity::update_many()
            .col_expr(
                delegation::Column::NotBefore,
                Expr::value(Some(OffsetDateTime::from_unix_timestamp(start)?)),
            )
            .filter(delegation::Column::Id.eq(id))
            .exec(self.db().connection())
            .await?;
        ensure!(updated.rows_affected == 1, "grant row");
        Ok(())
    }
}

fn schema() -> Value {
    json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    })
}

fn schema_hash() -> Result<String> {
    Ok(serde_json::from_value::<OutputSchema>(schema())?.hash_hex())
}

async fn wait_until(second: i64) {
    while now() < second {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn served((status, body): (Status, Value), when: &str) -> Result<()> {
    ensure!(status == Status::Ok, "{when}: {status}: {body}");
    Ok(())
}

async fn exercise(url: &str, cache: Cache) -> Result<()> {
    let node = Node::boot(url, cache).await?;

    // One binding per position, made while its chain has started.
    let mut made = Vec::new();
    for position in POSITIONS {
        let chain = node.chain(position, now() - MINUTE).await?;
        node.prepare(cache, *chain.last().unwrap()).await?;
        let binding = format!("run-{position}");
        served(
            node.create(&binding, *chain.last().unwrap()).await?,
            &binding,
        )?;
        served(node.run(&binding).await?, &binding)?;
        made.push((binding, chain));
    }

    // The requests before the start are all sent in the second before it. A
    // machine too slow for that gets a later start.
    let mut lead = 4;
    let (start, new) = loop {
        let start = now() + lead;
        let mut new = Vec::new();
        for position in POSITIONS {
            let chain = node.chain(position, start).await?;
            let cited = *chain.last().unwrap();
            node.prepare(cache, cited).await?;
            new.push((format!("new-{position}"), cited));
        }
        for (_, chain) in &made {
            node.set_start(chain[0], start).await?;
        }
        wait_until(start - 1).await;
        let mut answers = Vec::new();
        for (binding, cited) in &new {
            answers.push((
                binding,
                "binding_root_authority_denied",
                node.create(binding, *cited).await?,
            ));
        }
        for (binding, _) in &made {
            answers.push((
                binding,
                "compute_binding_authority_revoked",
                node.run(binding).await?,
            ));
        }
        if now() < start {
            let wrong: Vec<_> = answers
                .iter()
                .filter(|(_, error, (status, body))| {
                    *status != Status::Forbidden || body["error"] != *error
                })
                .map(|(binding, _, (status, body))| {
                    format!("{binding}: {status}: {}", body["error"])
                })
                .collect();
            ensure!(wrong.is_empty(), "one second before: {}", wrong.join("; "));
            break (start, new);
        }
        lead *= 2;
        ensure!(lead <= 64, "no four requests fit in a second");
    };

    for (when, second) in [("at the start", start), ("one second after", start + 1)] {
        wait_until(second).await;
        for (binding, cited) in &new {
            served(
                node.create(binding, *cited).await?,
                &format!("{binding}, {when}"),
            )?;
            served(node.run(binding).await?, &format!("{binding}, run {when}"))?;
        }
        for (binding, _) in &made {
            served(node.run(binding).await?, &format!("{binding}, {when}"))?;
        }
    }

    // `/delegate` takes an owner-signed delegation that cites a grant before
    // that grant has started.
    let waiting = node.chain("parent", now() + 10 * MINUTE).await?;
    let resource = format!("{}/kv/public", node.space);
    let token = ucan(
        OWNER,
        &did(HOLDER),
        (&resource, "tinycloud.kv/get"),
        &waiting,
        (None, now() + 20 * MINUTE),
        vec![],
    )?;
    let response = node
        .client
        .post("/delegate")
        .header(Header::new("Authorization", token.clone()))
        .dispatch()
        .await;
    ensure!(response.status() == Status::Ok, "{}", response.status());
    // The holder's own use of it waits.
    let status = node.read(hash(token.as_bytes())).await?;
    ensure!(status == Status::Unauthorized, "{status}");

    let stats = node.db().auth_graph_cache_stats();
    ensure!(stats.enabled == (cache != Cache::Off), "{stats:?}");
    Ok(())
}

/// How far ahead an end is, from one round to the next. What comes before an
/// end is done before it, and a machine too slow for that gets a later end.
/// An error in time is an error; one past the end may come from the delay, so
/// it counts only when no end was late enough.
const LEADS: [i64; 5] = [8, 16, 32, 64, 128];

fn too_slow(last: Option<anyhow::Error>) -> anyhow::Error {
    let slow = "the requests do not fit before the end";
    match last {
        Some(error) => error.context(slow),
        None => anyhow::anyhow!(slow),
    }
}

/// Neither made nor run: the requests are refused for the issuer's standing.
async fn refused(node: &Node, made: &str, cited: Hash, when: &str) -> Result<()> {
    for (error, (status, body)) in [
        ("compute_binding_authority_revoked", node.run(made).await?),
        (
            "binding_root_authority_denied",
            node.create(&format!("{made}-late"), cited).await?,
        ),
    ] {
        ensure!(
            status == Status::Forbidden && body["error"] == error,
            "{made}, {when}: {status}: {body}"
        );
    }
    let status = node.read(cited).await?;
    ensure!(
        status == Status::Unauthorized,
        "{made}, read {when}: {status}"
    );
    Ok(())
}

async fn exercise_end(url: &str, cache: Cache) -> Result<()> {
    let node = Node::boot(url, cache).await?;
    let far = now() + 30 * MINUTE;

    let mut late = None;
    for lead in LEADS {
        let (end, renewed_end) = (now() + lead, now() + 2 * lead);
        let before_the_end = async {
            let started = Some(now() - 10 * MINUTE);
            let parent = node.register(node.grant(&[], (started, end))?).await?;
            let grandparent = node.register(node.grant(&[parent], (None, far))?).await?;
            let renewed = node.register(node.grant(&[], (started, end))?).await?;
            let above = node.register(node.grant(&[renewed], (None, far))?).await?;
            ensure!(node.renew(OWNER, renewed, renewed_end).await?.1 == renewed_end);

            let ending = [("parent", parent), ("grandparent", grandparent)];
            let lasting = [("renewed-parent", renewed), ("renewed-grandparent", above)];
            for (name, cited) in ending.into_iter().chain(lasting) {
                node.prepare(cache, cited).await?;
                let binding = format!("{name}-{lead}");
                let when = format!("{name}, before the end");
                served(node.create(&binding, cited).await?, &when)?;
                served(node.run(&binding).await?, &when)?;
            }
            Ok((ending, lasting))
        }
        .await;
        if now() >= end {
            late = before_the_end.err();
            continue;
        }
        let (ending, lasting) = before_the_end?;

        for (when, second) in [("at the end", end), ("one second after", end + 1)] {
            wait_until(second).await;
            for (name, cited) in ending {
                refused(&node, &format!("{name}-{lead}"), cited, when).await?;
            }
        }
        let before_the_renewed_end = async {
            for (name, cited) in lasting {
                let binding = format!("{name}-{lead}");
                let when = format!("{name}, after the signed end");
                served(node.run(&binding).await?, &when)?;
                served(node.create(&format!("{binding}-new"), cited).await?, &when)?;
            }
            Ok(())
        }
        .await;
        if now() >= renewed_end {
            late = before_the_renewed_end.err();
            continue;
        }
        before_the_renewed_end?;

        wait_until(renewed_end).await;
        for (name, cited) in lasting {
            let binding = format!("{name}-{lead}");
            refused(&node, &binding, cited, "at the renewed end").await?;
        }
        for (_, cited) in ending.into_iter().chain(lasting) {
            node.register(node.grant(&[cited], (None, far))?).await?;
            node.store(node.grant(&[cited], (None, far))?).await?;
        }
        return Ok(());
    }
    Err(too_slow(late))
}

/// A binding root signed by the last holder. The node has no function
/// templates, so past the check of the issuer the request always ends at the
/// owner's confirmation of custom code.
async fn exercise_holder(url: &str, cache: Cache) -> Result<()> {
    let node = Node::boot(url, cache).await?;
    let resource = format!("{}/kv/public", node.space);
    let cap = (resource.as_str(), "tinycloud.kv/get");
    let answers = |name: String, cited: Hash, held: bool| {
        let node = &node;
        async move {
            let (code, error) = if held {
                (Status::Conflict, "custom_code_confirmation_required")
            } else {
                (Status::Forbidden, "binding_root_authority_denied")
            };
            let (status, body) = node.create_signed(HOLDER, &name, cited).await?;
            ensure!(
                status == code && body["error"] == error,
                "{name}: {status}: {body}"
            );
            let status = node.read(cited).await?;
            ensure!(
                (status == Status::Unauthorized) != held,
                "{name}, read: {status}"
            );
            anyhow::Ok(())
        }
    };

    let mut late = None;
    for lead in LEADS {
        let end = now() + lead;
        let started = Some(now() - 40 * MINUTE);
        let (leaf_end, renewed_end) = (now() + 25 * MINUTE, now() + 30 * MINUTE);
        // Two such chains, and the lease above the first is revoked.
        let before_the_end = async {
            let mut leaves = Vec::new();
            for name in ["revoked", "renewed"] {
                let window = (started, end);
                let above = ucan(OWNER, &did(MIDDLE), cap, &[], window, vec![])?;
                let above = node.register(above).await?;
                let (lease, new_end) = node.renew(OWNER, above, renewed_end).await?;
                ensure!(new_end == renewed_end, "{new_end}");
                let window = (started, leaf_end);
                let leaf = ucan(MIDDLE, &did(HOLDER), cap, &[above], window, vec![])?;
                let leaf = node.register(leaf).await?;
                let (_, new_end) = node.renew(MIDDLE, leaf, renewed_end).await?;
                ensure!(new_end == renewed_end, "{new_end}");
                node.prepare(cache, leaf).await?;
                if name == "revoked" {
                    node.revoke(lease).await?;
                }
                answers(format!("{name}-{lead}"), leaf, true).await?;
                leaves.push(leaf);
            }
            Ok(leaves)
        }
        .await;
        if now() >= end {
            late = before_the_end.err();
            continue;
        }
        let leaves = before_the_end?;

        for (when, second) in [("at", end), ("after", end + 1)] {
            wait_until(second).await;
            answers(format!("revoked-{lead}-{when}"), leaves[0], false).await?;
            answers(format!("renewed-{lead}-{when}"), leaves[1], true).await?;
        }
        for leaf in leaves {
            let window = (None, leaf_end);
            let next = ucan(HOLDER, &did(MIDDLE), cap, &[leaf], window, vec![])?;
            node.register(next).await?;
        }
        return Ok(());
    }
    Err(too_slow(late))
}

async fn sqlite<F: Future<Output = Result<()>>>(rule: impl FnOnce(String) -> F) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let url = format!("sqlite:{}?mode=rwc", dir.path().join("start.db").display());
    rule(url).await
}

async fn postgres<F: Future<Output = Result<()>>>(
    test: &str,
    rule: impl FnOnce(String) -> F,
) -> Result<()> {
    let Some(url) = common::postgres_test_url(test) else {
        return Ok(());
    };
    let admin = Database::connect(&url).await?;
    let schema = format!("chain_start_{}", uuid::Uuid::new_v4().simple());
    admin
        .execute(Statement::from_string(
            DatabaseBackend::Postgres,
            format!("CREATE SCHEMA {schema}"),
        ))
        .await?;
    let mut scoped = reqwest::Url::parse(&url)?;
    scoped
        .query_pairs_mut()
        .append_pair("options", &format!("-c search_path={schema}"));
    let result = rule(scoped.into()).await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await?;
    result
}

macro_rules! databases {
    ($($rule:ident, $cache:ident: $sqlite:ident, $postgres:ident;)*) => {$(
        #[tokio::test]
        async fn $sqlite() -> Result<()> {
            sqlite(|url| async move { $rule(&url, Cache::$cache).await }).await
        }

        #[tokio::test]
        async fn $postgres() -> Result<()> {
            let rule = |url: String| async move { $rule(&url, Cache::$cache).await };
            postgres(stringify!($postgres), rule).await
        }
    )*};
}

databases! {
    exercise, Off: sqlite_bindings_wait_for_a_cited_chain, postgres_bindings_wait_for_a_cited_chain;
    exercise, Cold: sqlite_bindings_wait_for_an_unread_cited_chain, postgres_bindings_wait_for_an_unread_cited_chain;
    exercise, Warm: sqlite_bindings_wait_for_a_cached_cited_chain, postgres_bindings_wait_for_a_cached_cited_chain;
    exercise_end, Off: sqlite_bindings_end_with_a_cited_chain, postgres_bindings_end_with_a_cited_chain;
    exercise_end, Warm: sqlite_bindings_end_with_a_cached_cited_chain, postgres_bindings_end_with_a_cached_cited_chain;
    exercise_holder, Off: sqlite_a_holder_signed_root_follows_its_chain, postgres_a_holder_signed_root_follows_its_chain;
    exercise_holder, Warm: sqlite_a_holder_signed_root_follows_its_cached_chain, postgres_a_holder_signed_root_follows_its_cached_chain;
}
