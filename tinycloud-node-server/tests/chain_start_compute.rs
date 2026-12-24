//! A compute binding whose owner-signed root cites a grant is made and run
//! from the latest start in that grant's chain: real HTTP handlers, worker
//! and databases, with the cache of stored delegations off and on.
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
use std::{collections::BTreeMap, path::PathBuf, time::Duration};
use time::OffsetDateTime;
use tinycloud::{compute::COMPUTE_ROOT_PROFILE_FACT_KEY, config::Config, TinyCloud};
use tinycloud_auth::{
    ssi::{claims::jwt::NumericDate, jwk::Algorithm, ucan::Payload},
    ucan_capabilities_object::Capabilities,
};
use tinycloud_compute::{
    worker::NetworkIsolation, FunctionCid, NodeDid, NodeProfile, OutputSchema,
};
use tinycloud_core::{
    hash::{hash, Hash},
    models::delegation,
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

    fn root(&self, binding: &str, cited: Hash) -> Result<String> {
        ucan(
            OWNER,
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
        let primary: NodeDid = self.did.parse()?;
        let body = json!({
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
            "bindingRoot": self.root(binding, cited)?,
            "confirmation": {
                "functionCid": self.function.to_string(),
                "outputSchemaHashHex": schema_hash()?,
                "confirmedBy": did(OWNER),
            },
        });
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

async fn sqlite(cache: Cache) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let url = format!("sqlite:{}?mode=rwc", dir.path().join("start.db").display());
    exercise(&url, cache).await
}

async fn postgres(test: &str, cache: Cache) -> Result<()> {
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
    let result = exercise(scoped.as_str(), cache).await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await?;
    result
}

macro_rules! databases {
    ($($cache:ident: $sqlite:ident, $postgres:ident;)*) => {$(
        #[tokio::test]
        async fn $sqlite() -> Result<()> {
            sqlite(Cache::$cache).await
        }

        #[tokio::test]
        async fn $postgres() -> Result<()> {
            postgres(stringify!($postgres), Cache::$cache).await
        }
    )*};
}

databases! {
    Off: sqlite_bindings_wait_for_a_cited_chain, postgres_bindings_wait_for_a_cited_chain;
    Cold: sqlite_bindings_wait_for_an_unread_cited_chain, postgres_bindings_wait_for_an_unread_cited_chain;
    Warm: sqlite_bindings_wait_for_a_cached_cited_chain, postgres_bindings_wait_for_a_cached_cited_chain;
}
