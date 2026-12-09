//! TC-4642 (phase 3): a replayed registration appends no epoch. The fused
//! PostgreSQL append and the per-table SQLite one both stay out of it.
use super::*;
use crate::storage::memory::MemoryStore;
use sea_orm::{ConnectOptions, Database, PaginatorTrait};
use std::sync::{Arc, Mutex};
use tinycloud_auth::{
    authorization::TinyCloudDelegation,
    resolver::DID_METHODS,
    ssi::{
        claims::jwt::NumericDate,
        jwk::{Algorithm, JWK},
        ucan::Payload,
    },
    ucan_capabilities_object::Capabilities,
};

type Db = SpaceDatabase<DatabaseConnection, MemoryStore, StaticSecret>;
type Log = Arc<Mutex<Vec<String>>>;

/// A `kv/get` delegation from the owner of `space` to `holder`, signed by the owner.
fn delegation_token(owner: &JWK, holder: &str, space: &SpaceId) -> String {
    let did = DID_METHODS.generate(owner, "key").unwrap().to_string();
    let mut caps = Capabilities::<serde_json::Value>::new();
    caps.with_action(
        space
            .clone()
            .to_resource(
                "kv".parse().unwrap(),
                Some("docs".parse().unwrap()),
                None,
                None,
            )
            .to_string()
            .parse()
            .unwrap(),
        "tinycloud.kv/get".parse().unwrap(),
        [std::collections::BTreeMap::new()],
    );
    let now = OffsetDateTime::now_utc().unix_timestamp();
    Payload::<serde_json::Value> {
        issuer: format!("{did}#{}", did.rsplit(':').next().unwrap())
            .parse()
            .unwrap(),
        audience: holder.parse().unwrap(),
        not_before: Some(NumericDate::try_from_seconds((now - 60) as f64).unwrap()),
        expiration: NumericDate::try_from_seconds((now + 600) as f64).unwrap(),
        nonce: Some("tc4642-replay".to_string()),
        facts: None,
        proof: vec![],
        attenuation: caps,
    }
    .sign(Algorithm::EdDSA, owner)
    .unwrap()
    .encode()
    .unwrap()
}

fn event(token: &str) -> Event {
    Event::Delegation(Box::new(
        Delegation::from_header_ser::<TinyCloudDelegation>(token).unwrap(),
    ))
}

async fn database(mut conn: DatabaseConnection) -> (Db, Log) {
    let log = Log::default();
    let sink = log.clone();
    conn.set_metric_callback(move |info| sink.lock().unwrap().push(info.statement.sql.clone()));
    let db = SpaceDatabase::new(
        conn,
        MemoryStore::default(),
        StaticSecret::new(vec![0x42; 32]).unwrap(),
    )
    .await
    .map_err(|error| error.to_string())
    .unwrap();
    (db, log)
}

async fn counts(db: &DatabaseConnection) -> [u64; 4] {
    [
        epoch::Entity::find().count(db).await.unwrap(),
        epoch_head::Entity::find().count(db).await.unwrap(),
        epoch_order::Entity::find().count(db).await.unwrap(),
        event_order::Entity::find().count(db).await.unwrap(),
    ]
}

/// The first registration appends one epoch; registering the same signed
/// delegation again commits nothing, writes no epoch, head, edge or event row,
/// and does not even run the sequence read.
async fn replay_appends_nothing(db: Db, log: Log) {
    let owner = JWK::generate_ed25519().unwrap();
    let did = DID_METHODS.generate(&owner, "key").unwrap().to_string();
    let space: SpaceId = format!("tinycloud:{}:replay", did.strip_prefix("did:").unwrap())
        .parse()
        .unwrap();
    space::ActiveModel {
        id: Set(SpaceIdWrap(space.clone())),
    }
    .insert(&db.conn)
    .await
    .unwrap();
    let holder = DID_METHODS
        .generate(&JWK::generate_ed25519().unwrap(), "key")
        .unwrap()
        .to_string();

    let token = delegation_token(&owner, &holder, &space);
    let first = db
        .transact(vec![event(&token)])
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    assert_eq!(first.commits.len(), 1, "the first registration commits");
    let after_first = counts(&db.conn).await;
    assert_eq!(after_first, [1, 1, 0, 1]);
    log.lock().unwrap().clear();

    let again = db
        .transact(vec![event(&token)])
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    assert!(again.commits.is_empty(), "a replay commits nothing");
    assert_eq!(counts(&db.conn).await, after_first);
    let statements = log.lock().unwrap().clone();
    for sql in &statements {
        for bookkeeping in [
            "epoch_ins",
            r#"INTO "epoch""#,
            r#"INTO "epoch_head""#,
            r#"INTO "event_order""#,
            r#"MAX("event_order"."seq")"#,
            "column1 AS space",
        ] {
            assert!(!sql.contains(bookkeeping), "{bookkeeping} in {sql}");
        }
    }
}

#[tokio::test]
async fn sqlite_a_replayed_delegation_appends_no_epoch() {
    let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
        .await
        .unwrap();
    let (db, log) = database(conn).await;
    replay_appends_nothing(db, log).await;
}

#[tokio::test]
async fn postgres_a_replayed_delegation_appends_no_epoch() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_a_replayed_delegation_appends_no_epoch",
    )
    .await
    else {
        return;
    };
    let (db, log) = database(fixture.connect(15).await).await;
    replay_appends_nothing(db, log).await;
}
