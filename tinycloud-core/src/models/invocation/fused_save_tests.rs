//! TC-4642: on PostgreSQL the actor, invocation, ability, parent and leading
//! `kv_write` rows of an invocation are one statement.
use super::*;
use crate::migrations::Migrator;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ConnectOptions, Database, DatabaseConnection,
    TransactionTrait,
};
use sea_orm_migration::MigratorTrait;
use std::collections::BTreeMap;
use tinycloud_auth::{resolver::DID_METHODS, resource::SpaceId, ssi::jwk::JWK};

// ---- TC-4642: the PostgreSQL write of an invocation's rows is one statement ----

struct SaveInputs {
    space: SpaceId,
    grant: crate::events::Delegation,
    invocation: util::InvocationInfo,
    serialization: Vec<u8>,
    epoch: Hash,
}

impl SaveInputs {
    /// A put of `docs/a` and `docs/b`, citing one stored delegation.
    /// `duplicate` repeats the first capability.
    fn new(duplicate: bool) -> Self {
        use crate::events::{Delegation, TinyCloudDelegation};
        use tinycloud_auth::{
            ssi::{claims::jwt::NumericDate, jwk::Algorithm, ucan::Payload},
            ucan_capabilities_object::Capabilities,
        };
        let did = |key: &JWK| DID_METHODS.generate(key, "key").unwrap().to_string();
        let token = |key: &JWK,
                     audience: &str,
                     resources: &[String],
                     proof: Vec<tinycloud_auth::ipld_core::cid::Cid>| {
            let now = OffsetDateTime::now_utc().unix_timestamp();
            let mut caps = Capabilities::<serde_json::Value>::new();
            for resource in resources {
                caps.with_action(
                    resource.parse().unwrap(),
                    "tinycloud.kv/put".parse().unwrap(),
                    [BTreeMap::new()],
                );
            }
            Payload {
                issuer: did(key).parse().unwrap(),
                audience: audience.parse().unwrap(),
                expiration: NumericDate::try_from_seconds((now + 300) as f64).unwrap(),
                not_before: Some(NumericDate::try_from_seconds((now - 1) as f64).unwrap()),
                nonce: Some("tc4642".to_string()),
                facts: None::<Vec<serde_json::Value>>,
                proof,
                attenuation: caps,
            }
            .sign(Algorithm::EdDSA, key)
            .unwrap()
            .encode()
            .unwrap()
        };
        let (owner, holder) = (
            JWK::generate_ed25519().unwrap(),
            JWK::generate_ed25519().unwrap(),
        );
        let space = SpaceId::new(did(&owner).parse().unwrap(), "files".parse().unwrap()).unwrap();
        let grant = token(&owner, &did(&holder), &[format!("{space}/kv/docs")], vec![]);
        let grant = Delegation::from_header_ser::<TinyCloudDelegation>(&grant).unwrap();
        let resources = vec![format!("{space}/kv/docs/a"), format!("{space}/kv/docs/b")];
        // The invoker is no party of the stored delegation, so its actor
        // row is written by the invocation's own statement.
        let invoker = JWK::generate_ed25519().unwrap();
        let invocation = token(
            &invoker,
            &did(&owner),
            &resources,
            vec![grant.content_hash().to_cid(0x55)],
        );
        let mut info =
            util::InvocationInfo::try_from(TinyCloudInvocation::decode(&invocation).unwrap())
                .unwrap();
        if duplicate {
            // A token cannot repeat a capability; the fused statement still
            // has to refuse a repeated primary key.
            info.capabilities.push(info.capabilities[0].clone());
        }
        Self {
            space,
            grant,
            invocation: info,
            serialization: invocation.into_bytes(),
            epoch: crate::hash::hash(b"epoch"),
        }
    }

    /// The space, the stored delegation and the epoch ordering rows the
    /// invocation's foreign keys point at.
    async fn seed(&self, db: &DatabaseConnection) {
        space::ActiveModel {
            id: Set(SpaceIdWrap(self.space.clone())),
        }
        .insert(db)
        .await
        .unwrap();
        delegation::process(db, &self.grant, None).await.unwrap();
        epoch::ActiveModel {
            seq: Set(1),
            id: Set(self.epoch),
            space: Set(SpaceIdWrap(self.space.clone())),
        }
        .insert(db)
        .await
        .unwrap();
        for epoch_seq in 1..=3 {
            event_order::ActiveModel {
                seq: Set(1),
                epoch: Set(self.epoch),
                epoch_seq: Set(epoch_seq),
                event: Set(crate::hash::hash(b"event")),
                space: Set(SpaceIdWrap(self.space.clone())),
            }
            .insert(db)
            .await
            .unwrap();
        }
    }

    fn write(&self, key: &str, epoch_seq: i64) -> VersionedOperation {
        VersionedOperation::KvWrite {
            space: self.space.clone(),
            key: format!("docs/{key}").parse().unwrap(),
            value: crate::hash::hash(key.as_bytes()),
            generation: 0,
            metadata: crate::types::Metadata(BTreeMap::from([(
                "content-type".to_string(),
                "text/plain".to_string(),
            )])),
            size: key.len() as i64,
            seq: 1,
            epoch: self.epoch,
            epoch_seq,
        }
    }

    fn delete(&self, key: &str, epoch_seq: i64) -> VersionedOperation {
        VersionedOperation::KvDelete {
            space: self.space.clone(),
            key: format!("docs/{key}").parse().unwrap(),
            version: None,
            seq: 1,
            epoch: self.epoch,
            epoch_seq,
        }
    }

    async fn save<C: ConnectionTrait>(
        &self,
        db: &C,
        ops: Vec<VersionedOperation>,
    ) -> Result<Hash, Error> {
        // PostgreSQL keeps microseconds.
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        save(
            db,
            self.invocation.clone(),
            Some(now),
            self.serialization.clone(),
            ops,
            None,
        )
        .await
    }
}

/// Every row the signed-record write leaves, in a comparable order.
#[derive(Debug, PartialEq)]
struct SavedRows {
    actors: Vec<String>,
    invocations: Vec<Model>,
    abilities: Vec<invoked_abilities::Model>,
    parents: Vec<parent_delegations::Model>,
    writes: Vec<kv_write::Model>,
    current: Vec<current_kv::Model>,
    deletes: Vec<kv_delete::Model>,
}

async fn saved_rows(db: &DatabaseConnection) -> SavedRows {
    fn sorted<T: std::fmt::Debug>(mut rows: Vec<T>) -> Vec<T> {
        rows.sort_by_key(|row| format!("{row:?}"));
        rows
    }
    SavedRows {
        actors: sorted(
            actor::Entity::find()
                .all(db)
                .await
                .unwrap()
                .into_iter()
                .map(|actor| actor.id)
                .collect(),
        ),
        invocations: sorted(Entity::find().all(db).await.unwrap()),
        abilities: sorted(invoked_abilities::Entity::find().all(db).await.unwrap()),
        parents: sorted(parent_delegations::Entity::find().all(db).await.unwrap()),
        writes: sorted(kv_write::Entity::find().all(db).await.unwrap()),
        current: sorted(current_kv::Entity::find().all(db).await.unwrap()),
        deletes: sorted(kv_delete::Entity::find().all(db).await.unwrap()),
    }
}

async fn sqlite_db() -> DatabaseConnection {
    let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
        .await
        .unwrap();
    Migrator::up(&db, None).await.unwrap();
    db
}

/// The fused PostgreSQL statement leaves the rows the per-table inserts
/// leave (SQLite runs those, unchanged): every table, column and value,
/// for a put of two keys, puts with a delete among them (only the leading
/// writes are fused), and a replay, which stores nothing new.
#[tokio::test]
async fn postgres_fused_save_leaves_the_rows_of_the_unfused_path() {
    type Scenario = fn(&SaveInputs) -> Vec<VersionedOperation>;
    let scenarios: [(&str, Scenario); 3] = [
        ("two puts", |i| vec![i.write("a", 1), i.write("b", 2)]),
        ("a delete between two puts", |i| {
            vec![i.write("a", 1), i.delete("a", 2), i.write("b", 3)]
        }),
        ("a put and the delete of it", |i| {
            vec![i.write("a", 1), i.delete("a", 2)]
        }),
    ];
    for (label, ops) in scenarios {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_fused_save_leaves_the_rows_of_the_unfused_path",
        )
        .await
        else {
            return;
        };
        let inputs = SaveInputs::new(false);
        let (sqlite, postgres) = (sqlite_db().await, fixture.conn.clone());
        let mut hashes = Vec::new();
        for db in [&sqlite, &postgres] {
            inputs.seed(db).await;
            hashes.push(inputs.save(db, ops(&inputs)).await.unwrap());
        }
        assert_eq!(hashes[0], hashes[1], "{label}");
        let unfused = saved_rows(&sqlite).await;
        assert!(!unfused.writes.is_empty(), "{label}: the fixture writes");
        assert_eq!(saved_rows(&postgres).await, unfused, "{label}");

        // A replay stores nothing: the same hash, the same rows.
        for db in [&sqlite, &postgres] {
            let again = inputs.save(db, ops(&inputs)).await.unwrap();
            assert_eq!(again, hashes[0], "{label}: replay");
        }
        assert_eq!(saved_rows(&sqlite).await, unfused, "{label}: sqlite replay");
        assert_eq!(saved_rows(&postgres).await, unfused, "{label}: replay");
    }
}

/// Fusing does not hide an insert that fails: a repeated capability (a
/// duplicate `invoked_abilities` key) and a write whose ordering row does
/// not exist (a foreign key, checked at the end of the statement) are
/// errors on both backends, and on PostgreSQL the failed statement leaves
/// not even the invocation or its actor.
#[tokio::test]
async fn postgres_fused_save_still_fails_on_a_failing_insert() {
    for (label, duplicate, epoch_seq) in [
        ("repeated capability", true, 1),
        ("write without its ordering row", false, 9),
    ] {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_fused_save_still_fails_on_a_failing_insert",
        )
        .await
        else {
            return;
        };
        let inputs = SaveInputs::new(duplicate);
        let (sqlite, postgres) = (sqlite_db().await, fixture.conn.clone());
        for db in [&sqlite, &postgres] {
            inputs.seed(db).await;
            let saved = inputs.save(db, vec![inputs.write("a", epoch_seq)]).await;
            assert!(matches!(saved, Err(Error::Db(_))), "{label}: {saved:?}");
        }
        let rows = saved_rows(&postgres).await;
        assert!(rows.invocations.is_empty(), "{label}: {rows:?}");
        assert!(
            rows.abilities.is_empty() && rows.writes.is_empty(),
            "{label}"
        );
        assert!(
            !rows.actors.contains(&inputs.invocation.invoker),
            "{label}: the failed statement wrote the invoker's actor"
        );
    }
}

/// The fused statement still takes the shared purge guard before it
/// writes: while a purge holds the guard exclusively, the save waits, and
/// it completes once the purge's transaction ends.
#[tokio::test]
async fn postgres_fused_save_waits_for_the_purge_guard() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_fused_save_waits_for_the_purge_guard",
    )
    .await
    else {
        return;
    };
    let inputs = std::sync::Arc::new(SaveInputs::new(false));
    inputs.seed(&fixture.conn).await;
    let purge = fixture.conn.begin().await.unwrap();
    crate::space_purge_records::lock(&purge).await.unwrap();
    let saver = {
        let (conn, inputs) = (fixture.conn.clone(), inputs.clone());
        tokio::spawn(async move {
            let tx = conn.begin().await.unwrap();
            let saved = inputs.save(&tx, vec![inputs.write("a", 1)]).await;
            tx.commit().await.unwrap();
            saved
        })
    };
    // The save is blocked on the advisory lock, not finished.
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        loop {
            let waiting = fixture
                .conn
                .query_one(Statement::from_string(
                    sea_orm::DatabaseBackend::Postgres,
                    "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted"
                        .to_string(),
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get_by_index::<i64>(0)
                .unwrap();
            if waiting > 0 {
                break;
            }
            assert!(!saver.is_finished(), "the save did not wait for the guard");
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the save never waited on the purge guard");
    assert!(Entity::find().all(&fixture.conn).await.unwrap().is_empty());
    purge.commit().await.unwrap();
    saver.await.unwrap().unwrap();
    assert_eq!(Entity::find().all(&fixture.conn).await.unwrap().len(), 1);
}

#[tokio::test]
async fn postgres_repeated_key_put_falls_back_and_matches_unfused_rows() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_repeated_key_put_falls_back_and_matches_unfused_rows",
    )
    .await
    else {
        return;
    };
    let inputs = SaveInputs::new(false);
    let sqlite = sqlite_db().await;
    for db in [&sqlite, &fixture.conn] {
        inputs.seed(db).await;
    }
    let make_ops = || {
        let mut first = inputs.write("a", 1);
        let mut second = inputs.write("a", 2);
        if let VersionedOperation::KvWrite { value, .. } = &mut first {
            *value = crate::hash::hash(b"first-val");
        }
        if let VersionedOperation::KvWrite { value, .. } = &mut second {
            *value = crate::hash::hash(b"second-val");
        }
        vec![first, second]
    };
    let pg_err = inputs
        .save(&fixture.conn, make_ops())
        .await
        .expect_err("duplicate (space, key, invocation) must fail");
    let sq_err = inputs
        .save(&sqlite, make_ops())
        .await
        .expect_err("duplicate (space, key, invocation) must fail on SQLite");
    assert!(matches!(sq_err, Error::Db(_)), "{sq_err:?}");
    let pg_msg = pg_err.to_string();
    assert!(
        pg_msg.contains("pk-kv_write"),
        "expected pk-kv_write conflict after unfused fallback (not ON CONFLICT 21000): {pg_msg}"
    );
}

#[tokio::test]
async fn postgres_batch_kv_delete_matches_sqlite_and_refuses_missing_target() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_batch_kv_delete_matches_sqlite_and_refuses_missing_target",
    )
    .await
    else {
        return;
    };
    let inputs_put = SaveInputs::new(false);
    let mut inputs_missing = SaveInputs::new(false);
    inputs_missing.space = inputs_put.space.clone();
    inputs_missing.epoch = inputs_put.epoch;
    inputs_missing.grant = inputs_put.grant.clone();
    inputs_missing.invocation = inputs_put.invocation.clone();
    inputs_missing.serialization = b"delete-missing-invocation-bytes".to_vec();

    let mut inputs_del = SaveInputs::new(false);
    inputs_del.space = inputs_put.space.clone();
    inputs_del.epoch = inputs_put.epoch;
    inputs_del.grant = inputs_put.grant.clone();
    inputs_del.invocation = inputs_put.invocation.clone();
    inputs_del.serialization = b"delete-invocation-bytes".to_vec();

    let sqlite = sqlite_db().await;
    for db in [&sqlite, &fixture.conn] {
        inputs_put.seed(db).await;
        inputs_put
            .save(db, vec![inputs_put.write("a", 1)])
            .await
            .unwrap();
    }
    // Missing target must fail cleanly and write no kv_delete row.
    let err = inputs_missing
        .save(&fixture.conn, vec![inputs_missing.delete("missing", 2)])
        .await;
    assert!(
        matches!(
            err,
            Err(Error::InvalidInvocation(InvocationError::MissingKvWrite(_)))
        ),
        "expected MissingKvWrite, got {err:?}"
    );
    assert_eq!(
        kv_delete::Entity::find()
            .all(&fixture.conn)
            .await
            .unwrap()
            .len(),
        0
    );

    // Valid delete updates current_kv tombstone in place and matches SQLite.
    for db in [&sqlite, &fixture.conn] {
        inputs_del
            .save(db, vec![inputs_del.delete("a", 2)])
            .await
            .unwrap();
    }
    assert_eq!(
        saved_rows(&fixture.conn).await.current,
        saved_rows(&sqlite).await.current
    );
    assert_eq!(
        saved_rows(&fixture.conn).await.deletes,
        saved_rows(&sqlite).await.deletes
    );
}
