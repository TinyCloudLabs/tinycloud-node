use super::*;
use time::OffsetDateTime;
use tinycloud_core::{
    hash::hash,
    sea_orm::{ConnectOptions, ConnectionTrait, Database, DbBackend, Statement, Value},
    sea_orm_migration::MigratorTrait,
    storage::{either::Either, StorageConfig as _},
    RecoveringConnection,
};

#[test]
fn record_earliest_due_picks_minimum_for_sub_600s_leases_on_success_and_error() {
    let now = 1_700_000_000i64;
    let slot = std::sync::Mutex::new(None::<i64>);
    // Simulated success: period = 120s, lead = 60s, new_end = now + 120 -> due_at = now + 60.
    record_earliest_due(&slot, now + 60);
    assert_eq!(*slot.lock().unwrap(), Some(now + 60));
    // Longer lease does not overwrite earlier due time.
    record_earliest_due(&slot, now + 500);
    assert_eq!(*slot.lock().unwrap(), Some(now + 60));
    // Simulated error: updates earliest_due_at to now + MIN_SCHEDULER_WAIT (1s).
    record_earliest_due(&slot, now + MIN_SCHEDULER_WAIT.as_secs() as i64);
    assert_eq!(*slot.lock().unwrap(), Some(now + 1));
}

#[tokio::test]
async fn postgres_paged_renewal_skips_not_due_batches_revocations_and_falls_back_on_replica_error()
{
    let Some(url) = std::env::var("TINYCLOUD_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        return;
    };
    if std::env::var("TINYCLOUD_ALLOW_LOCAL_PG").as_deref() != Ok("1")
        && std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
    {
        return;
    }
    let schema = format!(
        "tc_ren_pr3_{}_{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    );
    let admin = Database::connect(ConnectOptions::new(url.clone()))
        .await
        .unwrap();
    admin
        .execute(Statement::from_string(
            DbBackend::Postgres,
            format!("CREATE SCHEMA {schema}"),
        ))
        .await
        .unwrap();
    let make_pool = |schema_name: String| {
        let mut opts = ConnectOptions::new(url.clone());
        opts.max_connections(2).set_schema_search_path(schema_name);
        Database::connect(opts)
    };
    let primary_db = make_pool(schema.clone()).await.unwrap();
    tinycloud_core::migrations::Migrator::up(&primary_db, None)
        .await
        .unwrap();
    // Broken read replica URL / schema triggers fallback to primary.
    let broken_read_db = make_pool(format!("{schema}_missing")).await.unwrap();
    let secret = StaticSecret::new(vec![7u8; 64]).unwrap();
    let tempdir = tempfile::tempdir().unwrap();
    let storage = crate::storage::file_system::FileSystemConfig::new(tempdir.path())
        .open()
        .await
        .unwrap();
    let tc = crate::TinyCloud::new(
        primary_db.clone().into(),
        Either::B(storage),
        secret.clone(),
    )
    .await
    .unwrap()
    .with_read_pool(RecoveringConnection::new(broken_read_db), true);
    let identity = tc.renewal_identity().unwrap().clone();
    let now = renewal::verifier_now().unix_timestamp();

    // Insert a short (<600s) lease with a stamp strictly in the future (not due yet)
    // and one lease whose original is revoked (caught by batched revoked_chains_batch).
    let orig_future = hash(b"ren-orig-future");
    let lease_future = hash(b"ren-lease-future");
    let orig_rev = hash(b"ren-orig-rev");
    let lease_rev = hash(b"ren-lease-rev");
    let stamp_future = hash(b"ren-stamp-future");
    let prev_zero = hash(b"ren-prev-zero");
    let far_expiry = time::PrimitiveDateTime::new(
        OffsetDateTime::from_unix_timestamp(now + 3600)
            .unwrap()
            .date(),
        OffsetDateTime::from_unix_timestamp(now + 3600)
            .unwrap()
            .time(),
    );
    let future_end = time::PrimitiveDateTime::new(
        OffsetDateTime::from_unix_timestamp(now + 180)
            .unwrap()
            .date(),
        OffsetDateTime::from_unix_timestamp(now + 180)
            .unwrap()
            .time(),
    );
    let soon_exp_odt = OffsetDateTime::from_unix_timestamp(now + 10).unwrap();
    let soon_exp = time::PrimitiveDateTime::new(soon_exp_odt.date(), soon_exp_odt.time());

    for (orig, lease, period, orig_exp) in [
        (orig_future, lease_future, 120i64, far_expiry),
        (orig_rev, lease_rev, 120i64, soon_exp),
    ] {
        primary_db
            .execute(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) \
                 VALUES ($1,$2,'active',1,'did:key:owner',$3,$4,$5,$6,$7,$8)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(orig)))),
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
                    Value::String(Some(Box::new(identity.renewer_did.clone()))),
                    Value::BigInt(Some(identity.epoch as i64)),
                    Value::TimeDateTime(Some(Box::new(far_expiry))),
                    Value::TimeDateTime(Some(Box::new(orig_exp))),
                    Value::BigInt(Some(period)),
                    Value::Bytes(Some(Box::new(vec![1u8; 32]))),
                ],
            ))
            .await
            .unwrap();
    }
    primary_db
        .execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO renewal_stamp (cid, original_canonical, lease_cid, generation, previous_stamp_cid, renewer_epoch, new_end, signed_bytes, signature, replay_hash) \
             VALUES ($1,$2,$3,1,$4,$5,$6,$7,$8,$9)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(stamp_future)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(orig_future)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(lease_future)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(prev_zero)))),
                Value::BigInt(Some(identity.epoch as i64)),
                Value::TimeDateTime(Some(Box::new(future_end))),
                Value::Bytes(Some(Box::new(vec![0u8; 4]))),
                Value::Bytes(Some(Box::new(vec![0u8; 64]))),
                Value::Bytes(Some(Box::new(vec![0u8; 32]))),
            ],
        ))
        .await
        .unwrap();
    primary_db
        .execute_unprepared("INSERT INTO actor (id) VALUES ('did:key:owner'), ('did:key:holder')")
        .await
        .unwrap();
    primary_db
        .execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO delegation (id, delegator, delegatee, serialization, serialization_format) \
             VALUES ($1,'did:key:owner','did:key:holder',$2,0)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(orig_rev)))),
                Value::Bytes(Some(Box::new(vec![]))),
            ],
        ))
        .await
        .unwrap();
    primary_db
        .execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO revocation (id, revoked, revoker, serialization) \
             VALUES ($1,$2,'did:key:owner',$3)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(hash(b"rev-batch-1"))))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(orig_rev)))),
                Value::Bytes(Some(Box::new(vec![]))),
            ],
        ))
        .await
        .unwrap();

    // Paged discovery hits broken replica -> falls back to Primary cleanly.
    // `orig_future` (period=120s, stamp=now+180s -> due_at=now+120s) sets next_wait ~120s (<300s).
    let revoked = renewal::revoked_chains_batch(&primary_db, &[orig_future, orig_rev])
        .await
        .unwrap();
    assert!(revoked.contains(&orig_rev));
    assert!(!revoked.contains(&orig_future));

    let next_wait = scheduler_tick_next_wait(&tc, &secret).await.unwrap();
    assert!(
        next_wait <= std::time::Duration::from_secs(125)
            && next_wait >= std::time::Duration::from_secs(110),
        "expected next_wait ~120s for <600s lease after replica fallback, got {next_wait:?}"
    );

    admin
        .execute(Statement::from_string(
            DbBackend::Postgres,
            format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
        ))
        .await
        .unwrap();
}

#[tokio::test]
async fn postgres_revoked_chains_batch_handles_unnest_alias_twin_and_depth_overflow() {
    let Some(url) = std::env::var("TINYCLOUD_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        return;
    };
    if std::env::var("TINYCLOUD_ALLOW_LOCAL_PG").as_deref() != Ok("1")
        && std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
    {
        return;
    }
    let schema = format!(
        "tc_ren_batch_{}_{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    );
    let admin = Database::connect(ConnectOptions::new(url.clone()))
        .await
        .unwrap();
    admin
        .execute(Statement::from_string(
            DbBackend::Postgres,
            format!("CREATE SCHEMA {schema}"),
        ))
        .await
        .unwrap();
    let mut opts = ConnectOptions::new(url);
    opts.max_connections(2)
        .set_schema_search_path(schema.clone());
    let db = Database::connect(opts).await.unwrap();
    tinycloud_core::migrations::Migrator::up(&db, None)
        .await
        .unwrap();
    db.execute_unprepared("INSERT INTO actor (id) VALUES ('did:key:owner'), ('did:key:holder')")
        .await
        .unwrap();

    let insert_del = |id: tinycloud_core::hash::Hash| {
        let db = db.clone();
        async move {
            db.execute(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO delegation (id, delegator, delegatee, serialization, serialization_format) \
                 VALUES ($1,'did:key:owner','did:key:holder',$2,0)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(id)))),
                    Value::Bytes(Some(Box::new(Vec::new()))),
                ],
            ))
            .await
            .unwrap();
        }
    };
    let insert_parent = |child: tinycloud_core::hash::Hash, parent: tinycloud_core::hash::Hash| {
        let db = db.clone();
        async move {
            db.execute(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO parent_delegation (child, parent) VALUES ($1,$2)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(child)))),
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(parent)))),
                ],
            ))
            .await
            .unwrap();
        }
    };
    let insert_rev = |rev_id: tinycloud_core::hash::Hash, target: tinycloud_core::hash::Hash| {
        let db = db.clone();
        async move {
            db.execute(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO revocation (id, revoked, revoker, serialization) \
                 VALUES ($1,$2,'did:key:owner',$3)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(rev_id)))),
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(target)))),
                    Value::Bytes(Some(Box::new(vec![1]))),
                ],
            ))
            .await
            .unwrap();
        }
    };

    // 1. Direct revocation inside a batch > 520 unique IDs (exercises PG UNNEST).
    let mut query_ids = Vec::with_capacity(528);
    for i in 0..520usize {
        query_ids.push(hash(format!("pg-unnest-clean-{i}").as_bytes()));
    }
    let direct_revoked = hash(b"pg-unnest-direct-revoked");
    insert_del(direct_revoked).await;
    insert_rev(hash(b"pg-rev-direct"), direct_revoked).await;
    query_ids.push(direct_revoked);

    // 2. Alias twin revocation via `delegation_cid_alias`.
    let alias_root = hash(b"pg-alias-root");
    let alias_twin = hash(b"pg-alias-twin");
    let alias_canonical = hash(b"pg-alias-canonical");
    insert_del(alias_root).await;
    insert_del(alias_twin).await;
    for id in [alias_root, alias_twin] {
        db.execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO delegation_cid_alias (id, canonical, encrypted) VALUES ($1,$2,false)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(id)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(alias_canonical)))),
            ],
        ))
        .await
        .unwrap();
    }
    insert_rev(hash(b"pg-rev-alias-twin"), alias_twin).await;
    query_ids.push(alias_root);

    // 3. Chain at exact `MAX_CHAIN_TRAVERSAL_NODES` edges (no parent past max depth) -> NOT flagged.
    let max_nodes = tinycloud_core::models::revocation::MAX_CHAIN_TRAVERSAL_NODES;
    let ok_nodes: Vec<_> = (0..=max_nodes)
        .map(|i| hash(format!("pg-chain-ok-{i}").as_bytes()))
        .collect();
    for &node in &ok_nodes {
        insert_del(node).await;
    }
    for pair in ok_nodes.windows(2) {
        insert_parent(pair[0], pair[1]).await;
    }
    query_ids.push(ok_nodes[0]);

    // 4. Chain exceeding `MAX_CHAIN_TRAVERSAL_NODES` edges -> fail-closed flagged.
    let overflow_nodes: Vec<_> = (0..=(max_nodes + 1))
        .map(|i| hash(format!("pg-chain-overflow-{i}").as_bytes()))
        .collect();
    for &node in &overflow_nodes {
        insert_del(node).await;
    }
    for pair in overflow_nodes.windows(2) {
        insert_parent(pair[0], pair[1]).await;
    }
    query_ids.push(overflow_nodes[0]);

    let got = renewal::revoked_chains_batch(&db, &query_ids)
        .await
        .unwrap();
    let expected: std::collections::HashSet<_> = [direct_revoked, alias_root, overflow_nodes[0]]
        .into_iter()
        .collect();
    assert_eq!(got, expected);

    admin
        .execute(Statement::from_string(
            DbBackend::Postgres,
            format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
        ))
        .await
        .unwrap();
}
