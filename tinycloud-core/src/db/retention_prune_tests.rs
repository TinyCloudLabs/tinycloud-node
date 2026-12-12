use super::purge_readmission_tests::{cid_of, deleg, key, token};
use super::*;
use crate::models::revocation::RevocationCode;
use crate::space_purge_ledger::LedgerKeys;
use crate::storage::memory::MemoryStore;
use crate::types::{Ability, Caveats, Metadata, Path, SpaceIdWrap};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ConnectionTrait, Database, EntityTrait, Statement,
    TransactionTrait,
};
use std::collections::BTreeMap;
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};
use tinycloud_auth::authorization::TinyCloudRevocation;
use tinycloud_auth::resource::SpaceId;

async fn fresh_sqlite_db() -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    db
}

fn path(s: &str) -> Path {
    Path::try_from(s.to_string()).unwrap()
}

fn empty_metadata() -> Metadata {
    Metadata(BTreeMap::new())
}

async fn insert_actor<C: ConnectionTrait>(db: &C, did: &str) {
    let _ = actor::Entity::insert(actor::ActiveModel {
        id: Set(did.to_string()),
    })
    .on_conflict(
        sea_orm::sea_query::OnConflict::column(actor::Column::Id)
            .do_nothing()
            .to_owned(),
    )
    .exec(db)
    .await;
}

async fn insert_invocation<C: ConnectionTrait>(
    db: &C,
    label: &[u8],
    invoker: &str,
    issued_at: OffsetDateTime,
    resource: &str,
) -> Hash {
    let id = crate::hash::hash(label);
    invocation::ActiveModel {
        id: Set(id),
        invoker: Set(invoker.to_string()),
        issued_at: Set(issued_at),
        facts: Set(None),
        serialization: Set(label.to_vec()),
        serialization_format: Set(0),
    }
    .insert(db)
    .await
    .unwrap();
    invoked_abilities::ActiveModel {
        invocation: Set(id),
        resource: Set(resource.parse().unwrap()),
        ability: Set(
            <Ability as TryFrom<String>>::try_from("tinycloud.kv/get".to_string()).unwrap(),
        ),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

async fn insert_delegation_row<C: ConnectionTrait>(
    db: &C,
    id: Hash,
    delegator: &str,
    delegatee: &str,
    expiry: Option<OffsetDateTime>,
    ability: &str,
    resource: &str,
) {
    insert_actor(db, delegator).await;
    insert_actor(db, delegatee).await;
    delegation::ActiveModel {
        id: Set(id),
        delegator: Set(delegator.to_string()),
        delegatee: Set(delegatee.to_string()),
        expiry: Set(expiry),
        issued_at: Set(None),
        not_before: Set(None),
        facts: Set(None),
        serialization: Set(id.as_ref().to_vec()),
        serialization_format: Set(0),
        first_seen_at: Default::default(),
    }
    .insert(db)
    .await
    .unwrap();
    abilities::ActiveModel {
        resource: Set(resource.parse().unwrap()),
        ability: Set(<Ability as TryFrom<String>>::try_from(ability.to_string()).unwrap()),
        delegation: Set(id),
        caveats: Set(Caveats(BTreeMap::new())),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn assert_prune_read_invocations_exclusions<C: ConnectionTrait + TransactionTrait>(conn: &C) {
    let (_, owner_did, _) = key(0x31);
    let (_, other_did, _) = key(0x32);
    insert_actor(conn, &owner_did).await;
    insert_actor(conn, &other_did).await;

    let space_id: SpaceId = format!(
        "tinycloud:{}:default",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let space = SpaceIdWrap(space_id.clone());
    space::ActiveModel {
        id: Set(space.clone()),
    }
    .insert(conn)
    .await
    .unwrap();

    let kv_res = format!("{space_id}/kv");
    let now = OffsetDateTime::now_utc();
    let old = now - Duration::days(60);
    let cutoff = now - Duration::days(30);
    let fresh = now - Duration::days(5);

    let root_del = crate::hash::hash(b"ra-root-del");
    insert_delegation_row(
        conn,
        root_del,
        &owner_did,
        &other_did,
        None,
        "tinycloud.kv/get",
        &kv_res,
    )
    .await;

    // Epoch baseline needed by event_order / kv_write FKs.
    let ep_id = crate::hash::hash(b"ra-epoch");
    epoch::ActiveModel {
        seq: Set(0),
        id: Set(ep_id),
        space: Set(space.clone()),
    }
    .insert(conn)
    .await
    .unwrap();

    // 1) Pure old read invocations (with legacy parent_delegation edge + replay marker) -> pruned!
    let mut prunable = Vec::new();
    for i in 0..3u8 {
        let id = insert_invocation(
            conn,
            &[b"prunable-read-".as_slice(), &[i]].concat(),
            &other_did,
            old - Duration::seconds(i as i64),
            &kv_res,
        )
        .await;
        parent_delegations::ActiveModel {
            child: Set(id),
            parent: Set(root_del),
        }
        .insert(conn)
        .await
        .unwrap();
        prunable.push(id);
    }

    // 2) Recent read invocation (issued_at >= cutoff) -> kept!
    let kept_recent = insert_invocation(conn, b"kept-recent", &other_did, fresh, &kv_res).await;

    // 3) Replay row referencing a pruned invocation's content_hash + separate replay -> NEVER altered!
    invocation_replay::ActiveModel {
        content_hash: Set(prunable[0]),
        expires_at: Set(now + Duration::days(1)),
    }
    .insert(conn)
    .await
    .unwrap();
    let standalone_replay = crate::hash::hash(b"standalone-replay");
    invocation_replay::ActiveModel {
        content_hash: Set(standalone_replay),
        expires_at: Set(now - Duration::days(90)),
    }
    .insert(conn)
    .await
    .unwrap();

    // 4) kv_write exclusion (+ event_order).
    let inv_write = insert_invocation(conn, b"kept-kv-write", &owner_did, old, &kv_res).await;
    event_order::ActiveModel {
        seq: Set(1),
        epoch: Set(ep_id),
        epoch_seq: Set(0),
        event: Set(inv_write),
        space: Set(space.clone()),
    }
    .insert(conn)
    .await
    .unwrap();
    let key_write = path("k-write");
    kv_write::ActiveModel {
        space: Set(space.clone()),
        key: Set(key_write.clone()),
        invocation: Set(inv_write),
        seq: Set(1),
        epoch: Set(ep_id),
        epoch_seq: Set(0),
        value: Set(crate::hash::hash(b"v1")),
        generation: Set(0),
        metadata: Set(empty_metadata()),
        size: Set(Some(2)),
    }
    .insert(conn)
    .await
    .unwrap();

    // 5) kv_delete (deleted_invocation_id + invocation_id) exclusion.
    let inv_deleted_target =
        insert_invocation(conn, b"kept-deleted-target", &owner_did, old, &kv_res).await;
    event_order::ActiveModel {
        seq: Set(2),
        epoch: Set(ep_id),
        epoch_seq: Set(1),
        event: Set(inv_deleted_target),
        space: Set(space.clone()),
    }
    .insert(conn)
    .await
    .unwrap();
    let key_del = path("k-del");
    kv_write::ActiveModel {
        space: Set(space.clone()),
        key: Set(key_del.clone()),
        invocation: Set(inv_deleted_target),
        seq: Set(2),
        epoch: Set(ep_id),
        epoch_seq: Set(1),
        value: Set(crate::hash::hash(b"v2")),
        generation: Set(0),
        metadata: Set(empty_metadata()),
        size: Set(Some(2)),
    }
    .insert(conn)
    .await
    .unwrap();
    let inv_delete_op = insert_invocation(conn, b"kept-kv-delete", &owner_did, old, &kv_res).await;
    kv_delete::ActiveModel {
        invocation_id: Set(inv_delete_op),
        space: Set(space.clone()),
        key: Set(key_del.clone()),
        deleted_invocation_id: Set(inv_deleted_target),
    }
    .insert(conn)
    .await
    .unwrap();

    // Remove the kv_write dependency check by seeing what happens if an invocation ONLY appears in event_order:
    let inv_event_order_only =
        insert_invocation(conn, b"kept-event-order-only", &owner_did, old, &kv_res).await;
    event_order::ActiveModel {
        seq: Set(3),
        epoch: Set(ep_id),
        epoch_seq: Set(2),
        event: Set(inv_event_order_only),
        space: Set(space.clone()),
    }
    .insert(conn)
    .await
    .unwrap();

    // 6) current_kv exclusion (distinct invocation not in kv_write).
    let inv_current_kv =
        insert_invocation(conn, b"kept-current-kv", &owner_did, old, &kv_res).await;
    current_kv::ActiveModel {
        space: Set(space.clone()),
        key: Set(path("k-curr")),
        invocation: Set(inv_current_kv),
        seq: Set(4),
        epoch: Set(ep_id),
        epoch_seq: Set(3),
        value: Set(crate::hash::hash(b"v3")),
        generation: Set(0),
        metadata: Set(empty_metadata()),
        size: Set(Some(2)),
        deleted: Set(false),
    }
    .insert(conn)
    .await
    .unwrap();

    // 7) kv_erasure and kv_erasure_release exclusions.
    let inv_erasure = insert_invocation(conn, b"kept-kv-erasure", &owner_did, old, &kv_res).await;
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "INSERT INTO kv_erasure (space, delete_invocation, key, key_hash, delete_seq, delete_epoch, delete_epoch_seq, tier, tier_source, tier_reason, deadline_at, due_at) \
         VALUES ($1, $2, 'e-key', $3, 5, $4, 4, 'unknown', 'none', 'no_entry', $5, $5)",
        [
            space_id.to_string().into(),
            inv_erasure.into(),
            vec![0u8; 32].into(),
            ep_id.into(),
            now.into(),
        ],
    ))
    .await
    .unwrap();

    let inv_erasure_release =
        insert_invocation(conn, b"kept-kv-erasure-release", &owner_did, old, &kv_res).await;
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "INSERT INTO kv_erasure_release (space, invocation, key_hash, key, released_at) \
         VALUES ($1, $2, $3, 'er-key', $4)",
        [
            space_id.to_string().into(),
            inv_erasure_release.into(),
            vec![1u8; 32].into(),
            now.into(),
        ],
    ))
    .await
    .unwrap();

    // 8) space_purge_shared_residue exclusion.
    let inv_residue = insert_invocation(conn, b"kept-residue", &owner_did, old, &kv_res).await;
    space_purge_shared_residue::ActiveModel {
        purge_id: Set("purge-1".to_string()),
        record_kind: Set("invocation".to_string()),
        record_id: Set(inv_residue),
    }
    .insert(conn)
    .await
    .unwrap();

    // Bounded run: batch_rows = 2, max_batches = 1 deletes 2 of 3 prunable invocations.
    assert_eq!(
        prune_expired_read_invocations(conn, cutoff, 2, 1)
            .await
            .unwrap(),
        2
    );
    // Second sweep cleans the 3rd prunable invocation and leaves all excluded/fresh ones untouched.
    assert_eq!(
        prune_expired_read_invocations(conn, cutoff, 2, 10)
            .await
            .unwrap(),
        1
    );
    // Idempotent once clean.
    assert_eq!(
        prune_expired_read_invocations(conn, cutoff, 2, 10)
            .await
            .unwrap(),
        0
    );

    for gone in &prunable {
        assert!(invocation::Entity::find_by_id(*gone)
            .one(conn)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            invoked_abilities::Entity::find()
                .filter(invoked_abilities::Column::Invocation.eq(*gone))
                .count(conn)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            parent_delegations::Entity::find()
                .filter(parent_delegations::Column::Child.eq(*gone))
                .count(conn)
                .await
                .unwrap(),
            0
        );
    }

    for kept in [
        kept_recent,
        inv_write,
        inv_deleted_target,
        inv_delete_op,
        inv_event_order_only,
        inv_current_kv,
        inv_erasure,
        inv_erasure_release,
        inv_residue,
    ] {
        assert!(
            invocation::Entity::find_by_id(kept)
                .one(conn)
                .await
                .unwrap()
                .is_some(),
            "excluded/fresh invocation {kept:?} must be preserved"
        );
    }

    assert_eq!(
        invocation_replay::Entity::find().count(conn).await.unwrap(),
        2
    );
}

#[tokio::test]
async fn retention_prune_expired_read_invocations_honors_all_exclusions_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_prune_read_invocations_exclusions(&sqlite).await;

    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_expired_read_invocations")
            .await
    {
        assert_prune_read_invocations_exclusions(&pg.conn).await;
    }
}

async fn seed_alias_row<C: ConnectionTrait>(db: &C, stored_id: Hash, canonical_id: Hash) {
    delegation_cid_alias::ActiveModel {
        id: Set(stored_id),
        canonical: Set(canonical_id),
        encrypted: Set(false),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn assert_prune_expired_delegations_all_guards<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
) {
    let (_, owner_did, _) = key(0x41);
    let (_, holder_a, _) = key(0x42);
    let (_, holder_b, _) = key(0x43);
    let (_, holder_c, _) = key(0x44);
    insert_actor(conn, &owner_did).await;
    insert_actor(conn, &holder_a).await;
    insert_actor(conn, &holder_b).await;
    insert_actor(conn, &holder_c).await;

    let space_id: SpaceId = format!(
        "tinycloud:{}:default",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let kv_res = format!("{space_id}/kv");
    let del_res = format!("{space_id}/delegation");
    let now = OffsetDateTime::now_utc();
    let skew = Duration::seconds(60);
    let cutoff = now - Duration::days(30);
    let old_expired = now - Duration::days(45);
    let future = now + Duration::days(10);

    // -----------------------------------------------------------------
    // Guard 1: Leaf-only across alias family (twin encoding's child blocks!)
    // -----------------------------------------------------------------
    let d_parent_1 = crate::hash::hash(b"del-guard1-parent-1");
    let d_parent_2 = crate::hash::hash(b"del-guard1-parent-2");
    let c_parent_canon = crate::hash::hash(b"del-guard1-canon");
    insert_delegation_row(
        conn,
        d_parent_1,
        &owner_did,
        &holder_a,
        Some(old_expired),
        "tinycloud.kv/get",
        &kv_res,
    )
    .await;
    insert_delegation_row(
        conn,
        d_parent_2,
        &owner_did,
        &holder_a,
        Some(future),
        "tinycloud.kv/get",
        &kv_res,
    )
    .await;
    seed_alias_row(conn, d_parent_1, c_parent_canon).await;
    seed_alias_row(conn, d_parent_2, c_parent_canon).await;
    let d_live_child = crate::hash::hash(b"del-guard1-child");
    insert_delegation_row(
        conn,
        d_live_child,
        &holder_a,
        &holder_b,
        Some(future),
        "tinycloud.kv/get",
        &kv_res,
    )
    .await;
    // Child cites twin d_parent_2 (sharing c_parent_canon with expired d_parent_1).
    parent_delegations::ActiveModel {
        parent: Set(d_parent_2),
        child: Set(d_live_child),
    }
    .insert(conn)
    .await
    .unwrap();

    // -----------------------------------------------------------------
    // Guard 2A: Expired past grace blocked by active renewal_stamp OR lease
    // -----------------------------------------------------------------
    let d_stamped = crate::hash::hash(b"del-guard2-stamped");
    let c_stamped = crate::hash::hash(b"del-guard2-stamped-canon");
    insert_delegation_row(
        conn,
        d_stamped,
        &owner_did,
        &holder_a,
        Some(old_expired),
        "tinycloud.kv/get",
        &kv_res,
    )
    .await;
    seed_alias_row(conn, d_stamped, c_stamped).await;
    let lease_for_stamped = crate::hash::hash(b"del-guard2-lease-for-stamp");
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) \
         VALUES ($1, $2, 'active', 1, $3, $4, 1, $5, $6, 3600, $7)",
        [
            c_stamped.into(),
            lease_for_stamped.into(),
            owner_did.clone().into(),
            holder_a.clone().into(),
            old_expired.into(),
            old_expired.into(),
            vec![1u8; 32].into(),
        ],
    ))
    .await
    .unwrap();
    // Active stamp extends new_end past cutoff even though lease_expiry and d_stamped.expiry are old!
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "INSERT INTO renewal_stamp (cid, original_canonical, lease_cid, generation, previous_stamp_cid, renewer_epoch, new_end, signed_bytes, signature, replay_hash) \
         VALUES ($1, $2, $3, 1, $3, 1, $4, $5, $6, $7)",
        [
            crate::hash::hash(b"stamp-1").into(),
            c_stamped.into(),
            lease_for_stamped.into(),
            future.into(),
            b"sb".to_vec().into(),
            vec![2u8; 64].into(),
            crate::hash::hash(b"rph-1").into(),
        ],
    ))
    .await
    .unwrap();

    // Active non-revoked renewal lease without stamp also blocks expiry prune.
    let d_active_lease = crate::hash::hash(b"del-guard2-active-lease");
    insert_delegation_row(
        conn,
        d_active_lease,
        &owner_did,
        &holder_a,
        Some(old_expired),
        "tinycloud.kv/get",
        &kv_res,
    )
    .await;
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) \
         VALUES ($1, $2, 'active', 1, $3, $4, 1, $5, $6, 3600, $7)",
        [
            d_active_lease.into(),
            crate::hash::hash(b"lease-active").into(),
            owner_did.clone().into(),
            holder_a.clone().into(),
            future.into(),
            old_expired.into(),
            vec![3u8; 32].into(),
        ],
    ))
    .await
    .unwrap();

    // Expired delegation with REVOKED future-dated lease AND expired stamps CAN be pruned and cleans up renewal rows!
    let d_revoked_lease = crate::hash::hash(b"del-guard2-revoked-lease");
    insert_delegation_row(
        conn,
        d_revoked_lease,
        &owner_did,
        &holder_a,
        Some(old_expired),
        "tinycloud.kv/get",
        &kv_res,
    )
    .await;
    let revoked_lease_cid = crate::hash::hash(b"lease-revoked");
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) \
         VALUES ($1, $2, 'revoked', 1, $3, $4, 1, $5, $6, 3600, $7)",
        [
            d_revoked_lease.into(),
            revoked_lease_cid.into(),
            owner_did.clone().into(),
            holder_a.clone().into(),
            future.into(),
            old_expired.into(),
            vec![4u8; 32].into(),
        ],
    ))
    .await
    .unwrap();
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "INSERT INTO renewal_stamp (cid, original_canonical, lease_cid, generation, previous_stamp_cid, renewer_epoch, new_end, signed_bytes, signature, replay_hash) \
         VALUES ($1, $2, $3, 1, $3, 1, $4, $5, $6, $7)",
        [
            crate::hash::hash(b"stamp-revoked").into(),
            d_revoked_lease.into(),
            revoked_lease_cid.into(),
            old_expired.into(),
            b"sb".to_vec().into(),
            vec![5u8; 64].into(),
            crate::hash::hash(b"rph-2").into(),
        ],
    ))
    .await
    .unwrap();

    // -----------------------------------------------------------------
    // Guard 3: All 6 policy reference tables block pruning.
    // -----------------------------------------------------------------
    let d_pol_v3_root = crate::hash::hash(b"pol-v3-root");
    let d_pol_v3_session = crate::hash::hash(b"pol-v3-session");
    let d_pol_v3_reg = crate::hash::hash(b"pol-v3-reg");
    let d_pol_share = crate::hash::hash(b"pol-owner-share");
    let d_pol_deleg = crate::hash::hash(b"pol-delegation");
    let d_pol_edge = crate::hash::hash(b"pol-edge");
    for d in [
        d_pol_v3_root,
        d_pol_v3_session,
        d_pol_v3_reg,
        d_pol_share,
        d_pol_deleg,
        d_pol_edge,
    ] {
        insert_delegation_row(
            conn,
            d,
            &owner_did,
            &holder_a,
            Some(old_expired),
            "tinycloud.kv/get",
            &kv_res,
        )
        .await;
    }
    let now_s = now.format(&Rfc3339).unwrap();
    let old_s = old_expired.format(&Rfc3339).unwrap();
    policy_v3_root::ActiveModel {
        root_cid: Set(d_pol_v3_root.to_cid(0x55).to_string()),
        policy_cid: Set(crate::hash::hash(b"p1").to_cid(0x55).to_string()),
        role: Set("owner".into()),
        authorization_bytes: Set(vec![1]),
        status_checkpoint_bytes: Set(None),
        previous_checkpoint_digest_hex: Set(None),
        status_sequence: Set(1),
        admission_epoch: Set(1),
        status_checked_at: Set(None),
        status_fresh_until: Set(None),
        revoked_at: Set(None),
        revocation_bytes: Set(None),
    }
    .insert(conn)
    .await
    .unwrap();
    policy_v3_session::ActiveModel {
        session_cid: Set(d_pol_v3_session.to_cid(0x55).to_string()),
        policy_cid: Set(crate::hash::hash(b"p2").to_cid(0x55).to_string()),
        authorization_bytes: Set(vec![1]),
        recipient_did: Set(holder_a.clone()),
        claim_jti: Set("jti".into()),
        claim_digest_hex: Set("00".into()),
        vp_digest_hex: Set("00".into()),
        state: Set("admitted".into()),
        not_before: Set(old_s.clone()),
        expires_at: Set(now_s.clone()),
        admitted_at: Set(Some(old_s.clone())),
    }
    .insert(conn)
    .await
    .unwrap();
    policy_v3_registration::ActiveModel {
        policy_cid: Set(crate::hash::hash(b"p3").to_cid(0x55).to_string()),
        policy_bytes: Set(b"{}".to_vec()),
        policy_digest_hex: Set("00".into()),
        owner_did: Set(owner_did.clone()),
        policy_root_cid: Set(d_pol_v3_reg.to_cid(0x55).to_string()),
        enforcement_root_cid: Set(crate::hash::hash(b"er3").to_cid(0x55).to_string()),
        content_source_digest_hex: Set("00".into()),
        native_projection_hash_hex: Set("00".into()),
        attested_enforcer_binding_bytes: Set(vec![1]),
        registered_at: Set(old_s.clone()),
        expires_at: Set(now_s.clone()),
    }
    .insert(conn)
    .await
    .unwrap();
    owner_share_policy::ActiveModel {
        policy_cid: Set(crate::hash::hash(b"osp-pol").to_cid(0x55).to_string()),
        registration_cid: Set(crate::hash::hash(b"osp-reg").to_cid(0x55).to_string()),
        owner_delegation_cid: Set(d_pol_share.to_cid(0x55).to_string()),
        enforcement_delegation_cid: Set(crate::hash::hash(b"osp-enf").to_cid(0x55).to_string()),
        policy_bytes: Set(vec![1]),
        policy_bytes_format: Set(0),
        enforcement_delegation_bytes: Set(vec![1]),
        enforcement_delegation_bytes_format: Set(0),
        policy_proof: Set("p".into()),
        policy_digest: Set("d".into()),
        matcher_digest: Set("m".into()),
        content_source_digest: Set("s".into()),
        owner_did: Set(owner_did.clone()),
        share_key_did: Set(holder_a.clone()),
        enforcer_did: Set(holder_b.clone()),
        node_audience: Set(owner_did.clone()),
        target_origin: Set("https://example.com".into()),
        space_id: Set(space_id.to_string()),
        resource_kind: Set("kv".into()),
        resource_path: Set("doc".into()),
        actions: Set(serde_json::json!([])),
        registered_at: Set(old_s.clone()),
        expires_at: Set(now_s.clone()),
        revoked_at: Set(None),
    }
    .insert(conn)
    .await
    .unwrap();
    let d_pol_deleg_cid = d_pol_deleg.to_cid(0x55).to_string();
    let d_pol_edge_cid = d_pol_edge.to_cid(0x55).to_string();
    for cid_str in [&d_pol_deleg_cid, &d_pol_edge_cid] {
        policy_delegation::ActiveModel {
            delegation_cid: Set(cid_str.clone()),
            role: Set("session".into()),
            delegation_mode: Set("attenuable".into()),
            artifact_json: Set(serde_json::json!({"delegationCid": cid_str})),
            not_before: Set(old_s.clone()),
            expires_at: Set(now_s.clone()),
            status_checked_at: Set(old_s.clone()),
            status_fresh_until: Set(None),
            status_sequence: Set(1),
            revoked_at: Set(None),
        }
        .insert(conn)
        .await
        .unwrap();
    }
    policy_edge::ActiveModel {
        child_cid: Set(d_pol_edge_cid),
        position: Set(0),
        parent_cid: Set(d_pol_deleg_cid),
        edge_kind: Set("proof".into()),
    }
    .insert(conn)
    .await
    .unwrap();

    // -----------------------------------------------------------------
    // Guard 4: space_purge_shared_residue blocks pruning.
    // -----------------------------------------------------------------
    let d_residue = crate::hash::hash(b"del-guard4-residue");
    insert_delegation_row(
        conn,
        d_residue,
        &owner_did,
        &holder_a,
        Some(old_expired),
        "tinycloud.kv/get",
        &kv_res,
    )
    .await;
    space_purge_shared_residue::ActiveModel {
        purge_id: Set("purge-res".into()),
        record_kind: Set("delegation".into()),
        record_id: Set(d_residue),
    }
    .insert(conn)
    .await
    .unwrap();

    // -----------------------------------------------------------------
    // Guard 5: tinycloud.delegation/list preserved while delegatee is delegator on a surviving row
    // -----------------------------------------------------------------
    let d_list = crate::hash::hash(b"del-guard5-list");
    insert_delegation_row(
        conn,
        d_list,
        &owner_did,
        &holder_b,
        Some(old_expired),
        "tinycloud.delegation/list",
        &del_res,
    )
    .await;
    // holder_b issued an unexpired independent grant to holder_c -> blocks pruning d_list AND preserves account_session_dids!
    let d_holder_b_grant = crate::hash::hash(b"del-guard5-child-delegator");
    insert_delegation_row(
        conn,
        d_holder_b_grant,
        &holder_b,
        &holder_c,
        Some(future),
        "tinycloud.kv/get",
        &kv_res,
    )
    .await;

    // -----------------------------------------------------------------
    // Multi-hop expired chain (root -> mid -> leaf) + Guard 6 delegation_mode FK
    // -----------------------------------------------------------------
    let hop_root = crate::hash::hash(b"hop-root");
    let hop_mid = crate::hash::hash(b"hop-mid");
    let hop_leaf = crate::hash::hash(b"hop-leaf");
    for (id, parent) in [
        (hop_root, None),
        (hop_mid, Some(hop_root)),
        (hop_leaf, Some(hop_mid)),
    ] {
        insert_delegation_row(
            conn,
            id,
            &owner_did,
            &holder_c,
            Some(old_expired),
            "tinycloud.kv/get",
            &kv_res,
        )
        .await;
        delegation_mode::ActiveModel {
            delegation_id: Set(id),
            mode: Set("attenuable".into()),
        }
        .insert(conn)
        .await
        .unwrap();
        if let Some(p) = parent {
            parent_delegations::ActiveModel {
                parent: Set(p),
                child: Set(id),
            }
            .insert(conn)
            .await
            .unwrap();
        }
    }

    // Pass 1 (max_batches = 1, batch_rows = 100): ONLY leaves are eligible (`d_revoked_lease` and `hop_leaf`)!
    let pass1 = prune_expired_delegations(conn, cutoff, now, skew, 100, 1)
        .await
        .unwrap();
    assert_eq!(pass1, 2);
    assert!(delegation::Entity::find_by_id(d_revoked_lease)
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert!(delegation::Entity::find_by_id(hop_leaf)
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert!(delegation::Entity::find_by_id(hop_mid)
        .one(conn)
        .await
        .unwrap()
        .is_some());
    assert!(delegation::Entity::find_by_id(hop_root)
        .one(conn)
        .await
        .unwrap()
        .is_some());

    // Renewal rows for `d_revoked_lease` were cleaned, while active stamped & leased rows survived!
    let (remaining_stamps, remaining_leases) = super::retention_prune::load_renewal_rows_for_test(
        conn,
        &[
            d_revoked_lease,
            d_stamped,
            lease_for_stamped,
            d_active_lease,
        ],
    )
    .await;
    assert_eq!(remaining_stamps, 1, "active stamp survives");
    assert_eq!(
        remaining_leases, 2,
        "leased/stamped active rows survive, revoked lease cleaned"
    );

    // Pass 2 (max_batches = 1): `hop_mid` becomes a leaf and prunes! `hop_root` remains.
    assert_eq!(
        prune_expired_delegations(conn, cutoff, now, skew, 100, 1)
            .await
            .unwrap(),
        1
    );
    assert!(delegation::Entity::find_by_id(hop_mid)
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert!(delegation::Entity::find_by_id(hop_root)
        .one(conn)
        .await
        .unwrap()
        .is_some());

    // Pass 3 (max_batches = 1): `hop_root` prunes!
    assert_eq!(
        prune_expired_delegations(conn, cutoff, now, skew, 100, 1)
            .await
            .unwrap(),
        1
    );
    assert!(delegation::Entity::find_by_id(hop_root)
        .one(conn)
        .await
        .unwrap()
        .is_none());

    // Verify all guarded delegations survived and account_session_dids still includes holder_b!
    for survived in [
        d_parent_1,
        d_parent_2,
        d_live_child,
        d_stamped,
        d_active_lease,
        d_pol_v3_root,
        d_pol_v3_session,
        d_pol_v3_reg,
        d_pol_share,
        d_pol_deleg,
        d_pol_edge,
        d_residue,
        d_list,
        d_holder_b_grant,
    ] {
        assert!(
            delegation::Entity::find_by_id(survived)
                .one(conn)
                .await
                .unwrap()
                .is_some(),
            "guarded delegation {survived:?} must be preserved"
        );
    }
    let sessions = account_session_dids(conn, &owner_did).await.unwrap();
    assert!(
        sessions.contains(&holder_b),
        "account_session_dids must stay intact while holder_b delegates"
    );

    // Once holder_b's surviving child delegation is gone, d_list itself becomes prunable!
    abilities::Entity::delete_many()
        .filter(abilities::Column::Delegation.eq(d_holder_b_grant))
        .exec(conn)
        .await
        .unwrap();
    delegation::Entity::delete_by_id(d_holder_b_grant)
        .exec(conn)
        .await
        .unwrap();
    assert_eq!(
        prune_expired_delegations(conn, cutoff, now, skew, 100, 5)
            .await
            .unwrap(),
        1,
        "d_list prunes once delegatee no longer appears as delegator on any surviving delegation"
    );
    assert!(delegation::Entity::find_by_id(d_list)
        .one(conn)
        .await
        .unwrap()
        .is_none());

    // Ensure non-leaf d_parent_canon + all other guarded rows STILL stay untouched on subsequent sweeps.
    assert_eq!(
        prune_expired_delegations(conn, cutoff, now, skew, 100, 5)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn retention_prune_expired_delegations_enforces_all_guards_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_prune_expired_delegations_all_guards(&sqlite).await;

    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_expired_delegations_guards")
            .await
    {
        assert_prune_expired_delegations_all_guards(&pg.conn).await;
    }
}

async fn assert_revoked_unexpired_tombstone_blocks_resubmit(conn: DatabaseConnection) {
    let db = SpaceDatabase::new(
        conn.clone(),
        MemoryStore::default(),
        StaticSecret::new(vec![0x42; 32]).unwrap(),
    )
    .await
    .unwrap();
    let (_, owner_did, _) = key(0x51);
    let (_, holder, _) = key(0x52);
    let space: SpaceId = format!(
        "tinycloud:{}:default",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let kv = format!("{space}/kv/doc");
    let now = OffsetDateTime::now_utc();
    let future_exp = (now + Duration::days(30)).unix_timestamp();

    let signed_tok = token(
        0x51,
        &holder,
        &kv,
        "tinycloud.kv/get",
        &[],
        "rev-tombstone-prune",
        future_exp,
    );
    let del_id = cid_of(&signed_tok);
    db.delegate(deleg(&signed_tok))
        .await
        .map_err(|e| e.to_string())
        .unwrap();

    let rev_tok = token(
        0x51,
        &owner_did,
        &format!("urn:cid:{}", del_id.to_cid(0x55)),
        "tinycloud.delegation/revoke",
        &[],
        "revoke-signed-tok",
        (now + Duration::minutes(10)).unix_timestamp(),
    );
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&rev_tok).unwrap())
        .await
        .map_err(|e| e.to_string())
        .unwrap();

    // Backdate revocation.revoked_at past grace while delegation itself has future expiry.
    revocation::Entity::update_many()
        .col_expr(
            revocation::Column::RevokedAt,
            sea_orm::sea_query::Expr::value(now - Duration::days(40)),
        )
        .filter(revocation::Column::Revoked.eq(del_id))
        .exec(&conn)
        .await
        .unwrap();

    let cutoff = now - Duration::days(30);
    let pruned = prune_expired_delegations(&conn, cutoff, now, Duration::seconds(60), 50, 5)
        .await
        .unwrap();
    assert_eq!(pruned, 1);
    assert!(delegation::Entity::find_by_id(del_id)
        .one(&conn)
        .await
        .unwrap()
        .is_none());
    assert_eq!(revocation::Entity::find().count(&conn).await.unwrap(), 0);

    // Tombstone MUST exist and refuse re-admission of the identical signed delegation!
    let tombstones = revocation_tombstone::Entity::find()
        .all(&conn)
        .await
        .unwrap();
    assert_eq!(tombstones.len(), 1);
    assert_eq!(tombstones[0].delegation_canonical, del_id);

    let err = db.delegate(deleg(&signed_tok)).await.unwrap_err();
    assert_eq!(
        err.revocation_code(),
        Some(RevocationCode::DelegationRevoked)
    );
}

#[tokio::test]
async fn retention_prune_revoked_unexpired_writes_tombstone_and_blocks_resubmit() {
    let sqlite = fresh_sqlite_db().await;
    assert_revoked_unexpired_tombstone_blocks_resubmit(sqlite).await;

    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_revoked_tombstone").await
    {
        assert_revoked_unexpired_tombstone_blocks_resubmit(pg.conn.clone()).await;
    }
}

async fn assert_renewed_then_revoked_and_revocation_parent_edge_cleanup<
    C: ConnectionTrait + TransactionTrait,
>(
    conn: &C,
) {
    let (_, owner_did, _) = key(0x71);
    let (_, holder_did, _) = key(0x72);
    insert_actor(conn, &owner_did).await;
    insert_actor(conn, &holder_did).await;

    let space: SpaceId = format!(
        "tinycloud:{}:default",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let kv_res = format!("{space}/kv");
    let now = OffsetDateTime::now_utc();
    let skew = Duration::seconds(60);
    let cutoff = now - Duration::days(30);
    let old_expired = now - Duration::days(45);
    let old_revoked = now - Duration::days(40);
    let future = now + Duration::days(10);

    // 1. Renewed-then-revoked delegation: original expiry < tombstone_floor,
    //    lease_expiry < tombstone_floor, renewal_stamp.new_end >= tombstone_floor.
    let del_renewed_revoked = crate::hash::hash(b"del-renewed-then-revoked");
    let del_renewed_canon = crate::hash::hash(b"del-renewed-then-revoked-canon");
    insert_delegation_row(
        conn,
        del_renewed_revoked,
        &owner_did,
        &holder_did,
        Some(old_expired),
        "tinycloud.kv/get",
        &kv_res,
    )
    .await;
    seed_alias_row(conn, del_renewed_revoked, del_renewed_canon).await;
    let lease_cid = crate::hash::hash(b"renewed-revoked-lease");
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) \
         VALUES ($1, $2, 'revoked', 1, $3, $4, 1, $5, $6, 3600, $7)",
        [
            del_renewed_canon.into(),
            lease_cid.into(),
            owner_did.clone().into(),
            holder_did.clone().into(),
            old_expired.into(),
            old_expired.into(),
            vec![7u8; 32].into(),
        ],
    ))
    .await
    .unwrap();
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "INSERT INTO renewal_stamp (cid, original_canonical, lease_cid, generation, previous_stamp_cid, renewer_epoch, new_end, signed_bytes, signature, replay_hash) \
         VALUES ($1, $2, $3, 1, $3, 1, $4, $5, $6, $7)",
        [
            crate::hash::hash(b"renewed-revoked-stamp").into(),
            del_renewed_canon.into(),
            lease_cid.into(),
            future.into(),
            b"sb".to_vec().into(),
            vec![8u8; 64].into(),
            crate::hash::hash(b"renewed-revoked-rph").into(),
        ],
    ))
    .await
    .unwrap();
    let rev_renewed = crate::hash::hash(b"rev-for-renewed-del");
    revocation::ActiveModel {
        id: Set(rev_renewed),
        revoker: Set(owner_did.clone()),
        revoked: Set(del_renewed_revoked),
        serialization: Set(b"rev-renewed".to_vec()),
        revoked_at: Set(Some(old_revoked)),
    }
    .insert(conn)
    .await
    .unwrap();

    // 2. Revocation carrying a parent_delegation edge referencing an ancestor delegation.
    let anc_del = crate::hash::hash(b"rev-edge-ancestor");
    let leaf_del = crate::hash::hash(b"rev-edge-leaf");
    insert_delegation_row(
        conn,
        anc_del,
        &owner_did,
        &holder_did,
        Some(old_expired),
        "tinycloud.kv/get",
        &kv_res,
    )
    .await;
    insert_delegation_row(
        conn,
        leaf_del,
        &owner_did,
        &holder_did,
        Some(old_expired),
        "tinycloud.kv/get",
        &kv_res,
    )
    .await;
    let rev_with_edge = crate::hash::hash(b"rev-with-parent-edge");
    revocation::ActiveModel {
        id: Set(rev_with_edge),
        revoker: Set(owner_did.clone()),
        revoked: Set(leaf_del),
        serialization: Set(b"rev-edge".to_vec()),
        revoked_at: Set(Some(old_revoked)),
    }
    .insert(conn)
    .await
    .unwrap();
    parent_delegations::ActiveModel {
        parent: Set(anc_del),
        child: Set(rev_with_edge),
    }
    .insert(conn)
    .await
    .unwrap();

    // Pass 1 (max_batches = 1): prunes del_renewed_revoked and leaf_del; anc_del is blocked by rev_with_edge's parent_delegation edge.
    let pass1 = prune_expired_delegations(conn, cutoff, now, skew, 100, 1)
        .await
        .unwrap();
    assert_eq!(pass1, 2);
    assert!(delegation::Entity::find_by_id(del_renewed_revoked)
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert!(delegation::Entity::find_by_id(leaf_del)
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert!(delegation::Entity::find_by_id(anc_del)
        .one(conn)
        .await
        .unwrap()
        .is_some());

    // Assert tombstone WAS written for del_renewed_revoked because effective_expiry >= tombstone_floor.
    assert!(
        revocation_tombstone::Entity::find_by_id(del_renewed_canon)
            .one(conn)
            .await
            .unwrap()
            .is_some(),
        "renewed-then-revoked delegation with renewal_stamp.new_end >= tombstone_floor must be tombstoned"
    );
    assert!(
        revocation_tombstone::Entity::find_by_id(del_renewed_revoked)
            .one(conn)
            .await
            .unwrap()
            .is_some()
    );

    // Assert rev_with_edge's parent_delegation row was cleaned up in the SAME transaction as leaf_del!
    assert_eq!(
        parent_delegations::Entity::find()
            .filter(parent_delegations::Column::Child.eq(rev_with_edge))
            .count(conn)
            .await
            .unwrap(),
        0,
        "deleted revocation's parent_delegation child edge must be removed"
    );

    // Pass 2 (max_batches = 1): anc_del is no longer blocked and prunes cleanly!
    let pass2 = prune_expired_delegations(conn, cutoff, now, skew, 100, 1)
        .await
        .unwrap();
    assert_eq!(pass2, 1);
    assert!(delegation::Entity::find_by_id(anc_del)
        .one(conn)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn retention_prune_renewed_then_revoked_tombstone_and_revocation_parent_edge_cleanup() {
    let sqlite = fresh_sqlite_db().await;
    assert_renewed_then_revoked_and_revocation_parent_edge_cleanup(&sqlite).await;

    if let Some(pg) = crate::test_support::PostgresTestSchema::new(
        "retention_prune_renewed_revoked_and_rev_edges",
    )
    .await
    {
        assert_renewed_then_revoked_and_revocation_parent_edge_cleanup(&pg.conn).await;
    }
}

#[tokio::test]
async fn postgres_retention_prune_compatible_with_space_purge() {
    let Some(pg) = crate::test_support::PostgresTestSchema::new(
        "postgres_retention_prune_compatible_with_space_purge",
    )
    .await
    else {
        return;
    };
    let conn = &pg.conn;
    let (_, owner_did, _) = key(0x61);
    let (holder_jwk, holder_did, holder_vm) = key(0x62);
    let (_, other_did, _) = key(0x63);
    insert_actor(conn, &owner_did).await;
    insert_actor(conn, &holder_did).await;
    insert_actor(conn, &other_did).await;

    let space_a: SpaceId = format!(
        "tinycloud:{}:space-a",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let space_b: SpaceId = format!(
        "tinycloud:{}:space-b",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    for s in [&space_a, &space_b] {
        space::ActiveModel {
            id: Set(SpaceIdWrap(s.clone())),
        }
        .insert(conn)
        .await
        .unwrap();
    }

    let now = OffsetDateTime::now_utc();
    let old = now - Duration::days(60);
    let cutoff = now - Duration::days(30);

    // Run retention shrink first, then complete SpacePurge with real signed records.
    use crate::read_audit::ReadAuditPipeline;
    use tinycloud_auth::{
        authorization::{make_invocation_from_uris, InvocationOptions},
        resource::ResourceId,
    };

    let db = SpaceDatabase::new(
        conn.clone(),
        MemoryStore::default(),
        StaticSecret::new(vec![0x42; 32]).unwrap(),
    )
    .await
    .unwrap();
    let sign_inv = |space: &SpaceId, proof_id: Hash, key_name: &str| {
        let cap_uri = format!("{space}/kv/{key_name}")
            .parse::<ResourceId>()
            .unwrap()
            .as_uri();
        let parent_cid = proof_id.to_cid(0x55);
        let signed = make_invocation_from_uris(
            vec![(cap_uri, vec!["tinycloud.kv/get".parse().unwrap()])],
            &parent_cid,
            &holder_jwk,
            &holder_vm,
            (now + Duration::days(30)).unix_timestamp() as f64,
            InvocationOptions::default(),
        )
        .unwrap();
        let encoded = signed.encode().unwrap().into_bytes();
        let event = crate::events::SerializedEvent(
            crate::util::InvocationInfo::try_from(signed).unwrap(),
            encoded,
        );
        let id = event.content_hash();
        (id, event)
    };

    // Unrelated Space A old expired leaf delegation & old read invocation (pruned by retention).
    let a_old_del = crate::hash::hash(b"sp-a-old-del");
    insert_delegation_row(
        conn,
        a_old_del,
        &owner_did,
        &holder_did,
        Some(old),
        "tinycloud.kv/get",
        &format!("{space_a}/kv"),
    )
    .await;
    let a_old_inv = insert_invocation(
        conn,
        b"sp-a-old-inv",
        &holder_did,
        old,
        &format!("{space_a}/kv"),
    )
    .await;

    // Live signed delegation & live read invocation for Space A (removed by SpacePurge).
    let a_live_tok = token(
        0x61,
        &holder_did,
        &format!("{space_a}/kv"),
        "tinycloud.kv/get",
        &[],
        "sp-a-live-del",
        (now + Duration::days(10)).unix_timestamp(),
    );
    let a_live_del = cid_of(&a_live_tok);
    db.delegate(deleg(&a_live_tok))
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    let (a_live_inv, a_live_ev) = sign_inv(&space_a, a_live_del, "live-a");

    // Live signed delegation & live read invocation for Space B (must survive SpacePurge of Space A).
    let b_live_tok = token(
        0x61,
        &other_did,
        &format!("{space_b}/kv"),
        "tinycloud.kv/get",
        &[],
        "sp-b-live-del",
        (now + Duration::days(10)).unix_timestamp(),
    );
    let b_live_del = cid_of(&b_live_tok);
    db.delegate(deleg(&b_live_tok))
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    let b_live_inv = insert_invocation(
        conn,
        b"sp-b-live-inv",
        &other_did,
        now,
        &format!("{space_b}/kv"),
    )
    .await;

    let pipeline = ReadAuditPipeline::start(conn.clone(), None, 1);
    pipeline.set_wait(std::time::Duration::from_secs(5));
    pipeline.record(&a_live_ev, None).await.unwrap();

    // Run retention shrink first: removes expired read invocation & expired leaf delegation in Space A.
    assert_eq!(
        prune_expired_read_invocations(conn, cutoff, 50, 5)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        prune_expired_delegations(conn, cutoff, now, Duration::seconds(60), 50, 5)
            .await
            .unwrap(),
        1
    );
    assert!(invocation::Entity::find_by_id(a_old_inv)
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert!(delegation::Entity::find_by_id(a_old_del)
        .one(conn)
        .await
        .unwrap()
        .is_none());

    // Now run full SpacePurge completion on Space A.
    let keys = LedgerKeys::new(
        "test".into(),
        BTreeMap::from([("test".into(), vec![9u8; 32])]),
    )
    .unwrap();
    let purge_id = format!("{}", uuid::Uuid::from_bytes(rand::random()));
    let target = keys
        .target_hmac("test", "space", &space_a.to_string())
        .unwrap();
    space_purge_job::ActiveModel {
        purge_id: Set(purge_id.clone()),
        space: Set(Some(space_a.to_string())),
        tombstone_hmac: Set(target.clone()),
        hmac_key_id: Set("test".into()),
        owner_hmac: Set(keys.target_hmac("test", "owner", &owner_did).unwrap()),
        accepted_at: Set(now),
        phase: Set("objects".into()),
        fence_generation: Set(1),
        updated_at: Set(now),
        next_attempt_at: Set(now),
        attempt_count: Set(0),
        last_error_code: Set(None),
        lease_token: Set(None),
        lease_until: Set(None),
    }
    .insert(conn)
    .await
    .unwrap();
    let lease = format!("{}", uuid::Uuid::from_bytes(rand::random()));
    let job = crate::space_purge_worker::claim_specific(conn, &lease, &purge_id)
        .await
        .unwrap()
        .unwrap();
    let record = keys
        .sign(
            "test",
            "space",
            &target,
            &purge_id,
            "complete",
            now.unix_timestamp(),
        )
        .unwrap();
    assert!(
        crate::space_purge_worker::complete_with_encryption(conn, &job, &keys, &record, None)
            .await
            .unwrap()
    );

    assert!(invocation::Entity::find_by_id(a_live_inv)
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert!(delegation::Entity::find_by_id(a_live_del)
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert!(invocation::Entity::find_by_id(b_live_inv)
        .one(conn)
        .await
        .unwrap()
        .is_some());
    assert!(delegation::Entity::find_by_id(b_live_del)
        .one(conn)
        .await
        .unwrap()
        .is_some());
}
