use super::purge_readmission_tests::{cid_of, deleg, key, token};
use super::retention_prune::SweepRules;
use super::*;
use crate::models::revocation::RevocationCode;
use crate::space_purge_fence::SpacePurgeFence;
use crate::space_purge_ledger::LedgerKeys;
use crate::storage::memory::MemoryStore;
use crate::types::{Ability, Caveats, Metadata, Path, SpaceIdWrap};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ConnectionTrait, Database, EntityTrait, Statement,
    TransactionTrait,
};
use std::collections::{BTreeMap, BTreeSet};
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
        stamp_l: Set(None),
        stamp_c: Set(None),
        stamp_h: Set(None),
        origin_host: Set(None),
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
        stamp_l: Set(None),
        stamp_c: Set(None),
        stamp_h: Set(None),
        origin_host: Set(None),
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
        stamp_l: Set(None),
        stamp_c: Set(None),
        stamp_h: Set(None),
        origin_host: Set(None),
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

/// An open database, `POST /delegate`-ready.
async fn open_db(
    conn: &DatabaseConnection,
) -> SpaceDatabase<DatabaseConnection, MemoryStore, StaticSecret> {
    SpaceDatabase::new(
        conn.clone(),
        MemoryStore::default(),
        StaticSecret::new(vec![0x42; 32]).unwrap(),
    )
    .await
    .unwrap()
}

/// Set back when `delegation` was revoked.
async fn backdate_revocation(conn: &DatabaseConnection, delegation: Hash, at: OffsetDateTime) {
    revocation::Entity::update_many()
        .col_expr(
            revocation::Column::RevokedAt,
            sea_orm::sea_query::Expr::value(at),
        )
        .filter(revocation::Column::Revoked.eq(delegation))
        .exec(conn)
        .await
        .unwrap();
}

/// A delegation that `issuer` signs for `holder` and `db` stores, running for
/// 90 days.
async fn delegated(
    db: &SpaceDatabase<DatabaseConnection, MemoryStore, StaticSecret>,
    issuer: u8,
    holder: &str,
    nonce: &str,
) -> (String, Hash) {
    let (_, owner, _) = key(issuer);
    let kv = format!(
        "tinycloud:{}:default/kv/doc",
        owner.strip_prefix("did:").unwrap()
    );
    let end = (OffsetDateTime::now_utc() + Duration::days(90)).unix_timestamp();
    let signed = token(issuer, holder, &kv, "tinycloud.kv/get", &[], nonce, end);
    db.delegate(deleg(&signed))
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    let id = cid_of(&signed);
    (signed, id)
}

/// `issuer` revokes `delegation`, signed and through `db`.
async fn revoked(
    db: &SpaceDatabase<DatabaseConnection, MemoryStore, StaticSecret>,
    issuer: u8,
    delegation: Hash,
) -> Hash {
    let (_, owner, _) = key(issuer);
    let signed = token(
        issuer,
        &owner,
        &format!("urn:cid:{}", delegation.to_cid(0x55)),
        "tinycloud.delegation/revoke",
        &[],
        "revoke",
        (OffsetDateTime::now_utc() + Duration::minutes(10)).unix_timestamp(),
    );
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&signed).unwrap())
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    cid_of(&signed)
}

async fn assert_refused_as_revoked(
    db: &SpaceDatabase<DatabaseConnection, MemoryStore, StaticSecret>,
    signed: &str,
) {
    assert_eq!(
        db.delegate(deleg(signed))
            .await
            .unwrap_err()
            .revocation_code(),
        Some(RevocationCode::DelegationRevoked)
    );
}

/// A sweep with the 30 days of `retention.delegation_expired_days`.
async fn sweep(conn: &DatabaseConnection, fence: Option<&SpacePurgeFence>) -> u64 {
    let now = OffsetDateTime::now_utc();
    prune_expired_delegations_with_cursor_and_read_pool(
        conn,
        conn,
        now - Duration::days(30),
        now,
        Duration::seconds(60),
        50,
        5,
        &mut Default::default(),
        fence,
    )
    .await
    .unwrap()
}

/// `host` revokes a delegation that `peer` stores as well. A sweep long after
/// the revocation keeps its signed bytes, and `peer` refuses the delegation
/// once it has them. Both rows go once the delegation has ended.
async fn assert_revocation_is_kept_until_the_delegation_ends(
    host_conn: DatabaseConnection,
    peer_conn: DatabaseConnection,
) {
    let (host, peer) = (open_db(&host_conn).await, open_db(&peer_conn).await);
    let now = OffsetDateTime::now_utc();
    let (_, owner, _) = key(0x51);
    let (_, holder, _) = key(0x52);
    let (signed, id) = delegated(&host, 0x51, &holder, "kept").await;
    peer.delegate(deleg(&signed))
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    let resource = format!("tinycloud:{}:default/kv/doc", &owner[4..]);
    let read = token(
        0x52,
        &owner,
        &resource,
        "tinycloud.kv/get",
        &[id],
        "read",
        (now + Duration::minutes(10)).unix_timestamp(),
    );
    let read =
        Invocation::from_header_ser::<tinycloud_auth::authorization::TinyCloudInvocation>(&read)
            .unwrap();
    let check_time = OffsetDateTime::now_utc();
    peer.authorize_invocation(&read.0, check_time)
        .await
        .unwrap();

    let revocation_id = revoked(&host, 0x51, id).await;
    backdate_revocation(&host_conn, id, now - Duration::days(40)).await;
    assert_eq!(sweep(&host_conn, None).await, 0);

    let bytes = host
        .load_auth_object_bytes("revocation", revocation_id)
        .await
        .unwrap()
        .expect("the signed revocation is still served");
    assert!(matches!(
        peer.apply_replicated_revocation(&bytes)
            .await
            .map_err(|error| error.to_string())
            .unwrap(),
        ReplicatedRevocation::Applied(_)
    ));
    assert_eq!(
        peer.authorize_invocation(&read.0, check_time)
            .await
            .unwrap_err()
            .revocation_code(),
        Some(RevocationCode::DelegationRevoked)
    );

    let after_end = now + Duration::days(91);
    assert_eq!(
        prune_expired_delegations(
            &host_conn,
            after_end - Duration::days(30),
            after_end,
            Duration::seconds(60),
            50,
            5,
        )
        .await
        .unwrap(),
        1
    );
    assert!(!exists(&host_conn, id).await);
    assert_eq!(
        revocation::Entity::find().count(&host_conn).await.unwrap(),
        0
    );
    assert_eq!(
        revocation_tombstone::Entity::find()
            .count(&host_conn)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn retention_prune_keeps_a_revocation_until_the_delegation_ends() {
    assert_revocation_is_kept_until_the_delegation_ends(
        fresh_sqlite_db().await,
        fresh_sqlite_db().await,
    )
    .await;
    if let (Some(host), Some(peer)) = (
        crate::test_support::PostgresTestSchema::new("retention_prune_kept_host").await,
        crate::test_support::PostgresTestSchema::new("retention_prune_kept_peer").await,
    ) {
        assert_revocation_is_kept_until_the_delegation_ends(host.conn.clone(), peer.conn.clone())
            .await;
    }
}

fn owner_fence() -> (LedgerKeys, std::sync::Arc<SpacePurgeFence>) {
    let keys = || {
        LedgerKeys::new(
            "test".into(),
            BTreeMap::from([("test".into(), vec![9; 32])]),
        )
    };
    (
        keys().unwrap(),
        std::sync::Arc::new(SpacePurgeFence::new(std::sync::Arc::new(keys().unwrap()))),
    )
}

/// What a retirement writes for `owner`.
async fn retire_owner<C: ConnectionTrait>(conn: &C, keys: &LedgerKeys, owner: &str) {
    space_purge_fence::ActiveModel {
        kind: Set("owner".into()),
        target_hmac: Set(keys.target_hmac("test", "owner", owner).unwrap()),
        hmac_key_id: Set("test".into()),
        generation: Set(1),
        fenced: Set(true),
    }
    .insert(conn)
    .await
    .unwrap();
}

/// A revoked delegation to a retired owner goes 30 days after the revocation,
/// whichever came first. The hash that stays keeps refusing it.
async fn assert_retired_recipient_is_not_kept(conn: DatabaseConnection) {
    let (keys, fence) = owner_fence();
    let db = open_db(&conn).await;
    let days_ago = |days| OffsetDateTime::now_utc() - Duration::days(days);
    let (_, other, _) = key(0x58);
    let (_, kept) = delegated(&db, 0x55, &other, "someone-else").await;
    revoked(&db, 0x55, kept).await;
    backdate_revocation(&conn, kept, days_ago(40)).await;

    // Retired, then revoked.
    let (_, early, _) = key(0x56);
    let (early_signed, early_id) = delegated(&db, 0x55, &early, "early").await;
    retire_owner(&conn, &keys, &early).await;
    revoked(&db, 0x55, early_id).await;
    backdate_revocation(&conn, early_id, days_ago(29)).await;
    assert_eq!(sweep(&conn, Some(&fence)).await, 0);
    backdate_revocation(&conn, early_id, days_ago(31)).await;
    assert_eq!(sweep(&conn, Some(&fence)).await, 1);
    assert!(!exists(&conn, early_id).await);

    // Revoked and already kept for longer than that, then retired.
    let (_, late, _) = key(0x57);
    let (late_signed, late_id) = delegated(&db, 0x55, &late, "late").await;
    revoked(&db, 0x55, late_id).await;
    backdate_revocation(&conn, late_id, days_ago(40)).await;
    assert_eq!(sweep(&conn, Some(&fence)).await, 0);
    retire_owner(&conn, &keys, &late).await;
    assert_eq!(sweep(&conn, Some(&fence)).await, 1);
    assert!(!exists(&conn, late_id).await);

    assert!(exists(&conn, kept).await);
    let left = revocation::Entity::find().all(&conn).await.unwrap();
    assert_eq!(left.iter().map(|r| r.revoked).collect::<Vec<_>>(), [kept]);
    for (id, signed) in [(early_id, early_signed), (late_id, late_signed)] {
        assert!(revocation_tombstone::Entity::find_by_id(id)
            .one(&conn)
            .await
            .unwrap()
            .is_some());
        assert_refused_as_revoked(&db, &signed).await;
    }
}

#[tokio::test]
async fn retention_prune_does_not_keep_revocations_for_a_retired_recipient() {
    assert_retired_recipient_is_not_kept(fresh_sqlite_db().await).await;
    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_retired_recipient").await
    {
        assert_retired_recipient_is_not_kept(pg.conn.clone()).await;
    }
}

/// Canonical recipient identity and the cutoff for a grant without an expiry.
async fn assert_released_revocations_go<C: ConnectionTrait + TransactionTrait>(conn: &C) {
    let (keys, fence) = owner_fence();
    let f = prune_fixture(conn, 0xd7).await;
    let retired = "did:pkh:eip155:1:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    let lower = retired.to_lowercase();
    retire_owner(conn, &keys, retired).await;
    let year = super::retention_prune::ENDLESS_REVOCATION_KEPT;
    let mut expected = BTreeSet::new();
    for (label, issuer, recipient, revoker, expiry, revoked_at, goes) in [
        (
            "recipient",
            &f.owner,
            &lower,
            &f.owner,
            Some(f.future),
            f.old,
            true,
        ),
        (
            "issuer",
            &lower,
            &f.holder,
            &f.owner,
            Some(f.future),
            f.old,
            false,
        ),
        (
            "revoker",
            &f.owner,
            &f.holder,
            &lower,
            Some(f.future),
            f.old,
            false,
        ),
        ("endless", &f.owner, &lower, &f.owner, None, f.old, true),
        (
            "recent",
            &f.owner,
            &lower,
            &f.owner,
            Some(f.future),
            f.now,
            false,
        ),
        (
            "nobody",
            &f.owner,
            &f.holder,
            &f.owner,
            Some(f.future),
            f.now - year * 2,
            false,
        ),
        (
            "within",
            &f.owner,
            &f.holder,
            &f.owner,
            None,
            f.now - year + Duration::days(1),
            false,
        ),
        (
            "past",
            &f.owner,
            &f.holder,
            &f.owner,
            None,
            f.now - year - Duration::days(1),
            true,
        ),
    ] {
        let id = crate::hash::hash(label.as_bytes());
        insert_delegation_row(
            conn,
            id,
            issuer,
            recipient,
            expiry,
            "tinycloud.kv/get",
            &f.kv,
        )
        .await;
        insert_actor(conn, revoker).await;
        let revocation = format!("{label}-revocation");
        insert_revocation(conn, revocation.as_bytes(), revoker, id, revoked_at).await;
        if !goes {
            expected.insert(id);
        }
    }
    let deleted = prune_expired_delegations_with_cursor_and_read_pool(
        conn,
        conn,
        f.cutoff,
        f.now,
        Duration::seconds(60),
        50,
        5,
        &mut Default::default(),
        Some(&fence),
    )
    .await
    .unwrap();
    let left: BTreeSet<Hash> = all_delegations(conn).await.iter().map(|r| r.id).collect();
    assert_eq!(left, expected);
    assert_eq!(deleted, 3);
    let endless = revocation_tombstone::Entity::find_by_id(crate::hash::hash(b"past"))
        .one(conn)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(endless.delegation_expiry, None);
}

#[tokio::test]
async fn retention_prune_released_revocations_go_sqlite_and_pg() {
    assert_released_revocations_go(&fresh_sqlite_db().await).await;
    if let Some(pg) = crate::test_support::PostgresTestSchema::new("retention_prune_released").await
    {
        assert_released_revocations_go(&pg.conn).await;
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

    // Pass 1 deletes the leaf. The renewal keeps the other revoked grant;
    // the leaf revocation's proof is still referenced when discovery runs.
    let pass1 = prune_expired_delegations(conn, cutoff, now, skew, 100, 1)
        .await
        .unwrap();
    assert_eq!(pass1, 1);
    assert!(exists(conn, del_renewed_revoked).await);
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

    assert!(revocation::Entity::find_by_id(rev_renewed)
        .one(conn)
        .await
        .unwrap()
        .is_some());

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
    assert!(!exists(conn, anc_del).await);

    let after_end = future + Duration::hours(1);
    assert_eq!(
        prune_expired_delegations(
            conn,
            after_end - Duration::days(30),
            after_end,
            skew,
            100,
            1
        )
        .await
        .unwrap(),
        1
    );
    assert!(!exists(conn, del_renewed_revoked).await);
}

#[tokio::test]
async fn retention_prune_renewed_then_revoked_and_revocation_parent_edge_cleanup() {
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

    let a_withdrawn = token(
        0x61,
        &holder_did,
        &format!("{space_a}/kv"),
        "tinycloud.kv/get",
        &[],
        "sp-a-withdrawn",
        (now + Duration::days(90)).unix_timestamp(),
    );
    let a_withdrawn_id = cid_of(&a_withdrawn);
    db.delegate(deleg(&a_withdrawn))
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    let a_revocation_id = revoked(&db, 0x61, a_withdrawn_id).await;
    backdate_revocation(conn, a_withdrawn_id, now - Duration::days(40)).await;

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

    assert!(db
        .load_auth_object_bytes("revocation", a_revocation_id)
        .await
        .unwrap()
        .is_some());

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

    assert!(!exists(conn, a_withdrawn_id).await);
    assert!(db
        .load_auth_object_bytes("revocation", a_revocation_id)
        .await
        .unwrap()
        .is_none());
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

async fn exists<C: ConnectionTrait>(conn: &C, id: Hash) -> bool {
    delegation::Entity::find_by_id(id)
        .one(conn)
        .await
        .unwrap()
        .is_some()
}

async fn insert_revocation<C: ConnectionTrait>(
    conn: &C,
    label: &[u8],
    revoker: &str,
    revoked: Hash,
    revoked_at: OffsetDateTime,
) -> Hash {
    let id = crate::hash::hash(label);
    revocation::ActiveModel {
        id: Set(id),
        revoker: Set(revoker.to_string()),
        revoked: Set(revoked),
        serialization: Set(label.to_vec()),
        revoked_at: Set(Some(revoked_at)),
    }
    .insert(conn)
    .await
    .unwrap();
    id
}

struct PruneFixture {
    owner: String,
    holder: String,
    kv: String,
    now: OffsetDateTime,
    cutoff: OffsetDateTime,
    old: OffsetDateTime,
    ended: OffsetDateTime,
    future: OffsetDateTime,
}

async fn prune_fixture<C: ConnectionTrait>(conn: &C, seed: u8) -> PruneFixture {
    let (_, owner, _) = key(seed);
    let (_, holder, _) = key(seed + 1);
    insert_actor(conn, &owner).await;
    insert_actor(conn, &holder).await;
    let space = format!("tinycloud:{}:default", owner.strip_prefix("did:").unwrap());
    let now = OffsetDateTime::now_utc();
    PruneFixture {
        kv: format!("{space}/kv"),
        owner,
        holder,
        now,
        cutoff: now - Duration::days(30),
        old: now - Duration::days(45),
        ended: now - Duration::days(1),
        future: now + Duration::days(10),
    }
}

impl PruneFixture {
    fn rules(&self) -> SweepRules<'_> {
        SweepRules::new(self.cutoff, self.now, Duration::seconds(60), None)
    }

    async fn delegation<C: ConnectionTrait>(
        &self,
        conn: &C,
        label: &[u8],
        expiry: OffsetDateTime,
    ) -> Hash {
        let id = crate::hash::hash(label);
        insert_delegation_row(
            conn,
            id,
            &self.owner,
            &self.holder,
            Some(expiry),
            "tinycloud.kv/get",
            &self.kv,
        )
        .await;
        id
    }
}

/// Alias twins share one canonical hash and are only ever admitted, checked
/// and deleted together, even when `batch_rows` is smaller than the family.
async fn assert_alias_families_pruned_whole<C: ConnectionTrait + TransactionTrait>(conn: &C) {
    let f = prune_fixture(conn, 0x81).await;
    let skew = Duration::seconds(60);

    // Family A: two expired encodings.
    let canon_a = crate::hash::hash(b"family-a-canon");
    let a1 = f.delegation(conn, b"family-a-1", f.old).await;
    let a2 = f.delegation(conn, b"family-a-2", f.old).await;
    seed_alias_row(conn, a1, canon_a).await;
    seed_alias_row(conn, a2, canon_a).await;

    // Family B: one expired encoding, one live twin, and a revocation of the
    // expired encoding still inside the grace window.
    let canon_b = crate::hash::hash(b"family-b-canon");
    let b1 = f.delegation(conn, b"family-b-1", f.old).await;
    let b2 = f.delegation(conn, b"family-b-2", f.future).await;
    seed_alias_row(conn, b1, canon_b).await;
    seed_alias_row(conn, b2, canon_b).await;
    let rev_b = insert_revocation(
        conn,
        b"family-b-rev",
        &f.owner,
        b1,
        f.now - Duration::days(1),
    )
    .await;

    // A single expired delegation with no aliases.
    let single = f.delegation(conn, b"family-single", f.old).await;

    let mut total = 0;
    let mut saw_whole_family_batch = false;
    for _ in 0..10 {
        let deleted = prune_expired_delegations(conn, f.cutoff, f.now, skew, 1, 1)
            .await
            .unwrap();
        if deleted == 2 {
            saw_whole_family_batch = true;
        }
        total += deleted;
        assert_eq!(
            exists(conn, a1).await,
            exists(conn, a2).await,
            "family A is never split"
        );
        assert!(exists(conn, b1).await && exists(conn, b2).await);
        if deleted == 0 {
            break;
        }
    }
    assert_eq!(total, 3);
    assert!(
        saw_whole_family_batch,
        "a 2-row family fits a 1-row batch whole"
    );
    assert!(!exists(conn, a1).await && !exists(conn, single).await);
    assert_eq!(
        delegation_cid_alias::Entity::find()
            .filter(delegation_cid_alias::Column::Canonical.eq(canon_a))
            .count(conn)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        delegation_cid_alias::Entity::find()
            .filter(delegation_cid_alias::Column::Canonical.eq(canon_b))
            .count(conn)
            .await
            .unwrap(),
        2
    );
    assert!(revocation::Entity::find_by_id(rev_b)
        .one(conn)
        .await
        .unwrap()
        .is_some());

    // Batches never split a family: with room for 2 rows, family A plus the
    // single delegation would be 3, so selection stops before the second.
    let canon_c = crate::hash::hash(b"family-c-canon");
    let c1 = f.delegation(conn, b"family-c-1", f.old).await;
    let c2 = f.delegation(conn, b"family-c-2", f.old).await;
    seed_alias_row(conn, c1, canon_c).await;
    seed_alias_row(conn, c2, canon_c).await;
    let d = f.delegation(conn, b"family-d", f.old).await;
    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let mut batches = Vec::new();
    loop {
        let batch = super::retention_prune::select_batch(conn, &mut cursor, &f.rules(), 2, 100, 4)
            .await
            .unwrap();
        if batch.families.is_empty() {
            break;
        }
        let rows: usize = batch.families.iter().map(|x| x.member_ids().len()).sum();
        assert!(rows <= 2, "batch of {rows} rows");
        batches.push(batch);
        super::retention_prune::prune_families(conn, &batches.last().unwrap().families, &f.rules())
            .await
            .unwrap();
    }
    let mut sizes: Vec<usize> = batches
        .iter()
        .flat_map(|b| b.families.iter().map(|x| x.member_ids().len()))
        .collect();
    sizes.sort();
    assert_eq!(sizes, vec![1, 2]);
    assert!(!exists(conn, c1).await && !exists(conn, c2).await && !exists(conn, d).await);
}

#[tokio::test]
async fn retention_prune_admits_and_deletes_whole_alias_families_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_alias_families_pruned_whole(&sqlite).await;
    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_alias_families").await
    {
        assert_alias_families_pruned_whole(&pg.conn).await;
    }
}

/// A revocation kept as shared purge residue keeps its target.
async fn assert_revocation_residue_is_kept<C: ConnectionTrait + TransactionTrait>(conn: &C) {
    let f = prune_fixture(conn, 0x83).await;
    let revoked_long_ago = f.now - Duration::days(40);
    let kept = f.delegation(conn, b"residue-revoked-kept", f.ended).await;
    let kept_rev = insert_revocation(
        conn,
        b"residue-revoked-kept-rev",
        &f.owner,
        kept,
        revoked_long_ago,
    )
    .await;
    space_purge_shared_residue::ActiveModel {
        purge_id: Set("purge-rev-residue".into()),
        record_kind: Set("revocation".into()),
        record_id: Set(kept_rev),
    }
    .insert(conn)
    .await
    .unwrap();
    let pruned = f.delegation(conn, b"residue-revoked-pruned", f.ended).await;
    insert_revocation(
        conn,
        b"residue-revoked-pruned-rev",
        &f.owner,
        pruned,
        revoked_long_ago,
    )
    .await;

    let deleted = prune_expired_delegations(conn, f.cutoff, f.now, Duration::seconds(60), 100, 5)
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    assert!(exists(conn, kept).await);
    assert!(revocation::Entity::find_by_id(kept_rev)
        .one(conn)
        .await
        .unwrap()
        .is_some());
    assert!(!exists(conn, pruned).await);
}

#[tokio::test]
async fn retention_prune_keeps_revocation_residue_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_revocation_residue_is_kept(&sqlite).await;
    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_revocation_residue").await
    {
        assert_revocation_residue_is_kept(&pg.conn).await;
    }
}

/// Discovery runs before the write transaction; deletion re-checks every
/// guard, so rows written in between keep their family.
async fn assert_deletion_rechecks_after_discovery<C: ConnectionTrait + TransactionTrait>(conn: &C) {
    let f = prune_fixture(conn, 0x85).await;
    let parent = f.delegation(conn, b"recheck-parent", f.old).await;
    let canon = crate::hash::hash(b"recheck-twin-canon");
    let twin_old = f.delegation(conn, b"recheck-twin-old", f.old).await;
    seed_alias_row(conn, twin_old, canon).await;
    let plain = f.delegation(conn, b"recheck-plain", f.old).await;

    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let batch = super::retention_prune::select_batch(conn, &mut cursor, &f.rules(), 100, 100, 4)
        .await
        .unwrap();
    assert_eq!(batch.families.len(), 3);

    // Written after discovery: a child of `parent`, and a live twin.
    let child = f.delegation(conn, b"recheck-child", f.future).await;
    parent_delegations::ActiveModel {
        parent: Set(parent),
        child: Set(child),
    }
    .insert(conn)
    .await
    .unwrap();
    let twin_live = f.delegation(conn, b"recheck-twin-live", f.future).await;
    seed_alias_row(conn, twin_live, canon).await;

    let deleted = super::retention_prune::prune_families(conn, &batch.families, &f.rules())
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    assert!(!exists(conn, plain).await);
    for kept in [parent, child, twin_old, twin_live] {
        assert!(exists(conn, kept).await);
    }
}

#[tokio::test]
async fn retention_prune_rechecks_guards_at_deletion_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_deletion_rechecks_after_discovery(&sqlite).await;
    if let Some(pg) = crate::test_support::PostgresTestSchema::new("retention_prune_recheck").await
    {
        assert_deletion_rechecks_after_discovery(&pg.conn).await;
    }
}

/// Deletion takes the exclusive purge lock: it waits for a writer holding
/// the shared lock, then re-checks what that writer committed.
#[tokio::test]
async fn postgres_retention_prune_waits_for_writers_and_rechecks() {
    let Some(pg) =
        crate::test_support::PostgresTestSchema::new("postgres_retention_prune_exclusive_lock")
            .await
    else {
        return;
    };
    let f = prune_fixture(&pg.conn, 0x87).await;
    let target = f.delegation(&pg.conn, b"lock-target", f.old).await;

    let writer_pool = pg.connect(1).await;
    let writer = writer_pool.begin().await.unwrap();
    crate::space_purge_records::operation(&writer)
        .await
        .unwrap();
    // Poll from a session of its own, one statement at a time. Inside the
    // writer's transaction PostgreSQL keeps the pg_stat_activity snapshot
    // taken by the first poll, so a session the pruner's pool opens after
    // it would never match. The probe shares the application_name but takes
    // no advisory lock.
    let probe = pg.connect(1).await;

    let conn = pg.conn.clone();
    let (cutoff, now) = (f.cutoff, f.now);
    let prune = tokio::spawn(async move {
        prune_expired_delegations(&conn, cutoff, now, Duration::seconds(60), 100, 1).await
    });
    // The pruner's connections share this schema's application_name; wait
    // until one of them is queued on the purge advisory lock.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let waiting = probe
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT 1 FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid \
                 WHERE l.locktype = 'advisory' AND NOT l.granted \
                   AND a.application_name = current_setting('application_name')"
                    .to_owned(),
            ))
            .await
            .unwrap()
            .is_some();
        if waiting {
            break;
        }
        assert!(!prune.is_finished(), "deletion waits for the shared holder");
        assert!(
            tokio::time::Instant::now() < deadline,
            "deletion never queued on the purge lock"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(!prune.is_finished());

    let child = f.delegation(&writer, b"lock-child", f.future).await;
    parent_delegations::ActiveModel {
        parent: Set(target),
        child: Set(child),
    }
    .insert(&writer)
    .await
    .unwrap();
    writer.commit().await.unwrap();

    assert_eq!(prune.await.unwrap().unwrap(), 0);
    assert!(exists(&pg.conn, target).await);
}

/// Discovery reads a bounded number of rows per batch and resumes from its
/// cursor; policy references are matched by CID string (RAW or DAG-CBOR).
async fn assert_bounded_discovery_and_scoped_policy_lookup<
    C: ConnectionTrait + TransactionTrait,
>(
    conn: &C,
) {
    let f = prune_fixture(conn, 0x89).await;
    let old_s = f.old.format(&Rfc3339).unwrap();
    let now_s = f.now.format(&Rfc3339).unwrap();
    let policy_row = |cid: String| policy_delegation::ActiveModel {
        delegation_cid: Set(cid.clone()),
        role: Set("session".into()),
        delegation_mode: Set("attenuable".into()),
        artifact_json: Set(serde_json::json!({ "delegationCid": cid })),
        not_before: Set(old_s.clone()),
        expires_at: Set(now_s.clone()),
        status_checked_at: Set(old_s.clone()),
        status_fresh_until: Set(None),
        status_sequence: Set(1),
        revoked_at: Set(None),
    };
    let mut referenced = Vec::new();
    for i in 0..8u8 {
        let id = f.delegation(conn, &[b'p', b'o', b'l', i], f.old).await;
        policy_row(id.to_cid(0x55).to_string())
            .insert(conn)
            .await
            .unwrap();
        referenced.push(id);
    }
    // Referenced only as an edge's child, by its DAG-CBOR CID string.
    let cbor_ref = f.delegation(conn, b"pol-dag-cbor", f.old).await;
    let cbor_cid = cbor_ref.to_cid(0x71).to_string();
    let parent_cid = crate::hash::hash(b"unrelated-parent")
        .to_cid(0x55)
        .to_string();
    policy_row(cbor_cid.clone()).insert(conn).await.unwrap();
    policy_row(parent_cid.clone()).insert(conn).await.unwrap();
    policy_edge::ActiveModel {
        child_cid: Set(cbor_cid),
        position: Set(0),
        parent_cid: Set(parent_cid),
        edge_kind: Set("proof".into()),
    }
    .insert(conn)
    .await
    .unwrap();
    let free = f.delegation(conn, b"pol-free", f.old).await;

    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let mut scanned = 0;
    let mut selected = Vec::new();
    for _ in 0..20 {
        let batch = super::retention_prune::select_batch(conn, &mut cursor, &f.rules(), 100, 2, 2)
            .await
            .unwrap();
        assert!(batch.scanned <= 4, "scanned {}", batch.scanned);
        scanned += batch.scanned;
        selected.extend(batch.families.iter().flat_map(|x| x.member_ids()));
        if batch.scanned < 4 {
            break;
        }
    }
    assert_eq!(scanned, 10, "each row is read once across the sweep");
    assert_eq!(selected, vec![free]);

    let deleted = prune_expired_delegations(conn, f.cutoff, f.now, Duration::seconds(60), 100, 5)
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    assert!(!exists(conn, free).await);
    assert!(exists(conn, cbor_ref).await);
    for id in referenced {
        assert!(exists(conn, id).await);
    }
}

#[tokio::test]
async fn retention_prune_bounds_discovery_and_scopes_policy_lookup_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_bounded_discovery_and_scoped_policy_lookup(&sqlite).await;
    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_bounded_discovery").await
    {
        assert_bounded_discovery_and_scoped_policy_lookup(&pg.conn).await;
    }
}

/// A batch of released families larger than one insert chunk writes every
/// family's tombstone, across chunk boundaries, in one transaction.
async fn assert_tombstones_chunked_across_boundaries<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
) {
    let f = prune_fixture(conn, 0x8b).await;
    let revoked_long_ago = f.now - Duration::days(40);
    let (keys, fence) = owner_fence();
    retire_owner(conn, &keys, &f.holder).await;
    let count = 2 * super::retention_prune::DELETE_CHUNK_SIZE + 1;
    let mut ids = Vec::with_capacity(count);
    for i in 0..count as u32 {
        let mut label = b"chunked-tombstone-".to_vec();
        label.extend_from_slice(&i.to_be_bytes());
        let id = f.delegation(conn, &label, f.future).await;
        label.extend_from_slice(b"-rev");
        insert_revocation(conn, &label, &f.owner, id, revoked_long_ago).await;
        ids.push(id);
    }

    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let rules = SweepRules::new(f.cutoff, f.now, Duration::seconds(60), Some(&fence));
    let batch = super::retention_prune::select_batch(conn, &mut cursor, &rules, 1000, 1000, 1)
        .await
        .unwrap();
    assert_eq!(batch.families.len(), count);
    let (deleted, transactions) =
        super::retention_prune::prune_families_in_groups(conn, &batch.families, &rules, count)
            .await
            .unwrap();
    assert_eq!((deleted, transactions), (count as u64, 1));

    let mut tombstoned = 0;
    for chunk in ids.chunks(100) {
        for tombstone in revocation_tombstone::Entity::find()
            .filter(revocation_tombstone::Column::DelegationCanonical.is_in(chunk.iter().copied()))
            .all(conn)
            .await
            .unwrap()
        {
            assert_eq!(
                tombstone.delegation_expiry.map(|t| t.unix_timestamp()),
                Some(f.future.unix_timestamp())
            );
            tombstoned += 1;
        }
    }
    assert_eq!(tombstoned, count);
    assert_eq!(
        delegation::Entity::find()
            .filter(delegation::Column::Id.is_in(ids[..100].iter().copied()))
            .count(conn)
            .await
            .unwrap(),
        0
    );
    assert!(!exists(conn, ids[count - 1]).await);
}

#[tokio::test]
async fn retention_prune_chunks_tombstones_across_chunk_boundaries_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_tombstones_chunked_across_boundaries(&sqlite).await;
    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_chunked_tombstones").await
    {
        assert_tombstones_chunked_across_boundaries(&pg.conn).await;
    }
}

/// Deletion commits whole families in lock groups; each group re-checks its
/// own families. One lookup per policy table still matches every column.
async fn assert_families_pruned_in_lock_groups<C: ConnectionTrait + TransactionTrait>(conn: &C) {
    let f = prune_fixture(conn, 0x8d).await;
    let revoked_long_ago = f.now - Duration::days(40);
    let old_s = f.old.format(&Rfc3339).unwrap();
    let now_s = f.now.format(&Rfc3339).unwrap();

    // Family A: two expired encodings.
    let canon_a = crate::hash::hash(b"group-a-canon");
    let a1 = f.delegation(conn, b"group-a-1", f.old).await;
    let a2 = f.delegation(conn, b"group-a-2", f.old).await;
    seed_alias_row(conn, a1, canon_a).await;
    seed_alias_row(conn, a2, canon_a).await;

    // Family C: two encodings that ended recently, one revoked past grace.
    let canon_c = crate::hash::hash(b"group-c-canon");
    let c1 = f.delegation(conn, b"group-c-1", f.ended).await;
    let c2 = f.delegation(conn, b"group-c-2", f.ended).await;
    seed_alias_row(conn, c1, canon_c).await;
    seed_alias_row(conn, c2, canon_c).await;
    insert_revocation(conn, b"group-c-rev", &f.owner, c1, revoked_long_ago).await;

    // Singles; `d` gains a child after discovery.
    let b = f.delegation(conn, b"group-b", f.old).await;
    let d = f.delegation(conn, b"group-d", f.old).await;
    let e = f.delegation(conn, b"group-e", f.old).await;

    // Referenced only by the last column of their table's lookup.
    let reg_ref = f.delegation(conn, b"group-reg-enforcement", f.old).await;
    let share_ref = f.delegation(conn, b"group-share-enforcement", f.old).await;
    policy_v3_registration::ActiveModel {
        policy_cid: Set(crate::hash::hash(b"group-p").to_cid(0x55).to_string()),
        policy_bytes: Set(b"{}".to_vec()),
        policy_digest_hex: Set("00".into()),
        owner_did: Set(f.owner.clone()),
        policy_root_cid: Set(crate::hash::hash(b"group-pr").to_cid(0x55).to_string()),
        enforcement_root_cid: Set(reg_ref.to_cid(0x71).to_string()),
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
        policy_cid: Set(crate::hash::hash(b"group-osp-pol").to_cid(0x55).to_string()),
        registration_cid: Set(crate::hash::hash(b"group-osp-reg").to_cid(0x55).to_string()),
        owner_delegation_cid: Set(crate::hash::hash(b"group-osp-own").to_cid(0x55).to_string()),
        enforcement_delegation_cid: Set(share_ref.to_cid(0x55).to_string()),
        policy_bytes: Set(vec![1]),
        policy_bytes_format: Set(0),
        enforcement_delegation_bytes: Set(vec![1]),
        enforcement_delegation_bytes_format: Set(0),
        policy_proof: Set("p".into()),
        policy_digest: Set("d".into()),
        matcher_digest: Set("m".into()),
        content_source_digest: Set("s".into()),
        owner_did: Set(f.owner.clone()),
        share_key_did: Set(f.holder.clone()),
        enforcer_did: Set(f.holder.clone()),
        node_audience: Set(f.owner.clone()),
        target_origin: Set("https://example.com".into()),
        space_id: Set(f.kv.trim_end_matches("/kv").to_string()),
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

    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let batch = super::retention_prune::select_batch(conn, &mut cursor, &f.rules(), 100, 100, 4)
        .await
        .unwrap();
    assert_eq!(batch.families.len(), 5);
    let mut selected: Vec<Hash> = batch.families.iter().flat_map(|x| x.member_ids()).collect();
    selected.sort();
    let mut expected = vec![a1, a2, b, c1, c2, d, e];
    expected.sort();
    assert_eq!(selected, expected);

    let child = f.delegation(conn, b"group-d-child", f.future).await;
    parent_delegations::ActiveModel {
        parent: Set(d),
        child: Set(child),
    }
    .insert(conn)
    .await
    .unwrap();

    let (deleted, transactions) =
        super::retention_prune::prune_families_in_groups(conn, &batch.families, &f.rules(), 2)
            .await
            .unwrap();
    assert_eq!(transactions, 3, "5 families, 2 per lock transaction");
    assert_eq!(deleted, 6);
    for gone in [a1, a2, b, c1, c2, e] {
        assert!(!exists(conn, gone).await);
    }
    for kept in [d, child, reg_ref, share_ref] {
        assert!(exists(conn, kept).await);
    }
    for canon in [canon_a, canon_c] {
        assert_eq!(
            delegation_cid_alias::Entity::find()
                .filter(delegation_cid_alias::Column::Canonical.eq(canon))
                .count(conn)
                .await
                .unwrap(),
            0
        );
    }
    // What remains is still guarded on the default path.
    assert_eq!(
        prune_expired_delegations(conn, f.cutoff, f.now, Duration::seconds(60), 100, 5)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn retention_prune_commits_whole_families_per_lock_group_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_families_pruned_in_lock_groups(&sqlite).await;
    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_lock_groups").await
    {
        assert_families_pruned_in_lock_groups(&pg.conn).await;
    }
}

async fn insert_space<C: ConnectionTrait>(conn: &C, owner: &str, name: &str) -> SpaceIdWrap {
    let space: SpaceId = format!("tinycloud:{}:{name}", owner.strip_prefix("did:").unwrap())
        .parse()
        .unwrap();
    let space = SpaceIdWrap(space);
    space::ActiveModel {
        id: Set(space.clone()),
    }
    .insert(conn)
    .await
    .unwrap();
    space
}

async fn insert_epoch<C: ConnectionTrait>(
    conn: &C,
    space: &SpaceIdWrap,
    label: &[u8],
    seq: i64,
) -> Hash {
    let id = crate::hash::hash(label);
    epoch::ActiveModel {
        seq: Set(seq),
        id: Set(id),
        space: Set(space.clone()),
    }
    .insert(conn)
    .await
    .unwrap();
    id
}

async fn insert_history_entry<C: ConnectionTrait>(
    conn: &C,
    space: &SpaceIdWrap,
    (epoch, seq): (Hash, i64),
    epoch_seq: i64,
    event: Hash,
) {
    event_order::ActiveModel {
        seq: Set(seq),
        epoch: Set(epoch),
        epoch_seq: Set(epoch_seq),
        event: Set(event),
        space: Set(space.clone()),
    }
    .insert(conn)
    .await
    .unwrap();
}

async fn history_entries<C: ConnectionTrait>(conn: &C, event: Hash) -> usize {
    event_order::Entity::find()
        .filter(event_order::Column::Event.eq(event))
        .all(conn)
        .await
        .unwrap()
        .len()
}

async fn newest_seq<C: ConnectionTrait>(conn: &C, space: &SpaceIdWrap) -> Option<i64> {
    event_order::Entity::find()
        .filter(event_order::Column::Space.eq(space.clone()))
        .select_only()
        .column_as(event_order::Column::Seq.max(), "max_seq")
        .into_tuple::<Option<i64>>()
        .one(conn)
        .await
        .unwrap()
        .flatten()
}

/// Pruned delegations and revocations take their `event_order` entries with
/// them, in every space. Live records, unrelated events, epochs and each
/// space's newest entry stay; a family whose entry is its space's newest
/// waits for a later sweep.
async fn assert_history_entries_pruned_with_records<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
) {
    let f = prune_fixture(conn, 0x8f).await;
    let revoked_long_ago = f.now - Duration::days(40);
    let space = insert_space(conn, &f.owner, "history-a").await;
    let other = insert_space(conn, &f.owner, "history-b").await;
    let e0 = (insert_epoch(conn, &space, b"history-a-0", 0).await, 0);
    let e1 = (insert_epoch(conn, &space, b"history-a-1", 1).await, 1);
    let e2 = (insert_epoch(conn, &space, b"history-a-2", 2).await, 2);
    let e3 = (insert_epoch(conn, &space, b"history-a-3", 3).await, 3);
    let o0 = (insert_epoch(conn, &other, b"history-b-0", 0).await, 0);
    let o1 = (insert_epoch(conn, &other, b"history-b-1", 1).await, 1);

    // Expired, ordered in both spaces.
    let expired = f.delegation(conn, b"history-expired", f.old).await;
    insert_history_entry(conn, &space, e0, 0, expired).await;
    insert_history_entry(conn, &other, o0, 0, expired).await;
    // Alias family: both encodings ordered.
    let canon = crate::hash::hash(b"history-twin-canon");
    let twin_a = f.delegation(conn, b"history-twin-a", f.old).await;
    let twin_b = f.delegation(conn, b"history-twin-b", f.old).await;
    seed_alias_row(conn, twin_a, canon).await;
    seed_alias_row(conn, twin_b, canon).await;
    insert_history_entry(conn, &space, e0, 1, twin_a).await;
    insert_history_entry(conn, &space, e1, 0, twin_b).await;
    // Revoked past grace; delegation and revocation both ordered.
    let revoked = f.delegation(conn, b"history-revoked", f.ended).await;
    let rev = insert_revocation(
        conn,
        b"history-revoked-rev",
        &f.owner,
        revoked,
        revoked_long_ago,
    )
    .await;
    insert_history_entry(conn, &space, e1, 1, revoked).await;
    insert_history_entry(conn, &space, e2, 0, rev).await;
    // Live delegation and an unrelated event stay.
    let live = f.delegation(conn, b"history-live", f.future).await;
    insert_history_entry(conn, &space, e2, 1, live).await;
    let unrelated = crate::hash::hash(b"history-unrelated-event");
    insert_history_entry(conn, &space, e2, 2, unrelated).await;
    insert_history_entry(conn, &other, o1, 0, unrelated).await;
    // Expired, but its entry is the space's newest.
    let head = f.delegation(conn, b"history-head", f.old).await;
    insert_history_entry(conn, &space, e3, 0, head).await;

    let deleted = prune_expired_delegations(conn, f.cutoff, f.now, Duration::seconds(60), 100, 5)
        .await
        .unwrap();
    assert_eq!(deleted, 4);
    for gone in [expired, twin_a, twin_b, revoked] {
        assert!(!exists(conn, gone).await);
        assert_eq!(history_entries(conn, gone).await, 0);
    }
    assert!(revocation::Entity::find_by_id(rev)
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert_eq!(history_entries(conn, rev).await, 0);

    assert!(exists(conn, live).await);
    assert_eq!(history_entries(conn, live).await, 1);
    assert_eq!(history_entries(conn, unrelated).await, 2);
    assert!(exists(conn, head).await);
    assert_eq!(history_entries(conn, head).await, 1);
    assert_eq!(newest_seq(conn, &space).await, Some(3));
    assert_eq!(newest_seq(conn, &other).await, Some(1));
    assert_eq!(epoch::Entity::find().count(conn).await.unwrap(), 6);

    // A newer event lands; the next sweep takes the former head.
    let e4 = (insert_epoch(conn, &space, b"history-a-4", 4).await, 4);
    let newer = crate::hash::hash(b"history-newer-event");
    insert_history_entry(conn, &space, e4, 0, newer).await;
    let deleted = prune_expired_delegations(conn, f.cutoff, f.now, Duration::seconds(60), 100, 5)
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    assert!(!exists(conn, head).await);
    assert_eq!(history_entries(conn, head).await, 0);
    assert_eq!(history_entries(conn, newer).await, 1);
    assert!(exists(conn, live).await);
    assert_eq!(history_entries(conn, live).await, 1);
    assert_eq!(newest_seq(conn, &space).await, Some(4));
    assert_eq!(epoch::Entity::find().count(conn).await.unwrap(), 7);
}

#[tokio::test]
async fn retention_prune_deletes_history_entries_with_records_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_history_entries_pruned_with_records(&sqlite).await;
    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_history_entries").await
    {
        assert_history_entries_pruned_with_records(&pg.conn).await;
    }
}

/// History entries are looked up and deleted in chunks across family and
/// lock-group boundaries.
async fn assert_history_entries_chunked<C: ConnectionTrait + TransactionTrait>(conn: &C) {
    let f = prune_fixture(conn, 0x91).await;
    let space = insert_space(conn, &f.owner, "history-chunks").await;
    let e0 = (insert_epoch(conn, &space, b"history-chunks-0", 0).await, 0);
    let e1 = (insert_epoch(conn, &space, b"history-chunks-1", 1).await, 1);
    let count = 2 * super::retention_prune::DELETE_CHUNK_SIZE + 1;
    let mut ids = Vec::with_capacity(count);
    for i in 0..count {
        let id = f
            .delegation(conn, format!("history-chunk-{i}").as_bytes(), f.old)
            .await;
        insert_history_entry(conn, &space, e0, i as i64, id).await;
        ids.push(id);
    }
    let newest = crate::hash::hash(b"history-chunks-newest");
    insert_history_entry(conn, &space, e1, 0, newest).await;

    let deleted = prune_expired_delegations(
        conn,
        f.cutoff,
        f.now,
        Duration::seconds(60),
        count as u64,
        1,
    )
    .await
    .unwrap();
    assert_eq!(deleted, count as u64);
    assert_eq!(
        event_order::Entity::find()
            .filter(event_order::Column::Space.eq(space.clone()))
            .count(conn)
            .await
            .unwrap(),
        1
    );
    assert_eq!(history_entries(conn, newest).await, 1);
    assert_eq!(newest_seq(conn, &space).await, Some(1));
}

#[tokio::test]
async fn retention_prune_chunks_history_entries_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_history_entries_chunked(&sqlite).await;
    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_history_chunks").await
    {
        assert_history_entries_chunked(&pg.conn).await;
    }
}

/// Signed delegations and revocations committed through `transact` are
/// ordered under the hashes the pruner deletes by.
async fn assert_transacted_history_pruned(conn: DatabaseConnection) {
    let db = SpaceDatabase::new(
        conn.clone(),
        MemoryStore::default(),
        StaticSecret::new(vec![0x42; 32]).unwrap(),
    )
    .await
    .unwrap();
    let (_, owner_did, _) = key(0x93);
    let (_, holder, _) = key(0x94);
    insert_actor(&conn, &owner_did).await;
    let space = insert_space(&conn, &owner_did, "default").await;
    let kv = format!("{}/kv/doc", space.0);
    let now = OffsetDateTime::now_utc();
    let future_exp = (now + Duration::days(30)).unix_timestamp();

    let signed = token(
        0x93,
        &holder,
        &kv,
        "tinycloud.kv/get",
        &[],
        "history-transacted",
        future_exp,
    );
    let del_id = cid_of(&signed);
    db.delegate(deleg(&signed))
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    let rev_tok = token(
        0x93,
        &owner_did,
        &format!("urn:cid:{}", del_id.to_cid(0x55)),
        "tinycloud.delegation/revoke",
        &[],
        "history-transacted-revoke",
        (now + Duration::minutes(10)).unix_timestamp(),
    );
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&rev_tok).unwrap())
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    let rev_id = revocation::Entity::find()
        .filter(revocation::Column::Revoked.eq(del_id))
        .one(&conn)
        .await
        .unwrap()
        .unwrap()
        .id;
    let later = token(
        0x93,
        &holder,
        &kv,
        "tinycloud.kv/get",
        &[],
        "history-transacted-later",
        (now + Duration::days(60)).unix_timestamp(),
    );
    let later_id = cid_of(&later);
    db.delegate(deleg(&later))
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    assert_eq!(history_entries(&conn, del_id).await, 1);
    assert_eq!(history_entries(&conn, rev_id).await, 1);
    assert_eq!(history_entries(&conn, later_id).await, 1);
    let newest = newest_seq(&conn, &space).await;

    revocation::Entity::update_many()
        .col_expr(
            revocation::Column::RevokedAt,
            sea_orm::sea_query::Expr::value(now - Duration::days(40)),
        )
        .filter(revocation::Column::Revoked.eq(del_id))
        .exec(&conn)
        .await
        .unwrap();
    let after_end = now + Duration::days(31);
    let pruned = prune_expired_delegations(
        &conn,
        after_end - Duration::days(30),
        after_end,
        Duration::seconds(60),
        50,
        5,
    )
    .await
    .unwrap();
    assert_eq!(pruned, 1);
    assert_eq!(history_entries(&conn, del_id).await, 0);
    assert_eq!(history_entries(&conn, rev_id).await, 0);
    assert_eq!(history_entries(&conn, later_id).await, 1);
    assert_eq!(newest_seq(&conn, &space).await, newest);
}

#[tokio::test]
async fn retention_prune_deletes_transacted_history_entries_sqlite_and_pg() {
    assert_transacted_history_pruned(fresh_sqlite_db().await).await;
    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_transacted_history").await
    {
        assert_transacted_history_pruned(pg.conn.clone()).await;
    }
}

async fn assert_split_discover_page_behavior<C: ConnectionTrait + TransactionTrait>(conn: &C) {
    // PostgreSQL round-trips microseconds; use exact stored boundaries.
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let f = PruneFixture {
        now,
        cutoff: now - Duration::days(30),
        old: now - Duration::days(45),
        ended: now - Duration::days(1),
        future: now + Duration::days(10),
        ..prune_fixture(conn, 0xa1).await
    };
    let mut expected = Vec::new();
    let mut expired = Vec::new();
    for (n, end, revoked_at, seed) in [
        (0, f.ended, Some(f.old), true),
        (1, f.future, Some(f.cutoff), false),
        (2, f.old, Some(f.old), true),
        (3, f.future, None, false),
        (4, f.old, Some(f.now), false),
        (5, f.future, Some(f.old), true),
    ] {
        let grant = f.delegation(conn, &[n], end).await;
        let revocation = crate::hash::hash(&[b'r', n]);
        revocation::ActiveModel {
            id: Set(revocation),
            revoker: Set(f.owner.clone()),
            revoked: Set(grant),
            serialization: Set(vec![n]),
            revoked_at: Set(revoked_at),
        }
        .insert(conn)
        .await
        .unwrap();
        expected.push((revocation, seed.then_some(grant)));
        if end < f.cutoff {
            expired.push((end, grant));
        }
    }
    expected.sort_by_cached_key(|&(id, _)| Vec::<u8>::from(id));
    expired.sort_by_cached_key(|&(end, id)| (end, Vec::<u8>::from(id)));
    for page_rows in [1, 2, 100] {
        assert_eq!(
            walk_pages(conn, &f.rules(), page_rows).await,
            (expected.clone(), expired.clone())
        );
    }
}

/// Every row of both branches, read in pages of `page_rows` that move a cursor
/// as a sweep does.
async fn walk_pages<C: ConnectionTrait>(
    conn: &C,
    rules: &SweepRules<'_>,
    page_rows: u64,
) -> (Vec<(Hash, Option<Hash>)>, Vec<(OffsetDateTime, Hash)>) {
    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let (mut revoked, mut expired) = (Vec::new(), Vec::new());
    loop {
        let page = super::retention_prune::discover_page_split(conn, &cursor, rules, page_rows)
            .await
            .unwrap();
        assert!(page.len() as u64 <= page_rows);
        for index in 0..page.len() {
            page.advance(&mut cursor, index);
        }
        page.finish(&mut cursor);
        revoked.extend(page.ids.iter().copied());
        expired.extend(page.expired.iter().copied());
        if page.ids_done && page.expired_done {
            return (revoked, expired);
        }
        assert!(page.len() > 0, "a page that is not the last has rows");
    }
}

#[tokio::test]
async fn retention_prune_discover_page_split_matches_predicates_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_split_discover_page_behavior(&sqlite).await;
    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_discover_page_split").await
    {
        assert_split_discover_page_behavior(&pg.conn).await;

        // Verify Branch A's generated Postgres SQL has no `revocation` scan or SubPlan.
        let branch_a_sql = super::retention_prune::discover_page_branch_a_query(
            None,
            OffsetDateTime::now_utc() - Duration::days(30),
            1000,
        )
        .build(DbBackend::Postgres);
        let explain_sql = format!("EXPLAIN {}", branch_a_sql.sql);
        let plan_lines: Vec<String> = pg
            .conn
            .query_all(Statement::from_sql_and_values(
                DbBackend::Postgres,
                explain_sql,
                branch_a_sql.values.map(|v| v.0).unwrap_or_default(),
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get::<String>("", "QUERY PLAN").unwrap())
            .collect();
        let plan = plan_lines.join("\n");
        let plan_lower = plan.to_ascii_lowercase();
        assert!(
            !plan_lower.contains("scan on revocation")
                && !plan_lower.contains("revocation_pkey")
                && !plan_lower.contains("idx_revocation"),
            "Branch A EXPLAIN must not scan revocation table:\n{plan}"
        );
        assert!(
            !plan.contains("SubPlan"),
            "Branch A EXPLAIN must not contain a correlated SubPlan:\n{plan}"
        );

        // Verify Q1's keyset window scan SQL executes cleanly with EXPLAIN on Postgres.
        let zero_hash = crate::hash::hash(b"explain-cursor");
        let q1_plan_lines: Vec<String> = pg
            .conn
            .query_all(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "EXPLAIN SELECT parent, child FROM parent_delegation \
                 WHERE (parent, child) > ($1, $2) \
                 ORDER BY parent ASC, child ASC \
                 LIMIT $3",
                [zero_hash.into(), zero_hash.into(), 1000i64.into()],
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get::<String>("", "QUERY PLAN").unwrap())
            .collect();
        let q1_plan = q1_plan_lines.join("\n");
        let q1_lower = q1_plan.to_ascii_lowercase();
        assert!(
            !q1_lower.contains("scan on event_order")
                && !q1_lower.contains("scan on delegation")
                && !q1_plan.contains("SubPlan"),
            "Q1 window scan EXPLAIN must not join reference tables:\n{q1_plan}"
        );
    }
}

fn unpaced() -> super::retention_prune::PrunePacing {
    super::retention_prune::PrunePacing {
        pause: std::time::Duration::ZERO,
        budget: std::time::Duration::MAX,
    }
}

/// `count` expired single-member families.
async fn seed_expired_families<C: ConnectionTrait>(
    conn: &C,
    f: &PruneFixture,
    tag: &[u8],
    count: u32,
) -> Vec<Hash> {
    let mut ids = Vec::with_capacity(count as usize);
    for i in 0..count {
        let mut label = b"paced-family-".to_vec();
        label.extend_from_slice(tag);
        label.extend_from_slice(&i.to_be_bytes());
        ids.push(f.delegation(conn, &label, f.old).await);
    }
    ids
}

async fn remaining<C: ConnectionTrait>(conn: &C, ids: &[Hash]) -> usize {
    let mut left = 0;
    for id in ids {
        if exists(conn, *id).await {
            left += 1;
        }
    }
    left
}

#[test]
fn retention_prune_pacing_constants() {
    assert_eq!(super::retention_prune::FAMILIES_PER_LOCK, 5);
    let pacing = super::retention_prune::PrunePacing::default();
    assert_eq!(pacing.pause, std::time::Duration::from_millis(50));
    assert_eq!(pacing.budget, std::time::Duration::from_secs(60));
    assert_eq!(
        super::retention_prune::PRUNE_LOCK_TIMEOUT_SQL,
        "SET LOCAL lock_timeout = '2s'"
    );
}

/// The pacer admits the first transaction at once, waits the pause before
/// each later one, and refuses one once the budget is spent.
#[tokio::test(start_paused = true)]
async fn retention_prune_pacer_pauses_and_stops_on_budget() {
    let mut pacer = super::retention_prune::SweepPacer::new(super::retention_prune::PrunePacing {
        pause: std::time::Duration::from_millis(50),
        budget: std::time::Duration::from_millis(120),
    });
    let started = tokio::time::Instant::now();
    assert!(pacer.admit_transaction().await);
    assert_eq!(started.elapsed(), std::time::Duration::ZERO);
    assert!(pacer.admit_transaction().await);
    assert_eq!(started.elapsed(), std::time::Duration::from_millis(50));
    assert!(pacer.admit_transaction().await);
    assert!(pacer.admit_transaction().await);
    assert_eq!(started.elapsed(), std::time::Duration::from_millis(150));
    assert!(pacer.budget_spent());
    assert!(!pacer.admit_transaction().await);
    assert_eq!(started.elapsed(), std::time::Duration::from_millis(150));
}

/// A zero budget still lets the first transaction of a sweep run.
#[tokio::test(start_paused = true)]
async fn retention_prune_pacer_always_admits_first_transaction() {
    let mut pacer = super::retention_prune::SweepPacer::new(super::retention_prune::PrunePacing {
        pause: std::time::Duration::from_millis(50),
        budget: std::time::Duration::ZERO,
    });
    assert!(pacer.budget_spent());
    assert!(pacer.admit_transaction().await);
    assert!(!pacer.admit_transaction().await);
}

/// A sweep deletes in lock transactions of at most `FAMILIES_PER_LOCK`
/// families.
async fn assert_sweep_groups_by_families_per_lock<C: ConnectionTrait + TransactionTrait>(conn: &C) {
    let f = prune_fixture(conn, 0x91).await;
    let count = super::retention_prune::FAMILIES_PER_LOCK as u32 + 5;
    let ids = seed_expired_families(conn, &f, b"groups", count).await;
    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let batch = super::retention_prune::select_batch(conn, &mut cursor, &f.rules(), 1000, 1000, 1)
        .await
        .unwrap();
    assert_eq!(batch.families.len(), count as usize);
    let mut pacer = super::retention_prune::SweepPacer::new(unpaced());
    let outcome = super::retention_prune::prune_families_paced(
        conn,
        &batch.families,
        &f.rules(),
        super::retention_prune::FAMILIES_PER_LOCK,
        &mut pacer,
    )
    .await
    .unwrap();
    assert_eq!(
        outcome,
        super::retention_prune::GroupsOutcome {
            deleted: u64::from(count),
            transactions: 2,
            stopped: false,
        }
    );
    assert_eq!(remaining(conn, &ids).await, 0);
}

#[tokio::test]
async fn retention_prune_sweep_groups_by_families_per_lock_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_sweep_groups_by_families_per_lock(&sqlite).await;
    if let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "retention_prune_sweep_groups_by_families_per_lock",
        None,
    )
    .await
    {
        assert_sweep_groups_by_families_per_lock(&pg.conn).await;
    }
}

/// A spent wall-time budget ends the sweep after its first lock transaction
/// with `Ok` and the rows deleted so far; the next sweep deletes the rest.
async fn assert_sweep_budget_returns_partial<C: ConnectionTrait + TransactionTrait>(conn: &C) {
    let f = prune_fixture(conn, 0x93).await;
    let per_lock = super::retention_prune::FAMILIES_PER_LOCK as u32;
    let ids = seed_expired_families(conn, &f, b"budget", per_lock + 5).await;
    let skew = Duration::seconds(60);
    let spent = super::retention_prune::PrunePacing {
        pause: std::time::Duration::ZERO,
        budget: std::time::Duration::ZERO,
    };
    let first = super::retention_prune::prune_expired_delegations_paced(
        conn, f.cutoff, f.now, skew, 1000, 5, spent,
    )
    .await
    .unwrap();
    assert_eq!(first, u64::from(per_lock));
    assert_eq!(remaining(conn, &ids).await, 5);

    let second = super::retention_prune::prune_expired_delegations_paced(
        conn,
        f.cutoff,
        f.now,
        skew,
        1000,
        5,
        unpaced(),
    )
    .await
    .unwrap();
    assert_eq!(second, 5);
    assert_eq!(remaining(conn, &ids).await, 0);
}

#[tokio::test]
async fn retention_prune_sweep_budget_returns_partial_ok_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_sweep_budget_returns_partial(&sqlite).await;
    if let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "retention_prune_sweep_budget_returns_partial",
        None,
    )
    .await
    {
        assert_sweep_budget_returns_partial(&pg.conn).await;
    }
}

/// The budget is also checked between discovery batches.
#[tokio::test]
async fn retention_prune_sweep_budget_checked_between_batches_sqlite() {
    let conn = fresh_sqlite_db().await;
    let f = prune_fixture(&conn, 0x95).await;
    let ids = seed_expired_families(&conn, &f, b"batches", 6).await;
    let spent = super::retention_prune::PrunePacing {
        pause: std::time::Duration::ZERO,
        budget: std::time::Duration::ZERO,
    };
    let deleted = super::retention_prune::prune_expired_delegations_paced(
        &conn,
        f.cutoff,
        f.now,
        Duration::seconds(60),
        2,
        5,
        spent,
    )
    .await
    .unwrap();
    assert_eq!(deleted, 2);
    assert_eq!(remaining(&conn, &ids).await, 4);
}

/// Lock transactions of one sweep start the configured pause apart.
#[tokio::test]
async fn retention_prune_sweep_pauses_between_lock_groups_sqlite() {
    let conn = fresh_sqlite_db().await;
    let f = prune_fixture(&conn, 0x97).await;
    let per_lock = super::retention_prune::FAMILIES_PER_LOCK as u32;
    let ids = seed_expired_families(&conn, &f, b"pause", per_lock + 1).await;
    let pacing = super::retention_prune::PrunePacing {
        pause: std::time::Duration::from_millis(200),
        budget: std::time::Duration::MAX,
    };
    let started = std::time::Instant::now();
    let deleted = super::retention_prune::prune_expired_delegations_paced(
        &conn,
        f.cutoff,
        f.now,
        Duration::seconds(60),
        1000,
        5,
        pacing,
    )
    .await
    .unwrap();
    assert_eq!(deleted, u64::from(per_lock + 1));
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(200),
        "the second lock transaction waits for the pause"
    );
    assert_eq!(remaining(&conn, &ids).await, 0);
}

/// On PostgreSQL a lock transaction waits at most its `lock_timeout` for the
/// exclusive purge lock. While another session holds the shared lock the
/// sweep rolls back and returns `Ok(0)`; once it is released the next sweep
/// deletes.
#[tokio::test]
async fn postgres_retention_prune_yields_on_lock_timeout() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_lock_timeout",
        None,
    )
    .await
    else {
        return;
    };
    let f = prune_fixture(&pg.conn, 0x99).await;
    let ids = seed_expired_families(&pg.conn, &f, b"lock-timeout", 3).await;

    let holder_pool = pg.connect(1).await;
    let holder = holder_pool.begin().await.unwrap();
    holder
        .execute_unprepared("SELECT pg_advisory_xact_lock_shared(1413698384, 2871)")
        .await
        .unwrap();

    let started = std::time::Instant::now();
    let deleted = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        prune_expired_delegations(&pg.conn, f.cutoff, f.now, Duration::seconds(60), 100, 5),
    )
    .await
    .expect("the sweep returns instead of waiting for the lock")
    .expect("a lock timeout ends the sweep with Ok");
    let waited = started.elapsed();
    assert_eq!(deleted, 0);
    assert!(
        waited < std::time::Duration::from_secs(3),
        "the sweep returned after {waited:?}"
    );
    assert_eq!(remaining(&pg.conn, &ids).await, 3);

    holder.commit().await.unwrap();
    let deleted =
        prune_expired_delegations(&pg.conn, f.cutoff, f.now, Duration::seconds(60), 100, 5)
            .await
            .unwrap();
    assert_eq!(deleted, 3);
    assert_eq!(remaining(&pg.conn, &ids).await, 0);
}

/// With the sweep budget spent, discovery reads no page unless the first
/// page is exempt; an exempt first page is read, loaded and pre-checked
/// whole, and the cursor stays before every id not yet admitted, so a later
/// discovery admits each family exactly once.
async fn assert_discovery_stops_between_pages_on_budget<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
) {
    let f = prune_fixture(conn, 0x9b).await;
    let ids = seed_expired_families(conn, &f, b"pages", 6).await;
    let spent = super::retention_prune::SweepPacer::new(super::retention_prune::PrunePacing {
        pause: std::time::Duration::ZERO,
        budget: std::time::Duration::ZERO,
    });

    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let none = super::retention_prune::select_batch_budgeted(
        conn,
        &mut cursor,
        &f.rules(),
        100,
        2,
        4,
        &spent,
        false,
    )
    .await
    .unwrap();
    assert!(none.stopped);
    assert_eq!(none.scanned, 0);
    assert!(none.families.is_empty());

    let first = super::retention_prune::select_batch_budgeted(
        conn,
        &mut cursor,
        &f.rules(),
        100,
        2,
        4,
        &spent,
        true,
    )
    .await
    .unwrap();
    assert!(first.stopped, "the second page stops on the spent budget");
    assert_eq!(first.scanned, 2, "only the exempt first page is read");
    let mut selected: Vec<Hash> = first
        .families
        .iter()
        .flat_map(|family| family.member_ids())
        .collect();
    assert_eq!(selected.len(), 2);

    let rest = super::retention_prune::select_batch(conn, &mut cursor, &f.rules(), 100, 100, 4)
        .await
        .unwrap();
    assert!(!rest.stopped);
    selected.extend(rest.families.iter().flat_map(|family| family.member_ids()));
    selected.sort();
    let mut expected = ids.clone();
    expected.sort();
    assert_eq!(selected, expected, "every family is admitted exactly once");
}

#[tokio::test]
async fn retention_prune_discovery_stops_between_pages_on_budget_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_discovery_stops_between_pages_on_budget(&sqlite).await;
    if let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "retention_prune_discovery_stops_between_pages",
        None,
    )
    .await
    {
        assert_discovery_stops_between_pages_on_budget(&pg.conn).await;
    }
}

/// A policy row naming `id`, which keeps the delegation.
async fn keep_by_policy<C: ConnectionTrait>(conn: &C, f: &PruneFixture, id: Hash) {
    policy_delegation::ActiveModel {
        delegation_cid: Set(id.to_cid(0x55).to_string()),
        role: Set("session".into()),
        delegation_mode: Set("attenuable".into()),
        artifact_json: Set(serde_json::json!({ "delegationCid": id.to_cid(0x55).to_string() })),
        not_before: Set(f.old.format(&Rfc3339).unwrap()),
        expires_at: Set(f.now.format(&Rfc3339).unwrap()),
        status_checked_at: Set(f.old.format(&Rfc3339).unwrap()),
        status_fresh_until: Set(None),
        status_sequence: Set(1),
        revoked_at: Set(None),
    }
    .insert(conn)
    .await
    .unwrap();
}

/// What [`seed_mixed_delegations`] stored.
struct MixedRows {
    /// Rows a sweep deletes.
    prunable: BTreeSet<Hash>,
    /// Rows a sweep keeps.
    kept: BTreeSet<Hash>,
}

/// Rows of every kind discovery has to tell apart: kept rows with the earliest
/// expiries, runs of equal expiries, alias families, rows that are revoked
/// and ended since, still run or never end, and rows both revoked and expired.
async fn seed_mixed_delegations<C: ConnectionTrait>(conn: &C, f: &PruneFixture) -> MixedRows {
    let mut rows = MixedRows {
        prunable: BTreeSet::new(),
        kept: BTreeSet::new(),
    };
    let store = |label: String, expiry: Option<OffsetDateTime>| async move {
        let id = crate::hash::hash(label.as_bytes());
        insert_delegation_row(
            conn,
            id,
            &f.owner,
            &f.holder,
            expiry,
            "tinycloud.kv/get",
            &f.kv,
        )
        .await;
        id
    };
    let revoke = |id: Hash| async move {
        let label = [b"mixed-rev-".to_vec(), Vec::<u8>::from(id)].concat();
        insert_revocation(conn, &label, &f.owner, id, f.old).await;
    };
    for i in 0..7 {
        let expiry = f.old - Duration::days(10) + Duration::seconds(i / 3);
        let id = store(format!("mixed-kept-{i}"), Some(expiry)).await;
        keep_by_policy(conn, f, id).await;
        rows.kept.insert(id);
    }
    // Four runs of five rows with one expiry each; every fifth row is revoked
    // as well.
    for i in 0..20 {
        let expiry = f.old + Duration::seconds(i / 5);
        let id = store(format!("mixed-expired-{i}"), Some(expiry)).await;
        if i % 5 == 0 {
            revoke(id).await;
        }
        rows.prunable.insert(id);
    }
    for i in 0..6 {
        let id = store(format!("mixed-revoked-{i}"), Some(f.ended)).await;
        revoke(id).await;
        rows.prunable.insert(id);
        for (label, expiry) in [("running", Some(f.future)), ("no-expiry", None)] {
            let id = store(format!("mixed-{label}-{i}"), expiry).await;
            revoke(id).await;
            rows.kept.insert(id);
        }
        rows.kept
            .insert(store(format!("mixed-active-{i}"), Some(f.future)).await);
        rows.kept
            .insert(store(format!("mixed-endless-{i}"), None).await);
    }
    // Two alias families of three stored rows: one expired, one revoked.
    for (tag, expiry) in [("old", Some(f.old)), ("rev", Some(f.ended))] {
        let canonical = crate::hash::hash(format!("mixed-family-{tag}").as_bytes());
        for i in 0..3 {
            let id = store(format!("mixed-family-{tag}-{i}"), expiry).await;
            seed_alias_row(conn, id, canonical).await;
            if tag == "rev" && i == 0 {
                revoke(id).await;
            }
            rows.prunable.insert(id);
        }
    }
    rows
}

async fn all_delegations<C: ConnectionTrait>(conn: &C) -> Vec<delegation::Model> {
    delegation::Entity::find().all(conn).await.unwrap()
}

/// Pages of any size return exactly the rows a full read and a check of every
/// row finds: none skipped, none repeated, each branch in its order.
async fn assert_pages_match_brute_force<C: ConnectionTrait + TransactionTrait>(conn: &C) {
    let f = prune_fixture(conn, 0x9d).await;
    seed_mixed_delegations(conn, &f).await;
    let mut revoked: Vec<_> = revocation::Entity::find()
        .all(conn)
        .await
        .unwrap()
        .into_iter()
        .map(|r| {
            (
                r.id,
                r.revoked_at.filter(|&at| at < f.cutoff).map(|_| r.revoked),
            )
        })
        .collect();
    let mut expired: Vec<_> = all_delegations(conn)
        .await
        .into_iter()
        .filter_map(|row| {
            row.expiry
                .filter(|&expiry| expiry < f.cutoff)
                .map(|expiry| (expiry, row.id))
        })
        .collect();
    revoked.sort_by_cached_key(|&(id, _)| Vec::<u8>::from(id));
    expired.sort_by_cached_key(|&(expiry, id)| (expiry, Vec::<u8>::from(id)));
    for page_rows in [1, 2, 3, 4, 7, 16, 37, 100] {
        let walked = walk_pages(conn, &f.rules(), page_rows).await;
        assert_eq!(walked.0, revoked, "revoked, page_rows {page_rows}");
        assert_eq!(walked.1, expired, "expired, page_rows {page_rows}");
    }
}

#[tokio::test]
async fn retention_prune_discovery_pages_match_brute_force_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_pages_match_brute_force(&sqlite).await;
    if let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "retention_prune_discovery_pages_match_brute_force",
        None,
    )
    .await
    {
        assert_pages_match_brute_force(&pg.conn).await;
    }
}

/// Batches of any shape, with deletion in between, select each prunable row
/// once and nothing else, also when a family does not fit its batch.
async fn assert_batches_delete_exactly_the_prunable_rows<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    seed: u8,
    (batch_rows, page_rows, max_pages): (u64, u64, u32),
) {
    let label = format!("batch_rows {batch_rows} page_rows {page_rows} max_pages {max_pages}");
    let f = prune_fixture(conn, seed).await;
    let mixed = seed_mixed_delegations(conn, &f).await;
    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let mut selected = Vec::new();
    loop {
        let batch = super::retention_prune::select_batch(
            conn,
            &mut cursor,
            &f.rules(),
            batch_rows,
            page_rows,
            max_pages,
        )
        .await
        .unwrap();
        if batch.scanned == 0 {
            break;
        }
        let rows: Vec<Hash> = batch.families.iter().flat_map(|x| x.member_ids()).collect();
        assert!(
            rows.len() as u64 <= batch_rows || batch.families.len() == 1,
            "{label}"
        );
        let deleted = super::retention_prune::prune_families(conn, &batch.families, &f.rules())
            .await
            .unwrap();
        assert_eq!(deleted, rows.len() as u64, "{label}");
        selected.extend(rows);
    }
    let distinct: BTreeSet<Hash> = selected.iter().copied().collect();
    assert_eq!(distinct.len(), selected.len(), "{label}: repeated");
    assert_eq!(distinct, mixed.prunable, "{label}");
    let left: BTreeSet<Hash> = all_delegations(conn).await.iter().map(|r| r.id).collect();
    assert_eq!(left, mixed.kept, "{label}");
}

#[tokio::test]
async fn retention_prune_batches_select_every_row_once_sqlite_and_pg() {
    for (seed, shape) in [
        (0xa1, (1, 1, 1)),
        (0xa3, (2, 3, 1)),
        (0xa5, (2, 4, 4)),
        (0xa7, (5, 2, 3)),
        (0xa9, (100, 7, 2)),
        (0xab, (1000, 1000, 1)),
    ] {
        let sqlite = fresh_sqlite_db().await;
        assert_batches_delete_exactly_the_prunable_rows(&sqlite, seed, shape).await;
        if let Some(pg) = crate::test_support::PostgresTestSchema::new(&format!(
            "retention_prune_batches_select_every_row_once_{seed:x}"
        ))
        .await
        {
            assert_batches_delete_exactly_the_prunable_rows(&pg.conn, seed, shape).await;
        }
    }
}

/// The budget runs out while a page is being read: the page is dropped, the
/// cursor stays where it was, and later batches return every row of it.
#[tokio::test]
async fn postgres_retention_prune_budget_spent_within_a_page_keeps_the_cursor() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_budget_spent_within_a_page",
        None,
    )
    .await
    else {
        return;
    };
    let conn = &pg.conn;
    let f = prune_fixture(conn, 0xad).await;
    let mixed = seed_mixed_delegations(conn, &f).await;
    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let start = super::retention_prune::select_batch(conn, &mut cursor, &f.rules(), 100, 10, 1)
        .await
        .unwrap();
    assert_eq!(start.scanned, 10);
    let before = cursor.clone();

    // Block the indexed guard recheck for this page until the budget is spent.
    let holder_pool = pg.connect(1).await;
    let holder = holder_pool.begin().await.unwrap();
    holder
        .execute_unprepared("LOCK TABLE space_purge_shared_residue IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let release = async {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        holder.rollback().await.unwrap();
    };
    let pacer = super::retention_prune::SweepPacer::new(super::retention_prune::PrunePacing {
        pause: std::time::Duration::ZERO,
        budget: std::time::Duration::from_secs(2),
    });
    let rules = f.rules();
    let (batch, ()) = tokio::join!(
        super::retention_prune::select_batch_budgeted(
            conn,
            &mut cursor,
            &rules,
            100,
            10,
            4,
            &pacer,
            false,
        ),
        release,
    );
    let batch = batch.unwrap();
    assert!(batch.stopped);
    assert_eq!(batch.scanned, 10, "the page was read, then dropped");
    assert!(batch.families.is_empty());
    assert_eq!(cursor, before);

    let rest = super::retention_prune::select_batch(conn, &mut cursor, &f.rules(), 1000, 10, 100)
        .await
        .unwrap();
    let selected: BTreeSet<Hash> = [start, rest]
        .iter()
        .flat_map(|batch| &batch.families)
        .flat_map(|family| family.member_ids())
        .collect();
    assert_eq!(selected, mixed.prunable);
}

/// Sweeps that share a cursor and each have time for one page: kept rows that
/// fill the first page do not hold up the rows behind them, and once a sweep
/// has read to the end the next one starts from the front.
async fn assert_sweeps_continue_from_the_cursor<C: ConnectionTrait + TransactionTrait>(conn: &C) {
    let f = prune_fixture(conn, 0xaf).await;
    // One page is 100 rows at `batch_rows` 100.
    for i in 0..120u8 {
        let expiry = f.old - Duration::days(1);
        let id = f
            .delegation(conn, &[b'k', b'e', b'p', b't', i], expiry)
            .await;
        keep_by_policy(conn, &f, id).await;
    }
    let behind = seed_expired_families(conn, &f, b"behind", 5).await;
    let one_page = super::retention_prune::PrunePacing {
        pause: std::time::Duration::ZERO,
        budget: std::time::Duration::ZERO,
    };
    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let mut deleted = Vec::new();
    for _ in 0..2 {
        deleted.push(sweep_from(conn, &f, one_page, &mut cursor).await);
    }
    assert_eq!(deleted.iter().sum::<u64>(), 5);
    assert_eq!(remaining(conn, &behind).await, 0);
    if conn.get_database_backend() == DbBackend::Postgres {
        assert_eq!(deleted, [0, 5], "the first page has kept rows only");
    }

    let front = f
        .delegation(conn, b"front-again", f.old - Duration::days(2))
        .await;
    let mut again = Vec::new();
    for _ in 0..2 {
        again.push(sweep_from(conn, &f, one_page, &mut cursor).await);
    }
    assert_eq!(again.iter().sum::<u64>(), 1);
    assert!(!exists(conn, front).await);
    if conn.get_database_backend() == DbBackend::Postgres {
        assert_eq!(again, [1, 0], "the third sweep starts from the front");
    }
}

/// One sweep in batches of 100 rows from `cursor`.
async fn sweep_from<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    f: &PruneFixture,
    pacing: super::retention_prune::PrunePacing,
    cursor: &mut super::retention_prune::DiscoveryCursor,
) -> u64 {
    super::retention_prune::prune_expired_delegations_paced_from(
        conn,
        f.cutoff,
        f.now,
        Duration::seconds(60),
        100,
        5,
        pacing,
        cursor,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn retention_prune_sweeps_continue_from_the_cursor_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_sweeps_continue_from_the_cursor(&sqlite).await;
    if let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "retention_prune_sweeps_continue_from_the_cursor",
        None,
    )
    .await
    {
        assert_sweeps_continue_from_the_cursor(&pg.conn).await;
    }
}

/// A batch whose deletion stops leaves the cursor before it, so the next
/// sweep finds the same rows first.
#[tokio::test]
async fn postgres_retention_prune_stopped_deletion_keeps_the_cursor() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_stopped_deletion",
        None,
    )
    .await
    else {
        return;
    };
    let conn = &pg.conn;
    let f = prune_fixture(conn, 0xb1).await;
    let per_lock = super::retention_prune::FAMILIES_PER_LOCK as u32;
    let ids = seed_expired_families(conn, &f, b"stopped", per_lock + 3).await;
    let mut cursor = super::retention_prune::DiscoveryCursor::default();

    // The purge lock is held elsewhere: nothing is deleted.
    let holder_pool = pg.connect(1).await;
    let holder = holder_pool.begin().await.unwrap();
    holder
        .execute_unprepared("SELECT pg_advisory_xact_lock_shared(1413698384, 2871)")
        .await
        .unwrap();
    assert_eq!(sweep_from(conn, &f, unpaced(), &mut cursor).await, 0);
    assert_eq!(cursor, Default::default());
    holder.commit().await.unwrap();

    // The budget ends after the first group of the batch.
    let spent = super::retention_prune::PrunePacing {
        pause: std::time::Duration::ZERO,
        budget: std::time::Duration::ZERO,
    };
    assert_eq!(
        sweep_from(conn, &f, spent, &mut cursor).await,
        u64::from(per_lock)
    );
    assert_eq!(cursor, Default::default());
    assert_eq!(sweep_from(conn, &f, spent, &mut cursor).await, 3);
    assert_eq!(remaining(conn, &ids).await, 0);
}

/// Pages of expired rows are range reads of `idx_delegation_expiry_id` in
/// index order: no sort and no read of the rest of the table, on the first
/// page and after a cursor.
#[tokio::test]
async fn postgres_retention_prune_expired_page_reads_the_expiry_index_in_order() {
    let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_prune_expired_page_plan").await
    else {
        return;
    };
    let conn = &pg.conn;
    let f = prune_fixture(conn, 0xb3).await;
    let first = f.delegation(conn, b"plan-row", f.old).await;
    conn.execute_unprepared(
        "INSERT INTO delegation              (id, delegator, delegatee, expiry, serialization, serialization_format)          SELECT decode('1e20' || md5(i::text) || md5('x' || i), 'hex'), delegator, delegatee,                 CASE WHEN i % 5 = 0 THEN NULL                      WHEN i % 5 < 3 THEN expiry + (i / 50) * interval '1 second'                      ELSE expiry + interval '60 days' END,                 serialization, serialization_format          FROM delegation, generate_series(1, 20000) i",
    )
    .await
    .unwrap();
    conn.execute_unprepared("ANALYZE delegation").await.unwrap();

    for after in [None, Some((f.old + Duration::seconds(100), first))] {
        let query = super::retention_prune::discover_page_branch_a_query(after, f.cutoff, 100)
            .build(DbBackend::Postgres);
        let plan = conn
            .query_all(Statement::from_sql_and_values(
                DbBackend::Postgres,
                format!("EXPLAIN {}", query.sql),
                query.values.map(|v| v.0).unwrap_or_default(),
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get::<String>("", "QUERY PLAN").unwrap())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        assert!(plan.contains("idx_delegation_expiry_id"), "{plan}");
        assert!(!plan.contains("Sort"), "{plan}");
        assert!(!plan.contains("Seq Scan on delegation"), "{plan}");
        if after.is_some() {
            assert!(
                plan.contains("ROW("),
                "the cursor bounds the scan:
{plan}"
            );
        }
    }
}

async fn assert_history_head_multi_space_ties_preserved<C: ConnectionTrait>(conn: &C) {
    let space_a = insert_space(conn, "did:key:z6MkhisA", "alpha").await;
    let space_b = insert_space(conn, "did:key:z6MkhisB", "beta").await;
    let epoch_a = insert_epoch(conn, &space_a, b"ties-epoch-a", 0).await;
    let epoch_b = insert_epoch(conn, &space_b, b"ties-epoch-b", 0).await;

    let old_a = crate::hash::hash(b"ties-a-old");
    let tie_a1 = crate::hash::hash(b"ties-a-1");
    let tie_a2 = crate::hash::hash(b"ties-a-2");
    for (epoch_seq, seq, event) in [(0i64, 1i64, old_a), (1, 5, tie_a1), (2, 5, tie_a2)] {
        insert_history_entry(conn, &space_a, (epoch_a, seq), epoch_seq, event).await;
    }

    let old_b = crate::hash::hash(b"ties-b-old");
    let tie_b1 = crate::hash::hash(b"ties-b-1");
    let tie_b2 = crate::hash::hash(b"ties-b-2");
    for (epoch_seq, seq, event) in [(0i64, 2i64, old_b), (1, 10, tie_b1), (2, 10, tie_b2)] {
        insert_history_entry(conn, &space_b, (epoch_b, seq), epoch_seq, event).await;
    }

    let all = [old_a, tie_a1, tie_a2, old_b, tie_b1, tie_b2];
    let heads = super::retention_prune::load_history_heads(conn, &all)
        .await
        .unwrap();
    for old in [old_a, old_b] {
        assert!(!heads.contains(&old), "older event flagged as head");
    }
    for tied in [tie_a1, tie_a2, tie_b1, tie_b2] {
        assert!(heads.contains(&tied), "tied head event missing");
    }

    // Repeating the strict older-than check per space deletes only old_a and old_b.
    let deleted = super::retention_prune::delete_history_entries(conn, &all)
        .await
        .unwrap();
    assert_eq!(deleted, 2);

    for (space, gone, kept) in [
        (&space_a, old_a, [tie_a1, tie_a2]),
        (&space_b, old_b, [tie_b1, tie_b2]),
    ] {
        let remaining: Vec<Hash> = event_order::Entity::find()
            .select_only()
            .column(event_order::Column::Event)
            .filter(event_order::Column::Space.eq(space.clone()))
            .into_tuple()
            .all(conn)
            .await
            .unwrap();
        assert_eq!(remaining.len(), 2);
        assert!(!remaining.contains(&gone));
        for event in kept {
            assert!(remaining.contains(&event));
        }
    }
}

#[tokio::test]
async fn retention_prune_history_heads_preserve_multi_space_ties_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_history_head_multi_space_ties_preserved(&sqlite).await;
    if let Some(pg) = crate::test_support::PostgresTestSchema::new("pg_history_head_ties").await {
        assert_history_head_multi_space_ties_preserved(&pg.conn).await;
    }
}

/// Makes each delete of the `delegation` rows `ids` take `seconds`.
async fn slow_delegation_delete<C: ConnectionTrait>(conn: &C, ids: &[Hash], seconds: f64) {
    let ids = ids
        .iter()
        .map(|id| format!("'\\x{}'::bytea", hex::encode(Vec::<u8>::from(*id))))
        .collect::<Vec<_>>()
        .join(",");
    conn.execute_unprepared(&format!(
        "CREATE FUNCTION slow_delete() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN PERFORM pg_sleep({seconds}); RETURN OLD; END $$; \
         CREATE TRIGGER slow_delete BEFORE DELETE ON delegation FOR EACH ROW \
         WHEN (OLD.id IN ({ids})) EXECUTE FUNCTION slow_delete()"
    ))
    .await
    .unwrap();
}

/// Runs `work` while another session takes the shared purge lock again and
/// again. Returns the output and the longest wait for that lock.
async fn longest_shared_lock_wait<T>(
    pg: &crate::test_support::PostgresTestDatabase,
    work: impl std::future::Future<Output = T>,
) -> (T, std::time::Duration) {
    let probe = pg.connect(1).await;
    let mut longest = std::time::Duration::ZERO;
    tokio::pin!(work);
    loop {
        let started = std::time::Instant::now();
        let shared = async {
            let tx = probe.begin().await.unwrap();
            crate::space_purge_records::operation(&tx).await.unwrap();
            tx.commit().await.unwrap();
        };
        tokio::pin!(shared);
        let output = tokio::select! {
            output = &mut work => Some(output),
            () = &mut shared => None,
        };
        if let Some(output) = output {
            return (output, longest.max(started.elapsed()));
        }
        longest = longest.max(started.elapsed());
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// The purge lock is held for a bounded time: a family whose deletion is slow
/// is left whole, the others in its group are deleted, and shared-lock holders
/// never wait for the slow one to finish.
#[tokio::test]
async fn postgres_retention_prune_bounds_lock_hold_and_skips_a_slow_family() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_bounds_lock_hold",
        None,
    )
    .await
    else {
        return;
    };
    let f = prune_fixture(&pg.conn, 0xa1).await;
    let ids = seed_expired_families(&pg.conn, &f, b"slow-one", 8).await;
    slow_delegation_delete(&pg.conn, &ids[3..4], 8.0).await;

    let (deleted, longest) = longest_shared_lock_wait(
        &pg,
        prune_expired_delegations(&pg.conn, f.cutoff, f.now, Duration::seconds(60), 100, 5),
    )
    .await;
    assert_eq!(deleted.unwrap(), 7);
    assert!(exists(&pg.conn, ids[3]).await);
    assert_eq!(remaining(&pg.conn, &ids).await, 1);
    assert!(
        longest < std::time::Duration::from_millis(2500),
        "a shared-lock holder waited {longest:?}"
    );
}

/// A group that is only slow as a whole is deleted in smaller groups.
#[tokio::test]
async fn postgres_retention_prune_retries_a_slow_group_in_smaller_ones() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_retries_smaller",
        None,
    )
    .await
    else {
        return;
    };
    let f = prune_fixture(&pg.conn, 0xa3).await;
    let ids = seed_expired_families(&pg.conn, &f, b"slow-all", 16).await;
    slow_delegation_delete(&pg.conn, &ids, 0.3).await;

    let (deleted, longest) = longest_shared_lock_wait(
        &pg,
        prune_expired_delegations(&pg.conn, f.cutoff, f.now, Duration::seconds(60), 100, 5),
    )
    .await;
    assert_eq!(deleted.unwrap(), 16);
    assert_eq!(remaining(&pg.conn, &ids).await, 0);
    assert!(
        longest < std::time::Duration::from_millis(2500),
        "a shared-lock holder waited {longest:?}"
    );
}

/// The lock hold is bounded over the whole transaction, not only per
/// statement: several statements that each stay under the statement limit
/// still end it.
#[tokio::test]
async fn postgres_retention_prune_bounds_lock_hold_across_statements() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_hold_across_statements",
        None,
    )
    .await
    else {
        return;
    };
    let f = prune_fixture(&pg.conn, 0xa5).await;
    let ids = seed_expired_families(&pg.conn, &f, b"many-slow", 1).await;
    pg.conn
        .execute_unprepared(
            "CREATE FUNCTION slow_statement() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM pg_sleep(0.3); RETURN NULL; END $$; \
             CREATE TRIGGER slow_statement BEFORE DELETE ON ability \
             FOR EACH STATEMENT EXECUTE FUNCTION slow_statement(); \
             CREATE TRIGGER slow_statement BEFORE DELETE ON parent_delegation \
             FOR EACH STATEMENT EXECUTE FUNCTION slow_statement(); \
             CREATE TRIGGER slow_statement BEFORE DELETE ON delegation_mode \
             FOR EACH STATEMENT EXECUTE FUNCTION slow_statement(); \
             CREATE TRIGGER slow_statement BEFORE DELETE ON delegation_cid_alias \
             FOR EACH STATEMENT EXECUTE FUNCTION slow_statement(); \
             CREATE TRIGGER slow_statement BEFORE DELETE ON delegation \
             FOR EACH STATEMENT EXECUTE FUNCTION slow_statement()",
        )
        .await
        .unwrap();

    let deleted =
        prune_expired_delegations(&pg.conn, f.cutoff, f.now, Duration::seconds(60), 100, 5)
            .await
            .unwrap();
    assert_eq!(deleted, 0);
    assert_eq!(remaining(&pg.conn, &ids).await, 1);
}

/// A slow family at the front of a batch does not use up every sweep: with a
/// budget too short to get past it in one sweep, later sweeps with the same
/// cursor leave it out and delete the family behind it. It is tried again once
/// discovery starts over.
#[tokio::test]
async fn postgres_retention_prune_slow_family_does_not_stall_later_sweeps() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_slow_family_no_stall",
        None,
    )
    .await
    else {
        return;
    };
    let f = prune_fixture(&pg.conn, 0xa7).await;
    let mut ids = seed_expired_families(&pg.conn, &f, b"front", 2).await;
    ids.sort_by_key(|id| Vec::<u8>::from(*id));
    slow_delegation_delete(&pg.conn, &ids[..1], 8.0).await;
    let pacing = super::retention_prune::PrunePacing {
        pause: std::time::Duration::ZERO,
        budget: std::time::Duration::from_millis(850),
    };
    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    for _ in 0..4 {
        sweep_from(&pg.conn, &f, pacing, &mut cursor).await;
    }
    assert!(exists(&pg.conn, ids[0]).await);
    assert!(!exists(&pg.conn, ids[1]).await);

    // Discovery has started over by now or does so within two sweeps, and
    // tries the family again.
    pg.conn
        .execute_unprepared("DROP TRIGGER slow_delete ON delegation")
        .await
        .unwrap();
    for _ in 0..2 {
        sweep_from(&pg.conn, &f, pacing, &mut cursor).await;
    }
    assert!(!exists(&pg.conn, ids[0]).await);
}

/// A space with an epoch and a newest history entry far ahead of the ones
/// [`seed_full_family`] adds.
async fn seed_history_space<C: ConnectionTrait>(conn: &C, f: &PruneFixture) -> (SpaceIdWrap, Hash) {
    let space = insert_space(conn, &f.owner, "default").await;
    let epoch = insert_epoch(conn, &space, b"full-family-epoch", 0).await;
    let newest = crate::hash::hash(b"full-family-newest");
    insert_history_entry(conn, &space, (epoch, 1_000_000), 1_000_000, newest).await;
    (space, epoch)
}

/// A prunable family with rows in every table its deletion reaches: two stored
/// encodings with their aliases, abilities, parent edges, modes and history,
/// and an ended lease with its stamp. With `revoked`, also a revocation with a
/// history entry and a parent edge, and a recent expiry.
async fn seed_full_family<C: ConnectionTrait>(
    conn: &C,
    f: &PruneFixture,
    (space, epoch): &(SpaceIdWrap, Hash),
    index: i64,
    revoked: bool,
) -> Vec<Hash> {
    let label = |part: &str| format!("full-family-{index}-{part}").into_bytes();
    let canonical = crate::hash::hash(&label("canonical"));
    let parent = f.delegation(conn, &label("parent"), f.future).await;
    let edge = |child: Hash| parent_delegations::ActiveModel {
        parent: Set(parent),
        child: Set(child),
    };
    let expiry = if revoked { f.ended } else { f.old };
    let mut ids = Vec::new();
    for encoding in 0..2 {
        let id = f
            .delegation(conn, &label(&format!("member-{encoding}")), expiry)
            .await;
        seed_alias_row(conn, id, canonical).await;
        edge(id).insert(conn).await.unwrap();
        delegation_mode::ActiveModel {
            delegation_id: Set(id),
            mode: Set("attenuable".into()),
        }
        .insert(conn)
        .await
        .unwrap();
        let at = index * 10 + encoding;
        insert_history_entry(conn, space, (*epoch, at), at, id).await;
        ids.push(id);
    }
    let lease = crate::hash::hash(&label("lease"));
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) \
         VALUES ($1, $2, 'active', 1, $3, $4, 1, $5, $5, 3600, $6)",
        [
            canonical.into(),
            lease.into(),
            f.owner.clone().into(),
            f.holder.clone().into(),
            f.old.into(),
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
            crate::hash::hash(&label("stamp")).into(),
            canonical.into(),
            lease.into(),
            f.old.into(),
            b"sb".to_vec().into(),
            vec![8u8; 64].into(),
            crate::hash::hash(&label("replay")).into(),
        ],
    ))
    .await
    .unwrap();
    if revoked {
        let id = insert_revocation(conn, &label("revocation"), &f.owner, ids[0], f.old).await;
        edge(id).insert(conn).await.unwrap();
        let at = index * 10 + 2;
        insert_history_entry(conn, space, (*epoch, at), at, id).await;
    }
    ids
}

/// The canonical hash and the id of the revocation of a [`seed_full_family`].
fn full_family_canonical(index: i64) -> Hash {
    crate::hash::hash(format!("full-family-{index}-canonical").as_bytes())
}

fn full_family_revocation(index: i64) -> Hash {
    crate::hash::hash(format!("full-family-{index}-revocation").as_bytes())
}

/// How many rows each table has that name a hash of the full family `index`.
async fn full_family_rows<C: ConnectionTrait>(
    conn: &C,
    index: i64,
    ids: &[Hash],
) -> BTreeMap<&'static str, i64> {
    let hashes = ids
        .iter()
        .copied()
        .chain([full_family_canonical(index), full_family_revocation(index)])
        .map(|h| format!("'\\x{}'::bytea", hex::encode(Vec::<u8>::from(h))))
        .collect::<Vec<_>>()
        .join(",");
    let mut rows = BTreeMap::new();
    for (table, column) in [
        ("ability", "delegation"),
        ("delegation", "id"),
        ("delegation_cid_alias", "id"),
        ("delegation_mode", "delegation_id"),
        ("event_order", "event"),
        ("parent_delegation", "child"),
        ("renewal_lease", "original_canonical"),
        ("renewal_stamp", "original_canonical"),
        ("revocation", "id"),
        ("revocation_tombstone", "delegation_canonical"),
    ] {
        let count = conn
            .query_one(Statement::from_string(
                conn.get_database_backend(),
                format!("SELECT COUNT(*) FROM {table} WHERE {column} IN ({hashes})"),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index(0)
            .unwrap();
        if count > 0 {
            rows.insert(table, count);
        }
    }
    rows
}

/// A family with rows in every table is deleted whole when the database is a
/// network hop away, at a usual round-trip time and at a long one.
#[tokio::test]
async fn postgres_retention_prune_deletes_a_full_family_over_a_slow_network() {
    for (round_trip, revoked) in [(25, false), (25, true), (75, false), (75, true)] {
        let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
            "postgres_retention_prune_slow_network",
            None,
        )
        .await
        else {
            return;
        };
        let f = prune_fixture(&pg.conn, 0xc1).await;
        let at = seed_history_space(&pg.conn, &f).await;
        let ids = seed_full_family(&pg.conn, &f, &at, 1, revoked).await;
        let mut stored = BTreeMap::from([
            ("ability", 2),
            ("delegation", 2),
            ("delegation_cid_alias", 2),
            ("delegation_mode", 2),
            ("event_order", 2),
            ("parent_delegation", 2),
            ("renewal_lease", 1),
            ("renewal_stamp", 1),
        ]);
        if revoked {
            stored.insert("revocation", 1);
            *stored.get_mut("event_order").unwrap() += 1;
            *stored.get_mut("parent_delegation").unwrap() += 1;
        }
        assert_eq!(full_family_rows(&pg.conn, 1, &ids).await, stored);

        let (slow, proxy) = pg
            .connect_delayed(1, std::time::Duration::from_millis(round_trip))
            .await;
        let deleted =
            prune_expired_delegations(&slow, f.cutoff, f.now, Duration::seconds(60), 100, 5)
                .await
                .unwrap();
        let label = format!(
            "{round_trip} ms, revoked {revoked}, holds {:?}",
            proxy
                .holds()
                .iter()
                .map(|hold| (hold.round_trips, hold.held))
                .collect::<Vec<_>>()
        );
        assert_eq!(deleted, 2, "{label}");
        assert!(
            full_family_rows(&pg.conn, 1, &ids).await.is_empty(),
            "{label}"
        );
    }
}

/// The number of round trips under the purge lock is small and does not depend
/// on what the families have or how many there are.
#[tokio::test]
async fn postgres_retention_prune_round_trips_under_the_lock_are_few() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_round_trips",
        None,
    )
    .await
    else {
        return;
    };
    let f = prune_fixture(&pg.conn, 0xc3).await;
    let at = seed_history_space(&pg.conn, &f).await;
    let mut index = 0;
    for (plain, full) in [
        (1, 0),
        (0, 1),
        (0, super::retention_prune::FAMILIES_PER_LOCK),
    ] {
        let mut ids = seed_expired_families(&pg.conn, &f, b"round-trips", plain).await;
        for family in 0..full {
            index += 1;
            ids.extend(seed_full_family(&pg.conn, &f, &at, index, family % 2 == 0).await);
        }
        // A new connection has no prepared statements yet; the second sweep on
        // it finds them.
        let (conn, proxy) = pg.connect_delayed(1, std::time::Duration::ZERO).await;
        let label = format!("{plain} plain and {full} full families");
        assert_eq!(
            prune_expired_delegations(&conn, f.cutoff, f.now, Duration::seconds(60), 100, 5)
                .await
                .unwrap(),
            ids.len() as u64,
            "{label}"
        );
        let holds = proxy.holds();
        assert_eq!(holds.len(), 1, "{label}");
        // Lock, re-check, prepare and run the delete, commit.
        assert!(holds[0].round_trips <= 5, "{label}: {:#?}", holds[0]);

        index += 1;
        seed_full_family(&pg.conn, &f, &at, index, true).await;
        assert_eq!(
            prune_expired_delegations(&conn, f.cutoff, f.now, Duration::seconds(60), 100, 5)
                .await
                .unwrap(),
            2,
            "{label}"
        );
        let holds = proxy.holds();
        assert_eq!(holds.len(), 2, "{label}");
        assert!(holds[1].round_trips <= 4, "{label}: {:#?}", holds[1]);
    }
}

/// Families that no longer pass the guards are left without taking the purge
/// lock at all.
#[tokio::test]
async fn postgres_retention_prune_takes_no_lock_for_families_that_stay() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_no_lock",
        None,
    )
    .await
    else {
        return;
    };
    let f = prune_fixture(&pg.conn, 0xc5).await;
    let ids = seed_expired_families(&pg.conn, &f, b"renewed", 2).await;
    let (conn, proxy) = pg.connect_delayed(1, std::time::Duration::ZERO).await;
    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let batch = super::retention_prune::select_batch(&conn, &mut cursor, &f.rules(), 100, 100, 1)
        .await
        .unwrap();
    assert_eq!(batch.families.len(), 2);
    let rules = f.rules();
    let prune = || super::retention_prune::prune_families(&conn, &batch.families, &rules);

    for id in &ids {
        keep_by_policy(&pg.conn, &f, *id).await;
    }
    assert_eq!(prune().await.unwrap(), 0);
    assert_eq!(proxy.holds().len(), 0);
    assert_eq!(remaining(&pg.conn, &ids).await, 2);

    // One of two is enough to take it, and only that one is deleted.
    policy_delegation::Entity::delete_by_id(ids[0].to_cid(0x55).to_string())
        .exec(&pg.conn)
        .await
        .unwrap();
    assert_eq!(prune().await.unwrap(), 1);
    assert_eq!(proxy.holds().len(), 1);
    assert!(!exists(&pg.conn, ids[0]).await);
    assert!(exists(&pg.conn, ids[1]).await);
}

/// A transaction that has held the lock for its whole budget does not start
/// the deletion any more, and the family is left whole.
#[tokio::test]
async fn postgres_retention_prune_starts_no_deletion_after_the_hold_budget() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_hold_budget",
        None,
    )
    .await
    else {
        return;
    };
    let f = prune_fixture(&pg.conn, 0xc7).await;
    let at = seed_history_space(&pg.conn, &f).await;
    let ids = seed_full_family(&pg.conn, &f, &at, 1, true).await;
    let stored = full_family_rows(&pg.conn, 1, &ids).await;
    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    let batch =
        super::retention_prune::select_batch(&pg.conn, &mut cursor, &f.rules(), 100, 100, 1)
            .await
            .unwrap();
    // The re-check alone takes a round trip, longer than the budget.
    let (slow, proxy) = pg
        .connect_delayed(1, std::time::Duration::from_millis(600))
        .await;
    let deleted = super::retention_prune::prune_families(&slow, &batch.families, &f.rules())
        .await
        .unwrap();
    assert_eq!(deleted, 0);
    let holds = proxy.holds();
    assert_eq!(holds.len(), 1);
    assert!(
        !holds[0].sql.iter().any(|sql| sql.contains("DELETE")),
        "{:#?}",
        holds[0]
    );
    assert_eq!(full_family_rows(&pg.conn, 1, &ids).await, stored);
}

/// When every family reaches the time limit, a sweep takes the lock only a few
/// times. The next one goes on behind the families set aside, and all of them
/// are deleted once they are fast again.
#[tokio::test]
async fn postgres_retention_prune_gives_way_when_every_family_is_slow() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_gives_way",
        None,
    )
    .await
    else {
        return;
    };
    let f = prune_fixture(&pg.conn, 0xc9).await;
    let ids = seed_expired_families(&pg.conn, &f, b"all-slow", 12).await;
    slow_delegation_delete(&pg.conn, &ids, 8.0).await;
    let (conn, proxy) = pg.connect_delayed(1, std::time::Duration::ZERO).await;
    let limit = super::retention_prune::MAX_SET_ASIDE_IN_A_ROW;
    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    for sweep in 1..=2 {
        assert_eq!(sweep_from(&conn, &f, unpaced(), &mut cursor).await, 0);
        assert_eq!(cursor.set_aside_in_last_sweep(), limit as u64);
        // Five and two families together, then one at a time.
        assert_eq!(proxy.holds().len(), sweep * (2 + limit));
    }
    assert_eq!(remaining(&pg.conn, &ids).await, 12);

    pg.conn
        .execute_unprepared("DROP TRIGGER slow_delete ON delegation")
        .await
        .unwrap();
    assert_eq!(sweep_from(&conn, &f, unpaced(), &mut cursor).await, 6);
    assert_eq!(cursor.set_aside_in_last_sweep(), 0);
    assert_eq!(sweep_from(&conn, &f, unpaced(), &mut cursor).await, 6);
}

/// Slow families between fast ones do not end the sweep.
#[tokio::test]
async fn postgres_retention_prune_goes_on_past_scattered_slow_families() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_scattered_slow",
        None,
    )
    .await
    else {
        return;
    };
    let f = prune_fixture(&pg.conn, 0xcb).await;
    let mut ids = seed_expired_families(&pg.conn, &f, b"scattered", 8).await;
    ids.sort_by_key(|id| Vec::<u8>::from(*id));
    let slow = [ids[0], ids[1], ids[3], ids[4]];
    slow_delegation_delete(&pg.conn, &slow, 8.0).await;
    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    assert_eq!(sweep_from(&pg.conn, &f, unpaced(), &mut cursor).await, 4);
    assert_eq!(cursor.set_aside_in_last_sweep(), 4);
    assert_eq!(remaining(&pg.conn, &slow).await, 4);
}

/// A family set aside is left out until the branch that leads to it starts
/// over, also when the other branch does so earlier.
#[tokio::test]
async fn postgres_retention_prune_keeps_families_set_aside_until_both_branches_restart() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_set_aside_branches",
        None,
    )
    .await
    else {
        return;
    };
    let f = prune_fixture(&pg.conn, 0xcd).await;
    let mut ids = Vec::new();
    for index in 0..150 {
        let label = format!("only-revoked-{index}");
        let id = f.delegation(&pg.conn, label.as_bytes(), f.ended).await;
        let label = format!("only-revoked-{index}-revocation");
        let revocation = insert_revocation(&pg.conn, label.as_bytes(), &f.owner, id, f.old).await;
        ids.push((revocation, id));
    }
    ids.sort_by_cached_key(|&(id, _)| Vec::<u8>::from(id));
    let ids: Vec<_> = ids.into_iter().map(|(_, grant)| grant).collect();
    // At the front of the second batch.
    slow_delegation_delete(&pg.conn, &ids[100..103], 8.0).await;
    let mut cursor = super::retention_prune::DiscoveryCursor::default();
    // The first batch reads the branch of expired families to its end; there
    // are none.
    assert_eq!(sweep_from(&pg.conn, &f, unpaced(), &mut cursor).await, 100);
    assert_eq!(cursor.set_aside_in_last_sweep(), 3);
    assert_eq!(sweep_from(&pg.conn, &f, unpaced(), &mut cursor).await, 47);
    assert_eq!(cursor.set_aside_in_last_sweep(), 0);
    // Both have started over: the families are tried again.
    assert_eq!(sweep_from(&pg.conn, &f, unpaced(), &mut cursor).await, 0);
    assert_eq!(cursor.set_aside_in_last_sweep(), 3);
    assert_eq!(remaining(&pg.conn, &ids).await, 3);
}

/// Adds a row to `table` with `value` in `column` and any valid value in the
/// other columns.
async fn insert_reference<C: ConnectionTrait>(conn: &C, table: &str, column: &str, value: &str) {
    conn.execute_unprepared(&format!(
        "INSERT INTO {table} SELECT r.* FROM jsonb_populate_record(NULL::{table}, ( \
             SELECT jsonb_object_agg(attname, CASE \
                 WHEN attname = '{column}' THEN to_jsonb('{value}'::text) \
                 WHEN format_type(atttypid, -1) = 'character varying' \
                     THEN to_jsonb('{value}-' || attname) \
                 WHEN format_type(atttypid, -1) = 'bytea' THEN to_jsonb('\\x01'::text) \
                 ELSE to_jsonb(1) END) \
             FROM pg_attribute \
             WHERE attrelid = '{table}'::regclass AND attnum > 0 AND NOT attisdropped)) r"
    ))
    .await
    .unwrap();
}

/// The re-check under the purge lock reads everything in one statement. It
/// approves the same families, with the same expiry and revocations, as the
/// checks that read table by table, and each single guard keeps a family.
#[tokio::test]
async fn postgres_retention_prune_combined_recheck_applies_every_guard() {
    let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
        "postgres_retention_prune_combined_recheck",
        None,
    )
    .await
    else {
        return;
    };
    let conn = &pg.conn;
    let f = prune_fixture(conn, 0xcf).await;
    let at = seed_history_space(conn, &f).await;
    conn.execute_unprepared(
        "ALTER TABLE policy_edge DROP CONSTRAINT policy_edge_child_cid_fkey, \
         DROP CONSTRAINT policy_edge_parent_cid_fkey",
    )
    .await
    .unwrap();
    let run = |sql: &'static str, values: Vec<sea_orm::Value>| async move {
        let changed = conn
            .execute(Statement::from_sql_and_values(
                conn.get_database_backend(),
                sql,
                values,
            ))
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(changed, 1, "{sql}");
    };
    // Name, any member of the family, and whether it is approved.
    let mut cases: Vec<(String, Hash, bool)> = Vec::new();
    let mut index = 0;
    let mut next = || {
        index += 1;
        index
    };

    for revoked in [false, true] {
        let ids = seed_full_family(conn, &f, &at, next(), revoked).await;
        cases.push((format!("full, revoked {revoked}"), ids[1], true));
    }

    // Guard 1.
    let ids = seed_full_family(conn, &f, &at, next(), true).await;
    let child = f.delegation(conn, b"recheck-child", f.future).await;
    parent_delegations::ActiveModel {
        parent: Set(ids[1]),
        child: Set(child),
    }
    .insert(conn)
    .await
    .unwrap();
    cases.push(("child".into(), ids[0], false));

    // Guard 2.
    for (name, sql, approved) in [
        (
            "member not expired",
            "UPDATE delegation SET expiry = $2 WHERE id = $1",
            false,
        ),
        (
            "member without expiry",
            "UPDATE delegation SET expiry = NULL WHERE id = $1 AND $2::timestamptz IS NOT NULL",
            false,
        ),
        (
            "active stamp",
            "UPDATE renewal_stamp SET new_end = $2 \
             WHERE original_canonical = (SELECT canonical FROM delegation_cid_alias WHERE id = $1)",
            false,
        ),
        (
            "active lease",
            "UPDATE renewal_lease SET lease_expiry = $2 \
             WHERE original_canonical = (SELECT canonical FROM delegation_cid_alias WHERE id = $1)",
            false,
        ),
        (
            "revoked lease",
            "UPDATE renewal_lease SET lease_expiry = $2, state = 'revoked' \
             WHERE original_canonical = (SELECT canonical FROM delegation_cid_alias WHERE id = $1)",
            true,
        ),
    ] {
        let index = next();
        let ids = seed_full_family(conn, &f, &at, index, false).await;
        run(sql, vec![ids[1].into(), f.future.into()]).await;
        cases.push((name.into(), ids[0], approved));
        // The renewal rows also count for a delegation they name as lease.
        let label = format!("full-family-{index}-lease");
        let lease = f.delegation(conn, label.as_bytes(), f.old).await;
        cases.push((
            format!("lease of: {name}"),
            lease,
            !name.starts_with("active"),
        ));
    }
    for (name, expiry, approved) in [("unexpired", f.future, false), ("expired", f.old, true)] {
        let label = format!("recheck-recent-{name}");
        let id = f.delegation(conn, label.as_bytes(), expiry).await;
        let label = format!("recheck-recent-{name}-revocation");
        insert_revocation(conn, label.as_bytes(), &f.owner, id, f.now).await;
        cases.push((format!("recently revoked, {name}"), id, approved));
    }

    let (keys, fence) = owner_fence();
    let retired = "did:example:retired";
    retire_owner(conn, &keys, retired).await;
    let rules = SweepRules::new(f.cutoff, f.now, Duration::seconds(60), Some(&fence));
    for (name, expiry) in [("running", Some(f.future)), ("endless", None)] {
        for released in [false, true] {
            let name = format!("revoked, {name}, released {released}");
            let id = crate::hash::hash(name.as_bytes());
            let holder = if released && expiry.is_some() {
                retired
            } else {
                &f.holder
            };
            let at = if released && expiry.is_none() {
                f.now - Duration::days(366)
            } else {
                f.old
            };
            insert_delegation_row(
                conn,
                id,
                &f.owner,
                holder,
                expiry,
                "tinycloud.kv/get",
                &f.kv,
            )
            .await;
            insert_revocation(conn, &[name.as_bytes(), b"r"].concat(), &f.owner, id, at).await;
            cases.push((name, id, released));
        }
    }
    // Revoked and ended, but renewed past now.
    let index = next();
    let ids = seed_full_family(conn, &f, &at, index, true).await;
    run(
        "UPDATE renewal_stamp SET new_end = $2 WHERE original_canonical = $1",
        vec![full_family_canonical(index).into(), f.future.into()],
    )
    .await;
    cases.push(("revoked, renewed".into(), ids[0], false));

    // Guard 3: every column, by member and by canonical hash, with both codecs.
    let columns = [
        ("policy_v3_root", "root_cid"),
        ("policy_v3_root", "policy_cid"),
        ("policy_v3_session", "session_cid"),
        ("policy_v3_session", "policy_cid"),
        ("policy_v3_registration", "policy_cid"),
        ("policy_v3_registration", "policy_root_cid"),
        ("policy_v3_registration", "enforcement_root_cid"),
        ("owner_share_policy", "policy_cid"),
        ("owner_share_policy", "registration_cid"),
        ("owner_share_policy", "owner_delegation_cid"),
        ("owner_share_policy", "enforcement_delegation_cid"),
        ("policy_delegation", "delegation_cid"),
        ("policy_edge", "child_cid"),
        ("policy_edge", "parent_cid"),
    ];
    for (n, (table, column)) in columns.into_iter().enumerate() {
        let index = next();
        let ids = seed_full_family(conn, &f, &at, index, n % 3 == 0).await;
        let hash = if n % 2 == 0 {
            ids[1]
        } else {
            full_family_canonical(index)
        };
        let codec = if n % 4 < 2 { 0x55 } else { 0x71 };
        insert_reference(conn, table, column, &hash.to_cid(codec).to_string()).await;
        cases.push((format!("{table}.{column}"), ids[0], false));
    }

    // Guard 4.
    for (kind, of_revocation, approved) in [
        ("delegation", false, false),
        ("revocation", true, false),
        ("invocation", false, true),
    ] {
        let index = next();
        let ids = seed_full_family(conn, &f, &at, index, true).await;
        space_purge_shared_residue::ActiveModel {
            purge_id: Set("recheck".into()),
            record_kind: Set(kind.into()),
            record_id: Set(if of_revocation {
                full_family_revocation(index)
            } else {
                ids[1]
            }),
        }
        .insert(conn)
        .await
        .unwrap();
        cases.push((format!("residue of kind {kind}"), ids[0], approved));
    }

    // Guard 5: the grantee delegates outside the family, or only inside it.
    for (seed, outside) in [(0xd4, true), (0xd5, false)] {
        let (_, grantee, _) = key(seed);
        let canonical = crate::hash::hash(format!("recheck-list-{seed}").as_bytes());
        let mut ids = Vec::new();
        for (label, delegator, ability) in [
            ("granted", &f.owner, "tinycloud.delegation/list"),
            ("delegated", &grantee, "tinycloud.kv/get"),
        ] {
            let id = crate::hash::hash(format!("recheck-list-{seed}-{label}").as_bytes());
            insert_delegation_row(conn, id, delegator, &grantee, Some(f.old), ability, &f.kv).await;
            ids.push(id);
        }
        if !outside {
            for id in &ids {
                seed_alias_row(conn, *id, canonical).await;
            }
        }
        cases.push((format!("list, outside {outside}"), ids[0], !outside));
    }

    // Guard 6.
    for of_revocation in [false, true] {
        let index = next();
        let ids = seed_full_family(conn, &f, &at, index, true).await;
        let owner = format!("recheck-{index}");
        let space = insert_space(conn, &f.owner, &owner).await;
        let epoch = insert_epoch(conn, &space, owner.as_bytes(), 0).await;
        let event = if of_revocation {
            full_family_revocation(index)
        } else {
            ids[1]
        };
        insert_history_entry(conn, &space, (epoch, 0), 7, event).await;
        cases.push((
            format!("history head, revocation {of_revocation}"),
            ids[0],
            false,
        ));
    }

    for (name, id, approved) in &cases {
        let [at_once, by_table] = super::retention_prune::approvals_both_ways(conn, &[*id], &rules)
            .await
            .unwrap();
        assert_eq!(at_once, by_table, "{name}");
        assert_eq!(at_once.len(), usize::from(*approved), "{name}");
    }
    let seeds: Vec<Hash> = cases.iter().map(|(_, id, _)| *id).collect();
    let [at_once, by_table] = super::retention_prune::approvals_both_ways(conn, &seeds, &rules)
        .await
        .unwrap();
    assert_eq!(at_once, by_table);
    assert_eq!(
        at_once.len(),
        cases.iter().filter(|(_, _, approved)| *approved).count()
    );
}

/// Counts rows returned by real discovery reads. Can also fail a read after
/// the sweep budget has expired, without changing either database.
struct DiscoveryProbe<'a> {
    conn: &'a DatabaseConnection,
    max_rows: std::sync::atomic::AtomicUsize,
    fail_after: Option<std::time::Duration>,
}

#[async_trait::async_trait]
impl ConnectionTrait for DiscoveryProbe<'_> {
    fn get_database_backend(&self) -> DbBackend {
        self.conn.get_database_backend()
    }

    async fn execute(&self, stmt: Statement) -> Result<sea_orm::ExecResult, DbErr> {
        self.conn.execute(stmt).await
    }

    async fn execute_unprepared(&self, sql: &str) -> Result<sea_orm::ExecResult, DbErr> {
        self.conn.execute_unprepared(sql).await
    }

    async fn query_one(&self, stmt: Statement) -> Result<Option<sea_orm::QueryResult>, DbErr> {
        self.conn.query_one(stmt).await
    }

    async fn query_all(&self, stmt: Statement) -> Result<Vec<sea_orm::QueryResult>, DbErr> {
        if let Some(delay) = self.fail_after {
            tokio::time::sleep(delay).await;
            return Err(DbErr::Custom("test read pool failed".into()));
        }
        let rows = self.conn.query_all(stmt).await?;
        self.max_rows
            .fetch_max(rows.len(), std::sync::atomic::Ordering::Relaxed);
        Ok(rows)
    }
}

async fn assert_retention_prune_bounded_kept_prefix(conn: &DatabaseConnection) {
    use super::retention_prune::{
        prune_expired_delegations_paced_from_with_read_pool, ENDLESS_REVOCATION_KEPT,
    };
    const LAST: u32 = 420;
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let f = prune_fixture(conn, 0x31).await;
    let (keys, fence) = owner_fence();
    let id = |n: u32| {
        let mut bytes = vec![0; 34];
        bytes[..2].copy_from_slice(&[0x1e, 32]);
        bytes[30..].copy_from_slice(&n.to_be_bytes());
        Hash::try_from(bytes).unwrap()
    };
    let tx = conn.begin().await.unwrap();
    for n in 0..=LAST {
        let holder = format!("did:example:recipient-{n}");
        retire_owner(&tx, &keys, &format!("did:example:unrelated-{n}")).await;
        insert_delegation_row(
            &tx,
            id(n),
            &f.owner,
            &holder,
            None,
            "tinycloud.kv/get",
            &f.kv,
        )
        .await;
        revocation::ActiveModel {
            id: Set(id(n + LAST + 1)),
            revoker: Set(f.owner.clone()),
            revoked: Set(id(n)),
            serialization: Set(vec![0]),
            revoked_at: Set(Some(
                now - ENDLESS_REVOCATION_KEPT - Duration::seconds(i64::from(n == LAST)),
            )),
        }
        .insert(&tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let read = DiscoveryProbe {
        conn,
        max_rows: Default::default(),
        fail_after: None,
    };
    let mut cursor = Default::default();
    for (expected, why) in [
        (0, "the first sweep must stop inside the kept prefix"),
        (1, "the next sweep must reach the first eligible row"),
    ] {
        let deleted = prune_expired_delegations_paced_from_with_read_pool(
            &read,
            conn,
            now - Duration::days(30),
            now,
            Duration::seconds(60),
            100,
            1,
            unpaced(),
            &mut cursor,
            Some(&fence),
        )
        .await
        .unwrap();
        assert_eq!(deleted, expected, "{why}");
    }
    assert!(read.max_rows.load(std::sync::atomic::Ordering::Relaxed) <= 100);
    assert!(
        exists(conn, id(0)).await,
        "exactly 365 days old is still kept"
    );
    assert!(!exists(conn, id(LAST)).await);
    assert!(revocation_tombstone::Entity::find_by_id(id(LAST))
        .one(conn)
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn retention_prune_bounded_discovery_advances_after_a_kept_prefix() {
    assert_retention_prune_bounded_kept_prefix(&fresh_sqlite_db().await).await;
    if let Some(pg) = crate::test_support::PostgresTestSchema::new("retention_bounded_prefix").await
    {
        assert_retention_prune_bounded_kept_prefix(&pg.conn).await;
    }
}

async fn assert_retention_prune_bounded_fallback(conn: &DatabaseConnection) {
    use super::retention_prune::{
        prune_expired_delegations_paced_from_with_read_pool, PrunePacing,
    };
    let f = prune_fixture(conn, 0x3b).await;
    let expired = f.delegation(conn, b"expired-fallback", f.old).await;
    let mut cursor = Default::default();
    let read = DiscoveryProbe {
        conn,
        max_rows: Default::default(),
        fail_after: Some(std::time::Duration::from_millis(20)),
    };
    let deleted = prune_expired_delegations_paced_from_with_read_pool(
        &read,
        conn,
        f.cutoff,
        f.now,
        Duration::seconds(60),
        100,
        1,
        PrunePacing {
            budget: std::time::Duration::from_millis(1),
            ..unpaced()
        },
        &mut cursor,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        deleted, 0,
        "a read-pool failure must not buy another first page"
    );
    assert!(exists(conn, expired).await);
    assert_eq!(sweep_from(conn, &f, unpaced(), &mut cursor).await, 1);
}

#[tokio::test]
async fn retention_prune_bounded_discovery_does_not_retry_after_deadline() {
    assert_retention_prune_bounded_fallback(&fresh_sqlite_db().await).await;
    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("retention_bounded_fallback").await
    {
        assert_retention_prune_bounded_fallback(&pg.conn).await;
    }
}

/// An older copy of the retirement or of a revocation's timestamp cannot
/// release a family that is still retained on the authoritative primary.
async fn assert_retention_prune_bounded_release_rechecks_primary(
    primary: &DatabaseConnection,
    replica: &DatabaseConnection,
) {
    let (keys, fence) = owner_fence();
    let f = prune_fixture(primary, 0x3d).await;
    prune_fixture(replica, 0x3d).await;
    let endless = crate::hash::hash(b"primary-endless");
    let finite = crate::hash::hash(b"primary-retired-recipient");
    for (db, endless_age) in [(primary, 364), (replica, 366)] {
        insert_delegation_row(
            db,
            endless,
            &f.owner,
            &f.owner,
            None,
            "tinycloud.kv/get",
            &f.kv,
        )
        .await;
        insert_delegation_row(
            db,
            finite,
            &f.owner,
            &f.holder,
            Some(f.future),
            "tinycloud.kv/get",
            &f.kv,
        )
        .await;
        insert_revocation(
            db,
            b"rev-endless",
            &f.owner,
            endless,
            f.now - Duration::days(endless_age),
        )
        .await;
        insert_revocation(db, b"rev-finite", &f.owner, finite, f.old).await;
    }
    retire_owner(replica, &keys, &f.holder).await;

    let sweep = || async {
        prune_expired_delegations_with_cursor_and_read_pool(
            replica,
            primary,
            f.cutoff,
            f.now,
            Duration::seconds(60),
            100,
            1,
            &mut Default::default(),
            Some(&fence),
        )
        .await
        .unwrap()
    };
    assert_eq!(sweep().await, 0);
    assert!(exists(primary, endless).await);
    assert!(exists(primary, finite).await);
    assert_eq!(
        revocation_tombstone::Entity::find()
            .count(primary)
            .await
            .unwrap(),
        0
    );

    retire_owner(primary, &keys, &f.holder).await;
    assert_eq!(sweep().await, 1);
    assert!(exists(primary, endless).await);
    assert!(!exists(primary, finite).await);
    assert!(revocation_tombstone::Entity::find_by_id(finite)
        .one(primary)
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn retention_prune_bounded_discovery_rechecks_release_on_primary() {
    assert_retention_prune_bounded_release_rechecks_primary(
        &fresh_sqlite_db().await,
        &fresh_sqlite_db().await,
    )
    .await;
    if let (Some(primary), Some(replica)) = (
        crate::test_support::PostgresTestSchema::new("retention_release_primary").await,
        crate::test_support::PostgresTestSchema::new("retention_release_replica").await,
    ) {
        assert_retention_prune_bounded_release_rechecks_primary(&primary.conn, &replica.conn).await;
    }
}

/// The read pool only suggests rows. A row it still shows as expired is kept
/// when the primary has it live, a row it has not received yet waits for a
/// later sweep, and a failing read pool moves discovery to the primary.
#[tokio::test]
async fn retention_prune_with_a_separate_read_pool_decides_on_the_primary_sqlite() {
    let primary = fresh_sqlite_db().await;
    let replica = fresh_sqlite_db().await;
    let f = prune_fixture(&primary, 0xb1).await;
    let _ = prune_fixture(&replica, 0xb1).await;

    let expired = seed_expired_families(&primary, &f, b"read-pool", 3).await;
    seed_expired_families(&replica, &f, b"read-pool", 3).await;
    let live = f.delegation(&primary, b"read-pool-live", f.future).await;
    f.delegation(&replica, b"read-pool-live", f.old).await;
    let missing = f.delegation(&primary, b"read-pool-missing", f.old).await;

    let sweep = || {
        prune_expired_delegations_with_read_pool(
            &replica,
            &primary,
            f.cutoff,
            f.now,
            Duration::seconds(60),
            10,
            5,
        )
    };
    assert_eq!(sweep().await.unwrap(), 3);
    assert_eq!(remaining(&primary, &expired).await, 0);
    assert!(exists(&primary, live).await);
    assert!(exists(&primary, missing).await);
    // The read pool itself is never written to.
    assert_eq!(remaining(&replica, &expired).await, 3);

    replica
        .execute_unprepared("ALTER TABLE delegation RENAME TO delegation_unavailable")
        .await
        .unwrap();
    assert_eq!(sweep().await.unwrap(), 1);
    assert!(!exists(&primary, missing).await);
    assert!(exists(&primary, live).await);
}
