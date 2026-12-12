//! Bounded read-audit invocation and expired/revoked leaf delegation pruners.

use crate::hash::Hash;
use crate::models::{
    abilities, delegation, delegation_cid_alias, delegation_mode, invocation, owner_share_policy,
    policy_delegation, policy_edge, policy_v3_registration, policy_v3_root, policy_v3_session,
    revocation, space_purge_shared_residue,
};
use crate::relationships::{invoked_abilities, parent_delegations};
use sea_orm::{
    sea_query::{Condition, Expr},
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, DbErr, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, Statement, TransactionTrait,
};
use std::collections::{HashMap, HashSet};
use time::OffsetDateTime;
use tinycloud_auth::ipld_core::cid::Cid;

const DELETE_CHUNK_SIZE: usize = 200;

/// Bounded deletion of unreferenced `invocation` rows older than `older_than`
/// under [`crate::space_purge_records::operation`].
///
/// Deletes in FK order (`invoked_abilities` -> `parent_delegation WHERE child`
/// -> `invocation`) only rows with `issued_at < older_than` having no
/// references in `kv_write`, `kv_delete` (`invocation_id` or
/// `deleted_invocation_id`), `current_kv`, `event_order`, `kv_erasure`,
/// `kv_erasure_release`, or `space_purge_shared_residue`. Never modifies
/// `invocation_replay` (`spend_replays`).
pub async fn prune_expired_read_invocations<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    older_than: OffsetDateTime,
    batch_rows: u64,
    max_batches: u32,
) -> Result<u64, DbErr> {
    if batch_rows == 0 || max_batches == 0 {
        return Ok(0);
    }
    let mut deleted = 0u64;
    for _ in 0..max_batches {
        let tx = conn.begin().await?;
        crate::space_purge_records::operation(&tx).await?;
        let ids: Vec<Hash> = invocation::Entity::find()
            .select_only()
            .column(invocation::Column::Id)
            .filter(invocation::Column::IssuedAt.lt(older_than))
            .filter(Expr::cust(
                "NOT EXISTS (SELECT 1 FROM kv_write w WHERE w.invocation = invocation.id) \
                 AND NOT EXISTS (SELECT 1 FROM kv_delete d WHERE d.invocation_id = invocation.id) \
                 AND NOT EXISTS (SELECT 1 FROM kv_delete d2 WHERE d2.deleted_invocation_id = invocation.id) \
                 AND NOT EXISTS (SELECT 1 FROM current_kv ck WHERE ck.invocation = invocation.id) \
                 AND NOT EXISTS (SELECT 1 FROM event_order e WHERE e.event = invocation.id) \
                 AND NOT EXISTS (SELECT 1 FROM kv_erasure ke WHERE ke.delete_invocation = invocation.id) \
                 AND NOT EXISTS (SELECT 1 FROM kv_erasure_release kr WHERE kr.invocation = invocation.id) \
                 AND NOT EXISTS (SELECT 1 FROM space_purge_shared_residue r \
                                 WHERE r.record_kind = 'invocation' AND r.record_id = invocation.id)",
            ))
            .order_by_asc(invocation::Column::IssuedAt)
            .order_by_asc(invocation::Column::Id)
            .limit(batch_rows)
            .into_tuple::<Hash>()
            .all(&tx)
            .await?;

        if ids.is_empty() {
            tx.commit().await?;
            break;
        }
        let fetched = ids.len() as u64;
        let mut batch_deleted = 0u64;
        for chunk in ids.chunks(DELETE_CHUNK_SIZE) {
            invoked_abilities::Entity::delete_many()
                .filter(invoked_abilities::Column::Invocation.is_in(chunk.iter().copied()))
                .exec(&tx)
                .await?;
            parent_delegations::Entity::delete_many()
                .filter(parent_delegations::Column::Child.is_in(chunk.iter().copied()))
                .exec(&tx)
                .await?;
            batch_deleted += invocation::Entity::delete_many()
                .filter(invocation::Column::Id.is_in(chunk.iter().copied()))
                .exec(&tx)
                .await?
                .rows_affected;
        }
        tx.commit().await?;
        deleted += batch_deleted;
        if fetched < batch_rows {
            break;
        }
    }
    Ok(deleted)
}

#[derive(Clone, Debug)]
struct CandidateRow {
    id: Hash,
    delegatee: String,
    expiry: Option<OffsetDateTime>,
}

#[derive(Clone, Debug)]
struct ApprovedDelegation {
    id: Hash,
    effective_expiry: Option<OffsetDateTime>,
    canonical: Option<Hash>,
    revocations: Vec<Option<OffsetDateTime>>,
}

#[derive(Clone, Debug)]
struct StampRow {
    original_canonical: Hash,
    lease_cid: Hash,
    new_end: OffsetDateTime,
}

#[derive(Clone, Debug)]
struct LeaseRow {
    original_canonical: Hash,
    lease_cid: Hash,
    state: String,
    lease_expiry: OffsetDateTime,
}

fn insert_cid_hash(set: &mut HashSet<Hash>, value: &str) {
    if let Ok(cid) = value.parse::<Cid>() {
        set.insert(Hash::from(cid));
    }
}

async fn load_policy_referenced_hashes(tx: &DatabaseTransaction) -> Result<HashSet<Hash>, DbErr> {
    let mut set = HashSet::new();
    for (root_cid, policy_cid) in policy_v3_root::Entity::find()
        .select_only()
        .columns([
            policy_v3_root::Column::RootCid,
            policy_v3_root::Column::PolicyCid,
        ])
        .into_tuple::<(String, String)>()
        .all(tx)
        .await?
    {
        insert_cid_hash(&mut set, &root_cid);
        insert_cid_hash(&mut set, &policy_cid);
    }
    for (session_cid, policy_cid) in policy_v3_session::Entity::find()
        .select_only()
        .columns([
            policy_v3_session::Column::SessionCid,
            policy_v3_session::Column::PolicyCid,
        ])
        .into_tuple::<(String, String)>()
        .all(tx)
        .await?
    {
        insert_cid_hash(&mut set, &session_cid);
        insert_cid_hash(&mut set, &policy_cid);
    }
    for (policy_cid, policy_root_cid, enforcement_root_cid) in
        policy_v3_registration::Entity::find()
            .select_only()
            .columns([
                policy_v3_registration::Column::PolicyCid,
                policy_v3_registration::Column::PolicyRootCid,
                policy_v3_registration::Column::EnforcementRootCid,
            ])
            .into_tuple::<(String, String, String)>()
            .all(tx)
            .await?
    {
        insert_cid_hash(&mut set, &policy_cid);
        insert_cid_hash(&mut set, &policy_root_cid);
        insert_cid_hash(&mut set, &enforcement_root_cid);
    }
    for (policy_cid, reg_cid, owner_cid, enforcer_cid) in owner_share_policy::Entity::find()
        .select_only()
        .columns([
            owner_share_policy::Column::PolicyCid,
            owner_share_policy::Column::RegistrationCid,
            owner_share_policy::Column::OwnerDelegationCid,
            owner_share_policy::Column::EnforcementDelegationCid,
        ])
        .into_tuple::<(String, String, String, String)>()
        .all(tx)
        .await?
    {
        insert_cid_hash(&mut set, &policy_cid);
        insert_cid_hash(&mut set, &reg_cid);
        insert_cid_hash(&mut set, &owner_cid);
        insert_cid_hash(&mut set, &enforcer_cid);
    }
    for delegation_cid in policy_delegation::Entity::find()
        .select_only()
        .column(policy_delegation::Column::DelegationCid)
        .into_tuple::<String>()
        .all(tx)
        .await?
    {
        insert_cid_hash(&mut set, &delegation_cid);
    }
    for (child_cid, parent_cid) in policy_edge::Entity::find()
        .select_only()
        .columns([
            policy_edge::Column::ChildCid,
            policy_edge::Column::ParentCid,
        ])
        .into_tuple::<(String, String)>()
        .all(tx)
        .await?
    {
        insert_cid_hash(&mut set, &child_cid);
        insert_cid_hash(&mut set, &parent_cid);
    }
    Ok(set)
}

async fn load_alias_families(
    tx: &DatabaseTransaction,
    ids: &[Hash],
) -> Result<(HashMap<Hash, HashSet<Hash>>, HashMap<Hash, Hash>), DbErr> {
    let mut direct_rows = Vec::new();
    for chunk in ids.chunks(DELETE_CHUNK_SIZE) {
        direct_rows.extend(
            delegation_cid_alias::Entity::find()
                .filter(
                    Condition::any()
                        .add(delegation_cid_alias::Column::Id.is_in(chunk.iter().copied()))
                        .add(delegation_cid_alias::Column::Canonical.is_in(chunk.iter().copied())),
                )
                .all(tx)
                .await?,
        );
    }
    let canonicals: Vec<Hash> = direct_rows
        .iter()
        .map(|row| row.canonical)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let mut all_rows = direct_rows;
    for chunk in canonicals.chunks(DELETE_CHUNK_SIZE) {
        all_rows.extend(
            delegation_cid_alias::Entity::find()
                .filter(delegation_cid_alias::Column::Canonical.is_in(chunk.iter().copied()))
                .all(tx)
                .await?,
        );
    }
    let mut by_canonical: HashMap<Hash, HashSet<Hash>> = HashMap::new();
    let mut canonical_for_id: HashMap<Hash, Hash> = HashMap::new();
    for row in all_rows {
        canonical_for_id.insert(row.id, row.canonical);
        let group = by_canonical.entry(row.canonical).or_default();
        group.insert(row.canonical);
        group.insert(row.id);
    }

    let mut families = HashMap::with_capacity(ids.len());
    for &id in ids {
        let mut set = HashSet::from([id]);
        if let Some(&canon) = canonical_for_id.get(&id) {
            set.insert(canon);
            if let Some(group) = by_canonical.get(&canon) {
                set.extend(group.iter().copied());
            }
        }
        if let Some(group) = by_canonical.get(&id) {
            set.extend(group.iter().copied());
        }
        families.insert(id, set);
    }
    Ok((families, canonical_for_id))
}

async fn load_renewal_rows(
    tx: &DatabaseTransaction,
    keys: &[Hash],
) -> Result<(Vec<StampRow>, Vec<LeaseRow>), DbErr> {
    if keys.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let backend = tx.get_database_backend();
    let mut stamps = Vec::new();
    let mut leases = Vec::new();
    for chunk in keys.chunks(DELETE_CHUNK_SIZE) {
        let placeholders = (1..=chunk.len())
            .map(|i| format!("${i}"))
            .collect::<Vec<_>>()
            .join(",");
        let values: Vec<sea_orm::Value> = chunk
            .iter()
            .copied()
            .map(|h| Vec::<u8>::from(h).into())
            .collect();
        for row in tx
            .query_all(Statement::from_sql_and_values(
                backend,
                format!(
                    "SELECT original_canonical, lease_cid, new_end \
                     FROM renewal_stamp \
                     WHERE original_canonical IN ({placeholders}) OR lease_cid IN ({placeholders})"
                ),
                values.clone(),
            ))
            .await?
        {
            stamps.push(StampRow {
                original_canonical: row.try_get("", "original_canonical")?,
                lease_cid: row.try_get("", "lease_cid")?,
                new_end: row.try_get("", "new_end")?,
            });
        }
        for row in tx
            .query_all(Statement::from_sql_and_values(
                backend,
                format!(
                    "SELECT original_canonical, lease_cid, state, lease_expiry \
                     FROM renewal_lease \
                     WHERE original_canonical IN ({placeholders}) OR lease_cid IN ({placeholders})"
                ),
                values,
            ))
            .await?
        {
            leases.push(LeaseRow {
                original_canonical: row.try_get("", "original_canonical")?,
                lease_cid: row.try_get("", "lease_cid")?,
                state: row.try_get("", "state")?,
                lease_expiry: row.try_get("", "lease_expiry")?,
            });
        }
    }
    Ok((stamps, leases))
}

async fn delete_renewal_rows_for_keys(
    tx: &DatabaseTransaction,
    keys: &[Hash],
) -> Result<(), DbErr> {
    if keys.is_empty() {
        return Ok(());
    }
    let backend = tx.get_database_backend();
    for chunk in keys.chunks(DELETE_CHUNK_SIZE) {
        let placeholders = (1..=chunk.len())
            .map(|i| format!("${i}"))
            .collect::<Vec<_>>()
            .join(",");
        let values: Vec<sea_orm::Value> = chunk
            .iter()
            .copied()
            .map(|h| Vec::<u8>::from(h).into())
            .collect();
        for table in ["renewal_stamp", "renewal_lease"] {
            tx.execute(Statement::from_sql_and_values(
                backend,
                format!(
                    "DELETE FROM {table} \
                     WHERE lease_cid IN ({placeholders}) OR original_canonical IN ({placeholders})"
                ),
                values.clone(),
            ))
            .await?;
        }
    }
    Ok(())
}

async fn verify_candidates(
    tx: &DatabaseTransaction,
    candidates: &[CandidateRow],
    policy_refs: &HashSet<Hash>,
    expired_before: OffsetDateTime,
    approved: &mut Vec<ApprovedDelegation>,
    max_take: usize,
) -> Result<(), DbErr> {
    if candidates.is_empty() || approved.len() >= max_take {
        return Ok(());
    }
    let ids: Vec<Hash> = candidates.iter().map(|c| c.id).collect();
    let (families, canonical_for_id) = load_alias_families(tx, &ids).await?;
    let all_hashes: Vec<Hash> = families
        .values()
        .flat_map(|s| s.iter().copied())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    // Guard 1 across full alias family: reject any hash referenced as parent_delegation.parent.
    let mut parents_with_children = HashSet::new();
    for chunk in all_hashes.chunks(DELETE_CHUNK_SIZE) {
        parents_with_children.extend(
            parent_delegations::Entity::find()
                .select_only()
                .column(parent_delegations::Column::Parent)
                .filter(parent_delegations::Column::Parent.is_in(chunk.iter().copied()))
                .into_tuple::<Hash>()
                .all(tx)
                .await?,
        );
    }

    // Guard 4 across full alias family: reject shared purge residue.
    let mut residue_hashes = HashSet::new();
    for chunk in all_hashes.chunks(DELETE_CHUNK_SIZE) {
        residue_hashes.extend(
            space_purge_shared_residue::Entity::find()
                .select_only()
                .column(space_purge_shared_residue::Column::RecordId)
                .filter(
                    space_purge_shared_residue::Column::RecordKind
                        .is_in(["delegation", "revocation"]),
                )
                .filter(space_purge_shared_residue::Column::RecordId.is_in(chunk.iter().copied()))
                .into_tuple::<Hash>()
                .all(tx)
                .await?,
        );
    }

    // Guard 2: fetch revocations and renewal rows across all family hashes.
    let mut revocation_by_target: HashMap<Hash, Vec<Option<OffsetDateTime>>> = HashMap::new();
    for chunk in all_hashes.chunks(DELETE_CHUNK_SIZE) {
        for (revoked, revoked_at) in revocation::Entity::find()
            .select_only()
            .columns([revocation::Column::Revoked, revocation::Column::RevokedAt])
            .filter(revocation::Column::Revoked.is_in(chunk.iter().copied()))
            .into_tuple::<(Hash, Option<OffsetDateTime>)>()
            .all(tx)
            .await?
        {
            revocation_by_target
                .entry(revoked)
                .or_default()
                .push(revoked_at);
        }
    }
    let (stamps, leases) = load_renewal_rows(tx, &all_hashes).await?;

    // Guard 5: delegations granting `tinycloud.delegation/list` must wait while
    // `delegatee` still appears as `delegator` on any surviving delegation.
    let mut list_granters = HashSet::new();
    for chunk in ids.chunks(DELETE_CHUNK_SIZE) {
        list_granters.extend(
            abilities::Entity::find()
                .select_only()
                .column(abilities::Column::Delegation)
                .filter(abilities::Column::Delegation.is_in(chunk.iter().copied()))
                .filter(abilities::Column::Ability.eq("tinycloud.delegation/list"))
                .into_tuple::<Hash>()
                .all(tx)
                .await?,
        );
    }

    for candidate in candidates {
        if approved.len() >= max_take {
            break;
        }
        let family = families.get(&candidate.id).expect("family entry exists");
        if family.iter().any(|h| parents_with_children.contains(h)) {
            continue;
        }
        if family.iter().any(|h| policy_refs.contains(h)) {
            continue;
        }
        if family.iter().any(|h| residue_hashes.contains(h)) {
            continue;
        }

        let mut revocations = Vec::new();
        for hash in family {
            if let Some(times) = revocation_by_target.get(hash) {
                revocations.extend(times.iter().copied());
            }
        }
        let revoked_past_grace = revocations
            .iter()
            .any(|at| at.is_some_and(|at| at < expired_before));
        let expired_past_grace = candidate.expiry.is_some_and(|exp| exp < expired_before);
        let has_active_stamp = stamps.iter().any(|s| {
            (family.contains(&s.original_canonical) || family.contains(&s.lease_cid))
                && s.new_end >= expired_before
        });
        let has_active_lease = leases.iter().any(|l| {
            (family.contains(&l.original_canonical) || family.contains(&l.lease_cid))
                && l.state != "revoked"
                && l.lease_expiry >= expired_before
        });
        let eligible =
            revoked_past_grace || (expired_past_grace && !has_active_stamp && !has_active_lease);
        if !eligible {
            continue;
        }

        if list_granters.contains(&candidate.id) {
            let still_delegates = delegation::Entity::find()
                .select_only()
                .column(delegation::Column::Id)
                .filter(delegation::Column::Delegator.eq(&candidate.delegatee))
                .filter(delegation::Column::Id.ne(candidate.id))
                .limit(1)
                .into_tuple::<Hash>()
                .one(tx)
                .await?
                .is_some();
            if still_delegates {
                continue;
            }
        }

        let effective_expiry = candidate.expiry.map(|orig| {
            let max_stamp = stamps
                .iter()
                .filter(|s| family.contains(&s.original_canonical) || family.contains(&s.lease_cid))
                .map(|s| s.new_end)
                .max();
            let max_lease = leases
                .iter()
                .filter(|l| family.contains(&l.original_canonical) || family.contains(&l.lease_cid))
                .map(|l| l.lease_expiry)
                .max();
            [Some(orig), max_stamp, max_lease]
                .into_iter()
                .flatten()
                .max()
                .unwrap_or(orig)
        });

        approved.push(ApprovedDelegation {
            id: candidate.id,
            effective_expiry,
            canonical: canonical_for_id.get(&candidate.id).copied(),
            revocations,
        });
    }
    Ok(())
}

/// Bounded deletion of expired or revoked leaf `delegation` rows past grace
/// under [`crate::space_purge_records::operation`].
///
/// Enforces all 6 safety guards before deleting:
/// 1. Leaf-only across the entire `delegation_cid_alias` family (`NOT EXISTS`
///    `parent_delegation.parent` for `id` or aliases).
/// 2. Expired past `expired_before` with no `renewal_stamp.new_end >=
///    expired_before` and no non-revoked `renewal_lease.lease_expiry >=
///    expired_before` (matching `id` and aliases on `original_canonical` /
///    `lease_cid`); or revoked past grace (`revoked_at < expired_before`),
///    calling [`crate::space_purge_records::insert_tombstones`] before deleting
///    aliases or revocations whenever `expiry IS NULL OR expiry >= now -
///    max_expiry_skew`.
/// 3. Not referenced by `policy_v3_root`, `policy_v3_session`,
///    `policy_v3_registration`, `owner_share_policy`, `policy_delegation`, or
///    `policy_edge`.
/// 4. Not referenced by `space_purge_shared_residue`.
/// 5. If granting `tinycloud.delegation/list`, skipped while `delegatee` still
///    appears as `delegator` on any surviving `delegation`.
/// 6. Deletes in FK order: tombstones -> `renewal_stamp` -> `renewal_lease` ->
///    `ability` -> `parent_delegation WHERE child` -> `delegation_cid_alias` ->
///    `delegation_mode` -> `revocation` -> `delegation`.
pub async fn prune_expired_delegations<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    expired_before: OffsetDateTime,
    now: OffsetDateTime,
    max_expiry_skew: time::Duration,
    batch_rows: u64,
    max_batches: u32,
) -> Result<u64, DbErr> {
    if batch_rows == 0 || max_batches == 0 {
        return Ok(0);
    }
    let backend = conn.get_database_backend();
    let tombstone_floor = now - max_expiry_skew;
    let mut deleted = 0u64;

    for _ in 0..max_batches {
        let tx = conn.begin().await?;
        crate::space_purge_records::operation(&tx).await?;
        let policy_refs = load_policy_referenced_hashes(&tx).await?;
        let scan_limit = batch_rows.clamp(100, 1000);
        let mut after_id: Option<Hash> = None;
        let mut approved = Vec::new();

        loop {
            let mut query = delegation::Entity::find()
                .select_only()
                .columns([
                    delegation::Column::Id,
                    delegation::Column::Delegatee,
                    delegation::Column::Expiry,
                ])
                .filter(Expr::cust(
                    "NOT EXISTS (SELECT 1 FROM parent_delegation p WHERE p.parent = delegation.id) \
                     AND NOT EXISTS ( \
                         SELECT 1 FROM parent_delegation p \
                         JOIN delegation_cid_alias a1 ON a1.id = delegation.id \
                         WHERE p.parent = a1.canonical \
                            OR EXISTS ( \
                                SELECT 1 FROM delegation_cid_alias a2 \
                                WHERE a2.canonical = a1.canonical AND p.parent = a2.id \
                            ) \
                     ) \
                     AND NOT EXISTS ( \
                         SELECT 1 FROM parent_delegation p \
                         JOIN delegation_cid_alias a3 ON a3.canonical = delegation.id \
                         WHERE p.parent = a3.id \
                     ) \
                     AND NOT EXISTS ( \
                         SELECT 1 FROM space_purge_shared_residue r \
                         WHERE r.record_id = delegation.id \
                           AND r.record_kind IN ('delegation', 'revocation') \
                     ) \
                     AND NOT ( \
                         EXISTS ( \
                             SELECT 1 FROM ability ab \
                             WHERE ab.delegation = delegation.id \
                               AND ab.ability = 'tinycloud.delegation/list' \
                         ) \
                         AND EXISTS ( \
                             SELECT 1 FROM delegation d2 \
                             WHERE d2.delegator = delegation.delegatee \
                               AND d2.id <> delegation.id \
                         ) \
                     )",
                ));
            if backend == DbBackend::Postgres {
                query = query.filter(
                    Condition::any()
                        .add(delegation::Column::Expiry.lt(expired_before))
                        .add(Expr::exists(
                            sea_orm::sea_query::Query::select()
                                .expr(Expr::val(1))
                                .from(revocation::Entity)
                                .and_where(revocation::Column::RevokedAt.lt(expired_before))
                                .and_where(Expr::cust(
                                    "(revocation.revoked = delegation.id \
                                  OR EXISTS ( \
                                      SELECT 1 FROM delegation_cid_alias a1 \
                                      WHERE a1.id = delegation.id \
                                        AND (revocation.revoked = a1.canonical \
                                             OR EXISTS ( \
                                                 SELECT 1 FROM delegation_cid_alias a2 \
                                                 WHERE a2.canonical = a1.canonical \
                                                   AND revocation.revoked = a2.id \
                                             )) \
                                  ) \
                                  OR EXISTS ( \
                                      SELECT 1 FROM delegation_cid_alias a3 \
                                      WHERE a3.canonical = delegation.id \
                                        AND revocation.revoked = a3.id \
                                  ))",
                                ))
                                .to_owned(),
                        )),
                );
            }
            if let Some(cursor) = after_id {
                query = query.filter(delegation::Column::Id.gt(cursor));
            }
            let page: Vec<CandidateRow> = query
                .order_by_asc(delegation::Column::Id)
                .limit(scan_limit)
                .into_tuple::<(Hash, String, Option<OffsetDateTime>)>()
                .all(&tx)
                .await?
                .into_iter()
                .map(|(id, delegatee, expiry)| CandidateRow {
                    id,
                    delegatee,
                    expiry,
                })
                .collect();
            if page.is_empty() {
                break;
            }
            after_id = page.last().map(|row| row.id);
            let page_len = page.len() as u64;
            verify_candidates(
                &tx,
                &page,
                &policy_refs,
                expired_before,
                &mut approved,
                batch_rows as usize,
            )
            .await?;
            if approved.len() >= batch_rows as usize || page_len < scan_limit {
                break;
            }
        }

        if approved.is_empty() {
            tx.commit().await?;
            break;
        }

        let batch_ids: Vec<Hash> = approved.iter().map(|a| a.id).collect();
        let batch_id_set: HashSet<Hash> = batch_ids.iter().copied().collect();

        // Guard 2 tombstone step BEFORE removing aliases, renewal rows, or revocations.
        let mut tombstones = Vec::new();
        for item in &approved {
            if !item.revocations.is_empty()
                && item
                    .effective_expiry
                    .is_none_or(|exp| exp >= tombstone_floor)
            {
                let revoked_at = item.revocations.iter().copied().flatten().min();
                tombstones.push((item.id, revoked_at));
            }
        }
        crate::space_purge_records::insert_tombstones(&tx, tombstones).await?;

        // Collect renewal keys: always delete stored IDs, plus canonical hashes
        // that have no surviving alias twin or surviving stored canonical row.
        let candidate_canonicals: Vec<Hash> = approved
            .iter()
            .filter_map(|a| a.canonical)
            .filter(|c| !batch_id_set.contains(c))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut surviving_canonicals = HashSet::new();
        for chunk in candidate_canonicals.chunks(DELETE_CHUNK_SIZE) {
            surviving_canonicals.extend(
                delegation_cid_alias::Entity::find()
                    .select_only()
                    .column(delegation_cid_alias::Column::Canonical)
                    .filter(delegation_cid_alias::Column::Canonical.is_in(chunk.iter().copied()))
                    .filter(delegation_cid_alias::Column::Id.is_not_in(batch_ids.iter().copied()))
                    .into_tuple::<Hash>()
                    .all(&tx)
                    .await?,
            );
            surviving_canonicals.extend(
                delegation::Entity::find()
                    .select_only()
                    .column(delegation::Column::Id)
                    .filter(delegation::Column::Id.is_in(chunk.iter().copied()))
                    .into_tuple::<Hash>()
                    .all(&tx)
                    .await?,
            );
        }
        let mut renewal_keys = batch_ids.clone();
        for c in candidate_canonicals {
            if !surviving_canonicals.contains(&c) {
                renewal_keys.push(c);
            }
        }
        delete_renewal_rows_for_keys(&tx, &renewal_keys).await?;

        let mut batch_deleted = 0u64;
        for chunk in batch_ids.chunks(DELETE_CHUNK_SIZE) {
            abilities::Entity::delete_many()
                .filter(abilities::Column::Delegation.is_in(chunk.iter().copied()))
                .exec(&tx)
                .await?;
            parent_delegations::Entity::delete_many()
                .filter(parent_delegations::Column::Child.is_in(chunk.iter().copied()))
                .exec(&tx)
                .await?;
            delegation_cid_alias::Entity::delete_many()
                .filter(delegation_cid_alias::Column::Id.is_in(chunk.iter().copied()))
                .exec(&tx)
                .await?;
            delegation_mode::Entity::delete_many()
                .filter(delegation_mode::Column::DelegationId.is_in(chunk.iter().copied()))
                .exec(&tx)
                .await?;
            let rev_ids: Vec<Hash> = revocation::Entity::find()
                .select_only()
                .column(revocation::Column::Id)
                .filter(revocation::Column::Revoked.is_in(chunk.iter().copied()))
                .into_tuple::<Hash>()
                .all(&tx)
                .await?;
            if !rev_ids.is_empty() {
                for rev_chunk in rev_ids.chunks(DELETE_CHUNK_SIZE) {
                    parent_delegations::Entity::delete_many()
                        .filter(parent_delegations::Column::Child.is_in(rev_chunk.iter().copied()))
                        .exec(&tx)
                        .await?;
                }
                revocation::Entity::delete_many()
                    .filter(revocation::Column::Revoked.is_in(chunk.iter().copied()))
                    .exec(&tx)
                    .await?;
            }
            batch_deleted += delegation::Entity::delete_many()
                .filter(delegation::Column::Id.is_in(chunk.iter().copied()))
                .exec(&tx)
                .await?
                .rows_affected;
        }
        tx.commit().await?;
        deleted += batch_deleted;
        if batch_deleted == 0 {
            break;
        }
    }
    Ok(deleted)
}

#[cfg(test)]
pub(super) async fn load_renewal_rows_for_test<C: ConnectionTrait>(
    conn: &C,
    keys: &[Hash],
) -> (usize, usize) {
    let backend = conn.get_database_backend();
    let placeholders = (1..=keys.len())
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(",");
    let values: Vec<sea_orm::Value> = keys
        .iter()
        .copied()
        .map(|h| Vec::<u8>::from(h).into())
        .collect();
    let stamps = conn
        .query_all(Statement::from_sql_and_values(
            backend,
            format!(
                "SELECT 1 FROM renewal_stamp \
                 WHERE original_canonical IN ({placeholders}) OR lease_cid IN ({placeholders})"
            ),
            values.clone(),
        ))
        .await
        .unwrap()
        .len();
    let leases = conn
        .query_all(Statement::from_sql_and_values(
            backend,
            format!(
                "SELECT 1 FROM renewal_lease \
                 WHERE original_canonical IN ({placeholders}) OR lease_cid IN ({placeholders})"
            ),
            values,
        ))
        .await
        .unwrap()
        .len();
    (stamps, leases)
}
