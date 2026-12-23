//! The lock transaction of the expired-delegation prune on PostgreSQL.
//!
//! Every message sent while the exclusive purge lock is held costs all request
//! writers one more network round trip of waiting. So a transaction reads all
//! the guards need in one statement and deletes in another, whatever the
//! number of families. Both have a constant SQL text: a client that prepares
//! statements prepares each of them once per connection.

use super::*;
use sea_orm::{sea_query::ArrayType, Value};

/// Takes the purge lock and then caps the statements after it, in one round
/// trip. The lock is a statement of its own, so the next one reads what the
/// writers it waited for have committed. The cap does not apply to the wait,
/// which is bounded by `lock_timeout`.
fn lock_and_cap_sql() -> String {
    format!(
        "{}; {PRUNE_STATEMENT_TIMEOUT_SQL}",
        crate::space_purge_records::LOCK_SQL
    )
}

/// What a row of [`FACTS_SQL`] says, by its `kind`.
mod kind {
    pub(super) const ALIAS: i32 = 1;
    pub(super) const MEMBER: i32 = 2;
    pub(super) const PARENT: i32 = 3;
    pub(super) const REVOCATION: i32 = 4;
    pub(super) const STAMP: i32 = 5;
    pub(super) const LEASE: i32 = 6;
    pub(super) const RESIDUE: i32 = 7;
    pub(super) const HISTORY_HEAD: i32 = 8;
    pub(super) const POLICY: i32 = 9;
    pub(super) const LIST_GRANTER: i32 = 10;
    pub(super) const DELEGATED_BY_GRANTEE: i32 = 11;
}

/// Everything [`GuardFacts`] and [`group_hashes`] need, in one statement and
/// so in one snapshot. Each arm reads what the statement of the same guard in
/// [`load_guard_facts`] reads.
///
/// Parameters: `$1` family hashes, `$2` those and the ids of their
/// revocations, `$3` the CID strings of the family hashes.
///
/// The `ORDER BY` before a `LIMIT` is that of an index on the same columns. It
/// keeps the planner on an index probe for a parent or a delegator that has a
/// large share of the rows.
///
/// Kind 11 lists, for each member that grants `tinycloud.delegation/list`,
/// delegations its grantee made. It stops at one row more than there are
/// family hashes, which is enough to include one outside the family if there
/// is any.
const FACTS_SQL: &str = "\
    SELECT 1 AS kind, id AS a, canonical AS b, NULL::text AS s, NULL::timestamptz AS at \
    FROM delegation_cid_alias WHERE id = ANY($1::bytea[]) OR canonical = ANY($1::bytea[]) \
    UNION ALL \
    SELECT 2, id, NULL::bytea, delegatee::text, expiry \
    FROM delegation WHERE id = ANY($1::bytea[]) \
    UNION ALL \
    SELECT 3, h.hash, NULL::bytea, NULL::text, NULL::timestamptz \
    FROM unnest($1::bytea[]) AS h(hash) \
    CROSS JOIN LATERAL ( \
        SELECT 1 FROM parent_delegation p \
        WHERE p.parent = h.hash ORDER BY p.child LIMIT 1 \
    ) child \
    UNION ALL \
    SELECT 4, id, revoked, NULL::text, revoked_at \
    FROM revocation WHERE revoked = ANY($1::bytea[]) \
    UNION ALL \
    SELECT 5, original_canonical, lease_cid, NULL::text, new_end \
    FROM renewal_stamp \
    WHERE original_canonical = ANY($1::bytea[]) OR lease_cid = ANY($1::bytea[]) \
    UNION ALL \
    SELECT 6, original_canonical, lease_cid, state::text, lease_expiry \
    FROM renewal_lease \
    WHERE original_canonical = ANY($1::bytea[]) OR lease_cid = ANY($1::bytea[]) \
    UNION ALL \
    SELECT 7, record_id, NULL::bytea, NULL::text, NULL::timestamptz \
    FROM space_purge_shared_residue \
    WHERE record_kind IN ('delegation', 'revocation') AND record_id = ANY($2::bytea[]) \
    UNION ALL \
    (WITH candidates AS MATERIALIZED ( \
         SELECT e.event, e.space, e.seq \
         FROM event_order e \
         WHERE e.event = ANY($2::bytea[]) \
     ), \
     spaces AS ( \
         SELECT DISTINCT space FROM candidates \
     ), \
     space_heads AS ( \
         SELECT s.space, \
                (SELECT MAX(m.seq) FROM event_order m WHERE m.space = s.space) AS max_seq \
         FROM spaces s \
     ) \
     SELECT 8, c.event, NULL::bytea, NULL::text, NULL::timestamptz \
     FROM candidates c \
     JOIN space_heads h ON h.space = c.space \
     WHERE c.seq >= h.max_seq) \
    UNION ALL \
    SELECT 9, NULL::bytea, NULL::bytea, \
           unnest(ARRAY[root_cid, policy_cid]::text[]), NULL::timestamptz \
    FROM policy_v3_root \
    WHERE root_cid = ANY($3::text[]) OR policy_cid = ANY($3::text[]) \
    UNION ALL \
    SELECT 9, NULL::bytea, NULL::bytea, \
           unnest(ARRAY[session_cid, policy_cid]::text[]), NULL::timestamptz \
    FROM policy_v3_session \
    WHERE session_cid = ANY($3::text[]) OR policy_cid = ANY($3::text[]) \
    UNION ALL \
    SELECT 9, NULL::bytea, NULL::bytea, \
           unnest(ARRAY[policy_cid, policy_root_cid, enforcement_root_cid]::text[]), \
           NULL::timestamptz \
    FROM policy_v3_registration \
    WHERE policy_cid = ANY($3::text[]) OR policy_root_cid = ANY($3::text[]) \
       OR enforcement_root_cid = ANY($3::text[]) \
    UNION ALL \
    SELECT 9, NULL::bytea, NULL::bytea, \
           unnest(ARRAY[policy_cid, registration_cid, owner_delegation_cid, \
                        enforcement_delegation_cid]::text[]), \
           NULL::timestamptz \
    FROM owner_share_policy \
    WHERE policy_cid = ANY($3::text[]) OR registration_cid = ANY($3::text[]) \
       OR owner_delegation_cid = ANY($3::text[]) \
       OR enforcement_delegation_cid = ANY($3::text[]) \
    UNION ALL \
    SELECT 9, NULL::bytea, NULL::bytea, delegation_cid::text, NULL::timestamptz \
    FROM policy_delegation WHERE delegation_cid = ANY($3::text[]) \
    UNION ALL \
    SELECT 9, NULL::bytea, NULL::bytea, \
           unnest(ARRAY[child_cid, parent_cid]::text[]), NULL::timestamptz \
    FROM policy_edge \
    WHERE child_cid = ANY($3::text[]) OR parent_cid = ANY($3::text[]) \
    UNION ALL \
    SELECT 10, delegation, NULL::bytea, NULL::text, NULL::timestamptz \
    FROM ability \
    WHERE delegation = ANY($1::bytea[]) AND ability = 'tinycloud.delegation/list' \
    UNION ALL \
    SELECT 11, m.id, o.id, NULL::text, NULL::timestamptz \
    FROM delegation m \
    CROSS JOIN LATERAL ( \
        SELECT d.id FROM delegation d \
        WHERE d.delegator = m.delegatee \
        ORDER BY d.id LIMIT cardinality($1::bytea[]) + 1 \
    ) o \
    WHERE m.id = ANY($1::bytea[]) \
      AND EXISTS (SELECT 1 FROM ability g \
                  WHERE g.delegation = m.id AND g.ability = 'tinycloud.delegation/list')";

/// Deletes whole families and writes their tombstones, in one statement.
///
/// All parts read one snapshot, taken under the purge lock, and no row is
/// deleted by two of them. PostgreSQL checks the foreign keys between these
/// tables at the end of the statement, when every part has run. The affected
/// rows are those of the final `DELETE FROM delegation`.
///
/// Parameters: `$1` member ids, `$2` family hashes, `$3` ids of their
/// revocations, `$4`..`$8` tombstones as parallel arrays (each nullable time
/// is a flag and a value), `$9` the time they are recorded at.
///
/// The `event_order` part repeats the strict older-than check of
/// [`delete_history_entries`].
const DELETE_SQL: &str = "\
    WITH tombstones AS ( \
        INSERT INTO revocation_tombstone \
            (delegation_canonical, delegation_expiry, revoked_at, recorded_at) \
        SELECT t.hash, CASE WHEN t.expires THEN t.expiry END, \
               CASE WHEN t.dated THEN t.revoked_at END, $9::timestamptz \
        FROM unnest($4::bytea[], $5::boolean[], $6::timestamptz[], \
                    $7::boolean[], $8::timestamptz[]) \
             AS t(hash, expires, expiry, dated, revoked_at) \
        ON CONFLICT (delegation_canonical) DO NOTHING \
    ), \
    stamps AS ( \
        DELETE FROM renewal_stamp \
        WHERE lease_cid = ANY($2::bytea[]) OR original_canonical = ANY($2::bytea[]) \
    ), \
    leases AS ( \
        DELETE FROM renewal_lease \
        WHERE lease_cid = ANY($2::bytea[]) OR original_canonical = ANY($2::bytea[]) \
    ), \
    abilities AS ( \
        DELETE FROM ability WHERE delegation = ANY($1::bytea[]) \
    ), \
    parent_edges AS ( \
        DELETE FROM parent_delegation WHERE child = ANY($1::bytea[] || $3::bytea[]) \
    ), \
    modes AS ( \
        DELETE FROM delegation_mode WHERE delegation_id = ANY($1::bytea[]) \
    ), \
    candidates AS MATERIALIZED ( \
        SELECT e.space, e.epoch, e.epoch_seq, e.seq \
        FROM event_order e \
        WHERE e.event = ANY($2::bytea[] || $3::bytea[]) \
    ), \
    spaces AS ( \
        SELECT DISTINCT space FROM candidates \
    ), \
    space_heads AS ( \
        SELECT s.space, \
               (SELECT MAX(m.seq) FROM event_order m WHERE m.space = s.space) AS max_seq \
        FROM spaces s \
    ), \
    history AS ( \
        DELETE FROM event_order \
        USING candidates c \
        JOIN space_heads h ON h.space = c.space \
        WHERE event_order.space = c.space \
          AND event_order.epoch = c.epoch \
          AND event_order.epoch_seq = c.epoch_seq \
          AND c.seq < h.max_seq \
    ), \
    aliases AS ( \
        DELETE FROM delegation_cid_alias WHERE id = ANY($2::bytea[]) \
    ), \
    revocations AS ( \
        DELETE FROM revocation WHERE id = ANY($3::bytea[]) \
    ) \
    DELETE FROM delegation WHERE id = ANY($1::bytea[])";

fn array(ty: ArrayType, values: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(ty, Some(Box::new(values.into_iter().collect())))
}

fn hash_array<'a>(hashes: impl IntoIterator<Item = &'a Hash>) -> Value {
    array(
        ArrayType::Bytes,
        hashes.into_iter().map(|hash| Value::from(*hash)),
    )
}

/// The flags and values of nullable times, as two parallel arrays.
fn time_arrays(times: impl Iterator<Item = Option<OffsetDateTime>> + Clone) -> [Value; 2] {
    [
        array(
            ArrayType::Bool,
            times.clone().map(|time| time.is_some().into()),
        ),
        array(
            ArrayType::TimeDateTimeWithTimeZone,
            times.map(|time| time.unwrap_or(OffsetDateTime::UNIX_EPOCH).into()),
        ),
    ]
}

/// What [`FACTS_SQL`] is asked about: the hashes of the families and the ids
/// of their revocations, as far as they are known.
struct Known {
    hashes: BTreeSet<Hash>,
    revocations: BTreeSet<Hash>,
}

impl Known {
    fn new(families: &[ApprovedFamily]) -> Self {
        Self {
            hashes: families
                .iter()
                .flat_map(|item| item.family.hashes.iter().copied())
                .collect(),
            revocations: families
                .iter()
                .flat_map(|item| item.revocations.iter().copied())
                .collect(),
        }
    }

    fn statement(&self) -> Statement {
        Statement::from_sql_and_values(
            DbBackend::Postgres,
            FACTS_SQL,
            [
                hash_array(&self.hashes),
                hash_array(self.hashes.iter().chain(&self.revocations)),
                array(
                    ArrayType::String,
                    policy_cid_strings(&self.hashes)
                        .into_iter()
                        .map(Value::from),
                ),
            ],
        )
    }
}

/// The families of `seeds` that pass every guard: [`load_families`] and
/// [`evaluate_families`] in one round trip. It takes another one when a family
/// turned out to have a hash or a revocation that `known` did not have, and
/// `known` has them afterwards.
async fn load_approved_families<C: ConnectionTrait>(
    conn: &C,
    seeds: &[Hash],
    known: &mut Known,
    expired_before: OffsetDateTime,
) -> Result<Vec<ApprovedFamily>, DbErr> {
    loop {
        let mut aliases = Vec::new();
        let mut stored = HashMap::new();
        let mut facts = GuardFacts::default();
        let mut delegated_by_grantee: Vec<(Hash, Hash)> = Vec::new();
        for row in conn.query_all(known.statement()).await? {
            let kind: i32 = row.try_get_by_index(0)?;
            if kind == kind::POLICY {
                if let Some(value) = row.try_get_by_index::<Option<String>>(3)? {
                    insert_cid_hash(&mut facts.policy_refs, &value);
                }
                continue;
            }
            let a: Hash = row.try_get_by_index(1)?;
            match kind {
                kind::ALIAS => aliases.push((a, row.try_get_by_index(2)?)),
                kind::MEMBER => {
                    stored.insert(
                        a,
                        Member {
                            id: a,
                            delegatee: row.try_get_by_index(3)?,
                            expiry: row.try_get_by_index(4)?,
                        },
                    );
                }
                kind::PARENT => {
                    facts.parents_with_children.insert(a);
                }
                kind::REVOCATION => facts.revocations.push(RevocationRow {
                    id: a,
                    revoked: row.try_get_by_index(2)?,
                    revoked_at: row.try_get_by_index(4)?,
                }),
                kind::STAMP => facts.stamps.push(StampRow {
                    original_canonical: a,
                    lease_cid: row.try_get_by_index(2)?,
                    new_end: row.try_get_by_index(4)?,
                }),
                kind::LEASE => facts.leases.push(LeaseRow {
                    original_canonical: a,
                    lease_cid: row.try_get_by_index(2)?,
                    state: row.try_get_by_index(3)?,
                    lease_expiry: row.try_get_by_index(4)?,
                }),
                kind::RESIDUE => {
                    facts.residue.insert(a);
                }
                kind::HISTORY_HEAD => {
                    facts.history_heads.insert(a);
                }
                kind::LIST_GRANTER => {
                    facts.list_granters.insert(a);
                }
                kind::DELEGATED_BY_GRANTEE => {
                    delegated_by_grantee.push((a, row.try_get_by_index(2)?));
                }
                other => {
                    return Err(DbErr::Type(format!("unknown prune fact kind {other}")));
                }
            }
        }

        let families = with_members(group_hashes(seeds, &aliases), &stored);
        let before = known.hashes.len() + known.revocations.len();
        known
            .hashes
            .extend(families.iter().flat_map(|f| f.hashes.iter().copied()));
        known
            .revocations
            .extend(facts.revocations.iter().map(|r| r.id));
        if known.hashes.len() + known.revocations.len() > before {
            continue;
        }

        return Ok(families
            .into_iter()
            .filter_map(|family| facts.approve(family, expired_before))
            .filter(|item| {
                // Guard 5: wait while a list grantee still delegates outside
                // the family.
                !delegated_by_grantee
                    .iter()
                    .any(|(granter, other)| item.has_member(granter) && !item.has_member(other))
            })
            .collect());
    }
}

fn delete_statement(
    approved: &[ApprovedFamily],
    tombstone_floor: OffsetDateTime,
    recorded_at: OffsetDateTime,
) -> Statement {
    let members: Vec<Hash> = approved.iter().flat_map(|f| f.member_ids()).collect();
    // One tombstone for each hash of a family: its canonical hash and every
    // stored or recorded encoding, as `insert_tombstones_with_expiry` writes.
    let tombstones: Vec<(Hash, &ApprovedFamily)> = approved
        .iter()
        .filter(|item| item.needs_tombstone(tombstone_floor))
        .flat_map(|item| item.family.hashes.iter().map(move |hash| (*hash, item)))
        .collect();
    let [expires, expiry] = time_arrays(tombstones.iter().map(|(_, f)| f.effective_expiry));
    let [dated, revoked_at] = time_arrays(tombstones.iter().map(|(_, f)| f.first_revoked_at));
    Statement::from_sql_and_values(
        DbBackend::Postgres,
        DELETE_SQL,
        [
            hash_array(&members),
            hash_array(approved.iter().flat_map(|f| &f.family.hashes)),
            hash_array(approved.iter().flat_map(|f| &f.revocations)),
            hash_array(tombstones.iter().map(|(hash, _)| hash)),
            expires,
            expiry,
            dated,
            revoked_at,
            recorded_at.into(),
        ],
    )
}

/// The body of one lock transaction. Returns the `delegation` rows deleted.
///
/// The guards are checked twice. The first check runs without the lock: it
/// spares writers a hold that would delete nothing, and leaves the statement
/// prepared and the pages it reads in memory. The second one, under the lock,
/// decides.
pub(super) async fn prune_family_group_in(
    tx: &DatabaseTransaction,
    families: &[ApprovedFamily],
    expired_before: OffsetDateTime,
    tombstone_floor: OffsetDateTime,
) -> Result<u64, DbErr> {
    set_prune_lock_timeout(tx).await?;
    let seeds: Vec<Hash> = families.iter().flat_map(|f| f.member_ids()).collect();
    let mut known = Known::new(families);
    if load_approved_families(tx, &seeds, &mut known, expired_before)
        .await?
        .is_empty()
    {
        return Ok(0);
    }

    tx.execute_unprepared(&lock_and_cap_sql()).await?;
    // Not before the lock: its wait is bounded by `lock_timeout`.
    let tx = &BoundedHold {
        tx,
        until: tokio::time::Instant::now() + PRUNE_LOCK_HOLD_BUDGET,
    };
    let approved = load_approved_families(tx, &seeds, &mut known, expired_before).await?;
    if approved.is_empty() {
        return Ok(0);
    }
    Ok(tx
        .execute(delete_statement(
            &approved,
            tombstone_floor,
            OffsetDateTime::now_utc(),
        ))
        .await?
        .rows_affected())
}

/// The approved families of `seeds`, read with one statement and read table by
/// table.
#[cfg(test)]
pub(in crate::db) async fn approvals_both_ways<C: ConnectionTrait>(
    conn: &C,
    seeds: &[Hash],
    expired_before: OffsetDateTime,
) -> Result<[Vec<ApprovedFamily>; 2], DbErr> {
    let mut known = Known {
        hashes: seeds.iter().copied().collect(),
        revocations: BTreeSet::new(),
    };
    let at_once = load_approved_families(conn, seeds, &mut known, expired_before).await?;
    let families = load_families(conn, seeds).await?;
    let by_table = evaluate_families(conn, families, expired_before).await?;
    Ok([at_once, by_table].map(|mut approved| {
        for item in &mut approved {
            item.revocations.sort();
        }
        approved
    }))
}
