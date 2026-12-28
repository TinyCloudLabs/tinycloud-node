//! TC-269: transaction-scoped authorization graph snapshot for the
//! production invocation path.
//!
//! Instead of walking `parent_delegations` one node at a time, a single
//! transaction-scoped query returns tagged parent edges, delegation rows,
//! ability/caveat rows, and revocations for the entire proof closure. Rust
//! reconstructs the same snapshot and performs all chain checks in memory
//! against that consistent view.

use crate::encryption::ColumnEncryption;
use crate::hash::Hash;
use crate::models::{
    abilities, delegation, delegation_cid_alias, delegation_mode, revocation, revocation_tombstone,
    session_retire,
};
use crate::relationships::parent_delegations;
use sea_orm::{
    entity::prelude::*,
    sea_query::{
        Alias, CommonTableExpression, Expr, JoinType, Query, SelectStatement, SimpleExpr,
        UnionType, WithClause, WithQuery,
    },
    ConnectionTrait,
};
use std::collections::{HashMap, HashSet};

pub(crate) use crate::models::revocation::ChainTraversalError;
use crate::models::revocation::MAX_CHAIN_TRAVERSAL_NODES;

/// Batched ancestor-closure load over `parent_delegations`. A recursive CTE
/// fetches all reachable edges in one query rather than walking one node at a
/// time. The in-memory pass enforces the same fail-closed node budget as the
/// per-node traversal used by the delegate/revoke paths. Production locks use
/// `load_chain_lock_ids`; tests keep this as the sequential edge oracle.
#[cfg(test)]
pub(crate) async fn load_closure_edges<C: ConnectionTrait>(
    db: &C,
    roots: &[Hash],
) -> Result<(Vec<Hash>, HashMap<Hash, Vec<Hash>>), ChainTraversalError> {
    let loaded = load_closure(db, roots, false, false).await?;
    Ok((loaded.nodes, loaded.edges))
}

/// Resolve the bounded closure to canonical lock identities. Signed graph
/// IDs stay untouched; indexed alias joins share the closure's one round trip.
pub(crate) async fn load_chain_lock_ids<C: ConnectionTrait>(
    db: &C,
    roots: &[Hash],
) -> Result<Vec<Hash>, ChainTraversalError> {
    load_closure(db, roots, true, false)
        .await
        .map(|loaded| loaded.nodes)
}

/// Result of a single-query closure load that also joins `delegation_mode`.
pub(crate) struct ClosureWithModes {
    /// Canonical lock IDs (when `canonical_locks = true`) or raw node IDs.
    pub(crate) nodes: Vec<Hash>,
    /// Parent edges (`child -> [parents]`) in the bounded closure.
    pub(crate) edges: HashMap<Hash, Vec<Hash>>,
    /// Side-table modes observed for nodes in the closure; any stored node
    /// absent from this map is unmarked and must be derived fail-closed from
    /// its signed serialization.
    pub(crate) modes: HashMap<Hash, delegation_mode::StoredDelegationMode>,
}

/// Single-query closure load that resolves canonical lock IDs AND joins
/// `delegation_mode` (TC-3810), costing zero extra round trips over
/// [`load_chain_lock_ids`]. Pure read-only SQL (no string literals).
pub(crate) async fn load_chain_lock_ids_and_modes<C: ConnectionTrait>(
    db: &C,
    roots: &[Hash],
) -> Result<ClosureWithModes, ChainTraversalError> {
    load_closure(db, roots, true, true).await
}

/// Single-query closure load with `delegation_mode` (without lock alias
/// remapping), for pre-lock registration and `/delegation/status` checks.
pub(crate) async fn load_closure_with_modes<C: ConnectionTrait>(
    db: &C,
    roots: &[Hash],
) -> Result<ClosureWithModes, ChainTraversalError> {
    load_closure(db, roots, false, true).await
}

async fn load_closure<C: ConnectionTrait>(
    db: &C,
    roots: &[Hash],
    canonical_locks: bool,
    include_modes: bool,
) -> Result<ClosureWithModes, ChainTraversalError> {
    let mut nodes = roots.to_vec();
    nodes.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
    nodes.dedup();
    if nodes.len() > MAX_CHAIN_TRAVERSAL_NODES {
        return Err(ChainTraversalError::LimitExceeded);
    }
    if nodes.is_empty() {
        return Ok(ClosureWithModes {
            nodes,
            edges: HashMap::new(),
            modes: HashMap::new(),
        });
    }

    let closure = Alias::new("authorization_edges");
    let child = Alias::new("child");
    let parent = Alias::new("parent");
    let base = Query::select()
        .columns([
            parent_delegations::Column::Child,
            parent_delegations::Column::Parent,
        ])
        .from(parent_delegations::Entity)
        .and_where(Expr::col(parent_delegations::Column::Child).is_in(nodes.iter().copied()))
        .to_owned();
    let recursive = Query::select()
        .columns([
            (
                parent_delegations::Entity,
                parent_delegations::Column::Child,
            ),
            (
                parent_delegations::Entity,
                parent_delegations::Column::Parent,
            ),
        ])
        .from(parent_delegations::Entity)
        .join(
            JoinType::InnerJoin,
            closure.clone(),
            Expr::col((
                parent_delegations::Entity,
                parent_delegations::Column::Child,
            ))
            .equals((closure.clone(), parent.clone())),
        )
        .to_owned();
    let mut closure_query = base;
    let seed_rows = canonical_locks || include_modes;
    if canonical_locks {
        // Parentless roots with aliases need a row to resolve their lock IDs.
        let seed = Query::select()
            .expr_as(Expr::col(delegation_cid_alias::Column::Id), child.clone())
            .expr_as(Expr::val(Option::<Hash>::None), parent.clone())
            .from(delegation_cid_alias::Entity)
            .and_where(Expr::col(delegation_cid_alias::Column::Id).is_in(nodes.iter().copied()))
            .to_owned();
        closure_query.union(UnionType::Distinct, seed);
    }
    if include_modes {
        // Parentless roots have no `parent_delegation` row; seed them from
        // `delegation_mode` so one query fetches both edges and root modes.
        let seed = Query::select()
            .expr_as(
                Expr::col(delegation_mode::Column::DelegationId),
                child.clone(),
            )
            .expr_as(Expr::val(Option::<Hash>::None), parent.clone())
            .from(delegation_mode::Entity)
            .and_where(
                Expr::col(delegation_mode::Column::DelegationId).is_in(nodes.iter().copied()),
            )
            .to_owned();
        closure_query.union(UnionType::Distinct, seed);
    }
    closure_query.union(UnionType::Distinct, recursive);
    let cte = CommonTableExpression::new()
        .table_name(closure.clone())
        .columns([child.clone(), parent.clone()])
        .query(closure_query)
        .to_owned();
    let edge_cap = MAX_CHAIN_TRAVERSAL_NODES * MAX_CHAIN_TRAVERSAL_NODES;
    let mut query = Query::select();
    query
        .columns([
            (closure.clone(), child.clone()),
            (closure.clone(), parent.clone()),
        ])
        .from(closure.clone())
        .limit((edge_cap + if seed_rows { nodes.len() } else { 0 } + 1) as u64);
    if canonical_locks {
        for (column, alias, output) in [
            (
                child.clone(),
                Alias::new("child_alias"),
                Alias::new("child_lock"),
            ),
            (
                parent.clone(),
                Alias::new("parent_alias"),
                Alias::new("parent_lock"),
            ),
        ] {
            query
                .expr_as(
                    Expr::col((alias.clone(), delegation_cid_alias::Column::Canonical)),
                    output,
                )
                .join_as(
                    JoinType::LeftJoin,
                    delegation_cid_alias::Entity,
                    alias.clone(),
                    Expr::col((alias, delegation_cid_alias::Column::Id))
                        .equals((closure.clone(), column)),
                );
        }
    }
    if include_modes {
        for (column, alias, output) in [
            (
                child.clone(),
                Alias::new("child_mode_row"),
                Alias::new("child_mode"),
            ),
            (
                parent.clone(),
                Alias::new("parent_mode_row"),
                Alias::new("parent_mode"),
            ),
        ] {
            query
                .expr_as(
                    Expr::col((alias.clone(), delegation_mode::Column::Mode)),
                    output,
                )
                .join_as(
                    JoinType::LeftJoin,
                    delegation_mode::Entity,
                    alias.clone(),
                    Expr::col((alias, delegation_mode::Column::DelegationId))
                        .equals((closure.clone(), column)),
                );
        }
    }
    let query = query.with(WithClause::new().recursive(true).cte(cte).to_owned());
    let rows = db
        .query_all(db.get_database_backend().build(&query))
        .await?;
    if rows.len() > edge_cap + if seed_rows { nodes.len() } else { 0 } {
        return Err(ChainTraversalError::LimitExceeded);
    }

    let mut edges: HashMap<Hash, Vec<Hash>> = HashMap::new();
    let mut lock_aliases = HashMap::new();
    let mut modes = HashMap::new();
    for row in rows {
        let edge_child: Hash = row.try_get("", "child")?;
        let edge_parent: Option<Hash> = row.try_get("", "parent")?;
        if canonical_locks {
            if let Some(canonical) = row.try_get::<Option<Hash>>("", "child_lock")? {
                if canonical != edge_child {
                    lock_aliases.insert(edge_child, canonical);
                }
            }
            if let (Some(parent), Some(canonical)) =
                (edge_parent, row.try_get::<Option<Hash>>("", "parent_lock")?)
            {
                if canonical != parent {
                    lock_aliases.insert(parent, canonical);
                }
            }
        }
        if include_modes {
            if let Some(mode_str) = row.try_get::<Option<String>>("", "child_mode")? {
                modes.insert(
                    edge_child,
                    delegation_mode::StoredDelegationMode::from_db_str(&mode_str),
                );
            }
            if let (Some(parent), Some(mode_str)) = (
                edge_parent,
                row.try_get::<Option<String>>("", "parent_mode")?,
            ) {
                modes.insert(
                    parent,
                    delegation_mode::StoredDelegationMode::from_db_str(&mode_str),
                );
            }
        }
        let Some(edge_parent) = edge_parent else {
            continue;
        };
        let parents = edges.entry(edge_child).or_default();
        if !parents.contains(&edge_parent) {
            parents.push(edge_parent);
        }
    }
    for parents in edges.values_mut() {
        parents.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
    }

    let mut visited = nodes.iter().copied().collect::<HashSet<_>>();
    let mut frontier = nodes.clone();
    while let Some(current) = frontier.pop() {
        for parent in edges.get(&current).map(Vec::as_slice).unwrap_or(&[]) {
            if visited.insert(*parent) {
                if visited.len() > MAX_CHAIN_TRAVERSAL_NODES {
                    return Err(ChainTraversalError::LimitExceeded);
                }
                nodes.push(*parent);
                frontier.push(*parent);
            }
        }
    }
    for id in &mut nodes {
        if let Some(canonical) = lock_aliases.get(id) {
            *id = *canonical;
        }
    }

    Ok(ClosureWithModes {
        nodes,
        edges,
        modes,
    })
}

/// Each branch projects the same columns, with a distinct slot for each
/// underlying SQL type. In particular, JSON and text never share a UNION
/// slot, and the legacy model decoders still parse every field in Rust.
fn snapshot_branch<const N: usize>(kind: i32, fields: [SimpleExpr; N]) -> SelectStatement {
    let mut query = Query::select();
    query.expr_as(Expr::val(kind), Alias::new("kind"));
    let names = [
        "node",
        "parent",
        "delegator",
        "delegatee",
        "expiry",
        "issued_at",
        "not_before",
        "facts",
        "serialization",
        "serialization_format",
        "resource",
        "ability",
        "caveats",
        "renewal_original",
        "lease_cid",
        "lease_state",
        "lease_generation",
        "renewer_did",
        "renewer_epoch",
        "lease_expiry",
        "lease_original_expiry",
        "lease_period",
        "audience_key",
        "stamp_cid",
        "previous_stamp_cid",
        "stamp_epoch",
        "stamp_end",
        "signed_bytes",
        "signature",
        "lease_revoked",
        "stamp_generation",
    ];
    for (name, expr) in names.iter().zip(fields) {
        query.expr_as(expr, Alias::new(*name));
    }
    if N == 13 {
        let null = || Expr::cust("NULL");
        let extra: [SimpleExpr; 18] = if kind == 4 {
            [
                Expr::col((
                    Alias::new("renewal_lease"),
                    Alias::new("original_canonical"),
                ))
                .into(),
                Expr::col((Alias::new("renewal_lease"), Alias::new("lease_cid"))).into(),
                Expr::col((Alias::new("renewal_lease"), Alias::new("state"))).into(),
                Expr::col((Alias::new("renewal_lease"), Alias::new("generation"))).into(),
                Expr::col((Alias::new("renewal_lease"), Alias::new("renewer_did"))).into(),
                Expr::col((Alias::new("renewal_lease"), Alias::new("renewer_epoch"))).into(),
                Expr::col((Alias::new("renewal_lease"), Alias::new("lease_expiry"))).into(),
                Expr::col((Alias::new("renewal_lease"), Alias::new("original_expiry"))).into(),
                Expr::col((Alias::new("renewal_lease"), Alias::new("period_seconds"))).into(),
                Expr::col((
                    Alias::new("renewal_lease"),
                    Alias::new("audience_public_key"),
                ))
                .into(),
                Expr::col((Alias::new("renewal_stamp"), Alias::new("cid"))).into(),
                Expr::col((
                    Alias::new("renewal_stamp"),
                    Alias::new("previous_stamp_cid"),
                ))
                .into(),
                Expr::col((Alias::new("renewal_stamp"), Alias::new("renewer_epoch"))).into(),
                Expr::col((Alias::new("renewal_stamp"), Alias::new("new_end"))).into(),
                Expr::col((Alias::new("renewal_stamp"), Alias::new("signed_bytes"))).into(),
                Expr::col((Alias::new("renewal_stamp"), Alias::new("signature"))).into(),
                Expr::cust("FALSE"),
                Expr::col((Alias::new("renewal_stamp"), Alias::new("generation"))).into(),
            ]
        } else {
            std::array::from_fn(|_| null())
        };
        for (name, expr) in names.iter().skip(13).zip(extra) {
            query.expr_as(expr, Alias::new(*name));
        }
    }
    // TC-3443: every branch ends with the delegation's first-seen time; only
    // the anchor and delegation rows carry one.
    let first_seen_at: SimpleExpr = if matches!(kind, 1 | 4 | 11) {
        Expr::col((delegation::Entity, delegation::Column::FirstSeenAt)).into()
    } else {
        Expr::cust("NULL")
    };
    query.expr_as(first_seen_at, Alias::new("first_seen_at"));
    // TC-3810: side-table delegation mode rides the same single-round-trip
    // snapshot (`LEFT JOIN delegation_mode` on branch 1; type-anchored on 4).
    let delegation_mode_col: SimpleExpr = if matches!(kind, 1 | 4) {
        Expr::col((delegation_mode::Entity, delegation_mode::Column::Mode)).into()
    } else {
        Expr::cust("NULL")
    };
    query.expr_as(delegation_mode_col, Alias::new("delegation_mode"));
    query
}

#[cfg(test)]
fn snapshot_query(roots: &[Hash]) -> WithQuery {
    snapshot_query_with_options(roots, &[], true, None)
}

fn snapshot_query_with_options(
    roots: &[Hash],
    required_spaces: &[tinycloud_auth::resource::SpaceId],
    include_renewals: bool,
    replay: Option<Hash>,
) -> WithQuery {
    let roots_name = Alias::new("proof_roots");
    let edges_name = Alias::new("authorization_edges");
    let bounded_name = Alias::new("bounded_edges");
    let nodes_name = Alias::new("graph_nodes");
    let lookup_name = Alias::new("lookup_nodes");
    let id = Alias::new("id");
    let child = Alias::new("child");
    let parent = Alias::new("parent");

    let mut root_query = Query::select();
    root_query.expr_as(Expr::val(roots[0]), id.clone());
    for root in roots.iter().skip(1) {
        root_query.union(
            UnionType::Distinct,
            Query::select().expr(Expr::val(*root)).to_owned(),
        );
    }
    let roots_cte = CommonTableExpression::new()
        .table_name(roots_name.clone())
        .column(id.clone())
        .query(root_query)
        .to_owned();

    let base = Query::select()
        .columns([
            parent_delegations::Column::Child,
            parent_delegations::Column::Parent,
        ])
        .from(parent_delegations::Entity)
        .and_where(
            Expr::col(parent_delegations::Column::Child).in_subquery(
                Query::select()
                    .column((roots_name.clone(), id.clone()))
                    .from(roots_name.clone())
                    .to_owned(),
            ),
        )
        .to_owned();
    let recursive = Query::select()
        .columns([
            (
                parent_delegations::Entity,
                parent_delegations::Column::Child,
            ),
            (
                parent_delegations::Entity,
                parent_delegations::Column::Parent,
            ),
        ])
        .from(parent_delegations::Entity)
        .join(
            JoinType::InnerJoin,
            edges_name.clone(),
            Expr::col((
                parent_delegations::Entity,
                parent_delegations::Column::Child,
            ))
            .equals((edges_name.clone(), parent.clone())),
        )
        .to_owned();
    let mut closure_query = base;
    closure_query.union(UnionType::Distinct, recursive);
    let edges_cte = CommonTableExpression::new()
        .table_name(edges_name.clone())
        .query(closure_query)
        .to_owned();

    let edge_cap = MAX_CHAIN_TRAVERSAL_NODES * MAX_CHAIN_TRAVERSAL_NODES;
    let bounded_cte = CommonTableExpression::new()
        .table_name(bounded_name.clone())
        .query(
            Query::select()
                .columns([
                    (edges_name.clone(), child.clone()),
                    (edges_name.clone(), parent.clone()),
                ])
                .from(edges_name)
                .limit((edge_cap + 1) as u64)
                .to_owned(),
        )
        .to_owned();
    let mut node_query = Query::select()
        .column((roots_name.clone(), id.clone()))
        .from(roots_name)
        .to_owned();
    node_query.union(
        UnionType::Distinct,
        Query::select()
            .column((bounded_name.clone(), child.clone()))
            .from(bounded_name.clone())
            .to_owned(),
    );
    node_query.union(
        UnionType::Distinct,
        Query::select()
            .column((bounded_name.clone(), parent.clone()))
            .from(bounded_name.clone())
            .to_owned(),
    );
    let nodes_cte = CommonTableExpression::new()
        .table_name(nodes_name.clone())
        .query(node_query)
        .to_owned();
    // The authorization limit is 64 nodes. Keep one sentinel in the planner-
    // visible metadata input; within_budget still counts every node from the
    // edge-bounded graph_nodes result, so truncation cannot authorize a chain.
    let lookup_cte = CommonTableExpression::new()
        .table_name(lookup_name.clone())
        .query(
            Query::select()
                .column((nodes_name.clone(), id.clone()))
                .from(nodes_name.clone())
                .limit((MAX_CHAIN_TRAVERSAL_NODES + 1) as u64)
                .to_owned(),
        )
        .to_owned();
    let null = || Expr::cust("NULL");
    let field = |table: Alias, column: Alias| Expr::col((table, column)).into();
    let node = |table: Alias| Expr::col((table, id.clone())).into();
    let within_budget = || {
        Expr::cust(format!(
            "(SELECT COUNT(*) FROM graph_nodes) <= {} AND (SELECT COUNT(*) FROM bounded_edges) <= {}",
            MAX_CHAIN_TRAVERSAL_NODES, edge_cap
        ))
    };
    // A zero-row type anchor precedes UNION ALL. PostgreSQL resolves an
    // untyped NULL in the first branch to text before seeing later branches;
    // selecting real columns here preserves timestamp/JSON/binary SQL types
    // without backend-specific casts or an extra database round trip.
    let mut query = snapshot_branch(
        4,
        [
            Expr::col((delegation::Entity, delegation::Column::Id)).into(),
            Expr::col((
                parent_delegations::Entity,
                parent_delegations::Column::Parent,
            ))
            .into(),
            Expr::col((delegation::Entity, delegation::Column::Delegator)).into(),
            Expr::col((delegation::Entity, delegation::Column::Delegatee)).into(),
            Expr::col((delegation::Entity, delegation::Column::Expiry)).into(),
            Expr::col((delegation::Entity, delegation::Column::IssuedAt)).into(),
            Expr::col((delegation::Entity, delegation::Column::NotBefore)).into(),
            Expr::col((delegation::Entity, delegation::Column::Facts)).into(),
            Expr::col((delegation::Entity, delegation::Column::Serialization)).into(),
            Expr::col((delegation::Entity, delegation::Column::SerializationFormat)).into(),
            Expr::col((abilities::Entity, abilities::Column::Resource)).into(),
            Expr::col((abilities::Entity, abilities::Column::Ability)).into(),
            Expr::col((abilities::Entity, abilities::Column::Caveats)).into(),
        ],
    );
    query
        .from(delegation::Entity)
        .from(delegation_mode::Entity)
        .from(parent_delegations::Entity)
        .from(abilities::Entity)
        .from(Alias::new("renewal_lease"))
        .from(Alias::new("renewal_stamp"))
        // Keep this constant visible to generic plans so the type anchor's
        // cross joins are eliminated even without parameter values.
        .and_where(Expr::cust("1 = 0"));
    let mut edge_rows = snapshot_branch(
        0,
        [
            field(bounded_name.clone(), child),
            field(bounded_name.clone(), parent),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
        ],
    );
    edge_rows.from(bounded_name.clone());
    query.union(UnionType::All, edge_rows);
    let mut delegations = snapshot_branch(
        1,
        [
            node(lookup_name.clone()),
            null(),
            Expr::col((delegation::Entity, delegation::Column::Delegator)).into(),
            Expr::col((delegation::Entity, delegation::Column::Delegatee)).into(),
            Expr::col((delegation::Entity, delegation::Column::Expiry)).into(),
            Expr::col((delegation::Entity, delegation::Column::IssuedAt)).into(),
            Expr::col((delegation::Entity, delegation::Column::NotBefore)).into(),
            Expr::col((delegation::Entity, delegation::Column::Facts)).into(),
            Expr::col((delegation::Entity, delegation::Column::Serialization)).into(),
            Expr::col((delegation::Entity, delegation::Column::SerializationFormat)).into(),
            null(),
            null(),
            null(),
        ],
    );
    delegations
        .from(delegation::Entity)
        .join(
            JoinType::InnerJoin,
            lookup_name.clone(),
            Expr::col((delegation::Entity, delegation::Column::Id))
                .equals((lookup_name.clone(), id.clone())),
        )
        .join(
            JoinType::LeftJoin,
            delegation_mode::Entity,
            Expr::col((
                delegation_mode::Entity,
                delegation_mode::Column::DelegationId,
            ))
            .equals((delegation::Entity, delegation::Column::Id)),
        )
        .and_where(within_budget());
    query.union(UnionType::All, delegations);
    let mut abilities_query = snapshot_branch(
        2,
        [
            node(lookup_name.clone()),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            Expr::col((abilities::Entity, abilities::Column::Resource)).into(),
            Expr::col((abilities::Entity, abilities::Column::Ability)).into(),
            Expr::col((abilities::Entity, abilities::Column::Caveats)).into(),
        ],
    );
    abilities_query
        .from(abilities::Entity)
        .join(
            JoinType::InnerJoin,
            lookup_name.clone(),
            Expr::col((abilities::Entity, abilities::Column::Delegation))
                .equals((lookup_name.clone(), id.clone())),
        )
        .and_where(within_budget());
    query.union(UnionType::All, abilities_query);
    let revocation_fields = || {
        let mut fields: [SimpleExpr; 13] = std::array::from_fn(|_| null());
        fields[0] = node(lookup_name.clone());
        fields
    };
    let mut revocations = snapshot_branch(3, revocation_fields());
    revocations
        .from(revocation::Entity)
        .join(
            JoinType::InnerJoin,
            lookup_name.clone(),
            Expr::col((revocation::Entity, revocation::Column::Revoked))
                .equals((lookup_name.clone(), id.clone())),
        )
        .and_where(within_budget());
    query.union(UnionType::All, revocations);
    // TC-1071: revoking any stored encoding revokes every encoding with the
    // same canonical identity. This mirrors `revocation::effective_rows`'
    // alias branch inside the same statement; signed targets stay unchanged.
    let source = Alias::new("revocation_source_alias");
    let target = Alias::new("revocation_target_alias");
    let mut aliased_revocations = snapshot_branch(3, revocation_fields());
    aliased_revocations
        .from(lookup_name.clone())
        .join_as(
            JoinType::InnerJoin,
            delegation_cid_alias::Entity,
            source.clone(),
            Expr::col((source.clone(), delegation_cid_alias::Column::Id))
                .equals((lookup_name.clone(), id.clone())),
        )
        .join_as(
            JoinType::InnerJoin,
            delegation_cid_alias::Entity,
            target.clone(),
            Expr::col((source, delegation_cid_alias::Column::Canonical))
                .equals((target.clone(), delegation_cid_alias::Column::Canonical)),
        )
        .join(
            JoinType::InnerJoin,
            revocation::Entity,
            Expr::col((target, delegation_cid_alias::Column::Id))
                .equals((revocation::Entity, revocation::Column::Revoked)),
        )
        .and_where(within_budget());
    query.union(UnionType::All, aliased_revocations);
    if include_renewals {
        let mut renewal_rows = renewal_rows_query();
        renewal_rows
            .join(
                JoinType::InnerJoin,
                lookup_name.clone(),
                Expr::col((
                    Alias::new("renewal_original_alias"),
                    delegation_cid_alias::Column::Id,
                ))
                .equals((lookup_name.clone(), id.clone())),
            )
            .and_where(within_budget());
        query.union(UnionType::All, renewal_rows);
    }
    // TC-3443: the retire row, if any, of every delegator and delegatee in
    // the closure. `delegator` carries the retired DID, `expiry` the retire
    // time and `issued_at` the row's expiry; Rust ignores expired rows. It
    // rides the snapshot's one round trip over the `session_retire` key.
    let mut retired_rows = snapshot_branch(
        6,
        [
            node(lookup_name.clone()),
            null(),
            Expr::col((session_retire::Entity, session_retire::Column::Did)).into(),
            null(),
            Expr::col((session_retire::Entity, session_retire::Column::RetiredAt)).into(),
            Expr::col((session_retire::Entity, session_retire::Column::ExpiresAt)).into(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
        ],
    );
    retired_rows
        .from(lookup_name.clone())
        .join(
            JoinType::InnerJoin,
            delegation::Entity,
            Expr::col((delegation::Entity, delegation::Column::Id))
                .equals((lookup_name.clone(), id.clone())),
        )
        .join(
            JoinType::InnerJoin,
            session_retire::Entity,
            Expr::col((session_retire::Entity, session_retire::Column::Did))
                .equals((delegation::Entity, delegation::Column::Delegator))
                .or(
                    Expr::col((session_retire::Entity, session_retire::Column::Did))
                        .equals((delegation::Entity, delegation::Column::Delegatee)),
                ),
        )
        .and_where(within_budget());
    query.union(UnionType::All, retired_rows);
    // The canonical lock identity of every closure node that stores a
    // different one (`delegation_cid_alias`): what `load_chain_lock_ids`
    // joins in its own statement, so the chain guards can be keyed from this
    // snapshot. `node` is the stored id, `parent` its canonical id; no rows
    // unless a delegation was stored under a second encoding.
    let lock_alias = Alias::new("lock_alias");
    let mut lock_alias_fields: [SimpleExpr; 13] = std::array::from_fn(|_| null());
    lock_alias_fields[0] = node(lookup_name.clone());
    lock_alias_fields[1] =
        Expr::col((lock_alias.clone(), delegation_cid_alias::Column::Canonical)).into();
    let mut lock_alias_rows = snapshot_branch(7, lock_alias_fields);
    lock_alias_rows
        .from(lookup_name.clone())
        .join_as(
            JoinType::InnerJoin,
            delegation_cid_alias::Entity,
            lock_alias.clone(),
            Expr::col((lock_alias.clone(), delegation_cid_alias::Column::Id))
                .equals((lookup_name.clone(), id.clone())),
        )
        .and_where(
            Expr::col((lock_alias.clone(), delegation_cid_alias::Column::Canonical))
                .ne(Expr::col((lock_alias, delegation_cid_alias::Column::Id))),
        )
        .and_where(within_budget());
    query.union(UnionType::All, lock_alias_rows);
    if !required_spaces.is_empty() {
        let mut space_rows = snapshot_branch(
            8,
            [
                null(),
                null(),
                Expr::col((
                    crate::models::space::Entity,
                    crate::models::space::Column::Id,
                ))
                .into(),
                null(),
                null(),
                null(),
                null(),
                null(),
                null(),
                null(),
                null(),
                null(),
                null(),
            ],
        );
        space_rows.from(crate::models::space::Entity).and_where(
            Expr::col((
                crate::models::space::Entity,
                crate::models::space::Column::Id,
            ))
            .is_in(
                required_spaces
                    .iter()
                    .cloned()
                    .map(crate::types::SpaceIdWrap),
            ),
        );
        query.union(UnionType::All, space_rows);
    }
    if let Some(replay) = replay {
        // One row when an invocation with these exact signed bytes was
        // already spent (see `AuthGraphSnapshot::load_with_replay`).
        let mut replay_rows = snapshot_branch(9, std::array::from_fn::<_, 13, _>(|_| null()));
        replay_rows
            .from(crate::models::invocation_replay::Entity)
            .and_where(
                Expr::col((
                    crate::models::invocation_replay::Entity,
                    crate::models::invocation_replay::Column::ContentHash,
                ))
                .eq(replay),
            );
        query.union(UnionType::All, replay_rows);
    }
    query.with(
        WithClause::new()
            .recursive(true)
            .cte(roots_cte)
            .cte(edges_cte)
            .cte(bounded_cte)
            .cte(nodes_cte)
            .cte(lookup_cte)
            .to_owned(),
    )
}

/// Result of the single lightweight Primary SQL validity query executed for a
/// closure whose immutable nodes were resolved from `AuthGraphCache`.
pub(crate) struct PrimaryValidity {
    pub(crate) revoked: HashSet<Hash>,
    pub(crate) live_policy_roots: HashSet<Hash>,
    pub(crate) first_seen_at: HashMap<Hash, Option<time::OffsetDateTime>>,
    pub(crate) expiry: HashMap<Hash, Option<time::OffsetDateTime>>,
    pub(crate) renewal_candidates: Vec<RenewalCandidate>,
    pub(crate) retired: HashMap<String, (time::OffsetDateTime, time::OffsetDateTime)>,
    pub(crate) present_spaces: HashSet<tinycloud_auth::resource::SpaceId>,
    pub(crate) replayed: Option<bool>,
}

/// Build the single Primary SQL query validating every mutable table for a
/// resolved immutable closure (no recursive graph CTE, no `serialization` blob
/// reads, no `abilities` reads).
fn validity_query_with_options(
    nodes: &[Hash],
    dids: &[String],
    required_spaces: &[tinycloud_auth::resource::SpaceId],
    include_renewals: bool,
    replay: Option<Hash>,
) -> WithQuery {
    let lookup_name = Alias::new("lookup_nodes");
    let id = Alias::new("id");
    let null = || Expr::cust("NULL");
    let node = |table: Alias| Expr::col((table, id.clone())).into();

    let mut lookup_query = Query::select();
    lookup_query.expr_as(Expr::val(nodes[0]), id.clone());
    for node_id in nodes.iter().skip(1) {
        lookup_query.union(
            UnionType::Distinct,
            Query::select().expr(Expr::val(*node_id)).to_owned(),
        );
    }
    let lookup_cte = CommonTableExpression::new()
        .table_name(lookup_name.clone())
        .column(id.clone())
        .query(lookup_query)
        .to_owned();

    // Zero-row type anchor matching `snapshot_query_with_options` so PostgreSQL
    // and SQLite share exact column types without backend-specific casts.
    let mut query = snapshot_branch(
        4,
        [
            Expr::col((delegation::Entity, delegation::Column::Id)).into(),
            Expr::col((
                parent_delegations::Entity,
                parent_delegations::Column::Parent,
            ))
            .into(),
            Expr::col((delegation::Entity, delegation::Column::Delegator)).into(),
            Expr::col((delegation::Entity, delegation::Column::Delegatee)).into(),
            Expr::col((delegation::Entity, delegation::Column::Expiry)).into(),
            Expr::col((delegation::Entity, delegation::Column::IssuedAt)).into(),
            Expr::col((delegation::Entity, delegation::Column::NotBefore)).into(),
            Expr::col((delegation::Entity, delegation::Column::Facts)).into(),
            Expr::col((delegation::Entity, delegation::Column::Serialization)).into(),
            Expr::col((delegation::Entity, delegation::Column::SerializationFormat)).into(),
            Expr::col((abilities::Entity, abilities::Column::Resource)).into(),
            Expr::col((abilities::Entity, abilities::Column::Ability)).into(),
            Expr::col((abilities::Entity, abilities::Column::Caveats)).into(),
        ],
    );
    query
        .from(delegation::Entity)
        .from(delegation_mode::Entity)
        .from(parent_delegations::Entity)
        .from(abilities::Entity)
        .from(Alias::new("renewal_lease"))
        .from(Alias::new("renewal_stamp"))
        .and_where(Expr::cust("1 = 0"));

    let revocation_fields = || {
        let mut fields: [SimpleExpr; 13] = std::array::from_fn(|_| null());
        fields[0] = node(lookup_name.clone());
        fields
    };
    let mut direct_revocations = snapshot_branch(3, revocation_fields());
    direct_revocations.from(revocation::Entity).join(
        JoinType::InnerJoin,
        lookup_name.clone(),
        Expr::col((revocation::Entity, revocation::Column::Revoked))
            .equals((lookup_name.clone(), id.clone())),
    );
    query.union(UnionType::All, direct_revocations);

    let source = Alias::new("revocation_source_alias");
    let target = Alias::new("revocation_target_alias");
    let mut aliased_revocations = snapshot_branch(3, revocation_fields());
    aliased_revocations
        .from(lookup_name.clone())
        .join_as(
            JoinType::InnerJoin,
            delegation_cid_alias::Entity,
            source.clone(),
            Expr::col((source.clone(), delegation_cid_alias::Column::Id))
                .equals((lookup_name.clone(), id.clone())),
        )
        .join_as(
            JoinType::InnerJoin,
            delegation_cid_alias::Entity,
            target.clone(),
            Expr::col((source, delegation_cid_alias::Column::Canonical))
                .equals((target.clone(), delegation_cid_alias::Column::Canonical)),
        )
        .join(
            JoinType::InnerJoin,
            revocation::Entity,
            Expr::col((target, delegation_cid_alias::Column::Id))
                .equals((revocation::Entity, revocation::Column::Revoked)),
        );
    query.union(UnionType::All, aliased_revocations);

    let mut direct_tombstones = snapshot_branch(10, revocation_fields());
    direct_tombstones.from(revocation_tombstone::Entity).join(
        JoinType::InnerJoin,
        lookup_name.clone(),
        Expr::col((
            revocation_tombstone::Entity,
            revocation_tombstone::Column::DelegationCanonical,
        ))
        .equals((lookup_name.clone(), id.clone())),
    );
    query.union(UnionType::All, direct_tombstones);

    let tomb_alias = Alias::new("tombstone_source_alias");
    let mut aliased_tombstones = snapshot_branch(10, revocation_fields());
    aliased_tombstones
        .from(lookup_name.clone())
        .join_as(
            JoinType::InnerJoin,
            delegation_cid_alias::Entity,
            tomb_alias.clone(),
            Expr::col((tomb_alias.clone(), delegation_cid_alias::Column::Id))
                .equals((lookup_name.clone(), id.clone())),
        )
        .join(
            JoinType::InnerJoin,
            revocation_tombstone::Entity,
            Expr::col((
                revocation_tombstone::Entity,
                revocation_tombstone::Column::DelegationCanonical,
            ))
            .equals((tomb_alias, delegation_cid_alias::Column::Canonical)),
        );
    query.union(UnionType::All, aliased_tombstones);

    // Fetch mutable `first_seen_at` and `expiry` metadata from Primary so the
    // immutable cache never serves stale retirement ordering or expiry state.
    let mut metadata_fields = revocation_fields();
    metadata_fields[4] = Expr::col((delegation::Entity, delegation::Column::Expiry)).into();
    let mut metadata_rows = snapshot_branch(11, metadata_fields);
    metadata_rows.from(delegation::Entity).join(
        JoinType::InnerJoin,
        lookup_name.clone(),
        Expr::col((delegation::Entity, delegation::Column::Id))
            .equals((lookup_name.clone(), id.clone())),
    );
    query.union(UnionType::All, metadata_rows);

    if include_renewals {
        let mut renewal_rows = renewal_rows_query();
        renewal_rows.join(
            JoinType::InnerJoin,
            lookup_name.clone(),
            Expr::col((
                Alias::new("renewal_original_alias"),
                delegation_cid_alias::Column::Id,
            ))
            .equals((lookup_name.clone(), id.clone())),
        );
        query.union(UnionType::All, renewal_rows);
    }

    if !dids.is_empty() {
        let mut retired_rows = snapshot_branch(
            6,
            [
                null(),
                null(),
                Expr::col((session_retire::Entity, session_retire::Column::Did)).into(),
                null(),
                Expr::col((session_retire::Entity, session_retire::Column::RetiredAt)).into(),
                Expr::col((session_retire::Entity, session_retire::Column::ExpiresAt)).into(),
                null(),
                null(),
                null(),
                null(),
                null(),
                null(),
                null(),
            ],
        );
        retired_rows.from(session_retire::Entity).and_where(
            Expr::col((session_retire::Entity, session_retire::Column::Did))
                .is_in(dids.iter().cloned()),
        );
        query.union(UnionType::All, retired_rows);
    }

    if !required_spaces.is_empty() {
        let mut space_rows = snapshot_branch(
            8,
            [
                null(),
                null(),
                Expr::col((
                    crate::models::space::Entity,
                    crate::models::space::Column::Id,
                ))
                .into(),
                null(),
                null(),
                null(),
                null(),
                null(),
                null(),
                null(),
                null(),
                null(),
                null(),
            ],
        );
        space_rows.from(crate::models::space::Entity).and_where(
            Expr::col((
                crate::models::space::Entity,
                crate::models::space::Column::Id,
            ))
            .is_in(
                required_spaces
                    .iter()
                    .cloned()
                    .map(crate::types::SpaceIdWrap),
            ),
        );
        query.union(UnionType::All, space_rows);
    }

    if let Some(replay) = replay {
        let mut replay_rows = snapshot_branch(9, std::array::from_fn::<_, 13, _>(|_| null()));
        replay_rows
            .from(crate::models::invocation_replay::Entity)
            .and_where(
                Expr::col((
                    crate::models::invocation_replay::Entity,
                    crate::models::invocation_replay::Column::ContentHash,
                ))
                .eq(replay),
            );
        query.union(UnionType::All, replay_rows);
    }

    query.with(WithClause::new().cte(lookup_cte).to_owned())
}

/// Take the state of a closure's policy roots from the root registry: add the
/// revoked ones to `revoked` and return the live ones. Reads nothing for a
/// closure without a policy root.
async fn read_policy_roots<C: ConnectionTrait>(
    db: &C,
    policy_roots: &[Hash],
    revoked: &mut HashSet<Hash>,
) -> Result<HashSet<Hash>, DbErr> {
    let unknown = policy_roots
        .iter()
        .filter(|id| !revoked.contains(id))
        .copied()
        .collect::<Vec<_>>();
    let states = revocation::policy_root_states(db, &unknown).await?;
    revoked.extend(states.revoked);
    Ok(states.live)
}

/// Execute the single lightweight Primary SQL validity check for a cached
/// immutable closure, and read the registry state of its `policy_roots`.
pub(crate) async fn load_primary_validity<C: ConnectionTrait>(
    db: &C,
    nodes: &[Hash],
    policy_roots: &[Hash],
    dids: &[String],
    identity: Option<(&str, &str, u64, i64)>,
    required_spaces: &[tinycloud_auth::resource::SpaceId],
    replay: Option<Hash>,
) -> Result<PrimaryValidity, ChainTraversalError> {
    let mut replayed = replay.map(|_| false);
    let mut revoked = HashSet::new();
    let mut first_seen_at = HashMap::new();
    let mut expiry = HashMap::new();
    let mut renewal_candidates = Vec::new();
    let mut retired = HashMap::new();
    let mut present_spaces = HashSet::new();
    if nodes.is_empty() {
        return Ok(PrimaryValidity {
            revoked,
            live_policy_roots: HashSet::new(),
            first_seen_at,
            expiry,
            renewal_candidates,
            retired,
            present_spaces,
            replayed,
        });
    }
    let rows = db
        .query_all(
            db.get_database_backend()
                .build(&validity_query_with_options(
                    nodes,
                    dids,
                    required_spaces,
                    identity.is_some(),
                    replay,
                )),
        )
        .await?;
    for row in rows {
        let kind: i32 = row.try_get("", "kind")?;
        match kind {
            3 | 10 => {
                revoked.insert(row.try_get("", "node")?);
            }
            11 => {
                let node_id: Hash = row.try_get("", "node")?;
                first_seen_at.insert(node_id, row.try_get("", "first_seen_at")?);
                expiry.insert(node_id, row.try_get("", "expiry")?);
            }
            5 => {
                if let Some(identity) = identity {
                    if let Some(candidate) = renewal_candidate(&row, identity)? {
                        renewal_candidates.push(candidate);
                    }
                }
            }
            6 => {
                retired.insert(
                    row.try_get::<String>("", "delegator")?,
                    (row.try_get("", "expiry")?, row.try_get("", "issued_at")?),
                );
            }
            8 => {
                let id: crate::types::SpaceIdWrap = row.try_get("", "delegator")?;
                present_spaces.insert(id.0);
            }
            9 => {
                replayed = Some(true);
            }
            _ => return Err(DbErr::Type("unknown validity check row".into()).into()),
        }
    }
    let live_policy_roots = read_policy_roots(db, policy_roots, &mut revoked).await?;
    Ok(PrimaryValidity {
        revoked,
        live_policy_roots,
        first_seen_at,
        expiry,
        renewal_candidates,
        retired,
        present_spaces,
        replayed,
    })
}

fn renewal_rows_query() -> SelectStatement {
    let null = || Expr::cust("NULL");
    let lease = Alias::new("renewal_lease");
    let stamp = Alias::new("renewal_stamp");
    let original_alias = Alias::new("renewal_original_alias");
    let renewal_revoked = Expr::cust(format!(
        "EXISTS (WITH RECURSIVE \"lease_chain\"(\"id\", \"depth\") AS (SELECT renewal_lease.lease_cid, 0 UNION ALL SELECT p.parent, c.depth + 1 FROM parent_delegation p JOIN \"lease_chain\" c ON p.child = c.id WHERE c.depth < {MAX_CHAIN_TRAVERSAL_NODES}) SELECT 1 FROM \"lease_chain\" c JOIN revocation r ON r.revoked = c.id) OR EXISTS (WITH RECURSIVE \"lease_chain\"(\"id\", \"depth\") AS (SELECT renewal_lease.lease_cid, 0 UNION ALL SELECT p.parent, c.depth + 1 FROM parent_delegation p JOIN \"lease_chain\" c ON p.child = c.id WHERE c.depth < {MAX_CHAIN_TRAVERSAL_NODES}) SELECT 1 FROM \"lease_chain\" c JOIN delegation_cid_alias a ON a.id = c.id JOIN delegation_cid_alias other ON other.canonical = a.canonical JOIN revocation r ON r.revoked = other.id) OR EXISTS (WITH RECURSIVE \"lease_chain\"(\"id\", \"depth\") AS (SELECT renewal_lease.lease_cid, 0 UNION ALL SELECT p.parent, c.depth + 1 FROM parent_delegation p JOIN \"lease_chain\" c ON p.child = c.id WHERE c.depth < {MAX_CHAIN_TRAVERSAL_NODES}) SELECT 1 FROM \"lease_chain\" c JOIN parent_delegation p ON p.child = c.id WHERE c.depth = {MAX_CHAIN_TRAVERSAL_NODES})"
    ));
    let mut renewal_rows = snapshot_branch(
        5,
        [
            Expr::col((original_alias.clone(), delegation_cid_alias::Column::Id)).into(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            null(),
            Expr::col((lease.clone(), Alias::new("original_canonical"))).into(),
            Expr::col((lease.clone(), Alias::new("lease_cid"))).into(),
            Expr::col((lease.clone(), Alias::new("state"))).into(),
            Expr::col((lease.clone(), Alias::new("generation"))).into(),
            Expr::col((lease.clone(), Alias::new("renewer_did"))).into(),
            Expr::col((lease.clone(), Alias::new("renewer_epoch"))).into(),
            Expr::col((lease.clone(), Alias::new("lease_expiry"))).into(),
            Expr::col((lease.clone(), Alias::new("original_expiry"))).into(),
            Expr::col((lease.clone(), Alias::new("period_seconds"))).into(),
            Expr::col((lease.clone(), Alias::new("audience_public_key"))).into(),
            Expr::col((stamp.clone(), Alias::new("cid"))).into(),
            Expr::col((stamp.clone(), Alias::new("previous_stamp_cid"))).into(),
            Expr::col((stamp.clone(), Alias::new("renewer_epoch"))).into(),
            Expr::col((stamp.clone(), Alias::new("new_end"))).into(),
            Expr::col((stamp.clone(), Alias::new("signed_bytes"))).into(),
            Expr::col((stamp.clone(), Alias::new("signature"))).into(),
            renewal_revoked,
            Expr::col((stamp.clone(), Alias::new("generation"))).into(),
        ],
    );
    renewal_rows
        .from(lease.clone())
        .join(
            JoinType::InnerJoin,
            stamp.clone(),
            Expr::col((stamp.clone(), Alias::new("original_canonical")))
                .equals((lease.clone(), Alias::new("original_canonical")))
                .and(
                    Expr::col((stamp.clone(), Alias::new("lease_cid")))
                        .equals((lease.clone(), Alias::new("lease_cid"))),
                ),
        )
        // A lease names the stored id of the original it renews (the CID the
        // lease cites), not its canonical hash.
        .join_as(
            JoinType::InnerJoin,
            delegation_cid_alias::Entity,
            original_alias.clone(),
            Expr::col((original_alias.clone(), delegation_cid_alias::Column::Id))
                .equals((lease.clone(), Alias::new("original_canonical"))),
        )
        .and_where(Expr::cust(
            "renewal_lease.lease_cid = renewal_stamp.lease_cid",
        ));
    renewal_rows
}

/// Push down only predicates that `renewal_candidate` already ignores.
/// Keep predecessor history and unverifiable chains for fail-closed resolution.
fn account_renewal_rows_query(
    identity: &crate::renewal::RenewalNodeIdentity,
    now: time::PrimitiveDateTime,
) -> SelectStatement {
    Query::select()
        .column(sea_orm::sea_query::Asterisk)
        .from_subquery(
            renewal_rows_query(),
            Alias::new("account_renewal_candidates"),
        )
        .and_where(Expr::col(Alias::new("lease_state")).is_in(["active", "stopped"]))
        .and_where(Expr::col(Alias::new("lease_expiry")).gt(now))
        .and_where(Expr::col(Alias::new("lease_revoked")).eq(false))
        .and_where(Expr::col(Alias::new("renewer_did")).eq(identity.renewer_did.as_str()))
        .and_where(Expr::col(Alias::new("renewer_epoch")).eq(identity.epoch as i64))
        .and_where(Expr::col(Alias::new("stamp_epoch")).eq(identity.epoch as i64))
        .and_where(Expr::col(Alias::new("stamp_generation")).gte(0))
        .and_where(Expr::col(Alias::new("lease_period")).gt(0))
        .to_owned()
}

// The old metadata query had no ORDER BY. Authorization accepts any matching
// ability, but the last rejected caveat supplies a diagnostic reason. Use the
// typed `(resource, ability)` order on every backend; only that diagnostic can
// differ from the old backend-dependent order.
fn sort_abilities(abilities: &mut HashMap<Hash, Vec<abilities::Model>>) {
    for rows in abilities.values_mut() {
        rows.sort_unstable_by(|left, right| {
            left.resource
                .cmp(&right.resource)
                .then_with(|| left.ability.cmp(&right.ability))
        });
    }
}
pub(crate) struct RenewalCandidate {
    pub(crate) node: Hash,
    pub(crate) original: String,
    pub(crate) lease: String,
    pub(crate) stamp: String,
    pub(crate) previous: String,
    pub(crate) generation: u64,
    pub(crate) end: i64,
    pub(crate) signed_bytes: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) did: String,
    pub(crate) epoch: u64,
    pub(crate) audience: [u8; 32],
    pub(crate) now: i64,
    pub(crate) period: i64,
    pub(crate) lease_expiry: i64,
    pub(crate) original_expiry: i64,
}

fn renewal_candidate(
    row: &sea_orm::QueryResult,
    (stable_node_did, renewer_did, epoch, verifier_now): (&str, &str, u64, i64),
) -> Result<Option<RenewalCandidate>, DbErr> {
    let state: String = row.try_get("", "lease_state")?;
    let lease_expiry: time::OffsetDateTime = row.try_get("", "lease_expiry")?;
    if !matches!(state.as_str(), "active" | "stopped")
        || lease_expiry.unix_timestamp() <= verifier_now
        || row.try_get::<bool>("", "lease_revoked")?
        || row.try_get::<String>("", "renewer_did")? != renewer_did
    {
        return Ok(None);
    }
    let renewer_epoch: i64 = row.try_get("", "renewer_epoch")?;
    let stamp_epoch: i64 = row.try_get("", "stamp_epoch")?;
    let stamp_generation: i64 = row.try_get("", "stamp_generation")?;
    let period: i64 = row.try_get("", "lease_period")?;
    if renewer_epoch as u64 != epoch
        || stamp_epoch as u64 != epoch
        || stamp_generation < 0
        || period <= 0
    {
        return Ok(None);
    }
    let cid = |name: &str| -> Result<String, DbErr> {
        Ok(Hash::try_from(row.try_get::<Vec<u8>>("", name)?)
            .map_err(DbErr::from)?
            .to_cid(0x55)
            .to_string())
    };
    let audience: Vec<u8> = row.try_get("", "audience_key")?;
    let Ok(audience): Result<[u8; 32], _> = audience.try_into() else {
        return Ok(None);
    };
    let end: time::OffsetDateTime = row.try_get("", "stamp_end")?;
    let original_expiry: time::OffsetDateTime = row.try_get("", "lease_original_expiry")?;
    Ok(Some(RenewalCandidate {
        node: row.try_get("", "node")?,
        original: cid("renewal_original")?,
        lease: cid("lease_cid")?,
        stamp: cid("stamp_cid")?,
        previous: cid("previous_stamp_cid")?,
        generation: stamp_generation as u64,
        end: end.unix_timestamp(),
        signed_bytes: row.try_get("", "signed_bytes")?,
        signature: row.try_get("", "signature")?,
        did: stable_node_did.to_owned(),
        epoch,
        audience,
        now: verifier_now,
        period,
        lease_expiry: lease_expiry.unix_timestamp(),
        original_expiry: original_expiry.unix_timestamp(),
    }))
}

pub(crate) fn effective_ends(
    parents: &HashMap<Hash, Vec<Hash>>,
    delegations: &HashMap<Hash, delegation::Model>,
    revoked: &HashSet<Hash>,
    candidates: Vec<RenewalCandidate>,
) -> HashMap<Hash, i64> {
    let mut grouped: HashMap<Hash, HashMap<String, Vec<RenewalCandidate>>> = HashMap::new();
    for candidate in candidates {
        grouped
            .entry(candidate.node)
            .or_default()
            .entry(candidate.lease.clone())
            .or_default()
            .push(candidate);
    }
    let candidate_map = grouped
        .into_iter()
        .filter(|(_, leases)| leases.len() == 1)
        .filter_map(|(node, leases)| leases.into_values().next().map(|rows| (node, rows)))
        .collect();
    let mut resolved = HashMap::new();
    let mut visiting = HashSet::new();
    for id in delegations.keys().copied() {
        let _ = resolve_effective_end(
            id,
            parents,
            delegations,
            &candidate_map,
            revoked,
            &mut resolved,
            &mut visiting,
        );
    }
    resolved
}

/// Reuse account-query metadata rather than loading a second authorization
/// graph with its smaller (64-node) admission budget.
pub(crate) async fn account_effective_ends<C: ConnectionTrait>(
    db: &C,
    parents: &HashMap<Hash, Vec<Hash>>,
    delegations: &HashMap<Hash, delegation::Model>,
    revoked: &HashSet<Hash>,
    identity: Option<&crate::renewal::RenewalNodeIdentity>,
    verifier_now: i64,
) -> Result<HashMap<Hash, i64>, DbErr> {
    let mut candidates = Vec::new();
    if let Some(identity) = identity.filter(|_| !delegations.is_empty()) {
        let now = time::OffsetDateTime::from_unix_timestamp(verifier_now)
            .map_err(|error| DbErr::Custom(error.to_string()))?;
        let mut query = account_renewal_rows_query(identity, now.date().with_time(now.time()));
        query.and_where(Expr::col(Alias::new("node")).is_in(delegations.keys().copied()));
        for row in db
            .query_all(db.get_database_backend().build(&query))
            .await?
        {
            if let Some(candidate) = renewal_candidate(
                &row,
                (
                    &identity.stable_node_did,
                    &identity.renewer_did,
                    identity.epoch,
                    verifier_now,
                ),
            )? {
                candidates.push(candidate);
            }
        }
    }
    Ok(effective_ends(parents, delegations, revoked, candidates))
}

fn cap_effective_end(signed_end: i64, renewed_end: Option<i64>, ancestor_ends: &[i64]) -> i64 {
    let own_end = renewed_end.map_or(signed_end, |end| signed_end.max(end));
    ancestor_ends
        .iter()
        .copied()
        .min()
        .map_or(own_end, |cap| own_end.min(cap))
}
fn resolve_effective_end(
    id: Hash,
    parents: &HashMap<Hash, Vec<Hash>>,
    delegations: &HashMap<Hash, delegation::Model>,
    candidates: &HashMap<Hash, Vec<RenewalCandidate>>,
    revoked: &HashSet<Hash>,
    resolved: &mut HashMap<Hash, i64>,
    visiting: &mut HashSet<Hash>,
) -> Option<i64> {
    if let Some(end) = resolved.get(&id) {
        return Some(*end);
    }
    if revoked.contains(&id) {
        visiting.remove(&id);
        return None;
    }
    let result = (|| {
        let signed_end = delegations
            .get(&id)?
            .expiry
            .map_or(i64::MAX, |expiry| expiry.unix_timestamp());
        let mut ancestor_ends = Vec::new();
        for parent in parents.get(&id).into_iter().flatten() {
            ancestor_ends.push(resolve_effective_end(
                *parent,
                parents,
                delegations,
                candidates,
                revoked,
                resolved,
                visiting,
            )?);
        }
        let mut renewed_end = None;
        if let Some(rows) = candidates.get(&id) {
            let mut by_previous = HashMap::with_capacity(rows.len());
            for candidate in rows {
                if by_previous
                    .insert(candidate.previous.as_str(), candidate)
                    .is_some()
                {
                    return None;
                }
            }
            let mut expected_previous = rows.first()?.lease.as_str();
            let mut used = 0;
            while let Some(candidate) = by_previous.get(expected_previous) {
                if used == rows.len() {
                    return None;
                }
                let latest_allowed = candidate.now.checked_add(candidate.period)?;
                let stamp_verifier_now = candidate.end.checked_sub(1)?;
                if candidate.original_expiry != signed_end
                    || candidate.end > latest_allowed
                    || crate::renewal::verify_snapshot_stamp(
                        crate::renewal::SnapshotStampVerification {
                            signed_bytes: &candidate.signed_bytes,
                            signature_bytes: &candidate.signature,
                            expected_stamp_cid: &candidate.stamp,
                            expected_original_cid: &candidate.original,
                            expected_lease_cid: &candidate.lease,
                            generation: candidate.generation,
                            previous_stamp_cid: &candidate.previous,
                            new_end: candidate.end,
                            node_did: &candidate.did,
                            renewer_epoch: candidate.epoch,
                            audience_public_key: &candidate.audience,
                            verifier_now: stamp_verifier_now,
                            period: candidate.period,
                            lease_expiry: candidate.lease_expiry,
                            ancestor_ends: &ancestor_ends,
                        },
                    )
                    .is_err()
                {
                    return None;
                }
                used += 1;
                expected_previous = candidate.stamp.as_str();
                renewed_end =
                    Some(renewed_end.map_or(candidate.end, |end: i64| end.max(candidate.end)));
            }
            if used != rows.len() {
                return None;
            }
        }
        Some(cap_effective_end(signed_end, renewed_end, &ancestor_ends))
    })();
    visiting.remove(&id);
    if let Some(end) = result {
        resolved.insert(id, end);
    }
    result
}

/// The ancestor closure of one invocation's proofs, loaded once before a
/// write's upload so that the pre-checks that follow (the chain guards' lock
/// keys, the delegation-mode check and the prep transaction's authorization)
/// read it from memory instead of repeating the closure statement.
///
/// This is only ever an early reject and a source of lock keys. A node's
/// parent edges and canonical alias are immutable once stored, so keys derived
/// from it equal the ones a fresh load would give; revocations and expiry are
/// not, so the commit transaction loads its own snapshot under the guards and
/// stays authoritative.
#[derive(Clone, Debug)]
pub struct PreflightGraph {
    /// The proof roots this graph was loaded for, sorted and deduplicated.
    roots: Vec<Hash>,
    snapshot: std::sync::Arc<AuthGraphSnapshot>,
    /// Stored delegation id -> canonical lock id, for nodes that differ.
    lock_aliases: std::sync::Arc<HashMap<Hash, Hash>>,
}

fn normalized_roots(roots: &[Hash]) -> Vec<Hash> {
    let mut roots = roots.to_vec();
    roots.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
    roots.dedup();
    roots
}

impl PreflightGraph {
    #[cfg(test)]
    pub(crate) async fn load<C: ConnectionTrait>(
        db: &C,
        roots: &[Hash],
        identity: Option<(&str, &str, u64, i64)>,
        encryption: Option<&ColumnEncryption>,
    ) -> Result<Self, ChainTraversalError> {
        Self::load_with_spaces(db, roots, identity, encryption, &[]).await
    }

    /// [`Self::load`] that also checks, in the same round trip, which of
    /// `spaces` the node hosts (see [`AuthGraphSnapshot::all_spaces_present`]).
    pub(crate) async fn load_with_spaces<C: ConnectionTrait>(
        db: &C,
        roots: &[Hash],
        identity: Option<(&str, &str, u64, i64)>,
        encryption: Option<&ColumnEncryption>,
        spaces: &[tinycloud_auth::resource::SpaceId],
    ) -> Result<Self, ChainTraversalError> {
        let (snapshot, lock_aliases) = AuthGraphSnapshot::load_with_lock_aliases_and_spaces(
            db, roots, identity, encryption, spaces,
        )
        .await?;
        Ok(Self {
            roots: normalized_roots(roots),
            snapshot: std::sync::Arc::new(snapshot),
            lock_aliases: std::sync::Arc::new(lock_aliases),
        })
    }

    pub(crate) fn from_cached(
        roots: &[Hash],
        snapshot: AuthGraphSnapshot,
        lock_aliases: HashMap<Hash, Hash>,
    ) -> Self {
        Self {
            roots: normalized_roots(roots),
            snapshot: std::sync::Arc::new(snapshot),
            lock_aliases: std::sync::Arc::new(lock_aliases),
        }
    }

    pub(crate) fn snapshot(&self) -> &AuthGraphSnapshot {
        &self.snapshot
    }

    /// The graph, when it was loaded for exactly these roots.
    pub(crate) fn snapshot_for(&self, roots: &[Hash]) -> Option<&AuthGraphSnapshot> {
        (normalized_roots(roots) == self.roots).then_some(&*self.snapshot)
    }

    /// What [`load_chain_lock_ids_and_modes`] returns for `roots`, derived
    /// from this graph; `None` unless it was loaded for exactly these roots.
    /// Same traversal, order and budget as [`load_closure`]. Modes come from
    /// the snapshot, which derives an unmarked delegation's mode fail-closed
    /// from its stored bytes, as the unmarked fallback does.
    pub(crate) fn closure_with_modes(
        &self,
        roots: &[Hash],
    ) -> Option<Result<ClosureWithModes, ChainTraversalError>> {
        let mut nodes = normalized_roots(roots);
        if nodes != self.roots {
            return None;
        }
        if nodes.len() > MAX_CHAIN_TRAVERSAL_NODES {
            return Some(Err(ChainTraversalError::LimitExceeded));
        }
        let parents = &self.snapshot.parents;
        let mut visited = nodes.iter().copied().collect::<HashSet<_>>();
        let mut frontier = nodes.clone();
        while let Some(current) = frontier.pop() {
            for parent in parents.get(&current).map(Vec::as_slice).unwrap_or(&[]) {
                if visited.insert(*parent) {
                    if visited.len() > MAX_CHAIN_TRAVERSAL_NODES {
                        return Some(Err(ChainTraversalError::LimitExceeded));
                    }
                    nodes.push(*parent);
                    frontier.push(*parent);
                }
            }
        }
        for id in &mut nodes {
            if let Some(canonical) = self.lock_aliases.get(id) {
                *id = *canonical;
            }
        }
        Some(Ok(ClosureWithModes {
            nodes,
            edges: parents.clone(),
            modes: self.snapshot.modes.clone(),
        }))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthGraphSnapshot {
    parents: HashMap<Hash, Vec<Hash>>,
    delegations: HashMap<Hash, delegation::Model>,
    abilities: HashMap<Hash, Vec<abilities::Model>>,
    revoked: HashSet<Hash>,
    /// The closure's policy roots with a live row in the root registry.
    live_policy_roots: HashSet<Hash>,
    renewal_effective_ends: HashMap<Hash, i64>,
    /// TC-3443: retire time and row expiry of each retired DID among the
    /// closure's delegators and delegatees, expired rows included.
    retired: HashMap<String, (time::OffsetDateTime, time::OffsetDateTime)>,
    /// TC-3810: delegation mode from `delegation_mode` (or fail-closed derived
    /// from stored signed bytes when unmarked).
    modes: HashMap<Hash, delegation_mode::StoredDelegationMode>,
    /// Spaces checked within the same snapshot round trip and those present in `space`.
    checked_spaces: HashSet<tinycloud_auth::resource::SpaceId>,
    present_spaces: HashSet<tinycloud_auth::resource::SpaceId>,
}

impl AuthGraphSnapshot {
    pub(crate) fn empty() -> Self {
        Self {
            parents: HashMap::new(),
            delegations: HashMap::new(),
            abilities: HashMap::new(),
            revoked: HashSet::new(),
            live_policy_roots: HashSet::new(),
            renewal_effective_ends: HashMap::new(),
            retired: HashMap::new(),
            modes: HashMap::new(),
            checked_spaces: HashSet::new(),
            present_spaces: HashSet::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_cached(
        parents: HashMap<Hash, Vec<Hash>>,
        delegations: HashMap<Hash, delegation::Model>,
        abilities: HashMap<Hash, Vec<abilities::Model>>,
        revoked: HashSet<Hash>,
        renewal_effective_ends: HashMap<Hash, i64>,
        retired: HashMap<String, (time::OffsetDateTime, time::OffsetDateTime)>,
        modes: HashMap<Hash, delegation_mode::StoredDelegationMode>,
        checked_spaces: HashSet<tinycloud_auth::resource::SpaceId>,
        present_spaces: HashSet<tinycloud_auth::resource::SpaceId>,
    ) -> Self {
        Self {
            parents,
            delegations,
            abilities,
            revoked,
            live_policy_roots: HashSet::new(),
            renewal_effective_ends,
            retired,
            modes,
            checked_spaces,
            present_spaces,
        }
    }

    /// Set the policy roots read together with the revocations.
    pub(crate) fn with_live_policy_roots(mut self, live: HashSet<Hash>) -> Self {
        self.live_policy_roots = live;
        self
    }

    pub(crate) fn is_live_policy_root(&self, id: &Hash) -> bool {
        self.live_policy_roots.contains(id)
    }

    /// Extract immutable delegation nodes loaded in this snapshot for
    /// populating `AuthGraphCache`.
    pub(crate) fn to_cached_nodes(
        &self,
        lock_aliases: &HashMap<Hash, Hash>,
    ) -> Vec<(Hash, crate::auth_graph_cache::CachedDelegationNode)> {
        self.delegations
            .iter()
            .map(|(id, model)| {
                let mode = self.modes.get(id).copied();
                let abilities = self.abilities.get(id).cloned().unwrap_or_default();
                let parents = self.parents.get(id).cloned().unwrap_or_default();
                let lock_alias = lock_aliases.get(id).copied();
                (
                    *id,
                    crate::auth_graph_cache::CachedDelegationNode::new(
                        model.clone(),
                        abilities,
                        parents,
                        lock_alias,
                        mode,
                    ),
                )
            })
            .collect()
    }

    /// Batch-load the authorization graph for the given proof roots on the
    /// supplied connection (the invocation transaction in production).
    pub(crate) async fn load<C: ConnectionTrait>(
        db: &C,
        roots: &[Hash],
    ) -> Result<Self, ChainTraversalError> {
        Self::load_inner(db, roots, None, None, &[]).await
    }

    pub(crate) async fn load_with_encryption<C: ConnectionTrait>(
        db: &C,
        roots: &[Hash],
        encryption: Option<&ColumnEncryption>,
    ) -> Result<Self, ChainTraversalError> {
        Self::load_inner(db, roots, None, encryption, &[]).await
    }

    pub(crate) async fn load_with_renewal_identity<C: ConnectionTrait>(
        db: &C,
        roots: &[Hash],
        stable_node_did: &str,
        renewer_did: &str,
        epoch: u64,
        verifier_now: i64,
    ) -> Result<Self, ChainTraversalError> {
        Self::load_inner(
            db,
            roots,
            Some((stable_node_did, renewer_did, epoch, verifier_now)),
            None,
            &[],
        )
        .await
    }

    pub(crate) async fn load_with_renewal_identity_and_encryption<C: ConnectionTrait>(
        db: &C,
        roots: &[Hash],
        stable_node_did: &str,
        renewer_did: &str,
        epoch: u64,
        verifier_now: i64,
        encryption: Option<&ColumnEncryption>,
    ) -> Result<Self, ChainTraversalError> {
        Self::load_inner(
            db,
            roots,
            Some((stable_node_did, renewer_did, epoch, verifier_now)),
            encryption,
            &[],
        )
        .await
    }

    pub(crate) async fn load_with_options<C: ConnectionTrait>(
        db: &C,
        roots: &[Hash],
        identity: Option<&crate::renewal::RenewalNodeIdentity>,
        verifier_now: i64,
        encryption: Option<&ColumnEncryption>,
        required_spaces: &[tinycloud_auth::resource::SpaceId],
    ) -> Result<Self, ChainTraversalError> {
        let identity = identity.map(|id| {
            (
                id.stable_node_did.as_str(),
                id.renewer_did.as_str(),
                id.epoch,
                verifier_now,
            )
        });
        Self::load_inner(db, roots, identity, encryption, required_spaces).await
    }

    async fn load_inner<C: ConnectionTrait>(
        db: &C,
        roots: &[Hash],
        identity: Option<(&str, &str, u64, i64)>,
        encryption: Option<&ColumnEncryption>,
        required_spaces: &[tinycloud_auth::resource::SpaceId],
    ) -> Result<Self, ChainTraversalError> {
        Self::load_with_lock_aliases_and_spaces(db, roots, identity, encryption, required_spaces)
            .await
            .map(|(snapshot, _)| snapshot)
    }

    /// [`Self::load_with_options`] that also reports, from the same round
    /// trip, whether an `invocation_replay` row keyed by `replay` exists.
    /// The flag is `None` when no statement ran (no roots).
    #[allow(dead_code)]
    pub(crate) async fn load_with_replay<C: ConnectionTrait>(
        db: &C,
        roots: &[Hash],
        identity: Option<&crate::renewal::RenewalNodeIdentity>,
        verifier_now: i64,
        encryption: Option<&ColumnEncryption>,
        required_spaces: &[tinycloud_auth::resource::SpaceId],
        replay: Option<Hash>,
    ) -> Result<(Self, Option<bool>), ChainTraversalError> {
        let identity = identity.map(|id| {
            (
                id.stable_node_did.as_str(),
                id.renewer_did.as_str(),
                id.epoch,
                verifier_now,
            )
        });
        Self::load_rows(db, roots, identity, encryption, required_spaces, replay)
            .await
            .map(|(snapshot, _, replayed)| (snapshot, replayed))
    }

    /// [`Self::load_inner`] plus the canonical lock identity of every closure
    /// node whose stored id is not its canonical one, from the same single
    /// round trip (the `7` rows).
    async fn load_with_lock_aliases_and_spaces<C: ConnectionTrait>(
        db: &C,
        roots: &[Hash],
        identity: Option<(&str, &str, u64, i64)>,
        encryption: Option<&ColumnEncryption>,
        required_spaces: &[tinycloud_auth::resource::SpaceId],
    ) -> Result<(Self, HashMap<Hash, Hash>), ChainTraversalError> {
        Self::load_rows(db, roots, identity, encryption, required_spaces, None)
            .await
            .map(|(snapshot, lock_aliases, _)| (snapshot, lock_aliases))
    }

    /// The shared single round trip behind every load, plus the registry read
    /// for a closure with a policy root; with `replay`, also
    /// whether that replay row exists (`None` when no statement ran).
    pub(crate) async fn load_rows<C: ConnectionTrait>(
        db: &C,
        roots: &[Hash],
        identity: Option<(&str, &str, u64, i64)>,
        encryption: Option<&ColumnEncryption>,
        required_spaces: &[tinycloud_auth::resource::SpaceId],
        replay: Option<Hash>,
    ) -> Result<(Self, HashMap<Hash, Hash>, Option<bool>), ChainTraversalError> {
        let mut nodes = roots.to_vec();
        nodes.dedup();
        if nodes.len() > MAX_CHAIN_TRAVERSAL_NODES {
            return Err(ChainTraversalError::LimitExceeded);
        }
        if nodes.is_empty() {
            return Ok((
                Self {
                    parents: HashMap::new(),
                    delegations: HashMap::new(),
                    abilities: HashMap::new(),
                    revoked: HashSet::new(),
                    live_policy_roots: HashSet::new(),
                    renewal_effective_ends: HashMap::new(),
                    retired: HashMap::new(),
                    modes: HashMap::new(),
                    checked_spaces: HashSet::new(),
                    present_spaces: HashSet::new(),
                },
                HashMap::new(),
                None,
            ));
        }

        let checked_spaces: HashSet<tinycloud_auth::resource::SpaceId> =
            required_spaces.iter().cloned().collect();
        let rows = db
            .query_all(
                db.get_database_backend()
                    .build(&snapshot_query_with_options(
                        &nodes,
                        required_spaces,
                        identity.is_some(),
                        replay,
                    )),
            )
            .await?;
        let mut parents: HashMap<Hash, Vec<Hash>> = HashMap::new();
        let mut delegations = HashMap::new();
        let mut abilities: HashMap<Hash, Vec<abilities::Model>> = HashMap::new();
        let mut revoked = HashSet::new();
        let mut renewal_candidates = Vec::new();
        let mut retired = HashMap::new();
        let mut modes = HashMap::new();
        let mut lock_aliases = HashMap::new();
        let mut present_spaces = HashSet::new();
        let mut replayed = replay.map(|_| false);
        let mut edge_count = 0;
        for row in rows {
            let kind: i32 = row.try_get("", "kind")?;
            if kind == 9 {
                replayed = Some(true);
                continue;
            }
            if kind == 8 {
                let id: crate::types::SpaceIdWrap = row.try_get("", "delegator")?;
                present_spaces.insert(id.0);
                continue;
            }
            let node: Hash = row.try_get("", "node")?;
            match kind {
                0 => {
                    edge_count += 1;
                    if edge_count > MAX_CHAIN_TRAVERSAL_NODES * MAX_CHAIN_TRAVERSAL_NODES {
                        return Err(ChainTraversalError::LimitExceeded);
                    }
                    parents
                        .entry(node)
                        .or_default()
                        .push(row.try_get("", "parent")?);
                }
                1 => {
                    let serialization: Vec<u8> = row.try_get("", "serialization")?;
                    let serialization_format: i16 = row.try_get("", "serialization_format")?;
                    let mode_col: Option<String> = row.try_get("", "delegation_mode")?;
                    let resolved_mode = match mode_col.as_deref() {
                        Some(value) => delegation_mode::StoredDelegationMode::from_db_str(value),
                        None => delegation_mode::derive_when_unmarked(
                            node,
                            &serialization,
                            serialization_format,
                            encryption,
                        ),
                    };
                    modes.insert(node, resolved_mode);
                    delegations.insert(
                        node,
                        delegation::Model {
                            id: node,
                            delegator: row.try_get("", "delegator")?,
                            delegatee: row.try_get("", "delegatee")?,
                            expiry: row.try_get("", "expiry")?,
                            issued_at: row.try_get("", "issued_at")?,
                            not_before: row.try_get("", "not_before")?,
                            facts: row.try_get("", "facts")?,
                            serialization,
                            serialization_format,
                            first_seen_at: row.try_get("", "first_seen_at")?,
                        },
                    );
                }
                2 => {
                    abilities.entry(node).or_default().push(abilities::Model {
                        delegation: node,
                        resource: row.try_get("", "resource")?,
                        ability: row.try_get("", "ability")?,
                        caveats: row.try_get("", "caveats")?,
                    });
                }
                3 => {
                    revoked.insert(node);
                }
                5 => {
                    if let Some(identity) = identity {
                        if let Some(candidate) = renewal_candidate(&row, identity)? {
                            renewal_candidates.push(candidate);
                        }
                    }
                }
                6 => {
                    retired.insert(
                        row.try_get::<String>("", "delegator")?,
                        (row.try_get("", "expiry")?, row.try_get("", "issued_at")?),
                    );
                }
                7 => {
                    lock_aliases.insert(node, row.try_get("", "parent")?);
                }
                _ => return Err(DbErr::Type("unknown authorization graph row".into()).into()),
            }
        }
        for ancestor_ids in parents.values_mut() {
            ancestor_ids.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
            ancestor_ids.dedup();
        }
        sort_abilities(&mut abilities);
        let mut visited = nodes.iter().copied().collect::<HashSet<_>>();
        let mut frontier = nodes.clone();
        while let Some(current) = frontier.pop() {
            for parent in parents.get(&current).map(Vec::as_slice).unwrap_or(&[]) {
                if visited.insert(*parent) {
                    if visited.len() > MAX_CHAIN_TRAVERSAL_NODES {
                        return Err(ChainTraversalError::LimitExceeded);
                    }
                    nodes.push(*parent);
                    frontier.push(*parent);
                }
            }
        }

        let policy_roots = delegations
            .values()
            .filter(|row| delegation::has_policy_root_fact(row))
            .map(|row| row.id)
            .collect::<Vec<_>>();
        let live_policy_roots = read_policy_roots(db, &policy_roots, &mut revoked).await?;

        let renewal_effective_ends =
            effective_ends(&parents, &delegations, &revoked, renewal_candidates);
        Ok((
            Self {
                parents,
                delegations,
                abilities,
                revoked,
                live_policy_roots,
                renewal_effective_ends,
                retired,
                modes,
                checked_spaces,
                present_spaces,
            },
            lock_aliases,
            replayed,
        ))
    }

    /// Returns the subset of `spaces` present in `space` if every requested
    /// space was checked during this snapshot load, or `None` otherwise.
    pub(crate) fn present_if_all_checked(
        &self,
        spaces: &[crate::types::SpaceIdWrap],
    ) -> Option<HashSet<tinycloud_auth::resource::SpaceId>> {
        if spaces
            .iter()
            .all(|space| self.checked_spaces.contains(&space.0))
        {
            Some(
                spaces
                    .iter()
                    .filter(|space| self.present_spaces.contains(&space.0))
                    .map(|space| space.0.clone())
                    .collect(),
            )
        } else {
            None
        }
    }

    /// Returns `Some(true)` if all spaces were checked and present, `Some(false)`
    /// if checked and at least one is missing, or `None` if not checked.
    pub(crate) fn all_spaces_present(
        &self,
        spaces: &[tinycloud_auth::resource::SpaceId],
    ) -> Option<bool> {
        if spaces
            .iter()
            .all(|space| self.checked_spaces.contains(space))
        {
            Some(
                spaces
                    .iter()
                    .all(|space| self.present_spaces.contains(space)),
            )
        } else {
            None
        }
    }

    /// TC-3810: side-table delegation mode for any delegation in the loaded
    /// closure (or fail-closed derived from stored bytes when unmarked).
    pub(crate) fn delegation_mode(
        &self,
        id: &Hash,
    ) -> Option<delegation_mode::StoredDelegationMode> {
        self.modes.get(id).copied()
    }

    /// TC-3443: when `did` was retired, if its retire row is live at `now`.
    pub(crate) fn retired_at(
        &self,
        did: &str,
        now: time::OffsetDateTime,
    ) -> Option<time::OffsetDateTime> {
        self.retired
            .get(did)
            .filter(|(_, expires_at)| *expires_at > now)
            .map(|(retired_at, _)| *retired_at)
    }

    pub(crate) fn effective_expiry(&self, id: &Hash) -> Option<i64> {
        self.renewal_effective_ends.get(id).copied()
    }

    pub(crate) fn delegation(&self, id: &Hash) -> Option<&delegation::Model> {
        self.delegations.get(id)
    }

    /// Persisted ability/caveat rows for any proof in the loaded closure.
    pub(crate) fn abilities(&self, id: &Hash) -> &[abilities::Model] {
        self.abilities.get(id).map(Vec::as_slice).unwrap_or(&[])
    }

    pub(crate) fn parents(&self, id: &Hash) -> &[Hash] {
        self.parents.get(id).map(Vec::as_slice).unwrap_or(&[])
    }

    pub(crate) fn is_parentless(&self, id: &Hash) -> bool {
        self.delegations.contains_key(id) && self.parents.get(id).is_none_or(Vec::is_empty)
    }

    /// Every proof's ability rows, moved out of a graph that is done with
    /// authorization (TC-3739).
    pub(crate) fn into_abilities(self) -> HashMap<Hash, Vec<abilities::Model>> {
        self.abilities
    }

    /// Whether one cited proof reaches an explicitly recognized authority
    /// through nodes whose abilities all cover the invoked capability.
    /// Results are memoized across branches and cited proofs; cycles, missing
    /// rows and budget overflow fail closed.
    pub(crate) fn has_covering_chain(
        &self,
        starts: impl IntoIterator<Item = Hash>,
        covers: impl Fn(&delegation::Model, &abilities::Model) -> bool,
        is_authority: impl Fn(&delegation::Model) -> bool,
    ) -> bool {
        fn visit<
            F: Fn(&delegation::Model, &abilities::Model) -> bool,
            A: Fn(&delegation::Model) -> bool,
        >(
            graph: &AuthGraphSnapshot,
            id: Hash,
            covers: &F,
            is_authority: &A,
            memo: &mut HashMap<Hash, bool>,
            visiting: &mut HashSet<Hash>,
        ) -> bool {
            if let Some(&valid) = memo.get(&id) {
                return valid;
            }
            if visiting.contains(&id) || memo.len() + visiting.len() >= MAX_CHAIN_TRAVERSAL_NODES {
                return false;
            }
            visiting.insert(id);
            let valid = if let Some(row) = graph.delegation(&id) {
                graph
                    .abilities(&id)
                    .iter()
                    .any(|ability| covers(row, ability))
                    && (is_authority(row)
                        || graph.parents.get(&id).is_some_and(|parents| {
                            parents.iter().any(|parent| {
                                visit(graph, *parent, covers, is_authority, memo, visiting)
                            })
                        }))
            } else {
                false
            };
            visiting.remove(&id);
            memo.insert(id, valid);
            valid
        }

        let mut memo = HashMap::new();
        let mut visiting = HashSet::new();
        starts
            .into_iter()
            .any(|id| visit(self, id, &covers, &is_authority, &mut memo, &mut visiting))
    }

    /// Require an explicit positive endpoint; parentless authority is not an
    /// outside-reader proof. Every selected node must be covered and allowed.
    pub(crate) fn has_covering_path_to(
        &self,
        starts: impl IntoIterator<Item = Hash>,
        covers: impl Fn(&abilities::Model) -> bool,
        allowed: impl Fn(&delegation::Model) -> bool,
        endpoint: impl Fn(&delegation::Model) -> bool,
    ) -> bool {
        fn visit<
            F: Fn(&abilities::Model) -> bool,
            A: Fn(&delegation::Model) -> bool,
            E: Fn(&delegation::Model) -> bool,
        >(
            graph: &AuthGraphSnapshot,
            id: Hash,
            covers: &F,
            allowed: &A,
            endpoint: &E,
            memo: &mut HashMap<Hash, bool>,
            visiting: &mut HashSet<Hash>,
        ) -> Option<bool> {
            if visiting.contains(&id) || memo.len() + visiting.len() >= MAX_CHAIN_TRAVERSAL_NODES {
                return None;
            }
            if let Some(result) = memo.get(&id) {
                return Some(*result);
            }
            let row = graph.delegation(&id)?;
            if graph.is_revoked(&id) || !allowed(row) || !graph.abilities(&id).iter().any(covers) {
                return Some(false);
            }
            if endpoint(row) {
                return Some(true);
            }
            visiting.insert(id);
            let mut found = false;
            for parent in graph.parents.get(&id).map(Vec::as_slice).unwrap_or(&[]) {
                // Evaluate every eligible branch so a cycle cannot be hidden
                // by an earlier successful branch.
                found |= visit(graph, *parent, covers, allowed, endpoint, memo, visiting)?;
            }
            visiting.remove(&id);
            memo.insert(id, found);
            Some(found)
        }
        let mut memo = HashMap::new();
        let mut visiting = HashSet::new();
        let mut found = false;
        for start in starts {
            match visit(
                self,
                start,
                &covers,
                &allowed,
                &endpoint,
                &mut memo,
                &mut visiting,
            ) {
                Some(result) => found |= result,
                None => return false,
            }
        }
        found
    }

    pub(crate) fn is_revoked(&self, id: &Hash) -> bool {
        self.revoked.contains(id)
    }

    /// `start` followed by its ancestors, walked with the same stack order
    /// as `revocation::ancestor_chain_ids`, without touching the database.
    pub(crate) fn chain_ids_from(&self, start: &Hash) -> Vec<Hash> {
        let mut frontier = vec![*start];
        let mut visited = HashSet::new();
        let mut ordered = Vec::new();
        while let Some(current) = frontier.pop() {
            if !visited.insert(current) {
                continue;
            }
            ordered.push(current);
            for parent in self.parents.get(&current).map(Vec::as_slice).unwrap_or(&[]) {
                if !visited.contains(parent) && !frontier.contains(parent) {
                    frontier.push(*parent);
                }
            }
        }
        ordered
    }

    /// The latest signed start time of `start` and its ancestors: none of them
    /// is in force before it. `None` when no delegation in the chain has one.
    pub(crate) fn latest_start(&self, start: &Hash) -> Option<time::OffsetDateTime> {
        self.chain_ids_from(start)
            .iter()
            .filter_map(|id| self.delegation(id)?.not_before)
            .max()
    }

    /// Whether a direct parent of `start` is revoked.
    pub(crate) fn has_revoked_parent(&self, start: &Hash) -> bool {
        self.parents
            .get(start)
            .is_some_and(|parents| parents.iter().any(|parent| self.revoked.contains(parent)))
    }

    /// First revoked strict ancestor of `start`, as a CID string.
    pub(crate) fn first_revoked_ancestor(&self, start: &Hash) -> Option<String> {
        self.chain_ids_from(start)
            .into_iter()
            .skip(1)
            .find(|ancestor| self.revoked.contains(ancestor))
            .map(|ancestor| ancestor.to_cid(0x55).to_string())
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn postgres_snapshot_literal_anchor_returns_only_graph_rows() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_snapshot_literal_anchor_returns_only_graph_rows",
        )
        .await
        else {
            return;
        };
        actor::ActiveModel {
            id: Set("did:key:actor".to_string()),
        }
        .insert(&fixture.conn)
        .await
        .unwrap();
        let ids = insert_chain(&fixture.conn, "literal-anchor", 2).await;
        for roots in [vec![ids[0]], vec![hash(b"missing-anchor-root")]] {
            let statement = DbBackend::Postgres.build(&snapshot_query(&roots));
            assert!(statement.sql.contains("WHERE 1 = 0"));
            let rows = fixture.conn.query_all(statement).await.unwrap();
            assert_eq!(rows.is_empty(), roots[0] != ids[0]);
            for row in rows {
                assert_ne!(row.try_get::<i32>("", "kind").unwrap(), 4);
            }
            let actual = AuthGraphSnapshot::load(&fixture.conn, &roots)
                .await
                .unwrap();
            let expected = load_sequential(&fixture.conn, &roots).await.unwrap();
            assert_snapshot_matches_legacy(&actual, &expected);
        }
    }

    #[test]
    fn renewal_extension_can_exceed_signed_expiry_but_not_ancestor_end() {
        assert_eq!(cap_effective_end(100, Some(200), &[250]), 200);
        assert_eq!(cap_effective_end(100, Some(200), &[150]), 150);
    }
    use super::*;
    use crate::hash::hash;
    use crate::migrations::Migrator;
    use crate::models::actor;
    use crate::types::{Caveats, Facts};
    use sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ConnectOptions, Database, DatabaseConnection,
        DbBackend, EntityTrait, QueryFilter, Statement, Value,
    };
    use sea_orm_migration::MigratorTrait;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use time::OffsetDateTime;

    async fn counted_database() -> (DatabaseConnection, Arc<AtomicUsize>) {
        let mut db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        actor::ActiveModel {
            id: Set("did:key:actor".to_string()),
        }
        .insert(&db)
        .await
        .unwrap();
        let counter = Arc::new(AtomicUsize::new(0));
        let query_counter = Arc::clone(&counter);
        db.set_metric_callback(move |_info| {
            query_counter.fetch_add(1, Ordering::SeqCst);
        });
        (db, counter)
    }

    fn db_datetime(unix: i64) -> time::PrimitiveDateTime {
        let utc = OffsetDateTime::from_unix_timestamp(unix)
            .unwrap()
            .to_offset(time::UtcOffset::UTC);
        utc.date().with_time(utc.time())
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_snapshot_renewal(
        db: &DatabaseConnection,
        original: Hash,
        lease: Hash,
        ancestor: Hash,
        original_end: i64,
        ancestor_end: i64,
        now: i64,
        broken_predecessor: bool,
    ) -> (String, String, u64) {
        let backend = DbBackend::Sqlite;
        let (renewer_did, epoch, audience) = crate::renewal::renewal_identity_from_seed([7; 32]);
        let stable_node_did = "did:key:stable-node".to_owned();
        let signer =
            crate::renewal::RenewalSigner::from_seed([7; 32], stable_node_did.clone(), epoch);
        for (id, expiry) in [
            (original, original_end),
            (lease, now + 5_000),
            (ancestor, ancestor_end),
        ] {
            db.execute(Statement::from_sql_and_values(
                backend,
                "INSERT INTO delegation (id, delegator, delegatee, expiry, issued_at, not_before, facts, serialization, serialization_format) VALUES ($1,'did:key:actor','did:key:actor',$2,NULL,NULL,NULL,$3,0)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(id)))),
                    Value::TimeDateTime(Some(Box::new(db_datetime(expiry)))),
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(id)))),
                ],
            )).await.unwrap();
            db.execute(Statement::from_sql_and_values(
                backend,
                "INSERT INTO delegation_cid_alias (id, canonical, encrypted) VALUES ($1,$1,FALSE)",
                [Value::Bytes(Some(Box::new(Vec::<u8>::from(id))))],
            ))
            .await
            .unwrap();
            db.execute(Statement::from_sql_and_values(
                backend,
                "INSERT INTO delegation_mode (delegation_id, mode) VALUES ($1,'attenuable')",
                [Value::Bytes(Some(Box::new(Vec::<u8>::from(id))))],
            ))
            .await
            .unwrap();
        }
        for child in [original, lease] {
            db.execute(Statement::from_sql_and_values(
                backend,
                "INSERT INTO parent_delegation (parent, child) VALUES ($1,$2)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(ancestor)))),
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(child)))),
                ],
            ))
            .await
            .unwrap();
        }
        db.execute(Statement::from_sql_and_values(
            backend,
            "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) VALUES ($1,$2,'active',1,'did:key:actor',$3,$4,$5,$6,5000,$7)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
                Value::String(Some(Box::new(renewer_did.clone()))),
                Value::BigInt(Some(epoch as i64)),
                Value::TimeDateTime(Some(Box::new(db_datetime(now + 5_000)))),
                Value::TimeDateTime(Some(Box::new(db_datetime(original_end)))),
                Value::Bytes(Some(Box::new(audience.to_vec()))),
            ],
        )).await.unwrap();
        let original_cid = original.to_cid(0x55).to_string();
        let lease_cid = lease.to_cid(0x55).to_string();
        let mut previous = if broken_predecessor {
            hash(b"orphan-predecessor")
        } else {
            lease
        };
        for end in [now + 1_100, now + 1_200] {
            let end_text = OffsetDateTime::from_unix_timestamp(end)
                .unwrap()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap();
            let (bytes, signature, _) = signer
                .sign_stamp(
                    &original_cid,
                    &lease_cid,
                    1,
                    &previous.to_cid(0x55).to_string(),
                    &end_text,
                )
                .unwrap();
            let stamp_hash = hash(&bytes);
            db.execute(Statement::from_sql_and_values(
                backend,
                "INSERT INTO renewal_stamp (cid, original_canonical, lease_cid, generation, previous_stamp_cid, renewer_epoch, new_end, signed_bytes, signature, replay_hash) VALUES ($1,$2,$3,1,$4,$5,$6,$7,$8,$9)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(stamp_hash)))),
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(previous)))),
                    Value::BigInt(Some(epoch as i64)),
                    Value::TimeDateTime(Some(Box::new(db_datetime(end)))),
                    Value::Bytes(Some(Box::new(bytes.clone()))),
                    Value::Bytes(Some(Box::new(signature))),
                    Value::Bytes(Some(Box::new(hash(&bytes).as_ref().to_vec()))),
                ],
            )).await.unwrap();
            previous = stamp_hash;
        }
        (stable_node_did, renewer_did, epoch)
    }
    #[tokio::test]
    async fn account_candidate_sql_keeps_history_and_excludes_ineligible_leases() {
        let (db, _) = counted_database().await;
        let mut roots = Vec::new();
        let mut identity = None;
        for case in [
            "valid",
            "stopped",
            "generation",
            "expired",
            "renewer",
            "epoch",
            "parent",
            "signature",
        ] {
            let original = hash(format!("tc4046-{case}-original").as_bytes());
            let lease = hash(format!("tc4046-{case}-lease").as_bytes());
            let ancestor = hash(format!("tc4046-{case}-parent").as_bytes());
            let (stable_node_did, renewer_did, epoch) =
                insert_snapshot_renewal(&db, original, lease, ancestor, 2_000, 2_250, 1_000, false)
                    .await;
            identity = Some(crate::renewal::RenewalNodeIdentity {
                stable_node_did,
                renewer_did,
                epoch,
            });
            roots.push(original);
            let change = match case {
                "stopped" => Some("state = 'stopped'"),
                "generation" => Some("generation = 2"),
                "expired" => Some("lease_expiry = '1970-01-01 00:35:50'"),
                "renewer" => Some("renewer_did = 'did:key:old-renewer'"),
                "epoch" => Some("renewer_epoch = 2"),
                _ => None,
            };
            if let Some(change) = change {
                db.execute(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    format!("UPDATE renewal_lease SET {change} WHERE lease_cid = $1"),
                    [Value::Bytes(Some(Box::new(Vec::<u8>::from(lease))))],
                ))
                .await
                .unwrap();
            }
            if case == "parent" {
                revocation::ActiveModel {
                    id: Set(hash(b"tc4046-revoked-lease-parent")),
                    revoker: Set("did:key:actor".to_owned()),
                    revoked: Set(ancestor),
                    serialization: Set(vec![1]),
                    revoked_at: Set(None),
                }
                .insert(&db)
                .await
                .unwrap();
            }
            if case == "signature" {
                db.execute(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    "UPDATE renewal_stamp SET signature = $1 WHERE lease_cid = $2",
                    [
                        Value::Bytes(Some(Box::new(vec![0; 64]))),
                        Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
                    ],
                ))
                .await
                .unwrap();
            }
        }
        let identity = identity.unwrap();
        let rows = db
            .query_all(
                DbBackend::Sqlite.build(&account_renewal_rows_query(&identity, db_datetime(2_150))),
            )
            .await
            .unwrap();
        // Includes the expired predecessor of every eligible lease, stopped
        // leases, old generations, and invalid signatures (fail closed later).
        assert_eq!(rows.len(), 8);
        let snapshot = AuthGraphSnapshot::load_with_renewal_identity(
            &db,
            &roots,
            &identity.stable_node_did,
            &identity.renewer_did,
            identity.epoch,
            2_150,
        )
        .await
        .unwrap();
        let ends = account_effective_ends(
            &db,
            &snapshot.parents,
            &snapshot.delegations,
            &snapshot.revoked,
            Some(&identity),
            2_150,
        )
        .await
        .unwrap();
        for root in &roots {
            assert_eq!(
                ends.get(root).copied(),
                snapshot.effective_expiry(root),
                "{root:?}"
            );
        }
        assert_eq!(ends.get(&roots[0]), Some(&2_200));
        assert_eq!(
            ends.get(&roots[7]),
            None,
            "invalid signature must not fall back to signed expiry"
        );
    }

    #[tokio::test]
    async fn snapshot_verifies_stamp_history_caps_expiry_and_fails_closed() {
        let (db, counter) = counted_database().await;
        let original = hash(b"snapshot-renewal-original");
        let lease = hash(b"snapshot-renewal-lease");
        let ancestor = hash(b"snapshot-renewal-ancestor");
        let (stable_did, renewer_did, epoch) =
            insert_snapshot_renewal(&db, original, lease, ancestor, 2_000, 2_250, 1_000, false)
                .await;
        assert_ne!(stable_did, renewer_did);
        let before = counter.load(Ordering::SeqCst);
        let snapshot = AuthGraphSnapshot::load_with_renewal_identity(
            &db,
            &[original],
            &stable_did,
            &renewer_did,
            epoch,
            2_150,
        )
        .await
        .unwrap();
        // The predecessor ends at 2_100, before verifier time 2_150.
        assert_eq!(counter.load(Ordering::SeqCst) - before, 1);
        assert_eq!(snapshot.effective_expiry(&original), Some(2_200));
        assert!(snapshot.effective_expiry(&original).unwrap() > 2_000);
        assert!(snapshot.effective_expiry(&original).unwrap() <= 2_250);

        let wrong_epoch = AuthGraphSnapshot::load_with_renewal_identity(
            &db,
            &[original],
            &stable_did,
            &renewer_did,
            epoch.wrapping_add(1),
            2_150,
        )
        .await
        .unwrap();
        assert_eq!(wrong_epoch.effective_expiry(&original), Some(2_000));

        revocation::ActiveModel {
            id: Set(hash(b"snapshot-renewal-revoke")),
            revoker: Set("did:key:actor".to_owned()),
            revoked: Set(lease),
            serialization: Set(vec![1]),
            revoked_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        let revoked = AuthGraphSnapshot::load_with_renewal_identity(
            &db,
            &[original],
            &stable_did,
            &renewer_did,
            epoch,
            2_150,
        )
        .await
        .unwrap();
        assert_eq!(revoked.effective_expiry(&original), Some(2_000));

        let (orphan_db, _) = counted_database().await;
        let original = hash(b"snapshot-renewal-orphan-original");
        let lease = hash(b"snapshot-renewal-orphan-lease");
        let ancestor = hash(b"snapshot-renewal-orphan-ancestor");
        let (stable_did, renewer_did, epoch) = insert_snapshot_renewal(
            &orphan_db, original, lease, ancestor, 2_000, 2_250, 1_000, true,
        )
        .await;
        let orphan = AuthGraphSnapshot::load_with_renewal_identity(
            &orphan_db,
            &[original],
            &stable_did,
            &renewer_did,
            epoch,
            2_150,
        )
        .await
        .unwrap();
        assert_eq!(orphan.effective_expiry(&original), None);
    }

    /// A lease and its stamps are keyed by the stored id of the original they
    /// renew. When the original's canonical hash differs from its id (a high-S
    /// ECDSA delegation), its renewal still extends it.
    #[tokio::test]
    async fn snapshot_renews_an_original_whose_canonical_differs_from_its_id() {
        let (db, _) = counted_database().await;
        let original = hash(b"snapshot-renewal-high-s-original");
        let lease = hash(b"snapshot-renewal-high-s-lease");
        let ancestor = hash(b"snapshot-renewal-high-s-ancestor");
        let (stable_did, renewer_did, epoch) =
            insert_snapshot_renewal(&db, original, lease, ancestor, 2_000, 2_250, 1_000, false)
                .await;
        db.execute(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "UPDATE delegation_cid_alias SET canonical = $1 WHERE id = $2",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(hash(
                    b"snapshot-renewal-low-s-original",
                ))))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
            ],
        ))
        .await
        .unwrap();
        let snapshot = AuthGraphSnapshot::load_with_renewal_identity(
            &db,
            &[original],
            &stable_did,
            &renewer_did,
            epoch,
            2_150,
        )
        .await
        .unwrap();
        assert_eq!(snapshot.effective_expiry(&original), Some(2_200));
    }

    #[tokio::test]
    async fn invocation_accepts_active_renewal_after_original_signed_expiry() {
        let (db, _) = counted_database().await;
        let original = hash(b"snapshot-invocation-renewed-original");
        let lease = hash(b"snapshot-invocation-renewed-lease");
        let ancestor = hash(b"snapshot-invocation-renewed-ancestor");
        let holder = "did:key:renewed-holder";
        let (stable_did, renewer_did, epoch) =
            insert_snapshot_renewal(&db, original, lease, ancestor, 2_000, 2_250, 1_000, false)
                .await;
        actor::ActiveModel {
            id: Set(holder.to_owned()),
        }
        .insert(&db)
        .await
        .unwrap();
        db.execute(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "UPDATE delegation SET delegatee = $1 WHERE id = $2",
            [
                Value::String(Some(Box::new(holder.to_owned()))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
            ],
        ))
        .await
        .unwrap();
        for id in [original, ancestor] {
            db.execute(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "INSERT INTO ability (delegation, resource, ability, caveats) VALUES ($1,$2,$3,$4)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(id)))),
                    Value::String(Some(Box::new("tinycloud:key:actor:files/kv".to_owned()))),
                    Value::String(Some(Box::new("tinycloud.kv/get".to_owned()))),
                    Value::Json(Some(Box::new(serde_json::json!({})))),
                ],
            ))
            .await
            .unwrap();
        }
        let capability = crate::util::Capability {
            resource: "tinycloud:key:actor:files/kv/doc".parse().unwrap(),
            ability: "tinycloud.kv/get".to_owned().try_into().unwrap(),
            caveats: Caveats::default(),
        };
        let signed_only_graph = AuthGraphSnapshot::load(&db, &[original]).await.unwrap();
        assert!(crate::models::invocation::authorize_holder_with_graph(
            &db,
            holder,
            std::slice::from_ref(&capability),
            &[original.to_cid(0x55)],
            OffsetDateTime::from_unix_timestamp(2_150).unwrap(),
            &signed_only_graph,
        )
        .await
        .is_err());

        let graph = AuthGraphSnapshot::load_with_renewal_identity(
            &db,
            &[original],
            &stable_did,
            &renewer_did,
            epoch,
            2_150,
        )
        .await
        .unwrap();
        crate::models::invocation::authorize_holder_with_graph(
            &db,
            holder,
            &[capability],
            &[original.to_cid(0x55)],
            OffsetDateTime::from_unix_timestamp(2_150).unwrap(),
            &graph,
        )
        .await
        .unwrap();
    }
    // Frozen pre-batch implementation used only to compare complete snapshots.
    async fn load_sequential<C: ConnectionTrait>(
        db: &C,
        roots: &[Hash],
    ) -> Result<AuthGraphSnapshot, ChainTraversalError> {
        let (nodes, parents) = load_closure_edges(db, roots).await?;
        if nodes.is_empty() {
            return Ok(AuthGraphSnapshot {
                parents,
                delegations: HashMap::new(),
                abilities: HashMap::new(),
                revoked: HashSet::new(),
                live_policy_roots: HashSet::new(),
                renewal_effective_ends: HashMap::new(),
                retired: HashMap::new(),
                modes: HashMap::new(),
                checked_spaces: HashSet::new(),
                present_spaces: HashSet::new(),
            });
        }
        let delegations: HashMap<Hash, delegation::Model> = delegation::Entity::find()
            .filter(delegation::Column::Id.is_in(nodes.iter().copied()))
            .all(db)
            .await?
            .into_iter()
            .map(|row| (row.id, row))
            .collect();
        let principals: HashSet<String> = delegations
            .values()
            .flat_map(|row| [row.delegator.clone(), row.delegatee.clone()])
            .collect();
        let retired = session_retire::Entity::find()
            .filter(session_retire::Column::Did.is_in(principals))
            .all(db)
            .await?
            .into_iter()
            .map(|row| (row.did, (row.retired_at, row.expires_at)))
            .collect();
        let mut ability_rows: HashMap<Hash, Vec<abilities::Model>> = HashMap::new();
        for row in abilities::Entity::find()
            .filter(abilities::Column::Delegation.is_in(nodes.iter().copied()))
            .all(db)
            .await?
        {
            ability_rows.entry(row.delegation).or_default().push(row);
        }
        // Compare the old loader's rows under the new explicit order, rather
        // than accidentally pinning one backend's unspecified row order.
        sort_abilities(&mut ability_rows);
        // Main's sequential TC-1071 semantics: revocations under any
        // persisted encoding of a delegation apply to every encoding.
        let revoked = revocation::effective_rows(db, &nodes)
            .await?
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let stored_modes: HashMap<Hash, delegation_mode::StoredDelegationMode> =
            delegation_mode::Entity::find()
                .filter(delegation_mode::Column::DelegationId.is_in(nodes.iter().copied()))
                .all(db)
                .await?
                .into_iter()
                .map(|row| {
                    (
                        row.delegation_id,
                        delegation_mode::StoredDelegationMode::from_db_str(&row.mode),
                    )
                })
                .collect();
        let modes: HashMap<Hash, delegation_mode::StoredDelegationMode> = delegations
            .iter()
            .map(|(id, row)| {
                let mode = stored_modes.get(id).copied().unwrap_or_else(|| {
                    delegation_mode::derive_when_unmarked(
                        *id,
                        &row.serialization,
                        row.serialization_format,
                        None,
                    )
                });
                (*id, mode)
            })
            .collect();
        Ok(AuthGraphSnapshot {
            parents,
            delegations,
            abilities: ability_rows,
            revoked,
            live_policy_roots: HashSet::new(),
            renewal_effective_ends: HashMap::new(),
            retired,
            modes,
            checked_spaces: HashSet::new(),
            present_spaces: HashSet::new(),
        })
    }

    fn assert_snapshot_matches_legacy(actual: &AuthGraphSnapshot, expected: &AuthGraphSnapshot) {
        let mut actual = (*actual).clone();
        actual.renewal_effective_ends.clear();
        assert_eq!(actual, *expected);
    }
    #[tokio::test]
    async fn snapshot_load_is_one_round_trip_and_matches_sequential() {
        let (db, counter) = counted_database().await;

        let ids = insert_chain(&db, "one-trip", 2).await;
        let expected = load_sequential(&db, &[ids[0]]).await.unwrap();
        let before = counter.load(Ordering::SeqCst);
        let actual = AuthGraphSnapshot::load(&db, &[ids[0]]).await.unwrap();
        assert_snapshot_matches_legacy(&actual, &expected);
        assert_eq!(counter.load(Ordering::SeqCst) - before, 1);
    }

    async fn assert_fixture_equivalence(db: &DatabaseConnection) {
        actor::ActiveModel {
            id: Set("did:key:actor".to_string()),
        }
        .insert(db)
        .await
        .unwrap();
        actor::ActiveModel {
            id: Set("did:key:alias".to_string()),
        }
        .insert(db)
        .await
        .unwrap();
        let ids = insert_chain(db, "cross-backend", 3).await;
        let alias = hash(b"cross-backend-alias");
        insert_delegation(db, alias).await;
        insert_edge(db, alias, ids[2]).await;
        insert_edge(db, ids[0], ids[2]).await;

        let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
        let mut windowed: delegation::ActiveModel = delegation::Entity::find_by_id(ids[1])
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .into();
        windowed.delegator = Set("did:key:alias".to_string());
        windowed.issued_at = Set(Some(now - time::Duration::hours(1)));
        windowed.not_before = Set(Some(now - time::Duration::minutes(15)));
        windowed.expiry = Set(Some(now + time::Duration::hours(1)));
        windowed.facts = Set(Some(Facts(
            [(
                "alias".to_string(),
                serde_json::json!({"principal": "did:key:alias"}),
            )]
            .into(),
        )));
        windowed.update(db).await.unwrap();

        // Deliberately insert away from canonical `(resource, ability)` order.
        // A one-ability fixture cannot detect changed rejection-reason order.
        for id in [ids[0], ids[2], alias] {
            for (index, action) in ["put", "get", "list", "del"].iter().enumerate() {
                for suffix in ["z", "b", "a"] {
                    abilities::ActiveModel {
                        delegation: Set(id),
                        resource: Set(format!("tinycloud:key:actor:files/kv/{suffix}")
                            .parse()
                            .unwrap()),
                        ability: Set(format!("tinycloud.kv/{action}").try_into().unwrap()),
                        caveats: Set(Caveats(
                            [("limit".to_string(), serde_json::json!({"max": index + 1}))].into(),
                        )),
                    }
                    .insert(db)
                    .await
                    .unwrap();
                }
            }
        }
        revocation::ActiveModel {
            id: Set(hash(b"cross-backend-revocation")),
            revoker: Set("did:key:actor".to_string()),
            revoked: Set(ids[2]),
            serialization: Set(b"revoked".to_vec()),
            revoked_at: Set(Some(now)),
        }
        .insert(db)
        .await
        .unwrap();

        for roots in [
            vec![ids[0]],
            vec![alias, ids[0], alias],
            vec![hash(b"missing-proof"), ids[1]],
        ] {
            let before = load_sequential(db, &roots).await.unwrap();
            let after = AuthGraphSnapshot::load(db, &roots).await.unwrap();
            assert_snapshot_matches_legacy(&after, &before);
        }
        assert_eq!(
            AuthGraphSnapshot::load(db, &[]).await.unwrap(),
            load_sequential(db, &[]).await.unwrap()
        );
    }

    async fn assert_canonical_caveat_reason(db: &DatabaseConnection) {
        let id = hash(b"canonical-overlapping-caveats");
        delegation::ActiveModel {
            id: Set(id),
            delegator: Set("did:key:actor".to_string()),
            delegatee: Set("did:key:alias".to_string()),
            expiry: Set(None),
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
        let sql_caveats = Caveats(
            [(
                "0".to_string(),
                serde_json::json!({
                    "mode": "constrained-statements",
                    "readOnly": true,
                    "statements": [
                        {"name": "get", "sql": "SELECT 1", "fixedParams": []}
                    ]
                }),
            )]
            .into(),
        );
        for (resource, caveats) in [
            (
                "tinycloud:key:actor:files/kv",
                Caveats([("tenant".to_string(), serde_json::json!("a"))].into()),
            ),
            ("tinycloud:key:actor:files/kv/doc", sql_caveats.clone()),
        ] {
            abilities::ActiveModel {
                delegation: Set(id),
                resource: Set(resource.parse().unwrap()),
                ability: Set("tinycloud.kv/get".to_string().try_into().unwrap()),
                caveats: Set(caveats),
            }
            .insert(db)
            .await
            .unwrap();
        }
        let snapshot = AuthGraphSnapshot::load(db, &[id]).await.unwrap();
        let rows = snapshot.abilities(&id);
        assert_eq!(rows.len(), 2);
        assert!(
            rows[0].resource < rows[1].resource,
            "canonical resource order"
        );

        let capability = crate::util::Capability {
            resource: "tinycloud:key:actor:files/kv/doc".parse().unwrap(),
            ability: "tinycloud.kv/get".to_string().try_into().unwrap(),
            caveats: Caveats::default(),
        };
        let parent = id.to_cid(0x55);
        let err = crate::models::invocation::authorize_holder(
            db,
            "did:key:alias",
            std::slice::from_ref(&capability),
            &[parent],
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                crate::models::invocation::Error::InvalidInvocation(
                    crate::models::invocation::InvocationError::CaveatsNotContained(reason)
                ) if reason == "containment-caveat-required"
            ),
            "unexpected canonical rejection: {err:?}"
        );

        // A matching constrained caveat still authorizes; sorting changes
        // only which diagnostic wins if *all* candidates reject.
        crate::models::invocation::authorize_holder(
            db,
            "did:key:alias",
            &[crate::util::Capability {
                caveats: sql_caveats,
                ..capability
            }],
            &[parent],
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();
    }

    async fn assert_closure_limit(db: &DatabaseConnection) {
        for size in [MAX_CHAIN_TRAVERSAL_NODES + 1, MAX_CHAIN_TRAVERSAL_NODES + 2] {
            let ids = insert_chain(db, &format!("too-deep-{size}"), size - 1).await;
            assert!(matches!(
                AuthGraphSnapshot::load(db, &[ids[0]]).await,
                Err(ChainTraversalError::LimitExceeded)
            ));
        }

        let ids = insert_chain(db, "boundary", MAX_CHAIN_TRAVERSAL_NODES - 1).await;
        let snapshot = AuthGraphSnapshot::load(db, &[ids[0]]).await.unwrap();
        assert_eq!(
            snapshot.chain_ids_from(&ids[0]).len(),
            MAX_CHAIN_TRAVERSAL_NODES
        );
        assert!(
            snapshot.delegation(ids.last().unwrap()).is_some(),
            "the 64th node must not be silently truncated"
        );
        assert_snapshot_matches_legacy(&snapshot, &load_sequential(db, &[ids[0]]).await.unwrap());
    }

    async fn insert_alias(db: &DatabaseConnection, id: Hash, canonical: Hash) {
        delegation_cid_alias::ActiveModel {
            id: Set(id),
            canonical: Set(canonical),
            encrypted: Set(false),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn insert_revocation(db: &DatabaseConnection, id: Hash, target: Hash) {
        revocation::ActiveModel {
            id: Set(id),
            revoker: Set("did:key:actor".to_string()),
            revoked: Set(target),
            serialization: Set(id.as_ref().to_vec()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
        }
        .insert(db)
        .await
        .unwrap();
    }

    /// TC-1071: a revocation names one stored encoding; every other stored
    /// encoding with the same canonical identity is revoked too. The batched
    /// snapshot must refuse exactly where `revocation::effective_rows` does.
    async fn assert_alias_revocation_refused(db: &DatabaseConnection) {
        let ids = insert_chain(db, "alias-revoked", 2).await;
        let other = hash(b"alias-revoked-other-encoding");
        insert_delegation(db, other).await;
        let canonical = hash(b"alias-revoked-canonical");
        insert_alias(db, ids[1], canonical).await;
        insert_alias(db, other, canonical).await;
        insert_revocation(db, hash(b"alias-revoked-revocation"), other).await;

        assert!(revocation::is_revoked(db, &ids[1]).await.unwrap());
        let snapshot = AuthGraphSnapshot::load(db, &[ids[0]]).await.unwrap();
        assert!(
            snapshot.is_revoked(&ids[1]),
            "batched snapshot missed a revocation under another encoding"
        );
        assert_eq!(
            snapshot.first_revoked_ancestor(&ids[0]),
            Some(ids[1].to_cid(0x55).to_string())
        );
        assert_snapshot_matches_legacy(&snapshot, &load_sequential(db, &[ids[0]]).await.unwrap());
        let cited = AuthGraphSnapshot::load(db, &[ids[1]]).await.unwrap();
        assert!(cited.is_revoked(&ids[1]));
        assert!(!cited.is_revoked(&ids[2]));
    }

    /// Seeded property check: over random DAGs with mixed alias groups,
    /// revocations of cited and uncited encodings, and expired delegations,
    /// the production batched decision equals the decision computed from the
    /// sequential `effective_rows` snapshot and the per-node DB lookups.
    async fn assert_batched_matches_sequential_decisions(
        db: &DatabaseConnection,
        backend: &str,
        cases: u64,
    ) {
        use rand::{rngs::StdRng, Rng, SeedableRng};
        let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
        let capability = crate::util::Capability {
            resource: "tinycloud:key:actor:files/kv/doc".parse().unwrap(),
            ability: "tinycloud.kv/get".to_string().try_into().unwrap(),
            caveats: Caveats::default(),
        };
        let (mut alias_refusals, mut accepted, mut refused) = (0, 0, 0);
        for case in 0..cases {
            let seed = 0x7c73_5000 + case;
            let mut rng = StdRng::seed_from_u64(seed);
            let tag = format!("prop-{backend}-{seed}");
            let node = |kind: &str, index: usize| hash(format!("{tag}-{kind}-{index}").as_bytes());
            let count = rng.gen_range(1..=6);
            let ids: Vec<Hash> = (0..count).map(|index| node("delegation", index)).collect();
            // Other stored encodings of a canonical delegation; never cited.
            let encodings: Vec<Hash> = (0..rng.gen_range(0..=3))
                .map(|index| node("encoding", index))
                .collect();
            let canonicals = [node("canonical", 0), node("canonical", 1)];
            for id in ids.iter().chain(&encodings) {
                let expiry = match rng.gen_range(0..4) {
                    0 => Some(now - time::Duration::minutes(5)),
                    1 => Some(now + time::Duration::hours(1)),
                    _ => None,
                };
                delegation::ActiveModel {
                    id: Set(*id),
                    delegator: Set("did:key:actor".to_string()),
                    delegatee: Set("did:key:alias".to_string()),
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
                    delegation: Set(*id),
                    resource: Set("tinycloud:key:actor:files/kv".parse().unwrap()),
                    ability: Set("tinycloud.kv/get".to_string().try_into().unwrap()),
                    caveats: Set(Caveats::default()),
                }
                .insert(db)
                .await
                .unwrap();
                if rng.gen_bool(0.6) {
                    insert_alias(db, *id, canonicals[rng.gen_range(0..2)]).await;
                }
            }
            for child in 1..count {
                let mut parents = HashSet::new();
                for _ in 0..rng.gen_range(0..=2) {
                    parents.insert(rng.gen_range(0..child));
                }
                for parent in parents {
                    insert_edge(db, ids[child], ids[parent]).await;
                }
            }
            let mut targets = HashSet::new();
            for id in ids.iter().chain(&encodings) {
                if rng.gen_bool(0.2) {
                    targets.insert(*id);
                }
            }
            for (index, target) in targets.iter().enumerate() {
                insert_revocation(db, node("revocation", index), *target).await;
            }

            let mut root_sets: Vec<Vec<Hash>> = ids.iter().map(|id| vec![*id]).collect();
            root_sets.push(ids.clone());
            for roots in root_sets {
                let context = format!("{backend} seed {seed} roots {roots:?}");
                let batched = AuthGraphSnapshot::load(db, &roots).await.unwrap();
                let sequential = load_sequential(db, &roots).await.unwrap();
                assert_snapshot_matches_legacy(&batched, &sequential);
                for root in &roots {
                    let revoked = revocation::is_revoked(db, root).await.unwrap();
                    assert_eq!(batched.is_revoked(root), revoked, "{context}");
                    assert_eq!(
                        batched.first_revoked_ancestor(root).is_some(),
                        revocation::first_revoked_ancestor(db, root)
                            .await
                            .unwrap()
                            .is_some(),
                        "{context}"
                    );
                    if revoked && !targets.contains(root) {
                        alias_refusals += 1;
                    }
                }
                let parents: Vec<_> = roots.iter().map(|id| id.to_cid(0x55)).collect();
                let production = crate::models::invocation::authorize_holder(
                    db,
                    "did:key:alias",
                    std::slice::from_ref(&capability),
                    &parents,
                    now,
                )
                .await;
                let reference = crate::models::invocation::authorize_holder_with_graph(
                    db,
                    "did:key:alias",
                    std::slice::from_ref(&capability),
                    &parents,
                    now,
                    &sequential,
                )
                .await;
                assert_eq!(
                    format!("{production:?}"),
                    format!("{reference:?}"),
                    "{context}"
                );
                if production.is_ok() {
                    accepted += 1;
                } else {
                    refused += 1;
                }
            }
        }
        // The generator must exercise every decision class it claims to.
        assert!(alias_refusals > 0, "{backend}: no alias-only revocation");
        assert!(
            accepted > 0 && refused > 0,
            "{backend}: one-sided decisions"
        );
    }

    #[tokio::test]
    async fn sqlite_snapshot_matches_sequential_for_chains_windows_caveats_revocations_aliases() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        assert_fixture_equivalence(&db).await;
        assert_canonical_caveat_reason(&db).await;
        assert_closure_limit(&db).await;
        assert_alias_revocation_refused(&db).await;
        assert_batched_matches_sequential_decisions(&db, "sqlite", 200).await;
    }

    #[tokio::test]
    async fn postgres_snapshot_matches_sequential_for_chains_windows_caveats_revocations_aliases() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_snapshot_matches_sequential_for_chains_windows_caveats_revocations_aliases",
        )
        .await
        else {
            return;
        };
        assert_fixture_equivalence(&fixture.conn).await;
        assert_canonical_caveat_reason(&fixture.conn).await;
        assert_closure_limit(&fixture.conn).await;
        assert_alias_revocation_refused(&fixture.conn).await;
        assert_batched_matches_sequential_decisions(&fixture.conn, "postgres", 60).await;
    }

    struct MySqlGraphFixture {
        url: String,
        name: String,
    }

    impl Drop for MySqlGraphFixture {
        fn drop(&mut self) {
            let (url, name) = (self.url.clone(), self.name.clone());
            let result = std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        Database::connect(url)
                            .await?
                            .execute(Statement::from_string(
                                DbBackend::MySql,
                                format!("DROP DATABASE IF EXISTS {name}"),
                            ))
                            .await
                            .map(|_| ())
                    })
            })
            .join();
            if !matches!(result, Ok(Ok(()))) {
                eprintln!("failed to drop isolated MySQL graph database {}", self.name);
            }
        }
    }

    #[tokio::test]
    async fn mysql_snapshot_matches_sequential_for_chains_windows_caveats_revocations_aliases() {
        let Ok(url) = std::env::var("TINYCLOUD_TEST_MYSQL_URL") else {
            eprintln!("skipping MySQL graph snapshot equivalence (TINYCLOUD_TEST_MYSQL_URL unset)");
            return;
        };
        let (prefix, _) = url
            .rsplit_once('/')
            .expect("MySQL URL must include a database");
        let name = format!(
            "tc_graph_{}_{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        let admin = Database::connect(url.clone()).await.unwrap();
        admin
            .execute(Statement::from_string(
                DbBackend::MySql,
                format!("CREATE DATABASE {name}"),
            ))
            .await
            .unwrap();
        let _fixture = MySqlGraphFixture {
            url: url.clone(),
            name: name.clone(),
        };
        let db = Database::connect(format!("{prefix}/{name}")).await.unwrap();
        // The full repository migrator predates MySQL's indexed-column length
        // limits. Keep this fixture scoped to the auth-graph model tables
        // rather than changing unrelated migrations for a query equivalence test.
        for ddl in [
            "CREATE TABLE actor (id VARCHAR(191) PRIMARY KEY)",
            "CREATE TABLE delegation (id VARBINARY(34) PRIMARY KEY, delegator VARCHAR(191) NOT NULL, delegatee VARCHAR(191) NOT NULL, expiry DATETIME NULL, issued_at DATETIME NULL, not_before DATETIME NULL, facts JSON NULL, serialization BLOB NOT NULL, serialization_format SMALLINT NOT NULL DEFAULT 0)",
            "CREATE TABLE parent_delegation (child VARBINARY(34) NOT NULL, parent VARBINARY(34) NOT NULL, PRIMARY KEY (parent, child))",
            "CREATE TABLE ability (resource VARCHAR(255) NOT NULL, ability VARCHAR(255) NOT NULL, delegation VARBINARY(34) NOT NULL, caveats JSON NOT NULL, PRIMARY KEY (resource, ability, delegation))",
            "CREATE TABLE revocation (id VARBINARY(34) PRIMARY KEY, revoker VARCHAR(191) NOT NULL, revoked VARBINARY(34) NOT NULL, serialization BLOB NOT NULL, revoked_at DATETIME NULL)",
            "CREATE TABLE delegation_cid_alias (id VARBINARY(64) PRIMARY KEY, canonical VARBINARY(64) NOT NULL, encrypted BOOLEAN NOT NULL, INDEX idx_delegation_cid_alias_canonical (canonical, id))",
            "CREATE TABLE delegation_mode (delegation_id VARBINARY(64) PRIMARY KEY, mode VARCHAR(16) NOT NULL)",
        ] {
            db.execute(Statement::from_string(DbBackend::MySql, ddl.to_string()))
                .await
                .unwrap();
        }
        assert_fixture_equivalence(&db).await;
        assert_canonical_caveat_reason(&db).await;
        assert_closure_limit(&db).await;
        assert_alias_revocation_refused(&db).await;
        assert_batched_matches_sequential_decisions(&db, "mysql", 60).await;
        db.close().await.unwrap();
        admin.close().await.unwrap();
    }

    async fn insert_delegation(db: &DatabaseConnection, id: Hash) {
        delegation::ActiveModel {
            id: Set(id),
            delegator: Set("did:key:actor".to_string()),
            delegatee: Set("did:key:actor".to_string()),
            expiry: Set(None),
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
    }

    async fn insert_edge(db: &DatabaseConnection, child: Hash, parent: Hash) {
        parent_delegations::ActiveModel {
            parent: Set(parent),
            child: Set(child),
        }
        .insert(db)
        .await
        .unwrap();
    }

    /// Linear chain of `depth + 1` delegations; `ids[0]` is the leaf.
    async fn insert_chain(db: &DatabaseConnection, tag: &str, depth: usize) -> Vec<Hash> {
        let ids: Vec<Hash> = (0..=depth)
            .map(|index| hash(format!("{tag}-{index}").as_bytes()))
            .collect();
        for id in &ids {
            insert_delegation(db, *id).await;
        }
        for pair in ids.windows(2) {
            insert_edge(db, pair[0], pair[1]).await;
        }
        ids
    }

    #[tokio::test]
    async fn tc3952_parentless_mode_row_seeds_lock_closure_without_alias() {
        let (db, _) = counted_database().await;
        assert_parentless_mode_row_seeds_lock_closure(&db).await;
        if let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("tc3952_parentless_mode_row").await
        {
            actor::ActiveModel {
                id: Set("did:key:actor".to_owned()),
            }
            .insert(&fixture.conn)
            .await
            .unwrap();
            assert_parentless_mode_row_seeds_lock_closure(&fixture.conn).await;
        }
    }

    async fn assert_parentless_mode_row_seeds_lock_closure(db: &DatabaseConnection) {
        let root = hash(b"mode-only parentless delegation");
        insert_delegation(db, root).await;
        delegation_mode::ActiveModel {
            delegation_id: Set(root),
            mode: Set("invalid".to_owned()),
        }
        .insert(db)
        .await
        .unwrap();

        let closure = load_chain_lock_ids_and_modes(db, &[root]).await.unwrap();
        assert_eq!(closure.nodes, vec![root]);
        assert!(closure.edges.is_empty());
        assert_eq!(
            closure.modes.get(&root),
            Some(&delegation_mode::StoredDelegationMode::Invalid),
        );
    }

    #[tokio::test]
    async fn tc3952_parentless_alias_and_mode_rows_seed_once() {
        let (mut db, _) = counted_database().await;
        assert_parentless_alias_and_mode_rows_seed_once(&mut db).await;
        if let Some(mut fixture) =
            crate::test_support::PostgresTestSchema::new("tc3952_parentless_alias_and_mode").await
        {
            actor::ActiveModel {
                id: Set("did:key:actor".to_owned()),
            }
            .insert(&fixture.conn)
            .await
            .unwrap();
            assert_parentless_alias_and_mode_rows_seed_once(&mut fixture.conn).await;
        }
    }

    async fn assert_parentless_alias_and_mode_rows_seed_once(db: &mut DatabaseConnection) {
        let root = hash(b"parentless delegation with an alias and mode");
        let canonical = hash(b"canonical parentless delegation");
        insert_delegation(db, root).await;
        delegation_cid_alias::ActiveModel {
            id: Set(root),
            canonical: Set(canonical),
            encrypted: Set(false),
        }
        .insert(db)
        .await
        .unwrap();
        delegation_mode::ActiveModel {
            delegation_id: Set(root),
            mode: Set("terminal".to_owned()),
        }
        .insert(db)
        .await
        .unwrap();

        let statement = Arc::new(std::sync::Mutex::new(None));
        let captured = Arc::clone(&statement);
        db.set_metric_callback(move |info| {
            *captured.lock().unwrap() = Some(info.statement.clone());
        });

        let closure = load_chain_lock_ids_and_modes(db, &[root]).await.unwrap();
        assert_eq!(closure.nodes, vec![canonical]);
        assert!(closure.edges.is_empty());
        assert_eq!(
            closure.modes.get(&root),
            Some(&delegation_mode::StoredDelegationMode::Terminal),
        );
        // Replay the read to check the SQL row count before the maps deduplicate.
        let query = statement.lock().unwrap().take().unwrap();
        let rows = db.query_all(query).await.unwrap();
        assert_eq!(rows.len(), 1);
    }

    /// TC-4642: the lock keys, edges and modes a write needs for its chain
    /// guards and mode check come out of the graph its route already loaded
    /// exactly as the dedicated closure load returns them, aliases included.
    #[tokio::test]
    async fn preflight_closure_matches_the_lock_key_load() {
        let (db, _) = counted_database().await;
        assert_preflight_closure_matches(&db).await;
        if let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("preflight_closure_matches").await
        {
            actor::ActiveModel {
                id: Set("did:key:actor".to_owned()),
            }
            .insert(&fixture.conn)
            .await
            .unwrap();
            assert_preflight_closure_matches(&fixture.conn).await;
        }
    }

    async fn assert_preflight_closure_matches(db: &DatabaseConnection) {
        let ids = insert_chain(db, "preflight-closure", 3).await;
        // A mid-chain delegation stored under a second encoding: its lock
        // identity is the canonical one.
        let canonical = hash(b"preflight-closure-canonical");
        insert_alias(db, ids[1], canonical).await;
        delegation_mode::ActiveModel {
            delegation_id: Set(ids[3]),
            mode: Set("terminal".to_owned()),
        }
        .insert(db)
        .await
        .unwrap();

        let roots = [ids[0]];
        let expected = load_chain_lock_ids_and_modes(db, &roots).await.unwrap();
        let graph = PreflightGraph::load(db, &roots, None, None).await.unwrap();
        let actual = graph.closure_with_modes(&roots).unwrap().unwrap();
        assert_eq!(actual.nodes, expected.nodes);
        assert!(actual.nodes.contains(&canonical));
        assert!(!actual.nodes.contains(&ids[1]));
        assert_eq!(actual.edges, expected.edges);
        for (id, mode) in &expected.modes {
            assert_eq!(actual.modes.get(id), Some(mode));
        }
        // Unmarked delegations are derived, not left out.
        assert!(ids.iter().all(|id| actual.modes.contains_key(id)));

        // Roots are compared as a set, and a graph for other roots is not used.
        assert!(graph.closure_with_modes(&[ids[0], ids[0]]).is_some());
        assert!(graph.closure_with_modes(&[ids[1]]).is_none());
        assert!(graph.snapshot_for(&[ids[1]]).is_none());
        assert!(graph.snapshot_for(&roots).is_some());
    }

    #[tokio::test]
    async fn tc3952_retention_grant_requires_attenuable_ancestors() {
        use crate::kv_sync::{retention_until, KvSyncRetentionError, KV_RETAIN_ACTION};
        use sea_orm::IntoActiveModel;

        let (db, _) = counted_database().await;
        let ids = insert_chain(&db, "kv-retention-mode", 1).await;
        let (grant, ancestor) = (ids[0], ids[1]);
        let now = OffsetDateTime::UNIX_EPOCH;
        let expiry = now + time::Duration::hours(1);
        let mut leaf = delegation::Entity::find_by_id(grant)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        leaf.expiry = Set(Some(expiry));
        leaf.update(&db).await.unwrap();
        delegation_mode::ActiveModel {
            delegation_id: Set(grant),
            mode: Set("attenuable".to_owned()),
        }
        .insert(&db)
        .await
        .unwrap();
        let resource: crate::types::Resource =
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:default/kv/docs"
                .parse()
                .unwrap();
        abilities::ActiveModel {
            delegation: Set(grant),
            resource: Set(resource.clone()),
            ability: Set(KV_RETAIN_ACTION.to_owned().try_into().unwrap()),
            caveats: Set(Caveats::default()),
        }
        .insert(&db)
        .await
        .unwrap();

        for (mode, expected) in [
            ("attenuable", Ok(Some(expiry))),
            ("terminal", Err(KvSyncRetentionError::InvalidMode)),
            ("invalid", Err(KvSyncRetentionError::InvalidMode)),
        ] {
            delegation_mode::Entity::delete_by_id(ancestor)
                .exec(&db)
                .await
                .unwrap();
            delegation_mode::ActiveModel {
                delegation_id: Set(ancestor),
                mode: Set(mode.to_owned()),
            }
            .insert(&db)
            .await
            .unwrap();
            let graph = AuthGraphSnapshot::load(&db, &[grant]).await.unwrap();
            assert_eq!(
                retention_until(&graph, &grant, "did:key:actor", &resource, now),
                expected,
                "ancestor mode {mode}",
            );
        }
    }

    #[tokio::test]
    async fn snapshot_depths_zero_one_and_four_match_per_node_traversal() {
        let (db, _) = counted_database().await;
        for depth in [0, 1, 4] {
            let ids = insert_chain(&db, &format!("closure-{depth}"), depth).await;
            let snapshot = AuthGraphSnapshot::load(&db, &[ids[0]]).await.unwrap();
            let mut expected = revocation::ancestor_chain_ids(&db, &ids[0]).await.unwrap();
            let mut actual = snapshot.chain_ids_from(&ids[0]);
            expected.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
            actual.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
            assert_eq!(actual, expected, "depth {depth}");
            assert!(
                snapshot
                    .chain_ids_from(&ids[0])
                    .iter()
                    .all(|id| snapshot.delegation(id).is_some()),
                "depth {depth}"
            );
        }
    }

    #[tokio::test]
    async fn snapshot_reports_direct_revocation() {
        let (db, _) = counted_database().await;
        let ids = insert_chain(&db, "direct-revoked", 1).await;
        revocation::ActiveModel {
            id: Set(hash(b"revoked-leaf")),
            revoker: Set("did:key:actor".to_string()),
            revoked: Set(ids[0]),
            serialization: Set(b"revoked-leaf".to_vec()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
        }
        .insert(&db)
        .await
        .unwrap();

        let snapshot = AuthGraphSnapshot::load(&db, &[ids[0]]).await.unwrap();
        assert!(snapshot.is_revoked(&ids[0]));
        assert_eq!(snapshot.first_revoked_ancestor(&ids[0]), None);
    }

    #[tokio::test]
    async fn snapshot_reports_ancestor_revocation() {
        let (db, _) = counted_database().await;
        let ids = insert_chain(&db, "revoked", 4).await;
        revocation::ActiveModel {
            id: Set(hash(b"revoked-mid")),
            revoker: Set("did:key:actor".to_string()),
            revoked: Set(ids[2]),
            serialization: Set(b"revoked-mid".to_vec()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
        }
        .insert(&db)
        .await
        .unwrap();

        let snapshot = AuthGraphSnapshot::load(&db, &[ids[0]]).await.unwrap();
        assert!(snapshot.is_revoked(&ids[2]));
        assert!(!snapshot.is_revoked(&ids[0]));
        assert_eq!(
            snapshot.first_revoked_ancestor(&ids[0]),
            Some(ids[2].to_cid(0x55).to_string())
        );
        // The revoked node itself is not its own ancestor.
        assert_eq!(snapshot.first_revoked_ancestor(&ids[2]), None);
    }

    #[tokio::test]
    async fn snapshot_exposes_missing_root_and_malformed_ancestor_fail_closed() {
        let (db, _) = counted_database().await;
        let missing_root = hash(b"missing-root");
        let snapshot = AuthGraphSnapshot::load(&db, &[missing_root]).await.unwrap();
        assert!(snapshot
            .chain_ids_from(&missing_root)
            .iter()
            .any(|id| snapshot.delegation(id).is_none()));

        let ids = insert_chain(&db, "malformed", 1).await;
        db.execute_unprepared("PRAGMA foreign_keys = OFF")
            .await
            .unwrap();
        delegation::Entity::delete_by_id(ids[1])
            .exec(&db)
            .await
            .unwrap();
        let snapshot = AuthGraphSnapshot::load(&db, &[ids[0]]).await.unwrap();
        assert_eq!(snapshot.chain_ids_from(&ids[0]), ids);
        assert!(snapshot
            .chain_ids_from(&ids[0])
            .iter()
            .any(|id| snapshot.delegation(id).is_none()));
    }

    /// TC-269 exact query-batch counter: the legacy invocation path issued a
    /// depth-amplified number of queries (per-node closure walks repeated for
    /// locking, revocation, and chain-window checks, plus a revocation lookup
    /// per ancestor). The new path uses one pre-transaction closure query to
    /// establish the lock set, then one tagged transaction-scoped snapshot query.
    #[tokio::test]
    async fn snapshot_query_batches_are_bounded_versus_depth_amplified_traversal() {
        for (depth, expected_legacy) in [(0, 6), (1, 10), (4, 22)] {
            let (db, counter) = counted_database().await;
            let ids = insert_chain(&db, &format!("counted-{depth}"), depth).await;
            let leaf = ids[0];

            // Legacy invocation-path sequence, reproduced from the per-node
            // helpers still used by the delegate/revoke/status paths.
            let before = counter.load(Ordering::SeqCst);
            revocation::ancestor_chain_ids_for_roots(&db, &[leaf])
                .await
                .unwrap();
            delegation::Entity::find()
                .filter(delegation::Column::Id.is_in([leaf]))
                .find_with_related(abilities::Entity)
                .all(&db)
                .await
                .unwrap();
            assert!(!revocation::is_revoked(&db, &leaf).await.unwrap());
            assert_eq!(
                revocation::first_revoked_ancestor(&db, &leaf)
                    .await
                    .unwrap(),
                None
            );
            let chain_ids = revocation::ancestor_chain_ids(&db, &leaf).await.unwrap();
            delegation::Entity::find()
                .filter(delegation::Column::Id.is_in(chain_ids))
                .all(&db)
                .await
                .unwrap();
            let legacy_queries = counter.load(Ordering::SeqCst) - before;

            // New production path: one recursive edge query to establish the
            // lock set, then one transaction-scoped snapshot query.
            let before = counter.load(Ordering::SeqCst);
            let lock_keys = load_chain_lock_ids(&db, &[leaf]).await.unwrap();
            let snapshot = AuthGraphSnapshot::load(&db, &[leaf]).await.unwrap();
            let optimized_queries = counter.load(Ordering::SeqCst) - before;

            assert_eq!(lock_keys.len(), depth + 1);
            assert_eq!(snapshot.chain_ids_from(&leaf).len(), depth + 1);
            assert_eq!(legacy_queries, expected_legacy, "depth {depth}");
            assert_eq!(optimized_queries, 2, "depth {depth}");
        }
    }

    #[test]
    fn auth_graph_queries_classify_as_read_only() {
        use sea_orm::sea_query::{PostgresQueryBuilder, SqliteQueryBuilder};
        let node_a = crate::hash::hash(b"auth-graph-ro-node-a");
        let node_b = crate::hash::hash(b"auth-graph-ro-node-b");
        let replay = Some(crate::hash::hash(b"auth-graph-ro-replay"));
        let dids = vec![
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_owned(),
            "did:key:z6MkmM42vWWqGMnbvggW674x6T6N6R4r2y3oZ5Z5Z5Z5Z5Z5".to_owned(),
        ];
        let spaces: Vec<tinycloud_auth::resource::SpaceId> = vec![
            "tinycloud:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK:default"
                .parse()
                .unwrap(),
        ];
        for nodes in [&[node_a][..], &[node_a, node_b][..]] {
            for include_renewals in [true, false] {
                let validity =
                    validity_query_with_options(nodes, &dids, &spaces, include_renewals, replay);
                let snapshot =
                    snapshot_query_with_options(nodes, &spaces, include_renewals, replay);
                for (name, query) in [("validity", &validity), ("snapshot", &snapshot)] {
                    let (pg_sql, _) = query.build(PostgresQueryBuilder);
                    assert!(
                        crate::db_pool::is_read_only_statement(&pg_sql),
                        "{name} (nodes={}, include_renewals={include_renewals}) postgres SQL not read-only: {pg_sql}",
                        nodes.len()
                    );
                    let (sqlite_sql, _) = query.build(SqliteQueryBuilder);
                    assert!(
                        crate::db_pool::is_read_only_statement(&sqlite_sql),
                        "{name} (nodes={}, include_renewals={include_renewals}) sqlite SQL not read-only: {sqlite_sql}",
                        nodes.len()
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod retirement_path_tests;
