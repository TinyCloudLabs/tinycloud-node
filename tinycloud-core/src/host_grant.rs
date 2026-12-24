//! Whether a stored delegation makes a peer a host of a space.
//!
//! A `tinycloud.space/host` delegation counts under the same chain rules as
//! any delegated request: stored, unrevoked and in time along the whole
//! chain, with no terminal ancestor and no signed-out key. The chain must
//! also end at the space's owner, through ordinary delegations only.

use crate::{
    auth_graph::{AuthGraphSnapshot, ChainTraversalError},
    encryption::ColumnEncryption,
    hash::Hash,
    models::{abilities, delegation, invocation, revocation},
    renewal::RenewalNodeIdentity,
    types::{Caveats, Resource},
    util::{Capability, DelegationInfo},
};
use sea_orm::{
    sea_query::{Expr, NullOrdering, SimpleExpr},
    ColumnTrait, ConnectionTrait, DbBackend, DbErr, EntityTrait, Order, QueryFilter, QueryOrder,
    QuerySelect,
};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use tinycloud_auth::{identity::did_principal_matches, resource::SpaceId};

pub(crate) const HOST_ABILITY: &str = "tinycloud.space/host";

/// Stored host delegations read at a time for one peer and space, how many
/// such pages are read, and how many delegations get the full check.
const HOST_GRANT_PAGE_ROWS: u64 = 256;
const MAX_HOST_GRANT_PAGES: u64 = 16;
pub(crate) const MAX_HOST_GRANT_CHECKS: usize = 32;

/// Whether `resource` is exactly `space`'s host resource.
pub(crate) fn is_host_resource(resource: &Resource, space: &SpaceId) -> bool {
    matches!(
        resource,
        Resource::TinyCloud(r)
            if r.space() == space
                && r.service().as_str() == "space"
                && r.path().is_none()
                && r.query().is_none()
                && r.fragment().is_none()
    )
}

/// Whether `caveats` restrict nothing: none, or only empty ones.
pub(crate) fn is_unrestricted(caveats: &Caveats) -> bool {
    caveats
        .0
        .values()
        .all(|caveat| caveat.as_object().is_some_and(|fields| fields.is_empty()))
}

/// Whether a delegation from a peer's log may be stored as far as hosting is
/// concerned: a host grant is an ordinary delegation, and one without a
/// parent comes from the space's owner.
pub(crate) fn may_replicate(info: &DelegationInfo) -> bool {
    let mut hosted = info
        .capabilities
        .iter()
        .filter(|cap| cap.ability.as_ref().as_ref() == HOST_ABILITY)
        .filter_map(|cap| cap.resource.space())
        .peekable();
    if hosted.peek().is_none() {
        return true;
    }
    !delegation::is_policy_root(&info.delegation)
        && !delegation::is_policy_session(&info.delegation)
        && (!info.parents.is_empty()
            || hosted.all(|space| did_principal_matches(space.did().as_str(), &info.delegator)))
}

/// Whether nothing in the chain of the selected ability's delegation has
/// ended at `now`: revoked under any stored encoding, or outside its time.
///
/// A start or end within the current second passes: the full check decides. The chain starts at the ability row, so only the
/// host delegations of the space are walked.
fn chain_has_not_ended(backend: DbBackend, renewals: bool, now: OffsetDateTime) -> SimpleExpr {
    let seconds = |column: &str| match backend {
        DbBackend::Postgres => format!("EXTRACT(EPOCH FROM {column})"),
        // Stored as text, with the offset it was signed with.
        DbBackend::Sqlite => format!("CAST(strftime('%s', {column}) AS INTEGER)"),
        DbBackend::MySql => format!("TIMESTAMPDIFF(SECOND, '1970-01-01', {column})"),
    };
    let now = now.unix_timestamp();
    let (start, end) = (seconds("d.not_before"), seconds("d.expiry"));
    // A renewal can keep an expired delegation going.
    let not_renewed = if renewals {
        let (lease_end, new_end) = (seconds("l.lease_expiry"), seconds("s.new_end"));
        format!(
            " AND NOT EXISTS (SELECT 1 FROM renewal_lease l JOIN renewal_stamp s \
             ON s.original_canonical = l.original_canonical AND s.lease_cid = l.lease_cid \
             WHERE l.original_canonical = d.id AND l.state IN ('active', 'stopped') \
             AND {lease_end} >= {now} AND {new_end} >= {now})"
        )
    } else {
        String::new()
    };
    Expr::cust(format!(
        "NOT EXISTS (WITH RECURSIVE host_chain(id) AS (SELECT ability.delegation \
         UNION SELECT p.parent FROM parent_delegation p JOIN host_chain c ON p.child = c.id) \
         SELECT 1 FROM host_chain c JOIN delegation d ON d.id = c.id \
         WHERE {start} >= {now} + 1 OR ({end} < {now}{not_renewed}) \
         OR EXISTS (SELECT 1 FROM revocation r WHERE r.revoked = d.id) \
         OR EXISTS (SELECT 1 FROM delegation_cid_alias a \
         JOIN delegation_cid_alias o ON o.canonical = a.canonical \
         JOIN revocation r ON r.revoked = o.id WHERE a.id = d.id))"
    ))
}

/// The stored delegations that may let `peer_did` host `space` at `now`, to
/// be checked with [`authorizes_host`]: at most [`MAX_HOST_GRANT_CHECKS`],
/// those stored last first. One that has ended anywhere in its chain, or that
/// its own row rules out, is not among them.
pub(crate) async fn candidates<C: ConnectionTrait>(
    db: &C,
    encryption: Option<&ColumnEncryption>,
    renewal_identity: Option<&RenewalNodeIdentity>,
    space: &SpaceId,
    peer_did: &str,
    now: OffsetDateTime,
) -> Result<Vec<Hash>, DbErr> {
    let query = delegation::Entity::find()
        .find_also_related(abilities::Entity)
        .filter(delegation::Column::Delegatee.eq(peer_did))
        .filter(abilities::Column::Ability.eq(HOST_ABILITY))
        .filter(abilities::Column::Resource.eq(format!("{space}/space")))
        .filter(chain_has_not_ended(
            db.get_database_backend(),
            renewal_identity.is_some(),
            now,
        ))
        .order_by_with_nulls(
            delegation::Column::FirstSeenAt,
            Order::Desc,
            NullOrdering::Last,
        )
        .order_by(
            Expr::col((delegation::Entity, delegation::Column::Id)),
            Order::Asc,
        )
        .limit(HOST_GRANT_PAGE_ROWS);
    let mut found = Vec::new();
    for page in 0..MAX_HOST_GRANT_PAGES {
        let rows = query
            .clone()
            .offset(page * HOST_GRANT_PAGE_ROWS)
            .all(db)
            .await?;
        let last = (rows.len() as u64) < HOST_GRANT_PAGE_ROWS;
        for (row, ability) in rows {
            if ability.is_some_and(|ability| covers(space, encryption, &row, &ability))
                && !found.contains(&row.id)
            {
                found.push(row.id);
                if found.len() == MAX_HOST_GRANT_CHECKS {
                    return Ok(found);
                }
            }
        }
        if last {
            break;
        }
    }
    Ok(found)
}

/// Whether `row`, through `ability`, passes on hosting `space` as an ordinary
/// delegation without restrictions.
fn covers(
    space: &SpaceId,
    encryption: Option<&ColumnEncryption>,
    row: &delegation::Model,
    ability: &abilities::Model,
) -> bool {
    ability.ability.as_ref().as_ref() == HOST_ABILITY
        && is_host_resource(&ability.resource, space)
        && is_unrestricted(&ability.caveats)
        && !delegation::model_has_profile(row, encryption)
}

/// The signed revocations of the stored delegations that let `peer_did` host
/// `space`, one for each, under any stored encoding; `None` when none of them
/// was revoked.
///
/// Only the approval of the peer counts, not a revocation further up its
/// chain: signing out the session an approval was made with says nothing
/// about the peer. Like a grant that is in force, the approval has to end at
/// the space's owner. One that cannot be read in full counts as revoked, so
/// the list can be empty.
pub(crate) async fn approval_revocations<C: ConnectionTrait>(
    db: &C,
    encryption: Option<&ColumnEncryption>,
    space: &SpaceId,
    peer_did: &str,
    now: OffsetDateTime,
) -> Result<Option<Vec<Vec<u8>>>, DbErr> {
    let rows = delegation::Entity::find()
        .find_also_related(abilities::Entity)
        .filter(delegation::Column::Delegatee.eq(peer_did))
        .filter(abilities::Column::Ability.eq(HOST_ABILITY))
        .filter(abilities::Column::Resource.eq(format!("{space}/space")))
        .filter(revocation::unrevoked_condition().not())
        .order_by(
            Expr::col((delegation::Entity, delegation::Column::Id)),
            Order::Asc,
        )
        .limit(HOST_GRANT_PAGE_ROWS)
        .all(db)
        .await?;
    let mut unread = rows.len() as u64 == HOST_GRANT_PAGE_ROWS;
    let mut revoked = Vec::new();
    let covers = |row: &delegation::Model, ability: &abilities::Model| {
        covers(space, encryption, row, ability)
    };
    let owner = space.did().to_string();
    let mut checked = 0;
    for (row, ability) in &rows {
        if !ability.as_ref().is_some_and(|ability| covers(row, ability)) {
            continue;
        }
        if checked == MAX_HOST_GRANT_CHECKS {
            unread = true;
            break;
        }
        checked += 1;
        let graph = match AuthGraphSnapshot::load_with_options(
            db,
            &[row.id],
            None,
            now.unix_timestamp(),
            encryption,
            &[],
        )
        .await
        {
            Ok(graph) => graph,
            Err(ChainTraversalError::Db(error)) => return Err(error),
            Err(ChainTraversalError::LimitExceeded) => {
                unread = true;
                continue;
            }
        };
        if graph.has_covering_chain([row.id], covers, |row| {
            did_principal_matches(&owner, &row.delegator)
        }) {
            revoked.push(row.id);
        }
    }
    if revoked.is_empty() && !unread {
        return Ok(None);
    }
    let mut revocations = BTreeMap::new();
    for (id, row) in revocation::effective_rows(db, &revoked).await? {
        revocations
            .entry(Vec::<u8>::from(id))
            .or_insert(row.serialization);
    }
    Ok(Some(revocations.into_values().collect()))
}

/// Whether nothing in the chain of `id` is revoked, out of time or signed
/// out at `now`. [`invocation::validate_capabilities`] skips this for a space's
/// owner, who needs no delegation; a host grant has to hold by itself.
fn in_force(graph: &AuthGraphSnapshot, id: Hash, now: OffsetDateTime) -> bool {
    let signed_out = |row: &delegation::Model| {
        graph
            .retired_at(&row.delegator, now)
            .is_some_and(|retired| row.first_seen_at.is_some_and(|seen| seen > retired))
    };
    graph
        .delegation(&id)
        .is_some_and(|leaf| graph.retired_at(&leaf.delegatee, now).is_none())
        && graph.chain_ids_from(&id).iter().all(|id| {
            graph.delegation(id).is_some_and(|row| {
                let expiry = graph
                    .effective_expiry(id)
                    .and_then(|end| OffsetDateTime::from_unix_timestamp(end).ok())
                    .or(row.expiry);
                !graph.is_revoked(id)
                    && expiry.is_none_or(|end| now < end)
                    && row.not_before.is_none_or(|start| now >= start)
                    && !signed_out(row)
            })
        })
}

/// Whether the stored delegation `id` lets `peer_did` host `space` at `now`.
pub(crate) async fn authorizes_host<C: ConnectionTrait>(
    db: &C,
    encryption: Option<&ColumnEncryption>,
    renewal_identity: Option<&RenewalNodeIdentity>,
    space: &SpaceId,
    peer_did: &str,
    id: Hash,
    now: OffsetDateTime,
) -> Result<bool, DbErr> {
    let graph = match AuthGraphSnapshot::load_with_options(
        db,
        &[id],
        renewal_identity,
        now.unix_timestamp(),
        encryption,
        &[],
    )
    .await
    {
        Ok(graph) => graph,
        Err(ChainTraversalError::Db(error)) => return Err(error),
        Err(ChainTraversalError::LimitExceeded) => return Ok(false),
    };
    let named = graph
        .delegation(&id)
        .is_some_and(|leaf| did_principal_matches(&leaf.delegatee, peer_did));
    if !named || !in_force(&graph, id, now) {
        return Ok(false);
    }
    let covers = |row: &delegation::Model, ability: &abilities::Model| {
        covers(space, encryption, row, ability)
    };
    let owner = space.did().to_string();
    if !graph.has_covering_chain([id], covers, |row| {
        did_principal_matches(&owner, &row.delegator)
    }) {
        return Ok(false);
    }

    // Asked for with the leaf's own caveats, which carry no restriction: `{}`
    // and `[{}]` are stored differently and mean the same.
    let Some(caveats) = graph.delegation(&id).and_then(|row| {
        graph
            .abilities(&id)
            .iter()
            .find(|ability| covers(row, ability))
            .map(|ability| ability.caveats.clone())
    }) else {
        return Ok(false);
    };
    let capability = Capability {
        resource: Resource::TinyCloud(space.clone().to_resource(
            "space".parse().expect("a service name"),
            None,
            None,
            None,
        )),
        ability: HOST_ABILITY
            .to_string()
            .try_into()
            .map_err(|_| DbErr::Custom("invalid host ability".into()))?,
        caveats,
    };
    match invocation::validate_capabilities(
        db,
        &[capability],
        peer_did,
        &[id.to_cid(0x55)],
        Some(now),
        Some(&graph),
        false,
        &[],
    )
    .await
    {
        Ok(()) => Ok(true),
        Err(invocation::Error::Db(error)) => Err(error),
        Err(invocation::Error::InvalidInvocation(_)) => Ok(false),
    }
}
