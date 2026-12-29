//! Whether a stored delegation makes a peer a host of a space.
//!
//! A `tinycloud.space/host` delegation counts under the same chain rules as
//! any delegated request: stored, unrevoked and in time along the whole
//! chain, with no terminal ancestor and no signed-out key. The chain must
//! also end at the space's owner, through ordinary delegations only, none of
//! them issued with a key this node derives itself.

use crate::{
    auth_graph::{AuthGraphSnapshot, ChainTraversalError},
    did_resolution::ed25519_public_key,
    encryption::ColumnEncryption,
    hash::Hash,
    keys::Secrets,
    models::{abilities, delegation, invocation},
    renewal::RenewalNodeIdentity,
    types::{Caveats, Resource},
    util::{Capability, DelegationInfo},
};
use sea_orm::{
    sea_query::{Expr, NullOrdering, SimpleExpr},
    ColumnTrait, ConnectionTrait, DbBackend, DbErr, EntityTrait, Order, QueryFilter, QueryOrder,
    QuerySelect,
};
use time::OffsetDateTime;
use tinycloud_auth::{
    identity::did_principal_matches, resource::SpaceId,
    share_email_evidence::ed25519_did_key_from_public_key,
};

pub(crate) const HOST_ABILITY: &str = "tinycloud.space/host";

/// Stored host delegations read at a time for one peer and space, how many
/// such pages are read, and how many delegations get the full check.
const HOST_GRANT_PAGE_ROWS: u64 = 256;
const MAX_HOST_GRANT_PAGES: u64 = 16;
pub(crate) const MAX_HOST_GRANT_CHECKS: usize = 32;

/// The keys this node derives itself for hosting a space: its own identity
/// and the space's host key. The owner's grant to them makes this node a host
/// of the space; it uses them neither as a peer nor to pass hosting on.
#[derive(Default)]
pub(crate) struct OwnHostKeys {
    identity: Option<[u8; 32]>,
    space_key: Option<[u8; 32]>,
}

async fn space_host_key<K: Secrets>(
    secrets: &K,
    space: &SpaceId,
) -> Result<Option<[u8; 32]>, K::Error> {
    Ok(secrets
        .get_keypair(space)
        .await?
        .public()
        .try_into_ed25519()
        .ok()
        .map(|key| key.to_bytes()))
}

/// Whether `did` names a key this node derives itself: `identity`, its own, or
/// the host key of one of `spaces`.
pub(crate) async fn is_own_key<K: Secrets>(
    secrets: &K,
    identity: [u8; 32],
    did: &str,
    spaces: impl Iterator<Item = &SpaceId>,
) -> Result<bool, K::Error> {
    let Some(key) = ed25519_public_key(did) else {
        return Ok(false);
    };
    if key == identity {
        return Ok(true);
    }
    for space in spaces {
        if space_host_key(secrets, space).await? == Some(key) {
            return Ok(true);
        }
    }
    Ok(false)
}

impl OwnHostKeys {
    pub(crate) async fn derive<K: Secrets>(
        secrets: &K,
        space: &SpaceId,
        identity: [u8; 32],
    ) -> Result<Self, K::Error> {
        Ok(Self {
            identity: Some(identity),
            space_key: space_host_key(secrets, space).await?,
        })
    }

    fn holds(&self, did: &str) -> bool {
        ed25519_public_key(did)
            .is_some_and(|key| self.identity == Some(key) || self.space_key == Some(key))
    }

    /// Whether a link in the chain of the selected ability's delegation is
    /// issued with one of these keys; `None` when there are none.
    fn issue_a_link(&self) -> Option<SimpleExpr> {
        let own = [self.identity, self.space_key]
            .iter()
            .flatten()
            .filter_map(|key| ed25519_did_key_from_public_key(key).ok())
            .map(|did| format!("'{did}'"))
            .collect::<Vec<_>>();
        (!own.is_empty()).then(|| {
            Expr::cust(format!(
                "EXISTS (WITH RECURSIVE own_chain(id) AS (SELECT ability.delegation \
                 UNION SELECT p.parent FROM parent_delegation p \
                 JOIN own_chain c ON p.child = c.id) \
                 SELECT 1 FROM own_chain c JOIN delegation d ON d.id = c.id \
                 WHERE d.delegator IN ({}))",
                own.join(", ")
            ))
        })
    }
}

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

/// The spaces `info` grants hosting on.
fn hosted_spaces(info: &DelegationInfo) -> impl Iterator<Item = &SpaceId> {
    info.capabilities
        .iter()
        .filter(|cap| cap.ability.as_ref().as_ref() == HOST_ABILITY)
        .filter_map(|cap| cap.resource.space())
}

/// Whether `info` grants hosting on a space and is issued with a key this
/// node derives itself for it. The sessions this node signs grant no hosting.
pub(crate) async fn is_issued_by_this_node<K: Secrets>(
    secrets: &K,
    identity: [u8; 32],
    info: &DelegationInfo,
) -> Result<bool, K::Error> {
    Ok(hosted_spaces(info).next().is_some()
        && is_own_key(secrets, identity, &info.delegator, hosted_spaces(info)).await?)
}

/// Whether a delegation from a peer's log may be stored as far as hosting is
/// concerned: a host grant is an ordinary delegation, and one without a
/// parent comes from the space's owner.
pub(crate) fn may_replicate(info: &DelegationInfo) -> bool {
    let mut hosted = hosted_spaces(info).peekable();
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
/// those stored last first, after them those with a link issued with one of
/// `own_keys`. One that has ended anywhere in its chain, or that its own row
/// rules out, is not among them.
pub(crate) async fn candidates<C: ConnectionTrait>(
    db: &C,
    encryption: Option<&ColumnEncryption>,
    renewal_identity: Option<&RenewalNodeIdentity>,
    space: &SpaceId,
    own_keys: &OwnHostKeys,
    peer_did: &str,
    now: OffsetDateTime,
) -> Result<Vec<Hash>, DbErr> {
    let mut query = delegation::Entity::find()
        .find_also_related(abilities::Entity)
        .filter(delegation::Column::Delegatee.eq(peer_did))
        .filter(abilities::Column::Ability.eq(HOST_ABILITY))
        .filter(abilities::Column::Resource.eq(format!("{space}/space")))
        .filter(chain_has_not_ended(
            db.get_database_backend(),
            renewal_identity.is_some(),
            now,
        ));
    if let Some(own_link) = own_keys.issue_a_link() {
        query = query.order_by(own_link, Order::Asc);
    }
    let query = query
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
            if ability.is_some_and(|ability| covers(space, own_keys, encryption, &row, &ability))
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
/// delegation without restrictions, issued with none of `own_keys`.
fn covers(
    space: &SpaceId,
    own_keys: &OwnHostKeys,
    encryption: Option<&ColumnEncryption>,
    row: &delegation::Model,
    ability: &abilities::Model,
) -> bool {
    ability.ability.as_ref().as_ref() == HOST_ABILITY
        && is_host_resource(&ability.resource, space)
        && is_unrestricted(&ability.caveats)
        && !delegation::model_has_profile(row, encryption)
        && !own_keys.holds(&row.delegator)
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
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authorizes_host<C: ConnectionTrait>(
    db: &C,
    encryption: Option<&ColumnEncryption>,
    renewal_identity: Option<&RenewalNodeIdentity>,
    space: &SpaceId,
    own_keys: &OwnHostKeys,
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
        covers(space, own_keys, encryption, row, ability)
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
