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
    QuerySelect, QueryTrait,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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
/// Nor does the chain pass through one of the `excluded` DIDs.
///
/// A start or end within the current second passes: the full check decides.
/// The chain starts at the ability row, so only the host delegations of the
/// space are walked.
fn chain_has_not_ended(
    backend: DbBackend,
    renewals: bool,
    excluded: &HashSet<String>,
    now: OffsetDateTime,
) -> SimpleExpr {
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
    let passes_excluded = if excluded.is_empty() {
        String::new()
    } else {
        // As `plain_did`.
        let holder = match backend {
            DbBackend::Postgres => "split_part(d.delegatee, '#', 1)",
            DbBackend::Sqlite => "substr(d.delegatee, 1, instr(d.delegatee || '#', '#') - 1)",
            DbBackend::MySql => "SUBSTRING_INDEX(d.delegatee, '#', 1)",
        };
        let values: Vec<String> = (1..=excluded.len())
            .map(|position| match backend {
                DbBackend::Postgres => format!("${position}"),
                DbBackend::Sqlite | DbBackend::MySql => "?".to_string(),
            })
            .collect();
        format!(" OR {holder} IN ({})", values.join(", "))
    };
    let filter = format!(
        "NOT EXISTS (WITH RECURSIVE host_chain(id) AS (SELECT ability.delegation \
         UNION SELECT p.parent FROM parent_delegation p JOIN host_chain c ON p.child = c.id) \
         SELECT 1 FROM host_chain c JOIN delegation d ON d.id = c.id \
         WHERE {start} >= {now} + 1 OR ({end} < {now}{not_renewed}){passes_excluded} \
         OR EXISTS (SELECT 1 FROM revocation r WHERE r.revoked = d.id) \
         OR EXISTS (SELECT 1 FROM delegation_cid_alias a \
         JOIN delegation_cid_alias o ON o.canonical = a.canonical \
         JOIN revocation r ON r.revoked = o.id WHERE a.id = d.id))"
    );
    Expr::cust_with_values(filter, excluded.iter().map(String::as_str))
}

/// The stored delegations that may let `peer_did` host `space` at `now`, to
/// be checked with [`active_grant`]: at most [`MAX_HOST_GRANT_CHECKS`] after
/// the first `skip`. Those without a parent, which only the owner can sign,
/// come first, then those stored last. One that has ended anywhere in its
/// chain, that passes through an `excluded` DID, or that its own row rules
/// out, is not among them. With `passed_on` only those with a parent are.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn candidates_without<C: ConnectionTrait>(
    db: &C,
    encryption: Option<&ColumnEncryption>,
    renewal_identity: Option<&RenewalNodeIdentity>,
    space: &SpaceId,
    peer_did: &str,
    excluded: &HashSet<String>,
    skip: usize,
    passed_on: bool,
    now: OffsetDateTime,
) -> Result<Vec<Hash>, DbErr> {
    const HAS_PARENT: &str =
        "EXISTS (SELECT 1 FROM parent_delegation p WHERE p.child = delegation.id)";
    let hosting = || {
        abilities::Column::Ability
            .eq(HOST_ABILITY)
            .and(abilities::Column::Resource.eq(format!("{space}/space")))
    };
    // The chains are walked once for all pages.
    let ids: Vec<Hash> = delegation::Entity::find()
        .inner_join(abilities::Entity)
        .select_only()
        .column(delegation::Column::Id)
        .filter(hosting())
        .filter(delegation::Column::Delegatee.eq(peer_did))
        .filter(chain_has_not_ended(
            db.get_database_backend(),
            renewal_identity.is_some(),
            excluded,
            now,
        ))
        .apply_if(passed_on.then_some(HAS_PARENT), |query, has_parent| {
            query.filter(Expr::cust(has_parent))
        })
        .order_by_asc(Expr::cust(format!(
            "CASE WHEN {HAS_PARENT} THEN 1 ELSE 0 END"
        )))
        .order_by_with_nulls(
            delegation::Column::FirstSeenAt,
            Order::Desc,
            NullOrdering::Last,
        )
        .order_by(
            Expr::col((delegation::Entity, delegation::Column::Id)),
            Order::Asc,
        )
        .limit(HOST_GRANT_PAGE_ROWS * MAX_HOST_GRANT_PAGES)
        .into_tuple()
        .all(db)
        .await?;
    let mut found = Vec::new();
    let mut skipped = 0;
    for page in ids.chunks(HOST_GRANT_PAGE_ROWS as usize) {
        let usable: HashSet<Hash> = delegation::Entity::find()
            .find_also_related(abilities::Entity)
            .filter(hosting())
            .filter(delegation::Column::Id.is_in(page.iter().copied()))
            .all(db)
            .await?
            .into_iter()
            .filter(|(row, ability)| {
                ability
                    .as_ref()
                    .is_some_and(|ability| covers(space, encryption, row, ability))
            })
            .map(|(row, _)| row.id)
            .collect();
        for id in page.iter().filter(|id| usable.contains(id)) {
            if skipped < skip {
                skipped += 1;
                continue;
            }
            found.push(*id);
            if found.len() == MAX_HOST_GRANT_CHECKS {
                return Ok(found);
            }
        }
    }
    Ok(found)
}

/// [`candidates_without`] with nothing excluded or skipped.
#[cfg(test)]
pub(crate) async fn candidates<C: ConnectionTrait>(
    db: &C,
    encryption: Option<&ColumnEncryption>,
    renewal_identity: Option<&RenewalNodeIdentity>,
    space: &SpaceId,
    peer_did: &str,
    now: OffsetDateTime,
) -> Result<Vec<Hash>, DbErr> {
    let excluded = HashSet::new();
    candidates_without(
        db,
        encryption,
        renewal_identity,
        space,
        peer_did,
        &excluded,
        0,
        false,
        now,
    )
    .await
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

/// The stored delegations that let `$1` host `$2`, the space's host resource,
/// with everything they build on: the delegation made to `$1` itself, and
/// those above it that grant nothing else in the space `$3` begins the
/// resources of. The latter approve a key which passes hosting on, as
/// [`ApprovalWalk`] finds them; one that grants more is a session of the owner.
fn approves(peer_did: &str, space: &SpaceId, backend: DbBackend) -> SimpleExpr {
    let (peer, resource, prefix) = match backend {
        DbBackend::Postgres => ("$1", "$2", "$3"),
        DbBackend::Sqlite | DbBackend::MySql => ("?", "?", "?"),
    };
    let prefix_len = space.to_string().chars().count() + 1;
    Expr::cust_with_values(
        format!(
            "delegation.id IN (WITH RECURSIVE approval(id, own) AS (\
             SELECT d.id, 1 FROM delegation d JOIN ability a ON a.delegation = d.id \
             WHERE d.delegatee = {peer} AND a.ability = '{HOST_ABILITY}' \
             AND a.resource = {resource} \
             UNION SELECT p.parent, 0 FROM parent_delegation p \
             JOIN approval c ON p.child = c.id) \
             SELECT c.id FROM approval c WHERE c.own = 1 OR NOT EXISTS (\
             SELECT 1 FROM ability a WHERE a.delegation = c.id \
             AND a.ability <> '{HOST_ABILITY}' \
             AND substr(a.resource, 1, {prefix_len}) = {prefix}))"
        ),
        [
            peer_did.to_string(),
            format!("{space}/space"),
            format!("{space}/"),
        ],
    )
}

/// The signed revocations of the stored delegations that let `peer_did` host
/// `space`, one for each, under any stored encoding; `None` when none of them
/// was revoked.
///
/// The approval of the peer counts, and that of a key which passed hosting on
/// to it, as a node's key for the space does. Signing out the session an
/// approval was made with says nothing about the peer. Like a grant that is
/// in force, the approval has to end at the space's owner. One that cannot be
/// read in full counts as revoked, so the list can be empty.
pub(crate) async fn approval_revocations<C: ConnectionTrait>(
    db: &C,
    encryption: Option<&ColumnEncryption>,
    space: &SpaceId,
    peer_did: &str,
    now: OffsetDateTime,
) -> Result<Option<Vec<Vec<u8>>>, DbErr> {
    let rows = delegation::Entity::find()
        .find_also_related(abilities::Entity)
        .filter(approves(peer_did, space, db.get_database_backend()))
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

/// Whether a delegation from the log a peer keeps for `space` may be stored
/// as far as its spaces go: that log is no source for anything else.
pub(crate) fn belongs_to(info: &DelegationInfo, space: &SpaceId) -> bool {
    info.capabilities
        .iter()
        .any(|cap| cap.resource.space() == Some(space))
}

/// An active grant that lets a node host a space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostGrant {
    pub id: Hash,
    /// The DIDs the owner approved as a host, one for each way the permission
    /// reaches the node: the node itself, or the key it hands out for the
    /// space. Never empty.
    pub approved: Vec<String>,
    /// Every DID the permission passes through below the owner, sessions of
    /// the owner included.
    pub chain: Vec<String>,
}

impl HostGrant {
    pub fn approved_did(&self) -> &str {
        self.approved.first().map_or("", String::as_str)
    }
}

/// A DID without the fragment some tokens add.
pub fn plain_did(did: &str) -> &str {
    did.split('#').next().unwrap_or(did)
}

/// Every delegatee from `id` upwards.
fn delegatees(graph: &AuthGraphSnapshot, id: Hash) -> Vec<String> {
    let mut dids: Vec<String> = Vec::new();
    for id in graph.chain_ids_from(&id) {
        if let Some(row) = graph.delegation(&id) {
            let did = plain_did(&row.delegatee);
            if !dids.iter().any(|known| known == did) {
                dids.push(did.to_string());
            }
        }
    }
    dids
}

/// How the owner's permission to host reaches one delegation.
#[derive(Clone, Default)]
struct Approved {
    /// The holders of the first delegations that grant hosting only.
    dids: BTreeSet<String>,
    /// Whether it also arrives through delegations that all grant more, as
    /// the owner's own sessions do.
    by_owner: bool,
}

/// Walks a loaded chain up to the space's owner, through delegations that
/// pass hosting on, each signed by the holder of the one before.
struct ApprovalWalk<'a> {
    graph: &'a AuthGraphSnapshot,
    space: &'a SpaceId,
    encryption: Option<&'a ColumnEncryption>,
    owner: String,
    done: HashMap<Hash, Approved>,
}

impl ApprovalWalk<'_> {
    fn visit(&mut self, id: Hash) -> Approved {
        if let Some(known) = self.done.get(&id) {
            return known.clone();
        }
        // A cycle ends here with nothing.
        self.done.insert(id, Approved::default());
        let Some(row) = self.graph.delegation(&id) else {
            return Approved::default();
        };
        let abilities = self.graph.abilities(&id);
        if !abilities
            .iter()
            .any(|ability| covers(self.space, self.encryption, row, ability))
        {
            return Approved::default();
        }
        let mut found = Approved::default();
        if did_principal_matches(&self.owner, &row.delegator) {
            found.by_owner = true;
        } else {
            for parent in self.graph.parents(&id).to_vec() {
                let linked = self
                    .graph
                    .delegation(&parent)
                    .is_some_and(|parent| did_principal_matches(&parent.delegatee, &row.delegator));
                if linked {
                    let above = self.visit(parent);
                    found.dids.extend(above.dids);
                    found.by_owner |= above.by_owner;
                }
            }
        }
        let hosting_only = abilities
            .iter()
            .filter(|ability| ability.resource.space() == Some(self.space))
            .all(|ability| ability.ability.as_ref().as_ref() == HOST_ABILITY);
        if found.by_owner && hosting_only {
            found.by_owner = false;
            found.dids.insert(plain_did(&row.delegatee).to_string());
        }
        self.done.insert(id, found.clone());
        found
    }
}

/// Whether [`active_grant`] finds one.
#[cfg(test)]
pub(crate) async fn authorizes_host<C: ConnectionTrait>(
    db: &C,
    encryption: Option<&ColumnEncryption>,
    renewal_identity: Option<&RenewalNodeIdentity>,
    space: &SpaceId,
    peer_did: &str,
    id: Hash,
    now: OffsetDateTime,
) -> Result<bool, DbErr> {
    active_grant(db, encryption, renewal_identity, space, peer_did, id, now)
        .await
        .map(|grant| grant.is_some())
}

/// The grant the stored delegation `id` gives `peer_did` to host `space` at
/// `now`, if it does.
pub(crate) async fn active_grant<C: ConnectionTrait>(
    db: &C,
    encryption: Option<&ColumnEncryption>,
    renewal_identity: Option<&RenewalNodeIdentity>,
    space: &SpaceId,
    peer_did: &str,
    id: Hash,
    now: OffsetDateTime,
) -> Result<Option<HostGrant>, DbErr> {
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
        Err(ChainTraversalError::LimitExceeded) => return Ok(None),
    };
    let named = graph
        .delegation(&id)
        .is_some_and(|leaf| did_principal_matches(&leaf.delegatee, peer_did));
    if !named || !in_force(&graph, id, now) {
        return Ok(None);
    }
    let covers = |row: &delegation::Model, ability: &abilities::Model| {
        covers(space, encryption, row, ability)
    };
    let mut walk = ApprovalWalk {
        graph: &graph,
        space,
        encryption,
        owner: space.did().to_string(),
        done: HashMap::new(),
    };
    let mut approved = walk.visit(id);
    if approved.by_owner {
        // The owner, or a session of the owner, named the peer itself.
        approved.dids.insert(plain_did(peer_did).to_string());
    }
    if approved.dids.is_empty() {
        return Ok(None);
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
        return Ok(None);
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
        Ok(()) => Ok(Some(HostGrant {
            id,
            approved: approved.dids.into_iter().collect(),
            chain: delegatees(&graph, id),
        })),
        Err(invocation::Error::Db(error)) => Err(error),
        Err(invocation::Error::InvalidInvocation(_)) => Ok(None),
    }
}
