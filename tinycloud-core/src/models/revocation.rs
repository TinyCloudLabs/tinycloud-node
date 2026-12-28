use super::super::{events::Revocation, models::*, relationships::*};
use crate::db::LocalPrincipals;
use crate::encryption_network::NetworkId;
use crate::hash::{hash, Hash};
use crate::keys::Secrets;
use crate::models::did_resolution::{verify_ucan_signature, UcanVerifyError};
use crate::types::Resource;
use sea_orm::{
    entity::prelude::*,
    sea_query::{Alias, Expr, JoinType, OnConflict, Query, SimpleExpr, UnionType},
    ConnectionTrait, FromQueryResult, QueryOrder, QuerySelect,
};
use sea_orm::{Condition, DbBackend, Statement};
use std::collections::HashSet;
use time::OffsetDateTime;
use tinycloud_auth::{
    authorization::{Cid, TinyCloudRevocation},
    identity::did_principal_matches,
    resource::SpaceId,
};

/// Why a revocation refused a request, as a stable machine-readable code
/// (TC-2381). The human text of the refusal is unchanged; clients switch on
/// this instead of matching it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationCode {
    /// The delegation the invocation cites is itself revoked, or a delegation
    /// posted to `/delegate` was revoked and its revocation row since purged
    /// (a `revocation_tombstone` remembers it, TC-4092).
    DelegationRevoked,
    /// A direct parent of the delegation being invoked or registered is
    /// revoked.
    ParentRevoked,
    /// A higher ancestor is revoked.
    AncestorRevoked,
}

impl RevocationCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DelegationRevoked => "delegation_revoked",
            Self::ParentRevoked => "parent_revoked",
            Self::AncestorRevoked => "ancestor_revoked",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "revocation")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false, unique)]
    pub id: Hash,

    pub revoker: String,
    pub revoked: Hash,
    pub serialization: Vec<u8>,
    pub revoked_at: Option<OffsetDateTime>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "actor::Entity",
        from = "Column::Revoker",
        to = "actor::Column::Id"
    )]
    Revoker,
    #[sea_orm(
        belongs_to = "delegation::Entity",
        from = "Column::Revoked",
        to = "delegation::Column::Id"
    )]
    Delegation,
}

impl Related<actor::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Revoker.def()
    }
}

impl Related<delegation::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Delegation.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

/// Maximum number of distinct delegation nodes examined while validating a
/// proof chain. This bounds database work for deep and wide proof DAGs.
pub const MAX_CHAIN_TRAVERSAL_NODES: usize = 64;

const PARENT_DELEGATION_PAGE_SIZE: usize = MAX_CHAIN_TRAVERSAL_NODES + 1;

#[derive(Debug, thiserror::Error)]
pub enum ChainTraversalError {
    #[error(transparent)]
    Db(#[from] DbErr),
    #[error("delegation-chain-traversal-limit-exceeded")]
    LimitExceeded,
}

/// Resolve revocation targets through the persisted canonical identity. The
/// exact-target branch also handles graph rows created directly by unit tests;
/// matching the canonical column covers a canonical CID with no stored row:
/// a CACAO is revoked by its canonical CID, and a historical CACAO row stored
/// under other bytes has an alias whose canonical hash differs from its id.
fn target_condition(id: SimpleExpr) -> Condition {
    use delegation_cid_alias::{Column as AliasColumn, Entity as AliasEntity};
    let canonical = Query::select()
        .column(AliasColumn::Canonical)
        .from(AliasEntity)
        .cond_where(
            Condition::any()
                .add(Expr::col(AliasColumn::Id).eq(id.clone()))
                .add(Expr::col(AliasColumn::Canonical).eq(id.clone())),
        )
        .to_owned();
    let equivalents = Query::select()
        .column(AliasColumn::Id)
        .from(AliasEntity)
        .and_where(Expr::col(AliasColumn::Canonical).in_subquery(canonical))
        .to_owned();
    Condition::any()
        .add(Expr::col((Entity, Column::Revoked)).eq(id))
        .add(Expr::col((Entity, Column::Revoked)).in_subquery(equivalents))
}

/// Correlated, indexed revocation exclusion for legacy delegation listings.
pub(crate) fn unrevoked_condition() -> SimpleExpr {
    Expr::exists(
        Query::select()
            .expr(Expr::value(1))
            .from(Entity)
            .cond_where(target_condition(
                Expr::col((delegation::Entity, delegation::Column::Id)).into(),
            ))
            .to_owned(),
    )
    .not()
}

/// Load effective revocations in one indexed batch while keeping the original
/// signed revocation target and bytes intact. The returned key is the queried
/// delegation, not necessarily the CID the owner named in the revocation.
pub(crate) async fn effective_rows<C: ConnectionTrait>(
    db: &C,
    ids: &[Hash],
) -> Result<Vec<(Hash, Model)>, DbErr> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    use delegation_cid_alias::{Column as AliasColumn, Entity as AliasEntity};
    let source = Alias::new("revocation_source_alias");
    let target = Alias::new("revocation_target_alias");
    let effective_id = Alias::new("effective_id");
    let columns = [
        Column::Id,
        Column::Revoker,
        Column::Revoked,
        Column::Serialization,
        Column::RevokedAt,
    ];
    let mut direct = Query::select();
    direct
        .columns(columns.map(|column| (Entity, column)))
        .expr_as(Expr::col((Entity, Column::Revoked)), effective_id.clone())
        .from(Entity)
        .and_where(Expr::col((Entity, Column::Revoked)).is_in(ids.iter().copied()));
    let mut aliased = Query::select();
    aliased
        .columns(columns.map(|column| (Entity, column)))
        .expr_as(Expr::col((source.clone(), AliasColumn::Id)), effective_id)
        .from_as(AliasEntity, source.clone())
        .join_as(
            JoinType::InnerJoin,
            AliasEntity,
            target.clone(),
            Expr::col((source.clone(), AliasColumn::Canonical))
                .equals((target.clone(), AliasColumn::Canonical)),
        )
        .join(
            JoinType::InnerJoin,
            Entity,
            Expr::col((target, AliasColumn::Id)).equals((Entity, Column::Revoked)),
        )
        .and_where(Expr::col((source, AliasColumn::Id)).is_in(ids.iter().copied()));
    // A self-alias appears in both branches. UNION removes that duplicate
    // without manufacturing a second revocation or rewriting its target.
    direct.union(UnionType::Distinct, aliased);
    db.query_all(db.get_database_backend().build(&direct))
        .await?
        .into_iter()
        .map(|row| {
            Ok((
                row.try_get("", "effective_id")?,
                Model::from_query_result(&row, "")?,
            ))
        })
        .collect()
}

/// Whether this delegation or any persisted equivalent CID has a row in the
/// `revocation` table. The state of a registered Policy/v3 root is held by the
/// root registry instead: see [`policy_root_states`], or [`any_revoked`] for
/// both stores.
///
/// Use the caller's transaction for an admission-time recheck; signed targets
/// and stored delegation IDs are never rewritten.
pub async fn is_revoked<C: ConnectionTrait>(db: &C, delegation_id: &Hash) -> Result<bool, DbErr> {
    Ok(Entity::find()
        .filter(target_condition(Expr::value(*delegation_id)))
        .one(db)
        .await?
        .is_some())
}

#[cfg(test)]
pub(crate) async fn first_revoked_ancestor<C: ConnectionTrait>(
    db: &C,
    start: &Hash,
) -> Result<Option<String>, ChainTraversalError> {
    for ancestor in ancestor_chain_ids(db, start).await?.into_iter().skip(1) {
        if is_revoked(db, &ancestor).await? {
            return Ok(Some(ancestor.to_cid(0x55).to_string()));
        }
    }
    Ok(None)
}

/// Whether `target`, `start` or any ancestor of `start` is revoked, in either
/// store, read in one statement (TC-2381).
///
/// A delegation is revoked by a row in the generic `revocation` table (under
/// every persisted equivalent CID, as in [`is_revoked`]) or, for a Policy/v3
/// root, by `policy_v3_root.revoked_at` / `revocation_bytes`. The
/// `RootRevocation/v1` route writes only the latter, so the generic table alone
/// reports such a root and its descendants active. A root counts as revoked
/// when the server would refuse it as `root-revoked`.
///
/// `policy_v3_root.root_cid` is the text CID of the root's content hash, which
/// SQL cannot derive from the binary hashes of the alias table, so the stored
/// encodings of the chain and `target` are read first and the policy side
/// matches their CIDs: a root revoked under one encoding is revoked under
/// every encoding (TC-4366).
///
/// A chain past the traversal budget still reports a revoked `target` as
/// revoked and is otherwise [`ChainTraversalError::LimitExceeded`].
pub(crate) async fn chain_revoked<C: ConnectionTrait>(
    db: &C,
    target: &Hash,
    start: &Hash,
) -> Result<bool, ChainTraversalError> {
    let mut ids = match ancestor_chain_ids(db, start).await {
        Ok(ids) => ids,
        Err(ChainTraversalError::LimitExceeded) => {
            return if any_revoked(db, &[*target]).await? {
                Ok(true)
            } else {
                Err(ChainTraversalError::LimitExceeded)
            };
        }
        Err(error) => return Err(error),
    };
    ids.push(*target);
    ids.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
    ids.dedup();
    Ok(any_revoked(db, &ids).await?)
}

/// Those of `ids` that have an ancestor whose signed start is after `now`.
/// A delegation is in force from the latest start in its chain, whether or
/// not it signs one itself; its own start is for the caller to check.
pub(crate) async fn with_ancestor_not_started<C: ConnectionTrait>(
    db: &C,
    ids: &[Hash],
    now: OffsetDateTime,
) -> Result<HashSet<Hash>, DbErr> {
    let backend = db.get_database_backend();
    let mut found = HashSet::new();
    for ids in ids.chunks(500) {
        let marks = (1..=ids.len())
            .map(|n| match backend {
                DbBackend::MySql => "?".to_string(),
                DbBackend::Postgres | DbBackend::Sqlite => format!("${n}"),
            })
            .collect::<Vec<_>>()
            .join(", ");
        let rows = db
            .query_all(Statement::from_sql_and_values(
                backend,
                format!(
                    "WITH RECURSIVE start_chain(leaf, id) AS (SELECT p.child, p.parent \
                     FROM parent_delegation p WHERE p.child IN ({marks}) \
                     UNION SELECT c.leaf, p.parent FROM parent_delegation p \
                     JOIN start_chain c ON p.child = c.id) \
                     SELECT c.leaf AS leaf, d.not_before AS not_before FROM start_chain c \
                     JOIN delegation d ON d.id = c.id WHERE d.not_before IS NOT NULL"
                ),
                ids.iter().copied().map(sea_orm::Value::from),
            ))
            .await?;
        for row in rows {
            if row.try_get::<OffsetDateTime>("", "not_before")? > now {
                found.insert(row.try_get::<Hash>("", "leaf")?);
            }
        }
    }
    Ok(found)
}

/// [`chain_revoked`] for a delegation that may not be stored yet: whether
/// `target`, any of `starts` (the delegations it cites) or any of their
/// ancestors is revoked, in either store. With no `starts`, only `target`.
pub async fn chain_revoked_from<C: ConnectionTrait>(
    db: &C,
    target: &Hash,
    starts: &[Hash],
) -> Result<bool, ChainTraversalError> {
    let mut ids = if starts.is_empty() {
        Vec::new()
    } else {
        match ancestor_chain_ids_for_roots(db, starts).await {
            Ok(ids) => ids,
            Err(ChainTraversalError::LimitExceeded) => {
                return if any_revoked(db, &[*target]).await? {
                    Ok(true)
                } else {
                    Err(ChainTraversalError::LimitExceeded)
                };
            }
            Err(error) => return Err(error),
        }
    };
    ids.push(*target);
    ids.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
    ids.dedup();
    Ok(any_revoked(db, &ids).await?)
}

/// `SELECT 1 WHERE EXISTS(generic) OR EXISTS(policy root)` over `ids`, after
/// one read of their stored encodings.
pub(crate) async fn any_revoked<C: ConnectionTrait>(db: &C, ids: &[Hash]) -> Result<bool, DbErr> {
    use delegation_cid_alias::{Column as AliasColumn, Entity as AliasEntity};
    let encodings = stored_encodings(db, ids).await?;
    let canonical = Query::select()
        .column(AliasColumn::Canonical)
        .from(AliasEntity)
        .cond_where(
            Condition::any()
                .add(Expr::col(AliasColumn::Id).is_in(ids.iter().copied()))
                .add(Expr::col(AliasColumn::Canonical).is_in(ids.iter().copied())),
        )
        .to_owned();
    let equivalents = Query::select()
        .column(AliasColumn::Id)
        .from(AliasEntity)
        .and_where(Expr::col(AliasColumn::Canonical).in_subquery(canonical))
        .to_owned();
    let generic = Query::select()
        .expr(Expr::value(1))
        .from(Entity)
        .cond_where(
            Condition::any()
                .add(Expr::col((Entity, Column::Revoked)).is_in(ids.iter().copied()))
                .add(Expr::col((Entity, Column::Revoked)).in_subquery(equivalents)),
        )
        .to_owned();
    let policy = Query::select()
        .expr(Expr::value(1))
        .from(policy_v3_root::Entity)
        .and_where(
            Expr::col(policy_v3_root::Column::RootCid).is_in(
                encodings
                    .iter()
                    .map(|(_, encoding)| encoding.to_cid(0x55).to_string()),
            ),
        )
        .cond_where(registry_revoked_condition())
        .to_owned();
    let statement = Query::select()
        .expr(Expr::value(1))
        .cond_where(Expr::exists(generic).or(Expr::exists(policy)))
        .to_owned();
    Ok(db
        .query_one(db.get_database_backend().build(&statement))
        .await?
        .is_some())
}

/// A `policy_v3_root` row that is revoked.
fn registry_revoked_condition() -> Condition {
    Condition::any()
        .add(Expr::col(policy_v3_root::Column::RevokedAt).is_not_null())
        .add(Expr::col(policy_v3_root::Column::RevocationBytes).is_not_null())
}

/// Root CIDs matched by one registry statement, below every backend's limit
/// on bound values.
const REGISTRY_READ_CHUNK: usize = 500;

/// Those of `ids` that the root registry holds as revoked under exactly this
/// CID, by primary key.
pub(crate) async fn revoked_in_registry<C: ConnectionTrait>(
    db: &C,
    ids: impl IntoIterator<Item = Hash>,
) -> Result<HashSet<Hash>, DbErr> {
    let by_cid = ids
        .into_iter()
        .map(|id| (id.to_cid(0x55).to_string(), id))
        .collect::<std::collections::HashMap<_, _>>();
    let cids = by_cid.keys().collect::<Vec<_>>();
    let mut revoked = HashSet::new();
    for chunk in cids.chunks(REGISTRY_READ_CHUNK) {
        let rows = policy_v3_root::Entity::find()
            .select_only()
            .column(policy_v3_root::Column::RootCid)
            .filter(policy_v3_root::Column::RootCid.is_in(chunk.iter().map(|cid| cid.as_str())))
            .filter(registry_revoked_condition())
            .into_tuple::<String>()
            .all(db)
            .await?;
        revoked.extend(rows.iter().filter_map(|cid| by_cid.get(cid).copied()));
    }
    Ok(revoked)
}

/// The state of the policy roots among some ids by the root registry.
#[derive(Default)]
pub(crate) struct PolicyRootStates {
    /// A stored encoding of the root has a revoked row (TC-4366).
    pub(crate) revoked: HashSet<Hash>,
    /// The root has its own row and no stored encoding has a revoked one.
    pub(crate) live: HashSet<Hash>,
}

/// The registry state of `ids`: one alias read and one registry read, or no
/// statement without `ids`. A caller that has the rows passes only those with
/// the policy root fact ([`delegation::has_policy_root_fact`]), so other
/// chains cost nothing.
pub(crate) async fn policy_root_states<C: ConnectionTrait>(
    db: &C,
    ids: &[Hash],
) -> Result<PolicyRootStates, DbErr> {
    let mut states = PolicyRootStates::default();
    for chunk in ids.chunks(REGISTRY_READ_CHUNK) {
        for (id, cid, revoked) in policy_root_rows(db, chunk).await? {
            if revoked {
                states.revoked.insert(id);
            } else if cid == id.to_cid(0x55).to_string() {
                states.live.insert(id);
            }
        }
    }
    states.live.retain(|id| !states.revoked.contains(id));
    Ok(states)
}

/// Each of `ids` paired with itself and with every other stored encoding of
/// the same delegation (TC-4366): the two encodings of an ECDSA signature
/// share one canonical alias.
pub(crate) async fn stored_encodings<C: ConnectionTrait>(
    db: &C,
    ids: &[Hash],
) -> Result<Vec<(Hash, Hash)>, DbErr> {
    use delegation_cid_alias::{Column as AliasColumn, Entity as AliasEntity};
    let mut pairs: Vec<(Hash, Hash)> = ids.iter().map(|id| (*id, *id)).collect();
    if ids.is_empty() {
        return Ok(pairs);
    }
    let source = Alias::new("source_alias");
    let twin = Alias::new("twin_alias");
    let query = Query::select()
        .expr_as(
            Expr::col((source.clone(), AliasColumn::Id)),
            Alias::new("id"),
        )
        .expr_as(
            Expr::col((twin.clone(), AliasColumn::Id)),
            Alias::new("twin"),
        )
        .from_as(AliasEntity, source.clone())
        .join_as(
            JoinType::InnerJoin,
            AliasEntity,
            twin.clone(),
            Expr::col((source.clone(), AliasColumn::Canonical))
                .equals((twin.clone(), AliasColumn::Canonical)),
        )
        .and_where(Expr::col((source.clone(), AliasColumn::Id)).is_in(ids.iter().copied()))
        .and_where(Expr::col((twin, AliasColumn::Id)).not_equals((source, AliasColumn::Id)))
        .to_owned();
    for row in db
        .query_all(db.get_database_backend().build(&query))
        .await?
    {
        pairs.push((row.try_get("", "id")?, row.try_get("", "twin")?));
    }
    Ok(pairs)
}

/// The registered Policy/v3 root rows of every stored encoding of `ids`, as
/// (queried id, the row's root CID, revoked), in one registry read. A row is
/// revoked by `revoked_at` or `revocation_bytes`; a root revoked under one
/// encoding is revoked under every encoding (TC-4366).
pub(crate) async fn policy_root_rows<C: ConnectionTrait>(
    db: &C,
    ids: &[Hash],
) -> Result<Vec<(Hash, String, bool)>, DbErr> {
    let encodings = stored_encodings(db, ids)
        .await?
        .into_iter()
        .map(|(id, encoding)| (id, encoding.to_cid(0x55).to_string()))
        .collect::<Vec<_>>();
    let rows = policy_v3_root::Entity::find()
        .select_only()
        .column(policy_v3_root::Column::RootCid)
        .expr_as(
            Expr::col(policy_v3_root::Column::RevokedAt)
                .is_not_null()
                .or(Expr::col(policy_v3_root::Column::RevocationBytes).is_not_null()),
            "revoked",
        )
        .filter(
            policy_v3_root::Column::RootCid.is_in(
                encodings
                    .iter()
                    .map(|(_, cid)| cid.clone())
                    .collect::<HashSet<_>>(),
            ),
        )
        .into_tuple::<(String, bool)>()
        .all(db)
        .await?
        .into_iter()
        .collect::<std::collections::HashMap<_, _>>();
    Ok(encodings
        .into_iter()
        .filter_map(|(id, cid)| rows.get(&cid).map(|revoked| (id, cid, *revoked)))
        .collect())
}

pub(crate) async fn ancestor_chain_ids<C: ConnectionTrait>(
    db: &C,
    start: &Hash,
) -> Result<Vec<Hash>, ChainTraversalError> {
    ancestor_chain_ids_for_roots(db, &[*start]).await
}

pub(crate) async fn ancestor_chain_ids_for_roots<C: ConnectionTrait>(
    db: &C,
    roots: &[Hash],
) -> Result<Vec<Hash>, ChainTraversalError> {
    let mut frontier = roots.to_vec();
    frontier.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
    frontier.dedup();
    if frontier.len() > MAX_CHAIN_TRAVERSAL_NODES {
        return Err(ChainTraversalError::LimitExceeded);
    }
    let mut visited = HashSet::new();
    let mut ordered = Vec::new();
    while let Some(current) = frontier.pop() {
        if !visited.insert(current) {
            continue;
        }
        if visited.len() > MAX_CHAIN_TRAVERSAL_NODES {
            return Err(ChainTraversalError::LimitExceeded);
        }
        ordered.push(current);

        // Page parent edges. A single capped query can hide an unvisited
        // parent behind rows that are already in `visited` or `frontier`.
        // Continue until the child is exhausted or the actual closure exceeds
        // the node budget.
        let mut offset = 0;
        loop {
            let page_size = PARENT_DELEGATION_PAGE_SIZE;
            let parents = parent_delegations::Entity::find()
                .filter(parent_delegations::Column::Child.eq(current))
                .order_by_asc(parent_delegations::Column::Parent)
                .limit(page_size as u64)
                .offset(offset as u64)
                .all(db)
                .await?;
            let page_len = parents.len();
            for link in parents {
                if !visited.contains(&link.parent) && !frontier.contains(&link.parent) {
                    if visited.len() + frontier.len() >= MAX_CHAIN_TRAVERSAL_NODES {
                        return Err(ChainTraversalError::LimitExceeded);
                    }
                    frontier.push(link.parent);
                }
            }
            if page_len < page_size {
                break;
            }
            offset += page_len;
        }
    }
    Ok(ordered)
}

/// The delegation-control action being authorized. Status is visible to both
/// parties of a grant; revocation stays on the issuing side, so a recipient
/// (for example the holder of a shared link key) cannot cut off a grant that
/// others also rely on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ControlAction {
    Revoke,
    Status,
    Renew,
}
impl ControlAction {
    fn ability(self) -> &'static str {
        match self {
            Self::Revoke => "tinycloud.delegation/revoke",
            Self::Status => "tinycloud.delegation/status",
            Self::Renew => "tinycloud.delegation/renew",
        }
    }

    /// Whether `principal` is a party to `delegation` that may take this
    /// action on it directly, without space ownership.
    pub(crate) fn party_may_act(self, delegation: &delegation::Model, principal: &str) -> bool {
        did_principal_matches(&delegation.delegator, principal)
            || (self == Self::Status && did_principal_matches(&delegation.delegatee, principal))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ControlProofDecision {
    DirectSigner(String),
    Scoped(ScopedControl),
    /// A valid proof that carries no grant for this action. It adds no
    /// authority; the signer keeps only its own party authority.
    Ungranted,
    Denied,
}

/// One resource of a control grant, typed when the grant is loaded. Rows
/// that are none of these are dropped, so no other resource can ever widen
/// a control.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ControlScope {
    /// Exactly `urn:cid:<target>`.
    Cid(Hash),
    /// A `<space>/delegation` root of a space the grantor owns.
    Space(SpaceId),
    /// An encryption network the grantor owns. Compared as a parsed
    /// `NetworkId` (canonical owner DID, including chain id, plus name), so
    /// lowercase and EIP-55 spellings of one network are the same network.
    Network(NetworkId),
}

impl ControlScope {
    /// `names_target` is whether `resource` is an exact `urn:cid:` naming a
    /// stored encoding of `target`.
    fn parse(
        resource: &Resource,
        target: &Hash,
        names_target: bool,
        grantor: &str,
    ) -> Option<Self> {
        match resource {
            Resource::Other(_) if names_target => Some(Self::Cid(*target)),
            Resource::Other(uri) => uri
                .as_str()
                .parse::<NetworkId>()
                .ok()
                .filter(|network| did_principal_matches(network.owner_did(), grantor))
                .map(Self::Network),
            Resource::TinyCloud(resource) => (resource.service().as_str() == "delegation"
                && resource
                    .path()
                    .map(|path| path.as_str().is_empty())
                    .unwrap_or(true)
                && resource.query().is_none()
                && resource.fragment().is_none()
                && did_principal_matches(resource.space().did().as_str(), grantor))
            .then(|| Self::Space(resource.space().clone())),
        }
    }

    fn covers(&self, resource: &Resource) -> bool {
        match (self, resource) {
            (Self::Space(space), Resource::TinyCloud(resource)) => resource.space() == space,
            // A target row that does not parse as a network is never covered.
            (Self::Network(network), Resource::Other(uri)) => uri
                .as_str()
                .parse::<NetworkId>()
                .is_ok_and(|target| &target == network),
            _ => false,
        }
    }
}

/// A current control grant bound to one requested target. Keep its complete
/// typed scopes: owning a space or network does not make a grant that names
/// it account-wide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScopedControl {
    action: ControlAction,
    target: Hash,
    grantor: String,
    scopes: Vec<ControlScope>,
}

impl ScopedControl {
    fn has_cid_scope(&self) -> bool {
        self.scopes.contains(&ControlScope::Cid(self.target))
    }

    /// Check the grantor's direct party authority within an exact-CID grant.
    pub(crate) fn directly_authorizes_cid(
        &self,
        target: &Hash,
        delegation: &delegation::Model,
    ) -> bool {
        self.target == *target
            && self.has_cid_scope()
            && self.action.party_may_act(delegation, &self.grantor)
    }

    /// Require exact-CID authority, or coverage of every target row: a space
    /// row by its complete SpaceId, a network row by the identical network.
    /// No other resource is ever covered.
    pub(crate) fn authorizes_target(
        &self,
        target: &Hash,
        delegation: &delegation::Model,
        target_abilities: &[abilities::Model],
    ) -> bool {
        if self.target != *target {
            return false;
        }
        // Its issuer must still have direct authority over an exact-CID target.
        if self.has_cid_scope()
            && (self.directly_authorizes_cid(target, delegation)
                || self.grantor_owns_a_target_resource(target_abilities))
        {
            return true;
        }
        self.scopes_cover_every_row(target_abilities)
    }

    /// Whether the control authorizes `target` only because its grantor is
    /// the target's delegator: the grantor owns no resource of the target and
    /// the typed scopes do not cover every target row.
    pub(crate) fn rests_only_on_party_authority(
        &self,
        target: &Hash,
        delegation: &delegation::Model,
        target_abilities: &[abilities::Model],
    ) -> bool {
        self.directly_authorizes_cid(target, delegation)
            && !self.grantor_owns_a_target_resource(target_abilities)
            && !self.scopes_cover_every_row(target_abilities)
    }

    /// Whether the grantor owns a space or encryption network one of the
    /// target's rows names ([`Resource::owned_by`]).
    fn grantor_owns_a_target_resource(&self, target_abilities: &[abilities::Model]) -> bool {
        target_abilities
            .iter()
            .any(|ability| ability.resource.owned_by(&self.grantor))
    }

    fn scopes_cover_every_row(&self, target_abilities: &[abilities::Model]) -> bool {
        !target_abilities.is_empty()
            && target_abilities.iter().all(|target_ability| {
                self.scopes
                    .iter()
                    .any(|scope| scope.covers(&target_ability.resource))
            })
    }
}

/// Resolve a direct signer or the complete, target-bound control grant.
/// Proof-bearing authority keeps its resource scopes through authorization;
/// invalid proofs never fall back to the signer's or grantor's other rights.
#[cfg(test)]
pub(crate) async fn control_proof_decision<C: ConnectionTrait>(
    db: &C,
    signer: &str,
    proofs: &[Cid],
    action: ControlAction,
    target: &Hash,
) -> Result<ControlProofDecision, DbErr> {
    control_proof_decision_with_encryption(db, signer, proofs, action, target, None).await
}

pub(crate) async fn control_proof_decision_with_encryption<C: ConnectionTrait>(
    db: &C,
    signer: &str,
    proofs: &[Cid],
    action: ControlAction,
    target: &Hash,
    encryption: Option<&crate::encryption::ColumnEncryption>,
) -> Result<ControlProofDecision, DbErr> {
    control_proof_decision_at_with_encryption(
        db,
        signer,
        proofs,
        action,
        target,
        OffsetDateTime::now_utc(),
        encryption,
    )
    .await
}

pub(crate) async fn control_proof_decision_at_with_encryption<C: ConnectionTrait>(
    db: &C,
    signer: &str,
    proofs: &[Cid],
    action: ControlAction,
    target: &Hash,
    now: OffsetDateTime,
    encryption: Option<&crate::encryption::ColumnEncryption>,
) -> Result<ControlProofDecision, DbErr> {
    if proofs.is_empty() {
        return Ok(ControlProofDecision::DirectSigner(signer.to_string()));
    }
    if proofs.len() != 1 {
        return Ok(ControlProofDecision::Denied);
    }

    let proof_id = Hash::from(proofs[0]);
    let renewal_lease_proof = db
        .query_one(Statement::from_sql_and_values(
            db.get_database_backend(),
            "SELECT 1 AS lease FROM renewal_lease WHERE lease_cid = $1 LIMIT 1",
            [sea_orm::sea_query::Value::Bytes(Some(Box::new(
                proof_id.as_ref().to_vec(),
            )))],
        ))
        .await?;
    if renewal_lease_proof.is_some() && action != ControlAction::Renew {
        return Ok(ControlProofDecision::Denied);
    }
    let Some(parent) = delegation::Entity::find_by_id(proof_id).one(db).await? else {
        return Ok(ControlProofDecision::Denied);
    };
    if !did_principal_matches(&parent.delegatee, signer)
        || parent.expiry.map(|expiry| now >= expiry).unwrap_or(false)
        || parent
            .not_before
            .map(|not_before| now < not_before)
            .unwrap_or(false)
    {
        return Ok(ControlProofDecision::Denied);
    }

    if matches!(action, ControlAction::Status | ControlAction::Renew) {
        match crate::models::invocation::preflight_terminal_ancestors(db, &[proofs[0]], encryption)
            .await
        {
            Ok(()) => {}
            Err(crate::models::invocation::Error::Db(error)) => return Err(error),
            Err(crate::models::invocation::Error::InvalidInvocation(_)) => {
                return Ok(ControlProofDecision::Denied);
            }
        }
    }

    let chain_nodes = match ancestor_chain_ids(db, &proof_id).await {
        Ok(nodes) => nodes,
        Err(ChainTraversalError::Db(error)) => return Err(error),
        Err(ChainTraversalError::LimitExceeded) => return Ok(ControlProofDecision::Denied),
    };
    if any_revoked(db, &chain_nodes).await? {
        return Ok(ControlProofDecision::Denied);
    }
    if !with_ancestor_not_started(db, &[proof_id], now)
        .await?
        .is_empty()
    {
        return Ok(ControlProofDecision::Denied);
    }

    let target_canonical = canonical_identity(db, *target).await?;
    let mut scopes: Vec<ControlScope> = Vec::new();
    for ability in abilities::Entity::find()
        .filter(abilities::Column::Delegation.eq(proof_id))
        .filter(abilities::Column::Ability.eq(action.ability()))
        .all(db)
        .await?
    {
        // An exact-CID grant covers every stored encoding of its target.
        let names_target = match &ability.resource {
            Resource::Other(resource) => match resource
                .as_str()
                .strip_prefix("urn:cid:")
                .and_then(|cid| cid.parse::<Cid>().ok())
            {
                Some(cid) => canonical_identity(db, Hash::from(cid)).await? == target_canonical,
                None => false,
            },
            Resource::TinyCloud(_) => false,
        };
        if let Some(scope) =
            ControlScope::parse(&ability.resource, target, names_target, &parent.delegator)
        {
            scopes.push(scope);
        }
    }
    if scopes.is_empty() {
        return Ok(ControlProofDecision::Ungranted);
    }
    Ok(ControlProofDecision::Scoped(ScopedControl {
        action,
        target: *target,
        grantor: parent.delegator,
        scopes,
    }))
}

/// The persisted canonical identity of a delegation CID: its alias row's
/// canonical hash, or the CID itself when it has no alias row (a canonical CID,
/// or a graph row created directly by unit tests).
async fn canonical_identity<C: ConnectionTrait>(db: &C, id: Hash) -> Result<Hash, DbErr> {
    Ok(delegation_cid_alias::Entity::find_by_id(id)
        .one(db)
        .await?
        .map(|alias| alias.canonical)
        .unwrap_or(id))
}

/// The stored delegation a CID names: the row with that ID, or the stored
/// historical encoding whose canonical identity it is. Signed CIDs stay as
/// signed; authorization uses the stored row. When several stored encodings
/// share the canonical identity, the lowest stored ID is chosen so the result
/// is the same on every call and every database.
pub(crate) async fn target_for_cid<C: ConnectionTrait>(
    db: &C,
    target: Hash,
) -> Result<Option<delegation::Model>, DbErr> {
    if let Some(row) = delegation::Entity::find_by_id(target).one(db).await? {
        return Ok(Some(row));
    }
    let Some(alias) = delegation_cid_alias::Entity::find()
        .filter(delegation_cid_alias::Column::Canonical.eq(target))
        .order_by_asc(delegation_cid_alias::Column::Id)
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    delegation::Entity::find_by_id(alias.id).one(db).await
}

/// The target of a capability that is exactly `tinycloud.delegation/revoke`
/// on exactly `urn:cid:<target>`.
fn exact_cid_revoke_target(cap: &crate::util::Capability) -> Option<Hash> {
    if cap.ability.as_ref().as_ref() != ControlAction::Revoke.ability() {
        return None;
    }
    let Resource::Other(resource) = &cap.resource else {
        return None;
    };
    resource
        .as_str()
        .strip_prefix("urn:cid:")
        .and_then(|cid| cid.parse::<Cid>().ok())
        .map(Hash::from)
}

/// Whether `owner` may issue a parentless `tinycloud.delegation/revoke` grant
/// on exactly `urn:cid:<target>`: the target is stored and one of its
/// persisted abilities names a space or encryption network `owner` owns.
pub(crate) async fn owner_controls_target<C: ConnectionTrait>(
    db: &C,
    owner: &str,
    cap: &crate::util::Capability,
) -> Result<bool, DbErr> {
    let Some(target) = exact_cid_revoke_target(cap) else {
        return Ok(false);
    };
    let Some(target) = target_for_cid(db, target).await? else {
        return Ok(false);
    };
    Ok(abilities::Entity::find()
        .filter(abilities::Column::Delegation.eq(target.id))
        .all(db)
        .await?
        .iter()
        .any(|row| row.resource.owned_by(owner)))
}

/// TC-3150: whether parentless `grant` is a delegator handing its own
/// delegatee revocation of exactly what it delegated. It must carry exactly
/// one capability, `tinycloud.delegation/revoke` on exactly `urn:cid:<D>`,
/// with D already stored (so no grant can be issued ahead of D). Its issuer
/// must be D's delegator and its audience D's delegatee, compared as
/// principal DIDs. It must expire no later than D. Any other audience is
/// refused, so a delegator can't hand revocation of its grants to a third
/// party.
pub(crate) async fn delegator_hands_back_revoke<C: ConnectionTrait>(
    db: &C,
    grant: &crate::util::DelegationInfo,
) -> Result<bool, DbErr> {
    let [cap] = grant.capabilities.as_slice() else {
        return Ok(false);
    };
    let Some(target) = exact_cid_revoke_target(cap) else {
        return Ok(false);
    };
    let Some(target) = target_for_cid(db, target).await? else {
        return Ok(false);
    };
    let within_target_expiry = match target.expiry {
        Some(target_expiry) => grant.expiry.is_some_and(|expiry| expiry <= target_expiry),
        None => true,
    };
    Ok(within_target_expiry
        && did_principal_matches(&target.delegator, &grant.delegator)
        && did_principal_matches(&target.delegatee, &grant.delegate))
}

/// Whether one of this node's own keys issued a delegation in the chain of
/// `proofs`, a control over `target`. Such a chain hands on no control.
async fn issued_by_local<C: ConnectionTrait, K: Secrets>(
    db: &C,
    proofs: &[Cid],
    target: Hash,
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<bool, DbErr> {
    let Some(local) = local_principals else {
        return Ok(false);
    };
    for proof in proofs {
        let chain = match ancestor_chain_ids(db, &Hash::from(*proof)).await {
            Ok(chain) => chain,
            Err(ChainTraversalError::Db(error)) => return Err(error),
            Err(ChainTraversalError::LimitExceeded) => return Ok(true),
        };
        let issuers: Vec<String> = delegation::Entity::find()
            .select_only()
            .column(delegation::Column::Delegator)
            .distinct()
            .filter(delegation::Column::Id.is_in(chain))
            .into_tuple()
            .all(db)
            .await?;
        for issuer in issuers {
            if local.is_party(db, &issuer, target).await? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Refuse a grant of `tinycloud.delegation/revoke` issued with one of this
/// node's own keys: a host key is looked for in the spaces the grant names
/// and in those of the delegation it is to revoke.
pub(crate) async fn refuse_local_control_grant<C: ConnectionTrait, K: Secrets>(
    db: &C,
    grant: &crate::util::DelegationInfo,
    local: &LocalPrincipals<'_, K>,
) -> Result<(), delegation::Error> {
    let revoke = |cap: &&crate::util::Capability| {
        cap.ability.as_ref().as_ref() == ControlAction::Revoke.ability()
    };
    let mut controls = grant.capabilities.iter().filter(revoke).peekable();
    if controls.peek().is_none() {
        return Ok(());
    }
    let mut refused = local.contains(db, &grant.delegator, grant.spaces()).await?;
    for target in controls.filter_map(exact_cid_revoke_target) {
        if refused {
            break;
        }
        if let Some(target) = target_for_cid(db, target).await? {
            refused = local.is_party(db, &grant.delegator, target.id).await?;
        }
    }
    if refused {
        return Err(
            delegation::DelegationError::UnauthorizedDelegator(grant.delegator.clone()).into(),
        );
    }
    Ok(())
}

/// Whether a delegation in the chain `delegation` was issued under (its
/// ancestors, not `delegation` itself) is revoked. A chain too long to walk
/// counts as revoked.
async fn issuing_chain_revoked<C: ConnectionTrait>(
    db: &C,
    delegation: &delegation::Model,
) -> Result<bool, DbErr> {
    let mut chain = match ancestor_chain_ids(db, &delegation.id).await {
        Ok(chain) => chain,
        Err(ChainTraversalError::Db(error)) => return Err(error),
        Err(ChainTraversalError::LimitExceeded) => return Ok(true),
    };
    chain.retain(|node| *node != delegation.id);
    if chain.is_empty() {
        return Ok(false);
    }
    any_revoked(db, &chain).await
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Db(#[from] DbErr),
    #[error(transparent)]
    InvalidRevocation(#[from] RevocationError),
}

#[derive(Debug, thiserror::Error)]
pub enum RevocationError {
    #[error("Revocation expired or not yet valid")]
    InvalidTime,
    #[error("Failed to verify signature")]
    InvalidSignature,
    #[error("did_method_disabled: DID method `{0}` is not resolvable on this node")]
    UnsupportedDidMethod(String),
    #[error("did_unverifiable: this `did:{0}` identifier is malformed or names a key type this node cannot verify")]
    UnverifiableDid(String),
    #[error("did_url_query_rejected: issuer DID URL must not carry a query")]
    DidUrlQueryRejected,
    #[error("Unauthorized Revoker")]
    UnauthorizedRevoker(String),
    /// The revoker is one of this node's own keys, whatever else arrives.
    #[error("Unauthorized Revoker")]
    OwnKey(String),
    #[error("Cannot find parent delegation")]
    MissingParents,
}

#[cfg(test)]
pub(crate) async fn process<C: ConnectionTrait>(
    db: &C,
    revocation: Revocation,
) -> Result<Hash, Error> {
    process_with(
        db,
        revocation,
        false,
        None::<&LocalPrincipals<'_, crate::keys::StaticSecret>>,
    )
    .await
}

/// As [`process`]. With `signature_verified` the caller checked these exact
/// signed bytes with [`check_signature`] before its transaction (TC-2986);
/// only the time window is checked here.
pub(crate) async fn process_with<C: ConnectionTrait, K: Secrets>(
    db: &C,
    revocation: Revocation,
    signature_verified: bool,
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<Hash, Error> {
    process_checked(
        db,
        revocation,
        signature_verified,
        true,
        None,
        local_principals,
    )
    .await
}

/// Register a revocation pulled from a replication peer's log. The caller
/// checked its signature with [`check_signature`]. Its target and revoker
/// are checked as for a local write, but not its time window: it was valid
/// when the origin host accepted it. An already stored revocation answers
/// its hash.
pub(crate) async fn process_replicated<C: ConnectionTrait, K: Secrets>(
    db: &C,
    revocation: Revocation,
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<Hash, Error> {
    let id = hash(&revocation.1);
    if Entity::find_by_id(id).one(db).await?.is_some() {
        return Ok(id);
    }
    process_checked(db, revocation, true, false, None, local_principals).await
}

/// Register a revocation kept in `pending_revocation` once the delegation it
/// waited for is stored in this transaction. Its signature was checked when it
/// was pulled. As [`process_replicated`], except that a control grant it cites
/// is checked for its validity window at `received_at`, when this host kept
/// it, and its revoker's actor row is written if missing.
pub(crate) async fn process_pending<C: ConnectionTrait, K: Secrets>(
    db: &C,
    revocation: Revocation,
    received_at: OffsetDateTime,
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<Hash, Error> {
    let id = hash(&revocation.1);
    if Entity::find_by_id(id).one(db).await?.is_some() {
        return Ok(id);
    }
    process_checked(
        db,
        revocation,
        true,
        false,
        Some(received_at),
        local_principals,
    )
    .await
}

/// What a revocation that does not apply yet waits for: its target, when no
/// stored delegation is the one it names, or else the control grant it cites
/// as its single proof, when that is not stored. `None` when neither is
/// missing.
pub(crate) async fn awaited_delegation<C: ConnectionTrait>(
    db: &C,
    r: &crate::util::RevocationInfo,
) -> Result<Option<Hash>, DbErr> {
    let target = Hash::from(r.revoked);
    if target_for_cid(db, target).await?.is_none() {
        return Ok(Some(target));
    }
    // A control grant is found by its exact id (see
    // `control_proof_decision_at_with_encryption`).
    if let [proof] = r.parents.as_slice() {
        let proof = Hash::from(*proof);
        if delegation::Entity::find_by_id(proof)
            .one(db)
            .await?
            .is_none()
        {
            return Ok(Some(proof));
        }
    }
    Ok(None)
}

/// `kept_at`: the revocation was kept in `pending_revocation` at that time
/// (see [`process_pending`]).
async fn process_checked<C: ConnectionTrait, K: Secrets>(
    db: &C,
    revocation: Revocation,
    signature_verified: bool,
    check_time: bool,
    kept_at: Option<OffsetDateTime>,
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<Hash, Error> {
    let (r, serialization) = (revocation.0, revocation.1);

    // W1 (audit P0 finding 5): verify both CACAO and did:key/UCAN format
    // revocations. The route accepts either suite so the Policy Engine
    // active_cutoff loop can rely on a single endpoint regardless of
    // whether the Grant Issuer signs with SIWE or did:key.
    if !signature_verified {
        check_signature(&r.revocation).await?;
    }
    // TC-2871: the shared purge lock comes before the standing reads, so GC
    // cannot retire the target between the check and the insert. A kept
    // revocation also writes its revoker's actor row in the same statement:
    // it is applied inside another write, which it must not fail.
    match kept_at {
        Some(_) => crate::space_purge_records::operation_actors(db, &[&r.revoker]).await?,
        None => crate::space_purge_records::operation(db).await?,
    }
    let authorized_at = kept_at.unwrap_or_else(OffsetDateTime::now_utc);
    let delegation = check_standing(db, &r, check_time, authorized_at, local_principals).await?;
    let hash: Hash = hash(&serialization);

    match Entity::insert(ActiveModel::from(Model {
        id: hash,
        serialization,
        revoker: r.revoker,
        revoked: delegation.id,
        revoked_at: Some(OffsetDateTime::now_utc()),
    }))
    .on_conflict(OnConflict::column(Column::Id).do_nothing().to_owned())
    .exec(db)
    .await
    {
        Err(DbErr::RecordNotInserted) => return Ok(hash),
        r => {
            r?;
        }
    };

    if !r.parents.is_empty() {
        parent_delegations::Entity::insert_many(r.parents.into_iter().map(|p| {
            parent_delegations::ActiveModel::from(parent_delegations::Model {
                child: hash,
                parent: p.into(),
            })
        }))
        .exec(db)
        .await?;
    }

    crate::space_purge_records::request_for_records(db, &[delegation.id]).await?;
    Ok(hash)
}

/// The checks of [`process_with`] after the signature: the revocation's time
/// window now, its target is stored, and the revoker may revoke it, with a
/// cited control grant valid at `authorized_at`. Returns the stored target.
async fn check_standing<C: ConnectionTrait, K: Secrets>(
    db: &C,
    r: &crate::util::RevocationInfo,
    check_time: bool,
    authorized_at: OffsetDateTime,
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<delegation::Model, Error> {
    let t = OffsetDateTime::now_utc();
    let in_window = !check_time
        || match &r.revocation {
            TinyCloudRevocation::Cacao(c) => c.payload().valid_at(&t),
            TinyCloudRevocation::Ucan(u) => u.payload().validate_time(None).is_ok(),
        };
    if !in_window {
        return Err(RevocationError::InvalidTime.into());
    }

    let requested = Hash::from(r.revoked);
    let delegation = target_for_cid(db, requested)
        .await?
        .ok_or(RevocationError::MissingParents)?;

    if let Some(local) = local_principals {
        if local.is_party(db, &r.revoker, delegation.id).await? {
            return Err(RevocationError::OwnKey(r.revoker.clone()).into());
        }
    }

    // W1 (audit P0 finding 5) and TC-1436: authorized revokers are
    //   1. the delegator that issued this delegation (an intermediate
    //      delegator revokes the descendants it issued), or
    //   2. the owner of a space or encryption network the delegation's
    //      persisted abilities target (owner-authorized active_cutoff), or
    //   3. the holder of a current revoke control grant issued by one of
    //      the above.
    // The delegatee alone is never authorized: it may hold a key that
    // others share, and revoking would cut them off as well.
    if !revoker_is_authorized(
        db,
        &delegation,
        &requested,
        &r.revoker,
        &r.parents,
        authorized_at,
        local_principals,
    )
    .await?
    {
        return Err(RevocationError::UnauthorizedRevoker(r.revoker.clone()).into());
    }
    Ok(delegation)
}

/// The checks of [`process_with`] after the signature, run on the pool
/// before a revocation takes any chain guard, space write order or
/// transaction (TC-3000): a stranger or an expired revocation is refused here
/// instead of queueing behind the target's locks. They run again inside the
/// transaction, which stays the authority. Returns the stored target.
pub(crate) async fn precheck<C: ConnectionTrait, K: Secrets>(
    db: &C,
    revocation: &Revocation,
    local_principals: &LocalPrincipals<'_, K>,
) -> Result<delegation::Model, Error> {
    check_standing(
        db,
        &revocation.0,
        true,
        OffsetDateTime::now_utc(),
        Some(local_principals),
    )
    .await
}

/// Check a revocation's signature: CPU, or a DID resolution when network
/// methods are on. Runs before any lock (TC-2986).
pub(crate) async fn check_signature(revocation: &TinyCloudRevocation) -> Result<(), Error> {
    match revocation {
        TinyCloudRevocation::Cacao(c) => {
            c.verify()
                .await
                .map_err(|_| RevocationError::InvalidSignature)?;
        }
        TinyCloudRevocation::Ucan(u) => {
            verify_ucan_signature(u)
                .await
                .map_err(|error| match error {
                    UcanVerifyError::MethodDisabled { method } => {
                        RevocationError::UnsupportedDidMethod(method)
                    }
                    UcanVerifyError::Unverifiable { method } => {
                        RevocationError::UnverifiableDid(method)
                    }
                    UcanVerifyError::QueryRejected => RevocationError::DidUrlQueryRejected,
                    UcanVerifyError::Timeout | UcanVerifyError::Invalid => {
                        RevocationError::InvalidSignature
                    }
                })?;
        }
    }
    Ok(())
}

/// W1 (audit P0 finding 5): authorize the revoker.
///
/// Accepted paths:
///   * direct delegator match: the issuer revokes what it issued
///   * owner-authorized — the revoker is the owner of a space or encryption
///     network (a network, key or key-prefix URN, TC-3858) that the
///     delegation's persisted abilities target. This is what unlocks
///     `active_cutoff`: the data owner can revoke any grant against their
///     own space or network without needing to be the original signer.
///   * a target-bound revoke control grant from either of the above
///
/// The delegatee is not a revoker (TC-1436). A control grant is checked for
/// its validity window at `at`.
async fn revoker_is_authorized<C: ConnectionTrait, K: Secrets>(
    db: &C,
    delegation: &delegation::Model,
    requested: &Hash,
    revoker: &str,
    proofs: &[Cid],
    at: OffsetDateTime,
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<bool, DbErr> {
    let principal = match control_proof_decision_at_with_encryption(
        db,
        revoker,
        proofs,
        ControlAction::Revoke,
        requested,
        at,
        None,
    )
    .await?
    {
        ControlProofDecision::DirectSigner(principal) => principal,
        ControlProofDecision::Scoped(control) => {
            let target_abilities = abilities::Entity::find()
                .filter(abilities::Column::Delegation.eq(delegation.id))
                .all(db)
                .await?;
            // TC-3150: a control that rests only on its grantor being the
            // target's delegator carries that delegator's authority, which
            // ends when the chain the target was issued under is revoked.
            if control.authorizes_target(requested, delegation, &target_abilities)
                && !(control.rests_only_on_party_authority(
                    requested,
                    delegation,
                    &target_abilities,
                ) && issuing_chain_revoked(db, delegation).await?)
                && !issued_by_local(db, proofs, delegation.id, local_principals).await?
            {
                return Ok(true);
            }
            // A proof that does not grant revoke leaves the signer's own
            // party authority in force: the delegator of this delegation.
            return Ok(ControlAction::Revoke.party_may_act(delegation, revoker));
        }
        ControlProofDecision::Ungranted => {
            return Ok(ControlAction::Revoke.party_may_act(delegation, revoker))
        }
        ControlProofDecision::Denied => return Ok(false),
    };
    if ControlAction::Revoke.party_may_act(delegation, &principal) {
        return Ok(true);
    }

    let ability_rows = abilities::Entity::find()
        .filter(abilities::Column::Delegation.eq(delegation.id))
        .all(db)
        .await?;
    let authorized = ability_rows
        .iter()
        .any(|row| row.resource.owned_by(&principal));
    if authorized {
        // Observe every affected resource, not just the owner-match witness.
        for row in &ability_rows {
            if let Some(space) = row.resource.space() {
                crate::request_telemetry::observe_space(space);
            }
        }
    }
    Ok(authorized)
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn did_web_refusal_precedes_resolution() {
        use crate::test_support::did_resolution::*;
        use tinycloud_auth::ssi::jwk::{Algorithm, JWK};
        let listener = bound_listener();
        let issuer = format!(
            "did:web:127.0.0.1%3A{}",
            listener.local_addr().unwrap().port()
        );
        let jwk = JWK::generate_ed25519().unwrap();
        let mut payload = signed_ucan(&issuer, &jwk, Algorithm::EdDSA)
            .payload()
            .clone();
        payload.attenuation.with_actions(
            format!("urn:cid:{}", payload.proof[0]).parse().unwrap(),
            [("tinycloud.delegation/revoke".parse().unwrap(), [])],
        );
        let ucan = payload.sign(Algorithm::EdDSA, &jwk).unwrap();
        let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        let token = ucan.encode().unwrap();
        let event = crate::events::Revocation::from_header_ser::<
            tinycloud_auth::authorization::TinyCloudRevocation,
        >(&token)
        .unwrap();
        let result = super::process(&db, event).await;
        assert!(
            matches!(result, Err(super::Error::InvalidRevocation(super::RevocationError::UnsupportedDidMethod(method))) if method == "web")
        );
        assert_no_connections(&[&listener]).await;
    }
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{ActiveModelTrait, ActiveValue::Set, ConnectOptions, Database};
    use sea_orm_migration::MigratorTrait;

    async fn database() -> sea_orm::DbConn {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        actor::ActiveModel {
            id: Set("did:key:actor".to_string()),
        }
        .insert(&db)
        .await
        .unwrap();
        db
    }

    async fn insert_delegation<C: ConnectionTrait>(db: &C, id: Hash) {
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

    async fn insert_link<C: ConnectionTrait>(db: &C, child: Hash, parent: Hash) {
        parent_delegations::ActiveModel {
            parent: Set(parent),
            child: Set(child),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn assert_shared_ancestor_is_loaded<C: ConnectionTrait>(db: &C) {
        let mut ids: Vec<_> = (0..MAX_CHAIN_TRAVERSAL_NODES)
            .map(|index| hash(format!("shared-ancestor-boundary-{index}").as_bytes()))
            .collect();
        ids.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
        let (roots, hidden_ancestor) = ids.split_at(MAX_CHAIN_TRAVERSAL_NODES - 1);
        for id in &ids {
            insert_delegation(db, *id).await;
        }
        // The lowest root is processed after the two cited parents. The
        // uncited ancestor sorts after both and used to fall beyond LIMIT.
        insert_link(db, roots[0], roots[MAX_CHAIN_TRAVERSAL_NODES - 3]).await;
        insert_link(db, roots[0], roots[MAX_CHAIN_TRAVERSAL_NODES - 2]).await;
        insert_link(db, roots[0], hidden_ancestor[0]).await;

        let chain = ancestor_chain_ids_for_roots(db, roots).await.unwrap();
        assert_eq!(chain.len(), MAX_CHAIN_TRAVERSAL_NODES);
        assert!(
            chain.contains(&hidden_ancestor[0]),
            "a parent after already-visited shared parents must be traversed"
        );
    }

    #[tokio::test]
    async fn shared_ancestor_after_visited_roots_is_loaded_on_sqlite() {
        let db = database().await;
        assert_shared_ancestor_is_loaded(&db).await;
    }

    #[tokio::test]
    async fn shared_ancestor_after_visited_roots_is_loaded_on_postgres() {
        use sea_orm::{DbBackend, Statement};

        let Some(database_url) = crate::test_support::postgres_test_url(
            "shared_ancestor_after_visited_roots_is_loaded_on_postgres",
        ) else {
            return;
        };
        let admin = Database::connect(ConnectOptions::new(database_url.clone()))
            .await
            .expect("connect to PostgreSQL test database");
        let schema = format!(
            "tc815_{}_{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("CREATE SCHEMA {schema}"),
            ))
            .await
            .expect("create isolated TC-815 schema");
        let mut options = ConnectOptions::new(database_url);
        options.set_schema_search_path(schema.clone());
        let exercise = async {
            let db = Database::connect(options).await?;
            Migrator::up(&db, None).await?;
            actor::ActiveModel {
                id: Set("did:key:actor".to_string()),
            }
            .insert(&db)
            .await?;
            assert_shared_ancestor_is_loaded(&db).await;
            Ok::<_, sea_orm::DbErr>(())
        }
        .await;
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("DROP SCHEMA {schema} CASCADE"),
            ))
            .await
            .expect("drop isolated TC-815 schema");
        exercise.expect("TC-815 PostgreSQL shared-ancestor traversal");
    }

    #[tokio::test]
    async fn deep_chain_fails_closed_at_traversal_limit() {
        let db = database().await;
        let ids: Vec<_> = (0..=MAX_CHAIN_TRAVERSAL_NODES)
            .map(|index| hash(format!("deep-{index}").as_bytes()))
            .collect();
        for id in &ids {
            insert_delegation(&db, *id).await;
        }
        for pair in ids.windows(2) {
            insert_link(&db, pair[0], pair[1]).await;
        }

        assert!(matches!(
            first_revoked_ancestor(&db, &ids[0]).await,
            Err(ChainTraversalError::LimitExceeded)
        ));
    }

    #[tokio::test]
    async fn wide_proof_dag_fails_closed_at_traversal_limit() {
        let db = database().await;
        let child = hash(b"wide-child");
        insert_delegation(&db, child).await;
        for index in 0..MAX_CHAIN_TRAVERSAL_NODES {
            let parent = hash(format!("wide-parent-{index}").as_bytes());
            insert_delegation(&db, parent).await;
            insert_link(&db, child, parent).await;
        }

        assert!(matches!(
            first_revoked_ancestor(&db, &child).await,
            Err(ChainTraversalError::LimitExceeded)
        ));
    }

    #[tokio::test]
    async fn dense_64_node_dag_uses_one_parent_query_per_node() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        let mut db = database().await;
        let ids: Vec<_> = (0..MAX_CHAIN_TRAVERSAL_NODES)
            .map(|index| hash(format!("dense-dag-{index}").as_bytes()))
            .collect();
        for id in &ids {
            insert_delegation(&db, *id).await;
        }
        for child in 1..ids.len() {
            for parent in 0..child {
                insert_link(&db, ids[child], ids[parent]).await;
            }
        }

        let query_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&query_count);
        db.set_metric_callback(move |_info| {
            counter.fetch_add(1, Ordering::Relaxed);
        });

        let chain = ancestor_chain_ids_for_roots(&db, &[ids[ids.len() - 1]])
            .await
            .unwrap();

        assert_eq!(chain.len(), MAX_CHAIN_TRAVERSAL_NODES);
        assert_eq!(
            query_count.load(Ordering::Relaxed),
            MAX_CHAIN_TRAVERSAL_NODES
        );
    }

    #[tokio::test]
    async fn multiple_roots_share_one_combined_traversal_budget() {
        let db = database().await;
        let mut roots = Vec::new();
        for index in 0..33 {
            let root = hash(format!("multi-root-{index}").as_bytes());
            let parent = hash(format!("multi-parent-{index}").as_bytes());
            insert_delegation(&db, root).await;
            insert_delegation(&db, parent).await;
            insert_link(&db, root, parent).await;
            roots.push(root);
        }

        assert!(matches!(
            ancestor_chain_ids_for_roots(&db, &roots).await,
            Err(ChainTraversalError::LimitExceeded)
        ));
    }

    #[tokio::test]
    async fn cyclic_proof_graph_terminates_without_amplification() {
        let db = database().await;
        let first = hash(b"cycle-first");
        let second = hash(b"cycle-second");
        insert_delegation(&db, first).await;
        insert_delegation(&db, second).await;
        insert_link(&db, first, second).await;
        insert_link(&db, second, first).await;

        assert_eq!(first_revoked_ancestor(&db, &first).await.unwrap(), None);
    }

    async fn insert_actor<C: ConnectionTrait>(db: &C, id: &str) {
        actor::ActiveModel {
            id: Set(id.to_string()),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn insert_delegation_between<C: ConnectionTrait>(
        db: &C,
        id: Hash,
        delegator: &str,
        delegatee: &str,
    ) {
        delegation::ActiveModel {
            id: Set(id),
            delegator: Set(delegator.to_string()),
            delegatee: Set(delegatee.to_string()),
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

    async fn insert_revocation_of<C: ConnectionTrait>(db: &C, id: Hash, revoked: Hash) {
        ActiveModel {
            id: Set(id),
            revoker: Set("did:key:owner".to_string()),
            revoked: Set(revoked),
            serialization: Set(id.as_ref().to_vec()),
            revoked_at: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn revoker_may_revoke(
        db: &sea_orm::DbConn,
        target: Hash,
        revoker: &str,
        proof: Hash,
    ) -> bool {
        let target_row = delegation::Entity::find_by_id(target)
            .one(db)
            .await
            .unwrap()
            .unwrap();
        super::revoker_is_authorized(
            db,
            &target_row,
            &target,
            revoker,
            &[proof.to_cid(0x55)],
            OffsetDateTime::now_utc(),
            None::<&LocalPrincipals<'_, crate::keys::StaticSecret>>,
        )
        .await
        .unwrap()
    }

    // Owner O grants session S a delegation P with no revoke ability. S
    // sub-delegates target D to recipient X. S is the delegator of D, so S
    // must be able to revoke D while carrying P as its proof.
    #[tokio::test]
    async fn delegator_revokes_sub_delegation_with_proof_that_grants_no_revoke() {
        let db = database().await;
        for did in ["did:key:owner", "did:key:session", "did:key:recipient"] {
            insert_actor(&db, did).await;
        }
        let proof = hash(b"session-proof");
        let target = hash(b"sub-delegation");
        insert_delegation_between(&db, proof, "did:key:owner", "did:key:session").await;
        insert_delegation_between(&db, target, "did:key:session", "did:key:recipient").await;

        assert!(revoker_may_revoke(&db, target, "did:key:session", proof).await);
    }

    // A signer that is not the delegator of D gains nothing from carrying a
    // proof that grants no revoke ability: its own party authority is absent.
    #[tokio::test]
    async fn non_delegator_cannot_revoke_with_proof_that_grants_no_revoke() {
        let db = database().await;
        for did in [
            "did:key:owner",
            "did:key:session",
            "did:key:recipient",
            "did:key:other",
        ] {
            insert_actor(&db, did).await;
        }
        let proof = hash(b"other-proof");
        let target = hash(b"sub-delegation");
        insert_delegation_between(&db, proof, "did:key:owner", "did:key:other").await;
        insert_delegation_between(&db, target, "did:key:session", "did:key:recipient").await;

        assert!(!revoker_may_revoke(&db, target, "did:key:other", proof).await);
    }

    // A proof whose ancestor is revoked is invalid, so it is Denied rather
    // than Ungranted and must not authorize even the delegator.
    #[tokio::test]
    async fn revoked_proof_chain_is_refused_even_for_delegator() {
        let db = database().await;
        for did in ["did:key:owner", "did:key:session", "did:key:recipient"] {
            insert_actor(&db, did).await;
        }
        let proof = hash(b"session-proof");
        let ancestor = hash(b"revoked-ancestor");
        let target = hash(b"sub-delegation");
        insert_delegation_between(&db, ancestor, "did:key:owner", "did:key:owner").await;
        insert_delegation_between(&db, proof, "did:key:owner", "did:key:session").await;
        insert_delegation_between(&db, target, "did:key:session", "did:key:recipient").await;
        insert_link(&db, proof, ancestor).await;
        insert_revocation_of(&db, hash(b"revocation-of-ancestor"), ancestor).await;

        assert!(!revoker_may_revoke(&db, target, "did:key:session", proof).await);
    }

    // A delegation that is not stored yet is revoked through the delegations
    // it cites and their ancestors, and through its own revocation.
    #[tokio::test]
    async fn chain_revoked_from_reads_cited_parents_and_their_ancestors() {
        let db = database().await;
        for did in ["did:key:owner", "did:key:session"] {
            insert_actor(&db, did).await;
        }
        let ancestor = hash(b"chain-from-ancestor");
        let parent = hash(b"chain-from-parent");
        let target = hash(b"chain-from-target");
        insert_delegation_between(&db, ancestor, "did:key:owner", "did:key:owner").await;
        insert_delegation_between(&db, parent, "did:key:owner", "did:key:session").await;
        insert_link(&db, parent, ancestor).await;

        assert!(!chain_revoked_from(&db, &target, &[parent]).await.unwrap());
        assert!(!chain_revoked_from(&db, &target, &[]).await.unwrap());

        insert_revocation_of(&db, hash(b"revocation-of-chain-ancestor"), ancestor).await;
        assert!(!is_revoked(&db, &target).await.unwrap());
        assert!(!is_revoked(&db, &parent).await.unwrap());
        assert!(chain_revoked_from(&db, &target, &[parent]).await.unwrap());
        assert!(!chain_revoked_from(&db, &target, &[]).await.unwrap());

        insert_delegation_between(&db, target, "did:key:session", "did:key:owner").await;
        insert_revocation_of(&db, hash(b"revocation-of-chain-target"), target).await;
        assert!(chain_revoked_from(&db, &target, &[]).await.unwrap());
    }

    /// Set the registry row of `root`: by time, by signed bytes, or live.
    async fn set_registry_state<C: ConnectionTrait>(
        db: &C,
        root: Hash,
        revoked_at: Option<&str>,
        revocation_bytes: Option<&[u8]>,
    ) {
        policy_v3_root::Entity::delete_by_id(root.to_cid(0x55).to_string())
            .exec(db)
            .await
            .unwrap();
        policy_v3_root::ActiveModel {
            root_cid: Set(root.to_cid(0x55).to_string()),
            policy_cid: Set("policy".to_string()),
            role: Set("policy-authority".to_string()),
            authorization_bytes: Set(vec![1]),
            status_checkpoint_bytes: Set(None),
            previous_checkpoint_digest_hex: Set(None),
            status_sequence: Set(0),
            admission_epoch: Set(0),
            status_checked_at: Set(None),
            status_fresh_until: Set(None),
            revoked_at: Set(revoked_at.map(str::to_owned)),
            revocation_bytes: Set(revocation_bytes.map(<[u8]>::to_vec)),
        }
        .insert(db)
        .await
        .unwrap();
    }

    // The control proof check and the issuing chain check take the state of a
    // policy root from the root registry, under every stored encoding.
    async fn assert_control_checks_follow_the_registry<C: ConnectionTrait>(db: &C) {
        for did in ["did:key:owner", "did:key:session", "did:key:recipient"] {
            insert_actor(db, did).await;
        }
        let root = hash(b"registry-root");
        let twin = hash(b"registry-root-twin");
        let proof = hash(b"registry-proof");
        let target = hash(b"registry-target");
        insert_delegation_between(db, root, "did:key:owner", "did:key:owner").await;
        insert_delegation_between(db, twin, "did:key:owner", "did:key:owner").await;
        insert_delegation_between(db, proof, "did:key:owner", "did:key:session").await;
        insert_delegation_between(db, target, "did:key:session", "did:key:recipient").await;
        insert_link(db, proof, root).await;
        insert_link(db, target, proof).await;
        for encoding in [root, twin] {
            delegation_cid_alias::ActiveModel {
                id: Set(encoding),
                canonical: Set(root),
                encrypted: Set(false),
            }
            .insert(db)
            .await
            .unwrap();
            set_registry_state(db, encoding, None, None).await;
        }
        let mut rows = Vec::new();
        for id in [root, proof, target] {
            rows.push(
                delegation::Entity::find_by_id(id)
                    .one(db)
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        let denied = || async {
            let decision = control_proof_decision_at_with_encryption(
                db,
                "did:key:session",
                &[proof.to_cid(0x55)],
                ControlAction::Revoke,
                &target,
                OffsetDateTime::now_utc(),
                None,
            )
            .await
            .unwrap();
            matches!(decision, ControlProofDecision::Denied)
        };
        let issuing_chains = || async {
            let mut revoked = Vec::new();
            for row in &rows {
                revoked.push(issuing_chain_revoked(db, row).await.unwrap());
            }
            revoked
        };

        let time = Some("2026-01-01T00:00:00Z");
        for (encoding, at, bytes) in [
            (root, time, None),
            (root, None, Some([2_u8].as_slice())),
            (twin, time, Some([2_u8].as_slice())),
        ] {
            assert!(!denied().await);
            assert_eq!(issuing_chains().await, [false, false, false]);
            set_registry_state(db, encoding, at, bytes).await;
            assert!(denied().await);
            // The issuing chain of the root itself is empty.
            assert_eq!(issuing_chains().await, [false, true, true]);
            set_registry_state(db, encoding, None, None).await;
        }
        assert!(!denied().await);
        assert_eq!(issuing_chains().await, [false, false, false]);
    }

    #[tokio::test]
    async fn control_checks_follow_the_registry_state() {
        assert_control_checks_follow_the_registry(&database().await).await;
    }

    #[tokio::test]
    async fn postgres_control_checks_follow_the_registry_state() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_control_checks_follow_the_registry_state",
        )
        .await
        else {
            return;
        };
        assert_control_checks_follow_the_registry(&fixture.conn).await;
    }

    #[tokio::test]
    async fn renewal_lease_is_scoped_to_the_renew_action() {
        use sea_orm::{ConnectionTrait, Statement};

        let db = database().await;
        for did in ["did:key:owner", "did:key:renewer", "did:key:holder"] {
            insert_actor(&db, did).await;
        }
        let original = hash(b"renewal-original");
        let lease = hash(b"renewal-lease");
        let original_cid = original.to_cid(0x55).to_string();
        let lease_cid = lease.to_cid(0x55).to_string();
        insert_delegation_between(&db, original, "did:key:owner", "did:key:holder").await;
        insert_delegation_between(&db, lease, "did:key:owner", "did:key:renewer").await;
        insert_ability(
            &db,
            lease,
            &format!("urn:cid:{original_cid}"),
            "tinycloud.delegation/renew",
        )
        .await;
        db.execute(Statement::from_sql_and_values(
            db.get_database_backend(),
            "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) VALUES ($1,$2,'active',1,'did:key:owner','did:key:renewer',1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,2592000,$3)",
            [
                sea_orm::Value::Bytes(Some(Box::new(original.as_ref().to_vec()))),
                sea_orm::Value::Bytes(Some(Box::new(lease.as_ref().to_vec()))),
                sea_orm::Value::Bytes(Some(Box::new(vec![7; 32]))),
            ],
        ))
        .await
        .unwrap();

        let target = delegation::Entity::find_by_id(original)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let decision = control_proof_decision(
            &db,
            "did:key:renewer",
            &[lease_cid.parse().unwrap()],
            ControlAction::Renew,
            &original,
        )
        .await
        .unwrap();
        let ControlProofDecision::Scoped(control) = decision else {
            panic!("renewal lease must provide its direct Renew authority");
        };
        assert!(control.directly_authorizes_cid(&original, &target));

        for action in [ControlAction::Revoke, ControlAction::Status] {
            let decision = control_proof_decision(
                &db,
                "did:key:renewer",
                &[lease_cid.parse().unwrap()],
                action,
                &original,
            )
            .await
            .unwrap();
            assert!(matches!(decision, ControlProofDecision::Denied));
        }
    }

    #[tokio::test]
    async fn tc3952_renew_checks_ancestor_modes_and_revoke_remains_available() {
        use crate::models::delegation_mode;

        let db = database().await;
        for did in ["did:key:owner", "did:key:session", "did:key:recipient"] {
            insert_actor(&db, did).await;
        }
        let ancestor = hash(b"control proof ancestor");
        let proof = hash(b"control proof leaf");
        let target = hash(b"control target");
        insert_delegation_between(&db, ancestor, "did:key:owner", "did:key:owner").await;
        insert_delegation_between(&db, proof, "did:key:owner", "did:key:session").await;
        insert_delegation_between(&db, target, "did:key:owner", "did:key:recipient").await;
        insert_link(&db, proof, ancestor).await;
        for action in [ControlAction::Renew, ControlAction::Revoke] {
            insert_ability(
                &db,
                proof,
                &format!("urn:cid:{}", target.to_cid(0x55)),
                action.ability(),
            )
            .await;
        }
        delegation_mode::ActiveModel {
            delegation_id: Set(proof),
            mode: Set("attenuable".to_owned()),
        }
        .insert(&db)
        .await
        .unwrap();
        let target_row = target_for_cid(&db, target).await.unwrap().unwrap();

        for mode in ["attenuable", "terminal", "invalid"] {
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
            let decision = control_proof_decision(
                &db,
                "did:key:session",
                &[proof.to_cid(0x55)],
                ControlAction::Renew,
                &target,
            )
            .await
            .unwrap();
            match mode {
                "attenuable" => assert!(matches!(
                    decision,
                    ControlProofDecision::Scoped(control)
                        if control.directly_authorizes_cid(&target, &target_row)
                )),
                _ => assert!(matches!(decision, ControlProofDecision::Denied)),
            }
            assert!(revoker_may_revoke(&db, target, "did:key:session", proof).await);
        }
    }

    async fn insert_ability<C: ConnectionTrait>(
        db: &C,
        delegation: Hash,
        resource: &str,
        ability: &str,
    ) {
        abilities::ActiveModel {
            delegation: Set(delegation),
            resource: Set(resource.parse().unwrap()),
            ability: Set(ability.to_string().try_into().unwrap()),
            caveats: Set(crate::types::Caveats(Default::default())),
        }
        .insert(db)
        .await
        .unwrap();
    }

    // Valid did:key values are required: space resources parse only when the
    // DID is real.
    const OWNER_DID: &str = "did:key:z6MkqGC3nWZhYieEVTVDKW5v588CiGfsDSmRVG9ZwwWTvLSK";
    const SESSION_DID: &str = "did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw";
    const RECIPIENT_DID: &str = "did:key:z6Mkg49NtQR2LyYRDCQFK4w1VVHqhypZSSRo7HsyuN7SV7v5";
    const OTHER_DID: &str = "did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi";

    // Space resources are `tinycloud:key:<multibase>:<name>/<service>`: the
    // parser re-adds the `did:` prefix to the segment before the space name.
    fn space_resource(did: &str, rest: &str) -> String {
        format!(
            "tinycloud:{}:default/{rest}",
            did.trim_start_matches("did:")
        )
    }

    // Owner O grants session S revoke authority over O's space only. S
    // sub-delegates D whose ability lives in another space, so the proof
    // does not cover D. The Scoped fallthrough keeps S's party authority.
    #[tokio::test]
    async fn delegator_revokes_when_scoped_proof_covers_another_space() {
        let db = database().await;
        for did in [OWNER_DID, SESSION_DID, RECIPIENT_DID] {
            insert_actor(&db, did).await;
        }
        let proof = hash(b"session-revoke-proof");
        let target = hash(b"sub-delegation");
        insert_delegation_between(&db, proof, OWNER_DID, SESSION_DID).await;
        insert_ability(
            &db,
            proof,
            &space_resource(OWNER_DID, "delegation"),
            "tinycloud.delegation/revoke",
        )
        .await;
        insert_delegation_between(&db, target, SESSION_DID, RECIPIENT_DID).await;
        insert_ability(
            &db,
            target,
            &space_resource(RECIPIENT_DID, "kv/a"),
            "tinycloud.kv/get",
        )
        .await;

        assert!(revoker_may_revoke(&db, target, SESSION_DID, proof).await);
    }

    // Same uncovered scope, but the signer is not D's delegator: the proof
    // must not confer party authority on a non-party.
    #[tokio::test]
    async fn non_delegator_is_refused_when_scoped_proof_covers_another_space() {
        let db = database().await;
        for did in [OWNER_DID, SESSION_DID, RECIPIENT_DID, OTHER_DID] {
            insert_actor(&db, did).await;
        }
        let proof = hash(b"other-revoke-proof");
        let target = hash(b"sub-delegation");
        insert_delegation_between(&db, proof, OWNER_DID, OTHER_DID).await;
        insert_ability(
            &db,
            proof,
            &space_resource(OWNER_DID, "delegation"),
            "tinycloud.delegation/revoke",
        )
        .await;
        insert_delegation_between(&db, target, SESSION_DID, RECIPIENT_DID).await;
        insert_ability(
            &db,
            target,
            &space_resource(RECIPIENT_DID, "kv/a"),
            "tinycloud.kv/get",
        )
        .await;

        assert!(!revoker_may_revoke(&db, target, OTHER_DID, proof).await);
    }

    // One wallet in both spellings, and the same address on another chain.
    const WALLET: &str = "did:pkh:eip155:1:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    const WALLET_LOWER: &str = "did:pkh:eip155:1:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
    const WALLET_OTHER_CHAIN: &str =
        "did:pkh:eip155:137:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";

    /// `revoker` signs directly, citing no proof.
    async fn signer_may_revoke(db: &sea_orm::DbConn, target: Hash, revoker: &str) -> bool {
        let target_row = delegation::Entity::find_by_id(target)
            .one(db)
            .await
            .unwrap()
            .unwrap();
        super::revoker_is_authorized(
            db,
            &target_row,
            &target,
            revoker,
            &[],
            OffsetDateTime::now_utc(),
            None::<&LocalPrincipals<'_, crate::keys::StaticSecret>>,
        )
        .await
        .unwrap()
    }

    // TC-3858: session S delegates decrypt on the wallet's network, on one of
    // its keys, or on a key prefix to X. The wallet is not S, but it owns the
    // network each URN names, so it revokes; nobody else who is not S does.
    #[tokio::test]
    async fn the_network_owner_revokes_grants_on_its_network_keys_and_prefixes() {
        let db = database().await;
        for did in [SESSION_DID, RECIPIENT_DID] {
            insert_actor(&db, did).await;
        }
        let network = format!("urn:tinycloud:encryption:{WALLET}:default");
        for (label, resource) in [
            ("network", network.clone()),
            ("key", format!("{network}/secrets/x")),
            ("prefix", format!("{network}/secrets/")),
        ] {
            let target = hash(label.as_bytes());
            insert_delegation_between(&db, target, SESSION_DID, RECIPIENT_DID).await;
            insert_ability(&db, target, &resource, "tinycloud.encryption/decrypt").await;
            for owner in [WALLET, WALLET_LOWER] {
                assert!(
                    signer_may_revoke(&db, target, owner).await,
                    "{label} by {owner}"
                );
            }
            for refused in [WALLET_OTHER_CHAIN, OTHER_DID, RECIPIENT_DID] {
                assert!(
                    !signer_may_revoke(&db, target, refused).await,
                    "{label} by {refused}"
                );
            }
        }
    }

    // A URI that is not an encryption URN names no owner, even when the
    // wallet's DID appears in it.
    #[tokio::test]
    async fn a_wallet_named_in_another_uri_does_not_own_it() {
        let db = database().await;
        for did in [SESSION_DID, RECIPIENT_DID] {
            insert_actor(&db, did).await;
        }
        let target = hash(b"other-uri");
        insert_delegation_between(&db, target, SESSION_DID, RECIPIENT_DID).await;
        insert_ability(
            &db,
            target,
            &format!("urn:example:{WALLET}:default"),
            "tinycloud.encryption/decrypt",
        )
        .await;

        assert!(!signer_may_revoke(&db, target, WALLET).await);
    }

    // A grant over another owner's space and the wallet's network: owning
    // either row is owner authority, as owning one of several spaces is.
    #[tokio::test]
    async fn either_owner_revokes_a_grant_over_a_space_and_a_network() {
        let db = database().await;
        for did in [SESSION_DID, RECIPIENT_DID] {
            insert_actor(&db, did).await;
        }
        let target = hash(b"mixed");
        insert_delegation_between(&db, target, SESSION_DID, RECIPIENT_DID).await;
        insert_ability(
            &db,
            target,
            &space_resource(OWNER_DID, "kv/a"),
            "tinycloud.kv/get",
        )
        .await;
        insert_ability(
            &db,
            target,
            &format!("urn:tinycloud:encryption:{WALLET}:default"),
            "tinycloud.encryption/decrypt",
        )
        .await;

        assert!(signer_may_revoke(&db, target, OWNER_DID).await);
        assert!(signer_may_revoke(&db, target, WALLET).await);
        assert!(!signer_may_revoke(&db, target, OTHER_DID).await);
    }
}

#[cfg(test)]
#[path = "revocation/invocation_terminal_tests.rs"]
mod invocation_terminal_tests;
