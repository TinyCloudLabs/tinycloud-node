//! Which grants of a cited delegation chain a signing call is counted against.

use std::collections::{BTreeSet, HashMap};

use tinycloud_auth::identity::{canonicalize_principal, did_principal_matches, IdentityError};

use crate::hash::Hash;

/// One delegation of the chain a signing call cites.
#[derive(Clone, Debug)]
pub struct ChainGrant {
    pub delegator: String,
    pub delegatee: String,
    /// Whether it carries the right to sign with the call's key.
    pub signs: bool,
    pub parents: Vec<Hash>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorizingGrants {
    pub grants: BTreeSet<Hash>,
    /// Canonical audiences of the root grants among them.
    pub app_principals: BTreeSet<String>,
}

/// The grants in `chain` that pass signing with a key of `owner_did` on to
/// `holder`, who cites `cited`. A parent passes it on to a child that carries
/// the right itself and that the parent's delegatee issued, which is what
/// registration requires of a child that depends on its parents. A root is
/// issued by the owner or cites no parent.
pub fn authorizing_grants(
    owner_did: &str,
    holder: &str,
    cited: impl IntoIterator<Item = Hash>,
    chain: &HashMap<Hash, ChainGrant>,
) -> Result<AuthorizingGrants, IdentityError> {
    let mut found = AuthorizingGrants::default();
    let mut edges: Vec<(&str, Hash)> = cited.into_iter().map(|id| (holder, id)).collect();
    while let Some((holder, id)) = edges.pop() {
        let Some(grant) = chain.get(&id) else {
            continue;
        };
        if !grant.signs
            || !did_principal_matches(&grant.delegatee, holder)
            || !found.grants.insert(id)
        {
            continue;
        }
        if grant.parents.is_empty() || did_principal_matches(owner_did, &grant.delegator) {
            found
                .app_principals
                .insert(canonicalize_principal(&grant.delegatee)?);
        }
        edges.extend(
            grant
                .parents
                .iter()
                .map(|parent| (grant.delegator.as_str(), *parent)),
        );
    }
    Ok(found)
}
