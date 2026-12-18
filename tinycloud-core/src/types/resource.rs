use crate::encryption_network::key_id;
use sea_orm::{entity::prelude::*, sea_query::ValueTypeErr};
use serde::{Deserialize, Serialize};
use std::{fmt::Display, str::FromStr};
use tinycloud_auth::{
    identity::did_principal_matches,
    resource::{
        iri_string::{
            types::{UriStr, UriString},
            validate::Error as UriError,
        },
        KRIParseError, ResourceId, SpaceId,
    },
};

const ENCRYPTION_NETWORK_PREFIX: &str = "urn:tinycloud:encryption:";
const SIGNING_KEY_PREFIX: &str = "urn:tinycloud:signing:";

/// Case-insensitive match on the encryption namespace, so uppercase variants
/// are routed to the strict parser and refused rather than string-compared.
fn is_encryption_urn(uri: &str) -> bool {
    uri.get(..ENCRYPTION_NETWORK_PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(ENCRYPTION_NETWORK_PREFIX))
}

fn is_signing_urn(uri: &str) -> bool {
    uri.get(..SIGNING_KEY_PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(SIGNING_KEY_PREFIX))
}

#[derive(Serialize, Deserialize, Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[serde(untagged)]
pub enum Resource {
    TinyCloud(ResourceId),
    Other(UriString),
}

impl Resource {
    pub fn space(&self) -> Option<&SpaceId> {
        match self {
            Resource::TinyCloud(id) => Some(id.space()),
            Resource::Other(_) => None,
        }
    }

    /// Whether this resource names a key or a key prefix under an encryption
    /// network; a bare network is not one.
    pub fn is_named_key(&self) -> bool {
        matches!(self, Resource::Other(uri) if key_id::is_named_key(uri.as_str()))
    }

    /// Whether `principal` owns this resource: the owner of a space
    /// resource's space, or the owner DID an encryption network, key or key
    /// prefix URN names (TC-3858). Both sides compare as principal DIDs, so
    /// EIP-55 and lowercase spellings of one address match and another chain
    /// id does not. Any other resource has no owner.
    pub fn owned_by(&self, principal: &str) -> bool {
        match self {
            Resource::TinyCloud(id) => did_principal_matches(id.space().did().as_str(), principal),
            Resource::Other(uri) => {
                key_id::parse(uri.as_str())
                    .is_ok_and(|resource| did_principal_matches(resource.owner_did(), principal))
                    || crate::signing_keys::key_id::owned_by(uri.as_str(), principal)
            }
        }
    }

    /// `child.extends(&parent)` is true when `parent` covers `child`.
    /// The receiver is the requested (child) resource; the argument is the grant.
    pub fn extends(&self, other: &Self) -> bool {
        match (self, other) {
            (Resource::TinyCloud(a), Resource::TinyCloud(b)) => a.extends(b).is_ok(),
            (Resource::Other(a), Resource::Other(b)) => {
                if is_encryption_urn(a.as_str()) || is_encryption_urn(b.as_str()) {
                    match (key_id::parse(a.as_str()), key_id::parse(b.as_str())) {
                        (Ok(a), Ok(b)) => b.extends(&a),
                        _ => false,
                    }
                } else if is_signing_urn(a.as_str()) || is_signing_urn(b.as_str()) {
                    match (
                        crate::signing_keys::key_id::parse(a.as_str()),
                        crate::signing_keys::key_id::parse(b.as_str()),
                    ) {
                        (Ok(a), Ok(b)) => b.extends(&a),
                        _ => false,
                    }
                } else {
                    a.as_str().starts_with(b.as_str())
                }
            }
            _ => false,
        }
    }

    pub fn tinycloud_resource(&self) -> Option<&ResourceId> {
        match self {
            Resource::TinyCloud(id) => Some(id),
            Resource::Other(_) => None,
        }
    }
}

impl From<ResourceId> for Resource {
    fn from(id: ResourceId) -> Self {
        Resource::TinyCloud(id)
    }
}

impl From<Resource> for Value {
    fn from(r: Resource) -> Self {
        Value::String(Some(Box::new(r.to_string())))
    }
}

impl sea_orm::TryGetable for Resource {
    fn try_get_by<I: sea_orm::ColIdx>(
        res: &QueryResult,
        idx: I,
    ) -> Result<Self, sea_orm::TryGetError> {
        match res.try_get_by::<String, I>(idx) {
            Ok(r) => r.parse().map_err(|e| DbErr::TryIntoErr {
                from: "String",
                into: "Resource",
                source: Box::new(e),
            }),
            Err(e) => Err(e),
        }
        .map_err(sea_orm::TryGetError::DbErr)
    }
}

// tinycloud:<method>:<method-specific-id>:<id>
// tinycloud:<method>:<method-specific-id>:<id>/<service>/<path>#<fragment>?<query>

// id = "tinycloud:" method-name ":" method-specific-id ":" name
// name     = 1*nchar
// method-name        = 1*method-char
// method-char        = %x61-7A / DIGIT
// method-specific-id = *( *idchar ":" ) 1*idchar
// idchar             = ALPHA / DIGIT / "." / "-" / "_" / pct-encoded
// pct-encoded        = "%" HEXDIG HEXDIG
// nchar         = unreserved / pct-encoded / sub-delims / "@"
// unreserved  = ALPHA / DIGIT / "-" / "." / "_" / "~"
// sub-delims  = "!" / "$" / "&" / "'" / "(" / ")"
//             / "*" / "+" / "," / ";" / "="

// resource = id "/" service  [ "/" path ] [ "?" query ] [ "#" fragment ]
// service = 1*nchar
// path = *( segment "/" ) segment
// segment       = *pchar
// pchar         = nchar / ":"
// query         = *( pchar / "/" / "?" )
// fragment      = *( pchar / "/" / "?" )

impl sea_orm::sea_query::ValueType for Resource {
    fn try_from(v: Value) -> Result<Self, ValueTypeErr> {
        match v {
            Value::String(Some(x)) => x.parse().map_err(|_| ValueTypeErr),
            _ => Err(ValueTypeErr),
        }
    }

    fn type_name() -> String {
        stringify!(Resource).to_owned()
    }

    fn array_type() -> sea_orm::sea_query::ArrayType {
        sea_orm::sea_query::ArrayType::String
    }

    fn column_type() -> sea_orm::sea_query::ColumnType {
        sea_orm::sea_query::ColumnType::String(sea_orm::sea_query::StringLen::Max)
    }
}

impl From<&UriStr> for Resource {
    fn from(uri: &UriStr) -> Self {
        match ResourceId::try_from(uri) {
            Ok(r) => Self::TinyCloud(r),
            _ => Self::Other(uri.into()),
        }
    }
}

impl From<UriString> for Resource {
    fn from(uri: UriString) -> Self {
        match ResourceId::try_from(uri.as_slice()) {
            Ok(r) => Self::TinyCloud(r),
            _ => Self::Other(uri),
        }
    }
}

impl From<&UriString> for Resource {
    fn from(uri: &UriString) -> Self {
        Self::from(uri.as_slice())
    }
}

impl FromStr for Resource {
    type Err = UriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match ResourceId::from_str(s) {
            Ok(r) => Ok(Self::TinyCloud(r)),
            Err(KRIParseError::UriStringParse(e)) => Err(e),
            _ => UriString::from_str(s).map(Self::Other),
        }
    }
}

impl Display for Resource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Resource::TinyCloud(resource_id) => write!(f, "{resource_id}"),
            Resource::Other(s) => write!(f, "{s}"),
        }
    }
}

impl sea_orm::sea_query::Nullable for Resource {
    fn null() -> Value {
        Value::String(None)
    }
}

impl sea_orm::TryFromU64 for Resource {
    fn try_from_u64(_: u64) -> Result<Self, DbErr> {
        Err(DbErr::ConvertFromU64(stringify!($type)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encryption_network_resources_extend_only_exact_network_ids() {
        let default: Resource =
            "urn:tinycloud:encryption:did:pkh:eip155:1:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266:default"
            .parse()
            .unwrap();
        let default_again: Resource =
            "urn:tinycloud:encryption:did:pkh:eip155:1:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266:default"
            .parse()
            .unwrap();
        let default_evil: Resource =
            "urn:tinycloud:encryption:did:pkh:eip155:1:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266:default-evil"
                .parse()
                .unwrap();
        let malformed_network: Resource = "urn:tinycloud:encryption:did:pkh:eip155:1:0xabc:default"
            .parse()
            .unwrap();

        assert!(default.extends(&default_again));
        assert!(!default_evil.extends(&default));
        assert!(!default.extends(&default_evil));
        assert!(!malformed_network.extends(&default));
        assert!(!default.extends(&malformed_network));
    }

    #[test]
    fn non_network_raw_resources_keep_prefix_containment() {
        let child: Resource = "urn:example:resource:child".parse().unwrap();
        let parent: Resource = "urn:example:resource".parse().unwrap();

        assert!(child.extends(&parent));
    }

    /// `child.extends(&parent)` is true when `parent` covers `child`.
    #[test]
    fn encryption_containment_is_checked_child_first() {
        const OWNER: &str = "did:pkh:eip155:1:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        let uri = |scope: &str| -> Resource {
            format!("urn:tinycloud:encryption:{OWNER}:{scope}")
                .parse()
                .unwrap()
        };

        let covered = [
            (uri("default/docs/foo/a/b"), uri("default/docs/foo/")),
            (uri("default/docs/foo/x"), uri("default/docs/foo/")),
            (uri("default/docs/foo/"), uri("default/docs/")),
            (uri("default/docs/foo/"), uri("default/docs/foo/")),
            (uri("default/docs/x"), uri("default/docs/x")),
        ];
        for (child, parent) in &covered {
            assert!(
                child.extends(parent),
                "{child:?} should be covered by {parent:?}"
            );
        }

        let not_covered = [
            (uri("default/docs/foobar/x"), uri("default/docs/foo/")),
            (uri("default/docs/foo"), uri("default/docs/foo/")),
            (uri("default/docs/x"), uri("default")),
            (uri("default"), uri("default/docs/x")),
            (uri("default/docs/"), uri("default/docs/foo/")),
            (uri("default/docs/x"), uri("default/docs/y")),
        ];
        for (child, parent) in &not_covered {
            assert!(
                !child.extends(parent),
                "{child:?} should not be covered by {parent:?}"
            );
        }
    }
}
