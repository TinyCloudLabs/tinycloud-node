use ipld_core::cid::Cid;
pub use iri_string;
use iri_string::types::{UriFragmentString, UriQueryString, UriStr, UriString};
use multihash_codetable::{Code, MultihashDigest};
use serde::Serialize;
use serde_with::{DeserializeFromStr, SerializeDisplay};
use ssi::dids::{DIDBuf, DID};

use crate::identity::canonicalize_did;
use std::{convert::TryFrom, fmt, str::FromStr};
use thiserror::Error;

#[derive(Clone, Hash, PartialEq, Debug, Eq, Serialize, DeserializeFromStr, PartialOrd, Ord)]
pub struct Name(String);

impl Name {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl TryFrom<String> for Name {
    type Error = KRIParseError;

    fn try_from(n: String) -> Result<Self, Self::Error> {
        let bytes = n.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 128
            || !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit()
            || !bytes.iter().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
        {
            return Err(KRIParseError::InvalidName);
        }
        Ok(Self(n))
    }
}

impl FromStr for Name {
    type Err = KRIParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s.to_owned())
    }
}

#[derive(
    Clone, Hash, PartialEq, Debug, Eq, SerializeDisplay, DeserializeFromStr, PartialOrd, Ord,
)]
pub struct SpaceId {
    base_did: DIDBuf,
    name: Name,
}

impl SpaceId {
    /// Canonicalize the owner DID and validate the space name and owner path component.
    pub fn new(base_did: DIDBuf, name: Name) -> Result<Self, KRIParseError> {
        let base_did: DIDBuf = canonicalize_did(base_did.as_str())?.try_into()?;
        let suffix = &base_did.as_str()[4..];
        // Colons are required by DID syntax and are valid on supported Unix hosts.
        if suffix.is_empty()
            || matches!(suffix, "." | "..")
            || suffix
                .chars()
                .any(|c| c.is_control() || matches!(c, '/' | '\\'))
            || cfg!(windows)
                && (suffix
                    .chars()
                    .any(|c| matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
                    || suffix.ends_with(['.', ' ']))
            || !matches!(
                std::path::Path::new(suffix).components().next(),
                Some(std::path::Component::Normal(_))
            )
            || std::path::Path::new(suffix).components().count() != 1
        {
            return Err(KRIParseError::IncorrectForm);
        }
        let name = Name::try_from(name.0)?;
        Ok(Self { base_did, name })
    }

    pub fn did(&self) -> &DID {
        self.base_did.as_did()
    }

    pub fn suffix(&self) -> &str {
        &self.base_did.as_str()[4..]
    }

    pub fn name(&self) -> &Name {
        &self.name
    }

    pub fn get_cid(&self) -> Cid {
        Cid::new_v1(
            0x55, // raw codec
            Code::Blake2b256.digest(self.to_string().as_bytes()),
        )
    }

    pub fn to_resource(
        self,
        service: Service,
        path: Option<Path>,
        query: Option<UriQueryString>,
        fragment: Option<UriFragmentString>,
    ) -> ResourceId {
        ResourceId {
            space: self,
            service,
            path,
            query,
            fragment,
        }
    }
}

impl TryFrom<(DIDBuf, Name)> for SpaceId {
    type Error = KRIParseError;

    fn try_from((base_did, name): (DIDBuf, Name)) -> Result<Self, Self::Error> {
        Self::new(base_did, name)
    }
}

#[derive(Clone, Hash, PartialEq, Debug, Eq, Serialize, DeserializeFromStr, PartialOrd, Ord)]
pub struct Service(String);

impl Service {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Service {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl TryFrom<String> for Service {
    type Error = KRIParseError;

    // TODO finish this by doing validation
    fn try_from(n: String) -> Result<Self, Self::Error> {
        Ok(Self(n))
    }
}

impl FromStr for Service {
    type Err = KRIParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(s.to_string()))
    }
}

#[derive(Clone, Hash, PartialEq, Debug, Eq, Serialize, DeserializeFromStr, PartialOrd, Ord)]
pub struct Path(String);

impl Path {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl TryFrom<String> for Path {
    type Error = KRIParseError;

    // TODO finish this by doing validation
    fn try_from(n: String) -> Result<Self, Self::Error> {
        Ok(Self(n))
    }
}

impl FromStr for Path {
    type Err = KRIParseError;

    // TODO finish this by doing validation
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(s.to_string()))
    }
}

#[derive(
    Clone, Hash, PartialEq, Debug, Eq, SerializeDisplay, DeserializeFromStr, PartialOrd, Ord,
)]
pub struct ResourceId {
    space: SpaceId,
    service: Service,
    path: Option<Path>,
    query: Option<UriQueryString>,
    fragment: Option<UriFragmentString>,
}

impl ResourceId {
    pub fn space(&self) -> &SpaceId {
        &self.space
    }
    pub fn service(&self) -> &Service {
        &self.service
    }
    pub fn path(&self) -> Option<&Path> {
        self.path.as_ref()
    }
    pub fn query(&self) -> Option<&UriQueryString> {
        self.query.as_ref()
    }
    pub fn fragment(&self) -> Option<&UriFragmentString> {
        self.fragment.as_ref()
    }
    /// Returns this resource with an empty KV path normalized to the pathless
    /// whole-space root. Other services and non-empty paths are unchanged.
    pub fn canonicalize_kv_root(&self) -> Self {
        let mut resource = self.clone();
        if resource.path().is_some() && resource.canonical_kv_path().is_none() {
            resource.path = None;
        }
        resource
    }
    /// Returns the path used for containment, treating an empty KV path as
    /// the pathless whole-space root without allocating.
    pub fn canonical_kv_path(&self) -> Option<&Path> {
        self.path()
            .filter(|path| self.service().as_str() != "kv" || !path.as_str().is_empty())
    }

    pub fn extends(&self, base: &ResourceId) -> Result<(), ResourceCheckError> {
        if base.space() != self.space() {
            Err(ResourceCheckError::IncorrectSpace)
        } else if base.service() != self.service() {
            Err(ResourceCheckError::IncorrectService)
        } else if base.fragment() != self.fragment() {
            Err(ResourceCheckError::IncorrectFragment)
        } else {
            if match (
                self.canonical_kv_path().map(|path| path.as_str()),
                base.canonical_kv_path().map(|path| path.as_str()),
            ) {
                (Some(s), Some(b)) => {
                    if matches!(self.service().as_str(), "sql" | "duckdb" | "compute")
                        && !b.ends_with('/')
                    {
                        s != b
                    } else {
                        !s.starts_with(b)
                            || !(b.ends_with('/')
                                || s.len() == b.len()
                                || s.as_bytes().get(b.len()) == Some(&b'/'))
                    }
                }
                (Some(_), None) | (None, None) => false,
                (None, Some(_)) => true,
            } {
                Err(ResourceCheckError::DoesNotExtendPath)
            } else {
                Ok(())
            }
        }
    }

    pub fn into_inner(
        self,
    ) -> (
        SpaceId,
        Service,
        Option<Path>,
        Option<UriQueryString>,
        Option<UriFragmentString>,
    ) {
        (
            self.space,
            self.service,
            self.path,
            self.query,
            self.fragment,
        )
    }

    pub fn get_cid(&self) -> Cid {
        Cid::new_v1(
            0x55, // raw codec
            Code::Blake2b256.digest(self.to_string().as_bytes()),
        )
    }

    // Create the resource URI (safe because resource id is always a uri)
    pub fn as_uri(&self) -> UriString {
        unsafe { UriString::new_unchecked(self.to_string()) }
    }
}

#[derive(Error, Debug)]
pub enum ResourceCheckError {
    #[error("Base and Extension Spaces do not match")]
    IncorrectSpace,
    #[error("Base and Extension Services do not match")]
    IncorrectService,
    #[error("Base and Extension Fragments do not match")]
    IncorrectFragment,
    #[error("Extension does not extend path of Base")]
    DoesNotExtendPath,
}

/// The text every space id string starts with.
pub const SPACE_ID_PREFIX: &str = "tinycloud:";

impl fmt::Display for SpaceId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}{}:{}", SPACE_ID_PREFIX, self.suffix(), self.name)
    }
}

impl fmt::Display for ResourceId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.space, self.service)?;
        if let Some(path) = self.path() {
            write!(f, "/{path}")?;
        }
        if let Some(query) = self.query() {
            write!(f, "?{query}")?
        };
        if let Some(fr) = &self.fragment() {
            write!(f, "#{fr}")?
        };
        Ok(())
    }
}

#[derive(Error, Debug)]
pub enum KRIParseError {
    #[error("Incorrect Structure")]
    IncorrectForm,
    #[error("Invalid Name")]
    InvalidName,
    #[error("Invalid Service")]
    InvalidService,
    #[error("Invalid Path")]
    InvalidPath,
    #[error("Invalid URI string: {0}")]
    UriStringParse(#[from] iri_string::validate::Error),
    #[error("Invalid DID string: {0}")]
    DidParse(#[from] ssi::dids::InvalidDID<String>),
    #[error(transparent)]
    Identity(#[from] crate::identity::IdentityError),
}

fn did_from_suffix(suffix: &str) -> Result<DIDBuf, KRIParseError> {
    Ok(canonicalize_did(&format!("did:{suffix}"))?.try_into()?)
}

impl TryFrom<&UriStr> for SpaceId {
    type Error = KRIParseError;
    fn try_from(uri: &UriStr) -> Result<Self, Self::Error> {
        if uri.scheme_str() != "tinycloud"
            || uri.authority_str().is_some()
            || uri.query_str().is_some()
            || uri.fragment().is_some()
            || uri.path_str().ends_with(':')
            || uri.path_str().contains('/')
            || !uri.is_normalized()
        {
            Err(KRIParseError::IncorrectForm)
        } else if let Some((suf, name)) = uri.path_str().rsplit_once(':').and_then(|(suf, name)| {
            if name.is_empty() {
                None
            } else {
                Some((suf, name))
            }
        }) {
            Self::new(did_from_suffix(suf)?, name.parse()?)
        } else {
            Err(KRIParseError::IncorrectForm)
        }
    }
}

impl FromStr for SpaceId {
    type Err = KRIParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        UriStr::new(s)?.try_into()
    }
}

impl TryFrom<&UriStr> for ResourceId {
    type Error = KRIParseError;
    fn try_from(uri: &UriStr) -> Result<Self, Self::Error> {
        if uri.scheme_str() != "tinycloud"
            || uri.authority_str().is_some()
            || !uri.path_str().contains('/')
            || !uri.is_normalized()
        {
            Err(KRIParseError::IncorrectForm)
        } else if let Some(((suf, name), (service, path))) =
            uri.path_str().split_once('/').and_then(|(space, path)| {
                Some((
                    space.rsplit_once(':').and_then(|(suf, name)| {
                        if name.is_empty() {
                            None
                        } else {
                            Some((suf, name))
                        }
                    })?,
                    path.split_once('/')
                        .map_or((path, None), |(service, path)| (service, Some(path))),
                ))
            })
        {
            Ok(
                SpaceId::new(did_from_suffix(suf)?, name.parse()?)?.to_resource(
                    Service(service.to_string()),
                    path.map(|p| Path(p.to_string())),
                    uri.query().map(|q| q.into()),
                    uri.fragment().map(|q| q.into()),
                ),
            )
        } else {
            Err(KRIParseError::IncorrectForm)
        }
    }
}

impl FromStr for ResourceId {
    type Err = KRIParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        UriStr::new(s)?.try_into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_and_duckdb_grants_match_exact_paths_or_slash_namespaces() {
        for service in ["sql", "duckdb", "kv"] {
            for (grant, invoked, allowed_for_database, allowed_for_kv) in [
                ("appA/connectors", "appA/connectors", true, true),
                ("appA/connectors", "appA/connectors/private", false, true),
                ("appA/connectors", "appA/connectors/", false, true),
                ("appA/connectors", "appA/connectors2", false, false),
                ("appA/connectors", "appB/connectors", false, false),
                ("appA/connectors/", "appA/connectors/private", true, true),
                ("appA/connectors/", "appA/connectors2", false, false),
                ("appA/", "appA/connectors", true, true),
                ("appA/", "appB/connectors", false, false),
                ("", "", true, true),
                ("", "/child", false, true),
            ] {
                let base: ResourceId = format!("tinycloud:ens:example.eth:ns0/{service}/{grant}")
                    .parse()
                    .unwrap();
                let requested: ResourceId =
                    format!("tinycloud:ens:example.eth:ns0/{service}/{invoked}")
                        .parse()
                        .unwrap();
                let allowed = if service == "kv" {
                    allowed_for_kv
                } else {
                    allowed_for_database
                };
                assert_eq!(
                    requested.extends(&base).is_ok(),
                    allowed,
                    "{service}: {grant:?} -> {invoked:?}"
                );
            }

            let root: ResourceId = format!("tinycloud:ens:example.eth:ns0/{service}")
                .parse()
                .unwrap();
            let child: ResourceId =
                format!("tinycloud:ens:example.eth:ns0/{service}/appA/connectors")
                    .parse()
                    .unwrap();
            assert!(child.extends(&root).is_ok(), "{service} pathless grant");
            assert!(
                root.extends(&child).is_err(),
                "{service} pathless invocation"
            );
        }
    }
    #[test]
    fn kv_root_pathless_and_empty_path_are_equivalent_only_for_kv() {
        let pathless: ResourceId = "tinycloud:ens:example.eth:ns0/kv".parse().unwrap();
        let empty_path: ResourceId = "tinycloud:ens:example.eth:ns0/kv/".parse().unwrap();
        assert!(pathless.extends(&empty_path).is_ok());
        assert!(empty_path.extends(&pathless).is_ok());

        let notes: ResourceId = "tinycloud:ens:example.eth:ns0/kv/notes/".parse().unwrap();
        assert!(notes.extends(&pathless).is_ok());
        assert!(notes.extends(&empty_path).is_ok());
        assert!(pathless.extends(&notes).is_err());
        assert!(empty_path.extends(&notes).is_err());

        let other_service: ResourceId = "tinycloud:ens:example.eth:ns0/sql/".parse().unwrap();
        let other_pathless: ResourceId = "tinycloud:ens:example.eth:ns0/sql".parse().unwrap();
        assert!(other_service.extends(&other_pathless).is_ok());
        assert!(other_pathless.extends(&other_service).is_err());

        let compute_space: ResourceId = "tinycloud:ens:example.eth:ns0/compute".parse().unwrap();
        let compute_bindings_prefix: ResourceId = "tinycloud:ens:example.eth:ns0/compute/bindings/"
            .parse()
            .unwrap();
        let compute_geo: ResourceId = "tinycloud:ens:example.eth:ns0/compute/bindings/geo"
            .parse()
            .unwrap();
        let compute_geo_two: ResourceId = "tinycloud:ens:example.eth:ns0/compute/bindings/geo2"
            .parse()
            .unwrap();
        let compute_geo_sub: ResourceId = "tinycloud:ens:example.eth:ns0/compute/bindings/geo/sub"
            .parse()
            .unwrap();
        let compute_artifact: ResourceId =
            "tinycloud:ens:example.eth:ns0/compute/artifacts/bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
                .parse()
                .unwrap();
        assert!(compute_geo.extends(&compute_space).is_ok());
        assert!(compute_geo.extends(&compute_bindings_prefix).is_ok());
        assert!(compute_geo.extends(&compute_geo).is_ok());
        assert!(compute_geo_two.extends(&compute_geo).is_err());
        assert!(compute_geo_sub.extends(&compute_geo).is_err());
        assert!(compute_artifact.extends(&compute_bindings_prefix).is_err());
        assert!(compute_artifact.extends(&compute_space).is_ok());
    }

    #[test]
    fn basic() {
        let res: ResourceId = "tinycloud:ens:example.eth:ns0/kv/path/to/image.jpg"
            .parse()
            .unwrap();

        assert_eq!("ens:example.eth", res.space().suffix());
        assert_eq!("did:ens:example.eth", res.space().did().as_str());
        assert_eq!("ns0", res.space().name().as_str());
        assert_eq!("kv", res.service().as_str());
        assert_eq!(Some("path/to/image.jpg"), res.path().map(|p| p.as_str()));
        assert_eq!(None, res.fragment().as_ref());
        assert_eq!(None, res.query().as_ref());

        let res2: ResourceId = "tinycloud:ens:example1.eth:ns1/service#peer"
            .parse()
            .unwrap();

        assert_eq!("ens:example1.eth", res2.space().suffix());
        assert_eq!("did:ens:example1.eth", res2.space().did().as_str());
        assert_eq!("ns1", res2.space().name().as_str());
        assert_eq!("service", res2.service().as_str());
        println!("{:#?}", res2.path());
        assert!(res2.path().is_none());
        assert_eq!("peer", res2.fragment().unwrap().as_str());

        let res3: ResourceId = "tinycloud:ens:example2.eth:ns2/kv/#list".parse().unwrap();

        assert_eq!("ens:example2.eth", res3.space().suffix());
        assert_eq!("did:ens:example2.eth", res3.space().did().as_str());
        assert_eq!("ns2", res3.space().name().as_str());
        assert_eq!("kv", res3.service().as_str());
        assert_eq!(Some(""), res3.path().map(|p| p.as_str()));
        assert_eq!("list", res3.fragment().unwrap());

        let res4: ResourceId = "tinycloud:ens:example3.eth:ns3/other/path/#list"
            .parse()
            .unwrap();

        assert_eq!("ens:example3.eth", res4.space().suffix());
        assert_eq!("did:ens:example3.eth", res4.space().did().as_str());
        assert_eq!("ns3", res4.space().name().as_str());
        assert_eq!("other", res4.service().as_str());
        assert_eq!(Some("path/"), res4.path().map(|s| s.as_str()));
        assert_eq!("list", res4.fragment().unwrap());
    }

    #[test]
    fn failures() {
        let no_suffix: Result<ResourceId, _> = "tinycloud::ns0/kv/path/to/image.jpg".parse();
        assert!(no_suffix.is_err());

        let invalid_name: Result<ResourceId, _> =
            "tinycloud:ens:example.eth:/kv/path/to/image.jpg".parse();
        assert!(invalid_name.is_err());
    }

    #[test]
    fn little_test() {
        let _: SpaceId = "tinycloud:pkh:eth:0xb1fef8ed913821b941a76de9fc7c41b90de3d37f:default"
            .parse()
            .unwrap();
    }

    #[test]
    fn canonicalizes_pkh_eip155_addresses() {
        let space: SpaceId =
            "tinycloud:pkh:eip155:1:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266:default"
                .parse()
                .unwrap();

        assert_eq!(
            space.to_string(),
            "tinycloud:pkh:eip155:1:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266:default"
        );

        let resource: ResourceId =
            "tinycloud:pkh:eip155:1:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266:default/kv/path"
                .parse()
                .unwrap();
        assert_eq!(
            resource.to_string(),
            "tinycloud:pkh:eip155:1:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266:default/kv/path"
        );
    }

    #[test]
    fn roundtrip() {
        let resource_uri: String = "tinycloud:ens:example.eth:ns0/kv/prefix#list".into();
        let res: ResourceId = resource_uri.parse().unwrap();
        assert_eq!(resource_uri, res.to_string());
    }
}
