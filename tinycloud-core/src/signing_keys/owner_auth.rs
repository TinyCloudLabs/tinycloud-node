//! Shared owner-signed credential checks and replay-nonce consumption for
//! node signing-key delete and re-bind operations.

use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter,
};
use serde::de::{Deserialize, Deserializer, Error as _};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tinycloud_auth::{
    authorization::{HeaderEncode, TinyCloudDelegation},
    cacaos::siwe_cacao::SiweCacao,
};

use crate::{
    encryption_network::service::is_unique_violation, models::signing_nonce, util::InvocationInfo,
};

pub const MAX_LIFETIME_SECS: i64 = 300;
pub const CLOCK_SKEW_SECS: i64 = 30;
pub const NONCE_RETENTION_SECS: i64 = 30;
pub const MAX_NONCE_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKind {
    DidKey,
    DidPkh,
}

pub enum DecodedOwnerCredential {
    Ucan(Box<InvocationInfo>),
    Cacao(Box<SiweCacao>),
}

/// Rejects every ReCap caveat on owner-root SIWE credentials.
pub struct NoRecapCaveat;

impl<'de> Deserialize<'de> for NoRecapCaveat {
    fn deserialize<D: Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
        Err(D::Error::custom(
            "owner-root signing credentials carry no ReCap caveats",
        ))
    }
}

pub fn owner_kind(owner: &str) -> Result<OwnerKind, &'static str> {
    if owner.starts_with("did:key:") {
        Ok(OwnerKind::DidKey)
    } else if owner.starts_with("did:pkh:eip155:") {
        Ok(OwnerKind::DidPkh)
    } else {
        Err("the owner's DID method does not support direct owner signing authorizations")
    }
}

pub fn decode_owner_credential(
    header: &str,
) -> Result<(DecodedOwnerCredential, Vec<u8>), &'static str> {
    let (delegation, canonical) = TinyCloudDelegation::decode(header)
        .map_err(|_| "authorization is not a UCAN or a SIWE CACAO")?;
    let credential = match delegation {
        TinyCloudDelegation::Ucan(ucan) => DecodedOwnerCredential::Ucan(Box::new(
            InvocationInfo::try_from(*ucan).map_err(|_| "invocation capabilities are malformed")?,
        )),
        TinyCloudDelegation::Cacao(cacao) => DecodedOwnerCredential::Cacao(cacao),
    };
    Ok((credential, canonical))
}

pub fn check_cacao_lifetime(
    iat: i64,
    nbf: Option<i64>,
    exp: i64,
    now: i64,
) -> Result<(), &'static str> {
    if now >= exp {
        return Err("credential has expired");
    }
    if iat > now + CLOCK_SKEW_SECS {
        return Err("credential is not yet valid");
    }
    if exp <= iat {
        return Err("credential expires before it is issued");
    }
    if exp - iat > MAX_LIFETIME_SECS {
        return Err("credential lifetime exceeds 300 seconds");
    }
    if nbf.is_some_and(|nbf| nbf > now + CLOCK_SKEW_SECS) {
        return Err("credential is not yet valid");
    }
    Ok(())
}

pub fn check_ucan_lifetime(nbf: Option<i64>, exp: i64, now: i64) -> Result<(), &'static str> {
    let nbf = nbf.ok_or("a direct owner invocation must carry nbf")?;
    if nbf > now + CLOCK_SKEW_SECS {
        return Err("credential is not yet valid");
    }
    if now >= exp {
        return Err("credential has expired");
    }
    if exp <= nbf {
        return Err("credential expires before it is valid");
    }
    if exp - nbf > MAX_LIFETIME_SECS {
        return Err("credential lifetime exceeds 300 seconds");
    }
    Ok(())
}

pub fn check_nonce(nonce: &str) -> Result<(), &'static str> {
    if nonce.is_empty() || nonce.len() > MAX_NONCE_BYTES {
        return Err("credential nonce is missing or too long");
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum NonceConsumeError {
    #[error("the credential nonce was already used")]
    Replay,
    #[error("clock is out of range")]
    Clock,
    #[error("database error: {0}")]
    Db(#[from] sea_orm::DbErr),
}

pub async fn prune_and_consume_nonce<C: ConnectionTrait>(
    conn: &C,
    requester_did: &str,
    nonce: &str,
    exp: i64,
    now: i64,
) -> Result<(), NonceConsumeError> {
    let cutoff = OffsetDateTime::from_unix_timestamp(now - NONCE_RETENTION_SECS)
        .ok()
        .and_then(|at| at.format(&Rfc3339).ok())
        .ok_or(NonceConsumeError::Clock)?;
    signing_nonce::Entity::delete_many()
        .filter(signing_nonce::Column::ExpiresAt.lt(cutoff))
        .exec(conn)
        .await?;

    let expires_at = OffsetDateTime::from_unix_timestamp(exp + NONCE_RETENTION_SECS)
        .ok()
        .and_then(|at| at.format(&Rfc3339).ok())
        .ok_or(NonceConsumeError::Clock)?;

    let row = signing_nonce::ActiveModel {
        requester_did: Set(requester_did.to_string()),
        nonce: Set(nonce.to_string()),
        expires_at: Set(expires_at),
    };
    if let Err(err) = row.insert(conn).await {
        if is_unique_violation(&err) {
            return Err(NonceConsumeError::Replay);
        }
        return Err(err.into());
    }
    Ok(())
}
