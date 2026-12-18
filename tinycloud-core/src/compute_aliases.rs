//! Per-app opaque aliases (`tcsa_<32 base32>`) mapping compute spaces to
//! app-specific identifiers persisted in `compute_app_alias`.

use rand::RngCore;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DbErr, EntityTrait,
    QueryFilter,
};
use std::str::FromStr;
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tinycloud_auth::{identity::canonicalize_principal, resource::SpaceId};

use crate::{
    db_pool::RecoveringConnection, encryption_network::service::is_unique_violation,
    models::compute_app_alias,
};

pub const SPACE_ALIAS_PREFIX: &str = "tcsa_";
pub const SPACE_ALIAS_SUFFIX_LEN: usize = 32;
pub const SPACE_ALIAS_LEN: usize = SPACE_ALIAS_PREFIX.len() + SPACE_ALIAS_SUFFIX_LEN;
const BASE32_LOWER: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

#[derive(Debug, Error)]
pub enum ComputeAliasError {
    #[error("invalid opaque space alias format")]
    InvalidFormat,
    #[error("space and app identifier must not be empty")]
    InvalidInput,
    #[error("unknown compute space alias")]
    NotFound,
    #[error("database error: {0}")]
    Db(#[from] DbErr),
}

/// Validates exact format `^tcsa_[a-z2-7]{32}$`.
pub fn validate_space_alias(alias: &str) -> Result<(), ComputeAliasError> {
    let Some(suffix) = alias.strip_prefix(SPACE_ALIAS_PREFIX) else {
        return Err(ComputeAliasError::InvalidFormat);
    };
    if suffix.len() != SPACE_ALIAS_SUFFIX_LEN {
        return Err(ComputeAliasError::InvalidFormat);
    }
    if !suffix
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    {
        return Err(ComputeAliasError::InvalidFormat);
    }
    Ok(())
}

/// Encodes 20 bytes (160 bits) into 32 lowercase unpadded base32 characters.
pub fn encode_base32_20(bytes: &[u8; 20]) -> String {
    let mut out = String::with_capacity(SPACE_ALIAS_SUFFIX_LEN);
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(BASE32_LOWER[idx] as char);
        }
    }
    out
}

pub fn generate_space_alias() -> String {
    let mut raw = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    format!("{SPACE_ALIAS_PREFIX}{}", encode_base32_20(&raw))
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Database-backed manager for per-(space, app_did) opaque aliases.
#[derive(Clone)]
pub struct ComputeAliasStore {
    db: RecoveringConnection,
}

impl ComputeAliasStore {
    pub fn new(db: RecoveringConnection) -> Self {
        Self { db }
    }

    pub fn db(&self) -> &RecoveringConnection {
        &self.db
    }

    pub async fn get_or_create_alias(
        &self,
        space: &str,
        app_did: &str,
    ) -> Result<String, ComputeAliasError> {
        get_or_create_alias(&self.db, space, app_did).await
    }

    pub async fn resolve_alias(
        &self,
        alias: &str,
        expected_app_did: Option<&str>,
    ) -> Result<(String, String), ComputeAliasError> {
        resolve_alias(&self.db, alias, expected_app_did).await
    }
}

fn canonicalize_space(space: &str) -> Result<String, ComputeAliasError> {
    SpaceId::from_str(space.trim())
        .map(|s| s.to_string())
        .map_err(|_| ComputeAliasError::InvalidInput)
}

fn canonicalize_app_did(app_did: &str) -> Result<String, ComputeAliasError> {
    canonicalize_principal(app_did.trim()).map_err(|_| ComputeAliasError::InvalidInput)
}

pub async fn get_or_create_alias<C: ConnectionTrait>(
    conn: &C,
    space: &str,
    app_did: &str,
) -> Result<String, ComputeAliasError> {
    let canonical_space = canonicalize_space(space)?;
    let canonical_app = canonicalize_app_did(app_did)?;
    if let Some(existing) = compute_app_alias::Entity::find()
        .filter(compute_app_alias::Column::Space.eq(&canonical_space))
        .filter(compute_app_alias::Column::AppDid.eq(&canonical_app))
        .one(conn)
        .await?
    {
        return Ok(existing.alias);
    }

    let alias = generate_space_alias();
    let row = compute_app_alias::ActiveModel {
        alias: Set(alias.clone()),
        space: Set(canonical_space.clone()),
        app_did: Set(canonical_app.clone()),
        created_at: Set(now_rfc3339()),
    };
    match row.insert(conn).await {
        Ok(inserted) => Ok(inserted.alias),
        Err(err) if is_unique_violation(&err) => {
            let existing = compute_app_alias::Entity::find()
                .filter(compute_app_alias::Column::Space.eq(&canonical_space))
                .filter(compute_app_alias::Column::AppDid.eq(&canonical_app))
                .one(conn)
                .await?
                .ok_or(err)?;
            Ok(existing.alias)
        }
        Err(err) => Err(err.into()),
    }
}

pub async fn resolve_alias<C: ConnectionTrait>(
    conn: &C,
    alias: &str,
    expected_app_did: Option<&str>,
) -> Result<(String, String), ComputeAliasError> {
    validate_space_alias(alias)?;
    let expected_canonical = expected_app_did.map(canonicalize_app_did).transpose()?;
    let row = compute_app_alias::Entity::find_by_id(alias.to_string())
        .one(conn)
        .await?
        .ok_or(ComputeAliasError::NotFound)?;
    if let Some(expected) = expected_canonical {
        if row.app_did != expected {
            return Err(ComputeAliasError::NotFound);
        }
    }
    Ok((row.space, row.app_did))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{ConnectOptions, Database};
    use sea_orm_migration::MigratorTrait;

    #[tokio::test]
    async fn aliases_are_opaque_idempotent_per_app_and_scoped() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();

        let raw_space = "tinycloud:pkh:eip155:1:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:app";
        let canonical_space =
            "tinycloud:pkh:eip155:1:0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa:app";
        let app_a = "did:web:app-a.example";
        let app_b = "did:web:app-b.example";

        let alias_a1 = get_or_create_alias(&db, raw_space, app_a).await.unwrap();
        let alias_a2 = get_or_create_alias(&db, canonical_space, app_a)
            .await
            .unwrap();
        let alias_b = get_or_create_alias(&db, canonical_space, app_b)
            .await
            .unwrap();

        assert_eq!(alias_a1, alias_a2);
        assert_ne!(alias_a1, alias_b);
        assert!(validate_space_alias(&alias_a1).is_ok());
        assert!(validate_space_alias(&alias_b).is_ok());
        assert!(!alias_a1.contains("0x"));
        assert!(!alias_a1.contains("aAaAaA"));

        let (resolved_space, resolved_app) =
            resolve_alias(&db, &alias_a1, Some(app_a)).await.unwrap();
        assert_eq!(resolved_space, canonical_space);
        assert_eq!(resolved_app, app_a);

        // Non-canonical app_did casing still matches stored canonical app_did.
        let pkh_space = "tinycloud:pkh:eip155:1:0x1111111111111111111111111111111111111111:default";
        let raw_pkh_app = "did:pkh:eip155:1:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let canon_pkh_app = "did:pkh:eip155:1:0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa";
        let alias_pkh = get_or_create_alias(&db, pkh_space, raw_pkh_app)
            .await
            .unwrap();
        let (_, resolved_pkh_app) = resolve_alias(&db, &alias_pkh, Some(canon_pkh_app))
            .await
            .unwrap();
        assert_eq!(resolved_pkh_app, canon_pkh_app);

        // Cross-app lookup fails closed.
        assert!(matches!(
            resolve_alias(&db, &alias_a1, Some(app_b)).await,
            Err(ComputeAliasError::NotFound)
        ));
        assert!(matches!(
            validate_space_alias("tcsa_INVALID"),
            Err(ComputeAliasError::InvalidFormat)
        ));
    }
}
