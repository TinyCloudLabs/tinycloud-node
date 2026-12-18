//! Schema for node-managed signing keys, signing lifecycle nonces, and
//! per-app opaque space aliases.

use sea_orm_migration::prelude::*;

use crate::models::{
    compute_app_alias, compute_credential_binding, signing_key, signing_nonce, signing_quota,
};

const IDX_COMPUTE_APP_ALIAS_SPACE_APP: &str = "idx_compute_app_alias_space_app";
const IDX_SIGNING_QUOTA_OWNER_DID: &str = "idx_signing_quota_owner_did";
const IDX_SIGNING_QUOTA_EXPIRES_AT: &str = "idx_signing_quota_expires_at";
const IDX_COMPUTE_CREDENTIAL_BINDING_OWNER_DID: &str = "idx_compute_credential_binding_owner_did";

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(signing_key::Entity)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(signing_key::Column::OwnerDid)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_key::Column::KeyPath)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_key::Column::Purpose)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_key::Column::Kind)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_key::Column::State)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_key::Column::DidKey)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_key::Column::PublicKey)
                            .blob()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_key::Column::SealedSeed)
                            .blob()
                            .null(),
                    )
                    .col(
                        ColumnDef::new(signing_key::Column::KeyVersion)
                            .big_integer()
                            .not_null()
                            .default(1),
                    )
                    .col(
                        ColumnDef::new(signing_key::Column::SealFormat)
                            .small_integer()
                            .not_null()
                            .default(2),
                    )
                    .col(
                        ColumnDef::new(signing_key::Column::AppAlias)
                            .string()
                            .null(),
                    )
                    .col(
                        ColumnDef::new(signing_key::Column::CreatedAt)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_key::Column::UpdatedAt)
                            .string()
                            .not_null(),
                    )
                    .primary_key(
                        Index::create()
                            .col(signing_key::Column::OwnerDid)
                            .col(signing_key::Column::KeyPath),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(signing_nonce::Entity)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(signing_nonce::Column::RequesterDid)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_nonce::Column::Nonce)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_nonce::Column::ExpiresAt)
                            .string()
                            .not_null(),
                    )
                    .primary_key(
                        Index::create()
                            .col(signing_nonce::Column::RequesterDid)
                            .col(signing_nonce::Column::Nonce),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(compute_app_alias::Entity)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(compute_app_alias::Column::Alias)
                            .string()
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(compute_app_alias::Column::Space)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_app_alias::Column::AppDid)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_app_alias::Column::CreatedAt)
                            .string()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name(IDX_COMPUTE_APP_ALIAS_SPACE_APP)
                    .table(compute_app_alias::Entity)
                    .col(compute_app_alias::Column::Space)
                    .col(compute_app_alias::Column::AppDid)
                    .unique()
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(signing_quota::Entity)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(signing_quota::Column::QuotaKey)
                            .string()
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(signing_quota::Column::OwnerDid)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_quota::Column::UsedCount)
                            .big_integer()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_quota::Column::ExpiresAt)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(signing_quota::Column::UpdatedAt)
                            .string()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name(IDX_SIGNING_QUOTA_OWNER_DID)
                    .table(signing_quota::Entity)
                    .col(signing_quota::Column::OwnerDid)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name(IDX_SIGNING_QUOTA_EXPIRES_AT)
                    .table(signing_quota::Entity)
                    .col(signing_quota::Column::ExpiresAt)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(compute_credential_binding::Entity)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::Space)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::BindingId)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::OwnerDid)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::KeyPath)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::CredentialKvPath)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::FunctionCid)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::WasmBytes)
                            .blob()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::PrecompiledBytes)
                            .blob()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::WasmtimeVersion)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::TargetTriple)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::ExecutionTier)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::ArtifactMac)
                            .blob()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::PolicyJson)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::OutputSchemaJson)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::LimitsJson)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::CreatedAt)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(compute_credential_binding::Column::UpdatedAt)
                            .string()
                            .not_null(),
                    )
                    .primary_key(
                        Index::create()
                            .col(compute_credential_binding::Column::Space)
                            .col(compute_credential_binding::Column::BindingId),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name(IDX_COMPUTE_CREDENTIAL_BINDING_OWNER_DID)
                    .table(compute_credential_binding::Entity)
                    .col(compute_credential_binding::Column::OwnerDid)
                    .if_not_exists()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_index(
                Index::drop()
                    .name(IDX_COMPUTE_CREDENTIAL_BINDING_OWNER_DID)
                    .table(compute_credential_binding::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .drop_table(
                Table::drop()
                    .table(compute_credential_binding::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .drop_index(
                Index::drop()
                    .name(IDX_SIGNING_QUOTA_EXPIRES_AT)
                    .table(signing_quota::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .drop_index(
                Index::drop()
                    .name(IDX_SIGNING_QUOTA_OWNER_DID)
                    .table(signing_quota::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .drop_table(
                Table::drop()
                    .table(signing_quota::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .drop_index(
                Index::drop()
                    .name(IDX_COMPUTE_APP_ALIAS_SPACE_APP)
                    .table(compute_app_alias::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .drop_table(
                Table::drop()
                    .table(compute_app_alias::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .drop_table(
                Table::drop()
                    .table(signing_nonce::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .drop_table(
                Table::drop()
                    .table(signing_key::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ConnectOptions, Database, DatabaseConnection,
        EntityTrait,
    };
    use sea_orm_migration::MigratorTrait;

    async fn fresh_db() -> DatabaseConnection {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .expect("connect sqlite");
        Migrator::up(&db, None).await.expect("migrate");
        db
    }

    #[tokio::test]
    async fn signing_keys_tables_migrate_up_down_and_enforce_uniqueness() {
        let db = fresh_db().await;

        let key = signing_key::ActiveModel {
            owner_did: Set("did:pkh:eip155:1:0x1111111111111111111111111111111111111111".into()),
            key_path: Set("apps/demo/email".into()),
            purpose: Set("sd-jwt-kb/v1".into()),
            kind: Set("ed25519".into()),
            state: Set("active".into()),
            did_key: Set("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into()),
            public_key: Set(vec![1u8; 32]),
            sealed_seed: Set(Some(vec![2u8; 62])),
            key_version: Set(1),
            seal_format: Set(2),
            app_alias: Set(Some("tcsa_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into())),
            created_at: Set("2026-12-17T00:00:00Z".into()),
            updated_at: Set("2026-12-17T00:00:00Z".into()),
        };
        key.insert(&db).await.expect("insert signing key");

        let quota = signing_quota::ActiveModel {
            quota_key: Set("grant:root-cid:email-domain".into()),
            owner_did: Set("did:pkh:eip155:1:0x1111111111111111111111111111111111111111".into()),
            used_count: Set(1),
            expires_at: Set("2026-12-18T00:00:00Z".into()),
            updated_at: Set("2026-12-17T00:00:00Z".into()),
        };
        quota.insert(&db).await.expect("insert signing quota");

        let binding = compute_credential_binding::ActiveModel {
            space: Set(
                "tinycloud:pkh:eip155:1:0x1111111111111111111111111111111111111111:app".into(),
            ),
            binding_id: Set("email-domain".into()),
            owner_did: Set("did:pkh:eip155:1:0x1111111111111111111111111111111111111111".into()),
            key_path: Set("apps/demo/email".into()),
            credential_kv_path: Set("credentials/apps/demo/email".into()),
            function_cid: Set("bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".into()),
            wasm_bytes: Set(vec![0, 97, 115, 109]),
            precompiled_bytes: Set(vec![1, 2, 3, 4]),
            wasmtime_version: Set("51.0.2".into()),
            target_triple: Set("x86_64-unknown-linux-gnu".into()),
            execution_tier: Set("cranelift".into()),
            artifact_mac: Set(vec![0xaa; 32]),
            policy_json: Set("{}".into()),
            output_schema_json: Set("{}".into()),
            limits_json: Set("{}".into()),
            created_at: Set("2026-12-17T00:00:00Z".into()),
            updated_at: Set("2026-12-17T00:00:00Z".into()),
        };
        binding.insert(&db).await.expect("insert compute binding");

        let alias_row = compute_app_alias::ActiveModel {
            alias: Set("tcsa_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
            space: Set("0x1111111111111111111111111111111111111111".into()),
            app_did: Set("did:web:app.example".into()),
            created_at: Set("2026-12-17T00:00:00Z".into()),
        };
        alias_row.insert(&db).await.expect("insert alias");

        let dup_alias = compute_app_alias::ActiveModel {
            alias: Set("tcsa_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
            space: Set("0x1111111111111111111111111111111111111111".into()),
            app_did: Set("did:web:app.example".into()),
            created_at: Set("2026-12-17T00:00:00Z".into()),
        };
        assert!(dup_alias.insert(&db).await.is_err());

        let manager = SchemaManager::new(&db);
        Migration.down(&manager).await.expect("down migration");
        assert!(signing_key::Entity::find().all(&db).await.is_err());
        Migration.up(&manager).await.expect("re-up migration");
        assert!(signing_key::Entity::find()
            .all(&db)
            .await
            .expect("empty after re-up")
            .is_empty());
    }
}
