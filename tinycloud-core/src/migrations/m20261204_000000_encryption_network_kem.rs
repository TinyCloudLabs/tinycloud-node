//! The ML-KEM-768 half of a network key (key wrap v3): two nullable columns on
//! `encryption_network`, `public_kem_key` and `sealed_kem_seed`.
//!
//! No backfill and no key generation: every existing row keeps both columns
//! NULL, and such a network reads and writes exactly as before. Only a
//! network created while `network_kem_v3` is on gets a value. The columns are
//! on the network row itself, so owner erasure deletes the sealed seed with
//! the sealed X25519 key. Re-run is a no-op (each column is added only when
//! missing).
//!
//! `down` drops both columns only while no row has a sealed seed: a dropped
//! seed could never open the v3 wraps sealed to that network.

use sea_orm::Iden;
use sea_orm_migration::prelude::*;

use crate::models::encryption_network;

const TABLE: &str = "encryption_network";

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [
            encryption_network::Column::PublicKemKey,
            encryption_network::Column::SealedKemSeed,
        ] {
            if !manager.has_column(TABLE, &column.to_string()).await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(encryption_network::Entity)
                            .add_column(ColumnDef::new(column).blob().null())
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
        if manager.has_column(TABLE, "sealed_kem_seed").await? {
            let kept = encryption_network::Entity::find()
                .filter(encryption_network::Column::SealedKemSeed.is_not_null())
                .one(manager.get_connection())
                .await?;
            if kept.is_some() {
                return Err(DbErr::Custom(
                    "encryption_network_kem down is refused while a network has an ML-KEM key: dropping it would make its v3 wraps unreadable".into(),
                ));
            }
        }
        for column in [
            encryption_network::Column::SealedKemSeed,
            encryption_network::Column::PublicKemKey,
        ] {
            if manager.has_column(TABLE, &column.to_string()).await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(encryption_network::Entity)
                            .drop_column(column)
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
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

    fn network(name: &str, kem: Option<(Vec<u8>, Vec<u8>)>) -> encryption_network::ActiveModel {
        let (public_kem_key, sealed_kem_seed) = match kem {
            Some((public, sealed)) => (Some(public), Some(sealed)),
            None => (None, None),
        };
        encryption_network::ActiveModel {
            network_id: Set(format!("urn:tinycloud:encryption:did:key:z6Mk:{name}")),
            owner_did: Set("did:key:z6Mk".into()),
            name: Set(name.into()),
            alg: Set("x25519-aes256gcm/v1".into()),
            key_version: Set(1),
            public_key: Set(vec![1; 32]),
            state: Set("active".into()),
            threshold_n: Set(1),
            threshold_t: Set(1),
            key_backend: Set("local-1of1".into()),
            sealed_private_key: Set(Some(vec![2; 60])),
            public_kem_key: Set(public_kem_key),
            sealed_kem_seed: Set(sealed_kem_seed),
            created_at: Set("2026-12-04T00:00:00Z".into()),
            updated_at: Set("2026-12-04T00:00:00Z".into()),
        }
    }

    #[tokio::test]
    async fn columns_are_nullable_rerunnable_and_down_refuses_while_a_seed_exists() {
        let db = fresh_db().await;
        let manager = SchemaManager::new(&db);
        assert!(manager.has_column(TABLE, "public_kem_key").await.unwrap());
        assert!(manager.has_column(TABLE, "sealed_kem_seed").await.unwrap());
        // Re-running `up` with the columns present changes nothing.
        Migration.up(&manager).await.unwrap();

        // A row written without the new columns reads them as NULL.
        network("plain", None).insert(&db).await.unwrap();
        let plain = encryption_network::Entity::find_by_id(
            "urn:tinycloud:encryption:did:key:z6Mk:plain".to_string(),
        )
        .one(&db)
        .await
        .unwrap()
        .unwrap();
        assert_eq!((plain.public_kem_key, plain.sealed_kem_seed), (None, None));

        network("hybrid", Some((vec![3; 1184], vec![4; 93])))
            .insert(&db)
            .await
            .unwrap();
        assert!(Migration.down(&manager).await.is_err());
        assert!(manager.has_column(TABLE, "sealed_kem_seed").await.unwrap());

        encryption_network::Entity::delete_by_id(
            "urn:tinycloud:encryption:did:key:z6Mk:hybrid".to_string(),
        )
        .exec(&db)
        .await
        .unwrap();
        Migration.down(&manager).await.unwrap();
        assert!(!manager.has_column(TABLE, "public_kem_key").await.unwrap());
        assert!(!manager.has_column(TABLE, "sealed_kem_seed").await.unwrap());
        Migration.up(&manager).await.unwrap();
        assert!(manager.has_column(TABLE, "sealed_kem_seed").await.unwrap());
    }
}
