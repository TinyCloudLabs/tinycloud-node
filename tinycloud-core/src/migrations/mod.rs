use sea_orm_migration::prelude::*;
pub mod m20230510_101010_init_tables;
pub mod m20260218_sql_database;
pub mod m20260409_000000_hook_tables;
pub mod m20260512_000000_signed_kv_tickets;
pub mod m20260516_000000_database_artifacts;
pub mod m20260601_000000_encryption_networks;
pub mod m20260602_000000_rename_encryption_owner_did;
pub mod m20260715_000000_policy_authority;
pub mod m20260715_000000_revocation_timestamp;
pub mod m20260719_000000_share_email_protocol;
pub mod m20260719_000001_share_policy_presentation_jti;
pub mod m20260719_000002_policy_status_freshness;
pub mod m20260724_000000_database_artifact_deltas;
pub mod m20260724_000000_invocation_replay;
pub mod m20260724_010000_current_kv;
pub mod m20260725_000000_request_path_indexes;
pub mod m20260726_000000_owner_share_policy;
pub mod m20260726_000001_owner_share_policy_proof;
pub mod m20260726_000002_owner_share_enforcement_bytes;
pub mod m20260731_000000_policy_v3;
pub mod m20260915_000000_meeting_legacy_write_guard;
pub mod m20261005_000000_current_kv_sync_order;
pub mod m20261005_000000_deactivate_hook_subscriptions;
pub mod m20261007_000000_database_alias;
pub mod m20261007_010000_database_identity_fence;
pub mod m20261014_000000_delegation_cid_alias;
pub mod m20261015_000000_delegation_cursor_index;
pub mod m20261017_000000_epoch_order_space_index;
pub mod m20261018_000000_epoch_head;
pub mod m20261020_000000_current_kv_key_c_index;
pub mod m20261021_000000_sql_store_manifest;
pub mod m20261022_000000_encryption_network_key;
pub mod m20261023_010000_kv_orphan_candidates;
pub mod m20261026_000000_kv_write_space_value_index;
pub mod m20261109_000000_column_encryption_format;
pub mod m20261111_000000_delegation_renewals;
pub mod m20261112_000000_renewal_identity;

pub mod m20261113_000000_database_artifact_external;

pub mod m20261113_010000_artifact_chunks;
pub mod m20261117_000000_hook_subscription_headers;

pub mod m20261109_000000_hook_delivery_lease;
pub mod m20261117_000000_renewal_switch;
pub mod m20261119_000000_current_kv_prefix_index;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20230510_101010_init_tables::Migration),
            Box::new(m20260218_sql_database::Migration),
            Box::new(m20260409_000000_hook_tables::Migration),
            Box::new(m20260512_000000_signed_kv_tickets::Migration),
            Box::new(m20260516_000000_database_artifacts::Migration),
            Box::new(m20260601_000000_encryption_networks::Migration),
            Box::new(m20260602_000000_rename_encryption_owner_did::Migration),
            Box::new(m20260715_000000_revocation_timestamp::Migration),
            Box::new(m20260715_000000_policy_authority::Migration),
            Box::new(m20260719_000000_share_email_protocol::Migration),
            Box::new(m20260719_000001_share_policy_presentation_jti::Migration),
            Box::new(m20260719_000002_policy_status_freshness::Migration),
            Box::new(m20260724_000000_invocation_replay::Migration),
            Box::new(m20260724_010000_current_kv::Migration),
            Box::new(m20260724_000000_database_artifact_deltas::Migration),
            Box::new(m20260725_000000_request_path_indexes::Migration),
            Box::new(m20260726_000000_owner_share_policy::Migration),
            Box::new(m20260726_000001_owner_share_policy_proof::Migration),
            Box::new(m20260726_000002_owner_share_enforcement_bytes::Migration),
            Box::new(m20260731_000000_policy_v3::Migration),
            Box::new(m20260915_000000_meeting_legacy_write_guard::Migration),
            Box::new(m20261005_000000_current_kv_sync_order::Migration),
            Box::new(m20261005_000000_deactivate_hook_subscriptions::Migration),
            Box::new(m20261007_000000_database_alias::Migration),
            Box::new(m20261007_010000_database_identity_fence::Migration),
            Box::new(m20261014_000000_delegation_cid_alias::Migration),
            Box::new(m20261015_000000_delegation_cursor_index::Migration),
            Box::new(m20261017_000000_epoch_order_space_index::Migration),
            Box::new(m20261018_000000_epoch_head::Migration),
            Box::new(m20261020_000000_current_kv_key_c_index::Migration),
            Box::new(m20261021_000000_sql_store_manifest::Migration),
            Box::new(m20261022_000000_encryption_network_key::Migration),
            Box::new(m20261023_010000_kv_orphan_candidates::Migration),
            Box::new(m20261026_000000_kv_write_space_value_index::Migration),
            Box::new(m20261109_000000_column_encryption_format::Migration),
            Box::new(m20261111_000000_delegation_renewals::Migration),
            Box::new(m20261112_000000_renewal_identity::Migration),
            Box::new(m20261113_000000_database_artifact_external::Migration),
            Box::new(m20261113_010000_artifact_chunks::Migration),
            Box::new(m20261117_000000_hook_subscription_headers::Migration),
            Box::new(m20261117_000000_renewal_switch::Migration),
            Box::new(m20261109_000000_hook_delivery_lease::Migration),
            Box::new(m20261119_000000_current_kv_prefix_index::Migration),
        ]
    }
}

#[cfg(test)]
mod release_line_tests {
    use super::*;
    use sea_orm::{ConnectOptions, ConnectionTrait, Database, DbBackend, Statement};

    #[tokio::test]
    async fn postgres_fresh_and_release_line_upgrade_apply_n3_last() {
        let Some(url) = crate::test_support::postgres_test_url(
            "postgres_fresh_and_release_line_upgrade_apply_n3_last",
        ) else {
            return;
        };
        let admin = Database::connect(url.clone()).await.unwrap();
        let base_count = (Migrator::migrations().len() - 3) as u32;
        for path in ["fresh", "release"] {
            let schema = format!(
                "tc780_{path}_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            admin
                .execute(Statement::from_string(
                    DbBackend::Postgres,
                    format!("CREATE SCHEMA {schema}"),
                ))
                .await
                .unwrap();
            let mut options = ConnectOptions::new(url.clone());
            options.set_schema_search_path(schema.clone());
            let db = Database::connect(options).await.unwrap();
            if path == "release" {
                Migrator::up(&db, Some(base_count)).await.unwrap();
                let applied = db
                    .query_all(Statement::from_string(
                        DbBackend::Postgres,
                        "SELECT version FROM seaql_migrations".to_string(),
                    ))
                    .await
                    .unwrap();
                assert_eq!(applied.len(), base_count as usize);
                let versions: Vec<String> = applied
                    .iter()
                    .map(|row| row.try_get("", "version").unwrap())
                    .collect();
                for required in [
                    "m20260915_000000_meeting_legacy_write_guard",
                    "m20261005_000000_current_kv_sync_order",
                    "m20261005_000000_deactivate_hook_subscriptions",
                ] {
                    assert!(versions.iter().any(|version| version == required));
                }
            }
            Migrator::up(&db, None).await.unwrap();
            let applied = db
                .query_all(Statement::from_string(
                    DbBackend::Postgres,
                    "SELECT version FROM seaql_migrations".to_string(),
                ))
                .await
                .unwrap();
            assert_eq!(applied.len(), Migrator::migrations().len());
            let versions: Vec<String> = applied
                .iter()
                .map(|row| row.try_get("", "version").unwrap())
                .collect();
            assert!(versions.contains(&"m20261007_000000_database_alias".to_string()));
            assert!(versions.contains(&"m20261007_010000_database_identity_fence".to_string()));
            assert!(versions.contains(&"m20261014_000000_delegation_cid_alias".to_string()));
            drop(db);
            admin
                .execute(Statement::from_string(
                    DbBackend::Postgres,
                    format!("DROP SCHEMA {schema} CASCADE"),
                ))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn postgres_ordinary_migration_rolls_back_all_ddl_on_failure() {
        let Some(url) = crate::test_support::postgres_test_url(
            "postgres_ordinary_migration_rolls_back_all_ddl_on_failure",
        ) else {
            return;
        };
        let admin = Database::connect(url.clone()).await.unwrap();
        let schema = format!(
            "tc737_atomic_{}_{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("CREATE SCHEMA {schema}"),
            ))
            .await
            .unwrap();
        let mut options = ConnectOptions::new(url);
        options.set_schema_search_path(schema.clone());
        let db = Database::connect(options).await.unwrap();
        db.execute_unprepared("CREATE TABLE actor (id text PRIMARY KEY)")
            .await
            .unwrap();
        // The first ordinary migration creates `space` before `actor`.
        // Conflict at actor must roll back space and the migration history.
        assert!(Migrator::up(&db, Some(1)).await.is_err());
        let rolled_back: bool = db
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT to_regclass('space') IS NULL AND \
                 to_regclass('seaql_migrations') IS NULL AS rolled_back",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "rolled_back")
            .unwrap();
        assert!(rolled_back, "ordinary migration must remain atomic");
        db.execute_unprepared("DROP TABLE actor").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        drop(db);
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("DROP SCHEMA {schema} CASCADE"),
            ))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn postgres_tc1195_and_tc737_fresh_and_from_1206() {
        let Some(url) =
            crate::test_support::postgres_test_url("postgres_tc1195_and_tc737_fresh_and_from_1206")
        else {
            return;
        };
        let admin = Database::connect(url.clone()).await.unwrap();
        let migrations = Migrator::migrations();
        let before_1195 = migrations
            .iter()
            .position(|migration| migration.name() == "m20261015_000000_delegation_cursor_index")
            .unwrap() as u32;
        // Migrations main added after TC-1195 sit between it and TC-737's.
        let after_737 = migrations
            .iter()
            .position(|migration| migration.name() == "m20261119_000000_current_kv_prefix_index")
            .unwrap() as u32
            + 1;
        // Preserve main's historical order; append TC-737 after its final migration.
        assert_eq!(after_737 as usize, migrations.len());
        assert_eq!(
            migrations[migrations.len() - 2].name(),
            "m20261109_000000_hook_delivery_lease"
        );
        // v1.20.6 ends immediately before TC-1195 in the migration list.
        for (prior, with_737) in [
            ("fresh", false),
            ("fresh", true),
            ("v1.20.6", false),
            ("v1.20.6", true),
        ] {
            let schema = format!(
                "tc737_{}_{}_{}",
                std::process::id(),
                if with_737 { "both" } else { "only1195" },
                time::OffsetDateTime::now_utc().unix_timestamp_nanos()
            );
            admin
                .execute(Statement::from_string(
                    DbBackend::Postgres,
                    format!("CREATE SCHEMA {schema}"),
                ))
                .await
                .unwrap();
            let mut options = ConnectOptions::new(url.clone());
            options.set_schema_search_path(schema.clone());
            let db = Database::connect(options).await.unwrap();
            if prior == "v1.20.6" {
                Migrator::up(&db, Some(before_1195)).await.unwrap();
            }
            Migrator::up(
                &db,
                Some(match (prior, with_737) {
                    ("fresh", false) => before_1195 + 1,
                    ("fresh", true) => after_737,
                    (_, false) => 1,
                    (_, true) => after_737 - before_1195,
                }),
            )
            .await
            .unwrap();
            let ddl: String = db
                .query_one(Statement::from_string(
                    DbBackend::Postgres,
                    "SELECT pg_get_indexdef(to_regclass('idx_delegation_delegator')) AS ddl",
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get("", "ddl")
                .unwrap();
            assert!(ddl.contains("(delegator, id)"), "{prior}: {ddl}");
            let prefix_index: Option<bool> = db
                .query_one(Statement::from_string(
                    DbBackend::Postgres,
                    "SELECT indisvalid AS valid FROM pg_index \
                     WHERE indexrelid = to_regclass('idx_current_kv_space_key_c')",
                ))
                .await
                .unwrap()
                .map(|row| row.try_get("", "valid").unwrap());
            assert_eq!(prefix_index, with_737.then_some(true), "{prior}");
            drop(db);
            admin
                .execute(Statement::from_string(
                    DbBackend::Postgres,
                    format!("DROP SCHEMA {schema} CASCADE"),
                ))
                .await
                .unwrap();
        }
    }
}
