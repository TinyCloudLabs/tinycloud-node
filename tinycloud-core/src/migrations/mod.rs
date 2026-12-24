mod m20261112_000000_space_purge;
mod m20261112_010000_space_purge_fences;
mod m20261112_020000_space_purge_shared_residue;
mod m20261112_030000_resource_purge;
mod m20261113_000000_purge_ledger_repair;
mod m20261113_010000_resource_review_consumption;
mod m20261113_020000_resource_retirement_snapshot;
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
pub mod m20261114_000000_kv_value_size;

pub mod m20261113_010000_artifact_chunks;
pub mod m20261113_020000_artifact_chunk_wal;
pub mod m20261113_030000_artifact_part_lifecycle;

pub mod m20261117_000000_hook_subscription_headers;

pub mod m20261109_000000_hook_delivery_lease;
pub mod m20261117_000000_renewal_switch;
pub mod m20261118_000000_at_rest_keys;
pub mod m20261118_010000_artifact_payload_encoding;
pub mod m20261120_000000_root_wrap;
pub mod m20261121_000000_session_retire;
pub mod m20261122_000000_sql_store_owner;
pub mod m20261123_000000_delegation_mode;
pub mod m20261124_000000_sql_wal_mark;
pub mod m20261125_000000_revocation_tombstone;
pub mod m20261125_000000_sql_store_mode;
pub mod m20261125_010000_delegation_cid_alias_rule;
pub mod m20261204_000000_encryption_network_kem;
pub mod m20261205_000000_replay_vacuum_truncate;
pub mod m20261206_000000_kv_erasure_counts;
pub mod m20261210_000000_sql_store_freeze;
pub mod m20261210_010000_host_log_and_hlc;
pub mod m20261211_000000_invocation_issued_at_index;
pub mod m20261211_010000_consolidate_epoch_order_and_ability_pks;
pub mod m20261214_000000_read_audit_partitioned_archive;
pub mod m20261217_000001_compute_phase2a;
pub mod m20261217_000002_signing_keys;
pub mod m20261218_000000_peer_pending_auth;
pub mod m20261218_000000_sql_store_copy_back_revision;
pub mod m20261218_010000_sql_store_object_encoding;
pub mod m20261220_000000_artifact_part_encoding;
pub mod m20261220_000000_compute_binding_stamp;
pub mod m20261220_010000_read_audit_archived_invocation;
pub mod m20261220_020000_compute_mysql_payload_columns;
pub mod m20261220_030000_pending_revocation;
pub mod m20261223_000000_retention_indexes;
pub mod m20261224_000000_retention_and_renewal_indexes;
pub mod m20261224_010000_storage_hygiene_and_autovacuum;
pub mod m20261225_000000_kv_write_epoch_seq_index;
pub mod m20261226_000000_replication_peer;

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
            Box::new(m20261114_000000_kv_value_size::Migration),
            Box::new(m20261117_000000_hook_subscription_headers::Migration),
            Box::new(m20261117_000000_renewal_switch::Migration),
            Box::new(m20261112_000000_space_purge::Migration),
            Box::new(m20261112_010000_space_purge_fences::Migration),
            Box::new(m20261112_020000_space_purge_shared_residue::Migration),
            Box::new(m20261112_030000_resource_purge::Migration),
            Box::new(m20261113_000000_purge_ledger_repair::Migration),
            Box::new(m20261113_010000_resource_review_consumption::Migration),
            Box::new(m20261113_020000_resource_retirement_snapshot::Migration),
            Box::new(m20261109_000000_hook_delivery_lease::Migration),
            Box::new(m20261120_000000_root_wrap::Migration),
            Box::new(m20261121_000000_session_retire::Migration),
            Box::new(m20261122_000000_sql_store_owner::Migration),
            Box::new(m20261123_000000_delegation_mode::Migration),
            Box::new(m20261124_000000_sql_wal_mark::Migration),
            Box::new(m20261125_000000_revocation_tombstone::Migration),
            Box::new(m20261125_000000_sql_store_mode::Migration),
            Box::new(m20261125_010000_delegation_cid_alias_rule::Migration),
            // Reversible, so it is listed ahead of the two migrations that are
            // forward-only on PostgreSQL, which stay last.
            Box::new(m20261204_000000_encryption_network_kem::Migration),
            Box::new(m20261205_000000_replay_vacuum_truncate::Migration),
            Box::new(m20261206_000000_kv_erasure_counts::Migration),
            // Reversible: listed ahead of the forward-only migrations below.
            Box::new(m20261118_000000_at_rest_keys::Migration),
            Box::new(m20261118_010000_artifact_payload_encoding::Migration),
            // Reversible. Listed, with `m20261218_000000_peer_pending_auth`,
            // ahead of `m20261210_000000_sql_store_freeze` and the migrations
            // after it, whose positions at the end of the list the
            // release-line upgrade tests rely on.
            Box::new(m20261210_010000_host_log_and_hlc::Migration),
            Box::new(m20261218_000000_peer_pending_auth::Migration),
            // Reversible: listed with the two above for the same reason.
            Box::new(m20261220_030000_pending_revocation::Migration),
            Box::new(m20261223_000000_retention_indexes::Migration),
            Box::new(m20261224_000000_retention_and_renewal_indexes::Migration),
            Box::new(m20261224_010000_storage_hygiene_and_autovacuum::Migration),
            Box::new(m20261225_000000_kv_write_epoch_seq_index::Migration),
            Box::new(m20261226_000000_replication_peer::Migration),
            Box::new(m20261210_000000_sql_store_freeze::Migration),
            Box::new(m20261211_000000_invocation_issued_at_index::Migration),
            Box::new(m20261211_010000_consolidate_epoch_order_and_ability_pks::Migration),
            Box::new(m20261218_000000_sql_store_copy_back_revision::Migration),
            Box::new(m20261214_000000_read_audit_partitioned_archive::Migration),
            Box::new(m20261217_000001_compute_phase2a::Migration),
            Box::new(m20261217_000002_signing_keys::Migration),
            Box::new(m20261220_000000_compute_binding_stamp::Migration),
            Box::new(m20261218_010000_sql_store_object_encoding::Migration),
            Box::new(m20261220_010000_read_audit_archived_invocation::Migration),
            Box::new(m20261220_020000_compute_mysql_payload_columns::Migration),
            Box::new(m20261113_020000_artifact_chunk_wal::Migration),
            Box::new(m20261113_030000_artifact_part_lifecycle::Migration),
            Box::new(m20261220_000000_artifact_part_encoding::Migration),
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
}
