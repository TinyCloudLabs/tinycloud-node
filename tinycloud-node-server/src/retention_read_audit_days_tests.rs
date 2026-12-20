//! `retention.read_audit_days` together with
//! `retention.read_audit_archive.archive_legacy_invocations`: the sweep
//! archives first and the read-audit prune then deletes only archived rows.

use super::*;
use crate::storage::read_audit_archive::{FsReadAuditArchiveStore, ReadAuditArchiveStoreConfig};
use tinycloud_core::{
    at_rest::FixedKeyProvider,
    hash::{hash, Hash},
    migrations::Migrator,
    models::{actor, invocation, read_audit_archive_manifest},
    sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ColumnTrait, Database, DatabaseConnection, EntityTrait,
        QueryFilter,
    },
    sea_orm_migration::MigratorTrait,
};

/// retention_days 30 (archive), read_audit_days 20 (prune).
fn both_on(drop_after_verify: bool) -> config::RetentionConfig {
    let mut cfg = config::RetentionConfig {
        enabled: true,
        batch_rows: 100,
        max_batches_per_sweep: 5,
        read_audit_days: Some(20),
        ..Default::default()
    };
    cfg.read_audit_archive.enabled = true;
    cfg.read_audit_archive.retention_days = Some(30);
    cfg.read_audit_archive.archive_legacy_invocations = true;
    cfg.read_audit_archive.drop_after_verify = drop_after_verify;
    cfg
}

/// A database with one legacy read invocation 45 days old (past both
/// windows) and one 25 days old (past read_audit_days only).
async fn seeded() -> (DatabaseConnection, Hash, Hash) {
    let conn = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&conn, None).await.unwrap();
    let invoker = "did:key:read-audit-days-archive-test".to_string();
    actor::ActiveModel {
        id: Set(invoker.clone()),
    }
    .insert(&conn)
    .await
    .unwrap();
    let now = time::OffsetDateTime::now_utc();
    let mut ids = Vec::new();
    for (label, days) in [(&b"rad-45"[..], 45), (&b"rad-25"[..], 25)] {
        let id = hash(label);
        invocation::ActiveModel {
            id: Set(id),
            invoker: Set(invoker.clone()),
            issued_at: Set(now - time::Duration::days(days)),
            facts: Set(None),
            serialization: Set(label.to_vec()),
            serialization_format: Set(0),
        }
        .insert(&conn)
        .await
        .unwrap();
        ids.push(id);
    }
    (conn, ids[0], ids[1])
}

async fn exists(conn: &DatabaseConnection, id: Hash) -> bool {
    invocation::Entity::find_by_id(id)
        .one(conn)
        .await
        .unwrap()
        .is_some()
}

async fn legacy_manifests(conn: &DatabaseConnection) -> Vec<read_audit_archive_manifest::Model> {
    read_audit_archive_manifest::Entity::find()
        .filter(read_audit_archive_manifest::Column::SourceKind.eq("legacy_invocation_batch"))
        .all(conn)
        .await
        .unwrap()
}

#[test]
fn legacy_archiving_with_read_audit_days_validates_and_resolves() {
    let _env = crate::test_support::env_lock();
    let tmp = tempfile::tempdir().unwrap();
    let blocks = tmp.path().join("blocks");
    let data = crate::storage::purge_ledger::DataStoreLocation::Local(&blocks);
    let store = ReadAuditArchiveStoreConfig::Local {
        path: tmp.path().join("read-audit-archive"),
    };
    for drop_after_verify in [false, true] {
        for read_audit_days in [7, 30, 90] {
            let mut retention = both_on(drop_after_verify);
            retention.read_audit_days = Some(read_audit_days);
            retention.read_audit_archive.store = Some(store.clone());
            retention.validate_read_audit_archive(&data).unwrap();

            let mut cfg = config::Config::default();
            cfg.storage.datadir = tmp.path().join("data");
            cfg.storage.resolve();
            cfg.retention = retention;
            cfg.at_rest.mode = tinycloud_core::at_rest::AtRestMode::Encrypt;
            cfg.at_rest.escrow_none = true;
            cfg.validate_retention_read_audit_archive().unwrap();
            crate::resolve_runtime_config(&cfg).unwrap();
        }
    }
}

#[tokio::test]
async fn sweep_archives_legacy_rows_before_the_read_audit_days_prune() {
    let (conn, old, mid) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let store = FsReadAuditArchiveStore::new(dir.path().to_path_buf()).unwrap();
    let provider = FixedKeyProvider::new([0x52u8; 32]);

    // One sweep: the 45-day row is archived and then, in the same sweep,
    // deleted by the read_audit_days prune. The 25-day row is past
    // read_audit_days but not yet archivable (retention_days 30), so it stays.
    let cfg = both_on(false);
    assert!(
        run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&provider), None).await
    );
    assert!(!exists(&conn, old).await);
    assert!(exists(&conn, mid).await);
    let manifests = legacy_manifests(&conn).await;
    assert_eq!(manifests.len(), 1);
    assert_eq!(manifests[0].row_count, 1);
    assert_eq!(manifests[0].status, "verified");

    // Later sweeps keep the unarchived row and upload nothing new.
    assert!(
        run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&provider), None).await
    );
    assert!(exists(&conn, mid).await);
    assert_eq!(legacy_manifests(&conn).await.len(), 1);
}

#[tokio::test]
async fn read_audit_days_prune_keeps_unarchived_rows_when_the_archive_step_fails() {
    let (conn, old, mid) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let store = FsReadAuditArchiveStore::new(dir.path().to_path_buf()).unwrap();
    let cfg = both_on(false);

    // Locked keyring: the archive step fails, nothing is deleted.
    let locked = FixedKeyProvider::new([0x52u8; 32]).locked();
    assert!(
        !run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&locked), None).await
    );
    // No archive store or key provider: the archive step is skipped.
    assert!(!run_retention_sweep_with_archive(&conn, &cfg, None, None, None).await);
    assert!(exists(&conn, old).await);
    assert!(exists(&conn, mid).await);
    assert!(legacy_manifests(&conn).await.is_empty());

    // Once the archive step runs, the archived row goes.
    let provider = FixedKeyProvider::new([0x52u8; 32]);
    assert!(
        run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&provider), None).await
    );
    assert!(!exists(&conn, old).await);
    assert!(exists(&conn, mid).await);

    // Without legacy archiving the same prune deletes the unarchived row.
    let mut plain = cfg.clone();
    plain.read_audit_archive = Default::default();
    assert!(run_retention_sweep_with_archive(&conn, &plain, None, None, None).await);
    assert!(!exists(&conn, mid).await);
}

#[tokio::test]
async fn verified_drop_with_shorter_read_audit_days_deletes_only_archived_rows() {
    let (conn, old, mid) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let store = FsReadAuditArchiveStore::new(dir.path().to_path_buf()).unwrap();
    let provider = FixedKeyProvider::new([0x52u8; 32]);

    // drop_after_verify: the archiver deletes the 45-day row once verified;
    // read_audit_days (20) shorter than retention_days (30) deletes nothing
    // younger than retention_days.
    let cfg = both_on(true);
    assert!(
        run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&provider), None).await
    );
    assert!(!exists(&conn, old).await);
    assert!(exists(&conn, mid).await);
    let manifests = legacy_manifests(&conn).await;
    assert_eq!(manifests.len(), 1);
    assert_eq!(manifests[0].status, "dropped");
}
