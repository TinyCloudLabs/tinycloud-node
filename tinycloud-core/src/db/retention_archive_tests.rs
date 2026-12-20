use super::purge_readmission_tests::key;
use super::retention_archive::{
    archive_and_drop_expired_pg_partitions, archive_and_prune_legacy_read_invocations,
    archive_and_prune_read_audit_event_batches, archive_manifest_status_counts,
    compute_row_id_digest, open_and_verify_part_bundle, validate_archive_key,
    validate_archive_prefix, ArchiveKeyScope, ArchiveStoreError, ArchivedReadAuditRow,
    BatchArchiveOptions, PartitionArchiveOptions, ReadAuditArchiveManifest, ReadAuditArchiveStore,
    ReadAuditPartitionIndex, RetentionArchiveError, VerifiedObject,
};
use super::*;
use crate::at_rest::{space_tag, DataKeyError, DataKeyProvider, FixedKeyProvider};
use crate::encryption::{ColumnEncryption, RowBinding};
use crate::events::{Invocation, SerializedEvent};
use crate::models::{
    actor, current_kv, delegation, epoch, invocation, invocation_replay, kv_delete, kv_write,
    read_audit_archive_manifest, read_audit_archived_invocation, read_audit_event, space,
    space_purge_job, space_purge_shared_residue,
};
use crate::read_audit::ReadAuditPipeline;
use crate::read_audit_partition::{
    detach_partition_concurrently, ensure_weekly_partitions, is_valid_partition_name,
    iso_week_partition_for, iso_week_windows_around, list_attached_weekly_partitions,
    list_detached_weekly_partitions, list_expired_closed_partitions, parse_partition_name,
    ReadAuditStorageMode,
};
use crate::relationships::{event_order, invoked_abilities, parent_delegations};
use crate::space_purge_ledger::LedgerKeys;
use crate::types::{Ability, Metadata, Path, SpaceIdWrap};
use crate::util::InvocationInfo;
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, Database, DatabaseConnection,
    DbBackend, EntityTrait, PaginatorTrait, QueryFilter, Statement,
};
use sea_orm_migration::MigratorTrait;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};
use tinycloud_auth::authorization::{make_invocation_from_uris, InvocationOptions};
use tinycloud_auth::resource::{ResourceId, SpaceId};

async fn fresh_sqlite_db() -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    db
}

#[derive(Clone, Debug, Default)]
enum StoreFault {
    #[default]
    None,
    FailPut,
    FailVerifyChecksum,
    FailVerifySize,
    CorruptManifestGet,
}

type ArchiveObjectMap = HashMap<String, (Vec<u8>, String)>;
type PostPutHook = Arc<dyn Fn(&str) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

#[derive(Clone, Default)]
struct MemoryArchiveStore {
    objects: Arc<Mutex<ArchiveObjectMap>>,
    fault: Arc<Mutex<StoreFault>>,
    after_manifest_put: Arc<Mutex<Option<PostPutHook>>>,
    put_calls: Arc<Mutex<usize>>,
    tce_get_calls: Arc<Mutex<usize>>,
}

impl MemoryArchiveStore {
    fn set_fault(&self, fault: StoreFault) {
        *self.fault.lock().unwrap() = fault;
    }

    fn set_after_manifest_put(&self, hook: Option<PostPutHook>) {
        *self.after_manifest_put.lock().unwrap() = hook;
    }

    fn reset_counts(&self) {
        *self.put_calls.lock().unwrap() = 0;
        *self.tce_get_calls.lock().unwrap() = 0;
    }

    fn put_calls(&self) -> usize {
        *self.put_calls.lock().unwrap()
    }

    fn tce_get_calls(&self) -> usize {
        *self.tce_get_calls.lock().unwrap()
    }

    fn keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.objects.lock().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    }

    fn raw_bytes(&self, key: &str) -> Vec<u8> {
        self.objects.lock().unwrap().get(key).unwrap().0.clone()
    }

    async fn open_part(
        &self,
        manifest: &ReadAuditArchiveManifest,
        provider: &dyn DataKeyProvider,
        known_spaces: &[&str],
    ) -> Result<Vec<ArchivedReadAuditRow>, RetentionArchiveError> {
        let bytes = self.raw_bytes(&manifest.object_key);
        open_and_verify_part_bundle(&bytes, manifest, provider, known_spaces).await
    }
}

#[async_trait]
impl ReadAuditArchiveStore for MemoryArchiveStore {
    async fn put_object(
        &self,
        key: &str,
        body: &[u8],
        content_type: &str,
        _sha256_b64: &str,
        sha256_hex: &str,
    ) -> Result<(), ArchiveStoreError> {
        validate_archive_key(key)?;
        *self.put_calls.lock().unwrap() += 1;
        if matches!(*self.fault.lock().unwrap(), StoreFault::FailPut) {
            return Err(ArchiveStoreError::Backend("injected put failure".into()));
        }
        let actual_hex = hex::encode(Sha256::digest(body));
        if actual_hex != sha256_hex {
            return Err(ArchiveStoreError::IntegrityMismatch {
                key: key.to_owned(),
                expected: sha256_hex.to_owned(),
                actual: actual_hex,
            });
        }
        {
            let mut guard = self.objects.lock().unwrap();
            if let Some((existing, _)) = guard.get(key) {
                if existing != body {
                    return Err(ArchiveStoreError::Conflict(format!(
                        "divergent overwrite on {key}"
                    )));
                }
            } else {
                guard.insert(key.to_owned(), (body.to_vec(), content_type.to_owned()));
            }
        }
        if key.ends_with(".manifest.json") {
            let hook = self.after_manifest_put.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook(key).await;
            }
        }
        Ok(())
    }

    async fn put_file(
        &self,
        key: &str,
        path: &std::path::Path,
        content_type: &str,
        sha256_b64: &str,
        sha256_hex: &str,
        expected_bytes: u64,
    ) -> Result<(), ArchiveStoreError> {
        let bytes = std::fs::read(path)
            .map_err(|e| ArchiveStoreError::Backend(format!("read temp archive {e}")))?;
        if bytes.len() as u64 != expected_bytes {
            return Err(ArchiveStoreError::IntegrityMismatch {
                key: key.to_owned(),
                expected: format!("{expected_bytes} bytes"),
                actual: format!("{} bytes", bytes.len()),
            });
        }
        self.put_object(key, &bytes, content_type, sha256_b64, sha256_hex)
            .await
    }

    async fn verify_object(
        &self,
        key: &str,
        expected_bytes: u64,
        expected_sha256_hex: &str,
    ) -> Result<VerifiedObject, ArchiveStoreError> {
        validate_archive_key(key)?;
        match &*self.fault.lock().unwrap() {
            StoreFault::FailVerifyChecksum => {
                return Err(ArchiveStoreError::IntegrityMismatch {
                    key: key.to_owned(),
                    expected: expected_sha256_hex.to_owned(),
                    actual: "00".repeat(32),
                });
            }
            StoreFault::FailVerifySize => {
                return Err(ArchiveStoreError::IntegrityMismatch {
                    key: key.to_owned(),
                    expected: format!("{expected_bytes} bytes"),
                    actual: "0 bytes".into(),
                });
            }
            _ => {}
        }
        let (size_bytes, actual_hex) = {
            let guard = self.objects.lock().unwrap();
            let Some((bytes, _)) = guard.get(key) else {
                return Err(ArchiveStoreError::NotFound(key.to_owned()));
            };
            (bytes.len() as u64, hex::encode(Sha256::digest(bytes)))
        };
        if size_bytes != expected_bytes || actual_hex != expected_sha256_hex {
            return Err(ArchiveStoreError::IntegrityMismatch {
                key: key.to_owned(),
                expected: format!("{expected_bytes}:{expected_sha256_hex}"),
                actual: format!("{size_bytes}:{actual_hex}"),
            });
        }
        Ok(VerifiedObject {
            size_bytes,
            sha256_hex: actual_hex,
        })
    }

    async fn get_object(&self, key: &str) -> Result<Vec<u8>, ArchiveStoreError> {
        validate_archive_key(key)?;
        if key.ends_with(".tce1") {
            *self.tce_get_calls.lock().unwrap() += 1;
        }
        if key.ends_with(".manifest.json")
            && matches!(*self.fault.lock().unwrap(), StoreFault::CorruptManifestGet)
        {
            return Ok(b"{corrupt-manifest".to_vec());
        }
        self.objects
            .lock()
            .unwrap()
            .get(key)
            .map(|(bytes, _)| bytes.clone())
            .ok_or_else(|| ArchiveStoreError::NotFound(key.to_owned()))
    }
}

fn sign_test_invocation(
    seed: u8,
    space: &SpaceId,
    key_name: &str,
    now: OffsetDateTime,
) -> (Invocation, String) {
    let (jwk, did, vm) = key(seed);
    let cap_uri = format!("{space}/kv/{key_name}")
        .parse::<ResourceId>()
        .unwrap()
        .as_uri();
    let parent_cid = crate::hash::hash(format!("parent-{seed}-{key_name}").as_bytes()).to_cid(0x55);
    let signed = make_invocation_from_uris(
        vec![(cap_uri, vec!["tinycloud.kv/get".parse().unwrap()])],
        &parent_cid,
        &jwk,
        &vm,
        (now + Duration::days(7)).unix_timestamp() as f64,
        InvocationOptions::default(),
    )
    .unwrap();
    let encoded = signed.encode().unwrap().into_bytes();
    let event: Invocation = SerializedEvent(InvocationInfo::try_from(signed).unwrap(), encoded);
    (event, did)
}

async fn insert_read_audit_row<C: ConnectionTrait>(
    conn: &C,
    label: &[u8],
    invoker: &str,
    issued_at: OffsetDateTime,
    space: &SpaceId,
    encryption: Option<&ColumnEncryption>,
) -> Hash {
    let id = crate::hash::hash(label);
    let (serialization, serialization_format) = match encryption {
        Some(enc) => (
            enc.encrypt(
                label,
                RowBinding::new("read_audit_event", "serialization", &[&Vec::<u8>::from(id)]),
            ),
            2,
        ),
        None => (label.to_vec(), 0),
    };
    read_audit_event::ActiveModel {
        issued_at: Set(issued_at),
        id: Set(id),
        invoker: Set(invoker.to_owned()),
        space: Set(Some(space.to_string())),
        abilities: Set(serde_json::json!([
            { "resource": format!("{space}/kv"), "ability": "tinycloud.kv/get" }
        ])),
        serialization: Set(serialization),
        serialization_format: Set(serialization_format),
    }
    .insert(conn)
    .await
    .unwrap();
    id
}

async fn insert_actor<C: ConnectionTrait>(db: &C, did: &str) {
    let _ = actor::Entity::insert(actor::ActiveModel {
        id: Set(did.to_string()),
    })
    .on_conflict(
        sea_orm::sea_query::OnConflict::column(actor::Column::Id)
            .do_nothing()
            .to_owned(),
    )
    .exec(db)
    .await;
}

async fn insert_legacy_invocation<C: ConnectionTrait>(
    db: &C,
    label: &[u8],
    invoker: &str,
    issued_at: OffsetDateTime,
    resource: &str,
) -> Hash {
    let id = crate::hash::hash(label);
    invocation::ActiveModel {
        id: Set(id),
        invoker: Set(invoker.to_string()),
        issued_at: Set(issued_at),
        facts: Set(None),
        serialization: Set(label.to_vec()),
        serialization_format: Set(0),
    }
    .insert(db)
    .await
    .unwrap();
    invoked_abilities::ActiveModel {
        invocation: Set(id),
        resource: Set(resource.parse().unwrap()),
        ability: Set(
            <Ability as TryFrom<String>>::try_from("tinycloud.kv/get".to_string()).unwrap(),
        ),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

#[test]
fn iso_week_partition_boundaries_and_name_validation() {
    let dec29 = OffsetDateTime::parse("2025-12-29T00:00:00Z", &Rfc3339).unwrap();
    let p_dec29 = iso_week_partition_for(dec29);
    assert_eq!(p_dec29.name, "read_audit_event_w2026w01");
    assert_eq!(p_dec29.iso_year, 2026);
    assert_eq!(p_dec29.iso_week, 1);

    let jan04 = OffsetDateTime::parse("2026-01-04T23:59:59Z", &Rfc3339).unwrap();
    assert_eq!(iso_week_partition_for(jan04), p_dec29);

    let jan05 = OffsetDateTime::parse("2026-01-05T00:00:00Z", &Rfc3339).unwrap();
    let p_jan05 = iso_week_partition_for(jan05);
    assert_eq!(p_jan05.name, "read_audit_event_w2026w02");
    assert_eq!(p_dec29.end, p_jan05.start);

    // Year with ISO week 53 and leap-day handling.
    let dec31_2020 = OffsetDateTime::parse("2020-12-31T12:00:00Z", &Rfc3339).unwrap();
    assert_eq!(
        iso_week_partition_for(dec31_2020).name,
        "read_audit_event_w2020w53"
    );
    let feb29_2024 = OffsetDateTime::parse("2024-02-29T18:30:00Z", &Rfc3339).unwrap();
    assert_eq!(
        iso_week_partition_for(feb29_2024).name,
        "read_audit_event_w2024w09"
    );

    let windows = iso_week_windows_around(feb29_2024, 3, 4);
    assert_eq!(windows.len(), 8);
    for pair in windows.windows(2) {
        assert_eq!(pair[0].end, pair[1].start);
        assert_eq!(parse_partition_name(&pair[0].name).as_ref(), Some(&pair[0]));
    }

    assert!(is_valid_partition_name("read_audit_event_w2020w53"));
    assert!(is_valid_partition_name("read_audit_event_w2026w53"));
    for invalid in [
        "read_audit_event_w2027w53",
        "read_audit_event_w2026w00",
        "read_audit_event_w2026w1",
        "read_audit_event_w2026w01; DROP TABLE x",
        "../read_audit_event_w2026w01",
    ] {
        assert!(!is_valid_partition_name(invalid), "{invalid}");
    }

    assert_eq!(
        validate_archive_prefix("read-audit/v1").unwrap(),
        "read-audit/v1/"
    );
    assert!(validate_archive_prefix("/abs/path").is_err());
    assert!(validate_archive_prefix("read-audit/../secret").is_err());
    assert!(validate_archive_prefix("").is_err());
}

async fn assert_partitioned_pipeline_records_owner_and_delegated_reads<C>(conn: C)
where
    C: ConnectionTrait + Into<crate::db_pool::RecoveringConnection> + Clone,
{
    let recovered: crate::db_pool::RecoveringConnection = conn.clone().into();
    let writer_lock = (recovered.get_database_backend() == DbBackend::Sqlite)
        .then(|| Arc::new(tokio::sync::Mutex::new(())));
    let pipeline = ReadAuditPipeline::start_with_mode(
        recovered,
        writer_lock,
        1,
        ReadAuditStorageMode::Partitioned,
    );
    let enc = ColumnEncryption::new([0x33; 32]);
    let now = OffsetDateTime::now_utc();
    let (_, owner_did, _) = key(0x11);
    let space: SpaceId = format!(
        "tinycloud:{}:optb-pipe",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();

    let (owner_read, _) = sign_test_invocation(0x11, &space, "owner-secret", now);
    let (delegated_read, _) = sign_test_invocation(0x12, &space, "delegated-secret", now);

    // Owner self-read AND delegated read are both recorded (Option B keeps ALL reads).
    assert!(pipeline
        .record_with_replay(&owner_read, Some(&enc), None)
        .await
        .unwrap());
    let replay = invocation_replay::Model {
        content_hash: delegated_read.content_hash(),
        expires_at: now + Duration::hours(1),
    };
    assert!(pipeline
        .record_with_replay(&delegated_read, Some(&enc), Some(replay.clone()))
        .await
        .unwrap());
    assert!(
        !pipeline
            .record_with_replay(&delegated_read, Some(&enc), Some(replay))
            .await
            .unwrap(),
        "second submission with spent replay must be rejected"
    );

    assert_eq!(
        invocation::Entity::find().count(&conn).await.unwrap(),
        0,
        "partitioned mode must not insert read audits into legacy invocation table"
    );
    let rows = read_audit_event::Entity::find().all(&conn).await.unwrap();
    assert_eq!(
        rows.len(),
        2,
        "both owner self-read and delegated read kept"
    );
    for row in &rows {
        assert_eq!(row.serialization_format, 2);
        let pk_bytes = Vec::<u8>::from(row.id);
        let pk = [pk_bytes.as_slice()];
        let binding = RowBinding::new("read_audit_event", "serialization", &pk);
        let plaintext = enc
            .decrypt_recorded(&row.serialization, binding, row.serialization_format)
            .unwrap();
        assert!(!plaintext.is_empty());
    }
}

#[tokio::test]
async fn partitioned_pipeline_records_owner_and_delegated_reads_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_partitioned_pipeline_records_owner_and_delegated_reads(sqlite).await;

    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("partitioned_pipeline_self_heal_pg").await
    {
        // Deliberately do NOT pre-create partitions so SQLSTATE 23514 on-demand self-heal runs.
        assert_eq!(
            list_attached_weekly_partitions(&pg.conn)
                .await
                .unwrap()
                .len(),
            0
        );
        assert_partitioned_pipeline_records_owner_and_delegated_reads(pg.conn.clone()).await;
        assert_eq!(
            list_attached_weekly_partitions(&pg.conn)
                .await
                .unwrap()
                .len(),
            1,
            "on-demand self-heal must create the current weekly partition"
        );
    }
}

#[tokio::test]
async fn postgres_archive_and_drop_respects_30d_boundary_and_stage2_to_stage3_idempotency() {
    let Some(pg) =
        crate::test_support::PostgresTestSchema::new("pg_optb_30d_boundary_and_idempotency").await
    else {
        return;
    };
    let conn = &pg.conn;
    let now = OffsetDateTime::parse("2026-12-16T12:00:00Z", &Rfc3339).unwrap();
    let cutoff = now - Duration::days(30); // 2026-11-16T12:00:00Z (Monday morning)

    // Ensure 8 past weeks + current week so we have:
    // - expired closed week (2026w45: Nov 2 .. Nov 9)
    // - boundary straddling week (2026w47: Nov 16 00:00Z .. Nov 23 00:00Z, window_end > cutoff)
    // - active week (2026w51: Dec 14 .. Dec 21)
    ensure_weekly_partitions(conn, now, 8, 1).await.unwrap();

    let (_, owner_did, _) = key(0x21);
    let (_, delegate_did, _) = key(0x22);
    let space: SpaceId = format!(
        "tinycloud:{}:optb-30d",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let enc = ColumnEncryption::new([0x77; 32]);

    let old_ts = OffsetDateTime::parse("2026-11-04T10:00:00Z", &Rfc3339).unwrap();
    let old_owner_id = insert_read_audit_row(
        conn,
        b"old-owner-self-read",
        &owner_did,
        old_ts,
        &space,
        Some(&enc),
    )
    .await;
    let old_del_id = insert_read_audit_row(
        conn,
        b"old-delegated-read",
        &delegate_did,
        old_ts + Duration::hours(2),
        &space,
        None,
    )
    .await;

    // Row in the straddling week (older than 30d by 12h, but partition ends Nov 23 > cutoff).
    let straddle_ts = OffsetDateTime::parse("2026-11-16T01:00:00Z", &Rfc3339).unwrap();
    insert_read_audit_row(
        conn,
        b"straddle-week-read",
        &owner_did,
        straddle_ts,
        &space,
        Some(&enc),
    )
    .await;

    // Recent active read.
    insert_read_audit_row(conn, b"recent-read", &delegate_did, now, &space, Some(&enc)).await;

    let expired = list_expired_closed_partitions(conn, cutoff).await.unwrap();
    assert!(
        expired.iter().all(|p| p.window.end <= cutoff),
        "straddling week must not be eligible"
    );
    assert!(
        !expired
            .iter()
            .any(|p| p.window.name == "read_audit_event_w2026w47"),
        "w2026w47 overlaps cutoff and must remain hot"
    );

    let store = MemoryArchiveStore::default();
    let provider = FixedKeyProvider::new([0x21u8; 32]);
    let space_str = space.to_string();
    let stage2_opts = PartitionArchiveOptions {
        older_than: cutoff,
        prefix: "read-audit/v1".into(),
        max_partitions_per_sweep: 20,
        drop_after_verify: false,
        page_rows: 100,
        ..Default::default()
    };

    // Stage 2 run 1 & run 2 (verify-only, idempotent via HeadObject without re-uploading parts).
    let r1 = archive_and_drop_expired_pg_partitions(conn, &store, &provider, None, &stage2_opts)
        .await
        .unwrap();
    assert_eq!(r1.partitions_dropped, 0);
    assert_eq!(r1.rows_archived, 2);
    store.reset_counts();
    let r2 = archive_and_drop_expired_pg_partitions(conn, &store, &provider, None, &stage2_opts)
        .await
        .unwrap();
    assert_eq!(r2.partitions_dropped, 0);
    assert_eq!(r2.partitions_archived, r1.partitions_archived);
    assert_eq!(
        store.put_calls(),
        0,
        "repeated Stage 2 run must verify existing S3 objects without re-uploading"
    );
    assert_eq!(
        store.tce_get_calls(),
        0,
        "repeated Stage 2 run must verify TCE1 objects via HeadObject without downloading blobs"
    );
    assert_eq!(
        archive_manifest_status_counts(conn)
            .await
            .unwrap()
            .get("verified"),
        Some(&(r1.partitions_archived as i64))
    );

    // Stage 3 transition: drop_after_verify = true on the exact same partitions.
    let stage3_opts = PartitionArchiveOptions {
        drop_after_verify: true,
        ..stage2_opts.clone()
    };
    let r3 = archive_and_drop_expired_pg_partitions(conn, &store, &provider, None, &stage3_opts)
        .await
        .unwrap();
    assert_eq!(r3.partitions_dropped, r1.partitions_archived);

    let counts = archive_manifest_status_counts(conn).await.unwrap();
    assert_eq!(
        counts.get("dropped"),
        Some(&(r1.partitions_archived as i64))
    );
    assert_eq!(counts.get("verified"), None);

    // Verify w2026w45 archive bundle contents, TCE1 decryption, and inner encryption preservation.
    let manifest_key = store
        .keys()
        .into_iter()
        .find(|k| k.contains("read_audit_event_w2026w45") && k.ends_with(".manifest.json"))
        .expect("w2026w45 manifest uploaded");
    let manifest_raw = String::from_utf8(store.raw_bytes(&manifest_key)).unwrap();
    assert!(
        !manifest_raw.contains(&space_str),
        "manifest must never expose plaintext space IDs"
    );
    assert!(
        !manifest_key.contains(&space_str),
        "S3 key must never expose plaintext space IDs"
    );
    let manifest: ReadAuditArchiveManifest = serde_json::from_str(&manifest_raw).unwrap();
    assert_eq!(manifest.row_count, 2);
    assert_eq!(manifest.scope_kind, ArchiveKeyScope::SingleSpace);
    assert!(manifest.object_key.ends_with(".jsonl.gz.tce1"));
    assert_ne!(
        store.raw_bytes(&manifest.object_key).get(..4),
        Some(b"\x1f\x8b\x08\x00".as_slice()),
        "uploaded object must be TCE1-encrypted, not raw gzip"
    );

    let decoded = store
        .open_part(&manifest, &provider, &[space_str.as_str()])
        .await
        .unwrap();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].id_hex, hex::encode(old_owner_id.as_ref()));
    assert_eq!(decoded[0].serialization_format, 2);
    let encrypted_bytes = STANDARD.decode(&decoded[0].serialization_b64).unwrap();
    let old_owner_pk_bytes = Vec::<u8>::from(old_owner_id);
    let old_owner_pk = [old_owner_pk_bytes.as_slice()];
    assert_eq!(
        enc.decrypt_recorded(
            &encrypted_bytes,
            RowBinding::new(
                &decoded[0].row_binding_table,
                "serialization",
                &old_owner_pk,
            ),
            decoded[0].serialization_format,
        )
        .unwrap(),
        b"old-owner-self-read"
    );
    assert_eq!(decoded[1].id_hex, hex::encode(old_del_id.as_ref()));
    assert_eq!(decoded[1].serialization_format, 0);

    // Expired w2026w45 is gone from Postgres; straddle w2026w47 and active w2026w51 remain!
    let attached_names: Vec<String> = list_attached_weekly_partitions(conn)
        .await
        .unwrap()
        .into_iter()
        .map(|p| p.window.name)
        .collect();
    assert!(!attached_names.contains(&"read_audit_event_w2026w45".to_string()));
    assert!(attached_names.contains(&"read_audit_event_w2026w47".to_string()));
    assert!(attached_names.contains(&"read_audit_event_w2026w51".to_string()));
    assert_eq!(
        read_audit_event::Entity::find().count(conn).await.unwrap(),
        2
    );
}

#[tokio::test]
async fn sqlite_archive_and_prune_read_audit_event_batches_respects_30d_boundary_and_faults() {
    let conn = fresh_sqlite_db().await;
    let now = OffsetDateTime::now_utc();
    let cutoff = now - Duration::days(30);
    let (_, owner_did, _) = key(0x31);
    let space: SpaceId = format!(
        "tinycloud:{}:sqlite-optb",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();

    for i in 0..3 {
        insert_read_audit_row(
            &conn,
            format!("sqlite-old-{i}").as_bytes(),
            &owner_did,
            now - Duration::days(45 - i),
            &space,
            None,
        )
        .await;
    }
    insert_read_audit_row(
        &conn,
        b"sqlite-hot-15d",
        &owner_did,
        now - Duration::days(15),
        &space,
        None,
    )
    .await;

    let store = MemoryArchiveStore::default();
    let provider = FixedKeyProvider::new([0x31u8; 32]);
    let base_opts = BatchArchiveOptions {
        older_than: cutoff,
        prefix: "read-audit/v1/".into(),
        batch_rows: 2,
        max_batches_per_sweep: 2,
        drop_after_verify: true,
        ..Default::default()
    };

    // Fail-closed checks: put error, verify error, manifest readback corruption.
    for fault in [
        StoreFault::FailPut,
        StoreFault::FailVerifyChecksum,
        StoreFault::FailVerifySize,
        StoreFault::CorruptManifestGet,
    ] {
        store.set_fault(fault);
        let err =
            archive_and_prune_read_audit_event_batches(&conn, &store, &provider, None, &base_opts)
                .await
                .unwrap_err();
        assert!(
            matches!(
                err,
                RetentionArchiveError::Store(_)
                    | RetentionArchiveError::Serialize(_)
                    | RetentionArchiveError::Integrity(_)
            ),
            "{err:?}"
        );
        assert_eq!(
            read_audit_event::Entity::find().count(&conn).await.unwrap(),
            4
        );
    }
    store.set_fault(StoreFault::None);

    // Stage 2 (verify-only) paginates across 2 batches (2 + 1 = 3 rows) without deleting.
    let dry_report = archive_and_prune_read_audit_event_batches(
        &conn,
        &store,
        &provider,
        None,
        &BatchArchiveOptions {
            drop_after_verify: false,
            ..base_opts.clone()
        },
    )
    .await
    .unwrap();
    assert_eq!(dry_report.batches_archived, 2);
    assert_eq!(dry_report.rows_archived, 3);
    assert_eq!(dry_report.rows_deleted, 0);
    assert_eq!(
        read_audit_event::Entity::find().count(&conn).await.unwrap(),
        4
    );

    // Stage 3 deletes ONLY the 3 old verified rows, leaving the 15d row intact.
    let drop_report =
        archive_and_prune_read_audit_event_batches(&conn, &store, &provider, None, &base_opts)
            .await
            .unwrap();
    assert_eq!(drop_report.rows_deleted, 3);
    assert_eq!(
        read_audit_event::Entity::find().count(&conn).await.unwrap(),
        1
    );
    assert_eq!(
        archive_manifest_status_counts(&conn)
            .await
            .unwrap()
            .get("dropped"),
        Some(&2)
    );
}

#[tokio::test]
async fn postgres_fail_closed_when_store_upload_verify_or_manifest_readback_fails() {
    let Some(pg) = crate::test_support::PostgresTestSchema::new("pg_optb_fail_closed_faults").await
    else {
        return;
    };
    let conn = &pg.conn;
    let now = OffsetDateTime::parse("2026-12-16T12:00:00Z", &Rfc3339).unwrap();
    let cutoff = now - Duration::days(30);
    let old_ts = OffsetDateTime::parse("2026-11-04T10:00:00Z", &Rfc3339).unwrap();
    let old_week = iso_week_partition_for(old_ts);
    crate::read_audit_partition::ensure_partition(conn, &old_week)
        .await
        .unwrap();

    let (_, owner_did, _) = key(0x41);
    let space: SpaceId = format!(
        "tinycloud:{}:pg-fault",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    insert_read_audit_row(conn, b"pg-fault-row", &owner_did, old_ts, &space, None).await;

    let store = MemoryArchiveStore::default();
    let provider = FixedKeyProvider::new([0x41u8; 32]);
    let opts = PartitionArchiveOptions {
        older_than: cutoff,
        prefix: "read-audit/v1/".into(),
        max_partitions_per_sweep: 2,
        drop_after_verify: true,
        page_rows: 100,
        ..Default::default()
    };

    for fault in [
        StoreFault::FailPut,
        StoreFault::FailVerifyChecksum,
        StoreFault::FailVerifySize,
        StoreFault::CorruptManifestGet,
    ] {
        store.set_fault(fault);
        assert!(
            archive_and_drop_expired_pg_partitions(conn, &store, &provider, None, &opts)
                .await
                .is_err()
        );
        assert_eq!(
            list_attached_weekly_partitions(conn).await.unwrap().len(),
            1
        );
        assert_eq!(
            list_detached_weekly_partitions(conn).await.unwrap().len(),
            0
        );
        assert_eq!(
            read_audit_event::Entity::find().count(conn).await.unwrap(),
            1
        );
    }
}

#[tokio::test]
async fn postgres_rearchives_when_late_row_lands_before_detach_and_recovers_pre_detached() {
    let Some(pg) =
        crate::test_support::PostgresTestSchema::new("pg_optb_late_row_and_crash_recovery").await
    else {
        return;
    };
    let conn = &pg.conn;
    let now = OffsetDateTime::parse("2026-12-16T12:00:00Z", &Rfc3339).unwrap();
    let cutoff = now - Duration::days(30);

    let week1_ts = OffsetDateTime::parse("2026-11-04T10:00:00Z", &Rfc3339).unwrap();
    let week2_ts = OffsetDateTime::parse("2026-11-11T10:00:00Z", &Rfc3339).unwrap();
    let week1 = iso_week_partition_for(week1_ts);
    let week2 = iso_week_partition_for(week2_ts);
    crate::read_audit_partition::ensure_partition(conn, &week1)
        .await
        .unwrap();
    crate::read_audit_partition::ensure_partition(conn, &week2)
        .await
        .unwrap();

    let (_, owner_did, _) = key(0x51);
    let space: SpaceId = format!(
        "tinycloud:{}:pg-race",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    insert_read_audit_row(conn, b"week1-initial", &owner_did, week1_ts, &space, None).await;
    insert_read_audit_row(conn, b"week2-detached", &owner_did, week2_ts, &space, None).await;

    // Simulate crash recovery on week2: detached previously before drop.
    detach_partition_concurrently(conn, &week2.name, false)
        .await
        .unwrap();
    assert_eq!(
        list_detached_weekly_partitions(conn).await.unwrap().len(),
        1
    );

    // Simulate a late row arriving into week1 between initial export and DETACH CONCURRENTLY.
    let store = MemoryArchiveStore::default();
    let hook_conn = conn.clone();
    let hook_did = owner_did.clone();
    let hook_space = space.clone();
    let hook_fired = Arc::new(AtomicBool::new(false));
    store.set_after_manifest_put(Some(Arc::new(move |manifest_key: &str| {
        let hook_conn = hook_conn.clone();
        let hook_did = hook_did.clone();
        let hook_space = hook_space.clone();
        let hook_fired = hook_fired.clone();
        let is_week1 = manifest_key.contains("w2026w45");
        Box::pin(async move {
            if is_week1 && !hook_fired.swap(true, Ordering::SeqCst) {
                insert_read_audit_row(
                    &hook_conn,
                    b"week1-late-race-row",
                    &hook_did,
                    week1_ts + Duration::minutes(1),
                    &hook_space,
                    None,
                )
                .await;
            }
        })
    })));

    let provider = FixedKeyProvider::new([0x51u8; 32]);
    let report = archive_and_drop_expired_pg_partitions(
        conn,
        &store,
        &provider,
        None,
        &PartitionArchiveOptions {
            older_than: cutoff,
            prefix: "read-audit/v1/".into(),
            max_partitions_per_sweep: 5,
            drop_after_verify: true,
            page_rows: 100,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(report.partitions_dropped, 2);
    assert_eq!(
        list_attached_weekly_partitions(conn).await.unwrap().len(),
        0
    );
    assert_eq!(
        list_detached_weekly_partitions(conn).await.unwrap().len(),
        0
    );

    // week1 must have TWO bundles: initial (1 row) and post-detach re-archive (2 rows, marked dropped).
    let w45_manifests: Vec<ReadAuditArchiveManifest> = store
        .keys()
        .into_iter()
        .filter(|k| k.contains("w2026w45") && k.ends_with(".manifest.json"))
        .map(|k| serde_json::from_slice(&store.raw_bytes(&k)).unwrap())
        .collect();
    assert_eq!(w45_manifests.len(), 2);
    let refreshed = w45_manifests
        .iter()
        .find(|m| m.row_count == 2)
        .expect("re-archived 2-row bundle must exist after late row");
    let verified_rows = store
        .open_part(refreshed, &provider, &[&space.to_string()])
        .await
        .unwrap();
    assert_eq!(verified_rows.len(), 2);
    assert_eq!(
        read_audit_archive_manifest::Entity::find_by_id(refreshed.archive_id.clone())
            .one(conn)
            .await
            .unwrap()
            .unwrap()
            .status,
        "dropped"
    );
    let _ = compute_row_id_digest(std::iter::empty());
}

async fn assert_legacy_invocation_archive_and_prune<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
) {
    let now = OffsetDateTime::now_utc();
    let old = now - Duration::days(45);
    let cutoff = now - Duration::days(30);
    let recent = now - Duration::days(10);

    let (_, invoker, _) = key(0x61);
    let space_str = format!("tinycloud:{}:legacy", invoker.strip_prefix("did:").unwrap());
    let space_id: SpaceId = space_str.parse().unwrap();
    let res = format!("{space_str}/kv");
    insert_actor(conn, &invoker).await;
    space::ActiveModel {
        id: Set(SpaceIdWrap(space_id.clone())),
    }
    .insert(conn)
    .await
    .unwrap();

    // 1. Old unreferenced read (plus legacy parent_delegation edge) -> MUST be archived & pruned.
    let del_id = crate::hash::hash(b"legacy-parent-del");
    delegation::ActiveModel {
        id: Set(del_id),
        delegator: Set(invoker.clone()),
        delegatee: Set(invoker.clone()),
        expiry: Set(None),
        issued_at: Set(None),
        not_before: Set(None),
        facts: Set(None),
        serialization: Set(b"del".to_vec()),
        serialization_format: Set(0),
        first_seen_at: Default::default(),
    }
    .insert(conn)
    .await
    .unwrap();
    let old_read = insert_legacy_invocation(conn, b"legacy-old-read", &invoker, old, &res).await;
    parent_delegations::ActiveModel {
        parent: Set(del_id),
        child: Set(old_read),
    }
    .insert(conn)
    .await
    .unwrap();

    // 2. Recent read -> MUST be preserved.
    let recent_read =
        insert_legacy_invocation(conn, b"legacy-recent-read", &invoker, recent, &res).await;

    // 3. Referenced old invocations across all exclusion tables -> ALL preserved.
    let ep_id = crate::hash::hash(b"legacy-epoch");
    epoch::ActiveModel {
        id: Set(ep_id),
        space: Set(SpaceIdWrap(space_id.clone())),
        seq: Set(1),
    }
    .insert(conn)
    .await
    .unwrap();

    let kv_write_inv = insert_legacy_invocation(conn, b"legacy-kvw", &invoker, old, &res).await;
    let deleted_target_inv =
        insert_legacy_invocation(conn, b"legacy-del-target", &invoker, old, &res).await;
    let del_inv = insert_legacy_invocation(conn, b"legacy-del-inv", &invoker, old, &res).await;
    let cur_inv = insert_legacy_invocation(conn, b"legacy-cur-inv", &invoker, old, &res).await;
    let evt_inv = insert_legacy_invocation(conn, b"legacy-evt-inv", &invoker, old, &res).await;
    let res_inv = insert_legacy_invocation(conn, b"legacy-res-inv", &invoker, old, &res).await;
    let era_inv = insert_legacy_invocation(conn, b"legacy-era-inv", &invoker, old, &res).await;
    let rel_inv = insert_legacy_invocation(conn, b"legacy-rel-inv", &invoker, old, &res).await;

    for (idx, inv) in [kv_write_inv, deleted_target_inv, cur_inv]
        .into_iter()
        .enumerate()
    {
        event_order::ActiveModel {
            epoch: Set(ep_id),
            seq: Set(idx as i64 + 1),
            epoch_seq: Set(idx as i64 + 1),
            event: Set(inv),
            space: Set(SpaceIdWrap(space_id.clone())),
        }
        .insert(conn)
        .await
        .unwrap();
        kv_write::ActiveModel {
            space: Set(SpaceIdWrap(space_id.clone())),
            key: Set(Path::try_from(format!("k-{idx}")).unwrap()),
            invocation: Set(inv),
            seq: Set(idx as i64 + 1),
            epoch: Set(ep_id),
            epoch_seq: Set(idx as i64 + 1),
            value: Set(crate::hash::hash(b"val")),
            generation: Set(0),
            metadata: Set(Metadata(BTreeMap::new())),
            size: Set(Some(3)),
            stamp_l: Set(None),
            stamp_c: Set(None),
            stamp_h: Set(None),
            origin_host: Set(None),
        }
        .insert(conn)
        .await
        .unwrap();
    }
    kv_delete::ActiveModel {
        invocation_id: Set(del_inv),
        space: Set(SpaceIdWrap(space_id.clone())),
        key: Set(Path::try_from("k-1".to_string()).unwrap()),
        deleted_invocation_id: Set(deleted_target_inv),
    }
    .insert(conn)
    .await
    .unwrap();
    current_kv::ActiveModel {
        space: Set(SpaceIdWrap(space_id.clone())),
        key: Set(Path::try_from("k-2".to_string()).unwrap()),
        invocation: Set(cur_inv),
        seq: Set(3),
        epoch: Set(ep_id),
        epoch_seq: Set(3),
        value: Set(crate::hash::hash(b"val")),
        generation: Set(0),
        metadata: Set(Metadata(BTreeMap::new())),
        size: Set(Some(3)),
        deleted: Set(false),
        stamp_l: Set(None),
        stamp_c: Set(None),
        stamp_h: Set(None),
        origin_host: Set(None),
    }
    .insert(conn)
    .await
    .unwrap();
    event_order::ActiveModel {
        epoch: Set(ep_id),
        seq: Set(4),
        epoch_seq: Set(4),
        event: Set(evt_inv),
        space: Set(SpaceIdWrap(space_id.clone())),
    }
    .insert(conn)
    .await
    .unwrap();
    space_purge_shared_residue::ActiveModel {
        purge_id: Set("purge-1".into()),
        record_kind: Set("invocation".into()),
        record_id: Set(res_inv),
    }
    .insert(conn)
    .await
    .unwrap();
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "INSERT INTO kv_erasure (space, delete_invocation, key, key_hash, delete_seq, delete_epoch, delete_epoch_seq, tier, tier_source, tier_reason, deadline_at, due_at) \
         VALUES ($1, $2, 'k-era', $3, 10, $4, 1, 'unknown', 'none', 'no_entry', $5, $5)",
        [
            space_str.clone().into(),
            era_inv.into(),
            vec![0u8; 32].into(),
            ep_id.into(),
            now.into(),
        ],
    ))
    .await
    .unwrap();
    conn.execute(Statement::from_sql_and_values(
        conn.get_database_backend(),
        "INSERT INTO kv_erasure_release (space, invocation, key_hash, key, released_at) VALUES ($1, $2, $3, 'k-rel', $4)",
        [
            space_str.into(),
            rel_inv.into(),
            vec![1u8; 32].into(),
            old.into(),
        ],
    ))
    .await
    .unwrap();
    invocation_replay::ActiveModel {
        content_hash: Set(old_read),
        expires_at: Set(now + Duration::days(1)),
    }
    .insert(conn)
    .await
    .unwrap();

    let store = MemoryArchiveStore::default();
    let provider = FixedKeyProvider::new([0x61u8; 32]);
    let opts = BatchArchiveOptions {
        older_than: cutoff,
        prefix: "read-audit/v1/".into(),
        batch_rows: 100,
        max_batches_per_sweep: 5,
        drop_after_verify: true,
        ..Default::default()
    };

    // Fault injection fails closed.
    store.set_fault(StoreFault::FailVerifyChecksum);
    assert!(
        archive_and_prune_legacy_read_invocations(conn, &store, &provider, None, &opts)
            .await
            .is_err()
    );
    assert!(invocation::Entity::find_by_id(old_read)
        .one(conn)
        .await
        .unwrap()
        .is_some());

    store.set_fault(StoreFault::None);
    let report = archive_and_prune_legacy_read_invocations(conn, &store, &provider, None, &opts)
        .await
        .unwrap();
    assert_eq!(report.batches_archived, 1);
    assert_eq!(report.rows_archived, 1);
    assert_eq!(report.rows_deleted, 1);

    assert!(invocation::Entity::find_by_id(old_read)
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        parent_delegations::Entity::find()
            .filter(parent_delegations::Column::Child.eq(old_read))
            .count(conn)
            .await
            .unwrap(),
        0
    );
    assert!(invocation_replay::Entity::find_by_id(old_read)
        .one(conn)
        .await
        .unwrap()
        .is_some());
    for kept in [
        recent_read,
        kv_write_inv,
        deleted_target_inv,
        del_inv,
        cur_inv,
        evt_inv,
        res_inv,
        era_inv,
        rel_inv,
    ] {
        assert!(
            invocation::Entity::find_by_id(kept)
                .one(conn)
                .await
                .unwrap()
                .is_some(),
            "referenced/recent invocation {kept:?} must be kept"
        );
    }
}

#[tokio::test]
async fn legacy_invocation_archive_and_prune_preserves_referenced_rows_and_replays_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_legacy_invocation_archive_and_prune(&sqlite).await;

    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("legacy_invocation_archive_pg").await
    {
        assert_legacy_invocation_archive_and_prune(&pg.conn).await;
    }
}

async fn archived_markers<C: ConnectionTrait>(conn: &C) -> HashMap<Hash, Option<String>> {
    read_audit_archived_invocation::Entity::find()
        .all(conn)
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.invocation_id, row.archive_id))
        .collect()
}

async fn invocation_exists<C: ConnectionTrait>(conn: &C, id: Hash) -> bool {
    invocation::Entity::find_by_id(id)
        .one(conn)
        .await
        .unwrap()
        .is_some()
}

async fn insert_archived_marker<C: ConnectionTrait>(
    conn: &C,
    id: Hash,
    issued_at: OffsetDateTime,
    archive_id: Option<&str>,
) {
    read_audit_archived_invocation::ActiveModel {
        invocation_id: Set(id),
        issued_at: Set(issued_at),
        archive_id: Set(archive_id.map(str::to_owned)),
        recorded_at: Set(OffsetDateTime::now_utc()),
    }
    .insert(conn)
    .await
    .unwrap();
}

/// `retention.read_audit_days` together with legacy archiving: the archiver
/// (without `drop_after_verify`) lists what it archived, does not archive a
/// listed row again, and the archived-only prune deletes exactly the expired,
/// unreferenced, listed rows whose manifest is verified.
async fn assert_archived_only_read_invocation_prune<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
) {
    let now = OffsetDateTime::now_utc();
    // retention_days (archive) 50 > read_audit_days (prune) 40.
    let archive_cutoff = now - Duration::days(50);
    let prune_cutoff = now - Duration::days(40);

    let (_, invoker, _) = key(0x61);
    let space_str = format!(
        "tinycloud:{}:archived-only",
        invoker.strip_prefix("did:").unwrap()
    );
    let space_id: SpaceId = space_str.parse().unwrap();
    let res = format!("{space_str}/kv");
    insert_actor(conn, &invoker).await;
    space::ActiveModel {
        id: Set(SpaceIdWrap(space_id.clone())),
    }
    .insert(conn)
    .await
    .unwrap();

    // Past both cutoffs: archived by the first sweep, then pruned.
    let d60 = now - Duration::days(60);
    let archived = insert_legacy_invocation(conn, b"ao-archived", &invoker, d60, &res).await;
    // Past the prune cutoff only: never archived here, so never pruned.
    let d45 = now - Duration::days(45);
    let unarchived = insert_legacy_invocation(conn, b"ao-unarchived", &invoker, d45, &res).await;
    // Recent.
    let recent =
        insert_legacy_invocation(conn, b"ao-recent", &invoker, now - Duration::days(5), &res).await;
    // Old but referenced by a write: excluded from the archive and the prune.
    let ep_id = crate::hash::hash(b"ao-epoch");
    epoch::ActiveModel {
        id: Set(ep_id),
        space: Set(SpaceIdWrap(space_id.clone())),
        seq: Set(1),
    }
    .insert(conn)
    .await
    .unwrap();
    let written = insert_legacy_invocation(conn, b"ao-written", &invoker, d60, &res).await;
    event_order::ActiveModel {
        epoch: Set(ep_id),
        seq: Set(1),
        epoch_seq: Set(1),
        event: Set(written),
        space: Set(SpaceIdWrap(space_id.clone())),
    }
    .insert(conn)
    .await
    .unwrap();
    kv_write::ActiveModel {
        space: Set(SpaceIdWrap(space_id.clone())),
        key: Set(Path::try_from("ao-k".to_string()).unwrap()),
        invocation: Set(written),
        seq: Set(1),
        epoch: Set(ep_id),
        epoch_seq: Set(1),
        value: Set(crate::hash::hash(b"val")),
        generation: Set(0),
        metadata: Set(Metadata(BTreeMap::new())),
        size: Set(Some(3)),
        stamp_l: Set(None),
        stamp_c: Set(None),
        stamp_h: Set(None),
        origin_host: Set(None),
    }
    .insert(conn)
    .await
    .unwrap();
    // Listed with no archive id (a purged space, nothing to archive): pruned.
    let purged = insert_legacy_invocation(conn, b"ao-purged", &invoker, d60, &res).await;
    insert_archived_marker(conn, purged, d60, None).await;
    // Listed under a manifest that does not exist: kept by the prune until
    // the archiver archives it again under a verified manifest.
    let unverified = insert_legacy_invocation(conn, b"ao-unverified", &invoker, d60, &res).await;
    insert_archived_marker(conn, unverified, d60, Some("no-such-archive")).await;
    // Listing of an invocation deleted elsewhere: removed by the prune.
    let gone = crate::hash::hash(b"ao-gone");
    insert_archived_marker(conn, gone, d60, Some("no-such-archive")).await;

    // Legacy archiving on but nothing archived yet (e.g. the archive step
    // failed): nothing unarchived is deleted.
    assert_eq!(
        prune_expired_read_invocations_with(
            conn,
            prune_cutoff,
            100,
            5,
            ReadInvocationPruneScope::ArchivedOnly
        )
        .await
        .unwrap(),
        1,
        "only the purged-space row is deletable before the archiver ran"
    );
    assert!(!invocation_exists(conn, purged).await);
    for kept in [archived, unarchived, recent, written, unverified] {
        assert!(invocation_exists(conn, kept).await, "{kept:?} must be kept");
    }
    assert!(!archived_markers(conn).await.contains_key(&gone));

    let store = MemoryArchiveStore::default();
    let provider = FixedKeyProvider::new([0x61u8; 32]);
    let opts = BatchArchiveOptions {
        older_than: archive_cutoff,
        prefix: "read-audit/v1/".into(),
        batch_rows: 100,
        max_batches_per_sweep: 5,
        drop_after_verify: false,
        ..Default::default()
    };
    let report = archive_and_prune_legacy_read_invocations(conn, &store, &provider, None, &opts)
        .await
        .unwrap();
    assert_eq!(report.rows_archived, 2);
    assert_eq!(report.rows_deleted, 0);
    let markers = archived_markers(conn).await;
    for listed in [archived, unverified] {
        let archive_id = markers
            .get(&listed)
            .cloned()
            .flatten()
            .expect("archived row listed under its manifest");
        assert_eq!(
            read_audit_archive_manifest::Entity::find_by_id(archive_id)
                .one(conn)
                .await
                .unwrap()
                .unwrap()
                .status,
            "verified"
        );
    }
    for not_listed in [unarchived, recent, written] {
        assert!(!markers.contains_key(&not_listed));
    }

    // A listed row is not archived again.
    store.reset_counts();
    let again = archive_and_prune_legacy_read_invocations(conn, &store, &provider, None, &opts)
        .await
        .unwrap();
    assert_eq!(again.rows_archived, 0);
    assert_eq!(store.put_calls(), 0);

    let deleted = prune_expired_read_invocations_with(
        conn,
        prune_cutoff,
        100,
        5,
        ReadInvocationPruneScope::ArchivedOnly,
    )
    .await
    .unwrap();
    assert_eq!(deleted, 2);
    for gone in [archived, unverified] {
        assert!(!invocation_exists(conn, gone).await);
        assert_eq!(
            invoked_abilities::Entity::find()
                .filter(invoked_abilities::Column::Invocation.eq(gone))
                .count(conn)
                .await
                .unwrap(),
            0
        );
    }
    for kept in [unarchived, recent, written] {
        assert!(invocation_exists(conn, kept).await, "{kept:?} must be kept");
    }
    assert!(archived_markers(conn).await.is_empty());

    // Bounded: one-row batches still make progress past kept rows.
    let late = insert_legacy_invocation(conn, b"ao-late", &invoker, d60, &res).await;
    insert_archived_marker(conn, late, d60, None).await;
    assert_eq!(
        prune_expired_read_invocations_with(
            conn,
            prune_cutoff,
            1,
            5,
            ReadInvocationPruneScope::ArchivedOnly
        )
        .await
        .unwrap(),
        1
    );
    assert!(!invocation_exists(conn, late).await);

    // Without legacy archiving the prune deletes every unreferenced expired
    // row, and the listings of the rows it deletes.
    assert_eq!(
        prune_expired_read_invocations(conn, prune_cutoff, 100, 5)
            .await
            .unwrap(),
        1
    );
    assert!(!invocation_exists(conn, unarchived).await);
    assert!(invocation_exists(conn, written).await);
    assert!(invocation_exists(conn, recent).await);
    assert!(archived_markers(conn).await.is_empty());
}

#[tokio::test]
async fn archived_only_read_invocation_prune_deletes_only_archived_rows_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_archived_only_read_invocation_prune(&sqlite).await;

    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("archived_only_read_invocation_prune_pg").await
    {
        assert_archived_only_read_invocation_prune(&pg.conn).await;
    }
}

/// A listing whose manifest leaves `verified`/`dropped` is not left behind
/// both passes: the prune keeps the row, the next archive pass archives it
/// again under a new verified manifest and replaces the listing, and the
/// prune then deletes it.
async fn assert_listing_of_unverified_manifest_is_archived_again<
    C: ConnectionTrait + TransactionTrait,
>(
    conn: &C,
) {
    let now = OffsetDateTime::now_utc();
    let (_, invoker, _) = key(0x61);
    let space_str = format!(
        "tinycloud:{}:archived-again",
        invoker.strip_prefix("did:").unwrap()
    );
    let space_id: SpaceId = space_str.parse().unwrap();
    let res = format!("{space_str}/kv");
    insert_actor(conn, &invoker).await;
    space::ActiveModel {
        id: Set(SpaceIdWrap(space_id)),
    }
    .insert(conn)
    .await
    .unwrap();
    let old =
        insert_legacy_invocation(conn, b"again-old", &invoker, now - Duration::days(60), &res)
            .await;
    let prune_cutoff = now - Duration::days(40);
    let prune = || {
        prune_expired_read_invocations_with(
            conn,
            prune_cutoff,
            100,
            5,
            ReadInvocationPruneScope::ArchivedOnly,
        )
    };

    let store = MemoryArchiveStore::default();
    let provider = FixedKeyProvider::new([0x61u8; 32]);
    let opts = BatchArchiveOptions {
        older_than: now - Duration::days(50),
        prefix: "read-audit/v1/".into(),
        batch_rows: 100,
        max_batches_per_sweep: 5,
        drop_after_verify: false,
        ..Default::default()
    };
    let first = archive_and_prune_legacy_read_invocations(conn, &store, &provider, None, &opts)
        .await
        .unwrap();
    assert_eq!(first.rows_archived, 1);
    let first_id = archived_markers(conn).await[&old]
        .clone()
        .expect("listed under its manifest");

    // The manifest leaves `verified`.
    read_audit_archive_manifest::Entity::update_many()
        .col_expr(
            read_audit_archive_manifest::Column::Status,
            Expr::value("superseded"),
        )
        .filter(read_audit_archive_manifest::Column::ArchiveId.eq(first_id.clone()))
        .exec(conn)
        .await
        .unwrap();
    assert_eq!(prune().await.unwrap(), 0);
    assert!(invocation_exists(conn, old).await);

    let second = archive_and_prune_legacy_read_invocations(conn, &store, &provider, None, &opts)
        .await
        .unwrap();
    assert_eq!(second.rows_archived, 1, "the row is archived again");
    let second_id = archived_markers(conn).await[&old]
        .clone()
        .expect("listed under the new manifest");
    assert_ne!(second_id, first_id);
    assert_eq!(
        read_audit_archive_manifest::Entity::find_by_id(second_id)
            .one(conn)
            .await
            .unwrap()
            .unwrap()
            .status,
        "verified"
    );

    // Listed under a verified manifest again: not archived a third time.
    let third = archive_and_prune_legacy_read_invocations(conn, &store, &provider, None, &opts)
        .await
        .unwrap();
    assert_eq!(third.rows_archived, 0);

    assert_eq!(prune().await.unwrap(), 1);
    assert!(!invocation_exists(conn, old).await);
    assert!(archived_markers(conn).await.is_empty());
}

#[tokio::test]
async fn listing_of_unverified_manifest_is_archived_again_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_listing_of_unverified_manifest_is_archived_again(&sqlite).await;

    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("archived_again_listing_pg").await
    {
        assert_listing_of_unverified_manifest_is_archived_again(&pg.conn).await;
    }
}

/// With `drop_after_verify` the archiver deletes what it archived and the
/// listings an earlier non-dropping sweep wrote for those rows.
async fn assert_verified_drop_removes_archived_listing<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
) {
    let now = OffsetDateTime::now_utc();
    let (_, invoker, _) = key(0x61);
    let space_str = format!(
        "tinycloud:{}:archived-drop",
        invoker.strip_prefix("did:").unwrap()
    );
    let space_id: SpaceId = space_str.parse().unwrap();
    let res = format!("{space_str}/kv");
    insert_actor(conn, &invoker).await;
    space::ActiveModel {
        id: Set(SpaceIdWrap(space_id)),
    }
    .insert(conn)
    .await
    .unwrap();
    let old =
        insert_legacy_invocation(conn, b"drop-old", &invoker, now - Duration::days(45), &res).await;

    let store = MemoryArchiveStore::default();
    let provider = FixedKeyProvider::new([0x61u8; 32]);
    let mut opts = BatchArchiveOptions {
        older_than: now - Duration::days(30),
        prefix: "read-audit/v1/".into(),
        batch_rows: 100,
        max_batches_per_sweep: 5,
        drop_after_verify: false,
        ..Default::default()
    };
    archive_and_prune_legacy_read_invocations(conn, &store, &provider, None, &opts)
        .await
        .unwrap();
    assert!(archived_markers(conn).await.contains_key(&old));

    opts.drop_after_verify = true;
    let report = archive_and_prune_legacy_read_invocations(conn, &store, &provider, None, &opts)
        .await
        .unwrap();
    assert_eq!(report.rows_deleted, 1);
    assert!(!invocation_exists(conn, old).await);
    assert!(archived_markers(conn).await.is_empty());
    assert_eq!(
        archive_manifest_status_counts(conn)
            .await
            .unwrap()
            .get("dropped"),
        Some(&1)
    );
}

#[tokio::test]
async fn verified_drop_removes_archived_listing_sqlite_and_pg() {
    let sqlite = fresh_sqlite_db().await;
    assert_verified_drop_removes_archived_listing(&sqlite).await;

    if let Some(pg) =
        crate::test_support::PostgresTestSchema::new("verified_drop_archived_listing_pg").await
    {
        assert_verified_drop_removes_archived_listing(&pg.conn).await;
    }
}

#[tokio::test]
async fn postgres_space_purge_deletes_single_space_read_audit_event_and_preserves_multi_space() {
    let Some(pg) =
        crate::test_support::PostgresTestSchema::new("pg_optb_space_purge_read_audit_event").await
    else {
        return;
    };
    let conn = &pg.conn;
    let (_, owner_did, _) = key(0x71);
    let (_, single_did, _) = key(0x72);
    let (_, multi_did, _) = key(0x73);
    for did in [&owner_did, &single_did, &multi_did] {
        insert_actor(conn, did).await;
    }
    let space_a: SpaceId = format!(
        "tinycloud:{}:purge-a",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let space_b: SpaceId = format!(
        "tinycloud:{}:purge-b",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    for s in [&space_a, &space_b] {
        space::ActiveModel {
            id: Set(SpaceIdWrap(s.clone())),
        }
        .insert(conn)
        .await
        .unwrap();
    }

    let now = OffsetDateTime::now_utc();
    ensure_weekly_partitions(conn, now, 0, 1).await.unwrap();

    let single_id = insert_read_audit_row(
        conn,
        b"single-space-a-read",
        &single_did,
        now,
        &space_a,
        None,
    )
    .await;

    let multi_id = crate::hash::hash(b"multi-space-ab-read");
    read_audit_event::ActiveModel {
        issued_at: Set(now + Duration::seconds(1)),
        id: Set(multi_id),
        invoker: Set(multi_did.clone()),
        space: Set(None),
        abilities: Set(serde_json::json!([
            { "resource": format!("{space_a}/kv"), "ability": "tinycloud.kv/get" },
            { "resource": format!("{space_b}/kv"), "ability": "tinycloud.kv/get" }
        ])),
        serialization: Set(b"multi".to_vec()),
        serialization_format: Set(0),
    }
    .insert(conn)
    .await
    .unwrap();

    let keys = LedgerKeys::new(
        "test".into(),
        BTreeMap::from([("test".into(), vec![9u8; 32])]),
    )
    .unwrap();
    let purge_id = format!("{}", uuid::Uuid::from_bytes(rand::random()));
    let target = keys
        .target_hmac("test", "space", &space_a.to_string())
        .unwrap();
    space_purge_job::ActiveModel {
        purge_id: Set(purge_id.clone()),
        space: Set(Some(space_a.to_string())),
        tombstone_hmac: Set(target.clone()),
        hmac_key_id: Set("test".into()),
        owner_hmac: Set(keys.target_hmac("test", "owner", &owner_did).unwrap()),
        accepted_at: Set(now),
        phase: Set("objects".into()),
        fence_generation: Set(1),
        updated_at: Set(now),
        next_attempt_at: Set(now),
        attempt_count: Set(0),
        last_error_code: Set(None),
        lease_token: Set(None),
        lease_until: Set(None),
    }
    .insert(conn)
    .await
    .unwrap();
    let lease = format!("{}", uuid::Uuid::from_bytes(rand::random()));
    let job = crate::space_purge_worker::claim_specific(conn, &lease, &purge_id)
        .await
        .unwrap()
        .unwrap();
    let record = keys
        .sign(
            "test",
            "space",
            &target,
            &purge_id,
            "complete",
            now.unix_timestamp(),
        )
        .unwrap();
    assert!(
        crate::space_purge_worker::complete_with_encryption(conn, &job, &keys, &record, None)
            .await
            .unwrap()
    );

    assert!(read_audit_event::Entity::find()
        .filter(read_audit_event::Column::Id.eq(single_id))
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert!(read_audit_event::Entity::find()
        .filter(read_audit_event::Column::Id.eq(multi_id))
        .one(conn)
        .await
        .unwrap()
        .is_some());
    assert!(actor::Entity::find_by_id(multi_did.clone())
        .one(conn)
        .await
        .unwrap()
        .is_some());

    // Now purge space_b (the last remaining live space referenced by multi_id):
    // multi_id must be deleted from read_audit_event and its unused actor must be removed too.
    let purge_id_b = format!("{}", uuid::Uuid::from_bytes(rand::random()));
    let target_b = keys
        .target_hmac("test", "space", &space_b.to_string())
        .unwrap();
    space_purge_job::ActiveModel {
        purge_id: Set(purge_id_b.clone()),
        space: Set(Some(space_b.to_string())),
        tombstone_hmac: Set(target_b.clone()),
        hmac_key_id: Set("test".into()),
        owner_hmac: Set(keys.target_hmac("test", "owner", &owner_did).unwrap()),
        accepted_at: Set(now),
        phase: Set("objects".into()),
        fence_generation: Set(1),
        updated_at: Set(now),
        next_attempt_at: Set(now),
        attempt_count: Set(0),
        last_error_code: Set(None),
        lease_token: Set(None),
        lease_until: Set(None),
    }
    .insert(conn)
    .await
    .unwrap();
    let lease_b = format!("{}", uuid::Uuid::from_bytes(rand::random()));
    let job_b = crate::space_purge_worker::claim_specific(conn, &lease_b, &purge_id_b)
        .await
        .unwrap()
        .unwrap();
    let record_b = keys
        .sign(
            "test",
            "space",
            &target_b,
            &purge_id_b,
            "complete",
            now.unix_timestamp(),
        )
        .unwrap();
    assert!(crate::space_purge_worker::complete_with_encryption(
        conn, &job_b, &keys, &record_b, None
    )
    .await
    .unwrap());

    assert!(read_audit_event::Entity::find()
        .filter(read_audit_event::Column::Id.eq(multi_id))
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert!(actor::Entity::find_by_id(single_did)
        .one(conn)
        .await
        .unwrap()
        .is_none());
    assert!(actor::Entity::find_by_id(multi_did)
        .one(conn)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn postgres_multi_part_slicing_and_tce1_per_space_crypto_shredding() {
    let Some(pg) =
        crate::test_support::PostgresTestSchema::new("pg_optb_multipart_and_shred").await
    else {
        return;
    };
    let conn = &pg.conn;
    let now = OffsetDateTime::parse("2026-12-16T12:00:00Z", &Rfc3339).unwrap();
    let cutoff = now - Duration::days(30);
    let old_ts = OffsetDateTime::parse("2026-11-04T10:00:00Z", &Rfc3339).unwrap();
    let old_week = iso_week_partition_for(old_ts);
    crate::read_audit_partition::ensure_partition(conn, &old_week)
        .await
        .unwrap();

    let (_, owner_did, _) = key(0x81);
    let space_a: SpaceId = format!(
        "tinycloud:{}:shred-a",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let space_b: SpaceId = format!(
        "tinycloud:{}:shred-b",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let space_c: SpaceId = format!(
        "tinycloud:{}:shred-purged-c",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    insert_actor(conn, &owner_did).await;

    // 5 rows in space_a -> with max_part_rows = 2 slices into 3 parts (2 + 2 + 1).
    for i in 0..5 {
        insert_read_audit_row(
            conn,
            format!("space-a-row-{i}").as_bytes(),
            &owner_did,
            old_ts + Duration::minutes(i as i64),
            &space_a,
            None,
        )
        .await;
    }
    // 2 large-ish rows in space_b -> tight byte cap (200 bytes) forces 1 row per part.
    for i in 0..2 {
        insert_read_audit_row(
            conn,
            format!("space-b-large-row-{i}").as_bytes(),
            &owner_did,
            old_ts + Duration::minutes(20 + i as i64),
            &space_b,
            None,
        )
        .await;
    }
    // 1 multi-space row referencing (space_a, space_b) with space = None.
    let multi_ab_id = crate::hash::hash(b"multi-ab-row");
    read_audit_event::ActiveModel {
        issued_at: Set(old_ts + Duration::minutes(30)),
        id: Set(multi_ab_id),
        invoker: Set(owner_did.clone()),
        space: Set(None),
        abilities: Set(serde_json::json!([
            { "resource": format!("{space_a}/kv/k1"), "ability": "tinycloud.kv/get" },
            { "resource": format!("{space_b}/kv/k2"), "ability": "tinycloud.kv/get" }
        ])),
        serialization: Set(b"multi-ab".to_vec()),
        serialization_format: Set(0),
    }
    .insert(conn)
    .await
    .unwrap();
    // 1 row for already-purged space_c (skipped without creating a DEK).
    insert_read_audit_row(
        conn,
        b"purged-c-row",
        &owner_did,
        old_ts + Duration::minutes(40),
        &space_c,
        None,
    )
    .await;

    let provider = FixedKeyProvider::new([0x88u8; 32]);
    provider.purge_space(&space_c.to_string());

    let store = MemoryArchiveStore::default();
    let report = archive_and_drop_expired_pg_partitions(
        conn,
        &store,
        &provider,
        None,
        &PartitionArchiveOptions {
            older_than: cutoff,
            prefix: "read-audit/v1/".into(),
            max_partitions_per_sweep: 2,
            drop_after_verify: false,
            page_rows: 100,
            max_part_rows: 2,
            max_part_uncompressed_bytes: 200,
        },
    )
    .await
    .unwrap();

    assert_eq!(report.partitions_archived, 1);
    assert_eq!(report.rows_archived, 8);
    assert_eq!(report.rows_skipped_purged, 1);

    let nk = provider.object_name_key().unwrap();
    let tag_a = space_tag(&nk, &space_a.to_string());
    let tag_b = space_tag(&nk, &space_b.to_string());
    let tag_c = space_tag(&nk, &space_c.to_string());

    let mut manifests = Vec::new();
    let mut index_opt: Option<ReadAuditPartitionIndex> = None;
    for k in store.keys() {
        assert!(
            !k.contains(&space_a.to_string()),
            "plaintext space leaked in key {k}"
        );
        assert!(
            !k.contains(&space_b.to_string()),
            "plaintext space leaked in key {k}"
        );
        assert!(
            !k.contains(&space_c.to_string()),
            "purged space leaked in key {k}"
        );
        assert!(
            !k.contains(&tag_c),
            "purged space c must be skipped, not archived"
        );
        assert!(!k.contains(&owner_did), "DID leaked in key {k}");

        let raw = store.raw_bytes(&k);
        if k.ends_with(".manifest.json") {
            let text = String::from_utf8(raw).unwrap();
            assert!(!text.contains(&space_a.to_string()));
            assert!(!text.contains(&space_b.to_string()));
            assert!(!text.contains(&owner_did));
            manifests.push(serde_json::from_str::<ReadAuditArchiveManifest>(&text).unwrap());
        } else if k.ends_with(".index.json") {
            let text = String::from_utf8(raw).unwrap();
            assert!(!text.contains(&space_a.to_string()));
            assert!(!text.contains(&space_b.to_string()));
            index_opt = Some(serde_json::from_str::<ReadAuditPartitionIndex>(&text).unwrap());
        } else {
            let text = String::from_utf8_lossy(&raw);
            assert!(
                !text.contains(&owner_did),
                "ciphertext must hide invoker DID"
            );
            assert!(
                !text.contains(&space_a.to_string()),
                "ciphertext must hide space ID"
            );
        }
    }

    let idx = index_opt.expect("partition index uploaded");
    assert_eq!(idx.total_row_count, 9);
    assert_eq!(idx.rows_archived, 8);
    assert_eq!(idx.rows_skipped_purged, 1);

    let a_parts: Vec<&ReadAuditArchiveManifest> =
        manifests.iter().filter(|m| m.scope_tag == tag_a).collect();
    let b_parts: Vec<&ReadAuditArchiveManifest> =
        manifests.iter().filter(|m| m.scope_tag == tag_b).collect();
    let multi_parts: Vec<&ReadAuditArchiveManifest> = manifests
        .iter()
        .filter(|m| m.scope_kind == ArchiveKeyScope::MultiSpace)
        .collect();
    // Each row exceeds 200 JSONL bytes, so byte cap (200) yields 5 parts for space_a + 2 parts for space_b + 1 multi_ab!
    assert_eq!(
        a_parts.len(),
        5,
        "each row >200 bytes slices per part cleanly"
    );
    assert_eq!(b_parts.len(), 2);
    assert_eq!(multi_parts.len(), 1);
    assert_eq!(multi_parts[0].key_slots.len(), 2);

    let known = [space_a.to_string(), space_b.to_string()];
    let known_refs: Vec<&str> = known.iter().map(String::as_str).collect();

    // All parts decrypt and verify before purge.
    for m in &manifests {
        let rows = store.open_part(m, &provider, &known_refs).await.unwrap();
        assert_eq!(rows.len() as u64, m.row_count);
    }

    // Purge Space A -> Space A parts AND multi-space (A, B) part fail with SpacePurged,
    // while Space B parts still decrypt cleanly!
    provider.purge_space(&space_a.to_string());
    for m in &a_parts {
        let err = store
            .open_part(m, &provider, &known_refs)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RetentionArchiveError::Key(DataKeyError::SpacePurged)),
            "{err:?}"
        );
    }
    let multi_err = store
        .open_part(multi_parts[0], &provider, &known_refs)
        .await
        .unwrap_err();
    assert!(
        matches!(
            multi_err,
            RetentionArchiveError::Key(DataKeyError::SpacePurged)
        ),
        "{multi_err:?}"
    );
    for m in &b_parts {
        let rows = store.open_part(m, &provider, &known_refs).await.unwrap();
        assert_eq!(rows.len() as u64, m.row_count);
    }
}

#[tokio::test]
async fn batch_archive_respects_max_part_rows_and_fence_skip_without_dek_creation() {
    let conn = fresh_sqlite_db().await;
    let now = OffsetDateTime::now_utc();
    let cutoff = now - Duration::days(30);
    let (_, owner_did, _) = key(0x91);
    let space_live: SpaceId = format!(
        "tinycloud:{}:batch-live",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let space_purged: SpaceId = format!(
        "tinycloud:{}:batch-purged",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();

    for i in 0..5 {
        insert_read_audit_row(
            &conn,
            format!("live-row-{i}").as_bytes(),
            &owner_did,
            now - Duration::days(40 + i as i64),
            &space_live,
            None,
        )
        .await;
    }
    insert_read_audit_row(
        &conn,
        b"purged-row",
        &owner_did,
        now - Duration::days(46),
        &space_purged,
        None,
    )
    .await;

    let provider = FixedKeyProvider::new([0x99u8; 32]);
    provider.purge_space(&space_purged.to_string());
    let store = MemoryArchiveStore::default();

    let report = archive_and_prune_read_audit_event_batches(
        &conn,
        &store,
        &provider,
        None,
        &BatchArchiveOptions {
            older_than: cutoff,
            prefix: "read-audit/v1/".into(),
            batch_rows: 100,
            max_batches_per_sweep: 2,
            drop_after_verify: false,
            max_part_rows: 2,
            max_part_uncompressed_bytes: 32 * 1024 * 1024,
        },
    )
    .await
    .unwrap();

    assert_eq!(report.rows_archived, 5);
    assert_eq!(report.rows_skipped_purged, 1);
    let part_keys: Vec<String> = store
        .keys()
        .into_iter()
        .filter(|k| k.ends_with(".jsonl.gz.tce1"))
        .collect();
    assert_eq!(
        part_keys.len(),
        3,
        "5 live rows with max_part_rows=2 -> 3 parts (2+2+1)"
    );
    assert_eq!(
        archive_manifest_status_counts(&conn)
            .await
            .unwrap()
            .get("verified"),
        Some(&3)
    );
}

#[tokio::test]
async fn space_purge_fence_skips_fenced_space_without_calling_current_key() {
    use crate::space_purge_fence::SpacePurgeFence;

    #[derive(Clone)]
    struct CountingKeyProvider {
        inner: FixedKeyProvider,
        current_key_calls: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl DataKeyProvider for CountingKeyProvider {
        async fn current_key(&self, space: &str) -> Result<crate::at_rest::DataKey, DataKeyError> {
            self.current_key_calls
                .lock()
                .unwrap()
                .push(space.to_owned());
            self.inner.current_key(space).await
        }

        async fn key(
            &self,
            space: &str,
            dek_id: crate::at_rest::DekId,
        ) -> Result<crate::at_rest::DataKey, DataKeyError> {
            self.inner.key(space, dek_id).await
        }

        fn object_name_key(&self) -> Result<crate::at_rest::ObjectNameKey, DataKeyError> {
            self.inner.object_name_key()
        }
    }

    let conn = fresh_sqlite_db().await;
    let now = OffsetDateTime::now_utc();
    let cutoff = now - Duration::days(30);
    let (_, owner_did, _) = key(0xA1);
    let space_live: SpaceId = format!(
        "tinycloud:{}:fence-live",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let space_fenced: SpaceId = format!(
        "tinycloud:{}:fence-purged",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();

    insert_read_audit_row(
        &conn,
        b"fence-live-row",
        &owner_did,
        now - Duration::days(40),
        &space_live,
        None,
    )
    .await;
    insert_read_audit_row(
        &conn,
        b"fence-purged-row",
        &owner_did,
        now - Duration::days(41),
        &space_fenced,
        None,
    )
    .await;

    let keys = Arc::new(
        LedgerKeys::new(
            "test".into(),
            BTreeMap::from([("test".into(), vec![5u8; 32])]),
        )
        .unwrap(),
    );
    let fence = SpacePurgeFence::new(Arc::clone(&keys));
    fence.set_serving_ready(true);
    let target_fenced = keys
        .target_hmac("test", "space", &space_fenced.to_string())
        .unwrap();
    let tx = sea_orm::TransactionTrait::begin(&conn).await.unwrap();
    fence
        .fence_hmac(&tx, "space", "test", &target_fenced)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let provider = CountingKeyProvider {
        inner: FixedKeyProvider::new([0xA5u8; 32]),
        current_key_calls: Arc::new(Mutex::new(Vec::new())),
    };
    let store = MemoryArchiveStore::default();
    let report = archive_and_prune_read_audit_event_batches(
        &conn,
        &store,
        &provider,
        Some(&fence),
        &BatchArchiveOptions {
            older_than: cutoff,
            prefix: "read-audit/v1/".into(),
            batch_rows: 100,
            max_batches_per_sweep: 2,
            drop_after_verify: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(report.rows_archived, 1);
    assert_eq!(report.rows_skipped_purged, 1);
    let calls = provider.current_key_calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![space_live.to_string()],
        "current_key must never be invoked for a fenced purged space"
    );
}
