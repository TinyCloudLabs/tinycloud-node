use super::*;
use crate::at_rest::FixedKeyProvider;
use crate::db::{
    archive_and_prune_read_audit_event_batches, open_and_verify_part_bundle, ArchiveStoreError,
    BatchArchiveOptions, ReadAuditArchiveManifest, ReadAuditArchiveStore, VerifiedObject,
};
use crate::read_audit_partition::ensure_weekly_partitions;
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use sea_orm::{ActiveModelTrait, ColumnTrait, Database, EntityTrait, QueryFilter};
use sea_orm_migration::MigratorTrait;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use tinycloud_auth::authorization::{make_invocation_from_uris, InvocationOptions};
use tinycloud_auth::resolver::DID_METHODS;
use tinycloud_auth::resource::{iri_string::types::UriString, ResourceId, SpaceId};
use tinycloud_auth::ssi::jwk::JWK;

fn signed_read_with_caps(
    caps: Vec<(
        UriString,
        Vec<tinycloud_auth::ucan_capabilities_object::Ability>,
    )>,
) -> Invocation {
    let key = JWK::generate_ed25519().unwrap();
    let did = DID_METHODS.generate(&key, "key").unwrap().to_string();
    let method = format!("{did}#{}", did.rsplit(':').next().unwrap());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let parent: tinycloud_auth::ipld_core::cid::Cid = crate::hash::hash(b"parent-cap").to_cid(0x55);
    let inv = make_invocation_from_uris(
        caps,
        &parent,
        &key,
        &method,
        (now + 300) as f64,
        InvocationOptions {
            nonce: Some(format!("urn:uuid:{}", uuid::Uuid::new_v4())),
            ..Default::default()
        },
    )
    .unwrap();
    let encoded = inv.encode().unwrap().into_bytes();
    crate::events::SerializedEvent(crate::util::InvocationInfo::try_from(inv).unwrap(), encoded)
}

#[derive(Clone, Default)]
struct MemArchiveStore(Arc<std::sync::Mutex<BTreeMap<String, Vec<u8>>>>);

impl MemArchiveStore {
    fn keys(&self) -> Vec<String> {
        self.0.lock().unwrap().keys().cloned().collect()
    }
    fn get(&self, key: &str) -> Vec<u8> {
        self.0.lock().unwrap().get(key).unwrap().clone()
    }
}

#[async_trait]
impl ReadAuditArchiveStore for MemArchiveStore {
    async fn put_object(
        &self,
        key: &str,
        body: &[u8],
        _content_type: &str,
        _sha256_b64: &str,
        sha256_hex: &str,
    ) -> Result<(), ArchiveStoreError> {
        let actual = hex::encode(Sha256::digest(body));
        if actual != sha256_hex {
            return Err(ArchiveStoreError::IntegrityMismatch {
                key: key.to_owned(),
                expected: sha256_hex.to_owned(),
                actual,
            });
        }
        self.0.lock().unwrap().insert(key.to_owned(), body.to_vec());
        Ok(())
    }

    async fn put_file(
        &self,
        key: &str,
        path: &Path,
        content_type: &str,
        sha256_b64: &str,
        sha256_hex: &str,
        expected_bytes: u64,
    ) -> Result<(), ArchiveStoreError> {
        let body = std::fs::read(path)
            .map_err(|e| ArchiveStoreError::Backend(format!("read temp file: {e}")))?;
        if body.len() as u64 != expected_bytes {
            return Err(ArchiveStoreError::IntegrityMismatch {
                key: key.to_owned(),
                expected: expected_bytes.to_string(),
                actual: body.len().to_string(),
            });
        }
        self.put_object(key, &body, content_type, sha256_b64, sha256_hex)
            .await
    }

    async fn verify_object(
        &self,
        key: &str,
        expected_bytes: u64,
        expected_sha256_hex: &str,
    ) -> Result<VerifiedObject, ArchiveStoreError> {
        let bytes = self.get_object(key).await?;
        let actual = hex::encode(Sha256::digest(&bytes));
        if bytes.len() as u64 != expected_bytes || actual != expected_sha256_hex {
            return Err(ArchiveStoreError::IntegrityMismatch {
                key: key.to_owned(),
                expected: format!("{expected_bytes}:{expected_sha256_hex}"),
                actual: format!("{}:{actual}", bytes.len()),
            });
        }
        Ok(VerifiedObject {
            size_bytes: bytes.len() as u64,
            sha256_hex: actual,
        })
    }

    async fn get_object(&self, key: &str) -> Result<Vec<u8>, ArchiveStoreError> {
        self.0
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or_else(|| ArchiveStoreError::NotFound(key.to_owned()))
    }
}

#[tokio::test]
async fn pre_encryption_compression_runs_on_batch_worker_and_handles_mixed_and_bombs() {
    let space = "tinycloud:key:z6MkCompressSpace:files";
    let caps: Vec<(
        UriString,
        Vec<tinycloud_auth::ucan_capabilities_object::Ability>,
    )> = (0..24)
        .map(|i| {
            (
                format!("{space}/kv/item-{i:03}")
                    .parse::<ResourceId>()
                    .unwrap()
                    .as_uri(),
                vec!["tinycloud.kv/get".parse().unwrap()],
            )
        })
        .collect();
    let inv = signed_read_with_caps(caps);
    let raw = inv.serialized_bytes();
    let enc = ColumnEncryption::new([0x5a; 32]);

    // Construction on the request thread must leave bytes uncompressed & unencrypted.
    let mut rec = ReadAuditRecord::from_invocation_for_mode(
        &inv,
        Some(&enc),
        None,
        ReadAuditStorageMode::Partitioned,
    );
    assert_eq!(rec.serialization, raw);

    // Batch worker prepares payload (compress + encrypt).
    let (tx, _rx) = oneshot::channel();
    let mut batch = vec![QueuedCommand {
        command: Command {
            record: rec,
            committed: tx,
            context: None,
            enqueued: Instant::now(),
        },
        pending_encryption: Some(Some(enc.clone())),
    }];
    prepare_batch_payloads(&mut batch);
    assert!(batch[0].pending_encryption.is_none());
    rec = batch.pop().unwrap().command.record;
    assert_eq!(rec.serialization_format, 2);
    assert!(
        rec.serialization.len() * 3 < raw.len(),
        "expected strong compression: raw={} compressed_enc={}",
        raw.len(),
        rec.serialization.len()
    );

    let id_bytes = Vec::<u8>::from(rec.id);
    let pk = [id_bytes.as_slice()];
    let binding = RowBinding::new("read_audit_event", "serialization", &pk);
    assert_eq!(
        decrypt_read_audit_serialization(Some(&enc), &rec.serialization, binding, 2).unwrap(),
        raw
    );
    // Deterministic gzip: compressing twice yields identical bytes.
    assert_eq!(
        compress_read_audit_serialization(raw).as_ref(),
        compress_read_audit_serialization(raw).as_ref()
    );
    // Tiny incompressible payload stays raw without TCGZ header.
    assert_eq!(compress_read_audit_serialization(b"tiny").as_ref(), b"tiny");
    // Unencrypted legacy & format-2 uncompressed rows remain readable.
    let legacy_ct = enc.encrypt(raw, binding);
    assert_eq!(
        decrypt_read_audit_serialization(Some(&enc), &legacy_ct, binding, 2).unwrap(),
        raw
    );
    assert_eq!(
        decrypt_read_audit_serialization(None, raw, binding, 0).unwrap(),
        raw
    );
    // Wrong key / wrong binding / corrupt gzip fail closed.
    assert!(decrypt_read_audit_serialization(None, &rec.serialization, binding, 2).is_err());
    assert!(decrypt_read_audit_serialization(
        Some(&enc),
        &rec.serialization,
        RowBinding::new("read_audit_event", "serialization", &[b"wrong"]),
        2,
    )
    .is_err());
    let mut corrupt = READ_AUDIT_GZIP_MAGIC.to_vec();
    corrupt.extend_from_slice(b"corrupt");
    assert!(decompress_read_audit_serialization(&corrupt).is_err());
    // Decompression bomb fails closed past MAX_DECOMPRESSED_SERIALIZATION_BYTES.
    let oversized = vec![b'a'; MAX_DECOMPRESSED_SERIALIZATION_BYTES + 128];
    let mut enc_bomb = GzBuilder::new().mtime(0).write(
        Vec::from(READ_AUDIT_GZIP_MAGIC.as_slice()),
        Compression::fast(),
    );
    enc_bomb.write_all(&oversized).unwrap();
    let bomb = enc_bomb.finish().unwrap();
    assert!(decompress_read_audit_serialization(&bomb).is_err());
}

#[tokio::test]
async fn adaptive_batcher_flushes_immediately_when_idle_and_coalesces_16_burst_while_in_flight() {
    let conn = Database::connect("sqlite::memory:").await.unwrap();
    crate::migrations::Migrator::up(&conn, None).await.unwrap();
    let pipeline = ReadAuditPipeline::start_with_mode(
        conn,
        Some(Arc::new(Mutex::new(()))),
        1,
        ReadAuditStorageMode::Partitioned,
    );
    pipeline.set_wait(Duration::from_secs(5));
    // Set a deliberately large linger; idle flush MUST NOT wait for it.
    pipeline.set_linger(Duration::from_millis(200));

    let space = "tinycloud:key:z6MkAdaptiveAudit:files";
    let single = signed_read_with_caps(vec![(
        format!("{space}/kv/idle")
            .parse::<ResourceId>()
            .unwrap()
            .as_uri(),
        vec!["tinycloud.kv/get".parse().unwrap()],
    )]);
    let start = Instant::now();
    assert!(pipeline
        .record_with_replay(&single, None, None)
        .await
        .unwrap());
    let idle_elapsed = start.elapsed();
    assert!(
        idle_elapsed < Duration::from_millis(120),
        "idle flush waited on 200ms linger: {idle_elapsed:?}"
    );
    assert_eq!(pipeline.stats(), (1, 1));

    // Hold the drain gate so the first flush stays in flight while a 16-read
    // staggered burst arrives behind it; coalescing must collapse the burst.
    pipeline.set_linger(Duration::from_millis(25));
    let gate = pipeline.hold_drain().await;
    let first_inv = signed_read_with_caps(vec![(
        format!("{space}/kv/inflight")
            .parse::<ResourceId>()
            .unwrap()
            .as_uri(),
        vec!["tinycloud.kv/get".parse().unwrap()],
    )]);
    let p0 = pipeline.clone();
    let first_task =
        tokio::spawn(async move { p0.record_with_replay(&first_inv, None, None).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(15)).await;
    pipeline.stats.active_flushes.store(1, Ordering::Release);

    let mut handles = Vec::new();
    for i in 0..16 {
        let p = pipeline.clone();
        let inv = signed_read_with_caps(vec![(
            format!("{space}/kv/burst-{i}")
                .parse::<ResourceId>()
                .unwrap()
                .as_uri(),
            vec!["tinycloud.kv/get".parse().unwrap()],
        )]);
        handles.push(tokio::spawn(async move {
            p.record_with_replay(&inv, None, None).await.unwrap()
        }));
        tokio::time::sleep(Duration::from_micros(500)).await;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    drop(gate);
    assert!(first_task.await.unwrap());
    for h in handles {
        assert!(h.await.unwrap());
    }
    pipeline.stats.active_flushes.store(0, Ordering::Release);
    let (records, batches) = pipeline.stats();
    assert_eq!(records, 18);
    assert!(
        batches <= 3,
        "16-read burst while flush in flight should coalesce tightly, got {batches} batches"
    );
}

/// A record over the byte cap is committed by whichever worker is free. No
/// later request may be needed to release it from an idle worker.
#[tokio::test]
async fn a_record_past_the_byte_cap_commits_without_another_request() {
    let conn = Database::connect("sqlite::memory:").await.unwrap();
    crate::migrations::Migrator::up(&conn, None).await.unwrap();
    let mode = ReadAuditStorageMode::Partitioned;
    let (sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
    let mut receipts = Vec::new();
    for key in ["first", "second"] {
        let invocation = signed_read_with_caps(vec![(
            format!("tinycloud:key:z6MkOverflowAudit:files/kv/{key}")
                .parse::<ResourceId>()
                .unwrap()
                .as_uri(),
            vec!["tinycloud.kv/get".parse().unwrap()],
        )]);
        let mut record = ReadAuditRecord::from_invocation_for_mode(&invocation, None, None, mode);
        record.serialization = vec![0; MAX_BATCH_BYTES * 2 / 3];
        let (committed, receipt) = oneshot::channel();
        let queued = QueuedCommand {
            command: Command {
                record,
                committed,
                context: None,
                enqueued: Instant::now(),
            },
            pending_encryption: None,
        };
        assert!(sender.send(queued).await.is_ok());
        receipts.push(receipt);
    }

    let queue = Arc::new(Mutex::new(SharedQueue::new(receiver)));
    let stats = Arc::new(PipelineStats::with_workers_and_mode(2, mode));
    let gate = Arc::new(Mutex::new(()));
    for worker in 0..2 {
        tokio::spawn(run_pipeline(
            conn.clone().into(),
            None,
            queue.clone(),
            stats.clone(),
            worker,
            gate.clone(),
        ));
    }
    for receipt in receipts {
        let committed = tokio::time::timeout(Duration::from_secs(10), receipt)
            .await
            .expect("the record waited for another request")
            .unwrap();
        assert!(matches!(committed, Ok(true)));
    }
    assert_eq!(stats.batches.load(Ordering::Relaxed), 2);
    drop(sender);
}

#[tokio::test]
async fn postgres_read_audit_unnest_and_archive_restore_mixed_roundtrip() {
    let Some(schema) =
        crate::test_support::PostgresTestSchema::new("read_audit_unnest_archive").await
    else {
        return;
    };
    let conn = &schema.conn;
    let now = OffsetDateTime::now_utc();
    let old_ts = now - time::Duration::days(45);
    ensure_weekly_partitions(conn, now, 8, 1).await.unwrap();

    let enc = ColumnEncryption::new([0x77; 32]);
    let provider = FixedKeyProvider::new([0x88; 32]);
    let space: SpaceId = "tinycloud:key:z6MkArchivePg:files".parse().unwrap();
    let inv_a = signed_read_with_caps(vec![(
        format!("{space}/kv/a")
            .parse::<ResourceId>()
            .unwrap()
            .as_uri(),
        vec!["tinycloud.kv/get".parse().unwrap()],
    )]);
    let inv_b = signed_read_with_caps(vec![
        (
            format!("{space}/kv/b1")
                .parse::<ResourceId>()
                .unwrap()
                .as_uri(),
            vec!["tinycloud.kv/get".parse().unwrap()],
        ),
        (
            "tinycloud:key:z6MkOtherArchive:files/kv/b2"
                .parse::<ResourceId>()
                .unwrap()
                .as_uri(),
            vec!["tinycloud.kv/get".parse().unwrap()],
        ),
    ]);

    // Insert compressed record (single space) + legacy uncompressed record
    // (multi-space -> space = NULL) via the stabilized UNNEST SQL statement.
    let mut rec_a = ReadAuditRecord::from_invocation_for_mode(
        &inv_a,
        Some(&enc),
        None,
        ReadAuditStorageMode::Partitioned,
    );
    rec_a.issued_at = old_ts;
    let (tx_a, _) = oneshot::channel();
    let mut batch_a = vec![QueuedCommand {
        command: Command {
            record: rec_a,
            committed: tx_a,
            context: None,
            enqueued: Instant::now(),
        },
        pending_encryption: Some(Some(enc.clone())),
    }];
    prepare_batch_payloads(&mut batch_a);
    let rec_a = &batch_a[0].command.record;

    let mut rec_b = ReadAuditRecord::from_invocation_for_mode(
        &inv_b,
        Some(&enc),
        None,
        ReadAuditStorageMode::LegacyInvocation,
    );
    rec_b.issued_at = old_ts + time::Duration::seconds(1);
    rec_b.serialization = enc.encrypt(
        inv_b.serialized_bytes(),
        RowBinding::new(
            "read_audit_event",
            "serialization",
            &[&Vec::<u8>::from(rec_b.id)],
        ),
    );
    let stmt = postgres_partitioned_unnest_statement([rec_a, &rec_b]).unwrap();
    assert_eq!(stmt.values.as_ref().unwrap().0.len(), 9);
    conn.execute(stmt).await.unwrap();

    // Verify DB rows round-trip directly.
    let rows = read_audit_event::Entity::find()
        .filter(read_audit_event::Column::Id.is_in([rec_a.id, rec_b.id]))
        .all(conn)
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    let row_a = rows.iter().find(|r| r.id == rec_a.id).unwrap();
    let row_b = rows.iter().find(|r| r.id == rec_b.id).unwrap();
    assert_eq!(row_a.space.as_deref(), Some(space.to_string().as_str()));
    assert_eq!(row_b.space, None);
    assert_eq!(
        decrypt_read_audit_serialization(
            Some(&enc),
            &row_a.serialization,
            RowBinding::new(
                "read_audit_event",
                "serialization",
                &[&Vec::<u8>::from(rec_a.id)]
            ),
            row_a.serialization_format,
        )
        .unwrap(),
        inv_a.serialized_bytes()
    );
    assert_eq!(
        decrypt_read_audit_serialization(
            Some(&enc),
            &row_b.serialization,
            RowBinding::new(
                "read_audit_event",
                "serialization",
                &[&Vec::<u8>::from(rec_b.id)]
            ),
            row_b.serialization_format,
        )
        .unwrap(),
        inv_b.serialized_bytes()
    );

    // Archive and restore round-trip on SQLite (testing `open_and_verify_part_bundle`
    // + `decrypt_read_audit_serialization` on mixed legacy + TCGZ\x01 rows).
    let sqlite = Database::connect("sqlite::memory:").await.unwrap();
    crate::migrations::Migrator::up(&sqlite, None)
        .await
        .unwrap();
    actor::Entity::insert_many([
        actor::ActiveModel {
            id: Set(rec_a.invoker.clone()),
        },
        actor::ActiveModel {
            id: Set(rec_b.invoker.clone()),
        },
    ])
    .on_conflict(
        OnConflict::column(actor::Column::Id)
            .do_nothing()
            .to_owned(),
    )
    .exec(&sqlite)
    .await
    .unwrap();
    for (rec, sp) in [
        (rec_a, Some(space.to_string())),
        (&rec_b, Some(space.to_string())),
    ] {
        read_audit_event::ActiveModel {
            issued_at: Set(rec.issued_at),
            id: Set(rec.id),
            invoker: Set(rec.invoker.clone()),
            space: Set(sp),
            abilities: Set(serde_json::json!([{
                "resource": format!("{space}/kv"),
                "ability": "tinycloud.kv/get"
            }])),
            serialization: Set(rec.serialization.clone()),
            serialization_format: Set(rec.serialization_format),
        }
        .insert(&sqlite)
        .await
        .unwrap();
    }
    let store = MemArchiveStore::default();
    let report = archive_and_prune_read_audit_event_batches(
        &sqlite,
        &store,
        &provider,
        None,
        &BatchArchiveOptions {
            older_than: now - time::Duration::days(30),
            prefix: "read-audit/v1/".into(),
            batch_rows: 100,
            max_batches_per_sweep: 2,
            drop_after_verify: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(report.rows_archived, 2);
    let manifest_key = store
        .keys()
        .into_iter()
        .find(|k| k.ends_with(".manifest.json"))
        .unwrap();
    let manifest: ReadAuditArchiveManifest =
        serde_json::from_slice(&store.get(&manifest_key)).unwrap();
    let enc_part = store.get(&manifest.object_key);
    let decoded =
        open_and_verify_part_bundle(&enc_part, &manifest, &provider, &[&space.to_string()])
            .await
            .unwrap();
    assert_eq!(decoded.len(), 2);
    for row in &decoded {
        let ct = STANDARD.decode(&row.serialization_b64).unwrap();
        let (expected_id, expected_raw) = if row.id_hex == hex::encode(rec_a.id.as_ref()) {
            (rec_a.id, inv_a.serialized_bytes())
        } else if row.id_hex == hex::encode(rec_b.id.as_ref()) {
            (rec_b.id, inv_b.serialized_bytes())
        } else {
            panic!("unexpected archived row id {}", row.id_hex);
        };
        let pk_bytes = Vec::<u8>::from(expected_id);
        let pk = [pk_bytes.as_slice()];
        let binding = RowBinding::new(&row.row_binding_table, "serialization", &pk);
        assert_eq!(
            decrypt_read_audit_serialization(Some(&enc), &ct, binding, row.serialization_format)
                .unwrap(),
            expected_raw
        );
    }
}
