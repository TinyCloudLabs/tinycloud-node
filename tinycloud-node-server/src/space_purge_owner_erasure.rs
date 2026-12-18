//! Owner erasure after a retired owner's last space purge (TC-2871 S5,
//! option A). Three isolated steps, always in this order:
//!
//! - (a) [`publish_erased`]: the signed `("owner","erased")` record goes to
//!   the locked purge ledger;
//! - (b) `space_purge_database::erase_owner_encryption_rows`: one database
//!   transaction keeps the record's database copy and deletes the owner's
//!   `encryption_network*`, `encryption_ceremony` and `encryption_audit` rows;
//! - (c) [`prune_if_eligible`]: `deletions.jsonl` drops the owner's settled
//!   operations, only when the record verifies and no key row remains.
//!
//! A crash between steps is safe: once (a) is durable, the worker's next pass
//! ([`erase_retired_owners`]) and reconcile ([`redelete_erased_owners`]) both
//! redo (b) and (c) from the record. Owners are found by computing
//! `target_hmac(key_id, "owner", did)` over the DIDs the encryption tables and
//! `deletions.jsonl` name; an HMAC is never reversed. Once a node has written
//! an `erased` record it must not be rolled back below the release that
//! added it: an older reader refuses the record and stays fail-closed.
use crate::storage::purge_ledger::PurgeLedgerStore;
use serde::Serialize;
use std::{
    collections::{BTreeSet, HashMap},
    io::{Error, ErrorKind},
    sync::Arc,
};
use time::OffsetDateTime;
use tinycloud_core::{
    encryption_network::{
        deletion_ledger::{self, DeletionLedger, Record},
        NetworkId,
    },
    models::space_retirement,
    sea_orm::{DatabaseConnection, EntityTrait},
    signing_keys::SigningDeletionLedger,
    space_purge_database::{
        encryption_owners, erase_owner_encryption_rows, owner_erasure_retirement, owner_key_rows,
        owner_signing_key_rows,
    },
    space_purge_ledger::{owner_object_key, LedgerKeys, LedgerRecord},
};

/// Counts only: never a DID, digest or operation id.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OwnerErasureReport {
    /// `erased` records this pass published (step a).
    pub owners_erased: usize,
    /// Owners with a verified `erased` record whose rows step (b) found and
    /// deleted: the first delete, or a re-delete after a crash or restore.
    pub owners_rows_deleted: usize,
    /// Owners whose settled `deletions.jsonl` operations step (c) removed.
    pub owners_pruned: usize,
    /// Owners with a verified `erased` record whose key rows remain, so
    /// `deletions.jsonl` keeps them.
    pub blocked_rows_present: usize,
}

fn fail<E>(step: &'static str) -> impl FnOnce(E) -> Error {
    move |_| Error::other(step)
}

/// Every canonical owner the encryption tables, signing tables, or deletion ledgers name.
async fn named_owners(
    db: &DatabaseConnection,
    deletions: Option<&Arc<DeletionLedger>>,
    signing_deletions: Option<&Arc<SigningDeletionLedger>>,
) -> Result<BTreeSet<String>, Error> {
    let mut owners = encryption_owners(db)
        .await
        .map_err(fail("encryption owner inventory unavailable"))?;
    if let Some(deletions) = deletions {
        let path = deletions.path().to_path_buf();
        let contents = tokio::task::spawn_blocking(move || deletion_ledger::read(&path))
            .await
            .map_err(fail("deletion ledger unreadable"))?
            .map_err(fail("deletion ledger unreadable"))?;
        for record in contents.records {
            if let Record::Intent(intent) = record {
                if let Ok(network) = intent.network_id.parse::<NetworkId>() {
                    owners.insert(network.owner_did().to_owned());
                }
            }
        }
    }
    if let Some(signing_deletions) = signing_deletions {
        let signing_deletions = signing_deletions.clone();
        let signing_owners = tokio::task::spawn_blocking(move || signing_deletions.owner_dids())
            .await
            .map_err(fail("signing deletion ledger unreadable"))?
            .map_err(fail("signing deletion ledger unreadable"))?;
        owners.extend(signing_owners);
    }
    Ok(owners)
}

/// Step (a): append the `erased` record. If one is already there (a retry
/// after an unacknowledged write), it must verify and name the same owner,
/// key and retirement; the stored body is returned either way.
pub async fn publish_erased(
    ledger: &dyn PurgeLedgerStore,
    keys: &LedgerKeys,
    record: &LedgerRecord,
) -> Result<Vec<u8>, Error> {
    let invalid = fail("invalid owner erasure record");
    let path = record
        .object_key()
        .map_err(fail("invalid owner erasure record"))?;
    let body = record.to_bytes().map_err(invalid)?;
    match ledger.append_purge_record(&path, &body).await {
        Ok(()) => Ok(body),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let existing = ledger
                .read_purge_record(&path)
                .await?
                .ok_or_else(|| Error::other("owner erasure record unavailable"))?;
            let verified = keys
                .verify(&path, &existing)
                .map_err(fail("owner erasure record unverifiable"))?;
            if verified.kind != record.kind
                || verified.state != record.state
                || verified.key_id != record.key_id
                || verified.target_hmac != record.target_hmac
                || verified.operation_id != record.operation_id
            {
                return Err(Error::other("owner erasure record conflicts"));
            }
            Ok(existing)
        }
        Err(error) => Err(error),
    }
}

/// Step (c): prune `owner` from deletion ledgers, only when the `erased`
/// record verifies and zero key rows remain for the owner. Rows that remain
/// are counted as `blocked_rows_present`.
pub async fn prune_if_eligible(
    db: &DatabaseConnection,
    keys: &LedgerKeys,
    deletions: Option<&Arc<DeletionLedger>>,
    path: &str,
    body: &[u8],
    owner: &str,
    report: &mut OwnerErasureReport,
) -> Result<(), Error> {
    prune_if_eligible_with_signing(db, keys, deletions, None, path, body, owner, report).await
}

#[allow(clippy::too_many_arguments)]
pub async fn prune_if_eligible_with_signing(
    db: &DatabaseConnection,
    keys: &LedgerKeys,
    deletions: Option<&Arc<DeletionLedger>>,
    signing_deletions: Option<&Arc<SigningDeletionLedger>>,
    path: &str,
    body: &[u8],
    owner: &str,
    report: &mut OwnerErasureReport,
) -> Result<(), Error> {
    let record = keys
        .verify(path, body)
        .map_err(fail("owner erasure record unverifiable"))?;
    let digest = keys
        .target_hmac(&record.key_id, "owner", owner)
        .map_err(fail("owner digest unavailable"))?;
    if record.kind != "owner"
        || record.state != "erased"
        || record.target_hmac != hex::encode(digest)
    {
        return Err(Error::other("owner erasure record mismatch"));
    }
    let mut blocked = false;
    let mut pruned_any = false;
    if owner_key_rows(db, owner)
        .await
        .map_err(fail("owner key inventory unavailable"))?
        > 0
    {
        blocked = true;
    } else if let Some(deletions) = deletions {
        let deletions = deletions.clone();
        let owners = BTreeSet::from([owner.to_owned()]);
        let pruned = tokio::task::spawn_blocking(move || deletions.prune_owners(&owners))
            .await
            .map_err(fail("deletion ledger prune failed"))?
            .map_err(fail("deletion ledger prune failed"))?;
        if pruned.pruned_operations > 0 {
            pruned_any = true;
        }
    }
    if signing_deletions.is_some() {
        if owner_signing_key_rows(db, owner)
            .await
            .map_err(fail("owner signing key inventory unavailable"))?
            > 0
        {
            blocked = true;
        } else if let Some(signing_deletions) = signing_deletions {
            let signing_deletions = signing_deletions.clone();
            let owners = BTreeSet::from([owner.to_owned()]);
            let pruned =
                tokio::task::spawn_blocking(move || signing_deletions.prune_owners(&owners))
                    .await
                    .map_err(fail("signing deletion ledger prune failed"))?
                    .map_err(fail("signing deletion ledger prune failed"))?;
            if pruned.pruned_operations > 0 {
                pruned_any = true;
            }
        }
    }
    if blocked {
        report.blocked_rows_present += 1;
    }
    if pruned_any {
        report.owners_pruned += 1;
    }
    Ok(())
}

/// Steps (b) and (c) for an owner whose `erased` record is at `path`.
#[allow(clippy::too_many_arguments)]
async fn finish_erasure(
    db: &DatabaseConnection,
    keys: &LedgerKeys,
    deletions: Option<&Arc<DeletionLedger>>,
    signing_deletions: Option<&Arc<SigningDeletionLedger>>,
    path: &str,
    body: &[u8],
    owner: &str,
    report: &mut OwnerErasureReport,
) -> Result<(), Error> {
    let deleted =
        erase_owner_encryption_rows(db, keys, path, body, owner, OffsetDateTime::now_utc())
            .await
            .map_err(fail("owner encryption erasure failed"))?;
    if deleted > 0 {
        report.owners_rows_deleted += 1;
    }
    prune_if_eligible_with_signing(
        db,
        keys,
        deletions,
        signing_deletions,
        path,
        body,
        owner,
        report,
    )
    .await
}

/// The purge worker's owner-erasure pass, run after a space purge completes
/// and retried until it succeeds.
pub async fn erase_retired_owners(
    db: &DatabaseConnection,
    ledger: &dyn PurgeLedgerStore,
    keys: &LedgerKeys,
    deletions: Option<&Arc<DeletionLedger>>,
) -> Result<OwnerErasureReport, Error> {
    erase_retired_owners_with_signing(db, ledger, keys, deletions, None).await
}

pub async fn erase_retired_owners_with_signing(
    db: &DatabaseConnection,
    ledger: &dyn PurgeLedgerStore,
    keys: &LedgerKeys,
    deletions: Option<&Arc<DeletionLedger>>,
    signing_deletions: Option<&Arc<SigningDeletionLedger>>,
) -> Result<OwnerErasureReport, Error> {
    let mut report = OwnerErasureReport::default();
    let retired: BTreeSet<(String, Vec<u8>)> = space_retirement::Entity::find()
        .all(db)
        .await
        .map_err(fail("owner retirements unavailable"))?
        .into_iter()
        .map(|row| (row.hmac_key_id, row.owner_hmac))
        .collect();
    if retired.is_empty() {
        return Ok(report);
    }
    for owner in named_owners(db, deletions, signing_deletions).await? {
        let mut retirement = None;
        for key_id in keys.key_ids() {
            let digest = keys
                .target_hmac(key_id, "owner", &owner)
                .map_err(fail("owner digest unavailable"))?;
            if retired.contains(&(key_id.to_owned(), digest.clone())) {
                retirement = Some((key_id.to_owned(), hex::encode(digest)));
                break;
            }
        }
        let Some((key_id, digest)) = retirement else {
            continue;
        };
        let erased_path = owner_object_key(&key_id, &digest, "erased")
            .map_err(fail("invalid owner erasure record"))?;
        if let Some(body) = ledger.read_purge_record(&erased_path).await? {
            finish_erasure(
                db,
                keys,
                deletions,
                signing_deletions,
                &erased_path,
                &body,
                &owner,
                &mut report,
            )
            .await?;
            continue;
        }
        let Some(row) = owner_erasure_retirement(db, keys, &owner)
            .await
            .map_err(fail("owner erasure gate unavailable"))?
        else {
            continue;
        };
        let retired_path =
            owner_object_key(&row.hmac_key_id, &hex::encode(&row.owner_hmac), "retired")
                .map_err(fail("invalid owner retirement record"))?;
        let retired_body = ledger
            .read_purge_record(&retired_path)
            .await?
            .ok_or_else(|| Error::other("owner retirement record missing"))?;
        let retired_record = keys
            .verify(&retired_path, &retired_body)
            .map_err(fail("owner retirement record unverifiable"))?;
        if retired_record.operation_id != row.retirement_id {
            return Err(Error::other("owner retirement record conflicts"));
        }
        let record = keys
            .erasure_from_retirement(&retired_record, OffsetDateTime::now_utc().unix_timestamp())
            .map_err(fail("owner erasure record unavailable"))?;
        let path = record
            .object_key()
            .map_err(fail("invalid owner erasure record"))?;
        let body = publish_erased(ledger, keys, &record).await?;
        report.owners_erased += 1;
        finish_erasure(
            db,
            keys,
            deletions,
            signing_deletions,
            &path,
            &body,
            &owner,
            &mut report,
        )
        .await?;
    }
    Ok(report)
}

/// Reconcile (restore runbook step 7): for each verified `erased` record,
/// re-delete the rows of the owner it names, then prune if eligible.
pub async fn redelete_erased_owners<'a>(
    db: &DatabaseConnection,
    keys: &LedgerKeys,
    deletions: Option<&Arc<DeletionLedger>>,
    records: impl IntoIterator<Item = (&'a String, &'a LedgerRecord)>,
) -> Result<OwnerErasureReport, Error> {
    redelete_erased_owners_with_signing(db, keys, deletions, None, records).await
}

pub async fn redelete_erased_owners_with_signing<'a>(
    db: &DatabaseConnection,
    keys: &LedgerKeys,
    deletions: Option<&Arc<DeletionLedger>>,
    signing_deletions: Option<&Arc<SigningDeletionLedger>>,
    records: impl IntoIterator<Item = (&'a String, &'a LedgerRecord)>,
) -> Result<OwnerErasureReport, Error> {
    let mut report = OwnerErasureReport::default();
    let erased: Vec<_> = records
        .into_iter()
        .filter(|(_, record)| record.kind == "owner" && record.state == "erased")
        .collect();
    if erased.is_empty() {
        return Ok(report);
    }
    let owners = named_owners(db, deletions, signing_deletions).await?;
    let mut by_digest: HashMap<(&str, String), &str> = HashMap::new();
    let key_ids: BTreeSet<&str> = erased
        .iter()
        .map(|(_, record)| record.key_id.as_str())
        .collect();
    for key_id in key_ids {
        for owner in &owners {
            let digest = keys
                .target_hmac(key_id, "owner", owner)
                .map_err(fail("owner digest unavailable"))?;
            by_digest.insert((key_id, hex::encode(digest)), owner);
        }
    }
    for (path, record) in erased {
        let Some(owner) = by_digest.get(&(record.key_id.as_str(), record.target_hmac.clone()))
        else {
            continue;
        };
        let body = record
            .to_bytes()
            .map_err(fail("invalid owner erasure record"))?;
        finish_erasure(
            db,
            keys,
            deletions,
            signing_deletions,
            path,
            &body,
            owner,
            &mut report,
        )
        .await?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::purge_ledger::FsPurgeLedger;
    use std::collections::BTreeMap;
    use tinycloud_core::{
        migrations::Migrator,
        models::{signing_key, signing_quota, space_retirement},
        sea_orm::{ActiveModelTrait, ActiveValue::Set, ConnectOptions, Database},
        sea_orm_migration::MigratorTrait,
        signing_keys::deletion_ledger::{SigningIntent, SigningLedgerKey, SigningRecord},
    };

    #[tokio::test]
    async fn owner_erasure_deletes_signing_rows_and_prunes_signing_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();

        let keys = LedgerKeys::new(
            "test".into(),
            BTreeMap::from([("test".into(), vec![21u8; 32])]),
        )
        .unwrap();
        let purge_ledger = FsPurgeLedger::new(dir.path().join("purge-ledger")).unwrap();
        let signing_deletions = Arc::new(
            SigningDeletionLedger::open(&dir.path().join("signing-deletions.jsonl")).unwrap(),
        );

        let owner_a = "did:pkh:eip155:1:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        let owner_b = "did:pkh:eip155:1:0x2222222222222222222222222222222222222222";

        for (op, owner) in [("op-a", owner_a), ("op-b", owner_b)] {
            signing_deletions
                .append(&SigningRecord::Intent(SigningIntent {
                    op: op.into(),
                    owner_did: owner.into(),
                    keys: vec![SigningLedgerKey {
                        key_path: "credentials/email".into(),
                        key_version: 1,
                        holder_did: None,
                    }],
                    deleted_at: "2026-12-17T00:00:00Z".into(),
                }))
                .unwrap();
            signing_deletions
                .append(&SigningRecord::committed(op))
                .unwrap();
        }

        signing_key::ActiveModel {
            owner_did: Set(owner_a.into()),
            key_path: Set("credentials/email".into()),
            purpose: Set("sd-jwt-kb/v1".into()),
            kind: Set("ed25519".into()),
            state: Set("active".into()),
            did_key: Set("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into()),
            public_key: Set(vec![1u8; 32]),
            sealed_seed: Set(Some(vec![2u8; 62])),
            key_version: Set(1),
            seal_format: Set(2),
            app_alias: Set(None),
            created_at: Set("2026-12-17T00:00:00Z".into()),
            updated_at: Set("2026-12-17T00:00:00Z".into()),
        }
        .insert(&db)
        .await
        .unwrap();

        signing_quota::ActiveModel {
            quota_key: Set("grant:root:email".into()),
            owner_did: Set(owner_a.into()),
            used_count: Set(1),
            expires_at: Set("2026-12-18T00:00:00Z".into()),
            updated_at: Set("2026-12-17T00:00:00Z".into()),
        }
        .insert(&db)
        .await
        .unwrap();

        let op_id = "01234567-89ab-4cde-8000-0123456789ab";
        let owner_digest = keys.target_hmac("test", "owner", owner_a).unwrap();
        let retired = keys
            .sign(
                "test",
                "owner",
                &owner_digest,
                op_id,
                "retired",
                OffsetDateTime::now_utc().unix_timestamp(),
            )
            .unwrap();
        let erased = keys
            .erasure_from_retirement(&retired, OffsetDateTime::now_utc().unix_timestamp())
            .unwrap();
        let erased_path = erased.object_key().unwrap();
        let erased_body = publish_erased(&purge_ledger, &keys, &erased).await.unwrap();
        space_retirement::ActiveModel {
            owner_hmac: Set(owner_digest),
            hmac_key_id: Set("test".into()),
            retirement_id: Set(op_id.into()),
            accepted_at: Set(OffsetDateTime::now_utc()),
        }
        .insert(&db)
        .await
        .unwrap();

        // While owner_a still has a signing_key row, pruning is gated.
        let mut gated_report = OwnerErasureReport::default();
        prune_if_eligible_with_signing(
            &db,
            &keys,
            None,
            Some(&signing_deletions),
            &erased_path,
            &erased_body,
            owner_a,
            &mut gated_report,
        )
        .await
        .unwrap();
        assert_eq!(gated_report.blocked_rows_present, 1);
        assert_eq!(gated_report.owners_pruned, 0);
        assert!(signing_deletions.owner_dids().unwrap().contains(owner_a));

        // Reconcile erases owner_a's signing_key + signing_quota rows and prunes its ledger entry.
        let records = BTreeMap::from([(erased_path, erased)]);
        let report = redelete_erased_owners_with_signing(
            &db,
            &keys,
            None,
            Some(&signing_deletions),
            &records,
        )
        .await
        .unwrap();
        assert_eq!(report.owners_rows_deleted, 1);
        assert_eq!(report.owners_pruned, 1);
        assert_eq!(report.blocked_rows_present, 0);
        assert_eq!(owner_signing_key_rows(&db, owner_a).await.unwrap(), 0);
        assert!(signing_quota::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .is_empty());

        let remaining_owners = signing_deletions.owner_dids().unwrap();
        assert!(!remaining_owners.contains(owner_a));
        assert!(remaining_owners.contains(owner_b));
    }
}
