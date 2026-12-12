// Holders in these tests use age X25519 identities, as escrow holders do.
#![allow(deprecated)]

use std::io::Read;
use std::sync::Arc;

use base64::Engine as _;
use sea_orm::{
    ColumnTrait, ConnectOptions, ConnectionTrait, Database, DatabaseConnection, EntityTrait,
    IntoActiveModel, QueryFilter,
};
use sea_orm_migration::MigratorTrait;
use tinycloud_at_rest_escrow::{wrap_share, EscrowBundle, HolderRecipient, SharePayload};

use super::*;
use crate::at_rest::store::{MemoryMirror, MAX_MIRROR_OBJECT};
use crate::models::{at_rest_escrow, at_rest_key, space_data_key};

const ROOT: [u8; 64] = [7; 64];
const NEW_ROOT: [u8; 64] = [9; 64];

async fn db() -> DatabaseConnection {
    let mut options = ConnectOptions::new("sqlite::memory:".to_string());
    options.max_connections(1).sqlx_logging(false);
    let db = Database::connect(options).await.unwrap();
    crate::migrations::Migrator::up(&db, None).await.unwrap();
    db
}

struct Holders {
    ids: Vec<age::x25519::Identity>,
    recipients: Vec<HolderRecipient>,
}

fn holders() -> Holders {
    let ids: Vec<_> = (0..3).map(|_| age::x25519::Identity::generate()).collect();
    let recipients = ["sam", "hunter", "safe"]
        .iter()
        .zip(&ids)
        .map(|(h, id)| HolderRecipient {
            holder: h.to_string(),
            recipient: id.to_public().to_string(),
        })
        .collect();
    Holders { ids, recipients }
}

impl Holders {
    /// What holder `i` gets from `age -d`.
    fn decrypt(&self, bundle: &EscrowBundle, i: usize) -> SharePayload {
        let armored = &bundle.shares[i].ciphertext;
        let decryptor =
            age::Decryptor::new_buffered(age::armor::ArmoredReader::new(armored.as_bytes()))
                .unwrap();
        let mut reader = decryptor
            .decrypt(std::iter::once(&self.ids[i] as &dyn age::Identity))
            .unwrap();
        let mut plain = Vec::new();
        reader.read_to_end(&mut plain).unwrap();
        bundle.open_share(&plain).unwrap()
    }
}

fn config(h: &Holders, pinned: Option<Efp>) -> KeyringConfig {
    KeyringConfig {
        provision: true,
        holders: h.recipients.clone(),
        recipient_policy: RecipientPolicy::AllowSoftware,
        pinned_efp: pinned,
        app_id: Some("app".into()),
        compose_hash: Some("compose".into()),
        require_mirror: true,
        allow_resplit_before_verify: false,
    }
}

async fn open(
    db: &DatabaseConnection,
    mirror: &Arc<MemoryMirror>,
    root: &[u8],
    config: KeyringConfig,
) -> Result<AtRestKeyring, AtRestError> {
    AtRestKeyring::open(AtRestStore::new(db.clone()), mirror.clone(), root, config).await
}

/// Holder `i` wraps their share to the keyring's current recovery key.
async fn submit(k: &AtRestKeyring, h: &Holders, i: usize) -> Result<ShareOutcome, ShareRefusal> {
    let view = k.escrow_view().await.unwrap().unwrap();
    let share = h.decrypt(&view.bundle, i);
    let wrapped = wrap_share(&view.recovery_recipient, &share).unwrap();
    k.submit_share(wrapped.as_bytes()).await
}

#[tokio::test]
async fn provision_then_reopen_with_same_root_serves_the_same_keys() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
    let dek = k.current_key("space-a").await.unwrap();
    assert_eq!(dek.id(), DekId::new(1));
    let nk = k.object_name_key().unwrap();
    // Mirror holds the sealed ARK and the escrow bundle.
    let names = mirror.names();
    assert!(names.iter().any(|n| n.starts_with(ARK_MIRROR_PREFIX)));
    assert!(names.iter().any(|n| n.contains("/escrow-")));
    drop(k);

    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
    assert_eq!(k.current_key("space-a").await.unwrap().bytes(), dek.bytes());
    assert_eq!(k.object_name_key().unwrap().bytes(), nk.bytes());
    assert_eq!(at_rest_key::Entity::find().all(&db).await.unwrap().len(), 1);
}

#[tokio::test]
async fn nothing_is_created_without_provisioning() {
    let (db, mirror) = (db().await, Arc::new(MemoryMirror::default()));
    let k = open(&db, &mirror, &ROOT, KeyringConfig::default())
        .await
        .unwrap();
    assert_eq!(k.state(), KeyringState::NotProvisioned);
    assert!(matches!(
        k.current_key("s").await,
        Err(DataKeyError::Locked)
    ));
    assert!(at_rest_key::Entity::find()
        .all(&db)
        .await
        .unwrap()
        .is_empty());
    assert!(mirror.names().is_empty());
}

#[tokio::test]
async fn data_keys_converge_are_bound_and_never_invented() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = Arc::new(open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap());
    // A second keyring on the same database stands in for another process.
    let other = Arc::new(open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap());
    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let k = if i % 2 == 0 { k.clone() } else { other.clone() };
            tokio::spawn(async move { k.current_key("space-a").await.unwrap() })
        })
        .collect();
    let keys: Vec<DataKey> = futures::future::join_all(tasks)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();
    assert!(keys
        .iter()
        .all(|key| key.id() == DekId::new(1) && key.bytes() == keys[0].bytes()));
    assert_eq!(
        space_data_key::Entity::find().all(&db).await.unwrap().len(),
        1
    );

    let b = k.current_key("space-b").await.unwrap();
    assert_ne!(b.bytes(), keys[0].bytes());
    assert!(matches!(
        k.key("space-a", DekId::new(2)).await,
        Err(DataKeyError::UnknownKey { dek_id }) if dek_id == DekId::new(2)
    ));
    assert!(matches!(
        k.key("space-a", DekId::new(u32::MAX)).await,
        Err(DataKeyError::UnknownKey { .. })
    ));

    // A wrapped DEK copied to another space fails authentication instead of
    // serving space-a's key for space-c.
    let row = space_data_key::Entity::find_by_id(("space-a".to_string(), 1))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    AtRestStore::new(db.clone())
        .insert_dek(space_data_key::Model {
            space: "space-c".into(),
            ..row
        })
        .await
        .unwrap();
    let fresh = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert!(matches!(
        fresh.key("space-c", DekId::new(1)).await,
        Err(DataKeyError::Backend(_))
    ));
}

#[tokio::test]
async fn new_root_boots_locked_and_two_shares_unlock_without_restart() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let dek = k.current_key("space-a").await.unwrap();
    let nk = k.object_name_key().unwrap();
    let efp = k.escrow_view().await.unwrap().unwrap().efp;
    drop(k);

    // New app id / KMS: a different root. Locked, not lost.
    let k = open(&db, &mirror, &NEW_ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    assert_eq!(k.state(), KeyringState::Locked);
    assert!(matches!(
        k.current_key("space-a").await,
        Err(DataKeyError::Locked)
    ));
    assert!(matches!(k.object_name_key(), Err(DataKeyError::Locked)));
    assert_eq!(k.gate(false).await, Err(GateRefusal::Locked));

    // One share does nothing.
    assert_eq!(
        submit(&k, &h, 2).await.unwrap(),
        ShareOutcome::Held {
            shares_held: vec![3]
        }
    );
    assert_eq!(k.state(), KeyringState::Locked);
    // A second distinct share recovers and reseals.
    assert_eq!(submit(&k, &h, 0).await.unwrap(), ShareOutcome::Unlocked);
    assert_eq!(k.state(), KeyringState::Unlocked);
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        dek.bytes()
    );
    assert_eq!(k.object_name_key().unwrap().bytes(), nk.bytes());
    drop(k);

    // Resealed under the new root: it now boots unlocked; the old root is locked out.
    let k = open(&db, &mirror, &NEW_ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
    assert_eq!(k.current_key("space-a").await.unwrap().bytes(), dek.bytes());
    let old = open(&db, &mirror, &ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    assert_eq!(old.state(), KeyringState::Locked);
}

#[tokio::test]
async fn locked_node_trusts_only_the_pinned_bundle() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let real = k.escrow_view().await.unwrap().unwrap();
    drop(k);

    // No pin: nothing to check shares against.
    let k = open(&db, &mirror, &NEW_ROOT, config(&h, None))
        .await
        .unwrap();
    assert!(k.escrow_view().await.unwrap().is_none());
    let share = h.decrypt(&real.bundle, 0);
    let wrapped = wrap_share(&k.intake.lock().await.identity.recipient(), &share).unwrap();
    assert!(matches!(
        k.submit_share(wrapped.as_bytes()).await,
        Err(ShareRefusal::NoBundle(_))
    ));

    // A pin that isn't the stored bundle (e.g. storage swapped the bundle).
    let k = open(&db, &mirror, &NEW_ROOT, config(&h, Some(Digest32([1; 32]))))
        .await
        .unwrap();
    assert!(k.escrow_view().await.unwrap().is_none());

    // Shares of a different ARK (another bundle) are refused before a slot.
    let k = open(&db, &mirror, &NEW_ROOT, config(&h, Some(real.efp)))
        .await
        .unwrap();
    let foreign = EscrowBundle::create(
        &Ark::generate(),
        ArkId::generate(),
        1,
        &h.recipients,
        RecipientPolicy::AllowSoftware,
    )
    .unwrap();
    let wrapped = wrap_share(
        &k.escrow_view().await.unwrap().unwrap().recovery_recipient,
        &h.decrypt(&foreign, 1),
    )
    .unwrap();
    assert!(matches!(
        k.submit_share(wrapped.as_bytes()).await,
        Err(ShareRefusal::Invalid(_))
    ));
    assert!(k
        .escrow_view()
        .await
        .unwrap()
        .unwrap()
        .shares_held
        .is_empty());
    // Junk and wrong-key age files too.
    assert!(k.submit_share(b"junk").await.is_err());
}

#[tokio::test]
async fn pitr_restore_without_ark_rows_recovers_from_the_mirror() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let dek = k.current_key("space-a").await.unwrap();
    drop(k);
    at_rest_key::Entity::delete_many().exec(&db).await.unwrap();

    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        dek.bytes()
    );
}

#[tokio::test]
async fn never_provisions_over_uncertainty() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    k.current_key("space-a").await.unwrap();
    drop(k);
    at_rest_key::Entity::delete_many().exec(&db).await.unwrap();

    // Mirror unreachable: fail, don't make a fresh ARK.
    mirror.set_failing(true);
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&h, None)).await,
        Err(AtRestError::Mirror(_))
    ));
    // Mirror empty but data keys exist: inconsistent, don't make a fresh ARK.
    mirror.set_failing(false);
    mirror.clear();
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&h, None)).await,
        Err(AtRestError::Inconsistent(_))
    ));
    assert!(at_rest_key::Entity::find()
        .all(&db)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn gate_requires_pinned_verified_escrow_for_the_configured_recipients() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let efp = k.escrow_view().await.unwrap().unwrap().efp;
    assert_eq!(
        k.gate(false).await,
        Err(GateRefusal::NotPinned {
            efp: efp.to_string()
        })
    );
    drop(k);

    let k = open(&db, &mirror, &ROOT, config(&h, Some(Digest32([2; 32]))))
        .await
        .unwrap();
    assert!(matches!(
        k.gate(false).await,
        Err(GateRefusal::PinMismatch { .. })
    ));
    drop(k);

    // Pinned but no ceremony yet.
    let k = open(&db, &mirror, &ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    assert_eq!(
        k.gate(false).await,
        Err(GateRefusal::NotVerified {
            efp: efp.to_string()
        })
    );

    // Ceremony test-unlock: two shares are held, the third verifies.
    assert_eq!(
        submit(&k, &h, 0).await.unwrap(),
        ShareOutcome::Held {
            shares_held: vec![1]
        }
    );
    assert_eq!(
        submit(&k, &h, 2).await.unwrap(),
        ShareOutcome::Held {
            shares_held: vec![1, 3]
        }
    );
    assert_eq!(
        submit(&k, &h, 1).await.unwrap(),
        ShareOutcome::Verified { efp }
    );
    assert_eq!(k.gate(false).await, Ok(GatePass::Verified { efp }));
    assert!(k.escrow_view().await.unwrap().unwrap().verified);
    assert_eq!(
        k.verification_record().await.unwrap().map(|r| r.efp),
        Some(efp)
    );
    let record = at_rest_escrow::Entity::find_by_id(efp.to_string())
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .record
        .unwrap();
    let parsed: VerificationRecord = serde_json::from_str(&record).unwrap();
    assert_eq!(parsed.app_id.as_deref(), Some("app"));
    drop(k);

    // A record edited in storage no longer verifies.
    let mut forged: serde_json::Value = serde_json::from_str(&record).unwrap();
    forged["verified_at"] = serde_json::json!("2030-01-01T00:00:00Z");
    AtRestStore::new(db.clone())
        .save_record(&efp.to_string(), forged.to_string())
        .await
        .unwrap();
    let k = open(&db, &mirror, &ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    assert!(matches!(
        k.gate(false).await,
        Err(GateRefusal::NotVerified { .. })
    ));
    // A record this node can't read (a newer format) is not "unverified":
    // the operator must fix the node, not re-run the ceremony.
    let mut newer: serde_json::Value = serde_json::from_str(&record).unwrap();
    newer["version"] = serde_json::json!(2);
    AtRestStore::new(db.clone())
        .save_record(&efp.to_string(), newer.to_string())
        .await
        .unwrap();
    assert!(matches!(
        k.gate(false).await,
        Err(GateRefusal::Unavailable(e)) if e.contains("version 2")
    ));
    AtRestStore::new(db.clone())
        .save_record(&efp.to_string(), record)
        .await
        .unwrap();
    assert_eq!(k.gate(false).await, Ok(GatePass::Verified { efp }));
    drop(k);

    // New recipients in config: the node never re-splits on its own, with
    // or without the pin. Nothing is written.
    let changed = holders();
    for pin in [None, Some(efp)] {
        assert!(matches!(
            open(&db, &mirror, &ROOT, config(&changed, pin)).await,
            Err(AtRestError::EscrowHoldersChanged)
        ));
    }
    let bundles = at_rest_escrow::Entity::find().all(&db).await.unwrap();
    assert_eq!(bundles.len(), 1);
}

#[tokio::test]
async fn two_nodes_with_different_holders_never_flip_the_escrow() {
    let (db, mirror) = (db().await, Arc::new(MemoryMirror::default()));
    let (ha, hb) = (holders(), holders());
    let a = open(&db, &mirror, &ROOT, config(&ha, None)).await.unwrap();
    let efp = a.escrow_view().await.unwrap().unwrap().efp;
    // A second node configured with other holders refuses to boot.
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&hb, None)).await,
        Err(AtRestError::EscrowHoldersChanged)
    ));
    // Read paths are read-only: any number of them change nothing.
    let escrow_objects = || {
        mirror
            .names()
            .iter()
            .filter(|n| n.contains("/escrow-"))
            .count()
    };
    let before = escrow_objects();
    for _ in 0..10 {
        assert_eq!(a.escrow_view().await.unwrap().unwrap().efp, efp);
        assert!(a.verification_record().await.unwrap().is_none());
        let _ = a.gate(false).await;
    }
    assert_eq!(
        at_rest_escrow::Entity::find().all(&db).await.unwrap().len(),
        1
    );
    assert_eq!(escrow_objects(), before);
}

/// Run the ceremony test-unlock on an unlocked keyring.
async fn verify_escrow(k: &AtRestKeyring, h: &Holders) -> Efp {
    for i in 0..3 {
        submit(k, h, i).await.unwrap();
    }
    let view = k.escrow_view().await.unwrap().unwrap();
    assert!(view.verified);
    view.efp
}

#[tokio::test]
async fn a_restore_before_the_escrow_or_record_needs_no_new_ceremony() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let efp = verify_escrow(&k, &h).await;
    drop(k);

    // Before the record: it comes back from the mirror (its MAC verifies).
    at_rest_escrow::Entity::update_many()
        .col_expr(
            at_rest_escrow::Column::Record,
            sea_orm::sea_query::Expr::value(Option::<String>::None),
        )
        .exec(&db)
        .await
        .unwrap();
    let k = open(&db, &mirror, &ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    assert_eq!(k.gate(false).await, Ok(GatePass::Verified { efp }));
    drop(k);

    // Before the escrow row, pinned and unpinned: the same bundle and its
    // record come back; no new split.
    for pin in [Some(efp), None] {
        at_rest_escrow::Entity::delete_many()
            .exec(&db)
            .await
            .unwrap();
        let k = open(&db, &mirror, &ROOT, config(&h, pin)).await.unwrap();
        let view = k.escrow_view().await.unwrap().unwrap();
        assert_eq!((view.efp, view.verified), (efp, true), "pin {pin:?}");
        assert_eq!(
            at_rest_escrow::Entity::find().all(&db).await.unwrap().len(),
            1
        );
    }

    // A forged record in the mirror proves nothing: unpinned, a new bundle.
    at_rest_escrow::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    let name = format!("{MIRROR_PREFIX}record-{efp}.json");
    let mut forged: serde_json::Value =
        serde_json::from_slice(&mirror.get(&name).await.unwrap().unwrap()).unwrap();
    forged["verified_at"] = serde_json::json!("2030-01-01T00:00:00Z");
    mirror
        .put(&name, serde_json::to_vec(&forged).unwrap())
        .await
        .unwrap();
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let view = k.escrow_view().await.unwrap().unwrap();
    assert_ne!(view.efp, efp);
    assert!(!view.verified);
}

#[tokio::test]
async fn a_mirrored_row_picked_for_its_chain_never_brings_its_seal() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    k.rotate_ark().await.unwrap();
    drop(k);
    let gen1 = AtRestStore::new(db.clone()).keys().await.unwrap()[0].clone();
    // The database lost generation 1's chain; the mirror has it, next to
    // junk seal bytes.
    set_chain(&db, 1, None).await;
    let name = ark_mirror_name(1, &hex::encode(&gen1.ark_id));
    let mut obj: serde_json::Value =
        serde_json::from_slice(&mirror.get(&name).await.unwrap().unwrap()).unwrap();
    obj["sealed"] = serde_json::json!(base64::engine::general_purpose::STANDARD.encode([7; 60]));
    mirror
        .put(&name, serde_json::to_vec(&obj).unwrap())
        .await
        .unwrap();

    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
    let rows = AtRestStore::new(db.clone()).keys().await.unwrap();
    assert_eq!(
        rows[0].sealed, gen1.sealed,
        "the database keeps its own seal"
    );
    assert_eq!(
        rows[0].chain, gen1.chain,
        "the authenticated chain is restored"
    );
}

#[tokio::test]
async fn a_stale_chain_on_the_newest_generation_is_cleared_not_a_permanent_conflict() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    drop(k);
    set_chain(&db, 1, Some(vec![0x33; 60])).await;
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let rows = AtRestStore::new(db.clone()).keys().await.unwrap();
    assert_eq!(chain_of(&rows, 1), None);
    assert_eq!(k.rotate_ark().await.unwrap(), 2);

    // Garbage chained after boot: an explicit, retryable error, then success.
    set_chain(&db, 2, Some(vec![0x33; 60])).await;
    assert!(matches!(
        k.rotate_ark().await,
        Err(AtRestError::Inconsistent(why)) if why.contains("retry")
    ));
    assert_eq!(k.rotate_ark().await.unwrap(), 3);
}

#[tokio::test]
async fn software_holders_need_the_opt_in_to_escrow_and_to_pass_the_gate() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let hardware_only = |pinned| KeyringConfig {
        recipient_policy: RecipientPolicy::HardwareOnly,
        ..config(&h, pinned)
    };
    // Hardware-only config with X25519 holders: no escrow is made.
    assert!(matches!(
        open(&db, &mirror, &ROOT, hardware_only(None)).await,
        Err(AtRestError::Escrow(_))
    ));
    // Escrowed and verified under the opt-in...
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let efp = k.escrow_view().await.unwrap().unwrap().efp;
    drop(k);
    let k = open(&db, &mirror, &ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    for i in 0..3 {
        submit(&k, &h, i).await.unwrap();
    }
    assert_eq!(k.gate(false).await, Ok(GatePass::Verified { efp }));
    drop(k);
    // ...still doesn't open the gate once the opt-in is removed.
    let k = open(&db, &mirror, &ROOT, hardware_only(Some(efp)))
        .await
        .unwrap();
    assert_eq!(k.gate(false).await, Err(GateRefusal::SoftwareRecipients));
}

#[tokio::test]
async fn self_host_without_escrow_needs_the_explicit_acknowledgement() {
    let (db, mirror) = (db().await, Arc::new(MemoryMirror::default()));
    let config = KeyringConfig {
        provision: true,
        ..Default::default()
    };
    let k = open(&db, &mirror, &ROOT, config).await.unwrap();
    assert_eq!(k.gate(false).await, Err(GateRefusal::NoEscrow));
    assert_eq!(k.gate(true).await, Ok(GatePass::Unescrowed));
    assert!(k.escrow_view().await.unwrap().is_none());
    assert!(at_rest_escrow::Entity::find()
        .all(&db)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn rotation_keeps_old_generations_and_survives_recovery() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let old = k.current_key("space-a").await.unwrap();
    let nk = k.object_name_key().unwrap();
    assert_eq!(k.rotate_ark().await.unwrap(), 2);
    // Old DEK still served; a new space wraps under generation 2; NK pinned to gen 1.
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        old.bytes()
    );
    k.current_key("space-b").await.unwrap();
    let b_row = space_data_key::Entity::find_by_id(("space-b".to_string(), 1))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(b_row.generation, 2);
    assert_eq!(k.object_name_key().unwrap().bytes(), nk.bytes());
    let view = k.escrow_view().await.unwrap().unwrap();
    assert_eq!(view.generation, 2);
    assert!(!view.verified);
    drop(k);

    // Escrow of generation 2 alone recovers both generations on a new root.
    let k = open(&db, &mirror, &NEW_ROOT, config(&h, Some(view.efp)))
        .await
        .unwrap();
    assert_eq!(k.state(), KeyringState::Locked);
    submit(&k, &h, 0).await.unwrap();
    assert_eq!(submit(&k, &h, 1).await.unwrap(), ShareOutcome::Unlocked);
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        old.bytes()
    );
    assert_eq!(k.object_name_key().unwrap().bytes(), nk.bytes());
    assert_eq!(at_rest_key::Entity::find().all(&db).await.unwrap().len(), 2);
}

#[tokio::test]
async fn junk_never_spends_the_share_budget() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    // Any amount of junk, or shares of another escrow, is refused but free.
    let foreign = EscrowBundle::create(
        &Ark::generate(),
        ArkId::generate(),
        1,
        &h.recipients,
        RecipientPolicy::AllowSoftware,
    )
    .unwrap();
    let recipient = k.escrow_view().await.unwrap().unwrap().recovery_recipient;
    for _ in 0..3 * SHARE_BURST {
        assert!(matches!(
            k.submit_share(b"junk").await,
            Err(ShareRefusal::Invalid(_))
        ));
        let wrapped = wrap_share(&recipient, &h.decrypt(&foreign, 0)).unwrap();
        assert!(matches!(
            k.submit_share(wrapped.as_bytes()).await,
            Err(ShareRefusal::Invalid(_))
        ));
    }
    // A genuine share still goes through after the junk...
    assert!(matches!(
        submit(&k, &h, 0).await,
        Ok(ShareOutcome::Held { .. })
    ));
    // ...and only genuine submissions count against the per-boot budget.
    for _ in 1..SHARE_BURST {
        submit(&k, &h, 0).await.unwrap();
    }
    assert!(matches!(
        submit(&k, &h, 0).await,
        Err(ShareRefusal::RateLimited)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_concurrent_writers_converge_on_one_row_each() {
    let Some(pg) = crate::test_support::PostgresTestSchema::new(
        "postgres_concurrent_writers_converge_on_one_row_each",
    )
    .await
    else {
        return;
    };
    let (mirror, h) = (Arc::new(MemoryMirror::default()), holders());
    // Two processes booting at once against the same database (pool of 4).
    let (a, b) = tokio::join!(
        open(&pg.conn, &mirror, &ROOT, config(&h, None)),
        open(&pg.conn, &mirror, &ROOT, config(&h, None)),
    );
    let (a, b) = (Arc::new(a.unwrap()), Arc::new(b.unwrap()));
    assert_eq!(
        at_rest_key::Entity::find()
            .all(&pg.conn)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        a.object_name_key().unwrap().bytes(),
        b.object_name_key().unwrap().bytes()
    );

    let tasks: Vec<_> = (0..16)
        .map(|i| {
            let k = if i % 2 == 0 { a.clone() } else { b.clone() };
            tokio::spawn(async move { k.current_key(&format!("space-{}", i % 4)).await.unwrap() })
        })
        .collect();
    let keys: Vec<DataKey> = futures::future::join_all(tasks)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();
    for (i, key) in keys.iter().enumerate() {
        assert_eq!(key.id(), DekId::new(1));
        assert_eq!(key.bytes(), keys[i % 4].bytes(), "space-{} diverged", i % 4);
    }
    assert_eq!(
        space_data_key::Entity::find()
            .all(&pg.conn)
            .await
            .unwrap()
            .len(),
        4
    );

    // Store conflicts keep the first row, deterministically, on PG too.
    store_conflicts_keep_the_first_row(&pg.conn).await;

    // Concurrent re-splits of one generation leave exactly one active bundle.
    let store = AtRestStore::new(pg.conn.clone());
    for round in 0..50 {
        let row = |n: u8| at_rest_escrow::Model {
            efp: format!("{round:04}-{n}"),
            generation: 1,
            bundle: "{}".into(),
            active: true,
            record: None,
            created_at: now_rfc3339(),
        };
        let (x, y) = tokio::join!(store.activate_escrow(row(1)), store.activate_escrow(row(2)));
        x.unwrap();
        y.unwrap();
        let active = at_rest_escrow::Entity::find()
            .all(&pg.conn)
            .await
            .unwrap()
            .into_iter()
            .filter(|b| b.generation == 1 && b.active)
            .count();
        assert_eq!(active, 1, "round {round}");
    }
}

/// Both conflict branches return `Ok` and keep the first row; a rotation
/// onto an existing generation writes nothing.
async fn store_conflicts_keep_the_first_row(db: &DatabaseConnection) {
    let store = AtRestStore::new(db.clone());
    let key = |ark_id: u8, generation: i32| at_rest_key::Model {
        generation,
        ark_id: vec![ark_id; 16],
        w_label: W_LABEL.into(),
        sealed: vec![ark_id; 60],
        chain: None,
        created_at: now_rfc3339(),
    };
    let gen1 = store.keys().await.unwrap()[0].clone();
    store.insert_key(key(0xee, 1)).await.unwrap();
    assert_eq!(store.keys().await.unwrap()[0], gen1);

    let dek = |wrapped: u8| space_data_key::Model {
        space: "conflict".into(),
        dek_id: 1,
        generation: 1,
        wrapped: vec![wrapped; 60],
        created_at: now_rfc3339(),
    };
    store.insert_dek(dek(1)).await.unwrap();
    store.insert_dek(dek(2)).await.unwrap();
    assert_eq!(
        store.dek("conflict", 1).await.unwrap().unwrap().wrapped,
        vec![1; 60]
    );

    // Generation 1 exists: rotating "to" it writes neither row nor chain.
    let before = store.keys().await.unwrap();
    assert!(!store.rotate(key(0xdd, 1), vec![1; 60]).await.unwrap());
    assert_eq!(store.keys().await.unwrap(), before);
}

#[tokio::test]
async fn sqlite_store_conflicts_keep_the_first_row() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    store_conflicts_keep_the_first_row(&db).await;
}

async fn set_chain(db: &DatabaseConnection, generation: i32, chain: Option<Vec<u8>>) {
    at_rest_key::Entity::update_many()
        .col_expr(at_rest_key::Column::Chain, chain.into())
        .filter(at_rest_key::Column::Generation.eq(generation))
        .exec(db)
        .await
        .unwrap();
}

fn chain_of(rows: &[at_rest_key::Model], generation: i32) -> Option<Vec<u8>> {
    rows.iter()
        .find(|r| r.generation == generation)
        .unwrap()
        .chain
        .clone()
}

#[tokio::test]
async fn a_missing_or_foreign_chain_is_rebuilt_under_the_same_root() {
    for broken in [None, Some(vec![0x5a; 60])] {
        let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
        let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
        let old = k.current_key("space-a").await.unwrap();
        k.rotate_ark().await.unwrap();
        let efp = k.escrow_view().await.unwrap().unwrap().efp;
        drop(k);
        // A crash or a stale writer left generation 1 without a usable
        // chain, and the mirror has no better copy.
        set_chain(&db, 1, broken.clone()).await;
        mirror.remove_prefix(ARK_MIRROR_PREFIX);

        let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
        assert_eq!(k.state(), KeyringState::Unlocked);
        let rows = AtRestStore::new(db.clone()).keys().await.unwrap();
        let rebuilt = chain_of(&rows, 1).expect("chain rebuilt");
        assert_ne!(Some(rebuilt), broken);
        drop(k);

        // The rebuilt chain is what recovery under a new root relies on.
        let k = open(&db, &mirror, &NEW_ROOT, config(&h, Some(efp)))
            .await
            .unwrap();
        submit(&k, &h, 0).await.unwrap();
        assert_eq!(submit(&k, &h, 2).await.unwrap(), ShareOutcome::Unlocked);
        assert_eq!(
            k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
            old.bytes()
        );
    }
}

#[tokio::test]
async fn recovery_fails_loudly_on_a_broken_chain_or_missing_generation() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    k.current_key("space-a").await.unwrap();
    k.rotate_ark().await.unwrap();
    let efp = k.escrow_view().await.unwrap().unwrap().efp;
    drop(k);
    set_chain(&db, 1, None).await;
    mirror.remove_prefix(ARK_MIRROR_PREFIX);

    // Under a new root nothing can rebuild the chain: two valid shares are
    // refused with the reason, and the node stays locked.
    let k = open(&db, &mirror, &NEW_ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    submit(&k, &h, 0).await.unwrap();
    assert!(matches!(
        submit(&k, &h, 1).await,
        Err(ShareRefusal::Keyring(AtRestError::Inconsistent(_)))
    ));
    assert_eq!(k.state(), KeyringState::Locked);

    // Generation 1 deleted after boot: an error, not a panic. The two
    // valid shares stay held, so any submission retries the unlock.
    at_rest_key::Entity::delete_by_id(1)
        .exec(&db)
        .await
        .unwrap();
    assert!(matches!(
        submit(&k, &h, 0).await,
        Err(ShareRefusal::Keyring(AtRestError::Inconsistent(_)))
    ));
    assert_eq!(k.state(), KeyringState::Locked);
}

#[tokio::test]
async fn a_stale_node_cannot_rotate_over_another_nodes_rotation() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let a = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let b = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let old = a.current_key("space-a").await.unwrap();
    assert_eq!(a.rotate_ark().await.unwrap(), 2);
    let chain = chain_of(&AtRestStore::new(db.clone()).keys().await.unwrap(), 1);

    // B still believes generation 1 is newest.
    assert!(matches!(
        b.rotate_ark().await,
        Err(AtRestError::Conflict(_))
    ));
    let rows = AtRestStore::new(db.clone()).keys().await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(chain_of(&rows, 1), chain, "A's chain is untouched");
    // B reloaded A's generation: new spaces wrap under generation 2.
    b.current_key("space-b").await.unwrap();
    assert_eq!(
        AtRestStore::new(db.clone())
            .dek("space-b", 1)
            .await
            .unwrap()
            .unwrap()
            .generation,
        2
    );
    assert_eq!(b.rotate_ark().await.unwrap(), 3);
    let efp = b.escrow_view().await.unwrap().unwrap().efp;
    drop((a, b));

    // Generation 3's escrow alone recovers every generation.
    let k = open(&db, &mirror, &NEW_ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    submit(&k, &h, 1).await.unwrap();
    assert_eq!(submit(&k, &h, 2).await.unwrap(), ShareOutcome::Unlocked);
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        old.bytes()
    );
}

#[tokio::test]
async fn data_keys_survive_a_restore_to_before_they_were_created() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let a = k.current_key("space-a").await.unwrap();
    // Mirror names don't reveal the space.
    assert!(mirror.names().iter().all(|n| !n.contains("space-a")));
    drop(k);
    space_data_key::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();

    // The restored database lacks the row; objects sealed under it remain.
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        a.bytes()
    );
    space_data_key::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert_eq!(k.current_key("space-a").await.unwrap().bytes(), a.bytes());
    drop(k);

    // A different DEK under the same id would strand every object sealed
    // under the mirrored one: refused, and the mirror is not overwritten.
    space_data_key::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    let keys = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let gen = &keys.keys().unwrap();
    let (g, newest) = gen.newest();
    let (wrapped, _) = new_dek(&newest.kek, "space-a", DekId::new(1), g, &newest.ark_id);
    AtRestStore::new(db.clone())
        .insert_dek(space_data_key::Model {
            space: "space-a".into(),
            dek_id: 1,
            generation: g as i32,
            wrapped,
            created_at: now_rfc3339(),
        })
        .await
        .unwrap();
    assert!(matches!(
        keys.current_key("space-a").await,
        Err(DataKeyError::Backend(_))
    ));
    space_data_key::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert_eq!(k.current_key("space-a").await.unwrap().bytes(), a.bytes());
}

/// TC-887 S3: inside `write_locked` (the invoke write lock and transaction)
/// the keyring never writes: a key that would need restoring or creating is
/// `NotPrepared`, with no row inserted.
#[tokio::test]
async fn under_the_write_lock_keys_are_only_looked_up() {
    use crate::at_rest::write_locked;
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    k.current_key("space-a").await.unwrap();
    drop(k);
    space_data_key::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    let rows = || async { space_data_key::Entity::find().all(&db).await.unwrap().len() };

    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert!(matches!(
        write_locked(k.key("space-a", DekId::new(1))).await,
        Err(DataKeyError::NotPrepared)
    ));
    assert!(matches!(
        write_locked(k.current_key("space-a")).await,
        Err(DataKeyError::NotPrepared)
    ));
    assert!(matches!(
        write_locked(k.current_key("space-new")).await,
        Err(DataKeyError::NotPrepared)
    ));
    assert_eq!(rows().await, 0, "nothing is written under the lock");
}

#[tokio::test]
async fn escrow_rows_or_any_mirror_object_block_provisioning() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    at_rest_key::Entity::delete_many().exec(&db).await.unwrap();
    mirror.remove_prefix(ARK_MIRROR_PREFIX);
    // Only escrow rows and escrow mirror objects are left.
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&h, None)).await,
        Err(AtRestError::Inconsistent(_))
    ));
    at_rest_escrow::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    // Only a mirror object is left.
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&h, None)).await,
        Err(AtRestError::Inconsistent(_))
    ));
    assert!(at_rest_key::Entity::find()
        .all(&db)
        .await
        .unwrap()
        .is_empty());
}

/// Plant an unauthenticated ARK row in the mirror, as a bucket writer could.
async fn plant_ark(mirror: &MemoryMirror, generation: u32) {
    let ark_id = ArkId::generate();
    let forged = MirroredArk {
        version: 1,
        generation,
        ark_id: hex::encode(ark_id.0),
        w_label: W_LABEL.into(),
        sealed: base64::engine::general_purpose::STANDARD.encode([0x41; 60]),
        chain: Some(base64::engine::general_purpose::STANDARD.encode([0x42; 60])),
        created_at: now_rfc3339(),
    };
    mirror
        .put(
            &ark_mirror_name(generation, &hex::encode(ark_id.0)),
            serde_json::to_vec(&forged).unwrap(),
        )
        .await
        .unwrap();
}

/// Junk the parser must skip: not JSON, a newer format, and oversized.
async fn plant_junk(mirror: &MemoryMirror) {
    mirror
        .put(&format!("{ARK_MIRROR_PREFIX}zzz.json"), b"<html>".to_vec())
        .await
        .unwrap();
    let newer = serde_json::json!({"version": 2, "generation": 1});
    mirror
        .put(
            &ark_mirror_name(1, &"f".repeat(32)),
            serde_json::to_vec(&newer).unwrap(),
        )
        .await
        .unwrap();
    mirror
        .put(
            &ark_mirror_name(1, &"e".repeat(32)),
            vec![b' '; MAX_MIRROR_OBJECT + 1],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn forged_gapped_or_junk_mirror_rows_never_lock_or_stop_a_healthy_node() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let dek = k.current_key("space-a").await.unwrap();
    let efp = k.escrow_view().await.unwrap().unwrap().efp;
    drop(k);
    plant_ark(&mirror, 2).await; // forged next generation
    plant_ark(&mirror, 4).await; // gap: no generation 3
    plant_junk(&mirror).await;

    for _ in 0..2 {
        let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
        assert_eq!(k.state(), KeyringState::Unlocked);
        assert_eq!(k.current_key("space-a").await.unwrap().bytes(), dek.bytes());
        let gens: Vec<i32> = AtRestStore::new(db.clone())
            .keys()
            .await
            .unwrap()
            .iter()
            .map(|r| r.generation)
            .collect();
        assert_eq!(gens, vec![1], "nothing unauthenticated was stored");
    }

    // A new root still waits for the real generation and recovers with it.
    let k = open(&db, &mirror, &NEW_ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    assert_eq!(k.state(), KeyringState::Locked);
    submit(&k, &h, 0).await.unwrap();
    assert_eq!(submit(&k, &h, 1).await.unwrap(), ShareOutcome::Unlocked);
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        dek.bytes()
    );
}

#[tokio::test]
async fn an_empty_database_takes_back_only_authenticated_mirror_rows() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let dek = k.current_key("space-a").await.unwrap();
    k.rotate_ark().await.unwrap();
    let efp = k.escrow_view().await.unwrap().unwrap().efp;
    drop(k);
    plant_ark(&mirror, 3).await;
    plant_junk(&mirror).await;

    // A restore to before any key row, same root: generations 1 and 2 come
    // back (they authenticate); the forged generation 3 doesn't.
    at_rest_key::Entity::delete_many().exec(&db).await.unwrap();
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        dek.bytes()
    );
    assert_eq!(at_rest_key::Entity::find().all(&db).await.unwrap().len(), 2);
    drop(k);

    // The same restore under a new root: nothing authenticates until the
    // pinned escrow's shares do; then the rows are stored, resealed.
    at_rest_key::Entity::delete_many().exec(&db).await.unwrap();
    let k = open(&db, &mirror, &NEW_ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    assert_eq!(k.state(), KeyringState::Locked);
    assert!(at_rest_key::Entity::find()
        .all(&db)
        .await
        .unwrap()
        .is_empty());
    submit(&k, &h, 2).await.unwrap();
    assert_eq!(submit(&k, &h, 0).await.unwrap(), ShareOutcome::Unlocked);
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        dek.bytes()
    );
    assert_eq!(at_rest_key::Entity::find().all(&db).await.unwrap().len(), 2);
    drop(k);
    let k = open(&db, &mirror, &NEW_ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);

    // Only junk and no rows at all: fail closed, never provision over it.
    let (db, mirror) = (self::db().await, Arc::new(MemoryMirror::default()));
    plant_junk(&mirror).await;
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&h, None)).await,
        Err(AtRestError::Inconsistent(_))
    ));
    assert!(at_rest_key::Entity::find()
        .all(&db)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn a_mirrored_data_key_for_another_space_is_never_stored() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let a = k.current_key("space-a").await.unwrap();
    // A bucket writer copies space-a's mirrored DEK to space-b's name.
    let keys = k.keys().unwrap();
    let a_name = dek_mirror_name(&keys.dek_tag.tag("space-a"), 1);
    let b_name = dek_mirror_name(&keys.dek_tag.tag("space-b"), 1);
    let copied = mirror.get(&a_name).await.unwrap().unwrap();
    mirror.put(&b_name, copied.clone()).await.unwrap();

    // It doesn't authenticate for space-b: never stored, never replaced,
    // and space-b fails closed rather than getting a new key over it.
    let unavailable = |r: Result<DataKey, DataKeyError>| {
        matches!(r, Err(DataKeyError::Backend(e))
            if matches!(e.downcast_ref::<AtRestError>(), Some(AtRestError::DekUnavailable(_))))
    };
    assert!(unavailable(k.key("space-b", DekId::new(1)).await));
    assert!(unavailable(k.current_key("space-b").await));
    assert!(AtRestStore::new(db.clone())
        .dek("space-b", 1)
        .await
        .unwrap()
        .is_none());
    assert_eq!(mirror.get(&b_name).await.unwrap().unwrap(), copied);
    assert_eq!(k.current_key("space-a").await.unwrap().bytes(), a.bytes());
}

/// The round-3 correctness probe D1: a restore before generation 2, plus
/// one failed read of the genuine generation-2 object at boot, used to
/// replace space-x's data key and overwrite its only copy.
#[tokio::test]
async fn a_mirrored_data_key_under_an_unloaded_generation_is_never_replaced() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    k.rotate_ark().await.unwrap();
    let original = k.current_key("space-x").await.unwrap();
    let keys = k.keys().unwrap();
    let dek_name = dek_mirror_name(&keys.dek_tag.tag("space-x"), 1);
    let gen2 = AtRestStore::new(db.clone()).keys().await.unwrap()[1].clone();
    let gen2_name = ark_mirror_name(2, &hex::encode(&gen2.ark_id));
    drop((k, keys));
    let mirrored = mirror.get(&dek_name).await.unwrap().unwrap();

    // The restore: generation 2, its escrow and space-x's DEK row are gone.
    at_rest_key::Entity::delete_by_id(2)
        .exec(&db)
        .await
        .unwrap();
    at_rest_escrow::Entity::delete_many()
        .filter(at_rest_escrow::Column::Generation.eq(2))
        .exec(&db)
        .await
        .unwrap();
    space_data_key::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    // One boot where the genuine generation-2 object can't be read.
    mirror.set_unreadable(&gen2_name, true);
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert_eq!(k.keys().unwrap().newest().0, 1);
    for _ in 0..2 {
        assert!(matches!(
            k.current_key("space-x").await,
            Err(DataKeyError::Backend(e))
                if matches!(e.downcast_ref::<AtRestError>(), Some(AtRestError::DekUnavailable(why)) if why.contains("hasn't loaded"))
        ));
    }
    assert_eq!(mirror.get(&dek_name).await.unwrap().unwrap(), mirrored);
    assert!(space_data_key::Entity::find()
        .all(&db)
        .await
        .unwrap()
        .is_empty());
    drop(k);

    // The object is readable again: generation 2 and the original key are back.
    mirror.set_unreadable(&gen2_name, false);
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert_eq!(k.keys().unwrap().newest().0, 2);
    assert_eq!(
        k.current_key("space-x").await.unwrap().bytes(),
        original.bytes()
    );
}

#[tokio::test]
async fn a_wrong_holder_is_fixed_only_before_the_ceremony_and_with_a_fresh_root_key() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let wrong = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let old = wrong.escrow_view().await.unwrap().unwrap().bundle;
    drop(wrong);
    let old_keys = at_rest_key::Entity::find().all(&db).await.unwrap();
    let old_escrow = at_rest_escrow::Entity::find().all(&db).await.unwrap();
    let fixed = holders();
    let allow = |h: &Holders| KeyringConfig {
        allow_resplit_before_verify: true,
        ..config(h, None)
    };
    // Without the flag a holder change is refused, as before.
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&fixed, None)).await,
        Err(AtRestError::EscrowHoldersChanged)
    ));
    // With it, unverified and nothing sealed: a fresh ARK, split for the
    // new holders.
    let k = open(&db, &mirror, &ROOT, allow(&fixed)).await.unwrap();
    let new = k.escrow_view().await.unwrap().unwrap().bundle;
    assert_ne!(new.fingerprint(), old.fingerprint());
    assert_ne!(new.ark_id, old.ark_id);
    // The removed holder's old share, with any other old share, rebuilds
    // only the retired ARK, never the one now escrowed.
    let old_ark = old
        .recover(&h.decrypt(&old, 1), &h.decrypt(&old, 0))
        .unwrap();
    let new_ark = new
        .recover(&fixed.decrypt(&new, 0), &fixed.decrypt(&new, 2))
        .unwrap();
    assert_ne!(old_ark.expose(), new_ark.expose());
    // The old ARK's copy, bundle and record objects are gone from the mirror.
    let old_hex = hex::encode(old.ark_id.0);
    let names = mirror.list(MIRROR_PREFIX).await.unwrap();
    assert!(!names
        .iter()
        .any(|n| n.starts_with(ARK_MIRROR_PREFIX) && n.contains(&old_hex)));
    assert!(!names.contains(&escrow_mirror_name(&old.fingerprint().to_string())));
    drop(k);

    // A database restored to before the re-split never brings the old ARK
    // back: its rows are dropped and the fresh ARK comes from the mirror.
    at_rest_escrow::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    at_rest_key::Entity::delete_many().exec(&db).await.unwrap();
    at_rest_key::Entity::insert_many(old_keys.into_iter().map(IntoActiveModel::into_active_model))
        .exec(&db)
        .await
        .unwrap();
    at_rest_escrow::Entity::insert_many(
        old_escrow
            .into_iter()
            .map(IntoActiveModel::into_active_model),
    )
    .exec(&db)
    .await
    .unwrap();
    let k = open(&db, &mirror, &ROOT, config(&fixed, None))
        .await
        .unwrap();
    assert_eq!(
        k.escrow_view().await.unwrap().unwrap().bundle.ark_id,
        new.ark_id
    );
    assert!(at_rest_key::Entity::find()
        .all(&db)
        .await
        .unwrap()
        .iter()
        .all(|r| r.ark_id == new.ark_id.0));

    // Once verified, the flag no longer helps.
    verify_escrow(&k, &fixed).await;
    drop(k);
    assert!(matches!(
        open(&db, &mirror, &ROOT, allow(&h)).await,
        Err(AtRestError::EscrowHoldersChanged)
    ));
    // Nor when the database lost the record but the mirror still has it.
    at_rest_escrow::Entity::update_many()
        .col_expr(
            at_rest_escrow::Column::Record,
            sea_orm::sea_query::Expr::value(Option::<String>::None),
        )
        .exec(&db)
        .await
        .unwrap();
    assert!(matches!(
        open(&db, &mirror, &ROOT, allow(&h)).await,
        Err(AtRestError::EscrowHoldersChanged)
    ));

    // Unverified, but a data key exists (data may be sealed): refused,
    // also when only the mirror still has it.
    let (db, mirror) = (self::db().await, Arc::new(MemoryMirror::default()));
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    k.current_key("space-a").await.unwrap();
    drop(k);
    assert!(matches!(
        open(&db, &mirror, &ROOT, allow(&fixed)).await,
        Err(AtRestError::EscrowHoldersChanged)
    ));
    space_data_key::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    assert!(matches!(
        open(&db, &mirror, &ROOT, allow(&fixed)).await,
        Err(AtRestError::EscrowHoldersChanged)
    ));
}

/// The database lost its escrow rows and the configured holders changed:
/// the ARK must not get a second split for other holders.
#[tokio::test]
async fn an_ark_never_gets_a_second_bundle_for_other_holders() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let old = k.escrow_view().await.unwrap().unwrap().bundle;
    drop(k);
    let escrow_rows = || async { at_rest_escrow::Entity::find().all(&db).await.unwrap() };
    let lose_escrow_rows = || async {
        at_rest_escrow::Entity::delete_many()
            .exec(&db)
            .await
            .unwrap();
    };
    let fixed = holders();
    let allow = |h: &Holders| KeyringConfig {
        allow_resplit_before_verify: true,
        ..config(h, None)
    };

    // Before the ceremony: the mirrored bundle object is the evidence.
    lose_escrow_rows().await;
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&fixed, None)).await,
        Err(AtRestError::EscrowHoldersChanged)
    ));
    assert!(escrow_rows().await.is_empty(), "nothing was split");
    // With the flag (unverified, nothing sealed): a fresh ARK instead.
    let k = open(&db, &mirror, &ROOT, allow(&fixed)).await.unwrap();
    let new = k.escrow_view().await.unwrap().unwrap().bundle;
    assert_ne!(new.ark_id, old.ark_id);
    assert_eq!(new.holders(), fixed.recipients);

    // After the ceremony: the verified record is the evidence, and the flag
    // no longer helps.
    verify_escrow(&k, &fixed).await;
    drop(k);
    lose_escrow_rows().await;
    for config in [config(&h, None), allow(&h)] {
        assert!(matches!(
            open(&db, &mirror, &ROOT, config).await,
            Err(AtRestError::EscrowHoldersChanged)
        ));
    }
    assert!(escrow_rows().await.is_empty());
    // The configured holders themselves: the verified bundle comes back.
    let k = open(&db, &mirror, &ROOT, config(&fixed, None))
        .await
        .unwrap();
    assert_eq!(
        k.escrow_view().await.unwrap().unwrap().bundle.fingerprint(),
        new.fingerprint()
    );
}

/// A bundle object planted in the bucket for the live ARK can only make a
/// boot that lost its escrow rows refuse (fail closed, like D1); removing
/// it lets the node boot.
#[tokio::test]
async fn a_planted_bundle_only_refuses_and_is_never_used() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let real = k.escrow_view().await.unwrap().unwrap().bundle;
    drop(k);
    let other = holders();
    let planted = EscrowBundle::create(
        &Ark::generate(),
        real.ark_id,
        real.generation,
        &other.recipients,
        RecipientPolicy::AllowSoftware,
    )
    .unwrap();
    let planted_name = escrow_mirror_name(&planted.fingerprint().to_string());
    mirror
        .put(&planted_name, serde_json::to_vec(&planted).unwrap())
        .await
        .unwrap();
    // A healthy database: the planted object changes nothing.
    open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    // Escrow rows lost: refused, never split for the planted holders.
    at_rest_escrow::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&h, None)).await,
        Err(AtRestError::EscrowHoldersChanged)
    ));
    // Runbook: verify the object isn't a genuine escrow, then remove it.
    mirror.delete(&planted_name).await.unwrap();
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let bundle = k.escrow_view().await.unwrap().unwrap().bundle;
    assert_eq!(bundle.ark_id, real.ark_id);
    assert_eq!(bundle.holders(), h.recipients);
}

/// Review 761d4859: one unreadable retirement marker must not stop every
/// node. It blocks only when it names a known ARK and keys may seal;
/// with mode off, mirror contents never stop the node.
#[tokio::test]
async fn an_unreadable_retirement_marker_blocks_only_a_known_key_once_keys_may_seal() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let live = k.escrow_view().await.unwrap().unwrap().bundle.ark_id;
    drop(k);
    let mode_off = |h: &Holders| KeyringConfig {
        require_mirror: false,
        ..config(h, None)
    };

    // For an ARK that exists nowhere: skipped, with or without sealing.
    mirror.plant_unreadable(&retired_mirror_name(&hex::encode([0xab; 16])));
    open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    open(&db, &mirror, &ROOT, mode_off(&h)).await.unwrap();

    // For the live ARK: mode off still boots on the same key; once keys
    // may seal, skipping could bring a retired key back, so it fails.
    mirror.plant_unreadable(&retired_mirror_name(&hex::encode(live.0)));
    let k = open(&db, &mirror, &ROOT, mode_off(&h)).await.unwrap();
    assert_eq!(k.escrow_view().await.unwrap().unwrap().bundle.ark_id, live);
    drop(k);
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&h, None)).await,
        Err(AtRestError::Mirror(_))
    ));
}

#[tokio::test]
async fn a_forged_retirement_marker_never_drops_a_live_root_key() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let bundle = k.escrow_view().await.unwrap().unwrap().bundle;
    drop(k);
    let id = hex::encode(bundle.ark_id.0);
    // A marker for the live ARK under another root's W, and junk.
    let forged = WrapKey::derive(&NEW_ROOT).retire_tag(&bundle.ark_id.0);
    mirror
        .put(
            &retired_mirror_name(&id),
            serde_json::to_vec(&MirroredRetired::new(id.clone(), &forged)).unwrap(),
        )
        .await
        .unwrap();
    mirror
        .put(&retired_mirror_name("junk"), b"not json".to_vec())
        .await
        .unwrap();
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert_eq!(
        k.escrow_view().await.unwrap().unwrap().bundle.ark_id,
        bundle.ark_id
    );
}

#[tokio::test]
async fn a_pinned_escrow_is_never_re_split() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let efp = k.escrow_view().await.unwrap().unwrap().efp;
    drop(k);
    // Different recipients with the pin still set: refused, nothing written.
    let changed = holders();
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&changed, Some(efp))).await,
        Err(AtRestError::EscrowHoldersChanged)
    ));
    assert_eq!(
        at_rest_escrow::Entity::find().all(&db).await.unwrap().len(),
        1
    );
    // Pinned to a bundle for other holders, with the database's row gone:
    // still no split.
    at_rest_escrow::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&changed, Some(efp))).await,
        Err(AtRestError::EscrowPinned)
    ));
    assert!(at_rest_escrow::Entity::find()
        .all(&db)
        .await
        .unwrap()
        .is_empty());
    // Pinned and the database lost the bundle: the pinned one comes back
    // from the mirror, no new split.
    at_rest_escrow::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    let k = open(&db, &mirror, &ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    assert_eq!(k.escrow_view().await.unwrap().unwrap().efp, efp);
    assert_eq!(
        at_rest_escrow::Entity::find().all(&db).await.unwrap().len(),
        1
    );
}

/// Rolls back from the newest applied migration down to and including the
/// one that creates the key tables, whatever was added after it.
async fn down_through_key_tables(db: &DatabaseConnection) -> Result<(), sea_orm::DbErr> {
    let applied = crate::migrations::Migrator::get_applied_migrations(db).await?;
    let at = applied
        .iter()
        .position(|m| m.name() == "m20261118_000000_at_rest_keys")
        .expect("the key tables' migration is applied");
    crate::migrations::Migrator::down(db, Some((applied.len() - at) as u32)).await
}

#[tokio::test]
async fn migration_down_refuses_to_drop_keys() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    assert!(down_through_key_tables(&db).await.is_err());
    assert_eq!(at_rest_key::Entity::find().all(&db).await.unwrap().len(), 1);
    at_rest_escrow::Entity::delete_many()
        .exec(&db)
        .await
        .unwrap();
    at_rest_key::Entity::delete_many().exec(&db).await.unwrap();
    down_through_key_tables(&db).await.unwrap();
    assert!(at_rest_key::Entity::find().all(&db).await.is_err());
}

#[tokio::test]
async fn unreadable_mirror_objects_never_stop_a_node_with_a_healthy_database() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let dek = k.current_key("space-a").await.unwrap();
    let efp = k.escrow_view().await.unwrap().unwrap().efp;
    drop(k);
    // Objects the real mirror can't read: odd names, a directory, a symlink.
    for name in [
        "ark-0000000002-x y.json",
        "ark-..json",
        "ark-0000000002-x+y.json",
        "ark-0000000002-d.json",
        "record-x y.json",
    ] {
        mirror.plant_unreadable(&format!("{MIRROR_PREFIX}{name}"));
    }
    for pin in [None, Some(efp)] {
        let k = open(&db, &mirror, &ROOT, config(&h, pin)).await.unwrap();
        assert_eq!(k.state(), KeyringState::Unlocked);
        assert_eq!(k.current_key("space-a").await.unwrap().bytes(), dek.bytes());
    }
    // A new root still boots locked and recovers.
    let k = open(&db, &mirror, &NEW_ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    submit(&k, &h, 0).await.unwrap();
    assert_eq!(submit(&k, &h, 1).await.unwrap(), ShareOutcome::Unlocked);
    drop(k);

    // With an empty database the mirror is all there is: an object that
    // can't be read stops the boot rather than guessing.
    at_rest_key::Entity::delete_many().exec(&db).await.unwrap();
    assert!(matches!(
        open(&db, &mirror, &NEW_ROOT, config(&h, Some(efp))).await,
        Err(AtRestError::Mirror(_))
    ));
}

#[tokio::test]
async fn a_mirror_that_cannot_be_written_only_matters_once_keys_may_seal() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    // The mirror lost its copies and can't take new ones.
    mirror.clear();
    mirror.set_read_only(true);
    let off = KeyringConfig {
        require_mirror: false,
        ..config(&h, None)
    };
    let k = open(&db, &mirror, &ROOT, off).await.unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
    drop(k);
    assert!(matches!(
        open(&db, &mirror, &ROOT, config(&h, None)).await,
        Err(AtRestError::Mirror(_))
    ));
}

fn unescrowed() -> KeyringConfig {
    KeyringConfig {
        provision: true,
        require_mirror: true,
        ..Default::default()
    }
}

async fn open_with_previous(
    db: &DatabaseConnection,
    mirror: &Arc<MemoryMirror>,
    root: &[u8],
    previous_root: &[u8],
    config: KeyringConfig,
) -> Result<AtRestKeyring, AtRestError> {
    AtRestKeyring::open_with_previous_root(
        AtRestStore::new(db.clone()),
        mirror.clone(),
        root,
        Some(previous_root),
        config,
    )
    .await
}

async fn open_after_root_change(
    db: &DatabaseConnection,
    mirror: &Arc<MemoryMirror>,
    root: &[u8],
    previous_root: &[u8],
) -> AtRestKeyring {
    open_with_previous(db, mirror, root, previous_root, unescrowed())
        .await
        .unwrap()
}

async fn stored_keys(db: &DatabaseConnection) -> Vec<at_rest_key::Model> {
    AtRestStore::new(db.clone()).keys().await.unwrap()
}

async fn mirrored_keys(mirror: &MemoryMirror) -> Vec<at_rest_key::Model> {
    mirrored_rows(mirror, false).await.unwrap()
}

/// How many of `rows` open under `root`'s W.
fn opening_under(rows: &[at_rest_key::Model], root: &[u8]) -> usize {
    let w = WrapKey::derive(root);
    rows.iter()
        .filter(|r| {
            let id = ark_id_of(r).unwrap();
            open_ark(&w, &r.sealed, &id, r.generation as u32, &r.w_label).is_ok()
        })
        .count()
}

/// Put the `at_rest_key` table back to `rows`, like a database restore.
async fn restore_keys(db: &DatabaseConnection, rows: &[at_rest_key::Model]) {
    at_rest_key::Entity::delete_many().exec(db).await.unwrap();
    at_rest_key::Entity::insert_many(rows.iter().cloned().map(|r| r.into_active_model()))
        .exec(db)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_previous_root_reseals_every_generation_under_the_new_root() {
    let (db, mirror) = (db().await, Arc::new(MemoryMirror::default()));
    let k = open(&db, &mirror, &ROOT, unescrowed()).await.unwrap();
    let old_dek = k.current_key("space-a").await.unwrap();
    assert_eq!(k.rotate_ark().await.unwrap(), 2);
    let nk = k.object_name_key().unwrap();
    drop(k);

    // The new root alone opens nothing.
    let k = open(&db, &mirror, &NEW_ROOT, unescrowed()).await.unwrap();
    assert_eq!(k.state(), KeyringState::Locked);
    drop(k);

    let k = open_after_root_change(&db, &mirror, &NEW_ROOT, &ROOT).await;
    assert_eq!(k.state(), KeyringState::Unlocked);
    // Everything below the ARK is unchanged.
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        old_dek.bytes()
    );
    assert_eq!(k.object_name_key().unwrap().bytes(), nk.bytes());
    drop(k);

    // Both generations now open under the new root alone, and no longer
    // under the old one.
    let k = open(&db, &mirror, &NEW_ROOT, unescrowed()).await.unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
    assert_eq!(at_rest_key::Entity::find().all(&db).await.unwrap().len(), 2);
    drop(k);
    let k = open(&db, &mirror, &ROOT, unescrowed()).await.unwrap();
    assert_eq!(k.state(), KeyringState::Locked);
    drop(k);

    // The mirror was re-sealed too: a database restored to before the ARK
    // rows takes them back under the new root.
    at_rest_key::Entity::delete_many().exec(&db).await.unwrap();
    let k = open(&db, &mirror, &NEW_ROOT, unescrowed()).await.unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        old_dek.bytes()
    );
}

#[tokio::test]
async fn a_previous_root_that_opens_nothing_leaves_the_keys_locked() {
    let (db, mirror) = (db().await, Arc::new(MemoryMirror::default()));
    let k = open(&db, &mirror, &ROOT, unescrowed()).await.unwrap();
    k.current_key("space-a").await.unwrap();
    drop(k);
    let before = at_rest_key::Entity::find().all(&db).await.unwrap();

    let k = open_after_root_change(&db, &mirror, &NEW_ROOT, &[3; 64]).await;
    assert_eq!(k.state(), KeyringState::Locked);
    assert_eq!(at_rest_key::Entity::find().all(&db).await.unwrap(), before);
    drop(k);
    // A previous root is ignored once the current root opens the rows.
    let k = open_after_root_change(&db, &mirror, &ROOT, &NEW_ROOT).await;
    assert_eq!(k.state(), KeyringState::Unlocked);
    assert_eq!(at_rest_key::Entity::find().all(&db).await.unwrap(), before);
}

/// A database restored to before a re-seal still holds rows sealed under
/// the previous root, while the mirror holds them under the current one.
/// The boot unlocks through the mirror and must store and mirror every row
/// under the current root, never the restored seal.
#[tokio::test]
async fn a_database_restored_to_before_a_reseal_is_sealed_under_the_current_root() {
    let (db, mirror) = (db().await, Arc::new(MemoryMirror::default()));
    let k = open(&db, &mirror, &ROOT, unescrowed()).await.unwrap();
    let dek = k.current_key("space-a").await.unwrap();
    assert_eq!(k.rotate_ark().await.unwrap(), 2);
    drop(k);
    let before_reseal = stored_keys(&db).await;

    drop(open_after_root_change(&db, &mirror, &NEW_ROOT, &ROOT).await);
    assert_eq!(opening_under(&mirrored_keys(&mirror).await, &NEW_ROOT), 2);
    restore_keys(&db, &before_reseal).await;

    let k = open_after_root_change(&db, &mirror, &NEW_ROOT, &ROOT).await;
    assert_eq!(k.state(), KeyringState::Unlocked);
    drop(k);
    let mirrored = mirrored_keys(&mirror).await;
    assert_eq!(mirrored.len(), 2);
    assert_eq!(
        opening_under(&mirrored, &NEW_ROOT),
        2,
        "every mirrored ARK row must open under the current root"
    );
    assert_eq!(
        opening_under(&stored_keys(&db).await, &NEW_ROOT),
        2,
        "every stored ARK row must open under the current root"
    );
    let k = open(&db, &mirror, &NEW_ROOT, unescrowed()).await.unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked, "the current root alone");
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        dek.bytes()
    );
    drop(k);
    let k = open(&db, &mirror, &ROOT, unescrowed()).await.unwrap();
    assert_eq!(k.state(), KeyringState::Locked, "the previous root alone");
    drop(k);

    // The same restore with a mirror that can't take the re-sealed rows:
    // the boot fails, even with mirror writes otherwise optional, and the
    // next boot with a writable mirror converges.
    restore_keys(&db, &before_reseal).await;
    mirror.set_read_only(true);
    let off = KeyringConfig {
        require_mirror: false,
        ..unescrowed()
    };
    match open(&db, &mirror, &NEW_ROOT, off.clone()).await {
        Ok(k) => panic!(
            "re-sealed boot reported {:?} with the mirror unwritten",
            k.state()
        ),
        Err(AtRestError::Mirror(why)) => assert!(why.contains("retry the boot"), "{why}"),
        Err(e) => panic!("unexpected error: {e}"),
    }
    mirror.set_read_only(false);
    let k = open(&db, &mirror, &NEW_ROOT, off).await.unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
    drop(k);
    assert_eq!(opening_under(&stored_keys(&db).await, &NEW_ROOT), 2);
    assert_eq!(opening_under(&mirrored_keys(&mirror).await, &NEW_ROOT), 2);
}

/// A re-seal that fails part way leaves every generation as it was.
#[tokio::test]
async fn a_reseal_that_fails_part_way_changes_no_generation() {
    let (db, mirror) = (db().await, Arc::new(MemoryMirror::default()));
    let k = open(&db, &mirror, &ROOT, unescrowed()).await.unwrap();
    assert_eq!(k.rotate_ark().await.unwrap(), 2);
    drop(k);
    db.execute_unprepared(
        "CREATE TRIGGER fail_generation_2 BEFORE UPDATE ON at_rest_key \
         WHEN NEW.generation = 2 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
    )
    .await
    .unwrap();

    let result = open_with_previous(&db, &mirror, &NEW_ROOT, &ROOT, unescrowed()).await;
    assert!(matches!(result, Err(AtRestError::Store(_))));
    let rows = stored_keys(&db).await;
    assert_eq!(
        (opening_under(&rows, &ROOT), opening_under(&rows, &NEW_ROOT)),
        (2, 0),
        "(under the old root, under the new root) after a failed re-seal"
    );
    assert_eq!(opening_under(&mirrored_keys(&mirror).await, &ROOT), 2);

    db.execute_unprepared("DROP TRIGGER fail_generation_2;")
        .await
        .unwrap();
    let k = open_after_root_change(&db, &mirror, &NEW_ROOT, &ROOT).await;
    assert_eq!(k.state(), KeyringState::Unlocked);
    assert_eq!(opening_under(&stored_keys(&db).await, &NEW_ROOT), 2);
}

/// Re-sealing under a new root must reach the mirror whatever
/// `require_mirror` says; a later boot rewrites it once it is writable.
#[tokio::test]
async fn a_reseal_fails_until_the_mirror_takes_it_and_a_later_boot_converges() {
    let (db, mirror) = (db().await, Arc::new(MemoryMirror::default()));
    let k = open(&db, &mirror, &ROOT, unescrowed()).await.unwrap();
    let dek = k.current_key("space-a").await.unwrap();
    assert_eq!(k.rotate_ark().await.unwrap(), 2);
    drop(k);
    mirror.set_read_only(true);
    let off = KeyringConfig {
        require_mirror: false,
        ..unescrowed()
    };

    match open_with_previous(&db, &mirror, &NEW_ROOT, &ROOT, off.clone()).await {
        Ok(k) => panic!(
            "re-seal reported {:?} with the mirror still under the previous root",
            k.state()
        ),
        Err(AtRestError::Mirror(why)) => assert!(
            why.contains("re-sealed") && why.contains("retry the boot"),
            "{why}"
        ),
        Err(e) => panic!("unexpected error: {e}"),
    }
    assert_eq!(opening_under(&mirrored_keys(&mirror).await, &ROOT), 2);

    mirror.set_read_only(false);
    let k = open_with_previous(&db, &mirror, &NEW_ROOT, &ROOT, off.clone())
        .await
        .unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        dek.bytes()
    );
    drop(k);
    assert_eq!(opening_under(&mirrored_keys(&mirror).await, &NEW_ROOT), 2);
    assert_eq!(opening_under(&stored_keys(&db).await, &NEW_ROOT), 2);
    let k = open(&db, &mirror, &ROOT, off).await.unwrap();
    assert_eq!(k.state(), KeyringState::Locked);
}

/// Whether the mirror must take the rows is the mirror's own state, not the
/// boot's: after a re-seal whose mirror write failed, the database is already
/// under the new root, and every later boot stays refused while the mirror
/// still holds rows under another root and can't be rewritten.
#[tokio::test]
async fn a_boot_after_a_failed_reseal_stays_refused_until_the_mirror_is_rewritten() {
    let (db, mirror) = (db().await, Arc::new(MemoryMirror::default()));
    let k = open(&db, &mirror, &ROOT, unescrowed()).await.unwrap();
    assert_eq!(k.rotate_ark().await.unwrap(), 2);
    drop(k);
    mirror.set_read_only(true);
    let off = KeyringConfig {
        require_mirror: false,
        ..unescrowed()
    };
    assert!(matches!(
        open_with_previous(&db, &mirror, &NEW_ROOT, &ROOT, off.clone()).await,
        Err(AtRestError::Mirror(_))
    ));
    assert_eq!(opening_under(&stored_keys(&db).await, &NEW_ROOT), 2);

    for boot in ["second boot", "third boot"] {
        match open_with_previous(&db, &mirror, &NEW_ROOT, &ROOT, off.clone()).await {
            Ok(k) => panic!(
                "{boot} reported {:?} with the mirror still under the previous root",
                k.state()
            ),
            Err(AtRestError::Mirror(why)) => assert!(why.contains("retry the boot"), "{why}"),
            Err(e) => panic!("{boot}: unexpected error: {e}"),
        }
        assert_eq!(opening_under(&mirrored_keys(&mirror).await, &ROOT), 2);
    }

    mirror.set_read_only(false);
    let k = open_with_previous(&db, &mirror, &NEW_ROOT, &ROOT, off.clone())
        .await
        .unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
    drop(k);
    assert_eq!(opening_under(&mirrored_keys(&mirror).await, &NEW_ROOT), 2);
    assert_eq!(opening_under(&mirrored_keys(&mirror).await, &ROOT), 0);
    // Converged: a mirror that can't be written no longer stops a node
    // whose mirror already holds only rows under its root.
    mirror.set_read_only(true);
    let k = open(&db, &mirror, &NEW_ROOT, off).await.unwrap();
    assert_eq!(k.state(), KeyringState::Unlocked);
}

const PURGED: &str = "tinycloud:key:test:purged";
const NEIGHBOR: &str = "tinycloud:key:test:other";

fn ledger_keys() -> Arc<crate::space_purge_ledger::LedgerKeys> {
    Arc::new(
        crate::space_purge_ledger::LedgerKeys::new(
            "test".into(),
            std::collections::BTreeMap::from([("test".into(), vec![7; 32])]),
        )
        .unwrap(),
    )
}

/// A fence that serves, and the keyring that checks it.
async fn fenced_open(
    db: &DatabaseConnection,
    mirror: &Arc<MemoryMirror>,
    h: &Holders,
    keys: &Arc<crate::space_purge_ledger::LedgerKeys>,
) -> (
    AtRestKeyring,
    Arc<crate::space_purge_fence::SpacePurgeFence>,
) {
    let fence = Arc::new(crate::space_purge_fence::SpacePurgeFence::new(keys.clone()));
    fence.set_serving_ready(true);
    let k = open(db, mirror, &ROOT, config(h, None))
        .await
        .unwrap()
        .with_space_purge_fence(Some(fence.clone()));
    (k, fence)
}

/// The permanent fence a space purge writes for `space`.
async fn fence_space(
    db: &DatabaseConnection,
    keys: &crate::space_purge_ledger::LedgerKeys,
    space: &str,
) {
    use sea_orm::{ActiveModelTrait, ActiveValue::Set};
    crate::models::space_purge_fence::ActiveModel {
        kind: Set("space".into()),
        target_hmac: Set(keys.target_hmac("test", "space", space).unwrap()),
        hmac_key_id: Set("test".into()),
        generation: Set(1),
        fenced: Set(true),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn dek_rows(db: &DatabaseConnection, space: &str) -> usize {
    space_data_key::Entity::find()
        .filter(space_data_key::Column::Space.eq(space))
        .all(db)
        .await
        .unwrap()
        .len()
}

async fn delete_dek_rows(db: &DatabaseConnection, space: &str) {
    space_data_key::Entity::delete_many()
        .filter(space_data_key::Column::Space.eq(space))
        .exec(db)
        .await
        .unwrap();
}

fn dek_objects(k: &AtRestKeyring, mirror: &MemoryMirror, space: &str) -> Vec<String> {
    let prefix = dek_mirror_prefix(&k.keys().unwrap().dek_tag.tag(space));
    mirror
        .names()
        .into_iter()
        .filter(|n| n.starts_with(&prefix))
        .collect()
}

/// A second DEK for `space`, stored and mirrored.
async fn add_second_dek(k: &AtRestKeyring, db: &DatabaseConnection, space: &str) {
    let keys = k.keys().unwrap();
    let (g, newest) = keys.newest();
    let (wrapped, _) = new_dek(&newest.kek, space, DekId::new(2), g, &newest.ark_id);
    let row = space_data_key::Model {
        space: space.into(),
        dek_id: 2,
        generation: g as i32,
        wrapped,
        created_at: now_rfc3339(),
    };
    AtRestStore::new(db.clone())
        .insert_dek(row.clone())
        .await
        .unwrap();
    k.mirror_dek(&keys, &row).await.unwrap();
}

fn unknown_first_key<T>(result: Result<T, DataKeyError>) -> bool {
    matches!(result, Err(DataKeyError::UnknownKey { dek_id }) if dek_id == DekId::new(1))
}

/// After a space purge deletes the rows and the DEK mirror objects, the
/// space's keys are unknown, nothing is restored or created, and every other
/// space's keys and mirror objects are untouched.
#[tokio::test]
async fn a_purged_space_has_no_data_key_row_or_mirror_object() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let keys = ledger_keys();
    let (k, _fence) = fenced_open(&db, &mirror, &h, &keys).await;
    k.current_key(PURGED).await.unwrap();
    let neighbor = k.current_key(NEIGHBOR).await.unwrap();
    assert_eq!(dek_rows(&db, PURGED).await, 1);
    assert_eq!(dek_rows(&db, NEIGHBOR).await, 1);
    let purged_objects = dek_objects(&k, &mirror, PURGED);
    assert_eq!(purged_objects.len(), 1);
    assert_eq!(dek_objects(&k, &mirror, NEIGHBOR).len(), 1);
    let kept: Vec<String> = mirror
        .names()
        .into_iter()
        .filter(|n| !purged_objects.contains(n))
        .collect();
    assert!(kept.iter().any(|n| n.starts_with(ARK_MIRROR_PREFIX)));
    assert!(kept.iter().any(|n| n.contains("/escrow-")));

    fence_space(&db, &keys, PURGED).await;
    delete_dek_rows(&db, PURGED).await;
    k.purge_space_mirror(PURGED).await.unwrap();

    assert!(unknown_first_key(k.key(PURGED, DekId::new(1)).await));
    assert!(unknown_first_key(k.current_key(PURGED).await));
    assert!(dek_objects(&k, &mirror, PURGED).is_empty());
    assert_eq!(dek_rows(&db, PURGED).await, 0);
    assert_eq!(mirror.names(), kept);
    assert_eq!(dek_rows(&db, NEIGHBOR).await, 1);
    assert_eq!(
        k.current_key(NEIGHBOR).await.unwrap().bytes(),
        neighbor.bytes()
    );
    assert_eq!(
        k.key(NEIGHBOR, DekId::new(1)).await.unwrap().bytes(),
        neighbor.bytes()
    );
}

/// A fenced space's DEK is never restored from a mirror object that is still
/// present, and no key is made while the fence can't be read.
#[tokio::test]
async fn a_fenced_space_is_never_restored_from_its_mirror_object() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let keys = ledger_keys();
    let (k, _) = fenced_open(&db, &mirror, &h, &keys).await;
    k.current_key(PURGED).await.unwrap();
    k.current_key(NEIGHBOR).await.unwrap();
    drop(k);

    fence_space(&db, &keys, PURGED).await;
    delete_dek_rows(&db, PURGED).await;
    let (k, fence) = fenced_open(&db, &mirror, &h, &keys).await;
    assert_eq!(dek_objects(&k, &mirror, PURGED).len(), 1);
    assert!(unknown_first_key(k.key(PURGED, DekId::new(1)).await));
    assert!(unknown_first_key(k.current_key(PURGED).await));
    assert_eq!(dek_rows(&db, PURGED).await, 0);

    // An unfenced space whose row is missing waits for the fence state.
    delete_dek_rows(&db, NEIGHBOR).await;
    fence.set_serving_ready(false);
    assert!(matches!(
        k.key(NEIGHBOR, DekId::new(1)).await,
        Err(DataKeyError::Backend(_))
    ));
    assert!(matches!(
        k.current_key(NEIGHBOR).await,
        Err(DataKeyError::Backend(_))
    ));
    assert_eq!(dek_rows(&db, NEIGHBOR).await, 0);
    fence.set_serving_ready(true);
    k.key(NEIGHBOR, DekId::new(1)).await.unwrap();
    assert_eq!(dek_rows(&db, NEIGHBOR).await, 1);
}

/// Evicting a space drops every cached DEK of that space, current and by
/// id, in the running process; other spaces stay cached.
#[tokio::test]
async fn evicting_a_space_drops_every_cached_data_key() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    let first = k.current_key("space-a").await.unwrap();
    add_second_dek(&k, &db, "space-a").await;
    k.key("space-a", DekId::new(1)).await.unwrap();
    k.key("space-a", DekId::new(2)).await.unwrap();
    let b = k.current_key("space-b").await.unwrap();

    // Rows and mirror objects gone: only the caches still hold the keys.
    for space in ["space-a", "space-b"] {
        mirror.remove_prefix(&dek_mirror_prefix(&k.keys().unwrap().dek_tag.tag(space)));
        delete_dek_rows(&db, space).await;
    }
    assert_eq!(
        k.key("space-a", DekId::new(1)).await.unwrap().bytes(),
        first.bytes()
    );
    k.key("space-a", DekId::new(2)).await.unwrap();

    k.evict_space("space-a");
    assert!(unknown_first_key(k.key("space-a", DekId::new(1)).await));
    assert!(matches!(
        k.key("space-a", DekId::new(2)).await,
        Err(DataKeyError::UnknownKey { dek_id }) if dek_id == DekId::new(2)
    ));
    assert_eq!(
        k.key("space-b", DekId::new(1)).await.unwrap().bytes(),
        b.bytes()
    );
    assert_eq!(k.current_key("space-b").await.unwrap().bytes(), b.bytes());
}

/// Deleting a space's DEK mirror objects fails while the mirror is down,
/// keeps every object for the retry, finishes on the retry, and is a no-op
/// once done. A locked keyring refuses; one never provisioned has nothing.
#[tokio::test]
async fn purging_a_space_mirror_retries_until_done_and_is_idempotent() {
    let (db, mirror, h) = (db().await, Arc::new(MemoryMirror::default()), holders());
    let k = open(&db, &mirror, &ROOT, config(&h, None)).await.unwrap();
    k.current_key("space-a").await.unwrap();
    add_second_dek(&k, &db, "space-a").await;
    k.current_key("space-b").await.unwrap();
    assert_eq!(dek_objects(&k, &mirror, "space-a").len(), 2);

    delete_dek_rows(&db, "space-a").await;
    mirror.set_failing(true);
    assert!(matches!(
        k.purge_space_mirror("space-a").await,
        Err(AtRestError::Mirror(_))
    ));
    mirror.set_failing(false);
    assert_eq!(dek_objects(&k, &mirror, "space-a").len(), 2);

    k.purge_space_mirror("space-a").await.unwrap();
    assert!(dek_objects(&k, &mirror, "space-a").is_empty());
    assert_eq!(dek_objects(&k, &mirror, "space-b").len(), 1);
    k.purge_space_mirror("space-a").await.unwrap();
    assert!(dek_objects(&k, &mirror, "space-a").is_empty());
    let efp = k.escrow_view().await.unwrap().unwrap().efp;
    let b_objects = dek_objects(&k, &mirror, "space-b");
    drop(k);

    let locked = open(&db, &mirror, &NEW_ROOT, config(&h, Some(efp)))
        .await
        .unwrap();
    assert_eq!(locked.state(), KeyringState::Locked);
    assert!(matches!(
        locked.purge_space_mirror("space-b").await,
        Err(AtRestError::Locked)
    ));
    assert!(b_objects.iter().all(|n| mirror.names().contains(n)));
    drop(locked);

    let (empty_db, empty_mirror) = (self::db().await, Arc::new(MemoryMirror::default()));
    let unprovisioned = open(&empty_db, &empty_mirror, &ROOT, KeyringConfig::default())
        .await
        .unwrap();
    assert_eq!(unprovisioned.state(), KeyringState::NotProvisioned);
    unprovisioned.purge_space_mirror("space-a").await.unwrap();
}
