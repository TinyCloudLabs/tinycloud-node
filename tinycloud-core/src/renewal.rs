#[cfg(all(feature = "renewal-test-clock", not(debug_assertions)))]
compile_error!("renewal-test-clock is restricted to debug harness builds");

pub mod control;

#[cfg(test)]
#[path = "renewal/registration_tests.rs"]
mod registration_tests;

/// Renewal verifier time. The optional file clock is only compiled into harness builds.
pub fn verifier_now() -> time::OffsetDateTime {
    #[cfg(feature = "renewal-test-clock")]
    if let Some(path) = std::env::var_os("TINYCLOUD_RENEWAL_TEST_CLOCK") {
        let seconds = std::fs::read_to_string(path)
            .expect("read renewal test clock")
            .trim()
            .parse::<i64>()
            .expect("renewal test clock is Unix seconds");
        return time::OffsetDateTime::from_unix_timestamp(seconds)
            .expect("renewal test clock timestamp is representable");
    }
    time::OffsetDateTime::now_utc()
}

use crate::encryption::ColumnEncryption;
use crate::hash::Hash;
use crate::keys::StaticSecret;
use sea_orm::sea_query::Value;
use sea_orm::{ConnectionTrait, DatabaseBackend, DbErr, Statement, TransactionTrait};
use std::str::FromStr;
use time::OffsetDateTime;
use tinycloud_auth::ipld_core::cid::Cid;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use thiserror::Error;

pub const STAMP_DOMAIN: &str = "tinycloud/node/renewal-stamp/v1";
pub const RENEWER_KEY_CONTEXT: &[u8] = b"tinycloud/node/renewer/v1";
const MAX_LEASE_SECONDS: i64 = 365 * 24 * 60 * 60;
const MAX_PERIOD_SECONDS: i64 = 10 * 365 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginalFormat {
    Ucan,
    Cacao,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum RenewalError {
    #[error("renewal period has no valid signed anchor")]
    MissingAnchor,
    #[error("renewal period is not a positive finite duration within ten years")]
    InvalidPeriod,
    #[error("renewal end timestamp overflowed")]
    TimestampOverflow,
    #[error("renewal stamp end exceeds a signed validity bound")]
    StampEndOutOfBounds,
    #[error("renewal stamp signature is invalid for the lease audience")]
    InvalidSignature,
}

#[derive(Debug, thiserror::Error)]
pub enum RenewalStoreError {
    #[error(transparent)]
    Db(#[from] DbErr),
    #[error(transparent)]
    Invalid(#[from] RenewalError),
    #[error("renewal lease not found or inactive")]
    LeaseUnavailable,
    #[error("renewal request replayed")]
    Replay,
    #[error("renewal lease is revoked")]
    Revoked,
    #[error("renewal identity epoch changed")]
    IdentityEpoch,
    #[error("renewal operation is not authorized")]
    Unauthorized,
    #[error("renewal input is invalid")]
    InvalidInput,
    #[error("renewals are paused node-wide")]
    Paused,
    /// TC-3443: the original's holder is a session key its holder signed
    /// out; it gets no new lease and no new stamp.
    #[error("session_retired: {0}")]
    SessionRetired(String),
}

/// The node-wide renewal STOP-ALL switch (`renewal_switch`, one row).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RenewalSwitch {
    pub paused: bool,
    /// Unix seconds of the last change; `None` until first set.
    pub changed_at: Option<i64>,
}

/// Read the switch. Inside a stamp transaction pass `lock = true`: on
/// PostgreSQL the row is held `FOR SHARE` until commit, so a concurrent pause
/// waits for an in-flight stamp, and no stamp commits after a pause commits.
/// SQLite write transactions already hold the database write lock.
async fn read_renewal_switch<C: ConnectionTrait>(
    db: &C,
    lock: bool,
) -> Result<RenewalSwitch, RenewalStoreError> {
    let backend = db.get_database_backend();
    let query = match (backend, lock) {
        (DatabaseBackend::Postgres, true) => {
            "SELECT paused, changed_at FROM renewal_switch WHERE id = 1 FOR SHARE"
        }
        (DatabaseBackend::MySql, _) => return Err(RenewalStoreError::InvalidInput),
        _ => "SELECT paused, changed_at FROM renewal_switch WHERE id = 1",
    };
    let row = db
        .query_one(Statement::from_string(backend, query))
        .await?
        .ok_or(RenewalStoreError::InvalidInput)?;
    Ok(RenewalSwitch {
        paused: row.try_get("", "paused")?,
        changed_at: row.try_get("", "changed_at")?,
    })
}

/// Current state of the node-wide renewal switch.
pub async fn renewal_switch<C: ConnectionTrait>(
    db: &C,
) -> Result<RenewalSwitch, RenewalStoreError> {
    read_renewal_switch(db, false).await
}

/// Pause or resume all scheduled renewals. Lease rows are untouched;
/// `changed_at` moves only when the state actually changes.
pub async fn set_renewals_paused<C: TransactionTrait + ConnectionTrait>(
    conn: &C,
    paused: bool,
    now: i64,
) -> Result<RenewalSwitch, RenewalStoreError> {
    let tx = crate::db::begin_write_transaction(conn, None).await?;
    let result = async {
        tx.execute(Statement::from_sql_and_values(
            tx.get_database_backend(),
            "UPDATE renewal_switch SET paused = $1, changed_at = $2 WHERE id = 1 AND paused <> $3",
            [
                Value::Bool(Some(paused)),
                Value::BigInt(Some(now)),
                Value::Bool(Some(paused)),
            ],
        ))
        .await?;
        read_renewal_switch(&tx, false).await
    }
    .await;
    match result {
        Ok(switch) => {
            tx.commit().await?;
            Ok(switch)
        }
        Err(error) => {
            tx.rollback().await?;
            Err(error)
        }
    }
}

/// Stamp issue request identity; signed content and bounds are computed in core.
#[derive(Clone, Debug)]
pub struct StampIssue {
    pub invocation: crate::util::InvocationInfo,
    pub original_cid: String,
    pub lease_cid: String,
    pub replay_hash: Hash,
    pub replay_expires_at: i64,
}

/// The node identity persisted during startup and held constant for this
/// process lifetime. Request paths reuse this snapshot instead of querying
/// the identity row on every authorization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenewalNodeIdentity {
    pub stable_node_did: String,
    pub renewer_did: String,
    pub epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseRecord {
    pub original_cid: String,
    pub lease_cid: String,
    pub grantor: String,
    pub renewer_did: String,
    pub renewer_epoch: u64,
    pub lease_expiry: i64,
    pub period_seconds: u64,
    pub state: String,
    pub generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StampRecord {
    pub cid: String,
    pub lease_cid: String,
    pub new_end: i64,
    pub previous_stamp_cid: String,
    pub generation: u64,
    pub signed_bytes: Vec<u8>,
    pub signature: Vec<u8>,
}

pub fn period_seconds(
    expiry: i64,
    not_before: Option<i64>,
    issued_at: Option<i64>,
    format: OriginalFormat,
) -> Result<i64, RenewalError> {
    let anchor = match (not_before, format, issued_at) {
        (Some(not_before), _, _) => not_before,
        (None, OriginalFormat::Cacao, Some(issued_at)) => issued_at,
        _ => return Err(RenewalError::MissingAnchor),
    };
    expiry
        .checked_sub(anchor)
        .filter(|period| *period > 0 && *period <= MAX_PERIOD_SECONDS)
        .ok_or(RenewalError::InvalidPeriod)
}

pub fn new_end(
    now: i64,
    period: i64,
    lease_expiry: i64,
    ancestor_ends: &[i64],
) -> Result<i64, RenewalError> {
    if period <= 0 {
        return Err(RenewalError::InvalidPeriod);
    }
    let period_end = now
        .checked_add(period)
        .ok_or(RenewalError::TimestampOverflow)?;
    Ok(ancestor_ends
        .iter()
        .copied()
        .fold(period_end.min(lease_expiry), i64::min))
}

pub fn validate_stamp_end(
    stamp_end: i64,
    verifier_now: i64,
    period: i64,
    lease_expiry: i64,
    ancestor_ends: &[i64],
) -> Result<(), RenewalError> {
    let latest = verifier_now
        .checked_add(period)
        .ok_or(RenewalError::TimestampOverflow)?;
    if stamp_end <= 0
        || period <= 0
        || stamp_end > lease_expiry
        || stamp_end > latest
        || ancestor_ends.iter().any(|end| stamp_end > *end)
    {
        return Err(RenewalError::StampEndOutOfBounds);
    }
    Ok(())
}

pub fn verify_stamp_signature(
    signed_bytes: &[u8],
    signature_bytes: &[u8],
    lease_audience_public_key: &[u8; 32],
) -> Result<(), RenewalError> {
    let key = VerifyingKey::from_bytes(lease_audience_public_key)
        .map_err(|_| RenewalError::InvalidSignature)?;
    let signature =
        Signature::from_slice(signature_bytes).map_err(|_| RenewalError::InvalidSignature)?;
    key.verify(signed_bytes, &signature)
        .map_err(|_| RenewalError::InvalidSignature)
}
pub(crate) struct SnapshotStampVerification<'a> {
    pub(crate) signed_bytes: &'a [u8],
    pub(crate) signature_bytes: &'a [u8],
    pub(crate) expected_stamp_cid: &'a str,
    pub(crate) expected_original_cid: &'a str,
    pub(crate) expected_lease_cid: &'a str,
    pub(crate) generation: u64,
    pub(crate) previous_stamp_cid: &'a str,
    pub(crate) new_end: i64,
    pub(crate) node_did: &'a str,
    pub(crate) renewer_epoch: u64,
    pub(crate) audience_public_key: &'a [u8; 32],
    pub(crate) verifier_now: i64,
    pub(crate) period: i64,
    pub(crate) lease_expiry: i64,
    pub(crate) ancestor_ends: &'a [i64],
}

/// Verify the frozen signed stamp representation against its registered chain.
pub(crate) fn verify_snapshot_stamp(
    input: SnapshotStampVerification<'_>,
) -> Result<(), RenewalStoreError> {
    let SnapshotStampVerification {
        signed_bytes,
        signature_bytes,
        expected_stamp_cid,
        expected_original_cid,
        expected_lease_cid,
        generation,
        previous_stamp_cid,
        new_end,
        node_did,
        renewer_epoch,
        audience_public_key,
        verifier_now,
        period,
        lease_expiry,
        ancestor_ends,
    } = input;
    verify_stamp_signature(signed_bytes, signature_bytes, audience_public_key)?;
    let signed: CanonicalRenewalStamp<'_> = serde_ipld_dagcbor::from_slice(signed_bytes)
        .map_err(|_| RenewalStoreError::InvalidInput)?;
    if serde_ipld_dagcbor::to_vec(&signed).map_err(|_| RenewalStoreError::InvalidInput)?
        != signed_bytes
    {
        return Err(RenewalStoreError::InvalidInput);
    }
    let unsigned = &signed.unsigned;
    let (expected_stamp_cid, _) = canonical_cid(expected_stamp_cid)?;
    let (expected_original_cid, _) = canonical_cid(expected_original_cid)?;
    let (expected_lease_cid, _) = canonical_cid(expected_lease_cid)?;
    let (previous_stamp_cid, _) = canonical_cid(previous_stamp_cid)?;
    let end_string = unix_time(new_end)?
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| RenewalStoreError::InvalidInput)?;
    if signed.domain != STAMP_DOMAIN
        || unsigned.stamp_type != "TinyCloudRenewalStamp"
        || unsigned.version != 1
        || unsigned.original_cid != expected_original_cid
        || unsigned.lease_cid != expected_lease_cid
        || unsigned.lease_generation != generation
        || unsigned.previous_stamp_cid != previous_stamp_cid
        || unsigned.node_did != node_did
        || unsigned.renewer_epoch != renewer_epoch
        || unsigned.new_end != end_string
        || crate::hash::hash(signed_bytes).to_cid(0x55).to_string() != expected_stamp_cid
    {
        return Err(RenewalStoreError::InvalidInput);
    }
    validate_stamp_end(new_end, verifier_now, period, lease_expiry, ancestor_ends)?;
    Ok(())
}

// This declaration order is the frozen canonical DAG-CBOR key order.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct CanonicalRenewalStamp<'a> {
    #[serde(borrow)]
    domain: &'a str,
    unsigned: CanonicalRenewalStampUnsigned<'a>,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CanonicalRenewalStampUnsigned<'a> {
    #[serde(rename = "type", borrow)]
    stamp_type: &'a str,
    #[serde(borrow)]
    new_end: &'a str,
    #[serde(borrow)]
    node_did: &'a str,
    version: u64,
    #[serde(borrow)]
    lease_cid: &'a str,
    #[serde(borrow)]
    original_cid: &'a str,
    renewer_epoch: u64,
    lease_generation: u64,
    #[serde(borrow)]
    previous_stamp_cid: &'a str,
}

pub struct RenewalSigner {
    key: SigningKey,
    pub node_did: String,
    pub renewer_epoch: u64,
}

impl RenewalSigner {
    pub fn from_seed(seed: [u8; 32], node_did: String, renewer_epoch: u64) -> Self {
        Self {
            key: SigningKey::from_bytes(&seed),
            node_did,
            renewer_epoch,
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Serialize the frozen v1 map and sign exactly those canonical bytes.
    pub fn sign_stamp(
        &self,
        original_cid: &str,
        lease_cid: &str,
        lease_generation: u64,
        previous_stamp_cid: &str,
        new_end: &str,
    ) -> Result<
        (Vec<u8>, Vec<u8>, String),
        serde_ipld_dagcbor::EncodeError<std::collections::TryReserveError>,
    > {
        let signed = CanonicalRenewalStamp {
            domain: STAMP_DOMAIN,
            unsigned: CanonicalRenewalStampUnsigned {
                stamp_type: "TinyCloudRenewalStamp",
                new_end,
                node_did: &self.node_did,
                version: 1,
                lease_cid,
                original_cid,
                renewer_epoch: self.renewer_epoch,
                lease_generation,
                previous_stamp_cid,
            },
        };
        let bytes = serde_ipld_dagcbor::to_vec(&signed)?;
        let signature = self.key.sign(&bytes).to_bytes().to_vec();
        let cid = crate::hash::hash(&bytes).to_cid(0x55).to_string();
        Ok((bytes, signature, cid))
    }
}

/// Return the dedicated node renewer DID, initial epoch, and raw public key.
pub fn renewal_identity(secret: &StaticSecret) -> (String, u64, [u8; 32]) {
    renewal_identity_at_epoch(secret, 1)
}

pub fn renewal_identity_at_epoch(secret: &StaticSecret, epoch: u64) -> (String, u64, [u8; 32]) {
    renewal_identity_from_seed_at_epoch(secret.derive_key(RENEWER_KEY_CONTEXT), epoch)
}

pub fn renewal_identity_from_seed(seed: [u8; 32]) -> (String, u64, [u8; 32]) {
    renewal_identity_from_seed_at_epoch(seed, 1)
}

pub fn renewal_identity_from_seed_at_epoch(seed: [u8; 32], epoch: u64) -> (String, u64, [u8; 32]) {
    let signer = SigningKey::from_bytes(&seed);
    let bytes = signer.verifying_key().to_bytes();
    let public = libp2p::identity::ed25519::PublicKey::try_from_bytes(&bytes)
        .expect("32-byte Ed25519 public key");
    let did = crate::keys::public_key_to_did_key(public.into());
    (did, epoch, bytes)
}

pub fn is_renewer_did(secret: &StaticSecret, did: &str) -> bool {
    is_renewal_key(secret.derive_key(RENEWER_KEY_CONTEXT), did)
}

/// Whether `did` names the renewal key of `seed`.
pub(crate) fn is_renewal_key(seed: [u8; 32], did: &str) -> bool {
    crate::did_resolution::ed25519_public_key(did)
        .is_some_and(|key| key == renewal_identity_from_seed(seed).2)
}

pub fn is_renewal_capability(ability: &str, resource: &str, original_cid: &str) -> bool {
    ability == "tinycloud.delegation/renew"
        && resource == format!("urn:cid:{original_cid}")
        && canonical_cid(original_cid).is_ok()
}
/// Persist and return the current renewer identity during node startup.
pub async fn initialize_renewal_identity<C: TransactionTrait + ConnectionTrait>(
    conn: &C,
    seed: [u8; 32],
) -> Result<(String, u64, [u8; 32]), RenewalStoreError> {
    let (current_did, _, public_key) = renewal_identity_from_seed(seed);
    let tx = crate::db::begin_write_transaction(conn, None).await?;
    let backend = tx.get_database_backend();
    tx.execute_unprepared(
        "INSERT INTO renewal_identity (id, renewer_did, epoch) VALUES (1, NULL, 0) ON CONFLICT (id) DO NOTHING",
    )
    .await?;
    let query = match backend {
        DatabaseBackend::Postgres => {
            "SELECT renewer_did, epoch FROM renewal_identity WHERE id = 1 FOR UPDATE"
        }
        DatabaseBackend::Sqlite => "SELECT renewer_did, epoch FROM renewal_identity WHERE id = 1",
        DatabaseBackend::MySql => return Err(RenewalStoreError::InvalidInput),
    };
    let row = tx
        .query_one(Statement::from_string(backend, query))
        .await?
        .ok_or(RenewalStoreError::InvalidInput)?;
    let previous_did: Option<String> = row.try_get("", "renewer_did")?;
    let previous_epoch: i64 = row.try_get("", "epoch")?;
    let epoch = match previous_did.as_deref() {
        None if previous_epoch == 0 => 1,
        Some(previous) if previous == current_did && previous_epoch > 0 => previous_epoch as u64,
        Some(_) if previous_epoch > 0 && previous_epoch < i64::MAX => previous_epoch as u64 + 1,
        _ => return Err(RenewalStoreError::InvalidInput),
    };
    if previous_did.as_deref() != Some(current_did.as_str()) {
        tx.execute(Statement::from_sql_and_values(
            backend,
            "UPDATE renewal_identity SET renewer_did = $1, epoch = $2 WHERE id = 1",
            [
                Value::String(Some(Box::new(current_did.clone()))),
                Value::BigInt(Some(epoch as i64)),
            ],
        ))
        .await?;
    }
    tx.commit().await?;
    Ok((current_did, epoch, public_key))
}

pub async fn current_renewal_identity<C: ConnectionTrait>(
    db: &C,
    secret: &StaticSecret,
) -> Result<(String, u64, [u8; 32]), RenewalStoreError> {
    current_renewal_identity_from_seed(db, secret.derive_key(RENEWER_KEY_CONTEXT)).await
}

pub async fn current_renewal_identity_from_seed<C: ConnectionTrait>(
    db: &C,
    seed: [u8; 32],
) -> Result<(String, u64, [u8; 32]), RenewalStoreError> {
    let backend = db.get_database_backend();
    let query = match backend {
        DatabaseBackend::Postgres => {
            "SELECT renewer_did, epoch FROM renewal_identity WHERE id = 1 FOR SHARE"
        }
        DatabaseBackend::Sqlite => "SELECT renewer_did, epoch FROM renewal_identity WHERE id = 1",
        DatabaseBackend::MySql => return Err(RenewalStoreError::InvalidInput),
    };
    let row = db
        .query_one(Statement::from_string(backend, query))
        .await?
        .ok_or(RenewalStoreError::IdentityEpoch)?;
    let stored_did: Option<String> = row.try_get("", "renewer_did")?;
    let epoch: i64 = row.try_get("", "epoch")?;
    let (derived_did, _, public_key) = renewal_identity_from_seed(seed);
    if stored_did.as_deref() != Some(derived_did.as_str()) || epoch <= 0 {
        return Err(RenewalStoreError::IdentityEpoch);
    }
    Ok((derived_did, epoch as u64, public_key))
}

pub async fn lease_for_original<C: ConnectionTrait>(
    db: &C,
    original_cid: &str,
    identity: &RenewalNodeIdentity,
) -> Result<Option<LeaseRecord>, RenewalStoreError> {
    lease_for_original_at(db, original_cid, verifier_now().unix_timestamp(), identity).await
}

async fn lease_for_original_at<C: ConnectionTrait>(
    db: &C,
    original_cid: &str,
    verifier_now: i64,
    identity: &RenewalNodeIdentity,
) -> Result<Option<LeaseRecord>, RenewalStoreError> {
    let (original_cid, original) = canonical_cid(original_cid)?;
    if is_revoked_chain(db, &original).await? {
        return Ok(None);
    }
    let now = db_datetime(verifier_now)?;
    let epoch = i64::try_from(identity.epoch).map_err(|_| RenewalStoreError::InvalidInput)?;
    let rows = db
        .query_all(Statement::from_sql_and_values(
            db.get_database_backend(),
            "SELECT lease_cid, grantor, renewer_did, renewer_epoch, lease_expiry, period_seconds, state, generation FROM renewal_lease WHERE original_canonical = $1 AND state = 'active' AND lease_expiry > $2 AND renewer_did = $3 AND renewer_epoch = $4 ORDER BY lease_cid",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
                Value::TimeDateTime(Some(Box::new(now))),
                Value::String(Some(Box::new(identity.renewer_did.clone()))),
                Value::BigInt(Some(epoch)),
            ],
        ))
        .await?;
    let mut selected = None;
    for row in rows {
        let lease_bytes: Vec<u8> = row.try_get("", "lease_cid")?;
        let lease = Hash::try_from(lease_bytes).map_err(DbErr::from)?;
        if is_revoked_chain(db, &lease).await? {
            continue;
        }
        if selected.is_some() {
            return Err(RenewalStoreError::InvalidInput);
        }
        let expiry: OffsetDateTime = row.try_get("", "lease_expiry")?;
        selected = Some(LeaseRecord {
            original_cid: original_cid.clone(),
            lease_cid: lease.to_cid(0x55).to_string(),
            grantor: row.try_get("", "grantor")?,
            renewer_did: row.try_get("", "renewer_did")?,
            renewer_epoch: row.try_get::<i64>("", "renewer_epoch")? as u64,
            lease_expiry: expiry.unix_timestamp(),
            period_seconds: row.try_get::<i64>("", "period_seconds")? as u64,
            state: row.try_get("", "state")?,
            generation: row.try_get::<i64>("", "generation")? as u64,
        });
    }
    Ok(selected)
}
/// Default bounded page size for paged renewal-scheduler discovery.
pub const DEFAULT_RENEWAL_PAGE_SIZE: u64 = 256;

/// Keyset cursor for [`active_lease_candidates_page`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenewalCandidateCursor {
    pub lease_expiry: OffsetDateTime,
    pub original_canonical: Vec<u8>,
    pub lease_cid: Vec<u8>,
}

/// Candidate lease returned by [`active_lease_candidates_page`] along with the
/// latest `renewal_stamp.new_end` observed on the discovery connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenewalLeaseCandidate {
    pub record: LeaseRecord,
    pub original_hash: Hash,
    pub lease_hash: Hash,
    pub original_expiry: i64,
    pub latest_stamp_end: Option<i64>,
}

/// Lists one keyset-bounded page of active leases for `identity`, including
/// `MAX(renewal_stamp.new_end)` so the scheduler only queries Primary for
/// leases that are due (or lack a stamp hint).
pub async fn active_lease_candidates_page<C: ConnectionTrait>(
    db: &C,
    identity: &RenewalNodeIdentity,
    after: Option<&RenewalCandidateCursor>,
    limit: u64,
) -> Result<(Vec<RenewalLeaseCandidate>, Option<RenewalCandidateCursor>), RenewalStoreError> {
    if limit == 0 {
        return Ok((Vec::new(), None));
    }
    let backend = db.get_database_backend();
    let verifier_now = verifier_now().unix_timestamp();
    let now = db_datetime(verifier_now)?;
    let epoch = i64::try_from(identity.epoch).map_err(|_| RenewalStoreError::InvalidInput)?;
    let (sql, values) = match after {
        None => (
            "SELECT l.original_canonical, l.lease_cid, l.grantor, l.renewer_did, l.renewer_epoch, \
                    l.lease_expiry, l.original_expiry, l.period_seconds, l.state, l.generation, \
                    (SELECT MAX(s.new_end) FROM renewal_stamp s \
                     WHERE s.original_canonical = l.original_canonical \
                       AND s.lease_cid = l.lease_cid \
                       AND s.renewer_epoch = l.renewer_epoch) AS latest_stamp_end \
             FROM renewal_lease l \
             WHERE l.state = 'active' AND l.renewer_did = $1 AND l.renewer_epoch = $2 AND l.lease_expiry > $3 \
             ORDER BY l.lease_expiry, l.original_canonical, l.lease_cid \
             LIMIT $4",
            vec![
                Value::String(Some(Box::new(identity.renewer_did.clone()))),
                Value::BigInt(Some(epoch)),
                Value::TimeDateTime(Some(Box::new(now))),
                Value::BigUnsigned(Some(limit)),
            ],
        ),
        Some(cursor) => (
            "SELECT l.original_canonical, l.lease_cid, l.grantor, l.renewer_did, l.renewer_epoch, \
                    l.lease_expiry, l.original_expiry, l.period_seconds, l.state, l.generation, \
                    (SELECT MAX(s.new_end) FROM renewal_stamp s \
                     WHERE s.original_canonical = l.original_canonical \
                       AND s.lease_cid = l.lease_cid \
                       AND s.renewer_epoch = l.renewer_epoch) AS latest_stamp_end \
             FROM renewal_lease l \
             WHERE l.state = 'active' AND l.renewer_did = $1 AND l.renewer_epoch = $2 AND l.lease_expiry > $3 \
               AND (l.lease_expiry, l.original_canonical, l.lease_cid) > ($4, $5, $6) \
             ORDER BY l.lease_expiry, l.original_canonical, l.lease_cid \
             LIMIT $7",
            vec![
                Value::String(Some(Box::new(identity.renewer_did.clone()))),
                Value::BigInt(Some(epoch)),
                Value::TimeDateTime(Some(Box::new(now))),
                Value::TimeDateTime(Some(Box::new(db_datetime(cursor.lease_expiry.unix_timestamp())?))),
                Value::Bytes(Some(Box::new(cursor.original_canonical.clone()))),
                Value::Bytes(Some(Box::new(cursor.lease_cid.clone()))),
                Value::BigUnsigned(Some(limit)),
            ],
        ),
    };
    let rows = db
        .query_all(Statement::from_sql_and_values(backend, sql, values))
        .await?;
    let mut candidates = Vec::with_capacity(rows.len());
    let mut next_cursor = None;
    let is_full = rows.len() as u64 >= limit;
    for row in rows {
        let original_bytes: Vec<u8> = row.try_get("", "original_canonical")?;
        let lease_bytes: Vec<u8> = row.try_get("", "lease_cid")?;
        let expiry: OffsetDateTime = row.try_get("", "lease_expiry")?;
        let original_expiry: OffsetDateTime = row.try_get("", "original_expiry")?;
        let latest_stamp_end: Option<OffsetDateTime> = row.try_get("", "latest_stamp_end")?;
        let original_hash = Hash::try_from(original_bytes.clone()).map_err(DbErr::from)?;
        let lease_hash = Hash::try_from(lease_bytes.clone()).map_err(DbErr::from)?;
        next_cursor = Some(RenewalCandidateCursor {
            lease_expiry: expiry,
            original_canonical: original_bytes,
            lease_cid: lease_bytes,
        });
        candidates.push(RenewalLeaseCandidate {
            record: LeaseRecord {
                original_cid: original_hash.to_cid(0x55).to_string(),
                lease_cid: lease_hash.to_cid(0x55).to_string(),
                grantor: row.try_get("", "grantor")?,
                renewer_did: row.try_get("", "renewer_did")?,
                renewer_epoch: row.try_get::<i64>("", "renewer_epoch")? as u64,
                lease_expiry: expiry.unix_timestamp(),
                period_seconds: row.try_get::<i64>("", "period_seconds")? as u64,
                state: row.try_get("", "state")?,
                generation: row.try_get::<i64>("", "generation")? as u64,
            },
            original_hash,
            lease_hash,
            original_expiry: original_expiry.unix_timestamp(),
            latest_stamp_end: latest_stamp_end.map(OffsetDateTime::unix_timestamp),
        });
    }
    if !is_full {
        next_cursor = None;
    }
    Ok((candidates, next_cursor))
}

/// Primary deadline sweep returning active leases for `identity` whose
/// `COALESCE(MAX(renewal_stamp.new_end), original_expiry)` falls within
/// `now + horizon_secs` (covering `<600s` leases even if a read replica lags).
pub async fn active_due_candidates_on_primary<C: ConnectionTrait>(
    primary: &C,
    identity: &RenewalNodeIdentity,
    now_secs: i64,
    horizon_secs: u64,
    limit: u64,
) -> Result<Vec<RenewalLeaseCandidate>, RenewalStoreError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let backend = primary.get_database_backend();
    let now = db_datetime(now_secs)?;
    let horizon = db_datetime(now_secs.saturating_add(horizon_secs.min(i64::MAX as u64) as i64))?;
    let epoch = i64::try_from(identity.epoch).map_err(|_| RenewalStoreError::InvalidInput)?;
    let sql =
        "SELECT l.original_canonical, l.lease_cid, l.grantor, l.renewer_did, l.renewer_epoch, \
                      l.lease_expiry, l.original_expiry, l.period_seconds, l.state, l.generation, \
                      (SELECT MAX(s.new_end) FROM renewal_stamp s \
                       WHERE s.original_canonical = l.original_canonical \
                         AND s.lease_cid = l.lease_cid \
                         AND s.renewer_epoch = l.renewer_epoch) AS latest_stamp_end \
               FROM renewal_lease l \
               WHERE l.state = 'active' AND l.renewer_did = $1 AND l.renewer_epoch = $2 \
                 AND l.lease_expiry > $3 \
                 AND COALESCE( \
                       (SELECT MAX(s.new_end) FROM renewal_stamp s \
                        WHERE s.original_canonical = l.original_canonical \
                          AND s.lease_cid = l.lease_cid \
                          AND s.renewer_epoch = l.renewer_epoch), \
                       l.original_expiry \
                     ) <= $4 \
               ORDER BY l.lease_expiry, l.original_canonical, l.lease_cid \
               LIMIT $5";
    let rows = primary
        .query_all(Statement::from_sql_and_values(
            backend,
            sql,
            [
                Value::String(Some(Box::new(identity.renewer_did.clone()))),
                Value::BigInt(Some(epoch)),
                Value::TimeDateTime(Some(Box::new(now))),
                Value::TimeDateTime(Some(Box::new(horizon))),
                Value::BigUnsigned(Some(limit)),
            ],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let original_bytes: Vec<u8> = row.try_get("", "original_canonical")?;
        let lease_bytes: Vec<u8> = row.try_get("", "lease_cid")?;
        let expiry: OffsetDateTime = row.try_get("", "lease_expiry")?;
        let original_expiry: OffsetDateTime = row.try_get("", "original_expiry")?;
        let latest_stamp_end: Option<OffsetDateTime> = row.try_get("", "latest_stamp_end")?;
        let original_hash = Hash::try_from(original_bytes).map_err(DbErr::from)?;
        let lease_hash = Hash::try_from(lease_bytes).map_err(DbErr::from)?;
        out.push(RenewalLeaseCandidate {
            record: LeaseRecord {
                original_cid: original_hash.to_cid(0x55).to_string(),
                lease_cid: lease_hash.to_cid(0x55).to_string(),
                grantor: row.try_get("", "grantor")?,
                renewer_did: row.try_get("", "renewer_did")?,
                renewer_epoch: row.try_get::<i64>("", "renewer_epoch")? as u64,
                lease_expiry: expiry.unix_timestamp(),
                period_seconds: row.try_get::<i64>("", "period_seconds")? as u64,
                state: row.try_get("", "state")?,
                generation: row.try_get::<i64>("", "generation")? as u64,
            },
            original_hash,
            lease_hash,
            original_expiry: original_expiry.unix_timestamp(),
            latest_stamp_end: latest_stamp_end.map(OffsetDateTime::unix_timestamp),
        });
    }
    Ok(out)
}

const NON_PG_REVOKED_CHAINS_CHUNK: usize = 200;

/// Batch-check revocation chains (including `delegation_cid_alias` twins and
/// fail-closed chain-depth overflow) for a page of candidate hashes in one
/// Primary SQL round trip on PostgreSQL (`UNNEST($1::bytea[])`), or chunked
/// queries on non-PostgreSQL backends to stay well below SQLite's compound
/// SELECT term limit. The state of the policy roots among the chains' ends
/// comes from the root registry, by primary key.
pub async fn revoked_chains_batch<C: ConnectionTrait>(
    primary: &C,
    ids: &[Hash],
) -> Result<std::collections::HashSet<Hash>, RenewalStoreError> {
    use std::collections::HashSet;
    let mut unique: Vec<Hash> = ids.to_vec();
    unique.sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
    unique.dedup();
    if unique.is_empty() {
        return Ok(HashSet::new());
    }
    let backend = primary.get_database_backend();
    let max_nodes = crate::models::revocation::MAX_CHAIN_TRAVERSAL_NODES;
    let query_body = format!(
        "chain(root, id, depth) AS ( \
           SELECT root, id, 0 FROM seed \
           UNION \
           SELECT c.root, p.parent, c.depth + 1 \
           FROM parent_delegation p \
           JOIN chain c ON p.child = c.id \
           WHERE c.depth < {max_nodes} \
         ), \
         equivalent(root, id) AS ( \
           SELECT root, id FROM chain \
           UNION \
           SELECT c.root, twin.id \
           FROM chain c \
           JOIN delegation_cid_alias a ON a.id = c.id \
           JOIN delegation_cid_alias twin ON twin.canonical = a.canonical \
         ) \
         SELECT e.root AS root, e.id AS id, 1 AS revoked \
         FROM equivalent e \
         JOIN revocation r ON r.revoked = e.id \
         UNION \
         SELECT c.root AS root, c.id AS id, 1 AS revoked \
         FROM chain c \
         JOIN parent_delegation p ON p.child = c.id \
         WHERE c.depth = {max_nodes} \
         UNION \
         SELECT e.root AS root, e.id AS id, 0 AS revoked \
         FROM equivalent e \
         WHERE NOT EXISTS (SELECT 1 FROM parent_delegation p WHERE p.child = e.id)"
    );
    let mut revoked = HashSet::new();
    // The parentless ends of each chain: those that are policy roots have
    // their state in the root registry.
    let mut ends: Vec<(Hash, Hash)> = Vec::new();
    let mut collect = |rows: Vec<sea_orm::QueryResult>| -> Result<(), DbErr> {
        for row in rows {
            let root = Hash::try_from(row.try_get::<Vec<u8>>("", "root")?)?;
            if row.try_get::<i32>("", "revoked")? != 0 {
                revoked.insert(root);
            } else {
                ends.push((root, Hash::try_from(row.try_get::<Vec<u8>>("", "id")?)?));
            }
        }
        Ok(())
    };
    if backend == DatabaseBackend::Postgres {
        let sql = format!(
            "WITH RECURSIVE seed(root, id) AS ( \
               SELECT v AS root, v AS id FROM UNNEST($1::bytea[]) AS t(v) \
             ), {query_body}"
        );
        let values = vec![Value::Array(
            sea_orm::sea_query::ArrayType::Bytes,
            Some(Box::new(
                unique
                    .iter()
                    .map(|id| Value::Bytes(Some(Box::new(Vec::<u8>::from(*id)))))
                    .collect(),
            )),
        )];
        collect(
            primary
                .query_all(Statement::from_sql_and_values(backend, sql, values))
                .await?,
        )?;
        unique.clear();
    }
    for chunk in unique.chunks(NON_PG_REVOKED_CHAINS_CHUNK) {
        let mut seed_sql = String::with_capacity(chunk.len() * 24 + 32);
        let mut values = Vec::with_capacity(chunk.len());
        for (idx, id) in chunk.iter().enumerate() {
            if idx > 0 {
                seed_sql.push_str(" UNION ");
            }
            seed_sql.push_str(&format!("SELECT ${} AS root, ${} AS id", idx + 1, idx + 1));
            values.push(Value::Bytes(Some(Box::new(Vec::<u8>::from(*id)))));
        }
        let sql = format!("WITH RECURSIVE seed(root, id) AS ({seed_sql}), {query_body}");
        collect(
            primary
                .query_all(Statement::from_sql_and_values(backend, sql, values))
                .await?,
        )?;
    }
    ends.retain(|(root, _)| !revoked.contains(root));
    let revoked_roots =
        crate::models::revocation::revoked_in_registry(primary, ends.iter().map(|(_, end)| *end))
            .await?;
    revoked.extend(
        ends.into_iter()
            .filter_map(|(root, end)| revoked_roots.contains(&end).then_some(root)),
    );
    Ok(revoked)
}

/// Lists active leases for the identity captured during node startup.
pub async fn active_leases_for_current_epoch<C: ConnectionTrait>(
    db: &C,
    identity: &RenewalNodeIdentity,
) -> Result<Vec<LeaseRecord>, RenewalStoreError> {
    let backend = db.get_database_backend();
    let verifier_now = verifier_now().unix_timestamp();
    let now = db_datetime(verifier_now)?;
    let epoch = i64::try_from(identity.epoch).map_err(|_| RenewalStoreError::InvalidInput)?;
    let rows = db
        .query_all(Statement::from_sql_and_values(
            backend,
            "SELECT DISTINCT original_canonical FROM renewal_lease WHERE state = 'active' AND lease_expiry > $1 AND renewer_did = $2 AND renewer_epoch = $3 ORDER BY original_canonical",
            [
                Value::TimeDateTime(Some(Box::new(now))),
                Value::String(Some(Box::new(identity.renewer_did.clone()))),
                Value::BigInt(Some(epoch)),
            ],
        ))
        .await?;
    let mut leases = Vec::with_capacity(rows.len());
    for row in rows {
        let bytes: Vec<u8> = row.try_get("", "original_canonical")?;
        let original = Hash::try_from(bytes).map_err(DbErr::from)?;
        let original_cid = original.to_cid(0x55).to_string();
        if let Some(lease) =
            lease_for_original_at(db, &original_cid, verifier_now, identity).await?
        {
            leases.push(lease);
        }
    }
    Ok(leases)
}

pub async fn authorize_renewal_invocation<C: ConnectionTrait>(
    db: &C,
    invocation: &crate::util::InvocationInfo,
    original_cid: &str,
    identity: &RenewalNodeIdentity,
) -> Result<(), RenewalStoreError> {
    authorize_renewal_invocation_at(
        db,
        invocation,
        original_cid,
        identity,
        verifier_now().unix_timestamp(),
        None,
    )
    .await
}

async fn authorize_renewal_invocation_at<C: ConnectionTrait>(
    db: &C,
    invocation: &crate::util::InvocationInfo,
    original_cid: &str,
    identity: &RenewalNodeIdentity,
    verifier_now: i64,
    encryption: Option<&ColumnEncryption>,
) -> Result<(), RenewalStoreError> {
    use crate::models::revocation::{ControlAction, ControlProofDecision};
    if invocation.capabilities.len() != 1
        || !invocation.capabilities[0].caveats.0.is_empty()
        || !is_renewal_capability(
            invocation.capabilities[0].ability.as_ref().as_ref(),
            &invocation.capabilities[0].resource.to_string(),
            original_cid,
        )
    {
        return Err(RenewalStoreError::Unauthorized);
    }
    let lease = lease_for_original_at(db, original_cid, verifier_now, identity)
        .await?
        .ok_or(RenewalStoreError::LeaseUnavailable)?;
    if invocation.invoker != lease.renewer_did {
        return Err(RenewalStoreError::Unauthorized);
    }
    let lease_parent =
        Cid::from_str(&lease.lease_cid).map_err(|_| RenewalStoreError::InvalidInput)?;
    if invocation.parents.as_slice() != [lease_parent] {
        return Err(RenewalStoreError::Unauthorized);
    }
    let (_, target) = canonical_cid(original_cid)?;
    if is_revoked_chain(db, &target).await? {
        return Err(RenewalStoreError::Revoked);
    }
    let original = crate::models::revocation::target_for_cid(db, target)
        .await?
        .ok_or(RenewalStoreError::Unauthorized)?;

    match crate::models::revocation::control_proof_decision_at_with_encryption(
        db,
        &invocation.invoker,
        &invocation.parents,
        ControlAction::Renew,
        &target,
        unix_time(verifier_now)?,
        encryption,
    )
    .await?
    {
        ControlProofDecision::Scoped(control)
            if control.directly_authorizes_cid(&target, &original) =>
        {
            Ok(())
        }
        _ => Err(RenewalStoreError::Unauthorized),
    }
}

fn canonical_cid(value: &str) -> Result<(String, Hash), RenewalStoreError> {
    let cid = Cid::from_str(value).map_err(|_| RenewalStoreError::InvalidInput)?;
    let canonical = cid.to_string();
    if canonical != value {
        return Err(RenewalStoreError::InvalidInput);
    }
    Ok((canonical, Hash::from(cid)))
}

fn cid_hash_bytes(value: &str) -> Result<Vec<u8>, RenewalStoreError> {
    Ok(Vec::<u8>::from(canonical_cid(value)?.1))
}

fn unix_time(value: i64) -> Result<OffsetDateTime, RenewalStoreError> {
    OffsetDateTime::from_unix_timestamp(value).map_err(|_| RenewalStoreError::InvalidInput)
}

fn db_datetime(value: i64) -> Result<time::PrimitiveDateTime, RenewalStoreError> {
    let timestamp = unix_time(value)?.to_offset(time::UtcOffset::UTC);
    Ok(timestamp.date().with_time(timestamp.time()))
}

pub(crate) fn lease_original_from_signed(
    lease: &crate::events::Delegation,
) -> Result<Option<String>, RenewalStoreError> {
    let info = signed_delegation_info(lease.serialized_bytes())?;
    if info.delegation_mode == crate::util::DelegationMode::Invalid {
        return Err(RenewalStoreError::InvalidInput);
    }
    let renew_capabilities = info
        .capabilities
        .iter()
        .filter(|capability| capability.ability.as_ref().as_ref() == "tinycloud.delegation/renew")
        .collect::<Vec<_>>();
    if renew_capabilities.is_empty() {
        return Ok(None);
    }
    if info.capabilities.len() != 1
        || renew_capabilities.len() != 1
        || !renew_capabilities[0].caveats.0.is_empty()
    {
        return Err(RenewalStoreError::Unauthorized);
    }
    let resource = renew_capabilities[0].resource.to_string();
    let original_cid = resource
        .strip_prefix("urn:cid:")
        .ok_or(RenewalStoreError::Unauthorized)?;
    if !is_renewal_capability(
        renew_capabilities[0].ability.as_ref().as_ref(),
        &resource,
        original_cid,
    ) {
        return Err(RenewalStoreError::Unauthorized);
    }
    Ok(Some(original_cid.to_owned()))
}

fn signed_delegation_info(bytes: &[u8]) -> Result<crate::util::DelegationInfo, RenewalStoreError> {
    let signed = tinycloud_auth::authorization::TinyCloudDelegation::from_bytes(bytes)
        .map_err(|_| RenewalStoreError::InvalidInput)?;
    crate::util::DelegationInfo::try_from_stored(signed)
        .map_err(|_| RenewalStoreError::InvalidInput)
}

async fn verify_signed_signature(
    info: &crate::util::DelegationInfo,
) -> Result<(), RenewalStoreError> {
    match &info.delegation {
        tinycloud_auth::authorization::TinyCloudDelegation::Ucan(ucan) => {
            crate::did_resolution::verify_ucan_signature(ucan)
                .await
                .map_err(|_| RenewalStoreError::InvalidInput)?;
        }
        tinycloud_auth::authorization::TinyCloudDelegation::Cacao(cacao) => {
            cacao
                .verify()
                .await
                .map_err(|_| RenewalStoreError::InvalidInput)?;
        }
    }
    Ok(())
}

async fn load_renewal_snapshot<C: ConnectionTrait>(
    db: &C,
    roots: &[Hash],
    stable_node_did: &str,
    renewer_did: &str,
    renewer_epoch: u64,
    verifier_now: i64,
) -> Result<crate::auth_graph::AuthGraphSnapshot, RenewalStoreError> {
    crate::auth_graph::AuthGraphSnapshot::load_with_renewal_identity(
        db,
        roots,
        stable_node_did,
        renewer_did,
        renewer_epoch,
        verifier_now,
    )
    .await
    .map_err(|error| match error {
        crate::auth_graph::ChainTraversalError::Db(error) => RenewalStoreError::Db(error),
        crate::auth_graph::ChainTraversalError::LimitExceeded => {
            RenewalStoreError::LeaseUnavailable
        }
    })
}

/// TC-3443: decline when the original's holder is a session key with a live
/// retire row. A holder that is not retired passes; so does a missing
/// original, which the chain checks decline on their own.
fn refuse_retired_holder(
    snapshot: &crate::auth_graph::AuthGraphSnapshot,
    original: &Hash,
    now: i64,
) -> Result<(), RenewalStoreError> {
    let Some(holder) = snapshot.delegation(original).map(|row| &row.delegatee) else {
        return Ok(());
    };
    let now =
        OffsetDateTime::from_unix_timestamp(now).map_err(|_| RenewalStoreError::InvalidInput)?;
    if snapshot.retired_at(holder, now).is_some() {
        return Err(RenewalStoreError::SessionRetired(format!(
            "holder {holder} of the renewed delegation signed out"
        )));
    }
    Ok(())
}

fn live_chain_effective_ends(
    snapshot: &crate::auth_graph::AuthGraphSnapshot,
    root: &Hash,
    now: i64,
) -> Result<Vec<(Hash, i64)>, RenewalStoreError> {
    if snapshot.is_revoked(root) || snapshot.first_revoked_ancestor(root).is_some() {
        return Err(RenewalStoreError::Revoked);
    }
    let chain = snapshot.chain_ids_from(root);
    if chain.is_empty() {
        return Err(RenewalStoreError::LeaseUnavailable);
    }
    let mut ends = Vec::with_capacity(chain.len());
    for id in chain {
        let delegation = snapshot
            .delegation(&id)
            .ok_or(RenewalStoreError::LeaseUnavailable)?;
        if delegation
            .not_before
            .is_some_and(|start| start.unix_timestamp() > now)
        {
            return Err(RenewalStoreError::LeaseUnavailable);
        }
        let end = snapshot
            .effective_expiry(&id)
            .ok_or(RenewalStoreError::LeaseUnavailable)?;
        if end <= now {
            return Err(RenewalStoreError::LeaseUnavailable);
        }
        ends.push((id, end));
    }
    Ok(ends)
}

/// Register a renewal lease inside the caller's transaction. Signatures in
/// `verified` (the lease's, its stored original's) were checked before the
/// transaction by [`preverify_lease`] and are not checked again (TC-2986).
pub(crate) async fn register_lease<C: ConnectionTrait>(
    tx: &C,
    lease_event: &crate::events::Delegation,
    renewal_seed: [u8; 32],
    renewer_epoch: u64,
    stable_node_did: &str,
    encryption: Option<&crate::encryption::ColumnEncryption>,
    verified: &crate::db::PreVerified,
) -> Result<(), RenewalStoreError> {
    register_lease_checked(
        tx,
        lease_event,
        renewal_seed,
        renewer_epoch,
        stable_node_did,
        encryption,
        verified,
        verifier_now().unix_timestamp(),
    )
    .await
}

#[cfg(test)]
async fn register_lease_at<C: ConnectionTrait>(
    tx: &C,
    lease_event: &crate::events::Delegation,
    renewal_seed: [u8; 32],
    renewer_epoch: u64,
    stable_node_did: &str,
    encryption: Option<&crate::encryption::ColumnEncryption>,
    now: i64,
) -> Result<(), RenewalStoreError> {
    register_lease_checked(
        tx,
        lease_event,
        renewal_seed,
        renewer_epoch,
        stable_node_did,
        encryption,
        &crate::db::PreVerified::default(),
        now,
    )
    .await
}

/// Check the stored original a renewal lease renews, on `db`, before the
/// lease's transaction (TC-2986): it must be stored, match its address and
/// verify, as the transaction requires, and the lease must be issued by the
/// original's delegator (TC-3000), so a stranger's lease takes no lock.
/// Returns its content hash. The lease's own signature is checked by the
/// caller.
pub(crate) async fn preverify_lease_original<C: ConnectionTrait>(
    db: &C,
    lease_event: &crate::events::Delegation,
    encryption: Option<&crate::encryption::ColumnEncryption>,
) -> Result<Hash, RenewalStoreError> {
    let original_cid =
        lease_original_from_signed(lease_event)?.ok_or(RenewalStoreError::Unauthorized)?;
    let (_, original) = canonical_cid(&original_cid)?;
    let (original_bytes, _) = stored_original(db, original, encryption)
        .await?
        .ok_or(RenewalStoreError::InvalidInput)?;
    let original_info = signed_delegation_info(&original_bytes)?;
    if original_info.delegation_mode == crate::util::DelegationMode::Invalid {
        return Err(RenewalStoreError::InvalidInput);
    }
    verify_signed_signature(&original_info).await?;
    if lease_event.0.delegator != original_info.delegator {
        return Err(RenewalStoreError::Unauthorized);
    }
    Ok(original)
}

/// The stored original delegation `original` addresses, decrypted and checked
/// against its address, with its graph row; `None` when it is not stored.
async fn stored_original<C: ConnectionTrait>(
    db: &C,
    original: Hash,
    encryption: Option<&crate::encryption::ColumnEncryption>,
) -> Result<Option<(Vec<u8>, sea_orm::QueryResult)>, RenewalStoreError> {
    let Some(original_row) = db.query_one(Statement::from_sql_and_values(
        db.get_database_backend(),
        "SELECT serialization, serialization_format, delegator, delegatee, expiry FROM delegation WHERE id = $1",
        [Value::Bytes(Some(Box::new(Vec::<u8>::from(original))))],
    )).await? else {
        return Ok(None);
    };
    let stored_bytes: Vec<u8> = original_row.try_get("", "serialization")?;
    let stored_format: i16 = original_row.try_get("", "serialization_format")?;
    let original_id_bytes = Vec::<u8>::from(original);
    let original_bytes = crate::encryption::maybe_decrypt(
        encryption,
        &stored_bytes,
        crate::encryption::RowBinding::new("delegation", "serialization", &[&original_id_bytes]),
        stored_format,
    )
    .map_err(|_| RenewalStoreError::InvalidInput)?;
    if crate::hash::hash(&original_bytes) != original {
        return Err(RenewalStoreError::InvalidInput);
    }
    Ok(Some((original_bytes, original_row)))
}

#[allow(clippy::too_many_arguments)]
async fn register_lease_checked<C: ConnectionTrait>(
    tx: &C,
    lease_event: &crate::events::Delegation,
    renewal_seed: [u8; 32],
    renewer_epoch: u64,
    stable_node_did: &str,
    encryption: Option<&crate::encryption::ColumnEncryption>,
    verified: &crate::db::PreVerified,
    now: i64,
) -> Result<(), RenewalStoreError> {
    let lease_bytes = lease_event.serialized_bytes();
    let lease = signed_delegation_info(lease_bytes)?;
    if lease.delegation_mode == crate::util::DelegationMode::Invalid {
        return Err(RenewalStoreError::InvalidInput);
    }
    let lease_hash = crate::hash::hash(lease_bytes);
    if !verified.contains(&lease_hash) {
        verify_signed_signature(&lease).await?;
    }
    let original_cid =
        lease_original_from_signed(lease_event)?.ok_or(RenewalStoreError::Unauthorized)?;
    let (original_cid, original) = canonical_cid(&original_cid)?;

    let lease = &lease;

    let (original_bytes, original_row) = stored_original(tx, original, encryption)
        .await?
        .ok_or(RenewalStoreError::InvalidInput)?;
    let original_info = signed_delegation_info(&original_bytes)?;
    if original_info.delegation_mode == crate::util::DelegationMode::Invalid {
        return Err(RenewalStoreError::InvalidInput);
    }
    if !verified.contains(&original) {
        verify_signed_signature(&original_info).await?;
    }
    let graph_delegator: String = original_row.try_get("", "delegator")?;
    let graph_delegatee: String = original_row.try_get("", "delegatee")?;
    let graph_expiry: Option<OffsetDateTime> = original_row.try_get("", "expiry")?;
    if graph_delegator != original_info.delegator
        || graph_delegatee != original_info.delegate
        || graph_expiry != original_info.expiry
    {
        return Err(RenewalStoreError::InvalidInput);
    }
    let original_expiry = original_info
        .expiry
        .ok_or(RenewalStoreError::InvalidInput)?;
    let period = period_seconds(
        original_expiry.unix_timestamp(),
        original_info.not_before.map(|value| value.unix_timestamp()),
        original_info.issued_at.map(|value| value.unix_timestamp()),
        match original_info.delegation {
            tinycloud_auth::authorization::TinyCloudDelegation::Ucan(_) => OriginalFormat::Ucan,
            tinycloud_auth::authorization::TinyCloudDelegation::Cacao(_) => OriginalFormat::Cacao,
        },
    )?;
    let lease_expiry = lease.expiry.ok_or(RenewalStoreError::InvalidInput)?;
    let lease_format = match &lease.delegation {
        tinycloud_auth::authorization::TinyCloudDelegation::Ucan(_) => OriginalFormat::Ucan,
        tinycloud_auth::authorization::TinyCloudDelegation::Cacao(_) => OriginalFormat::Cacao,
    };
    let lease_not_before = match (lease.not_before, lease_format, lease.issued_at) {
        (Some(not_before), _, _) => not_before,
        (None, OriginalFormat::Cacao, Some(issued_at)) => issued_at,
        _ => return Err(RenewalStoreError::InvalidInput),
    };
    let lease_duration = lease_expiry
        .unix_timestamp()
        .checked_sub(lease_not_before.unix_timestamp())
        .ok_or(RenewalStoreError::InvalidInput)?;
    if period <= 0
        || period > MAX_PERIOD_SECONDS
        || lease_not_before.unix_timestamp() <= 0
        || lease_duration <= 0
        || lease_duration > MAX_LEASE_SECONDS
    {
        return Err(RenewalStoreError::InvalidInput);
    }
    let (renewer_did, _, audience_public_key) =
        renewal_identity_from_seed_at_epoch(renewal_seed, renewer_epoch);
    if lease.delegator != original_info.delegator || lease.delegate != renewer_did {
        return Err(RenewalStoreError::Unauthorized);
    }
    lock_original(tx, &original).await?;

    let lease_horizon = now
        .checked_add(MAX_LEASE_SECONDS)
        .ok_or(RenewalStoreError::InvalidInput)?;
    if lease_expiry.unix_timestamp() > lease_horizon
        || lease_not_before.unix_timestamp() > now
        || lease_expiry.unix_timestamp() <= now
    {
        return Err(RenewalStoreError::InvalidInput);
    }
    let backend = tx.get_database_backend();
    let graph_rows = tx
        .query_one(Statement::from_sql_and_values(
            backend,
            "SELECT delegator, delegatee, expiry FROM delegation WHERE id = $1",
            [Value::Bytes(Some(Box::new(Vec::<u8>::from(lease_hash))))],
        ))
        .await?
        .ok_or(RenewalStoreError::InvalidInput)?;
    let graph_delegator: String = graph_rows.try_get("", "delegator")?;
    let graph_delegatee: String = graph_rows.try_get("", "delegatee")?;
    let graph_expiry: Option<OffsetDateTime> = graph_rows.try_get("", "expiry")?;
    if graph_delegator != lease.delegator
        || graph_delegatee != lease.delegate
        || graph_expiry != lease.expiry
    {
        return Err(RenewalStoreError::InvalidInput);
    }
    let lease_abilities = tx
        .query_all(Statement::from_sql_and_values(
            backend,
            "SELECT ability, resource, caveats FROM ability WHERE delegation = $1",
            [Value::Bytes(Some(Box::new(Vec::<u8>::from(lease_hash))))],
        ))
        .await?;
    if lease_abilities.len() != 1
        || !is_renewal_capability(
            lease_abilities[0]
                .try_get::<String>("", "ability")?
                .as_str(),
            lease_abilities[0]
                .try_get::<String>("", "resource")?
                .as_str(),
            &original_cid,
        )
        || !lease_abilities[0]
            .try_get::<crate::types::Caveats>("", "caveats")?
            .0
            .is_empty()
    {
        return Err(RenewalStoreError::Unauthorized);
    }
    let existing = tx.query_one(Statement::from_sql_and_values(
        backend,
        "SELECT grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key FROM renewal_lease WHERE original_canonical = $1 AND lease_cid = $2",
        [
            Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
            Value::Bytes(Some(Box::new(Vec::<u8>::from(lease_hash)))),
        ],
    )).await?;
    // TC-4092: a lease or original a purge tombstoned is never registered
    // again, whether or not a row exists. `delegation::save` refuses it
    // first; this keeps the renewal layer sound on its own.
    if crate::models::revocation_tombstone::is_tombstoned(tx, &[lease_hash, original]).await? {
        return Err(RenewalStoreError::Revoked);
    }
    if let Some(row) = existing {
        // A stored lease is not re-accepted once it, its original or an
        // ancestor is revoked. The fresh path below refuses the same;
        // answering `Ok` here told the caller a revoked lease was registered.
        if is_revoked_chain(tx, &lease_hash).await? || is_revoked_chain(tx, &original).await? {
            return Err(RenewalStoreError::Revoked);
        }
        // Renewal metadata is stored at whole-second precision.
        let same = row.try_get::<String>("", "grantor")? == lease.delegator
            && row.try_get::<String>("", "renewer_did")? == renewer_did
            && row.try_get::<i64>("", "renewer_epoch")? == renewer_epoch as i64
            && row
                .try_get::<OffsetDateTime>("", "lease_expiry")?
                .unix_timestamp()
                == lease_expiry.unix_timestamp()
            && row
                .try_get::<OffsetDateTime>("", "original_expiry")?
                .unix_timestamp()
                == original_expiry.unix_timestamp()
            && row.try_get::<i64>("", "period_seconds")? == period
            && row.try_get::<Vec<u8>>("", "audience_public_key")? == audience_public_key;
        return if same {
            Ok(())
        } else {
            Err(RenewalStoreError::InvalidInput)
        };
    }

    let snapshot = load_renewal_snapshot(
        tx,
        &[original, lease_hash],
        stable_node_did,
        &renewer_did,
        renewer_epoch,
        now,
    )
    .await?;
    refuse_retired_holder(&snapshot, &original, now)?;
    live_chain_effective_ends(&snapshot, &original, now)?;
    live_chain_effective_ends(&snapshot, &lease_hash, now)?;
    let old_leases = tx
        .query_all(Statement::from_sql_and_values(
            backend,
            "SELECT lease_cid, lease_expiry, state FROM renewal_lease WHERE original_canonical = $1 AND renewer_epoch = $2",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
                Value::BigInt(Some(renewer_epoch as i64)),
            ],
        ))
        .await?;
    for old in old_leases {
        let old_bytes: Vec<u8> = old.try_get("", "lease_cid")?;
        let old_id = Hash::try_from(old_bytes).map_err(DbErr::from)?;
        let old_state: String = old.try_get("", "state")?;
        if old_state == "revoked" || is_revoked_chain(tx, &old_id).await? {
            continue;
        }
        let old_expiry: OffsetDateTime = old.try_get("", "lease_expiry")?;
        if old_expiry.unix_timestamp() <= now {
            if old_state == "active" {
                tx.execute(Statement::from_sql_and_values(
                    backend,
                    "UPDATE renewal_lease SET state = 'expired' WHERE original_canonical = $1 AND lease_cid = $2",
                    [
                        Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
                        Value::Bytes(Some(Box::new(Vec::<u8>::from(old_id)))),
                    ],
                )).await?;
            }
        } else if matches!(old_state.as_str(), "active" | "stopped") {
            return Err(RenewalStoreError::LeaseUnavailable);
        } else if old_state != "expired" {
            return Err(RenewalStoreError::InvalidInput);
        }
    }
    tx.execute(Statement::from_sql_and_values(
        backend,
        "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) VALUES ($1, $2, 'active', 1, $3, $4, $5, $6, $7, $8, $9)",
        [
            Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
            Value::Bytes(Some(Box::new(Vec::<u8>::from(lease_hash)))),
            Value::String(Some(Box::new(lease.delegator.clone()))),
            Value::String(Some(Box::new(renewer_did))),
            Value::BigInt(Some(renewer_epoch as i64)),
            Value::TimeDateTime(Some(Box::new(db_datetime(lease_expiry.unix_timestamp())?))),
            Value::TimeDateTime(Some(Box::new(db_datetime(original_expiry.unix_timestamp())?))),
            Value::BigInt(Some(period)),
            Value::Bytes(Some(Box::new(audience_public_key.to_vec()))),
        ],
    ))
    .await?;
    // TC-3443: a lease can renew the original up to its own expiry, so a
    // live retire of the original's holder must outlast it. (A live retire
    // already refused this lease above; the rule stays uniform with
    // `delegation::save`.)
    if let Some(holder) = snapshot
        .delegation(&original)
        .map(|row| row.delegatee.as_str())
        .filter(|holder| crate::models::session_retire::is_retirable(holder))
    {
        crate::models::session_retire::raise_expiry(
            tx,
            holder,
            crate::models::session_retire::covering(Some(lease_expiry)),
            unix_time(now)?,
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn issue_stamp<C: TransactionTrait + ConnectionTrait>(
    conn: &C,
    request: StampIssue,
    secret: &StaticSecret,
    identity: &RenewalNodeIdentity,
    encryption: Option<&ColumnEncryption>,
) -> Result<StampRecord, RenewalStoreError> {
    issue_stamp_inner(conn, request, secret, identity, None, encryption).await
}

#[cfg(test)]
async fn issue_stamp_at<C: TransactionTrait + ConnectionTrait>(
    conn: &C,
    request: StampIssue,
    secret: &StaticSecret,
    identity: &RenewalNodeIdentity,
    now: i64,
    encryption: Option<&ColumnEncryption>,
) -> Result<StampRecord, RenewalStoreError> {
    issue_stamp_inner(conn, request, secret, identity, Some(now), encryption).await
}

async fn issue_stamp_inner<C: TransactionTrait + ConnectionTrait>(
    conn: &C,
    request: StampIssue,
    secret: &StaticSecret,
    identity: &RenewalNodeIdentity,
    now_override: Option<i64>,
    encryption: Option<&ColumnEncryption>,
) -> Result<StampRecord, RenewalStoreError> {
    let (_, original) = canonical_cid(&request.original_cid)?;
    let tx = crate::db::begin_write_transaction(conn, None).await?;
    let result = async {
        if read_renewal_switch(&tx, true).await?.paused {
            return Err(RenewalStoreError::Paused);
        }
        lock_original(&tx, &original).await?;
        // A stamp extends a grant still in force once its original is locked.
        let now = now_override.unwrap_or_else(|| verifier_now().unix_timestamp());
        if request.replay_expires_at <= now {
            return Err(RenewalStoreError::InvalidInput);
        }
        if let Err(error) = tx
            .execute(Statement::from_sql_and_values(
                tx.get_database_backend(),
                "INSERT INTO invocation_replay (content_hash, expires_at) VALUES ($1, $2)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(request.replay_hash)))),
                    Value::TimeDateTimeWithTimeZone(Some(Box::new(unix_time(
                        request.replay_expires_at,
                    )?))),
                ],
            ))
            .await
        {
            if is_unique_violation(&error) {
                return Err(RenewalStoreError::Replay);
            }
            return Err(error.into());
        }
        authorize_renewal_invocation_at(
            &tx,
            &request.invocation,
            &request.original_cid,
            identity,
            now,
            encryption,
        )
        .await?;
        issue_stamp_in_transaction(&tx, request, secret, identity, now).await
    }
    .await;
    match result {
        Ok(record) => {
            tx.commit().await?;
            Ok(record)
        }
        Err(error) => {
            tx.rollback().await?;
            Err(error)
        }
    }
}

async fn issue_stamp_in_transaction<C: ConnectionTrait>(
    tx: &C,
    request: StampIssue,
    secret: &StaticSecret,
    identity: &RenewalNodeIdentity,
    now: i64,
) -> Result<StampRecord, RenewalStoreError> {
    let (original_cid, original) = canonical_cid(&request.original_cid)?;
    let (lease_cid, lease) = canonical_cid(&request.lease_cid)?;
    let (stored_renewer_did, stored_epoch, _) =
        current_renewal_identity_from_seed(tx, secret.derive_key(RENEWER_KEY_CONTEXT)).await?;
    if stored_renewer_did != identity.renewer_did || stored_epoch != identity.epoch {
        return Err(RenewalStoreError::IdentityEpoch);
    }
    let backend = tx.get_database_backend();
    let lease_row = tx.query_one(Statement::from_sql_and_values(
        backend,
        "SELECT state, generation, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key FROM renewal_lease WHERE original_canonical = $1 AND lease_cid = $2",
        [
            Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
            Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
        ],
    )).await?.ok_or(RenewalStoreError::LeaseUnavailable)?;
    let state: String = lease_row.try_get("", "state")?;
    let generation: i64 = lease_row.try_get("", "generation")?;
    if generation <= 0 {
        return Err(RenewalStoreError::InvalidInput);
    }
    let renewer_did: String = lease_row.try_get("", "renewer_did")?;
    let renewer_epoch: i64 = lease_row.try_get("", "renewer_epoch")?;
    let lease_expiry: OffsetDateTime = lease_row.try_get("", "lease_expiry")?;
    let original_expiry: OffsetDateTime = lease_row.try_get("", "original_expiry")?;
    let period: i64 = lease_row.try_get("", "period_seconds")?;
    let audience: Vec<u8> = lease_row.try_get("", "audience_public_key")?;
    let current_epoch = identity.epoch;
    let current_epoch_i64 =
        i64::try_from(current_epoch).map_err(|_| RenewalStoreError::InvalidInput)?;
    if state != "active" || now >= lease_expiry.unix_timestamp() {
        return Err(RenewalStoreError::LeaseUnavailable);
    }
    if renewer_did != identity.renewer_did || renewer_epoch != current_epoch_i64 {
        return Err(RenewalStoreError::IdentityEpoch);
    }
    let snapshot = load_renewal_snapshot(
        tx,
        &[original, lease],
        &identity.stable_node_did,
        &identity.renewer_did,
        current_epoch,
        now,
    )
    .await?;
    refuse_retired_holder(&snapshot, &original, now)?;
    // Compare with the precision stored by register_lease_at; caps remain floored.
    if snapshot
        .delegation(&original)
        .and_then(|row| row.expiry)
        .map(|expiry| expiry.unix_timestamp())
        != Some(original_expiry.unix_timestamp())
        || snapshot
            .delegation(&lease)
            .and_then(|row| row.expiry)
            .map(|expiry| expiry.unix_timestamp())
            != Some(lease_expiry.unix_timestamp())
    {
        return Err(RenewalStoreError::InvalidInput);
    }
    let original_chain = live_chain_effective_ends(&snapshot, &original, now)?;
    live_chain_effective_ends(&snapshot, &lease, now)?;
    let current_original_end = original_chain
        .iter()
        .find_map(|(id, end)| (*id == original).then_some(*end))
        .ok_or(RenewalStoreError::LeaseUnavailable)?;
    let ancestor_ends = original_chain
        .iter()
        .filter_map(|(id, end)| (*id != original).then_some(*end))
        .collect::<Vec<_>>();
    let previous = latest_stamp_cid(tx, &original, &lease)
        .await?
        .unwrap_or_else(|| lease_cid.clone());
    if now >= current_original_end {
        return Err(RenewalStoreError::LeaseUnavailable);
    }
    let new_end = new_end(now, period, lease_expiry.unix_timestamp(), &ancestor_ends)?;
    if new_end <= current_original_end {
        return Err(RenewalStoreError::LeaseUnavailable);
    }
    let signer = RenewalSigner::from_seed(
        secret.derive_key(RENEWER_KEY_CONTEXT),
        identity.stable_node_did.clone(),
        current_epoch,
    );
    let new_end_string = unix_time(new_end)?
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| RenewalStoreError::InvalidInput)?;
    let (signed_bytes, signature, cid) = signer
        .sign_stamp(
            &original_cid,
            &lease_cid,
            generation as u64,
            &previous,
            &new_end_string,
        )
        .map_err(|_| RenewalStoreError::InvalidInput)?;
    let audience_key: [u8; 32] = audience
        .as_slice()
        .try_into()
        .map_err(|_| RenewalStoreError::InvalidInput)?;
    verify_stamp_signature(&signed_bytes, &signature, &audience_key)?;
    validate_stamp_end(
        new_end,
        now,
        period,
        lease_expiry.unix_timestamp(),
        &ancestor_ends,
    )?;

    let stamp_hash = canonical_cid(&cid)?.1;
    tx.execute(Statement::from_sql_and_values(
        backend,
        "INSERT INTO renewal_stamp (cid, original_canonical, lease_cid, generation, previous_stamp_cid, renewer_epoch, new_end, signed_bytes, signature, replay_hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        [
            Value::Bytes(Some(Box::new(Vec::<u8>::from(stamp_hash)))),
            Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
            Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
            Value::BigInt(Some(generation)),
            Value::Bytes(Some(Box::new(cid_hash_bytes(&previous)?))),
            Value::BigInt(Some(current_epoch as i64)),
            Value::TimeDateTime(Some(Box::new(db_datetime(new_end)?))),
            Value::Bytes(Some(Box::new(signed_bytes.clone()))),
            Value::Bytes(Some(Box::new(signature.clone()))),
            Value::Bytes(Some(Box::new(Vec::<u8>::from(request.replay_hash)))),
        ],
    )).await?;
    Ok(StampRecord {
        cid,
        lease_cid,
        new_end,
        previous_stamp_cid: previous,
        generation: generation as u64,
        signed_bytes,
        signature,
    })
}

/// PostgreSQL advisory-lock key for renewal of `original` (its stored id, as
/// the lease cites it).
pub(crate) fn original_lock_key(original: &Hash) -> i64 {
    let bytes = crate::hash::hash(original.as_ref());
    i64::from_be_bytes(bytes.as_ref()[..8].try_into().unwrap())
}

pub(crate) async fn lock_original<C: ConnectionTrait>(
    tx: &C,
    original: &Hash,
) -> Result<(), RenewalStoreError> {
    match tx.get_database_backend() {
        DatabaseBackend::Postgres => {
            let key = original_lock_key(original);
            tx.query_one(Statement::from_sql_and_values(
                DatabaseBackend::Postgres,
                "SELECT pg_advisory_xact_lock($1)",
                [Value::BigInt(Some(key))],
            ))
            .await?;
        }
        DatabaseBackend::Sqlite => {
            tx.execute_unprepared("UPDATE epoch SET seq = seq WHERE 0")
                .await?;
        }
        DatabaseBackend::MySql => return Err(RenewalStoreError::InvalidInput),
    }
    Ok(())
}

/// Whether `id` or an ancestor is revoked, also through another stored
/// encoding of any of them (TC-4366): the twin encodings of an ECDSA
/// delegation share one canonical alias, and revoking either revokes both.
/// The registry holds the state of a policy root, which has no parent.
pub(crate) async fn is_revoked_chain<C: ConnectionTrait>(
    db: &C,
    id: &Hash,
) -> Result<bool, RenewalStoreError> {
    let rows = db.query_all(Statement::from_sql_and_values(
        db.get_database_backend(),
        "WITH RECURSIVE chain(id) AS (SELECT $1 UNION SELECT p.parent FROM parent_delegation p JOIN chain c ON p.child = c.id), equivalent(id) AS (SELECT id FROM chain UNION SELECT twin.id FROM chain c JOIN delegation_cid_alias a ON a.id = c.id JOIN delegation_cid_alias twin ON twin.canonical = a.canonical) SELECT e.id AS id, 1 AS revoked FROM equivalent e JOIN revocation r ON r.revoked = e.id UNION SELECT e.id AS id, 0 AS revoked FROM equivalent e WHERE NOT EXISTS (SELECT 1 FROM parent_delegation p WHERE p.child = e.id)",
        [Value::Bytes(Some(Box::new(Vec::<u8>::from(*id))))],
    )).await?;
    let mut parentless = Vec::with_capacity(rows.len());
    for row in rows {
        if row.try_get::<i32>("", "revoked")? != 0 {
            return Ok(true);
        }
        let bytes: Vec<u8> = row.try_get("", "id")?;
        parentless.push(Hash::try_from(bytes).map_err(DbErr::from)?);
    }
    Ok(
        !crate::models::revocation::revoked_in_registry(db, parentless)
            .await?
            .is_empty(),
    )
}

fn is_unique_violation(error: &DbErr) -> bool {
    matches!(error, DbErr::Exec(sea_orm::RuntimeErr::SqlxError(err)) if err.to_string().contains("unique"))
        || error.to_string().contains("UNIQUE constraint failed")
}

async fn latest_stamp_cid<C: ConnectionTrait>(
    db: &C,
    original: &Hash,
    lease: &Hash,
) -> Result<Option<String>, RenewalStoreError> {
    let row = db.query_one(Statement::from_sql_and_values(
        db.get_database_backend(),
        "SELECT cid FROM renewal_stamp s WHERE s.original_canonical = $1 AND s.lease_cid = $2 AND NOT EXISTS (SELECT 1 FROM renewal_stamp n WHERE n.original_canonical = s.original_canonical AND n.lease_cid = s.lease_cid AND n.previous_stamp_cid = s.cid)",
        [
            Value::Bytes(Some(Box::new(Vec::<u8>::from(*original)))),
            Value::Bytes(Some(Box::new(Vec::<u8>::from(*lease)))),
        ],
    )).await?;
    row.map(|r| {
        let bytes: Vec<u8> = r.try_get("", "cid")?;
        let hash = Hash::try_from(bytes).map_err(DbErr::from)?;
        Ok::<String, DbErr>(hash.to_cid(0x55).to_string())
    })
    .transpose()
    .map_err(Into::into)
}

pub async fn effective_end<C: ConnectionTrait>(
    db: &C,
    original_cid: &str,
    lease_cid: &str,
    verifier_now: i64,
    identity: &RenewalNodeIdentity,
) -> Result<Option<i64>, RenewalStoreError> {
    let (_, original) = canonical_cid(original_cid)?;
    let (_, lease) = canonical_cid(lease_cid)?;
    let snapshot = load_renewal_snapshot(
        db,
        &[original, lease],
        &identity.stable_node_did,
        &identity.renewer_did,
        identity.epoch,
        verifier_now,
    )
    .await?;
    let original_chain = match live_chain_effective_ends(&snapshot, &original, verifier_now) {
        Ok(chain) => chain,
        Err(RenewalStoreError::LeaseUnavailable) => return Ok(None),
        Err(error) => return Err(error),
    };
    live_chain_effective_ends(&snapshot, &lease, verifier_now)?;
    Ok(original_chain
        .iter()
        .find_map(|(id, end)| (*id == original).then_some(*end)))
}

async fn status_authorized<C: ConnectionTrait>(
    db: &C,
    invoker: &str,
    proofs: &[Cid],
    target_id: Hash,
    encryption: Option<&crate::encryption::ColumnEncryption>,
) -> Result<bool, RenewalStoreError> {
    use crate::models::revocation::{ControlAction, ControlProofDecision};
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
    let Some(target) = crate::models::revocation::target_for_cid(db, target_id).await? else {
        return Ok(false);
    };
    let abilities = crate::models::abilities::Entity::find()
        .filter(crate::models::abilities::Column::Delegation.eq(target.id))
        .all(db)
        .await?;
    Ok(
        match crate::models::revocation::control_proof_decision_with_encryption(
            db,
            invoker,
            proofs,
            ControlAction::Status,
            &target_id,
            encryption,
        )
        .await?
        {
            ControlProofDecision::DirectSigner(principal) => {
                ControlAction::Status.party_may_act(&target, &principal)
                    || abilities
                        .iter()
                        .any(|ability| ability.resource.owned_by(&principal))
            }
            ControlProofDecision::Scoped(control) => {
                control.authorizes_target(&target_id, &target, &abilities)
            }
            ControlProofDecision::Ungranted | ControlProofDecision::Denied => false,
        },
    )
}

/// Read-only, non-authoritative history guarded by original status rights.
/// Call only inside the status snapshot after evaluating the original's status
/// decision, including its revocation state, on the same connection.
pub(crate) async fn renewal_history<C: ConnectionTrait>(
    db: &C,
    original_cid: &str,
    invoker: &str,
    proofs: &[Cid],
    encryption: Option<&crate::encryption::ColumnEncryption>,
) -> Result<Vec<StampRecord>, RenewalStoreError> {
    let original_id = Cid::from_str(original_cid)
        .map(Hash::from)
        .map_err(|_| RenewalStoreError::InvalidInput)?;
    if !status_authorized(db, invoker, proofs, original_id, encryption).await? {
        return Err(RenewalStoreError::Unauthorized);
    }
    let canonical_original_cid = original_id.to_cid(0x55).to_string();
    let rows = db.query_all(Statement::from_sql_and_values(
        db.get_database_backend(),
        "SELECT s.cid, s.lease_cid, s.generation, s.previous_stamp_cid, s.new_end, s.signed_bytes, s.signature FROM renewal_stamp s WHERE s.original_canonical = $1 ORDER BY s.lease_cid, s.generation",
        [Value::Bytes(Some(Box::new(Vec::<u8>::from(original_id))))],
    )).await?;
    let mut history = Vec::with_capacity(rows.len());
    for row in rows {
        let cid = Hash::try_from(row.try_get::<Vec<u8>>("", "cid")?).map_err(DbErr::from)?;
        let lease =
            Hash::try_from(row.try_get::<Vec<u8>>("", "lease_cid")?).map_err(DbErr::from)?;
        // The enclosing status snapshot authorizes the original, including
        // its revocation state. Lease-party rights do not gate its stamps.
        let signed_bytes: Vec<u8> = row.try_get("", "signed_bytes")?;
        let Ok(signed) = serde_ipld_dagcbor::from_slice::<CanonicalRenewalStamp<'_>>(&signed_bytes)
        else {
            continue;
        };
        if signed.unsigned.original_cid != canonical_original_cid {
            continue;
        }
        let previous = Hash::try_from(row.try_get::<Vec<u8>>("", "previous_stamp_cid")?)
            .map_err(DbErr::from)?;
        let new_end: OffsetDateTime = row.try_get("", "new_end")?;
        history.push(StampRecord {
            cid: cid.to_cid(0x55).to_string(),
            lease_cid: lease.to_cid(0x55).to_string(),
            new_end: new_end.unix_timestamp(),
            previous_stamp_cid: previous.to_cid(0x55).to_string(),
            generation: row.try_get::<i64>("", "generation")? as u64,
            signed_bytes,
            signature: row.try_get("", "signature")?,
        });
    }
    Ok(history)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hash;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use sea_orm::sea_query::Value;
    use sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseBackend, Statement};
    use sea_orm_migration::MigratorTrait;
    use std::collections::BTreeMap;
    use time::OffsetDateTime;
    use tinycloud_auth::{
        authorization::TinyCloudDelegation,
        resolver::DID_METHODS,
        siwe_recap::Ability,
        ssi::{
            claims::jwt::NumericDate,
            jwk::{Algorithm, JWK},
            ucan::Payload,
        },
        ucan_capabilities_object::Capabilities,
    };

    fn fixed_test_ed25519_jwk(seed: [u8; 32]) -> JWK {
        let signer = ed25519_dalek::SigningKey::from_bytes(&seed);
        let x = URL_SAFE_NO_PAD.encode(signer.verifying_key().to_bytes());
        let d = URL_SAFE_NO_PAD.encode(seed);

        serde_json::from_value(serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "x": x,
            "d": d,
        }))
        .unwrap()
    }

    fn signed_test_renewal_lease(
        audience: &str,
        original_cid: &str,
        not_before: i64,
        expiration: i64,
    ) -> String {
        let owner_jwk = fixed_test_ed25519_jwk([0x11; 32]);
        let owner_did = DID_METHODS.generate(&owner_jwk, "key").unwrap().to_string();
        let owner_method = format!("{owner_did}#{}", owner_did.trim_start_matches("did:key:"));
        let mut capabilities = Capabilities::<serde_json::Value>::new();
        capabilities.with_action(
            format!("urn:cid:{original_cid}").parse().unwrap(),
            "tinycloud.delegation/renew".parse::<Ability>().unwrap(),
            [BTreeMap::<String, serde_json::Value>::new()],
        );
        Payload::<serde_json::Value> {
            issuer: owner_method.parse().unwrap(),
            audience: audience.parse().unwrap(),
            not_before: Some(NumericDate::try_from_seconds(not_before as f64).unwrap()),
            expiration: NumericDate::try_from_seconds(expiration as f64).unwrap(),
            nonce: Some("epoch-rotation-renewal-lease".to_owned()),
            facts: None,
            proof: Vec::new(),
            attenuation: capabilities,
        }
        .sign(Algorithm::EdDSA, &owner_jwk)
        .unwrap()
        .encode()
        .unwrap()
    }

    #[test]
    fn signed_period_and_ancestor_bounds_are_enforced() {
        assert_eq!(
            period_seconds(100, Some(0), None, OriginalFormat::Ucan),
            Ok(100)
        );
        assert_eq!(
            period_seconds(100, None, Some(0), OriginalFormat::Ucan),
            Err(RenewalError::MissingAnchor)
        );
        assert_eq!(new_end(100, 1000, 2000, &[500]), Ok(500));
        assert_eq!(validate_stamp_end(500, 600, 1000, 2000, &[700]), Ok(()));
        assert_eq!(validate_stamp_end(601, 600, 1000, 2000, &[700]), Ok(()));
    }

    #[test]
    fn stamp_signature_is_verified_with_lease_audience_key() {
        let stable_node_did = renewal_identity_from_seed([8; 32]).0;
        let signer = RenewalSigner::from_seed([7; 32], stable_node_did.clone(), 1);
        assert_ne!(renewal_identity_from_seed([7; 32]).0, stable_node_did);
        let (bytes, signature, _) = signer
            .sign_stamp(
                "bafkr4ibdtwxhoauccwuknmf7cd5m3o74rwek7al4wgs33ecoygubpmour4",
                "bafkr4ignh3iowa5gysgegtuosa62pdkw6mpvrhsr3umjey5x2zo4fvjgqq",
                0,
                "bafkr4ignh3iowa5gysgegtuosa62pdkw6mpvrhsr3umjey5x2zo4fvjgqq",
                "2026-11-11T00:00:00Z",
            )
            .unwrap();
        assert_eq!(
            verify_stamp_signature(&bytes, &signature, &signer.public_key()),
            Ok(())
        );
        let node_identity_key = RenewalSigner::from_seed([8; 32], stable_node_did.clone(), 1);
        assert_eq!(renewal_identity_from_seed([8; 32]).0, stable_node_did);
        assert_eq!(
            verify_stamp_signature(&bytes, &signature, &node_identity_key.public_key()),
            Err(RenewalError::InvalidSignature)
        );
    }

    #[test]
    fn snapshot_stamp_binds_registered_chain_and_bounds() {
        let original = "bafkr4ibdtwxhoauccwuknmf7cd5m3o74rwek7al4wgs33ecoygubpmour4";
        let lease = "bafkr4ignh3iowa5gysgegtuosa62pdkw6mpvrhsr3umjey5x2zo4fvjgqq";
        let signer = RenewalSigner::from_seed([7; 32], "did:key:stable-node".to_owned(), 1);
        let (bytes, signature, stamp) = signer
            .sign_stamp(original, lease, 0, lease, "1970-01-01T00:33:20Z")
            .unwrap();
        verify_snapshot_stamp(SnapshotStampVerification {
            signed_bytes: &bytes,
            signature_bytes: &signature,
            expected_stamp_cid: &stamp,
            expected_original_cid: original,
            expected_lease_cid: lease,
            generation: 0,
            previous_stamp_cid: lease,
            new_end: 2000,
            node_did: &signer.node_did,
            renewer_epoch: signer.renewer_epoch,
            audience_public_key: &signer.public_key(),
            verifier_now: 1000,
            period: 2000,
            lease_expiry: 4000,
            ancestor_ends: &[3000],
        })
        .unwrap();
        assert!(matches!(
            verify_snapshot_stamp(SnapshotStampVerification {
                signed_bytes: &bytes,
                signature_bytes: &signature,
                expected_stamp_cid: &stamp,
                expected_original_cid: original,
                expected_lease_cid: lease,
                generation: 0,
                previous_stamp_cid: lease,
                new_end: 2000,
                node_did: "did:key:wrong-node",
                renewer_epoch: signer.renewer_epoch,
                audience_public_key: &signer.public_key(),
                verifier_now: 1000,
                period: 2000,
                lease_expiry: 4000,
                ancestor_ends: &[3000],
            }),
            Err(RenewalStoreError::InvalidInput)
        ));
    }

    #[test]
    fn snapshot_chain_allows_expired_predecessor_with_active_tip() {
        let original = "bafkr4ibdtwxhoauccwuknmf7cd5m3o74rwek7al4wgs33ecoygubpmour4";
        let lease = "bafkr4ignh3iowa5gysgegtuosa62pdkw6mpvrhsr3umjey5x2zo4fvjgqq";
        let signer = RenewalSigner::from_seed([7; 32], "did:key:stable-node".to_owned(), 1);
        let (old_bytes, old_signature, old_cid) = signer
            .sign_stamp(original, lease, 0, lease, "1970-01-01T00:16:40Z")
            .unwrap();
        let verify = |bytes: &[u8], signature: &[u8], cid: &str, previous: &str, end| {
            verify_snapshot_stamp(SnapshotStampVerification {
                signed_bytes: bytes,
                signature_bytes: signature,
                expected_stamp_cid: cid,
                expected_original_cid: original,
                expected_lease_cid: lease,
                generation: 0,
                previous_stamp_cid: previous,
                new_end: end,
                node_did: &signer.node_did,
                renewer_epoch: signer.renewer_epoch,
                audience_public_key: &signer.public_key(),
                verifier_now: 2_000,
                period: 5_000,
                lease_expiry: 9_000,
                ancestor_ends: &[8_000],
            })
        };
        verify(&old_bytes, &old_signature, &old_cid, lease, 1_000).unwrap();

        let (tip_bytes, tip_signature, tip_cid) = signer
            .sign_stamp(original, lease, 0, &old_cid, "1970-01-01T00:50:00Z")
            .unwrap();
        verify(&tip_bytes, &tip_signature, &tip_cid, &old_cid, 3_000).unwrap();
        // The tip ends after the verifier time.
    }

    #[test]
    fn renewer_identity_is_deterministic_and_epoch_is_supplied_by_state() {
        let first = StaticSecret::new(vec![1; 32]).unwrap();
        let same = StaticSecret::new(vec![1; 32]).unwrap();
        let rotated = StaticSecret::new(vec![2; 32]).unwrap();
        assert_eq!(renewal_identity(&first), renewal_identity(&same));
        assert_ne!(renewal_identity(&first).0, renewal_identity(&rotated).0);
        assert_eq!(renewal_identity(&first).1, 1);
        assert_eq!(renewal_identity_at_epoch(&rotated, 7).1, 7);
        assert!(is_renewer_did(&first, &renewal_identity(&same).0));
    }

    #[tokio::test]
    async fn persisted_renewer_epoch_increments_only_when_identity_changes() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared("CREATE TABLE epoch (seq BIGINT NOT NULL)")
            .await
            .unwrap();
        db.execute_unprepared(
            "CREATE TABLE renewal_identity (id INTEGER PRIMARY KEY, renewer_did TEXT, epoch BIGINT NOT NULL)",
        )
        .await
        .unwrap();
        let first_seed = [1; 32];
        let second_seed = [2; 32];

        let (first_did, first_epoch, _) =
            initialize_renewal_identity(&db, first_seed).await.unwrap();
        assert_eq!(first_epoch, 1);
        assert_eq!(
            initialize_renewal_identity(&db, first_seed)
                .await
                .unwrap()
                .1,
            1
        );
        let (second_did, second_epoch, _) =
            initialize_renewal_identity(&db, second_seed).await.unwrap();
        assert_ne!(first_did, second_did);
        assert_eq!(second_epoch, 2);
        assert!(matches!(
            current_renewal_identity_from_seed(&db, first_seed).await,
            Err(RenewalStoreError::IdentityEpoch)
        ));
        assert_eq!(
            initialize_renewal_identity(&db, first_seed)
                .await
                .unwrap()
                .1,
            3
        );
    }

    #[test]
    fn renew_capability_classifier_requires_exact_canonical_resource() {
        let original = "bafkr4ibdtwxhoauccwuknmf7cd5m3o74rwek7al4wgs33ecoygubpmour4";
        assert!(is_renewal_capability(
            "tinycloud.delegation/renew",
            &format!("urn:cid:{original}"),
            original
        ));
        assert!(!is_renewal_capability(
            "tinycloud.delegation/revoke",
            &format!("urn:cid:{original}"),
            original
        ));
        assert!(!is_renewal_capability(
            "tinycloud.delegation/renew",
            &format!("urn:cid:{original}/child"),
            original
        ));
    }

    #[test]
    fn renewal_registration_target_comes_from_signed_lease() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tinycloud-node-server/tests/fixtures/renewal-lease-v1.json"
        ))
        .unwrap();
        let lease = crate::events::Delegation::from_header_ser::<
            tinycloud_auth::authorization::TinyCloudDelegation,
        >(fixture["leaseToken"].as_str().unwrap())
        .unwrap();
        assert_eq!(
            lease_original_from_signed(&lease).unwrap().as_deref(),
            Some("bafkr4ibdtwxhoauccwuknmf7cd5m3o74rwek7al4wgs33ecoygubpmour4")
        );
    }

    #[tokio::test]
    async fn sqlite_issue_caps_to_ancestor_and_replay_is_atomic() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_owned()))
            .await
            .unwrap();
        crate::migrations::Migrator::up(&db, None).await.unwrap();
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tinycloud-node-server/tests/fixtures/renewal-lease-v1.json"
        ))
        .unwrap();
        let original_serialization = fixture["originalToken"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec();
        let lease_serialization = fixture["leaseToken"].as_str().unwrap().as_bytes().to_vec();
        let original_info = signed_delegation_info(&original_serialization).unwrap();
        let lease_info = signed_delegation_info(&lease_serialization).unwrap();
        let secret = StaticSecret::new(vec![0x42; 32]).unwrap();
        let (renewer_did, renewer_epoch, audience) =
            initialize_renewal_identity(&db, secret.derive_key(RENEWER_KEY_CONTEXT))
                .await
                .unwrap();
        let identity = RenewalNodeIdentity {
            stable_node_did: secret.node_did(),
            renewer_did: renewer_did.clone(),
            epoch: renewer_epoch,
        };
        let original_cid = "bafkr4ibdtwxhoauccwuknmf7cd5m3o74rwek7al4wgs33ecoygubpmour4";
        let lease_cid = "bafkr4ignh3iowa5gysgegtuosa62pdkw6mpvrhsr3umjey5x2zo4fvjgqq";
        let original = canonical_cid(original_cid).unwrap().1;
        let lease = canonical_cid(lease_cid).unwrap().1;
        let ancestor = hash(b"renewal ancestor");
        let original_expiry = original_info.expiry.unwrap().unix_timestamp();
        let lease_expiry = lease_info.expiry.unwrap().unix_timestamp();
        let period = period_seconds(
            original_expiry,
            original_info.not_before.map(|value| value.unix_timestamp()),
            original_info.issued_at.map(|value| value.unix_timestamp()),
            OriginalFormat::Ucan,
        )
        .unwrap();
        let now = original_expiry - 4_000;
        let end = now + 8_000;
        let grantor = original_info.delegator.clone();
        let tx = crate::db::begin_write_transaction(&db, None).await.unwrap();
        for actor in [
            grantor.clone(),
            renewer_did.clone(),
            "did:key:child".to_owned(),
            original_info.delegate.clone(),
        ] {
            tx.execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO actor (id) VALUES ($1)",
                [Value::String(Some(Box::new(actor)))],
            ))
            .await
            .unwrap();
        }
        let insert_delegation = |id: Hash,
                                 delegator: String,
                                 delegatee: String,
                                 expiry: i64,
                                 serialization: Vec<u8>| {
            Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO delegation (id, delegator, delegatee, expiry, issued_at, not_before, facts, serialization, serialization_format) VALUES ($1,$2,$3,$4,NULL,NULL,NULL,$5,0)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(id)))),
                    Value::String(Some(Box::new(delegator))),
                    Value::String(Some(Box::new(delegatee))),
                    Value::TimeDateTime(Some(Box::new(db_datetime(expiry).unwrap()))),
                    Value::Bytes(Some(Box::new(serialization))),
                ],
            )
        };
        tx.execute(insert_delegation(
            ancestor,
            grantor.clone(),
            "did:key:child".to_owned(),
            end,
            vec![1],
        ))
        .await
        .unwrap();
        tx.execute(insert_delegation(
            original,
            grantor.clone(),
            original_info.delegate.clone(),
            original_expiry,
            original_serialization.clone(),
        ))
        .await
        .unwrap();
        tx.execute(insert_delegation(
            lease,
            grantor.clone(),
            lease_info.delegate.clone(),
            lease_expiry,
            lease_serialization.clone(),
        ))
        .await
        .unwrap();
        for id in [ancestor, original, lease] {
            tx.execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO delegation_cid_alias (id, canonical, encrypted) VALUES ($1,$1,FALSE)",
                [Value::Bytes(Some(Box::new(Vec::<u8>::from(id))))],
            ))
            .await
            .unwrap();
        }
        tx.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO parent_delegation (parent, child) VALUES ($1, $2)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(ancestor)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
            ],
        ))
        .await
        .unwrap();
        tx.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO ability (delegation, resource, ability, caveats) VALUES ($1,$2,$3,$4)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
                Value::String(Some(Box::new(format!("urn:cid:{original_cid}")))),
                Value::String(Some(Box::new("tinycloud.delegation/renew".to_owned()))),
                Value::Json(Some(Box::new(serde_json::json!({})))),
            ],
        ))
        .await
        .unwrap();
        tx.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) VALUES ($1,$2,'active',1,$3,$4,$5,$6,$7,$8,$9)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
                Value::String(Some(Box::new(grantor.to_owned()))),
                Value::String(Some(Box::new(renewer_did.clone()))),
                Value::BigInt(Some(renewer_epoch as i64)),
                Value::TimeDateTime(Some(Box::new(db_datetime(lease_expiry).unwrap()))),
                Value::TimeDateTime(Some(Box::new(db_datetime(original_expiry).unwrap()))),
                Value::BigInt(Some(period)),
                Value::Bytes(Some(Box::new(audience.to_vec()))),
            ],
        )).await.unwrap();
        let stored_audience = tx
            .query_one(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "SELECT audience_public_key FROM renewal_lease WHERE original_canonical = $1",
                [Value::Bytes(Some(Box::new(Vec::<u8>::from(original))))],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<Vec<u8>>("", "audience_public_key")
            .unwrap();
        assert_eq!(stored_audience, audience);
        assert_eq!(
            RenewalSigner::from_seed(
                secret.derive_key(RENEWER_KEY_CONTEXT),
                secret.node_did(),
                renewer_epoch,
            )
            .public_key(),
            audience
        );
        tx.commit().await.unwrap();

        let invocation_token = tinycloud_auth::authorization::TinyCloudInvocation::decode(
            fixture["originalToken"].as_str().unwrap(),
        )
        .unwrap();
        let mut request = StampIssue {
            invocation: crate::util::InvocationInfo::try_from(invocation_token).unwrap(),
            original_cid: original_cid.to_owned(),
            lease_cid: lease_cid.to_owned(),
            replay_hash: hash(b"request replay"),
            replay_expires_at: now + 60,
        };
        request.invocation.invoker = renewer_did.clone();
        request.invocation.parents = vec![lease_cid.parse().unwrap()];
        request.invocation.capabilities = vec![crate::util::Capability {
            resource: format!("urn:cid:{original_cid}").parse().unwrap(),
            ability: "tinycloud.delegation/renew".to_owned().try_into().unwrap(),
            caveats: Default::default(),
        }];

        let mut wrong_caller = request.invocation.clone();
        wrong_caller.invoker = "did:key:attacker".to_owned();
        assert!(matches!(
            authorize_renewal_invocation_at(&db, &wrong_caller, original_cid, &identity, now, None)
                .await,
            Err(RenewalStoreError::Unauthorized)
        ));
        let mut extra_parent = request.invocation.clone();
        extra_parent.parents.push(original_cid.parse().unwrap());
        assert!(matches!(
            authorize_renewal_invocation_at(&db, &extra_parent, original_cid, &identity, now, None)
                .await,
            Err(RenewalStoreError::Unauthorized)
        ));
        authorize_renewal_invocation_at(
            &db,
            &request.invocation,
            original_cid,
            &identity,
            now,
            None,
        )
        .await
        .unwrap();
        // TC-3443 (C2): while the original's holder is a retired session key
        // no stamp is issued and the request spends no replay; once the
        // retire is gone the same request is stamped below. The retire has a
        // one-second TTL and is ten seconds old: past its TTL it still holds,
        // because the original and its lease outlive it (F1).
        let stamps = row_count(&db, "renewal_stamp").await;
        let replays = row_count(&db, "invocation_replay").await;
        crate::models::session_retire::retire(
            &db,
            &original_info.delegate,
            unix_time(now - 10).unwrap(),
            time::Duration::seconds(1),
        )
        .await
        .unwrap();
        let declined = issue_stamp_at(&db, request.clone(), &secret, &identity, now, None).await;
        assert!(
            matches!(&declined, Err(RenewalStoreError::SessionRetired(_))),
            "{declined:?}"
        );
        assert!(declined
            .unwrap_err()
            .to_string()
            .starts_with("session_retired: "));
        assert_eq!(row_count(&db, "renewal_stamp").await, stamps);
        assert_eq!(row_count(&db, "invocation_replay").await, replays);
        <crate::models::session_retire::Entity as sea_orm::EntityTrait>::delete_many()
            .exec(&db)
            .await
            .unwrap();
        // TC-3443 N1: a stamp and a retire racing each other. They serialize
        // on the write lock (and on PostgreSQL the original's renewal lock):
        // either the stamp is declined, or the retire counts its end.
        let holder = original_info.delegate.clone();
        let (stamped, raced) = tokio::join!(
            issue_stamp_at(&db, request.clone(), &secret, &identity, now, None),
            crate::models::session_retire::retire(
                &db,
                &holder,
                unix_time(now).unwrap(),
                time::Duration::seconds(1),
            ),
        );
        raced.unwrap();
        let raced_expiry =
            <crate::models::session_retire::Entity as sea_orm::EntityTrait>::find_by_id(
                holder.clone(),
            )
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .expires_at;
        <crate::models::session_retire::Entity as sea_orm::EntityTrait>::delete_many()
            .exec(&db)
            .await
            .unwrap();
        let issued = match stamped {
            Ok(issued) => {
                assert!(raced_expiry >= unix_time(issued.new_end).unwrap());
                issued
            }
            Err(RenewalStoreError::SessionRetired(_)) => {
                issue_stamp_at(&db, request.clone(), &secret, &identity, now, None)
                    .await
                    .unwrap()
            }
            Err(error) => panic!("{error:?}"),
        };
        assert!(issued.new_end <= end);
        assert!(issued.new_end > original_expiry);
        // TC-3443 F1: a retire of the holder lasts past the original's own
        // expiry, until the active lease (which may still renew it) ends,
        // and without the lease until the stamp's end.
        let retire_expiry = |db: &sea_orm::DatabaseConnection| {
            let db = db.clone();
            let holder = original_info.delegate.clone();
            async move {
                crate::models::session_retire::retire(
                    &db,
                    &holder,
                    unix_time(now).unwrap(),
                    time::Duration::seconds(1),
                )
                .await
                .unwrap();
                let row =
                    <crate::models::session_retire::Entity as sea_orm::EntityTrait>::find_by_id(
                        holder,
                    )
                    .one(&db)
                    .await
                    .unwrap()
                    .unwrap();
                <crate::models::session_retire::Entity as sea_orm::EntityTrait>::delete_many()
                    .exec(&db)
                    .await
                    .unwrap();
                row.expires_at
            }
        };
        assert!(lease_expiry > issued.new_end);
        assert_eq!(retire_expiry(&db).await, unix_time(lease_expiry).unwrap());
        let set_lease_state = |state: &'static str| {
            db.execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "UPDATE renewal_lease SET state = $1",
                [Value::String(Some(Box::new(state.to_owned())))],
            ))
        };
        set_lease_state("expired").await.unwrap();
        assert_eq!(retire_expiry(&db).await, unix_time(issued.new_end).unwrap());
        set_lease_state("active").await.unwrap();
        assert!(matches!(
            issue_stamp_at(&db, request.clone(), &secret, &identity, now, None).await,
            Err(RenewalStoreError::Replay)
        ));

        assert_eq!(
            effective_end(&db, original_cid, lease_cid, now, &identity)
                .await
                .unwrap(),
            Some(issued.new_end)
        );
        let next_seed = [8; 32];
        let (next_did, next_epoch, _) = initialize_renewal_identity(&db, next_seed).await.unwrap();
        assert_eq!(next_epoch, renewer_epoch + 1);
        let next_identity = RenewalNodeIdentity {
            stable_node_did: secret.node_did(),
            renewer_did: next_did.clone(),
            epoch: next_epoch,
        };
        let mut stale_process_request = request.clone();
        stale_process_request.replay_hash = hash(b"stale process identity");
        stale_process_request.replay_expires_at = now + 120;
        assert!(matches!(
            issue_stamp_at(
                &db,
                stale_process_request,
                &secret,
                &identity,
                now + 60,
                None
            )
            .await,
            Err(RenewalStoreError::IdentityEpoch)
        ));
        let next_snapshot = load_renewal_snapshot(
            &db,
            &[original, lease],
            &secret.node_did(),
            &next_did,
            next_epoch,
            now,
        )
        .await
        .unwrap();
        assert_eq!(
            next_snapshot.effective_expiry(&original),
            Some(original_expiry)
        );
        assert_eq!(
            effective_end(&db, original_cid, lease_cid, now, &next_identity)
                .await
                .unwrap(),
            Some(original_expiry)
        );
        assert!(
            lease_for_original_at(&db, original_cid, now, &next_identity)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            issue_stamp_at(&db, request, &secret, &next_identity, now, None)
                .await
                .is_err()
        );

        let next_not_before = now - 100;
        let next_expiry = next_not_before + MAX_LEASE_SECONDS;
        let next_token =
            signed_test_renewal_lease(&next_did, original_cid, next_not_before, next_expiry);
        let next_event =
            crate::events::Delegation::from_header_ser::<TinyCloudDelegation>(&next_token).unwrap();
        let next_lease = crate::hash::hash(next_event.serialized_bytes());
        let next_info = signed_delegation_info(next_event.serialized_bytes()).unwrap();
        assert_eq!(next_info.delegator, grantor);
        assert_eq!(next_info.delegate, next_did);
        assert_eq!(next_info.expiry.unwrap().unix_timestamp(), next_expiry);
        let tx = crate::db::begin_write_transaction(&db, None).await.unwrap();
        tx.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO actor (id) VALUES ($1)",
            [Value::String(Some(Box::new(next_did.clone())))],
        ))
        .await
        .unwrap();
        tx.execute(insert_delegation(
            next_lease,
            grantor.clone(),
            next_did.clone(),
            next_expiry,
            next_token.as_bytes().to_vec(),
        ))
        .await
        .unwrap();
        tx.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO delegation_cid_alias (id, canonical, encrypted) VALUES ($1,$1,FALSE)",
            [Value::Bytes(Some(Box::new(Vec::<u8>::from(next_lease))))],
        ))
        .await
        .unwrap();
        tx.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO ability (delegation, resource, ability, caveats) VALUES ($1,$2,$3,$4)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(next_lease)))),
                Value::String(Some(Box::new(format!("urn:cid:{original_cid}")))),
                Value::String(Some(Box::new("tinycloud.delegation/renew".to_owned()))),
                Value::Json(Some(Box::new(serde_json::json!({})))),
            ],
        ))
        .await
        .unwrap();
        register_lease_at(
            &tx,
            &next_event,
            next_seed,
            next_epoch,
            &secret.node_did(),
            None,
            now,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let expected_next_lease_cid = next_lease.to_cid(0x55).to_string();
        assert_eq!(
            lease_for_original_at(&db, original_cid, now, &next_identity)
                .await
                .unwrap()
                .unwrap()
                .lease_cid,
            expected_next_lease_cid
        );
        let lease_count: i64 = db
            .query_one(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "SELECT COUNT(*) AS count FROM renewal_lease WHERE original_canonical = $1",
                [Value::Bytes(Some(Box::new(Vec::<u8>::from(original))))],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "count")
            .unwrap();
        assert_eq!(lease_count, 2);
        for epoch in [1_i64, next_epoch as i64] {
            let rows: i64 = db
                .query_one(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT COUNT(*) AS count FROM renewal_lease WHERE original_canonical = $1 AND renewer_epoch = $2",
                    [
                        Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
                        Value::BigInt(Some(epoch)),
                    ],
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get("", "count")
                .unwrap();
            assert_eq!(rows, 1);
        }
        let replay_count: i64 = db
            .query_one(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT COUNT(*) AS count FROM invocation_replay",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "count")
            .unwrap();
        let stamp_count: i64 = db
            .query_one(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT COUNT(*) AS count FROM renewal_stamp",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "count")
            .unwrap();
        assert_eq!((replay_count, stamp_count), (1, 1));
    }

    #[tokio::test]
    async fn lease_registration_requires_a_live_original_or_valid_renewal() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_owned()))
            .await
            .unwrap();
        crate::migrations::Migrator::up(&db, None).await.unwrap();
        let secret = StaticSecret::new(vec![13; 32]).unwrap();
        let renewal_seed = secret.derive_key(b"tinycloud/node/renewer/v1");
        let (renewer_did, renewer_epoch, audience) = renewal_identity_from_seed(renewal_seed);
        let original_cid = "bafkr4ibdtwxhoauccwuknmf7cd5m3o74rwek7al4wgs33ecoygubpmour4";
        let lease_cid = "bafkr4ignh3iowa5gysgegtuosa62pdkw6mpvrhsr3umjey5x2zo4fvjgqq";
        let original = canonical_cid(original_cid).unwrap().1;
        let lease = canonical_cid(lease_cid).unwrap().1;
        let grantor = "did:key:renewal-owner";
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let original_expiry = now - 100;
        let lease_expiry = now + 1_000;
        let tx = crate::db::begin_write_transaction(&db, None).await.unwrap();
        for actor in [
            grantor.to_owned(),
            renewer_did.clone(),
            "did:key:holder".to_owned(),
        ] {
            tx.execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO actor (id) VALUES ($1)",
                [Value::String(Some(Box::new(actor)))],
            ))
            .await
            .unwrap();
        }
        for (id, delegatee, expiry) in [
            (original, "did:key:holder", original_expiry),
            (lease, renewer_did.as_str(), lease_expiry),
        ] {
            tx.execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO delegation (id, delegator, delegatee, expiry, issued_at, not_before, facts, serialization, serialization_format) VALUES ($1,$2,$3,$4,NULL,NULL,NULL,$5,0)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(id)))),
                    Value::String(Some(Box::new(grantor.to_owned()))),
                    Value::String(Some(Box::new(delegatee.to_owned()))),
                    Value::TimeDateTime(Some(Box::new(db_datetime(expiry).unwrap()))),
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(id)))),
                ],
            ))
            .await
            .unwrap();
            tx.execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO delegation_cid_alias (id, canonical, encrypted) VALUES ($1,$1,FALSE)",
                [Value::Bytes(Some(Box::new(Vec::<u8>::from(id))))],
            ))
            .await
            .unwrap();
        }
        tx.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) VALUES ($1,$2,'active',1,$3,$4,$5,$6,$7,10000,$8)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
                Value::String(Some(Box::new(grantor.to_owned()))),
                Value::String(Some(Box::new(renewer_did.clone()))),
                Value::BigInt(Some(renewer_epoch as i64)),
                Value::TimeDateTime(Some(Box::new(db_datetime(lease_expiry).unwrap()))),
                Value::TimeDateTime(Some(Box::new(db_datetime(original_expiry).unwrap()))),
                Value::Bytes(Some(Box::new(audience.to_vec()))),
            ],
        ))
        .await
        .unwrap();

        let roots = [original, lease];
        let snapshot = load_renewal_snapshot(
            &tx,
            &roots,
            &secret.node_did(),
            &renewer_did,
            renewer_epoch,
            now,
        )
        .await
        .unwrap();
        assert!(matches!(
            live_chain_effective_ends(&snapshot, &original, now),
            Err(RenewalStoreError::LeaseUnavailable)
        ));

        let renewed_end = now + 500;
        let renewed_end_text = OffsetDateTime::from_unix_timestamp(renewed_end)
            .unwrap()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let signer = RenewalSigner::from_seed(renewal_seed, secret.node_did(), renewer_epoch);
        let (signed_bytes, signature, _) = signer
            .sign_stamp(original_cid, lease_cid, 1, lease_cid, &renewed_end_text)
            .unwrap();
        let forged_signature =
            RenewalSigner::from_seed([0xa5; 32], secret.node_did(), renewer_epoch)
                .sign_stamp(original_cid, lease_cid, 1, lease_cid, &renewed_end_text)
                .unwrap()
                .1;
        let stamp_hash = hash(&signed_bytes);
        tx.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO renewal_stamp (cid, original_canonical, lease_cid, generation, previous_stamp_cid, renewer_epoch, new_end, signed_bytes, signature, replay_hash) VALUES ($1,$2,$3,1,$4,$5,$6,$7,$8,$9)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(stamp_hash)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
                Value::BigInt(Some(renewer_epoch as i64)),
                Value::TimeDateTime(Some(Box::new(db_datetime(renewed_end).unwrap()))),
                Value::Bytes(Some(Box::new(signed_bytes.clone()))),
                Value::Bytes(Some(Box::new(forged_signature))),
                Value::Bytes(Some(Box::new(hash(&signed_bytes).as_ref().to_vec()))),
            ],
        ))
        .await
        .unwrap();
        let forged_snapshot = load_renewal_snapshot(
            &tx,
            &roots,
            &secret.node_did(),
            &renewer_did,
            renewer_epoch,
            now,
        )
        .await
        .unwrap();
        assert!(matches!(
            live_chain_effective_ends(&forged_snapshot, &original, now),
            Err(RenewalStoreError::LeaseUnavailable)
        ));
        tx.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "UPDATE renewal_stamp SET signature = $1 WHERE cid = $2",
            [
                Value::Bytes(Some(Box::new(signature))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(stamp_hash)))),
            ],
        ))
        .await
        .unwrap();
        let snapshot = load_renewal_snapshot(
            &tx,
            &roots,
            &secret.node_did(),
            &renewer_did,
            renewer_epoch,
            now,
        )
        .await
        .unwrap();
        let original_ends = live_chain_effective_ends(&snapshot, &original, now).unwrap();
        assert_eq!(
            original_ends.first().copied(),
            Some((original, renewed_end))
        );
        tx.rollback().await.unwrap();
    }

    /// Node identity plus a stamp request for the frozen lease fixture. The
    /// switch is the first statement of the stamp transaction, so a paused
    /// refusal needs no lease rows.
    async fn switch_test_stamp<C: TransactionTrait + ConnectionTrait>(
        db: &C,
        now: i64,
    ) -> (StaticSecret, RenewalNodeIdentity, StampIssue) {
        let secret = StaticSecret::new(vec![0x42; 32]).unwrap();
        let (renewer_did, epoch, _) =
            initialize_renewal_identity(db, secret.derive_key(RENEWER_KEY_CONTEXT))
                .await
                .unwrap();
        let identity = RenewalNodeIdentity {
            stable_node_did: secret.node_did(),
            renewer_did,
            epoch,
        };
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tinycloud-node-server/tests/fixtures/renewal-lease-v1.json"
        ))
        .unwrap();
        let token = tinycloud_auth::authorization::TinyCloudInvocation::decode(
            fixture["originalToken"].as_str().unwrap(),
        )
        .unwrap();
        let request = StampIssue {
            invocation: crate::util::InvocationInfo::try_from(token).unwrap(),
            original_cid: "bafkr4ibdtwxhoauccwuknmf7cd5m3o74rwek7al4wgs33ecoygubpmour4".to_owned(),
            lease_cid: "bafkr4ignh3iowa5gysgegtuosa62pdkw6mpvrhsr3umjey5x2zo4fvjgqq".to_owned(),
            replay_hash: hash(b"paused switch request"),
            replay_expires_at: now + 60,
        };
        (secret, identity, request)
    }

    async fn row_count<C: ConnectionTrait>(db: &C, table: &str) -> i64 {
        db.query_one(Statement::from_string(
            db.get_database_backend(),
            format!("SELECT COUNT(*) AS n FROM {table}"),
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get::<i64>("", "n")
        .unwrap()
    }

    #[tokio::test]
    async fn paused_switch_refuses_stamps_inside_the_transaction() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_owned()))
            .await
            .unwrap();
        crate::migrations::Migrator::up(&db, None).await.unwrap();
        assert_eq!(
            renewal_switch(&db).await.unwrap(),
            RenewalSwitch {
                paused: false,
                changed_at: None
            },
            "a migrated node starts with renewals running"
        );
        let now = 1_000;
        let (secret, identity, request) = switch_test_stamp(&db, now).await;
        let replay_rows = || row_count(&db, "invocation_replay");

        let paused = set_renewals_paused(&db, true, 500).await.unwrap();
        assert_eq!(
            paused,
            RenewalSwitch {
                paused: true,
                changed_at: Some(500)
            }
        );
        assert_eq!(
            set_renewals_paused(&db, true, 600).await.unwrap(),
            paused,
            "a repeated pause keeps the original change time"
        );
        assert!(matches!(
            issue_stamp_at(&db, request.clone(), &secret, &identity, now, None).await,
            Err(RenewalStoreError::Paused)
        ));
        assert_eq!(replay_rows().await, 0, "a paused refusal spends no replay");

        assert_eq!(
            set_renewals_paused(&db, false, 700).await.unwrap(),
            RenewalSwitch {
                paused: false,
                changed_at: Some(700)
            }
        );
        let resumed = issue_stamp_at(&db, request, &secret, &identity, now, None).await;
        assert!(
            !matches!(resumed, Err(RenewalStoreError::Paused)),
            "resume lets the request through the switch: {resumed:?}"
        );
    }

    /// PostgreSQL: the pause and the stamp transaction serialize on the
    /// switch row, so no stamp commits after a pause call returns.
    ///
    /// A stamp cannot be held open mid-`issue_stamp_at` deterministically, so
    /// part 1 holds the transaction at its first statement, the same
    /// `FOR SHARE` read: a pause then waits until that transaction ends, so
    /// the pause cannot return while a stamp that read "running" is uncommitted.
    /// Part 2 holds a pause uncommitted: a real `issue_stamp_at` waits on the
    /// row, then sees the pause and saves nothing. Without `FOR SHARE` both
    /// waits disappear and the test fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn postgres_pause_and_stamp_transactions_serialize_on_the_switch_row() {
        const TEST: &str = "postgres_pause_and_stamp_transactions_serialize_on_the_switch_row";
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(TEST).await else {
            return;
        };
        let db = fixture.conn.clone();
        let now = 1_000;
        let (secret, identity, request) = switch_test_stamp(&db, now).await;
        let waits = std::time::Duration::from_millis(500);
        let bound = std::time::Duration::from_secs(20);

        // 1. Stamp transaction in flight → the pause waits for it.
        let stamp_tx = crate::db::begin_write_transaction(&db, None).await.unwrap();
        assert!(!read_renewal_switch(&stamp_tx, true).await.unwrap().paused);
        let pause = tokio::spawn({
            let db = db.clone();
            async move { set_renewals_paused(&db, true, 500).await }
        });
        tokio::time::sleep(waits).await;
        assert!(
            !pause.is_finished(),
            "a pause must wait for the in-flight stamp transaction"
        );
        stamp_tx.commit().await.unwrap();
        let paused = tokio::time::timeout(bound, pause)
            .await
            .expect("pause finishes once the stamp transaction ends")
            .unwrap()
            .unwrap();
        assert!(paused.paused);

        // 2. Pause in flight → a stamp waits for it, then refuses and saves nothing.
        set_renewals_paused(&db, false, 600).await.unwrap();
        let pause_tx = crate::db::begin_write_transaction(&db, None).await.unwrap();
        pause_tx
            .execute_unprepared(
                "UPDATE renewal_switch SET paused = TRUE, changed_at = 700 WHERE id = 1",
            )
            .await
            .unwrap();
        let stamp = tokio::spawn({
            let db = db.clone();
            async move { issue_stamp_at(&db, request, &secret, &identity, now, None).await }
        });
        tokio::time::sleep(waits).await;
        assert!(
            !stamp.is_finished(),
            "a stamp transaction must wait for the in-flight pause"
        );
        pause_tx.commit().await.unwrap();
        let refused = tokio::time::timeout(bound, stamp)
            .await
            .expect("stamp finishes once the pause commits")
            .unwrap();
        assert!(
            matches!(refused, Err(RenewalStoreError::Paused)),
            "{refused:?}"
        );
        assert_eq!(row_count(&db, "renewal_stamp").await, 0);
        assert_eq!(row_count(&db, "invocation_replay").await, 0);
    }

    /// TC-3443 N1 on PostgreSQL: a retire of an original's holder waits for
    /// a stamp transaction in flight on that original (it takes the same
    /// renewal lock), so it reads the stamp's end once that commits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn postgres_retire_waits_for_a_stamp_in_flight_on_an_original_it_holds() {
        const TEST: &str = "postgres_retire_waits_for_a_stamp_in_flight_on_an_original_it_holds";
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(TEST).await else {
            return;
        };
        let db = fixture.conn.clone();
        let owner = "did:key:z6MkretireStampRaceOwner";
        let holder = "did:key:z6MkretireStampRaceHolder";
        let now = time::OffsetDateTime::now_utc();
        for actor in [owner, holder] {
            db.execute(Statement::from_sql_and_values(
                DatabaseBackend::Postgres,
                "INSERT INTO actor (id) VALUES ($1)",
                [Value::String(Some(Box::new(actor.to_owned())))],
            ))
            .await
            .unwrap();
        }
        let original = hash(b"retire stamp race original");
        let original_bytes = Vec::<u8>::from(original);
        db.execute(Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            "INSERT INTO delegation (id, delegator, delegatee, expiry, serialization, serialization_format) VALUES ($1,$2,$3,$4,$5,0)",
            [
                Value::Bytes(Some(Box::new(original_bytes.clone()))),
                Value::String(Some(Box::new(owner.to_owned()))),
                Value::String(Some(Box::new(holder.to_owned()))),
                Value::TimeDateTimeWithTimeZone(Some(Box::new(now + time::Duration::days(1)))),
                Value::Bytes(Some(Box::new(vec![1]))),
            ],
        ))
        .await
        .unwrap();
        db.execute(Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            "INSERT INTO delegation_cid_alias (id, canonical, encrypted) VALUES ($1,$1,FALSE)",
            [Value::Bytes(Some(Box::new(original_bytes)))],
        ))
        .await
        .unwrap();

        let stamp_tx = crate::db::begin_write_transaction(&db, None).await.unwrap();
        lock_original(&stamp_tx, &original).await.unwrap();
        let retire = tokio::spawn({
            let db = db.clone();
            async move {
                crate::models::session_retire::retire(&db, holder, now, time::Duration::days(30))
                    .await
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(
            !retire.is_finished(),
            "a retire must wait for the stamp in flight on an original its key holds"
        );
        stamp_tx.commit().await.unwrap();
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(20), retire)
            .await
            .expect("the retire finishes once the stamp transaction ends")
            .unwrap()
            .unwrap();
        assert!(outcome.recorded());
    }

    /// TC-3000 (F5): a stored original is used only when its bytes hash to
    /// the address the lease names, so a replaced or tampered row is refused
    /// before and inside the lease's transaction.
    #[tokio::test]
    async fn a_stored_original_whose_bytes_do_not_match_its_address_is_refused() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_owned()))
            .await
            .unwrap();
        crate::migrations::Migrator::up(&db, None).await.unwrap();
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tinycloud-node-server/tests/fixtures/renewal-lease-v1.json"
        ))
        .unwrap();
        let original_bytes = fixture["originalToken"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec();
        let original = hash(&original_bytes);
        let info = signed_delegation_info(&original_bytes).unwrap();
        for actor in [&info.delegator, &info.delegate] {
            db.execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO actor (id) VALUES ($1)",
                [Value::String(Some(Box::new(actor.clone())))],
            ))
            .await
            .unwrap();
        }
        let store = |serialization: Vec<u8>| {
            Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO delegation (id, delegator, delegatee, expiry, issued_at, not_before, facts, serialization, serialization_format) VALUES ($1,$2,$3,NULL,NULL,NULL,NULL,$4,0) ON CONFLICT (id) DO UPDATE SET serialization = excluded.serialization",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
                    Value::String(Some(Box::new(info.delegator.clone()))),
                    Value::String(Some(Box::new(info.delegate.clone()))),
                    Value::Bytes(Some(Box::new(serialization))),
                ],
            )
        };

        db.execute(store(original_bytes.clone())).await.unwrap();
        let (stored, _) = stored_original(&db, original, None)
            .await
            .unwrap()
            .expect("stored");
        assert_eq!(stored, original_bytes);

        let mut tampered = original_bytes.clone();
        *tampered.last_mut().unwrap() ^= 1;
        db.execute(store(tampered)).await.unwrap();
        assert!(matches!(
            stored_original(&db, original, None).await,
            Err(RenewalStoreError::InvalidInput)
        ));
    }

    /// A revocation committed after the scheduler's revocation check and before
    /// its stamp transaction (TC-4049). `scheduler_tick` checks
    /// `effective_end`, then calls `issue_renewal_stamp`, which opens its own
    /// transaction; nothing holds the two together. The stamp transaction must
    /// re-check revocation, so the stamp is not written, no replay is spent,
    /// and the lease row is left as it was. Each case runs the scheduler's
    /// order step by step (check, revoke, stamp) with no hook in the code; the
    /// no-revoke case is the control that this setup does stamp.
    #[tokio::test]
    async fn revocation_between_scheduler_check_and_stamp_writes_no_stamp() {
        #[derive(Clone, Copy, Debug)]
        enum Gap {
            NoRevoke,
            Lease,
            Original,
            Ancestor,
        }
        for gap in [Gap::NoRevoke, Gap::Lease, Gap::Original, Gap::Ancestor] {
            let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_owned()))
                .await
                .unwrap();
            crate::migrations::Migrator::up(&db, None).await.unwrap();
            let fixture: serde_json::Value = serde_json::from_str(include_str!(
                "../../tinycloud-node-server/tests/fixtures/renewal-lease-v1.json"
            ))
            .unwrap();
            let original_serialization = fixture["originalToken"]
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec();
            let lease_serialization = fixture["leaseToken"].as_str().unwrap().as_bytes().to_vec();
            let original_info = signed_delegation_info(&original_serialization).unwrap();
            let lease_info = signed_delegation_info(&lease_serialization).unwrap();
            let secret = StaticSecret::new(vec![0x42; 32]).unwrap();
            let (renewer_did, renewer_epoch, audience) =
                initialize_renewal_identity(&db, secret.derive_key(RENEWER_KEY_CONTEXT))
                    .await
                    .unwrap();
            let identity = RenewalNodeIdentity {
                stable_node_did: secret.node_did(),
                renewer_did: renewer_did.clone(),
                epoch: renewer_epoch,
            };
            let original_cid = "bafkr4ibdtwxhoauccwuknmf7cd5m3o74rwek7al4wgs33ecoygubpmour4";
            let lease_cid = "bafkr4ignh3iowa5gysgegtuosa62pdkw6mpvrhsr3umjey5x2zo4fvjgqq";
            let original = canonical_cid(original_cid).unwrap().1;
            let lease = canonical_cid(lease_cid).unwrap().1;
            let ancestor = hash(b"renewal ancestor");
            let original_expiry = original_info.expiry.unwrap().unix_timestamp();
            let lease_expiry = lease_info.expiry.unwrap().unix_timestamp();
            let period = period_seconds(
                original_expiry,
                original_info.not_before.map(|value| value.unix_timestamp()),
                original_info.issued_at.map(|value| value.unix_timestamp()),
                OriginalFormat::Ucan,
            )
            .unwrap();
            let now = original_expiry - 4_000;
            let ancestor_end = now + 8_000;
            let grantor = original_info.delegator.clone();
            let bytes = |id: Hash| Value::Bytes(Some(Box::new(Vec::<u8>::from(id))));
            let tx = crate::db::begin_write_transaction(&db, None).await.unwrap();
            for actor in [
                grantor.clone(),
                renewer_did.clone(),
                "did:key:child".to_owned(),
                original_info.delegate.clone(),
            ] {
                tx.execute(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "INSERT INTO actor (id) VALUES ($1)",
                    [Value::String(Some(Box::new(actor)))],
                ))
                .await
                .unwrap();
            }
            for (id, delegatee, expiry, serialization) in [
                (ancestor, "did:key:child".to_owned(), ancestor_end, vec![1]),
                (
                    original,
                    original_info.delegate.clone(),
                    original_expiry,
                    original_serialization,
                ),
                (
                    lease,
                    lease_info.delegate.clone(),
                    lease_expiry,
                    lease_serialization,
                ),
            ] {
                tx.execute(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "INSERT INTO delegation (id, delegator, delegatee, expiry, issued_at, not_before, facts, serialization, serialization_format) VALUES ($1,$2,$3,$4,NULL,NULL,NULL,$5,0)",
                    [
                        bytes(id),
                        Value::String(Some(Box::new(grantor.clone()))),
                        Value::String(Some(Box::new(delegatee))),
                        Value::TimeDateTime(Some(Box::new(db_datetime(expiry).unwrap()))),
                        Value::Bytes(Some(Box::new(serialization))),
                    ],
                ))
                .await
                .unwrap();
                tx.execute(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "INSERT INTO delegation_cid_alias (id, canonical, encrypted) VALUES ($1,$1,FALSE)",
                    [bytes(id)],
                ))
                .await
                .unwrap();
            }
            tx.execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO parent_delegation (parent, child) VALUES ($1, $2)",
                [bytes(ancestor), bytes(original)],
            ))
            .await
            .unwrap();
            tx.execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO ability (delegation, resource, ability, caveats) VALUES ($1,$2,$3,$4)",
                [
                    bytes(lease),
                    Value::String(Some(Box::new(format!("urn:cid:{original_cid}")))),
                    Value::String(Some(Box::new("tinycloud.delegation/renew".to_owned()))),
                    Value::Json(Some(Box::new(serde_json::json!({})))),
                ],
            ))
            .await
            .unwrap();
            tx.execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) VALUES ($1,$2,'active',1,$3,$4,$5,$6,$7,$8,$9)",
                [
                    bytes(original),
                    bytes(lease),
                    Value::String(Some(Box::new(grantor.clone()))),
                    Value::String(Some(Box::new(renewer_did.clone()))),
                    Value::BigInt(Some(renewer_epoch as i64)),
                    Value::TimeDateTime(Some(Box::new(db_datetime(lease_expiry).unwrap()))),
                    Value::TimeDateTime(Some(Box::new(db_datetime(original_expiry).unwrap()))),
                    Value::BigInt(Some(period)),
                    Value::Bytes(Some(Box::new(audience.to_vec()))),
                ],
            ))
            .await
            .unwrap();
            tx.commit().await.unwrap();

            let invocation_token = tinycloud_auth::authorization::TinyCloudInvocation::decode(
                fixture["originalToken"].as_str().unwrap(),
            )
            .unwrap();
            let mut request = StampIssue {
                invocation: crate::util::InvocationInfo::try_from(invocation_token).unwrap(),
                original_cid: original_cid.to_owned(),
                lease_cid: lease_cid.to_owned(),
                replay_hash: hash(b"gap request replay"),
                replay_expires_at: now + 60,
            };
            request.invocation.invoker = renewer_did.clone();
            request.invocation.parents = vec![lease_cid.parse().unwrap()];
            request.invocation.capabilities = vec![crate::util::Capability {
                resource: format!("urn:cid:{original_cid}").parse().unwrap(),
                ability: "tinycloud.delegation/renew".to_owned().try_into().unwrap(),
                caveats: Default::default(),
            }];

            let lease_rows = || async {
                db.query_all(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    "SELECT state, generation, lease_expiry, original_expiry FROM renewal_lease ORDER BY lease_cid",
                ))
                .await
                .unwrap()
                .iter()
                .map(|row| {
                    (
                        row.try_get::<String>("", "state").unwrap(),
                        row.try_get::<i64>("", "generation").unwrap(),
                        row.try_get::<OffsetDateTime>("", "lease_expiry").unwrap(),
                        row.try_get::<OffsetDateTime>("", "original_expiry").unwrap(),
                    )
                })
                .collect::<Vec<_>>()
            };

            // Scheduler step 1: the revocation check. Every case passes it.
            assert_eq!(
                effective_end(&db, original_cid, lease_cid, now, &identity)
                    .await
                    .unwrap(),
                Some(original_expiry),
                "{gap:?}: the scheduler's check sees a renewable lease"
            );
            let leases_before = lease_rows().await;
            assert_eq!(leases_before.len(), 1);

            // The gap: a revocation commits before the stamp transaction opens.
            let revoked = match gap {
                Gap::NoRevoke => None,
                Gap::Lease => Some(lease),
                Gap::Original => Some(original),
                Gap::Ancestor => Some(ancestor),
            };
            if let Some(target) = revoked {
                db.execute(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "INSERT INTO revocation (id, revoker, revoked, serialization, revoked_at) VALUES ($1,$2,$3,$4,NULL)",
                    [
                        bytes(hash(b"gap revocation")),
                        Value::String(Some(Box::new(grantor.clone()))),
                        bytes(target),
                        Value::Bytes(Some(Box::new(vec![1]))),
                    ],
                ))
                .await
                .unwrap();
            }

            // Scheduler step 2: the stamp transaction.
            let stamped = issue_stamp_at(&db, request, &secret, &identity, now, None).await;
            if revoked.is_none() {
                let record = stamped.unwrap_or_else(|error| {
                    panic!(
                        "{gap:?}: control must stamp, or the cases below prove nothing: {error:?}"
                    )
                });
                assert!(record.new_end > original_expiry);
                assert_eq!(row_count(&db, "renewal_stamp").await, 1);
                assert_eq!(row_count(&db, "invocation_replay").await, 1);
                assert_eq!(
                    effective_end(&db, original_cid, lease_cid, now, &identity)
                        .await
                        .unwrap(),
                    Some(record.new_end)
                );
            } else {
                assert!(
                    matches!(
                        stamped,
                        Err(RenewalStoreError::Revoked) | Err(RenewalStoreError::LeaseUnavailable)
                    ),
                    "{gap:?}: a stamp after a revocation must be refused, got {stamped:?}"
                );
                assert_eq!(row_count(&db, "renewal_stamp").await, 0, "{gap:?}");
                assert_eq!(
                    row_count(&db, "invocation_replay").await,
                    0,
                    "{gap:?}: a refused stamp spends no replay"
                );
                assert_eq!(
                    lease_rows().await,
                    leases_before,
                    "{gap:?}: lease untouched"
                );
                assert!(
                    !matches!(
                        effective_end(&db, original_cid, lease_cid, now, &identity).await,
                        Ok(Some(_))
                    ),
                    "{gap:?}: the revoked lease no longer has an effective end"
                );
            }
        }
    }

    #[tokio::test]
    async fn revoked_chains_batch_chunks_above_sqlite_compound_select_limit() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrations::Migrator::up(&db, None).await.unwrap();
        db.execute_unprepared(
            "INSERT INTO actor (id) VALUES ('did:key:owner'), ('did:key:holder')",
        )
        .await
        .unwrap();

        let total = 540usize;
        let mut ids = Vec::with_capacity(total);
        for i in 0..total {
            let id = hash(format!("sqlite-batch-del-{i}").as_bytes());
            db.execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO delegation (id, delegator, delegatee, serialization, serialization_format) \
                 VALUES ($1,'did:key:owner','did:key:holder',$2,0)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(id)))),
                    Value::Bytes(Some(Box::new(Vec::new()))),
                ],
            ))
            .await
            .unwrap();
            ids.push(id);
        }

        // Revoke one hash in each of the 3 chunks (chunk size = 200).
        let expected_revoked: std::collections::HashSet<Hash> = [10usize, 250usize, 520usize]
            .into_iter()
            .map(|idx| ids[idx])
            .collect();
        for (n, target) in expected_revoked.iter().enumerate() {
            db.execute(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO revocation (id, revoker, revoked, serialization, revoked_at) \
                 VALUES ($1,'did:key:owner',$2,$3,NULL)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(hash(
                        format!("sqlite-batch-rev-{n}").as_bytes(),
                    ))))),
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(*target)))),
                    Value::Bytes(Some(Box::new(vec![1]))),
                ],
            ))
            .await
            .unwrap();
        }

        let got = revoked_chains_batch(&db, &ids).await.unwrap();
        assert_eq!(got, expected_revoked);
    }
}
