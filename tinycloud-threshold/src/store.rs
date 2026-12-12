//! Durable share store: candidate persistence, activation pin and retirement.
//! Details: TC-2220, TC-2222
//!
//! A member keeps at most one generation current, at most one candidate
//! awaiting activation, and positive-proof records for everything it erased.
//! The candidate quorum signs its activation through the store, so an
//! unactivated share never leaves it.
//!
//! Layout under `<dir>/<network-hash>/`:
//!
//! * `lock`: advisory exclusive lock held for the store's lifetime; exactly
//!   one `ShareStore` may be open for a network at a time.
//! * `state`: versioned record of the pinned certificate, the pending
//!   candidate, accepted ceremony ids and retired generations.
//! * `proofs/<cert-digest>`: the signed certificate bytes plus, once
//!   activated, the owner activation statement, readiness receipts, ready
//!   quorum policy and the candidate quorum's activation signature.
//! * `share-<cert-digest>`: `CandidateShare::encode()` for this member's
//!   share under that certificate.
//! * `dealt/<ceremony-id>`: marker written once a ceremony id is consumed;
//!   the id is never fresh again.
//!
//! Every write is write-temp, fsync, rename, fsync-directory, and temporary
//! files are uniquely named, created with `create_new`, and zeroed plus
//! unlinked on any failure; the next open sweeps leftovers and refuses to
//! open if one cannot be removed. The pin is the highest certificate on
//! the single chain verified from genesis through `verify_activation` for
//! every activated proof; a restart refuses a recorded `state` pin the
//! proofs cannot support. Shares are erased only on positive proof — a
//! verified activation that moves past them, a fresh ceremony for their
//! predecessor, or no record at all — and the `state` record commits every
//! removal before its file unlink, so a crash is always recovered as
//! "erasure owed", never as a missing promised share.
//!
//! Filesystem prerequisite: the network directory must live on a
//! filesystem where `File::try_lock` provides an exclusive advisory lock
//! (local POSIX filesystems; network filesystems such as NFS are not
//! supported — an implementation that cannot lock yields
//! [`StoreError::LockUnsupported`], never `Busy`).
//!
//! Frozen-store recovery: activated equivocation freezes the store
//! durably — the fork's activated proof is persisted and the freeze
//! survives restarts. Recovery is operator-only, never automatic: the
//! operator audits the equivocation evidence in `proofs/`, removes the
//! network directory for the branch to abandon (the whole `<network-hash>`
//! directory is self-contained), and provisions a fresh ceremony and
//! directory for the retained chain. The store itself never selects a
//! branch or resumes service.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use rand_core::CryptoRng;

use crate::{
    activation::{
        activation_preimage, verify_activation, verify_receipts, ReadinessReceipt, ReadyQuorum,
        ACTIVATION_CONTEXT,
    },
    ceremony::{AuthorizedCeremony, DidSignatureVerifier, SignedStatement, TrustAnchor},
    cert::{
        verify_certificate, verify_successor, CandidateShare, SignedCertificate,
        VerifiedCertificate, CANDIDATE_SHARE_CAP,
    },
    encoding::{Decoder, Encoder, CEREMONY_MESSAGE_CAP},
    error::{CertError, Error},
    ids::{CeremonyId, CertDigest, Did, MemberIndex, NetworkUrn, SignSessionId, SubsetMask},
    lattice::SIG_LEN,
    mldsa_thresh::{
        sign_round1, sign_round2, sign_round3, AuthenticatedSignRound, SignRound1Msg,
        SignRound1State, SignRound2Msg, SignRound2State, SignRound3Msg,
    },
    KeyShare,
};

/// Durable `state` record version.
const STATE_VERSION: u8 = 4;
/// Proof record version.
const PROOF_VERSION: u8 = 2;
/// Upper bound on one `proofs/<digest>` record.
pub const PROOF_CAP: usize = 262_144;
/// Owner statements and signatures inside a proof record.
const STATEMENT_CAP: usize = 4_096;
const OWNER_SIGNATURE_CAP: usize = crate::ceremony::SIGNATURE_CAP;
const RECEIPT_CAP: usize = 1 + 2 + SIG_LEN;

/// One retired generation. The predecessor it was retired against decides
/// reachability: only a digest naming the CURRENT pin as its predecessor
/// can ever be presented again, so records keyed to superseded pins are
/// pruned on every pin advance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetiredGeneration {
    /// Retired certificate digest.
    pub digest: CertDigest,
    /// The certificate this retired generation descended from — `None` for
    /// a genesis root.
    pub predecessor: Option<CertDigest>,
    /// Retirement sequence counter for this member.
    pub erased_at: u64,
}

/// Hard bounds on the durable lists: the store REFUSES the operation that
/// would cross them rather than letting `state` grow past what a reopen
/// can parse.
const MAX_RETIRED: usize = 65_536;
const MAX_SEEN_CEREMONIES: usize = 65_536;

/// The pending candidate record.
#[derive(Clone, Debug)]
struct CandidateRecord {
    digest: CertDigest,
    ceremony: CeremonyId,
    predecessor: Option<CertDigest>,
    receipt_sent: bool,
}

/// The single ceremony admissible for installation: the most recently
/// accepted fresh id and the predecessor it was bound to. A superseded or
/// retired id stays in `seen_ceremonies` (history) but can never install.
#[derive(Clone, Debug)]
struct ActiveCeremony {
    id: CeremonyId,
    predecessor: Option<CertDigest>,
}

#[derive(Clone, Debug, Default)]
struct State {
    pin: Option<CertDigest>,
    candidate: Option<CandidateRecord>,
    active_ceremony: Option<ActiveCeremony>,
    seen_ceremonies: Vec<CeremonyId>,
    retired: Vec<RetiredGeneration>,
    seq: u64,
    /// Activated equivocation froze the store; terminal and durable — it
    /// outlives the loss of the fork evidence itself.
    frozen: bool,
}

fn encode_state(state: &State) -> Vec<u8> {
    let mut e = Encoder::new();
    e.u8(STATE_VERSION);
    e.u8(u8::from(state.pin.is_some()));
    if let Some(pin) = state.pin {
        e.fixed(pin.as_bytes());
    }
    e.u8(u8::from(state.candidate.is_some()));
    if let Some(candidate) = &state.candidate {
        e.fixed(candidate.digest.as_bytes());
        e.fixed(candidate.ceremony.as_bytes());
        e.u8(u8::from(candidate.predecessor.is_some()));
        if let Some(predecessor) = candidate.predecessor {
            e.fixed(predecessor.as_bytes());
        }
        e.u8(u8::from(candidate.receipt_sent));
    }
    e.u8(u8::from(state.active_ceremony.is_some()));
    if let Some(active) = &state.active_ceremony {
        e.fixed(active.id.as_bytes());
        e.u8(u8::from(active.predecessor.is_some()));
        if let Some(predecessor) = active.predecessor {
            e.fixed(predecessor.as_bytes());
        }
    }
    // Ceremony ids and retired entries are bounded by the write caps; u32
    // cannot overflow below memory limits.
    e.u32(state.seen_ceremonies.len() as u32);
    for id in &state.seen_ceremonies {
        e.fixed(id.as_bytes());
    }
    e.u32(state.retired.len() as u32);
    for retired in &state.retired {
        e.fixed(retired.digest.as_bytes());
        e.u8(u8::from(retired.predecessor.is_some()));
        if let Some(predecessor) = retired.predecessor {
            e.fixed(predecessor.as_bytes());
        }
        e.u64(retired.erased_at);
    }
    e.u64(state.seq);
    e.u8(u8::from(state.frozen));
    e.finish()
}

fn decode_state(bytes: &[u8]) -> Result<State, StoreError> {
    let mut d = Decoder::new(bytes)?;
    if d.u8()? != STATE_VERSION {
        return Err(Error::InvalidEncoding.into());
    }
    let pin = if d.u8()? == 1 {
        Some(CertDigest::new(d.fixed()?))
    } else {
        None
    };
    let candidate = if d.u8()? == 1 {
        Some(CandidateRecord {
            digest: CertDigest::new(d.fixed()?),
            ceremony: CeremonyId::new(d.fixed()?),
            predecessor: if d.u8()? == 1 {
                Some(CertDigest::new(d.fixed()?))
            } else {
                None
            },
            receipt_sent: d.u8()? == 1,
        })
    } else {
        None
    };
    let active_ceremony = if d.u8()? == 1 {
        Some(ActiveCeremony {
            id: CeremonyId::new(d.fixed()?),
            predecessor: if d.u8()? == 1 {
                Some(CertDigest::new(d.fixed()?))
            } else {
                None
            },
        })
    } else {
        None
    };
    let seen_len = usize::try_from(d.u32()?).map_err(|_| Error::InvalidEncoding)?;
    if seen_len > 1_000_000 {
        return Err(Error::InvalidEncoding.into());
    }
    let mut seen_ceremonies = Vec::with_capacity(seen_len.min(4096));
    for _ in 0..seen_len {
        seen_ceremonies.push(CeremonyId::new(d.fixed()?));
    }
    let retired_len = usize::try_from(d.u32()?).map_err(|_| Error::InvalidEncoding)?;
    if retired_len > 1_000_000 {
        return Err(Error::InvalidEncoding.into());
    }
    let mut retired = Vec::with_capacity(retired_len.min(4096));
    for _ in 0..retired_len {
        retired.push(RetiredGeneration {
            digest: CertDigest::new(d.fixed()?),
            predecessor: if d.u8()? == 1 {
                Some(CertDigest::new(d.fixed()?))
            } else {
                None
            },
            erased_at: d.u64()?,
        });
    }
    let seq = d.u64()?;
    let frozen = d.u8()? == 1;
    d.finish()?;
    Ok(State {
        pin,
        candidate,
        active_ceremony,
        seen_ceremonies,
        retired,
        seq,
        frozen,
    })
}

/// Activation evidence for one candidate certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationProof {
    /// Owner approval over [`activation_preimage`].
    pub owner_activation: SignedStatement,
    /// Member readiness receipts.
    pub receipts: Vec<ReadinessReceipt>,
    /// Ready-holder policy the receipts satisfy.
    pub ready_quorum: ReadyQuorum,
    /// Candidate quorum signature over [`activation_preimage`].
    pub quorum_activation_signature: Box<[u8; SIG_LEN]>,
}

impl ActivationProof {
    fn verify(
        &self,
        candidate: &VerifiedCertificate,
        v: &impl DidSignatureVerifier,
    ) -> Result<(), Error> {
        verify_activation(
            candidate,
            &self.receipts,
            self.ready_quorum,
            &self.owner_activation,
            &self.quorum_activation_signature,
            v,
        )
    }
}

/// `02 || lp(signed) || opt(lp(owner bytes) || lp(owner sig) || policy ||
/// u8 count || lp(receipt)* || quorum_signature:3309)`.
fn encode_proof(signed: &SignedCertificate, activation: Option<&ActivationProof>) -> Vec<u8> {
    let mut e = Encoder::new();
    e.u8(PROOF_VERSION);
    e.lp(&signed.encode());
    e.u8(u8::from(activation.is_some()));
    if let Some(a) = activation {
        e.lp(&a.owner_activation.bytes);
        e.lp(&a.owner_activation.signature);
        match a.ready_quorum {
            ReadyQuorum::AllHolders => e.u8(0),
            ReadyQuorum::WithOutageBudget(b) => {
                e.u8(1);
                e.u16(b);
            }
        }
        // Receipts are bounded by n <= 6 members.
        e.u8(u8::try_from(a.receipts.len()).unwrap_or(u8::MAX));
        for receipt in &a.receipts {
            e.lp(&receipt.encode());
        }
        e.fixed(a.quorum_activation_signature.as_slice());
    }
    e.finish()
}

fn decode_proof(bytes: &[u8]) -> Result<(SignedCertificate, Option<ActivationProof>), StoreError> {
    let mut d = Decoder::with_cap(bytes, PROOF_CAP)?;
    if d.u8()? != PROOF_VERSION {
        return Err(Error::InvalidEncoding.into());
    }
    let signed = SignedCertificate::decode(d.lp(CEREMONY_MESSAGE_CAP)?)?;
    let activation = match d.u8()? {
        0 => None,
        1 => {
            let owner_activation = SignedStatement {
                bytes: d.lp(STATEMENT_CAP)?.to_vec(),
                signature: d.lp(OWNER_SIGNATURE_CAP)?.to_vec(),
            };
            let ready_quorum = match d.u8()? {
                0 => ReadyQuorum::AllHolders,
                1 => ReadyQuorum::WithOutageBudget(d.u16()?),
                _ => return Err(Error::InvalidEncoding.into()),
            };
            let count = d.u8()?;
            if u16::from(count) > crate::ids::MAX_MEMBERS {
                return Err(Error::InvalidEncoding.into());
            }
            let mut receipts = Vec::with_capacity(usize::from(count));
            for _ in 0..count {
                receipts.push(ReadinessReceipt::decode(d.lp(RECEIPT_CAP)?)?);
            }
            let quorum_activation_signature = Box::new(d.fixed::<SIG_LEN>()?);
            Some(ActivationProof {
                owner_activation,
                receipts,
                ready_quorum,
                quorum_activation_signature,
            })
        }
        _ => return Err(Error::InvalidEncoding.into()),
    };
    d.finish()?;
    Ok((signed, activation))
}

/// Read a share file with a strict size bound.
fn read_candidate(path: &Path) -> Result<CandidateShare, StoreError> {
    use std::io::Read;
    let file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len > CANDIDATE_SHARE_CAP as u64 {
        return Err(StoreError::Corrupt);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(CANDIDATE_SHARE_CAP));
    file.take((CANDIDATE_SHARE_CAP as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > CANDIDATE_SHARE_CAP {
        return Err(StoreError::Corrupt);
    }
    Ok(CandidateShare::decode(&bytes)?)
}

/// Store errors.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Filesystem failure.
    #[error("share store I/O: {0}")]
    Io(#[from] std::io::Error),
    /// Threshold encoding/verification failure.
    #[error("{0}")]
    Crypto(#[from] Error),
    /// Certificate verification failure.
    #[error("{0}")]
    Cert(#[from] CertError),
    /// On-disk content failed to decode or a recorded promise lacks proof.
    #[error("share store state is inconsistent")]
    Corrupt,
    /// A second candidate exists before the first was erased.
    #[error("candidate already installed")]
    CandidateExists,
    /// The certificate does not extend the pin, or a genesis arrives after one.
    #[error("activation does not extend the pinned certificate")]
    InvalidActivation,
    /// A durable list reached its bound; the operation is refused rather
    /// than letting `state` grow past what a reopen can parse.
    #[error("share store durable list is at capacity")]
    Capacity,
    /// Activated equivocation froze the pin; further activations are refused.
    #[error("activated equivocation froze the pin")]
    Equivocation,
    /// Another `ShareStore` already holds this network's lock.
    #[error("share store is already open for this network")]
    Busy,
    /// The certificate belongs to a retired generation; its share was erased
    /// under durable proof and must never come back.
    #[error("certificate belongs to a retired generation")]
    Retired,
    /// No pending candidate with a recorded readiness receipt.
    #[error("no pending candidate is ready to sign its activation")]
    NoCandidate,
    /// The filesystem cannot provide the exclusive open lock.
    #[error("share store lock unsupported on this filesystem")]
    LockUnsupported,
    /// An activation round state from another store, another candidate or
    /// another message.
    #[error("activation round state does not belong to this candidate")]
    ActivationState,
}

/// Activation Round 1 state: opaque, usable only with the store and
/// candidate that produced it.
pub struct ActivationRound1State {
    store: u64,
    candidate: CertDigest,
    inner: SignRound1State,
}

impl core::fmt::Debug for ActivationRound1State {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ActivationRound1State(..)")
    }
}

/// Activation Round 2 state: opaque, bound to the store, the candidate and
/// the activation preimage committed in Round 2.
pub struct ActivationRound2State {
    store: u64,
    candidate: CertDigest,
    preimage: [u8; 32],
    inner: SignRound2State,
}

impl core::fmt::Debug for ActivationRound2State {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ActivationRound2State(..)")
    }
}

/// Per-open store identity binding activation round states to one store.
static NEXT_STORE_TAG: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Result of presenting an authorized ceremony to the store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceptOutcome {
    /// First sight of this ceremony id: dealt marker written, id consumed,
    /// and any unactivated candidate for its predecessor erased.
    Fresh,
    /// Ceremony id already consumed; nothing changed.
    Replay,
}

/// One member's durable share store for one network.
///
/// `member` is this node's DID; a ceremony is accepted only when it names
/// this member among its recipients. `open` holds an exclusive advisory
/// lock on the network directory for the store's lifetime, so two openers
/// — same process or sibling processes — can never cache divergent state.
pub struct ShareStore {
    network_dir: PathBuf,
    anchor: TrustAnchor,
    member: Did,
    tag: u64,
    _lock: fs::File,
    inner: Mutex<Inner>,
}

struct Inner {
    state: State,
    pin: Option<VerifiedCertificate>,
    /// Every certificate on the verified activated chain, by digest.
    verified: BTreeMap<CertDigest, VerifiedCertificate>,
    /// Verified certificate of the pending candidate, if any.
    candidate: Option<VerifiedCertificate>,
    equivocation: bool,
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    use std::io::Write;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tag = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = format!(
        "{}.tmp-{}-{tag}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("part"),
        std::process::id()
    );
    let tmp = path.with_file_name(name);
    let result = (|| {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        if let Some(parent) = path.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        // The temp may hold plaintext secret bytes: zero before unlinking.
        let _ = erase_share_file(&tmp);
    }
    result
}

/// Overwrites a share file with zeros, syncs it, then unlinks it.
///
/// The overwrite is best effort: copy-on-write filesystems, flash
/// translation layers and data journaling can keep earlier blocks. Forward
/// secrecy across generations rests on per-generation key separation; the
/// overwrite only shortens how long plaintext share bytes stay on disk.
fn erase_share_file(path: &Path) -> Result<(), StoreError> {
    // Never follow links or traverse directories: a store path that is not a
    // regular file is removed as a bare name, never written through — a
    // `*.tmp-*` symlink can otherwise make `open` zero a victim file
    // outside the store.
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if !meta.is_file() {
        if meta.is_dir() {
            fs::remove_dir(path)?;
        } else {
            fs::remove_file(path)?;
        }
        if let Some(parent) = path.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        return Ok(());
    }
    let length = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    // Zeroing writes through the inode: a name with more than one link —
    // or one that stops being a regular file between metadata and open —
    // must be dropped as a bare name, never overwritten. The platform's
    // O_NOFOLLOW keeps that check atomic with the open, and the opened
    // descriptor must be the same inode the metadata described.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        if meta.nlink() > 1 {
            fs::remove_file(path)?;
            if let Some(parent) = path.parent() {
                fs::File::open(parent)?.sync_all()?;
            }
            return Ok(());
        }
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let opened = file.metadata()?;
        if !opened.is_file()
            || opened.dev() != meta.dev()
            || opened.ino() != meta.ino()
            || opened.nlink() > 1
        {
            drop(file);
            fs::remove_file(path)?;
            if let Some(parent) = path.parent() {
                fs::File::open(parent)?.sync_all()?;
            }
            return Ok(());
        }
        file.write_all(&Zeroizing::new(vec![0u8; length]))?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut file = fs::OpenOptions::new().write(true).open(path)?;
        file.write_all(&Zeroizing::new(vec![0u8; length]))?;
        file.sync_all()?;
    }
    fs::remove_file(path)?;
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn share_path(dir: &Path, digest: &CertDigest) -> PathBuf {
    dir.join(format!("share-{}", hex(digest.as_bytes())))
}

fn proof_path(dir: &Path, digest: &CertDigest) -> PathBuf {
    dir.join("proofs").join(hex(digest.as_bytes()))
}

/// Record a retirement durably before its unlink: the entry carries the
/// certificate the retired generation descended from, which is the only
/// pin context under which the digest can ever be presented again.
fn record_retired(state: &mut State, digest: CertDigest, predecessor: Option<CertDigest>) {
    state.seq = state.seq.saturating_add(1);
    state.retired.push(RetiredGeneration {
        digest,
        predecessor,
        erased_at: state.seq,
    });
}

/// Recovery-path append: `open` cannot refuse to open without bricking the
/// store, so it compacts dead entries first and then records — the cap
/// still binds every operational mutator, while a recovery write only
/// closes the gap the crash left.
fn recover_retired(
    state: &mut State,
    digest: CertDigest,
    predecessor: Option<CertDigest>,
    pin: Option<CertDigest>,
) {
    if state.retired.len() >= MAX_RETIRED {
        state.retired.retain(|r| r.predecessor == pin);
    }
    record_retired(state, digest, predecessor);
}

/// Compact the retirement list only when it nears the bound: an entry is
/// reachable — and therefore must be kept — only while the pin equals its
/// recorded predecessor; dead entries are dropped first. Reachable entries
/// are never dropped: if the list still overflows, the operation must be
/// refused instead of resurrecting a retired share.
fn compact_retired(state: &mut State, pin: Option<CertDigest>) -> bool {
    if state.retired.len() <= MAX_RETIRED {
        return true;
    }
    state.retired.retain(|r| r.predecessor == pin);
    state.retired.len() <= MAX_RETIRED
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        if let Some(hi) = HEX.get(usize::from(byte >> 4)) {
            out.push(*hi as char);
        }
        if let Some(lo) = HEX.get(usize::from(byte & 0x0f)) {
            out.push(*lo as char);
        }
    }
    out
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

fn decode_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = text.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_val(*bytes.get(i.saturating_mul(2))?)?;
        let lo = hex_val(*bytes.get(i.saturating_mul(2).saturating_add(1))?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn store_dir(dir: &Path, network: &NetworkUrn) -> PathBuf {
    let digest = Sha256::digest(network.as_bytes());
    let name = hex(digest.get(..16).unwrap_or_default());
    dir.join(name)
}

/// Zero and unlink any leftover `*.tmp-*` or `*.tmp` write-temp file under
/// the network directory. Runs inside `open` after the lock is taken; a
/// temp that cannot be removed (it may hold plaintext secret bytes) refuses
/// the open rather than surviving silently.
fn sweep_temps(network_dir: &Path) -> Result<(), StoreError> {
    for sub in [
        network_dir.to_path_buf(),
        network_dir.join("proofs"),
        network_dir.join("dealt"),
    ] {
        for entry in fs::read_dir(&sub)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.ends_with(".tmp") || name.contains(".tmp-") {
                erase_share_file(&entry.path())?;
            }
        }
    }
    Ok(())
}

impl ShareStore {
    /// Open or create the member's share directory and converge it.
    ///
    /// Convergence order: rebuild the verified activated chain from `proofs/`,
    /// refuse a recorded pin the chain cannot prove, then apply the erase
    /// rules — R1 (superseded generations), C2 (losing candidates), S1
    /// (files named in no record) and orphan dealt markers.
    pub fn open(
        dir: &Path,
        network: &NetworkUrn,
        anchor: TrustAnchor,
        member: Did,
        v: &impl DidSignatureVerifier,
    ) -> Result<Self, StoreError> {
        let network_dir = store_dir(dir, network);
        // Fsync only what this call created — network_dir, proofs, dealt,
        // and the first pre-existing parent that must record them. Ancestors
        // above that belong to the caller; an execute-only one must not be
        // required readable.
        let existed = network_dir.exists();
        fs::create_dir_all(network_dir.join("proofs"))?;
        fs::create_dir_all(network_dir.join("dealt"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&network_dir, fs::Permissions::from_mode(0o700))?;
        }
        fs::File::open(&network_dir)?.sync_all()?;
        fs::File::open(network_dir.join("proofs"))?.sync_all()?;
        fs::File::open(network_dir.join("dealt"))?.sync_all()?;
        if !existed {
            if let Some(parent) = network_dir.parent() {
                fs::File::open(parent)?.sync_all()?;
            }
        }

        // One opener per network directory, held for the store's lifetime.
        let lock_path = network_dir.join("lock");
        let lock_file = {
            let mut options = fs::OpenOptions::new();
            options.write(true).create(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&lock_path)?
        };
        // A held contender is Busy; an implementation that cannot lock at
        // all (an unsupported filesystem) is a distinct refusal: the store
        // will not run where the single-opener guarantee cannot be made.
        lock_file.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => StoreError::Busy,
            std::fs::TryLockError::Error(_) => StoreError::LockUnsupported,
        })?;

        sweep_temps(&network_dir)?;

        let mut state = match fs::read(network_dir.join("state")) {
            Ok(bytes) => decode_state(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e.into()),
        };
        // The decoded record before any in-memory bookkeeping: if a freeze
        // is discovered the persist write must carry only the flag flip —
        // never incidental mutations like orphan dealt-marker recording.
        let decoded_state = state.clone();
        let mut state_dirty = false;

        // Orphan dealt markers: a marker whose id was never recorded consumed
        // the id anyway, so a retried authorization is never "new".
        for entry in fs::read_dir(network_dir.join("dealt"))? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name == "state" || name.len() != 64 {
                continue;
            }
            let Some(id_bytes) = decode_hex(name) else {
                continue;
            };
            let id = CeremonyId::new(id_bytes);
            if !state.seen_ceremonies.contains(&id) {
                state.seen_ceremonies.push(id);
                state_dirty = true;
            }
        }

        // Load every proof; a malformed file is corruption, never skipped.
        let mut proofs: BTreeMap<CertDigest, SignedCertificate> = BTreeMap::new();
        let mut activations: BTreeMap<CertDigest, ActivationProof> = BTreeMap::new();
        for entry in fs::read_dir(network_dir.join("proofs"))? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.ends_with(".tmp") || name.contains(".tmp-") {
                continue;
            }
            let (signed, activation) = decode_proof(&fs::read(entry.path())?)?;
            let digest = signed.body.digest();
            if hex(digest.as_bytes()) != name {
                return Err(StoreError::Corrupt);
            }
            proofs.insert(digest, signed);
            if let Some(activation) = activation {
                activations.insert(digest, activation);
            }
        }

        // Build the activated chain from genesis forward. Two activated
        // successors of one certificate (or two activated geneses) freeze the
        // pin at the fork.
        let mut verified: BTreeMap<CertDigest, VerifiedCertificate> = BTreeMap::new();
        let mut chain: Vec<CertDigest> = Vec::new();
        // A durably-frozen store stays frozen even when the fork evidence
        // itself is later lost; the freeze is terminal by record, not by
        // recomputation.
        let mut equivocation = state.frozen;
        // Every flagged activation is verified before it can extend the pin
        // or count toward a fork; an activation flag alone proves nothing.
        let mut geneses: Vec<VerifiedCertificate> = Vec::new();
        for signed in proofs.values() {
            let Some(activation) = activations.get(&signed.body.digest()) else {
                continue;
            };
            if signed.body.previous().is_some() {
                continue;
            }
            let verified_cert = verify_certificate(&anchor, signed, v)?;
            activation.verify(&verified_cert, v)?;
            geneses.push(verified_cert);
        }
        geneses.sort_by(|a, b| a.digest().as_bytes().cmp(b.digest().as_bytes()));
        if geneses.len() > 1 {
            equivocation = true;
        }
        for genesis in &geneses {
            verified.insert(genesis.digest(), genesis.clone());
        }
        if let Some(first) = geneses.into_iter().next() {
            let mut current = first;
            chain.push(current.digest());
            verified.insert(current.digest(), current.clone());
            loop {
                let mut successors: Vec<VerifiedCertificate> = Vec::new();
                for signed in proofs.values() {
                    if signed.body.previous() != Some(current.digest()) {
                        continue;
                    }
                    let Some(activation) = activations.get(&signed.body.digest()) else {
                        continue;
                    };
                    let next = verify_successor(&current, signed, v)?;
                    activation.verify(&next, v)?;
                    successors.push(next);
                }
                successors.sort_by(|a, b| a.digest().as_bytes().cmp(b.digest().as_bytes()));
                if successors.len() > 1 {
                    // The pin stops advancing at the fork; every verified fork
                    // child is retained so a recorded pin among them is
                    // proven (not corruption) and their shares retire.
                    equivocation = true;
                    for next in successors {
                        verified.insert(next.digest(), next);
                    }
                    break;
                }
                let Some(next) = successors.into_iter().next() else {
                    break;
                };
                verified.insert(next.digest(), next.clone());
                chain.push(next.digest());
                current = next;
            }
        }
        // Fixpoint: descendants of ANY verified activated certificate —
        // including descendants of a fork's losing branch — are verified
        // activated too. They cannot move the pin (the fork already froze
        // it) but they keep their recorded pin proven and their shares
        // retire by the same rules instead of reading as corruption.
        loop {
            let mut added = Vec::new();
            for signed in proofs.values() {
                let digest = signed.body.digest();
                if verified.contains_key(&digest) {
                    continue;
                }
                let Some(parent) = signed.body.previous().and_then(|p| verified.get(&p)) else {
                    continue;
                };
                let Some(activation) = activations.get(&digest) else {
                    continue;
                };
                let next = verify_successor(parent, signed, v)?;
                activation.verify(&next, v)?;
                added.push(next);
            }
            if added.is_empty() {
                break;
            }
            for next in added {
                verified.insert(next.digest(), next);
            }
        }

        let computed_pin = chain.last().copied();
        let pin = computed_pin.and_then(|d| verified.get(&d).cloned());

        // A recorded pin must be a verified activated certificate: either on
        // the surviving chain or an equivocated branch descendant. Anything
        // else is corruption. A durably frozen store skips the check: the
        // freeze is terminal and the pin's own proof may legitimately be
        // the evidence that was lost.
        if !state.frozen {
            if let Some(recorded) = state.pin {
                if !verified.contains_key(&recorded) {
                    return Err(StoreError::Corrupt);
                }
            }
        }

        // The chain tip being a retired digest is a durable contradiction:
        // it means the member's usable share is precisely the one the
        // record erased (a never-activated candidate that later gained an
        // activated proof on disk — peer sync, operator restore). The live
        // path refuses the same certificate as `Retired`; reopening freezes
        // rather than letting R1 erase the still-live share underneath it.
        // Superseded pins mid-chain are normal history: every outgoing pin
        // keeps its proof and its retirement record.
        if !equivocation
            && computed_pin.is_some_and(|tip| state.retired.iter().any(|r| r.digest == tip))
        {
            equivocation = true;
        }
        // Persist a newly-discovered freeze before honoring it: the freeze
        // is terminal, so it must outlive the evidence that produced it.
        if equivocation && !state.frozen {
            state = State {
                frozen: true,
                ..decoded_state
            };
            write_atomic(&network_dir.join("state"), &encode_state(&state))?;
        }

        // Candidate reconciliation and R1/C2/S1 erasure run ONLY on an
        // unequivocal chain. Once activated equivocation is on disk the
        // store freezes in place: the recorded verified pin stands, every
        // share file is kept (losing nothing is the whole point of the
        // freeze), and only the operator's recovery path rewrites it.
        if !equivocation {
            // The pin's share is this member's live key material: durable
            // proof says it was installed and never retired, so its absence
            // is disk damage the store must not guess past.
            if let Some(pin) = computed_pin {
                let holds_member = verified
                    .get(&pin)
                    .map(|c| c.body().members().iter().any(|m| m.node == member))
                    .unwrap_or(false);
                if holds_member && !share_path(&network_dir, &pin).exists() {
                    return Err(StoreError::Corrupt);
                }
            }

            // Candidate reconciliation. Chain membership and C2 losses are
            // judged BEFORE the missing-file check: a candidate already
            // retired by durable proof is settled even when its share is
            // gone, while a still-live receipt-bearing candidate that lost
            // its share is the only case that is truly corrupt.
            let mut owed_erasures: Vec<PathBuf> = Vec::new();
            if let Some(candidate) = state.candidate.clone() {
                let share = share_path(&network_dir, &candidate.digest);
                let proof = proof_path(&network_dir, &candidate.digest);
                if chain.contains(&candidate.digest) {
                    // Already activated before the crash; the chain is the
                    // record.
                    state.candidate = None;
                    state_dirty = true;
                } else {
                    // C2: the candidate lost if its predecessor is covered
                    // by the pin (any pin for a genesis predecessor) or the
                    // chain moved past it through another certificate.
                    let lost = match candidate.predecessor {
                        None => computed_pin.is_some(),
                        Some(p) => chain
                            .iter()
                            .position(|d| *d == p)
                            .map_or(computed_pin.is_some(), |i| {
                                computed_pin != Some(p) || i.saturating_add(1) < chain.len()
                            }),
                    };
                    if lost {
                        // Commit the retirement first; the unlink is owed
                        // work a crash simply re-discovers as S1.
                        recover_retired(
                            &mut state,
                            candidate.digest,
                            candidate.predecessor,
                            computed_pin,
                        );
                        state.candidate = None;
                        state.pin = computed_pin;
                        write_atomic(&network_dir.join("state"), &encode_state(&state))?;
                        owed_erasures.push(share);
                    } else if !share.exists() || !proof.exists() {
                        if candidate.receipt_sent {
                            // A receipt was signed over a durable install;
                            // a missing file means the member promised what
                            // it cannot serve.
                            return Err(StoreError::Corrupt);
                        }
                        state.candidate = None;
                        state.pin = computed_pin;
                        write_atomic(&network_dir.join("state"), &encode_state(&state))?;
                        owed_erasures.push(share);
                    }
                }
            }

            // R1 and S1 over share files. Every retirement is committed to
            // `state` before its unlink; files left by a crash re-enter here
            // as owed work on the next open.
            for entry in fs::read_dir(&network_dir)? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let Some(hex_digest) = name.strip_prefix("share-") else {
                    continue;
                };
                let Some(digest_bytes) = decode_hex(hex_digest) else {
                    // An unnamed partial write (including .tmp leftovers)
                    // can never have been recorded; S1 erases it.
                    erase_share_file(&entry.path())?;
                    continue;
                };
                let digest = CertDigest::new(digest_bytes);
                let is_pin = computed_pin == Some(digest);
                let is_candidate = state.candidate.as_ref().is_some_and(|c| c.digest == digest);
                if is_pin || is_candidate {
                    continue;
                }
                if verified.contains_key(&digest) {
                    // Superseded activated generation (R1).
                    if !state.retired.iter().any(|r| r.digest == digest) {
                        let predecessor = proofs
                            .get(&digest)
                            .ok_or(StoreError::Corrupt)?
                            .body
                            .previous();
                        recover_retired(&mut state, digest, predecessor, computed_pin);
                        state.pin = computed_pin;
                        write_atomic(&network_dir.join("state"), &encode_state(&state))?;
                    }
                    owed_erasures.push(entry.path());
                } else {
                    // Outside the activated chain and named in no record:
                    // S1 erases unconditionally (the pin's existence changes
                    // nothing — such a file never had a durable install
                    // record).
                    erase_share_file(&entry.path())?;
                }
            }

            if state.pin != computed_pin || state_dirty {
                state.pin = computed_pin;
                write_atomic(&network_dir.join("state"), &encode_state(&state))?;
            }

            // Owed unlinks run only after every corresponding `state`
            // commit.
            for path in &owed_erasures {
                erase_share_file(path)?;
            }

            if state.pin != computed_pin || state_dirty {
                state.pin = computed_pin;
                write_atomic(&network_dir.join("state"), &encode_state(&state))?;
            }
        }

        // The in-memory pin: normally the computed chain tip; on
        // equivocation the recorded verified pin (a branch descendant is
        // proven, not corruption), so a reopen is the same freeze the live
        // store hit.
        let pin = if equivocation {
            state
                .pin
                .and_then(|d| verified.get(&d).cloned())
                .or_else(|| computed_pin.and_then(|d| verified.get(&d).cloned()))
        } else {
            pin
        };

        // The surviving candidate's certificate is re-verified against the
        // pin it was accepted for; it is what activation signing binds to.
        let candidate = match (&state.candidate, equivocation) {
            (Some(record), false) => {
                let (signed, _) =
                    decode_proof(&fs::read(proof_path(&network_dir, &record.digest))?)?;
                let cert = match &pin {
                    Some(p) => verify_successor(p, &signed, v)?,
                    None => verify_certificate(&anchor, &signed, v)?,
                };
                if cert.digest() != record.digest {
                    return Err(StoreError::Corrupt);
                }
                Some(cert)
            }
            _ => None,
        };

        Ok(Self {
            network_dir,
            anchor,
            member,
            tag: NEXT_STORE_TAG.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            _lock: lock_file,
            inner: Mutex::new(Inner {
                state,
                pin,
                verified,
                candidate,
                equivocation,
            }),
        })
    }

    /// The pinned certificate, if any activation chain exists.
    pub fn pinned(&self) -> Option<VerifiedCertificate> {
        self.inner.lock().ok()?.pin.clone()
    }

    /// Whether activated equivocation froze the pin.
    pub fn equivocation(&self) -> bool {
        self.inner.lock().map(|i| i.equivocation).unwrap_or(true)
    }

    /// Retired generations recorded so far.
    pub fn retired(&self) -> Vec<RetiredGeneration> {
        self.inner
            .lock()
            .map(|i| i.state.retired.clone())
            .unwrap_or_default()
    }

    /// The bound share for the pinned certificate, or none when this member
    /// holds no share for it.
    ///
    /// Returns `Equivocation` when a disk-discovered fork froze the pin: a
    /// frozen store never exports share material.
    pub fn current_share(&self) -> Result<Option<KeyShare>, StoreError> {
        let inner = self.inner.lock().map_err(|_| StoreError::Corrupt)?;
        if inner.equivocation {
            return Err(StoreError::Equivocation);
        }
        let Some(pin) = inner.pin.clone() else {
            return Ok(None);
        };
        let path = share_path(&self.network_dir, &pin.digest());
        if !path.exists() {
            return Ok(None);
        }
        let candidate = read_candidate(&path)?;
        Ok(Some(KeyShare::bind(candidate, &pin)?))
    }

    /// The pending candidate's digest and member index, awaiting its
    /// readiness receipt.
    pub fn pending_candidate(&self) -> Option<(CertDigest, MemberIndex)> {
        let inner = self.inner.lock().ok()?;
        let candidate = inner.state.candidate.as_ref()?;
        let path = share_path(&self.network_dir, &candidate.digest);
        let share = read_candidate(&path).ok()?;
        Some((candidate.digest, share.index()))
    }

    /// Durably install a candidate share for `signed`.
    ///
    /// `signed` must verify as the successor of the current pin (or as a
    /// genesis before any pin), `ceremony` must be one this store already
    /// accepted for that predecessor, and the persisted file is read back
    /// and bound before the candidate is recorded — a receipt can never be
    /// signed over bytes that were not verified durable. Returns the
    /// candidate certificate digest.
    pub fn install_candidate(
        &self,
        signed: &SignedCertificate,
        candidate: CandidateShare,
        ceremony: &AuthorizedCeremony,
        v: &impl DidSignatureVerifier,
    ) -> Result<CertDigest, StoreError> {
        let mut inner = self.inner.lock().map_err(|_| StoreError::Corrupt)?;
        if inner.equivocation {
            return Err(StoreError::Equivocation);
        }
        if inner.state.candidate.is_some() {
            return Err(StoreError::CandidateExists);
        }
        // Only the currently admissible ceremony — the most recently
        // accepted fresh id FOR the current pin — may install. Superseded
        // and retired ids stay in `seen` as history but can never install,
        // so a candidate erased by C1 cannot be resurrected. The recorded
        // predecessor must equal the actual pin: a crash can restore an
        // `active_ceremony` whose accepted-for pin the proofs then move
        // past, and that id is contextually stale, never admissible.
        let admissible = inner.state.active_ceremony.as_ref().is_some_and(|a| {
            a.id == ceremony.statement().id
                && a.predecessor == inner.pin.as_ref().map(|p| p.digest())
        });
        if ceremony.anchor() != &self.anchor || !admissible {
            return Err(Error::InvalidCeremony.into());
        }
        let (verified, predecessor) = match &inner.pin {
            Some(pin) => (verify_successor(pin, signed, v)?, Some(pin.digest())),
            None => {
                if signed.body.previous().is_some() {
                    return Err(StoreError::InvalidActivation);
                }
                (verify_certificate(&self.anchor, signed, v)?, None)
            }
        };
        if ceremony.statement().current != predecessor {
            return Err(StoreError::InvalidActivation);
        }
        let digest = verified.digest();
        // The certificate body carries no ceremony id, so a superseded
        // ceremony's certificate could arrive under the fresh admissible
        // label. The durable retirement record — not the label — decides:
        // an erased share never resurrects.
        if inner.state.retired.iter().any(|r| r.digest == digest) {
            return Err(StoreError::Retired);
        }
        let index = candidate.index();
        // The certificate member at this index must be this store's node.
        if verified.member(index)?.node != self.member {
            return Err(Error::WrongIdentity.into());
        }
        write_atomic(
            &proof_path(&self.network_dir, &digest),
            &encode_proof(signed, None),
        )?;
        let bytes = candidate.encode();
        write_atomic(&share_path(&self.network_dir, &digest), &bytes)?;
        drop(bytes);
        // Read the persisted file back and bind it before the candidate is
        // permitted to receive a receipt.
        let reloaded = read_candidate(&share_path(&self.network_dir, &digest))?;
        if reloaded.index() != index {
            return Err(StoreError::Corrupt);
        }
        let _bound = KeyShare::bind(reloaded, &verified)?;
        let mut next = inner.state.clone();
        next.candidate = Some(CandidateRecord {
            digest,
            ceremony: ceremony.statement().id,
            predecessor,
            receipt_sent: false,
        });
        write_atomic(&self.network_dir.join("state"), &encode_state(&next))?;
        inner.state = next;
        inner.candidate = Some(verified);
        Ok(digest)
    }

    /// Record that this member's readiness receipt was sent.
    ///
    /// Called only after `install_candidate` committed; a restart that finds
    /// `receipt_sent` with a missing share file refuses to open.
    pub fn mark_receipt_sent(&self) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().map_err(|_| StoreError::Corrupt)?;
        // A frozen store accepts nothing new and mutates nothing — the
        // receipt flag is part of the record the freeze preserves.
        if inner.equivocation {
            return Err(StoreError::Equivocation);
        }
        let mut next = inner.state.clone();
        let Some(candidate) = &mut next.candidate else {
            return Err(StoreError::Corrupt);
        };
        candidate.receipt_sent = true;
        write_atomic(&self.network_dir.join("state"), &encode_state(&next))?;
        inner.state = next;
        Ok(())
    }

    /// Record a verified activation; promotes the candidate when it matches
    /// and retires every superseded share.
    ///
    /// Proof and share order keeps the crash window safe: the activated proof
    /// lands first, so a restart recomputes the higher pin from `proofs/` and
    /// finishes retirement even if `state` was never rewritten.
    pub fn record_activation(
        &self,
        signed: &SignedCertificate,
        activation: &ActivationProof,
        v: &impl DidSignatureVerifier,
    ) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().map_err(|_| StoreError::Corrupt)?;
        if inner.equivocation {
            return Err(StoreError::Equivocation);
        }
        // Idempotent: a certificate already on the verified activated chain
        // is a no-op, so concurrent or replayed recordings converge.
        if inner.verified.contains_key(&signed.body.digest()) {
            return Ok(());
        }
        // A certificate naming any verified chain certificate other than the
        // pin as its predecessor is activated fork evidence: persist the
        // activated proof durably first, then freeze the store.
        if let Some(parent) = signed.body.previous().and_then(|p| inner.verified.get(&p)) {
            if inner
                .pin
                .as_ref()
                .is_none_or(|pin| pin.digest() != parent.digest())
            {
                let fork = verify_successor(parent, signed, v)?;
                activation.verify(&fork, v)?;
                write_atomic(
                    &proof_path(&self.network_dir, &fork.digest()),
                    &encode_proof(signed, Some(activation)),
                )?;
                // Mutate only after the durable write exists: a failed
                // write leaves memory identical to disk.
                let mut next = inner.state.clone();
                next.frozen = true;
                write_atomic(&self.network_dir.join("state"), &encode_state(&next))?;
                inner.state = next;
                inner.equivocation = true;
                return Err(StoreError::Equivocation);
            }
        }
        // A second ACTIVATED genesis is the same equivocation reopening
        // freezes on: verify it, persist the proof durably, then freeze —
        // never silently drop the evidence.
        if signed.body.previous().is_none() && inner.pin.is_some() {
            let root = verify_certificate(&self.anchor, signed, v)?;
            activation.verify(&root, v)?;
            write_atomic(
                &proof_path(&self.network_dir, &root.digest()),
                &encode_proof(signed, Some(activation)),
            )?;
            let mut next = inner.state.clone();
            next.frozen = true;
            write_atomic(&self.network_dir.join("state"), &encode_state(&next))?;
            inner.state = next;
            inner.equivocation = true;
            return Err(StoreError::Equivocation);
        }
        let verified = match &inner.pin {
            Some(pin) => verify_successor(pin, signed, v)?,
            None => verify_certificate(&self.anchor, signed, v)?,
        };
        activation.verify(&verified, v)?;
        let digest = verified.digest();
        // The durable retirement record rules out re-activation too: a
        // losing candidate whose share was erased must never be re-pinned
        // by a late `record_activation` — the erased share cannot serve.
        if inner.state.retired.iter().any(|r| r.digest == digest) {
            return Err(StoreError::Retired);
        }
        // `state` commits every removal BEFORE the unlink, so a crash is
        // recovered as "erasure owed", never as a missing promised share;
        // the in-memory record moves only after its durable copy exists.
        // The candidate next-state is built before the proof write so a
        // Capacity refusal leaves disk untouched — a refused call must not
        // durably advance the chain on reopen.
        let mut next = inner.state.clone();
        let mut erasures: Vec<PathBuf> = Vec::new();
        // C2: a pending candidate that lost to this activation is erased; the
        // winning candidate's record is cleared (the chain is its record).
        if let Some(candidate) = next.candidate.take() {
            if candidate.digest != digest
                && !next.retired.iter().any(|r| r.digest == candidate.digest)
            {
                record_retired(&mut next, candidate.digest, candidate.predecessor);
                erasures.push(share_path(&self.network_dir, &candidate.digest));
            }
        }
        // R1: the outgoing pin's share is retired.
        if let Some(old_pin) = &inner.pin {
            let old = old_pin.digest();
            if !next.retired.iter().any(|r| r.digest == old) {
                record_retired(&mut next, old, old_pin.body().previous());
                erasures.push(share_path(&self.network_dir, &old));
            }
        }
        next.pin = Some(digest);
        // Retirement history is audit data and is kept; only when the list
        // nears the bound are provably-dead entries (keyed to superseded
        // pins) compacted away — reachable ones are never evicted, the
        // operation is refused instead of resurrecting a share.
        if !compact_retired(&mut next, Some(digest)) {
            return Err(StoreError::Capacity);
        }
        // Ceremonies accepted against the old pin are stale: the next
        // admissible ceremony must be accepted afresh for this pin.
        next.active_ceremony = None;
        write_atomic(
            &proof_path(&self.network_dir, &digest),
            &encode_proof(signed, Some(activation)),
        )?;
        write_atomic(&self.network_dir.join("state"), &encode_state(&next))?;
        inner.state = next;
        inner.candidate = None;
        inner.pin = Some(verified.clone());
        inner.verified.insert(digest, verified);
        for path in &erasures {
            erase_share_file(path)?;
        }
        Ok(())
    }

    /// Present a freshly verified authorized ceremony before any dealing.
    ///
    /// The ceremony must be anchored to this store's owner/network, name this
    /// member among its recipients, and pin the current certificate as its
    /// predecessor. A fresh id then erases any unactivated candidate for that
    /// predecessor (C1), writes the dealt marker and consumes the id; a
    /// replayed id changes nothing.
    pub fn accept_ceremony(
        &self,
        ceremony: &AuthorizedCeremony,
    ) -> Result<AcceptOutcome, StoreError> {
        let mut inner = self.inner.lock().map_err(|_| StoreError::Corrupt)?;
        if inner.equivocation {
            return Err(StoreError::Equivocation);
        }
        let statement = ceremony.statement();
        // A ceremony for another owner/network, another member, or a chain
        // position this store is not at is not ours to consume.
        if ceremony.anchor() != &self.anchor
            || !statement.recipients.iter().any(|r| r.node == self.member)
            || statement.current != inner.pin.as_ref().map(|p| p.digest())
        {
            return Err(Error::InvalidCeremony.into());
        }
        if inner.state.seen_ceremonies.contains(&statement.id) {
            return Ok(AcceptOutcome::Replay);
        }
        // `state` commits the removal and the new admissible ceremony before
        // the unlink and before the dealt marker; a crash re-discovers the
        // unlink as S1 and the marker's id as consumed. The in-memory record
        // is touched only after its durable copy exists, so a failed write
        // leaves the live state identical to disk — a retry sees the same
        // ceremony as fresh, not a phantom replay.
        let mut next = inner.state.clone();
        let mut owed: Option<PathBuf> = None;
        if let Some(candidate) = &next.candidate {
            if candidate.predecessor == statement.current {
                let digest = candidate.digest;
                let predecessor = candidate.predecessor;
                record_retired(&mut next, digest, predecessor);
                next.candidate = None;
                owed = Some(share_path(&self.network_dir, &digest));
            }
        }
        // Refuse rather than let the durable lists grow past their bounds;
        // dead retirement records are compacted first so legitimate
        // long-lived stores never hit the wall.
        if next.seen_ceremonies.len() >= MAX_SEEN_CEREMONIES
            || !compact_retired(&mut next, inner.pin.as_ref().map(|p| p.digest()))
        {
            return Err(StoreError::Capacity);
        }
        next.seen_ceremonies.push(statement.id);
        next.active_ceremony = Some(ActiveCeremony {
            id: statement.id,
            predecessor: statement.current,
        });
        write_atomic(&self.network_dir.join("state"), &encode_state(&next))?;
        if next.candidate.is_none() {
            inner.candidate = None;
        }
        inner.state = next;
        let marker = write_atomic(
            &self
                .network_dir
                .join("dealt")
                .join(hex(statement.id.as_bytes())),
            b"",
        );
        // The erasure debt is already durable in `state.retired`; attempt the
        // unlink even if the marker write failed so a retry (or the next
        // open) never finds the retired share still live.
        if let Some(path) = owed {
            erase_share_file(&path)?;
        }
        marker?;
        Ok(AcceptOutcome::Fresh)
    }

    /// The pending candidate's certificate and bound share; never exported.
    fn candidate_signer(
        &self,
        inner: &Inner,
    ) -> Result<(VerifiedCertificate, KeyShare), StoreError> {
        if inner.equivocation {
            return Err(StoreError::Equivocation);
        }
        let (Some(record), Some(cert)) = (&inner.state.candidate, &inner.candidate) else {
            return Err(StoreError::NoCandidate);
        };
        if !record.receipt_sent || record.digest != cert.digest() {
            return Err(StoreError::NoCandidate);
        }
        let share = read_candidate(&share_path(&self.network_dir, &record.digest))?;
        Ok((cert.clone(), KeyShare::bind(share, cert)?))
    }

    /// Round 1 of the candidate quorum's activation signature.
    ///
    /// Uses the pending candidate share only after its readiness receipt
    /// was recorded; the share itself never leaves the store, and the
    /// returned state is accepted only by this store's
    /// [`Self::activation_sign_round2`] for the same candidate.
    pub fn activation_sign_round1(
        &self,
        session_id: SignSessionId,
        active_mask: SubsetMask,
        rng: &mut impl CryptoRng,
    ) -> Result<(SignRound1Msg, ActivationRound1State), StoreError> {
        let inner = self.inner.lock().map_err(|_| StoreError::Corrupt)?;
        let (cert, share) = self.candidate_signer(&inner)?;
        let signing = share.signing_share()?;
        let (msg, state) = sign_round1(
            &signing,
            &cert.signing_cohort()?,
            session_id,
            active_mask,
            rng,
        )?;
        Ok((
            msg,
            ActivationRound1State {
                store: self.tag,
                candidate: cert.digest(),
                inner: state,
            },
        ))
    }

    /// Round 2: verifies `receipts` against the candidate under `quorum`
    /// and commits to [`activation_preimage`] with the activation context.
    /// The message is always the activation preimage; no caller-chosen
    /// message is accepted.
    pub fn activation_sign_round2(
        &self,
        state: ActivationRound1State,
        receipts: &[ReadinessReceipt],
        quorum: ReadyQuorum,
        r1: &AuthenticatedSignRound<SignRound1Msg>,
    ) -> Result<(SignRound2Msg, ActivationRound2State), StoreError> {
        let inner = self.inner.lock().map_err(|_| StoreError::Corrupt)?;
        let (cert, _share) = self.candidate_signer(&inner)?;
        if state.store != self.tag || state.candidate != cert.digest() {
            return Err(StoreError::ActivationState);
        }
        verify_receipts(&cert, receipts, quorum)?;
        let preimage = activation_preimage(cert.body(), receipts)?;
        let (msg, next) = sign_round2(
            state.inner,
            &cert.signing_cohort()?,
            &preimage,
            ACTIVATION_CONTEXT,
            r1,
        )?;
        Ok((
            msg,
            ActivationRound2State {
                store: self.tag,
                candidate: cert.digest(),
                preimage,
                inner: next,
            },
        ))
    }

    /// Round 3 of the candidate quorum's activation signature.
    ///
    /// Accepts only a state from this store's Round 2 for the same
    /// candidate, and re-checks that the state's message representative is
    /// the activation preimage under the activation context.
    pub fn activation_sign_round3(
        &self,
        state: ActivationRound2State,
        r1: &AuthenticatedSignRound<SignRound1Msg>,
        r2: &AuthenticatedSignRound<SignRound2Msg>,
    ) -> Result<SignRound3Msg, StoreError> {
        let inner = self.inner.lock().map_err(|_| StoreError::Corrupt)?;
        let (cert, share) = self.candidate_signer(&inner)?;
        let cohort = cert.signing_cohort()?;
        if state.store != self.tag
            || state.candidate != cert.digest()
            || !state
                .inner
                .binds_message(&cohort, &state.preimage, ACTIVATION_CONTEXT)
        {
            return Err(StoreError::ActivationState);
        }
        let signing = share.signing_share()?;
        Ok(sign_round3(state.inner, &signing, &cohort, r1, r2)?)
    }
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
