//! Owner-authorized ceremony directories and owner-ordered closed rounds.
//!
//! The owner authorizes a ceremony and closes every round through the
//! integrating [`DidSignatureVerifier`]. Members sign their round messages with
//! their own ML-DSA-65 keys, which the ceremony statement lists next to each
//! member's ceremony-scoped X-Wing key.

use crate::cert::{CertMember, VerifiedCertificate};
use crate::dst::{tagged_hash, CEREMONY_AUTH, CEREMONY_MSG, ROUND_CLOSE, TRANSCRIPT};
use crate::encoding::{Decoder, Encoder, CEREMONY_MESSAGE_CAP, TRANSCRIPT_CAP};
use crate::error::{Error, SignatureError};
use crate::ids::{
    CeremonyId, CertDigest, Did, Epoch, MemberIndex, NetworkUrn, RekeyCounter, Threshold,
    TranscriptHash,
};
use crate::lattice::SIG_LEN;
use crate::mldsa_thresh::{MemberSigningKey, MemberVerifyingKey};
use crate::seal::XWingPublicKey;

/// Largest accepted owner or member signature.
pub const SIGNATURE_CAP: usize = 4_627;
/// FIPS 204 context of member-signed ceremony messages.
pub const CEREMONY_MESSAGE_CONTEXT: &[u8] = CEREMONY_MSG;
const VERSION: u8 = 2;

/// Caller-supplied authorized owner and network.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustAnchor {
    /// Expected space owner.
    pub expected_owner: Did,
    /// Expected network.
    pub network: NetworkUrn,
}

/// Owner signature verification supplied by the integrating authentication layer.
pub trait DidSignatureVerifier {
    /// Verify exactly these bytes for the specified DID.
    fn verify(&self, signer: &Did, message: &[u8], signature: &[u8]) -> Result<(), SignatureError>;
}

/// Statement bytes and the signature over them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedStatement {
    /// Canonical statement body, or a 32-byte preimage.
    pub bytes: Vec<u8>,
    /// Signature under the statement's resolved signer.
    pub signature: Vec<u8>,
}

/// Owner-authorized ceremony operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CeremonyKind {
    /// First quorum key.
    Genesis = 1,
    /// Rotation to an authorized cohort, carrying escrowed keys forward.
    Reshare = 2,
    /// Rotation at the next epoch with the same cohort shape.
    Refresh = 3,
    /// Replacement of the escrow root.
    Rekey = 4,
}

impl CeremonyKind {
    fn from_u8(value: u8) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Genesis),
            2 => Ok(Self::Reshare),
            3 => Ok(Self::Refresh),
            4 => Ok(Self::Rekey),
            _ => Err(Error::InvalidEncoding),
        }
    }
}

/// A recipient's identity, long-term ML-DSA-65 key and ceremony-scoped X-Wing key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CeremonyRecipient {
    /// Member position.
    pub index: MemberIndex,
    /// Recipient node identity.
    pub node: Did,
    /// Member signing key for ceremony messages, receipts and responses.
    pub mldsa65_vk: MemberVerifyingKey,
    /// Single-use encapsulation key for this ceremony's DKG dealings. The
    /// recipient generates it for this statement and erases its seed when the
    /// ceremony ends.
    pub ceremony_xwing_pk: XWingPublicKey,
}

/// Owner statement; authentication requires the external anchor or pinned predecessor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CeremonyStatement {
    /// Authorized operation.
    pub kind: CeremonyKind,
    /// Fresh caller-generated ceremony identifier.
    pub id: CeremonyId,
    /// Authorized network.
    pub network: NetworkUrn,
    /// Authorizing owner.
    pub owner: Did,
    /// Pinned predecessor digest, absent only at genesis.
    pub current: Option<CertDigest>,
    /// New threshold and cohort size.
    pub threshold: Threshold,
    /// New re-key counter.
    pub rekey: RekeyCounter,
    /// New epoch.
    pub epoch: Epoch,
    /// Index-ordered recipient directory.
    pub recipients: Vec<CeremonyRecipient>,
}

pub(crate) fn encode_opt_digest(e: &mut Encoder, value: Option<&CertDigest>) {
    e.u8(u8::from(value.is_some()));
    if let Some(value) = value {
        e.fixed(value.as_bytes());
    }
}

pub(crate) fn decode_opt_digest(d: &mut Decoder<'_>) -> Result<Option<CertDigest>, Error> {
    match d.u8()? {
        0 => Ok(None),
        1 => Ok(Some(CertDigest::new(d.fixed()?))),
        _ => Err(Error::InvalidEncoding),
    }
}

pub(crate) fn len_u16(len: usize) -> Result<u16, Error> {
    u16::try_from(len).map_err(|_| Error::LimitExceeded)
}

impl CeremonyStatement {
    /// Encode the version-two authorization body.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.u8(VERSION);
        e.u8(self.kind as u8);
        e.fixed(self.id.as_bytes());
        e.lp(self.network.as_bytes());
        e.lp(self.owner.as_bytes());
        encode_opt_digest(&mut e, self.current.as_ref());
        e.u16(self.threshold.t());
        e.u16(self.threshold.n());
        e.u64(self.rekey.get());
        e.u64(self.epoch.get());
        e.count_u16(self.recipients.len());
        for r in &self.recipients {
            e.u16(r.index.get());
            e.lp(r.node.as_bytes());
            e.fixed(r.mldsa65_vk.as_bytes());
            e.fixed(r.ceremony_xwing_pk.as_bytes());
        }
        e.finish()
    }

    /// Decode bounded canonical fields and a complete unique recipient directory.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = Decoder::with_cap(bytes, CEREMONY_MESSAGE_CAP)?;
        if d.u8()? != VERSION {
            return Err(Error::InvalidEncoding);
        }
        let kind = CeremonyKind::from_u8(d.u8()?)?;
        let id = CeremonyId::new(d.fixed()?);
        let network = NetworkUrn::new(text(d.lp(1024)?)?)?;
        let owner = Did::new(text(d.lp(256)?)?)?;
        let current = decode_opt_digest(&mut d)?;
        let threshold = Threshold::new(d.u16()?, d.u16()?)?;
        let rekey = RekeyCounter::new(d.u64()?);
        let epoch = Epoch::new(d.u64()?);
        let count = d.u16()?;
        if count != threshold.n() {
            return Err(Error::InvalidCeremony);
        }
        let mut recipients: Vec<CeremonyRecipient> = Vec::with_capacity(usize::from(count));
        for expected in 1..=count {
            let index = MemberIndex::new(d.u16()?)?;
            let node = Did::new(text(d.lp(256)?)?)?;
            let mldsa65_vk = MemberVerifyingKey::from_bytes(d.fixed()?);
            let ceremony_xwing_pk = XWingPublicKey::from_bytes(&d.fixed::<1216>()?)?;
            if index.get() != expected
                || recipients.iter().any(|r| {
                    r.node == node
                        || r.mldsa65_vk == mldsa65_vk
                        || r.ceremony_xwing_pk == ceremony_xwing_pk
                })
            {
                return Err(Error::InvalidCeremony);
            }
            recipients.push(CeremonyRecipient {
                index,
                node,
                mldsa65_vk,
                ceremony_xwing_pk,
            });
        }
        d.finish()?;
        Ok(Self {
            kind,
            id,
            network,
            owner,
            current,
            threshold,
            rekey,
            epoch,
            recipients,
        })
    }

    /// Owner signing preimage and authorized-ceremony digest.
    pub fn signing_preimage(&self) -> Vec<u8> {
        tagged_hash(CEREMONY_AUTH, &self.encode()).to_vec()
    }
}

pub(crate) fn text(bytes: &[u8]) -> Result<&str, Error> {
    core::str::from_utf8(bytes).map_err(|_| Error::InvalidEncoding)
}

/// Verify an owner signature through the integrating verifier.
pub(crate) fn verify_signature(
    v: &impl DidSignatureVerifier,
    signer: &Did,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    if signature.is_empty() || signature.len() > SIGNATURE_CAP {
        return Err(Error::InvalidSignature);
    }
    v.verify(signer, message, signature)
        .map_err(|_| Error::InvalidSignature)
}

/// Verify a member ML-DSA-65 signature carried as raw bytes.
pub(crate) fn verify_member_signature(
    vk: &MemberVerifyingKey,
    ctx: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let signature: &[u8; SIG_LEN] = signature.try_into().map_err(|_| Error::InvalidSignature)?;
    vk.verify(ctx, message, signature)
}

/// Authenticated ceremony metadata, directory and pinned dealer identities.
#[derive(Clone, Debug)]
pub struct AuthorizedCeremony {
    body: CeremonyStatement,
    anchor: TrustAnchor,
    digest: [u8; 32],
    dealers: Vec<CertMember>,
}

impl AuthorizedCeremony {
    /// Verify genesis under the caller's expected owner and network.
    pub fn verify_genesis(
        anchor: &TrustAnchor,
        statement: &SignedStatement,
        v: &impl DidSignatureVerifier,
    ) -> Result<Self, Error> {
        let body = CeremonyStatement::decode(&statement.bytes)?;
        if body.kind != CeremonyKind::Genesis
            || body.current.is_some()
            || body.rekey.get() != 0
            || body.epoch.get() != 0
        {
            return Err(Error::InvalidCeremony);
        }
        body.threshold.check_cohort_budget()?;
        Self::authenticate(anchor, statement, body, Vec::new(), v)
    }

    /// Verify the exact successor of the certificate pinned by the caller.
    pub fn verify_for(
        current: &VerifiedCertificate,
        statement: &SignedStatement,
        v: &impl DidSignatureVerifier,
    ) -> Result<Self, Error> {
        let body = CeremonyStatement::decode(&statement.bytes)?;
        let context = current.key_context();
        let epoch = context.epoch().checked_next()?;
        let rekey = if body.kind == CeremonyKind::Rekey {
            context.rekey().checked_next()?
        } else {
            context.rekey()
        };
        if body.kind == CeremonyKind::Genesis
            || body.current != Some(current.digest())
            || body.epoch != epoch
            || body.rekey != rekey
            || (body.kind == CeremonyKind::Refresh
                && body.threshold != current.key_context().threshold())
        {
            return Err(Error::InvalidCeremony);
        }
        body.threshold.check_cohort_budget()?;
        Self::authenticate(
            current.anchor(),
            statement,
            body,
            current.body().members().to_vec(),
            v,
        )
    }

    fn authenticate(
        anchor: &TrustAnchor,
        signed: &SignedStatement,
        body: CeremonyStatement,
        dealers: Vec<CertMember>,
        v: &impl DidSignatureVerifier,
    ) -> Result<Self, Error> {
        if body.owner != anchor.expected_owner || body.network != anchor.network {
            return Err(Error::ContextMismatch);
        }
        let digest = tagged_hash(CEREMONY_AUTH, &signed.bytes);
        verify_signature(v, &anchor.expected_owner, &digest, &signed.signature)?;
        Ok(Self {
            body,
            anchor: anchor.clone(),
            digest,
            dealers,
        })
    }

    /// Digest of the canonical owner-authorized body.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Authenticated operation.
    pub fn kind(&self) -> CeremonyKind {
        self.body.kind
    }

    /// Authenticated threshold and cohort size.
    pub fn threshold(&self) -> Threshold {
        self.body.threshold
    }

    /// Ceremony-scoped recipient directory.
    pub fn recipients(&self) -> &[CeremonyRecipient] {
        &self.body.recipients
    }

    /// A recipient by index.
    pub fn recipient(&self, index: MemberIndex) -> Result<&CeremonyRecipient, Error> {
        self.body
            .recipients
            .iter()
            .find(|r| r.index == index)
            .ok_or(Error::InvalidIndex)
    }

    /// Pinned current-certificate members, empty at genesis.
    pub fn dealers(&self) -> &[CertMember] {
        &self.dealers
    }

    /// Authenticated statement fields.
    pub fn statement(&self) -> &CeremonyStatement {
        &self.body
    }

    /// External owner/network anchor retained during verification.
    pub fn anchor(&self) -> &TrustAnchor {
        &self.anchor
    }

    fn signer(
        &self,
        cohort: MemberCohort,
        index: MemberIndex,
    ) -> Result<&MemberVerifyingKey, Error> {
        match cohort {
            MemberCohort::Recipients => self
                .body
                .recipients
                .iter()
                .find(|r| r.index == index)
                .map(|r| &r.mldsa65_vk)
                .ok_or(Error::InvalidRound),
            MemberCohort::Current => {
                if self.kind() == CeremonyKind::Genesis {
                    return Err(Error::InvalidRound);
                }
                self.dealers
                    .iter()
                    .find(|d| d.index == index)
                    .map(|d| &d.mldsa65_vk)
                    .ok_or(Error::InvalidRound)
            }
        }
    }
}

/// Signed sender role; a position is resolved only within its named cohort.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MemberCohort {
    /// Authorized new recipient directory.
    Recipients = 1,
    /// Pinned current-certificate member directory.
    Current = 2,
}

/// Decoder supplied by a ceremony message type.
pub trait Decode: Sized {
    /// Decode only the bounded inner payload; phase rules interpret failure.
    fn decode(bytes: &[u8]) -> Result<Self, Error>;
}

struct MessageEnvelope<'a> {
    ceremony: [u8; 32],
    round: u8,
    cohort: MemberCohort,
    member: MemberIndex,
    payload: &'a [u8],
}

const ENVELOPE_OVERHEAD: usize = 1 + 32 + 1 + 1 + 2 + 4;

fn message_envelope(bytes: &[u8]) -> Result<MessageEnvelope<'_>, Error> {
    let mut d = Decoder::with_cap(bytes, CEREMONY_MESSAGE_CAP)?;
    if d.u8()? != VERSION {
        return Err(Error::InvalidEncoding);
    }
    let ceremony = d.fixed()?;
    let round = d.u8()?;
    let cohort = match d.u8()? {
        1 => MemberCohort::Recipients,
        2 => MemberCohort::Current,
        _ => return Err(Error::InvalidEncoding),
    };
    let member = MemberIndex::new(d.u16()?)?;
    let payload = d.lp(CEREMONY_MESSAGE_CAP)?;
    d.finish()?;
    Ok(MessageEnvelope {
        ceremony,
        round,
        cohort,
        member,
        payload,
    })
}

/// Encode a member payload with its authorized ceremony, round and sender role.
pub fn ceremony_message_body(
    c: &AuthorizedCeremony,
    round: u8,
    cohort: MemberCohort,
    member: MemberIndex,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    c.signer(cohort, member)?;
    if payload
        .len()
        .checked_add(ENVELOPE_OVERHEAD)
        .ok_or(Error::LimitExceeded)?
        > CEREMONY_MESSAGE_CAP
    {
        return Err(Error::LimitExceeded);
    }
    let mut e = Encoder::new();
    e.u8(VERSION);
    e.fixed(&c.digest);
    e.u8(round);
    e.u8(cohort as u8);
    e.u16(member.get());
    e.lp(payload);
    Ok(e.finish())
}

/// Member signature preimage after canonical outer-envelope decoding.
pub fn ceremony_message_preimage(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    message_envelope(bytes)?;
    Ok(tagged_hash(CEREMONY_MSG, bytes).to_vec())
}

/// Encode and sign a member payload with the member's ML-DSA-65 key.
pub fn sign_ceremony_message(
    c: &AuthorizedCeremony,
    round: u8,
    cohort: MemberCohort,
    member: MemberIndex,
    payload: &[u8],
    key: &MemberSigningKey,
) -> Result<SignedStatement, Error> {
    let bytes = ceremony_message_body(c, round, cohort, member, payload)?;
    let preimage = ceremony_message_preimage(&bytes)?;
    let signature = key.sign(CEREMONY_MESSAGE_CONTEXT, &preimage)?;
    Ok(SignedStatement {
        bytes,
        signature: signature.to_vec(),
    })
}

/// Hash of the ordered message bodies. Signatures are checked separately and
/// stay outside every transcript hash, so the hash depends on content only.
fn message_list_hash(messages: &[SignedStatement]) -> Result<[u8; 32], Error> {
    let count = len_u16(messages.len())?;
    let mut size = 2usize;
    for message in messages {
        if message.bytes.len() > CEREMONY_MESSAGE_CAP
            || message.signature.is_empty()
            || message.signature.len() > SIGNATURE_CAP
        {
            return Err(Error::LimitExceeded);
        }
        size = size
            .checked_add(4)
            .and_then(|s| s.checked_add(message.bytes.len()))
            .ok_or(Error::LimitExceeded)?;
        if size > TRANSCRIPT_CAP {
            return Err(Error::LimitExceeded);
        }
    }
    let mut e = Encoder::new();
    e.u16(count);
    for message in messages {
        e.lp(&message.bytes);
    }
    Ok(tagged_hash(TRANSCRIPT, &e.finish()))
}

/// Encode the owner's ordered-list closure and exact preceding transcript hash.
pub fn round_closure_body(
    c: &AuthorizedCeremony,
    round: u8,
    previous: &TranscriptHash,
    messages: &[SignedStatement],
) -> Result<Vec<u8>, Error> {
    let hash = message_list_hash(messages)?;
    let mut e = Encoder::new();
    e.u8(VERSION);
    e.fixed(&c.digest);
    e.u8(round);
    e.fixed(&hash);
    e.fixed(previous.as_bytes());
    Ok(e.finish())
}

/// Owner signing preimage after canonical closure decoding.
pub fn round_closure_preimage(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut d = Decoder::new(bytes)?;
    if d.u8()? != VERSION {
        return Err(Error::InvalidEncoding);
    }
    d.fixed::<32>()?;
    d.u8()?;
    d.fixed::<32>()?;
    d.fixed::<32>()?;
    d.finish()?;
    Ok(tagged_hash(ROUND_CLOSE, bytes).to_vec())
}

/// Authenticated raw message and its independently decoded inner payload.
#[derive(Debug)]
pub struct RoundMessage<M> {
    statement: SignedStatement,
    member: MemberIndex,
    cohort: MemberCohort,
    payload: Result<M, Error>,
}

impl<M> RoundMessage<M> {
    /// Exact member-signed bytes and signature, retained for phase rules.
    pub fn statement(&self) -> &SignedStatement {
        &self.statement
    }

    /// Authenticated member position.
    pub fn member(&self) -> MemberIndex {
        self.member
    }

    /// Authenticated sender role.
    pub fn cohort(&self) -> MemberCohort {
        self.cohort
    }

    /// Inner decoding result; authenticated malformed bytes remain in statement().
    pub fn payload(&self) -> &Result<M, Error> {
        &self.payload
    }
}

/// Owner-closed ordered messages authenticated to one ceremony and preceding hash.
#[derive(Debug)]
pub struct ClosedRound<M> {
    closure: SignedStatement,
    messages: Vec<RoundMessage<M>>,
    ceremony: [u8; 32],
    round: u8,
    previous: TranscriptHash,
    transcript: TranscriptHash,
}

impl<M: Decode> ClosedRound<M> {
    /// Authenticate the owner closure and every member before exposing any payload.
    pub fn verify(
        c: &AuthorizedCeremony,
        round: u8,
        prev: &TranscriptHash,
        closure: &SignedStatement,
        messages: &[SignedStatement],
        v: &impl DidSignatureVerifier,
    ) -> Result<Self, Error> {
        let preimage = round_closure_preimage(&closure.bytes)?;
        let expected = round_closure_body(c, round, prev, messages)?;
        if closure.bytes != expected {
            return Err(Error::InvalidRound);
        }
        verify_signature(v, &c.anchor.expected_owner, &preimage, &closure.signature)?;
        for message in messages {
            let envelope = message_envelope(&message.bytes)?;
            if envelope.ceremony != c.digest || envelope.round != round {
                return Err(Error::InvalidRound);
            }
            let signer = c.signer(envelope.cohort, envelope.member)?;
            verify_member_signature(
                signer,
                CEREMONY_MESSAGE_CONTEXT,
                &tagged_hash(CEREMONY_MSG, &message.bytes),
                &message.signature,
            )?;
        }
        let mut entries = Vec::with_capacity(messages.len());
        for message in messages {
            let envelope = message_envelope(&message.bytes)?;
            entries.push(RoundMessage {
                member: envelope.member,
                cohort: envelope.cohort,
                payload: M::decode(envelope.payload),
                statement: message.clone(),
            });
        }
        let mut e = Encoder::new();
        e.fixed(prev.as_bytes());
        e.lp(&closure.bytes);
        let transcript = TranscriptHash::new(tagged_hash(TRANSCRIPT, &e.finish()));
        Ok(Self {
            closure: closure.clone(),
            messages: entries,
            ceremony: c.digest,
            round,
            previous: *prev,
            transcript,
        })
    }
}

impl<M> ClosedRound<M> {
    /// Authenticated entries in owner order, including retransmissions and equivocations.
    pub fn messages(&self) -> &[RoundMessage<M>] {
        &self.messages
    }

    /// Exact owner closure and signature.
    pub fn closure(&self) -> &SignedStatement {
        &self.closure
    }

    /// Authorized ceremony digest.
    pub fn ceremony_digest(&self) -> [u8; 32] {
        self.ceremony
    }

    /// Closed round number.
    pub fn round(&self) -> u8 {
        self.round
    }

    /// Exact prior hash supplied to verification.
    pub fn previous_hash(&self) -> TranscriptHash {
        self.previous
    }

    /// Hash of the authenticated closure chained to the previous transcript.
    pub fn transcript_hash(&self) -> TranscriptHash {
        self.transcript
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::seal::xwing_pk_from_seed;
    use std::collections::BTreeMap;

    /// Owner keys for tests: every DID maps to an ML-DSA-65 key.
    #[derive(Default)]
    pub(crate) struct Signers {
        keys: BTreeMap<String, MemberSigningKey>,
    }

    impl Signers {
        pub(crate) fn add(&mut self, did: &Did, seed: u8) {
            self.keys.insert(
                did.as_str().to_owned(),
                MemberSigningKey::from_seed([seed; 32]),
            );
        }

        pub(crate) fn sign(&self, did: &Did, message: &[u8]) -> Vec<u8> {
            self.keys[did.as_str()]
                .sign(b"owner", message)
                .unwrap()
                .to_vec()
        }

        pub(crate) fn statement(
            &self,
            did: &Did,
            bytes: Vec<u8>,
            preimage: &[u8],
        ) -> SignedStatement {
            SignedStatement {
                signature: self.sign(did, preimage),
                bytes,
            }
        }
    }

    impl DidSignatureVerifier for Signers {
        fn verify(
            &self,
            signer: &Did,
            message: &[u8],
            signature: &[u8],
        ) -> Result<(), SignatureError> {
            let key = self
                .keys
                .get(signer.as_str())
                .ok_or(SignatureError::Invalid)?;
            verify_member_signature(&key.verifying_key(), b"owner", message, signature)
                .map_err(|_| SignatureError::Invalid)
        }
    }

    pub(crate) fn owner() -> Did {
        Did::new("did:key:owner").unwrap()
    }

    pub(crate) fn anchor() -> TrustAnchor {
        TrustAnchor {
            expected_owner: owner(),
            network: NetworkUrn::new("urn:tinycloud:test").unwrap(),
        }
    }

    pub(crate) fn signers() -> Signers {
        let mut s = Signers::default();
        s.add(&owner(), 0xee);
        s
    }

    /// Deterministic member key material for test member `index` of generation `tag`.
    #[derive(Clone)]
    pub(crate) struct TestMember {
        pub(crate) index: MemberIndex,
        pub(crate) node: Did,
        pub(crate) key: MemberSigningKey,
        pub(crate) ceremony_xwing_seed: [u8; 32],
    }

    pub(crate) fn test_member(tag: u8, index: u16) -> TestMember {
        TestMember {
            index: MemberIndex::new(index).unwrap(),
            node: Did::new(format!("did:key:node-{tag}-{index}")).unwrap(),
            key: MemberSigningKey::from_seed([tag.wrapping_mul(16) ^ index as u8; 32]),
            ceremony_xwing_seed: [tag.wrapping_add(0x80) ^ index as u8; 32],
        }
    }

    pub(crate) fn recipients(members: &[TestMember]) -> Vec<CeremonyRecipient> {
        members
            .iter()
            .map(|m| CeremonyRecipient {
                index: m.index,
                node: m.node.clone(),
                mldsa65_vk: m.key.verifying_key(),
                ceremony_xwing_pk: xwing_pk_from_seed(&m.ceremony_xwing_seed).unwrap(),
            })
            .collect()
    }

    pub(crate) fn members(tag: u8, threshold: Threshold) -> Vec<TestMember> {
        (1..=threshold.n()).map(|i| test_member(tag, i)).collect()
    }

    pub(crate) fn statement(
        kind: CeremonyKind,
        tag: u8,
        current: Option<CertDigest>,
        threshold: Threshold,
        rekey: u64,
        epoch: u64,
        members: &[TestMember],
    ) -> CeremonyStatement {
        let a = anchor();
        CeremonyStatement {
            kind,
            id: CeremonyId::new([tag; 32]),
            network: a.network,
            owner: a.expected_owner,
            current,
            threshold,
            rekey: RekeyCounter::new(rekey),
            epoch: Epoch::new(epoch),
            recipients: recipients(members),
        }
    }

    pub(crate) fn authorize_genesis(
        signers: &Signers,
        threshold: Threshold,
        tag: u8,
    ) -> (AuthorizedCeremony, Vec<TestMember>) {
        let members = members(tag, threshold);
        let body = statement(CeremonyKind::Genesis, tag, None, threshold, 0, 0, &members);
        let signed = signers.statement(&owner(), body.encode(), &body.signing_preimage());
        let c = AuthorizedCeremony::verify_genesis(&anchor(), &signed, signers).unwrap();
        (c, members)
    }

    pub(crate) fn close(
        signers: &Signers,
        c: &AuthorizedCeremony,
        round: u8,
        prev: &TranscriptHash,
        messages: &[SignedStatement],
    ) -> SignedStatement {
        let bytes = round_closure_body(c, round, prev, messages).unwrap();
        let preimage = round_closure_preimage(&bytes).unwrap();
        signers.statement(&owner(), bytes, &preimage)
    }

    #[derive(Debug, PartialEq)]
    struct Raw(Vec<u8>);

    impl Decode for Raw {
        fn decode(bytes: &[u8]) -> Result<Self, Error> {
            if bytes.first() == Some(&0xff) {
                return Err(Error::InvalidEncoding);
            }
            Ok(Self(bytes.to_vec()))
        }
    }

    #[test]
    fn statements_roundtrip_and_reject_noncanonical_directories() {
        let th = Threshold::new(2, 3).unwrap();
        let ms = members(1, th);
        let body = statement(CeremonyKind::Genesis, 1, None, th, 0, 0, &ms);
        let bytes = body.encode();
        assert!(bytes.len() > 3 * 3168);
        assert_eq!(CeremonyStatement::decode(&bytes).unwrap(), body);
        let mut dup = body.clone();
        dup.recipients[1].node = dup.recipients[0].node.clone();
        assert_eq!(
            CeremonyStatement::decode(&dup.encode()),
            Err(Error::InvalidCeremony)
        );
        let mut same_key = body.clone();
        same_key.recipients[2].mldsa65_vk = same_key.recipients[0].mldsa65_vk.clone();
        assert_eq!(
            CeremonyStatement::decode(&same_key.encode()),
            Err(Error::InvalidCeremony)
        );
        let mut same_xwing = body.clone();
        same_xwing.recipients[2].ceremony_xwing_pk =
            same_xwing.recipients[1].ceremony_xwing_pk.clone();
        assert_eq!(
            CeremonyStatement::decode(&same_xwing.encode()),
            Err(Error::InvalidCeremony)
        );
        let mut short = body.clone();
        short.recipients.pop();
        assert_eq!(
            CeremonyStatement::decode(&short.encode()),
            Err(Error::InvalidCeremony)
        );
        let mut wrong_version = bytes.clone();
        wrong_version[0] = 1;
        assert_eq!(
            CeremonyStatement::decode(&wrong_version),
            Err(Error::InvalidEncoding)
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(CeremonyStatement::decode(&trailing).is_err());
    }

    #[test]
    fn genesis_requires_anchor_owner_signature_and_zero_counters() {
        let s = signers();
        let th = Threshold::new(3, 4).unwrap();
        let ms = members(2, th);
        let body = statement(CeremonyKind::Genesis, 2, None, th, 0, 0, &ms);
        let good = s.statement(&owner(), body.encode(), &body.signing_preimage());
        let c = AuthorizedCeremony::verify_genesis(&anchor(), &good, &s).unwrap();
        assert_eq!(c.threshold(), th);
        assert_eq!(c.digest().to_vec(), body.signing_preimage());

        let mut bad = good.clone();
        bad.signature[5] ^= 1;
        assert_eq!(
            AuthorizedCeremony::verify_genesis(&anchor(), &bad, &s).unwrap_err(),
            Error::InvalidSignature
        );
        let mut other = anchor();
        other.network = NetworkUrn::new("urn:other").unwrap();
        assert_eq!(
            AuthorizedCeremony::verify_genesis(&other, &good, &s).unwrap_err(),
            Error::ContextMismatch
        );
        for (kind, rekey, epoch) in [
            (CeremonyKind::Reshare, 0, 0),
            (CeremonyKind::Genesis, 1, 0),
            (CeremonyKind::Genesis, 0, 1),
        ] {
            let body = statement(kind, 2, None, th, rekey, epoch, &ms);
            let st = s.statement(&owner(), body.encode(), &body.signing_preimage());
            assert_eq!(
                AuthorizedCeremony::verify_genesis(&anchor(), &st, &s).unwrap_err(),
                Error::InvalidCeremony
            );
        }
    }

    #[test]
    fn closed_rounds_authenticate_owner_order_and_member_signatures() {
        let s = signers();
        let th = Threshold::new(2, 3).unwrap();
        let (c, ms) = authorize_genesis(&s, th, 3);
        let prev = TranscriptHash::new([0; 32]);
        let msgs: Vec<SignedStatement> = ms
            .iter()
            .map(|m| {
                sign_ceremony_message(
                    &c,
                    1,
                    MemberCohort::Recipients,
                    m.index,
                    &[m.index.get() as u8; 9],
                    &m.key,
                )
                .unwrap()
            })
            .collect();
        let closure = close(&s, &c, 1, &prev, &msgs);
        let round = ClosedRound::<Raw>::verify(&c, 1, &prev, &closure, &msgs, &s).unwrap();
        assert_eq!(round.messages().len(), 3);
        assert_eq!(
            round.messages()[1].payload().as_ref().unwrap(),
            &Raw(vec![2; 9])
        );
        assert_ne!(round.transcript_hash(), prev);

        // Wrong round number, reordered list, altered member signature.
        assert_eq!(
            ClosedRound::<Raw>::verify(&c, 2, &prev, &closure, &msgs, &s).unwrap_err(),
            Error::InvalidRound
        );
        let mut reordered = msgs.clone();
        reordered.swap(0, 1);
        assert_eq!(
            ClosedRound::<Raw>::verify(&c, 1, &prev, &closure, &reordered, &s).unwrap_err(),
            Error::InvalidRound
        );
        let mut altered = msgs.clone();
        altered[2].signature[100] ^= 1;
        let closure2 = close(&s, &c, 1, &prev, &altered);
        assert_eq!(
            ClosedRound::<Raw>::verify(&c, 1, &prev, &closure2, &altered, &s).unwrap_err(),
            Error::InvalidSignature
        );
        // A member signing as another member fails.
        let mut impostor = msgs.clone();
        impostor[0] = sign_ceremony_message(
            &c,
            1,
            MemberCohort::Recipients,
            ms[1].index,
            b"x",
            &ms[0].key,
        )
        .unwrap();
        let closure3 = close(&s, &c, 1, &prev, &impostor);
        assert_eq!(
            ClosedRound::<Raw>::verify(&c, 1, &prev, &closure3, &impostor, &s).unwrap_err(),
            Error::InvalidSignature
        );
        // Genesis has no current cohort.
        assert_eq!(
            ceremony_message_body(&c, 1, MemberCohort::Current, ms[0].index, b"x").unwrap_err(),
            Error::InvalidRound
        );
        // Malformed authenticated payloads stay visible to phase rules.
        let bad = vec![sign_ceremony_message(
            &c,
            1,
            MemberCohort::Recipients,
            ms[0].index,
            &[0xff],
            &ms[0].key,
        )
        .unwrap()];
        let closure4 = close(&s, &c, 1, &prev, &bad);
        let round = ClosedRound::<Raw>::verify(&c, 1, &prev, &closure4, &bad, &s).unwrap();
        assert_eq!(round.messages()[0].payload(), &Err(Error::InvalidEncoding));
    }

    /// A second valid signature over the same bytes, from a randomized signer.
    fn resign(key: &MemberSigningKey, ctx: &[u8], message: &[u8]) -> Vec<u8> {
        let pair = libcrux_ml_dsa::ml_dsa_65::generate_key_pair(*key.seed());
        libcrux_ml_dsa::ml_dsa_65::sign(&pair.signing_key, message, ctx, [9; 32])
            .unwrap()
            .as_slice()
            .to_vec()
    }

    #[test]
    fn transcripts_depend_on_signed_content_only() {
        let s = signers();
        let (c, ms) = authorize_genesis(&s, Threshold::new(2, 3).unwrap(), 5);
        let prev = TranscriptHash::new([7; 32]);
        let cohort = MemberCohort::Recipients;
        let first = sign_ceremony_message(&c, 1, cohort, ms[0].index, b"a", &ms[0].key).unwrap();
        // Another valid signature by the same key over the same bytes.
        let mut again = first.clone();
        again.signature = resign(
            &ms[0].key,
            CEREMONY_MESSAGE_CONTEXT,
            &ceremony_message_preimage(&first.bytes).unwrap(),
        );
        assert_ne!(first.signature, again.signature);
        let a = vec![first];
        let b = vec![again];
        let closure = close(&s, &c, 1, &prev, &a);
        assert_eq!(closure.bytes, round_closure_body(&c, 1, &prev, &b).unwrap());
        let mut other_closure = closure.clone();
        other_closure.signature = resign(
            &s.keys[owner().as_str()],
            b"owner",
            &round_closure_preimage(&closure.bytes).unwrap(),
        );
        assert_ne!(closure.signature, other_closure.signature);
        let one = ClosedRound::<Raw>::verify(&c, 1, &prev, &closure, &a, &s).unwrap();
        let two = ClosedRound::<Raw>::verify(&c, 1, &prev, &other_closure, &b, &s).unwrap();
        assert_eq!(one.transcript_hash(), two.transcript_hash());
    }

    #[test]
    fn caps_bound_payloads_and_signatures() {
        let s = signers();
        let th = Threshold::new(2, 3).unwrap();
        let (c, ms) = authorize_genesis(&s, th, 4);
        let big = vec![0u8; CEREMONY_MESSAGE_CAP];
        assert_eq!(
            ceremony_message_body(&c, 1, MemberCohort::Recipients, ms[0].index, &big).unwrap_err(),
            Error::LimitExceeded
        );
        let oversized = SignedStatement {
            bytes: vec![2],
            signature: vec![0; SIGNATURE_CAP + 1],
        };
        assert_eq!(
            round_closure_body(&c, 1, &TranscriptHash::new([0; 32]), &[oversized]).unwrap_err(),
            Error::LimitExceeded
        );
        assert_eq!(
            verify_signature(&s, &owner(), b"m", &[]).unwrap_err(),
            Error::InvalidSignature
        );
    }
}
