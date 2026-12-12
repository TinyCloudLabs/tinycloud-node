//! Every public decoder is total and canonical on arbitrary input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tinycloud_threshold::{
    CandidateShare, CertificateBody, KeyIdentity, ReadinessReceipt, ReshareCommitMsg,
    ReshareDealing, ReshareSlotsMsg, SignedCertificate, SignedSignEnvelope,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = CertificateBody::decode(data) {
        assert_eq!(v.encode(), data);
    }
    if let Ok(v) = SignedCertificate::decode(data) {
        assert_eq!(v.encode(), data);
    }
    if let Ok(v) = CandidateShare::decode(data) {
        assert_eq!(v.encode().as_slice(), data);
    }
    if let Ok(v) = ReadinessReceipt::decode(data) {
        assert_eq!(v.encode(), data);
    }
    if let Ok(v) = KeyIdentity::decode(data) {
        assert_eq!(v.as_bytes(), data);
    }
    if let Ok(v) = SignedSignEnvelope::decode(data) {
        assert_eq!(v.encode(), data);
    }
    if let Ok(v) = ReshareDealing::decode(data) {
        assert_eq!(v.encode(), data);
    }
    if let Ok(v) = ReshareCommitMsg::decode(data) {
        assert_eq!(v.encode(), data);
    }
    if let Ok(v) = ReshareSlotsMsg::decode(data) {
        assert_eq!(v.encode(), data);
    }
});
