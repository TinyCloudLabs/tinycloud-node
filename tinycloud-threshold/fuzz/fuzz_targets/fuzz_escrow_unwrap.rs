//! Escrow envelopes, unwrap messages and fault proofs decode canonically.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tinycloud_threshold::{EscrowedCiphertext, FaultProof, SealedSubsetShare, UnwrapRequest};

fuzz_target!(|data: &[u8]| {
    if let Ok(ct) = EscrowedCiphertext::decode(data) {
        assert_eq!(ct.encode(), data);
        let _ = ct.header_body().digest();
    }
    if let Ok(req) = UnwrapRequest::decode(data) {
        assert_eq!(req.encode(), data);
        let _ = req.digest();
    }
    if let Ok(share) = SealedSubsetShare::decode(data) {
        assert_eq!(share.encode(), data);
    }
    if let Ok(proof) = FaultProof::decode(data) {
        assert_eq!(proof.encode(), data);
    }
});
