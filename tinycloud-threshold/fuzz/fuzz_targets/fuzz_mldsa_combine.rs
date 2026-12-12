//! FIPS 204 verification and signing-round envelopes never panic on arbitrary input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tinycloud_threshold::{
    verify_mldsa65, SignedSignEnvelope, MLDSA65_SIGNATURE_LEN, MLDSA65_VERIFYING_KEY_LEN,
};

fuzz_target!(|data: &[u8]| {
    let fixed = MLDSA65_VERIFYING_KEY_LEN + MLDSA65_SIGNATURE_LEN;
    if data.len() > fixed {
        let (keys, rest) = data.split_at(fixed);
        let (vk, sig) = keys.split_at(MLDSA65_VERIFYING_KEY_LEN);
        let (ctx, msg) = rest.split_at(rest.len().min(255) / 2);
        if let (Ok(vk), Ok(sig)) = (vk.try_into(), sig.try_into()) {
            let _ = verify_mldsa65(vk, ctx, msg, sig);
        }
    }
    if let Ok(envelope) = SignedSignEnvelope::decode(data) {
        assert_eq!(envelope.encode(), data);
        let _ = (envelope.member(), envelope.round());
    }
});
