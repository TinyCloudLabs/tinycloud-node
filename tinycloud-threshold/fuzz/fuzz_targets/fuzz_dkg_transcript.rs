//! DKG round payload decoders are total on arbitrary input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tinycloud_threshold::ceremony::Decode;
use tinycloud_threshold::{
    CeremonyStatement, DkgRound1Msg, DkgRound2Msg, DkgRound3Msg, DkgRound4Msg, DkgRound5Msg,
};

fuzz_target!(|data: &[u8]| {
    let _ = DkgRound1Msg::decode(data);
    let _ = DkgRound2Msg::decode(data);
    let _ = DkgRound3Msg::decode(data);
    let _ = DkgRound4Msg::decode(data);
    let _ = DkgRound5Msg::decode(data);
    if let Ok(v) = CeremonyStatement::decode(data) {
        assert_eq!(v.encode(), data);
    }
});
