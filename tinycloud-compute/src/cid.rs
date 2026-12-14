//! Function content identifiers: CIDv1, raw codec (`0x55`), Blake3-256
//! multihash (`0x1e`), lowercase base32 multibase (`b…`). This is the same
//! form `tinycloud-core` produces with `Hash::to_cid(0x55)` for Blake3 hashes.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

const CID_VERSION: u8 = 0x01;
const RAW_CODEC: u8 = 0x55;
const BLAKE3_CODE: u8 = 0x1e;
const DIGEST_LEN: u8 = 32;
const PREFIX: [u8; 4] = [CID_VERSION, RAW_CODEC, BLAKE3_CODE, DIGEST_LEN];
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// The content identifier of a WebAssembly function artifact.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FunctionCid([u8; 32]);

impl FunctionCid {
    /// The identifier of `wasm`.
    pub fn of(wasm: &[u8]) -> Self {
        FunctionCid(*blake3::hash(wasm).as_bytes())
    }

    /// The Blake3-256 digest.
    pub fn digest(&self) -> &[u8; 32] {
        &self.0
    }

    /// Whether `wasm` hashes to this identifier.
    pub fn matches(&self, wasm: &[u8]) -> bool {
        // Both values are public content identifiers.
        FunctionCid::of(wasm) == *self
    }

    fn to_bytes(self) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[..4].copy_from_slice(&PREFIX);
        out[4..].copy_from_slice(&self.0);
        out
    }
}

impl fmt::Display for FunctionCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.to_bytes();
        let mut s = String::with_capacity(1 + (bytes.len() * 8).div_ceil(5));
        s.push('b');
        let mut buffer: u32 = 0;
        let mut bits = 0u32;
        for &byte in &bytes {
            buffer = (buffer << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                s.push(char::from(BASE32[((buffer >> bits) & 31) as usize]));
            }
        }
        if bits > 0 {
            s.push(char::from(BASE32[((buffer << (5 - bits)) & 31) as usize]));
        }
        f.write_str(&s)
    }
}

impl fmt::Debug for FunctionCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FunctionCid({self})")
    }
}

/// Errors parsing a function CID.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CidError {
    #[error("function CID must use the lowercase base32 multibase prefix 'b'")]
    Multibase,
    #[error("function CID contains a character outside lowercase base32")]
    Alphabet,
    #[error("function CID must be a CIDv1 raw Blake3-256 identifier")]
    Shape,
}

impl FromStr for FunctionCid {
    type Err = CidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let body = s.strip_prefix('b').ok_or(CidError::Multibase)?;
        let mut bytes = Vec::with_capacity(36);
        let mut buffer: u32 = 0;
        let mut bits = 0u32;
        for c in body.bytes() {
            let v = BASE32
                .iter()
                .position(|&a| a == c)
                .ok_or(CidError::Alphabet)? as u32;
            buffer = (buffer << 5) | v;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                bytes.push(((buffer >> bits) & 0xff) as u8);
            }
        }
        // Trailing bits must be zero padding shorter than one byte.
        if bits >= 5 || (buffer & ((1 << bits) - 1)) != 0 {
            return Err(CidError::Shape);
        }
        if bytes.len() != 36 || bytes[..4] != PREFIX {
            return Err(CidError::Shape);
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[4..]);
        let cid = FunctionCid(digest);
        // Only the canonical spelling is accepted.
        if cid.to_string() != s {
            return Err(CidError::Shape);
        }
        Ok(cid)
    }
}

impl Serialize for FunctionCid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for FunctionCid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_cid_crate_encoding() {
        for input in [&b""[..], b"\0asm\x01\0\0\0", &[7u8; 1000]] {
            let ours = FunctionCid::of(input);
            let mh = cid::multihash::Multihash::<64>::wrap(0x1e, blake3::hash(input).as_bytes())
                .unwrap();
            let theirs = cid::Cid::new_v1(0x55, mh);
            assert_eq!(ours.to_string(), theirs.to_string());
            assert!(ours.to_string().starts_with("bafkr4i"));
            assert_eq!(ours.to_string().parse::<FunctionCid>().unwrap(), ours);
            assert!(ours.matches(input));
        }
    }

    #[test]
    fn rejects_non_canonical_and_foreign_cids() {
        let cid = FunctionCid::of(b"x").to_string();
        assert_eq!("".parse::<FunctionCid>(), Err(CidError::Multibase));
        assert_eq!(
            cid.to_uppercase().parse::<FunctionCid>(),
            Err(CidError::Multibase)
        );
        assert_eq!(
            cid[..cid.len() - 1].parse::<FunctionCid>(),
            Err(CidError::Shape)
        );
        assert_eq!(
            format!("{cid}a").parse::<FunctionCid>(),
            Err(CidError::Shape)
        );
        assert_eq!(
            format!("b{}", "1".repeat(58)).parse::<FunctionCid>(),
            Err(CidError::Alphabet)
        );
        // A sha2-256 raw CID is a different identifier family.
        let sha = cid::Cid::new_v1(
            0x55,
            cid::multihash::Multihash::<64>::wrap(0x12, &[0u8; 32]).unwrap(),
        );
        assert_eq!(sha.to_string().parse::<FunctionCid>(), Err(CidError::Shape));
        let json = serde_json::to_string(&FunctionCid::of(b"x")).unwrap();
        assert_eq!(
            serde_json::from_str::<FunctionCid>(&json).unwrap(),
            FunctionCid::of(b"x")
        );
    }
}
