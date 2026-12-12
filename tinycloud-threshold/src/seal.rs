//! Hybrid X-Wing HPKE sealing (RFC 9180 base mode, X-Wing KEM with
//! non-contributory rejection, HKDF-SHA256, ChaCha20-Poly1305).
//!
//! Secret keys are stored as 32-byte X-Wing seeds. Public keys are the
//! 1216-byte X-Wing encapsulation keys derived from those seeds.

use core::convert::Infallible;
use core::fmt;

use hpke::rand_core::{CryptoRng, TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::encoding::{Decoder, Encoder, CEREMONY_MESSAGE_CAP};
use crate::error::Error;

type HpkeKem = hpke::kem::XWingRejectNonContrib;
type HpkeKdf = hpke::kdf::HkdfSha256;
type HpkeAead = hpke::aead::ChaCha20Poly1305;
type HpkeSecretKey = <HpkeKem as hpke::Kem>::PrivateKey;
type HpkePublicKey = <HpkeKem as hpke::Kem>::PublicKey;
type HpkeEncappedKey = <HpkeKem as hpke::Kem>::EncappedKey;

/// Bytes in an X-Wing seed.
pub const XWING_SEED_LEN: usize = 32;
/// Bytes in an X-Wing public key.
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;
/// Bytes in an X-Wing encapsulation.
pub const XWING_ENC_LEN: usize = 1120;
/// Bytes of encapsulation randomness consumed per seal.
pub const SEAL_IKM_LEN: usize = 64;
/// Bytes added by the AEAD tag.
pub const AEAD_TAG_LEN: usize = 16;
const DEALING_VERSION: u8 = 2;

/// Canonical Curve25519 points of small order, top bit cleared.
pub(crate) const LOW_ORDER_X25519: [[u8; 32]; 7] = [
    [0; 32],
    {
        let mut one = [0u8; 32];
        one[0] = 1;
        one
    },
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    high_prime_form(0xec),
    high_prime_form(0xed),
    high_prime_form(0xee),
];

const fn high_prime_form(low: u8) -> [u8; 32] {
    let mut out = [0xffu8; 32];
    out[0] = low;
    out[31] = 0x7f;
    out
}

/// An X-Wing encapsulation key whose ML-KEM part is canonical and whose
/// X25519 part is not a small-order point.
#[derive(Clone, PartialEq, Eq)]
pub struct XWingPublicKey(Box<[u8; XWING_PUBLIC_KEY_LEN]>);

impl XWingPublicKey {
    /// Validate and wrap a 1216-byte public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let array: [u8; XWING_PUBLIC_KEY_LEN] =
            bytes.try_into().map_err(|_| Error::InvalidKemKey)?;
        let key = Self(Box::new(array));
        key.hpke()?;
        Ok(key)
    }

    /// Borrow the canonical 1216 bytes.
    pub fn as_bytes(&self) -> &[u8; XWING_PUBLIC_KEY_LEN] {
        &self.0
    }

    fn hpke(&self) -> Result<HpkePublicKey, Error> {
        let x25519 = self
            .0
            .get(XWING_PUBLIC_KEY_LEN.saturating_sub(32)..)
            .ok_or(Error::InvalidKemKey)?;
        let mut masked = [0u8; 32];
        masked.copy_from_slice(x25519);
        if let Some(top) = masked.last_mut() {
            *top &= 0x7f;
        }
        if LOW_ORDER_X25519.contains(&masked) {
            return Err(Error::InvalidKemKey);
        }
        HpkePublicKey::from_bytes(self.0.as_slice()).map_err(|_| Error::InvalidKemKey)
    }
}

impl fmt::Debug for XWingPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = self.0.get(..8).unwrap_or_default();
        f.debug_tuple("XWingPublicKey").field(&prefix).finish()
    }
}

/// Derive the X-Wing public key for a 32-byte seed.
pub fn xwing_pk_from_seed(seed: &[u8; XWING_SEED_LEN]) -> Result<XWingPublicKey, Error> {
    let sk = HpkeSecretKey::from_bytes(seed).map_err(|_| Error::InvalidHpkeKey)?;
    let pk = HpkeKem::sk_to_pk(&sk);
    let bytes = pk.to_bytes();
    XWingPublicKey::from_bytes(bytes.as_slice())
}

macro_rules! xwing_secret {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
        pub struct $name([u8; XWING_SEED_LEN]);

        impl $name {
            /// Wrap a stored 32-byte X-Wing seed.
            pub fn from_seed(seed: [u8; XWING_SEED_LEN]) -> Self {
                Self(seed)
            }

            /// Draw a fresh seed from a cryptographic generator.
            pub fn generate(rng: &mut impl CryptoRng) -> Self {
                let mut seed = [0u8; XWING_SEED_LEN];
                rng.fill_bytes(&mut seed);
                Self(seed)
            }

            /// Borrow the stored seed.
            pub fn seed(&self) -> &[u8; XWING_SEED_LEN] {
                &self.0
            }

            /// Derive the matching public key.
            pub fn public_key(&self) -> Result<XWingPublicKey, Error> {
                xwing_pk_from_seed(&self.0)
            }

            /// Open a dealing sealed to this key.
            pub fn open(
                &self,
                info: &[u8],
                aad: &[u8],
                dealing: &SealedDealing,
            ) -> Result<Zeroizing<Vec<u8>>, Error> {
                open(&self.0, info, aad, dealing)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

xwing_secret!(
    CeremonyHpkeSecretKey,
    "A member's long-lived ceremony X-Wing seed."
);
xwing_secret!(
    EpochXWingSecretKey,
    "A member's per-epoch X-Wing seed for escrow slots."
);
xwing_secret!(
    TransportSecretKey,
    "A requester's per-request X-Wing transport seed."
);

/// `02 || enc:1120 || lp(ciphertext)`.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedDealing {
    enc: Box<[u8; XWING_ENC_LEN]>,
    ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedDealing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedDealing")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl SealedDealing {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::new();
        self.encode_into(&mut encoder);
        encoder.finish()
    }

    pub(crate) fn encode_into(&self, encoder: &mut Encoder) {
        encoder.u8(DEALING_VERSION);
        encoder.fixed(self.enc.as_slice());
        encoder.lp(&self.ciphertext);
    }

    /// Decode a complete canonical dealing.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut decoder = Decoder::with_cap(bytes, CEREMONY_MESSAGE_CAP)?;
        let dealing = Self::decode_from(&mut decoder)?;
        decoder.finish().map_err(|_| Error::InvalidSealedDealing)?;
        Ok(dealing)
    }

    pub(crate) fn decode_from(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        if decoder.u8()? != DEALING_VERSION {
            return Err(Error::InvalidSealedDealing);
        }
        let enc = Box::new(decoder.fixed::<XWING_ENC_LEN>()?);
        let ciphertext = decoder.lp(CEREMONY_MESSAGE_CAP)?;
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(Error::InvalidSealedDealing);
        }
        Ok(Self {
            enc,
            ciphertext: ciphertext.to_vec(),
        })
    }

    /// Length of the sealed plaintext.
    pub fn plaintext_len(&self) -> usize {
        self.ciphertext.len().saturating_sub(AEAD_TAG_LEN)
    }

    #[cfg(test)]
    pub(crate) fn ciphertext_mut(&mut self) -> &mut Vec<u8> {
        &mut self.ciphertext
    }

    #[cfg(test)]
    pub(crate) fn enc_mut(&mut self) -> &mut [u8; XWING_ENC_LEN] {
        &mut self.enc
    }
}

/// A one-shot generator that yields exactly the supplied 64 bytes.
struct FixedIkmRng<'a> {
    buf: &'a [u8; SEAL_IKM_LEN],
    pos: usize,
    overrun: bool,
}

impl FixedIkmRng<'_> {
    fn fill(&mut self, dst: &mut [u8]) {
        let end = self.pos.saturating_add(dst.len());
        match self.buf.get(self.pos..end) {
            Some(src) => {
                dst.copy_from_slice(src);
                self.pos = end;
            }
            None => {
                dst.fill(0);
                self.overrun = true;
            }
        }
    }
}

impl TryRng for FixedIkmRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut out = [0u8; 4];
        self.fill(&mut out);
        Ok(u32::from_le_bytes(out))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut out = [0u8; 8];
        self.fill(&mut out);
        Ok(u64::from_le_bytes(out))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for FixedIkmRng<'_> {}

/// Seal `plaintext` to `pk` with caller-supplied encapsulation randomness.
///
/// The same `(pk, info, aad, plaintext, ikm)` always yields the same dealing.
pub fn seal_with_ikm(
    pk: &XWingPublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    ikm: &[u8; SEAL_IKM_LEN],
) -> Result<SealedDealing, Error> {
    let kem_pk = pk.hpke()?;
    let mut rng = FixedIkmRng {
        buf: ikm,
        pos: 0,
        overrun: false,
    };
    let (enc, ciphertext) = hpke::single_shot_seal_with_rng::<HpkeAead, HpkeKdf, HpkeKem>(
        &OpModeS::Base,
        &kem_pk,
        info,
        plaintext,
        aad,
        &mut rng,
    )
    .map_err(|_| Error::InvalidSealedDealing)?;
    if rng.overrun || rng.pos != SEAL_IKM_LEN {
        return Err(Error::InvalidSealedDealing);
    }
    let enc_bytes = enc.to_bytes();
    let enc: [u8; XWING_ENC_LEN] = enc_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidSealedDealing)?;
    Ok(SealedDealing {
        enc: Box::new(enc),
        ciphertext,
    })
}

/// Seal with fresh randomness from a cryptographic generator.
pub fn seal(
    pk: &XWingPublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<SealedDealing, Error> {
    let mut ikm = Zeroizing::new([0u8; SEAL_IKM_LEN]);
    rng.fill_bytes(ikm.as_mut_slice());
    seal_with_ikm(pk, info, aad, plaintext, &ikm)
}

/// Open a dealing with a raw 32-byte X-Wing seed.
pub fn open(
    sk_seed: &[u8; XWING_SEED_LEN],
    info: &[u8],
    aad: &[u8],
    dealing: &SealedDealing,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let sk = HpkeSecretKey::from_bytes(sk_seed).map_err(|_| Error::InvalidHpkeKey)?;
    let enc = HpkeEncappedKey::from_bytes(dealing.enc.as_slice())
        .map_err(|_| Error::InvalidSealedDealing)?;
    hpke::single_shot_open::<HpkeAead, HpkeKdf, HpkeKem>(
        &OpModeR::Base,
        &sk,
        &enc,
        info,
        &dealing.ciphertext,
        aad,
    )
    .map(Zeroizing::new)
    .map_err(|_| Error::InvalidSealedDealing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use sha2::{Digest, Sha256};

    /// Public keys for seeds filled with one byte, recomputed independently
    /// with `@noble/post-quantum` 0.8.0 `ml_kem768_x25519.keygen(seed)`.
    const KATS: [(u8, &str, &str); 3] = [
        (
            0x00,
            "3bb0b003f553f49f38bab31546b7f4fdd323c74cbf4aaf97d9703ede4e83eff7",
            "f63601b7f85accfeea2d17964c66b5194b0f08e18519faaee194e3c102823062",
        ),
        (
            0x01,
            "f37b99b2db732a7df55f61fa442606133b1aeea462df9f8225fb5c82674523db",
            "979aaa76aaed9e76fa61e2a0a9aff50c054b3f819ee2da1cc9134008b9f5ec05",
        ),
        (
            0x42,
            "7d710330a772125b75ce0175d359fb345afef6fa87a47596ccd75116ffb61056",
            "393af45f850ebe5b319e3001e3b65ada92bebe28ebfc5980cce5a3c5a77e6946",
        ),
    ];

    #[test]
    fn public_keys_match_independent_known_answers() {
        for (fill, digest, x25519) in KATS {
            let pk = xwing_pk_from_seed(&[fill; 32]).unwrap();
            assert_eq!(hex::encode(Sha256::digest(pk.as_bytes())), digest);
            assert_eq!(hex::encode(&pk.as_bytes()[1184..]), x25519);
        }
    }

    #[test]
    fn seal_open_roundtrip_is_deterministic_in_ikm() {
        let sk = TransportSecretKey::from_seed([7; 32]);
        let pk = sk.public_key().unwrap();
        let a = seal_with_ikm(&pk, b"info", b"aad", b"plaintext", &[9; 64]).unwrap();
        let b = seal_with_ikm(&pk, b"info", b"aad", b"plaintext", &[9; 64]).unwrap();
        let c = seal_with_ikm(&pk, b"info", b"aad", b"plaintext", &[8; 64]).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.plaintext_len(), 9);
        let encoded = a.encode();
        assert_eq!(encoded.len(), 1 + 1120 + 4 + 9 + 16);
        assert_eq!(encoded[0], 2);
        let decoded = SealedDealing::decode(&encoded).unwrap();
        assert_eq!(decoded, a);
        assert_eq!(&*sk.open(b"info", b"aad", &decoded).unwrap(), b"plaintext");
    }

    #[test]
    fn info_aad_key_and_ciphertext_mutations_are_rejected() {
        let mut rng = ChaCha20Rng::from_seed([1; 32]);
        let sk = CeremonyHpkeSecretKey::generate(&mut rng);
        let pk = sk.public_key().unwrap();
        let dealing = seal(&pk, b"info", b"aad", b"secret bytes", &mut rng).unwrap();
        assert!(sk.open(b"info", b"aad", &dealing).is_ok());
        assert_eq!(
            sk.open(b"infO", b"aad", &dealing),
            Err(Error::InvalidSealedDealing)
        );
        assert_eq!(
            sk.open(b"info", b"aaD", &dealing),
            Err(Error::InvalidSealedDealing)
        );
        let other = EpochXWingSecretKey::from_seed([2; 32]);
        assert_eq!(
            other.open(b"info", b"aad", &dealing),
            Err(Error::InvalidSealedDealing)
        );
        let mut flipped = dealing.clone();
        flipped.ciphertext_mut()[0] ^= 1;
        assert_eq!(
            sk.open(b"info", b"aad", &flipped),
            Err(Error::InvalidSealedDealing)
        );
        let mut enc_flipped = dealing.clone();
        enc_flipped.enc_mut()[5] ^= 1;
        assert!(sk.open(b"info", b"aad", &enc_flipped).is_err());
    }

    #[test]
    fn non_contributory_x25519_encapsulations_are_rejected() {
        let sk = TransportSecretKey::from_seed([3; 32]);
        let pk = sk.public_key().unwrap();
        let dealing = seal_with_ikm(&pk, b"i", b"a", b"m", &[4; 64]).unwrap();
        for point in LOW_ORDER_X25519 {
            let mut altered = dealing.clone();
            altered.enc_mut()[1088..].copy_from_slice(&point);
            assert_eq!(
                sk.open(b"i", b"a", &altered),
                Err(Error::InvalidSealedDealing)
            );
        }
    }

    #[test]
    fn small_order_and_unreduced_public_keys_are_rejected() {
        let pk = xwing_pk_from_seed(&[5; 32]).unwrap();
        for point in LOW_ORDER_X25519 {
            let mut bytes = *pk.as_bytes();
            bytes[1184..].copy_from_slice(&point);
            assert_eq!(
                XWingPublicKey::from_bytes(&bytes),
                Err(Error::InvalidKemKey)
            );
            bytes[1215] |= 0x80;
            assert_eq!(
                XWingPublicKey::from_bytes(&bytes),
                Err(Error::InvalidKemKey)
            );
        }
        let mut unreduced = *pk.as_bytes();
        // First 12-bit ML-KEM coefficient set to 0xfff >= 3329.
        unreduced[0] = 0xff;
        unreduced[1] |= 0x0f;
        assert_eq!(
            XWingPublicKey::from_bytes(&unreduced),
            Err(Error::InvalidKemKey)
        );
        assert_eq!(
            XWingPublicKey::from_bytes(&pk.as_bytes()[..1215]),
            Err(Error::InvalidKemKey)
        );
    }

    #[test]
    fn fixed_ikm_generator_consumes_exactly_its_buffer() {
        let ikm = [6u8; 64];
        let mut rng = FixedIkmRng {
            buf: &ikm,
            pos: 0,
            overrun: false,
        };
        let mut first = [0u8; 60];
        rng.try_fill_bytes(&mut first).unwrap();
        assert_eq!(rng.try_next_u32().unwrap(), u32::from_le_bytes([6; 4]));
        assert_eq!(rng.pos, 64);
        assert!(!rng.overrun);
        assert_eq!(rng.try_next_u32().unwrap(), 0);
        assert!(rng.overrun);
    }

    #[test]
    fn decoding_rejects_bad_versions_truncation_and_trailing_bytes() {
        let pk = xwing_pk_from_seed(&[1; 32]).unwrap();
        let encoded = seal_with_ikm(&pk, b"", b"", b"", &[0; 64])
            .unwrap()
            .encode();
        let mut bad = encoded.clone();
        bad[0] = 1;
        assert_eq!(
            SealedDealing::decode(&bad),
            Err(Error::InvalidSealedDealing)
        );
        assert!(SealedDealing::decode(&encoded[..encoded.len() - 1]).is_err());
        let mut long = encoded.clone();
        long.push(0);
        assert!(SealedDealing::decode(&long).is_err());
        let mut short_ct = encoded[..1121].to_vec();
        short_ct.extend_from_slice(&[0, 0, 0, 1, 0]);
        assert_eq!(
            SealedDealing::decode(&short_ct),
            Err(Error::InvalidSealedDealing)
        );
    }

    #[test]
    fn secret_keys_redact_debug_and_zeroize() {
        let mut sk = TransportSecretKey::from_seed([9; 32]);
        assert_eq!(format!("{sk:?}"), "TransportSecretKey(..)");
        sk.zeroize();
        assert_eq!(sk.seed(), &[0; 32]);
        let dealing = seal_with_ikm(
            &xwing_pk_from_seed(&[1; 32]).unwrap(),
            b"",
            b"",
            b"x",
            &[0; 64],
        )
        .unwrap();
        assert!(!format!("{dealing:?}").contains("enc"));
    }
}
