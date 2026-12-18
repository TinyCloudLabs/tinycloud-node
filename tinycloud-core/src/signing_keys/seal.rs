//! Versioned row-bound AEAD sealing over `(owner, path, version, purpose)`.

use zeroize::Zeroizing;

use crate::encryption::{ColumnEncryption, RowBinding, FORMAT_V2};

pub const SIGNING_PURPOSE_SD_JWT_KB_V1: &str = "sd-jwt-kb/v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SealError {
    #[error("unsupported signing purpose")]
    UnsupportedPurpose,
    #[error("unsupported key version")]
    InvalidVersion,
    #[error("unsupported storage seal format")]
    UnsupportedSealFormat,
    #[error("key seed could not be unsealed")]
    UnsealFailed,
    #[error("derived public key does not match stored key identity")]
    PublicKeyMismatch,
}

pub fn validate_purpose(purpose: &str) -> Result<(), SealError> {
    if purpose == SIGNING_PURPOSE_SD_JWT_KB_V1 {
        Ok(())
    } else {
        Err(SealError::UnsupportedPurpose)
    }
}

pub fn seal_seed(
    keyring: &ColumnEncryption,
    owner_did: &str,
    key_path: &str,
    key_version: i64,
    purpose: &str,
    seed: &[u8; 32],
) -> Result<Vec<u8>, SealError> {
    validate_purpose(purpose)?;
    let version_u64 = u64::try_from(key_version).map_err(|_| SealError::InvalidVersion)?;
    if version_u64 == 0 {
        return Err(SealError::InvalidVersion);
    }
    let version_be = version_u64.to_be_bytes();
    let pk = [
        owner_did.as_bytes(),
        key_path.as_bytes(),
        version_be.as_slice(),
        purpose.as_bytes(),
    ];
    let binding = RowBinding::new("signing_key", "sealed_seed", &pk);
    Ok(keyring.encrypt(seed, binding))
}

pub fn unseal_seed(
    keyring: &ColumnEncryption,
    owner_did: &str,
    key_path: &str,
    key_version: i64,
    purpose: &str,
    sealed: &[u8],
    seal_format: i16,
) -> Result<Zeroizing<[u8; 32]>, SealError> {
    validate_purpose(purpose)?;
    if seal_format != FORMAT_V2 {
        return Err(SealError::UnsupportedSealFormat);
    }
    let version_u64 = u64::try_from(key_version).map_err(|_| SealError::InvalidVersion)?;
    if version_u64 == 0 {
        return Err(SealError::InvalidVersion);
    }
    let version_be = version_u64.to_be_bytes();
    let pk = [
        owner_did.as_bytes(),
        key_path.as_bytes(),
        version_be.as_slice(),
        purpose.as_bytes(),
    ];
    let binding = RowBinding::new("signing_key", "sealed_seed", &pk);
    let plain = Zeroizing::new(
        keyring
            .decrypt_recorded(sealed, binding, FORMAT_V2)
            .map_err(|_| SealError::UnsealFailed)?,
    );
    let arr: [u8; 32] = plain
        .as_slice()
        .try_into()
        .map_err(|_| SealError::UnsealFailed)?;
    Ok(Zeroizing::new(arr))
}

/// Constructs the Ed25519 signing key from an unsealed seed and checks that
/// its derived public key and `did:key` match the stored metadata before use.
pub fn derive_verified_ed25519_key(
    seed: &[u8; 32],
    expected_public_key: &[u8],
    expected_did_key: &str,
) -> Result<ed25519_dalek::SigningKey, SealError> {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(seed);
    let verifying = signing_key.verifying_key();
    let pk_bytes = verifying.to_bytes();
    if pk_bytes.as_slice() != expected_public_key {
        return Err(SealError::PublicKeyMismatch);
    }
    let derived_did_key =
        tinycloud_auth::share_email_evidence::ed25519_did_key_from_public_key(&pk_bytes)
            .map_err(|_| SealError::PublicKeyMismatch)?;
    if derived_did_key != expected_did_key {
        return Err(SealError::PublicKeyMismatch);
    }
    Ok(signing_key)
}
