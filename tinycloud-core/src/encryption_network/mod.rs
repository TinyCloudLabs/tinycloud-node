//! Network-scoped encryption module.
//!
//! Implements the node-side responsibilities of the TinyCloud encryption
//! architecture: network lifecycle, key custody, ceremony state, and decrypt
//! invocation verification. The module deliberately does not expose a node-side
//! encrypt API — clients encrypt to the network public key locally.

pub mod app_id;
pub mod backend;
pub mod canonical;
pub mod delete_auth;
pub mod deletion_ledger;
pub mod key_delete;
pub mod key_id;
pub mod keys;
pub mod network_id;
pub mod protocol;
pub mod service;
pub mod threshold;
pub mod types;

#[cfg(test)]
mod create_network_tests;
#[cfg(test)]
mod delete_auth_tests;
#[cfg(test)]
mod deletion_ledger_summary_tests;
#[cfg(test)]
mod deletion_ledger_tests;
#[cfg(test)]
mod key_delete_tests;
#[cfg(test)]
mod member_nonce_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod threshold_tests;

pub use backend::{KeyBackend, KeyBackendError, LocalOneOfOneBackend};
pub use network_id::{NetworkId, NetworkIdError};
pub use protocol::{
    DecryptFacts, DecryptInvocation, DecryptRequestBody, DecryptResponseBody, InvocationCapability,
    NetworkAdminFacts, NetworkAdminInvocation, DECRYPT_ACTION, DECRYPT_REQUEST_TYPE,
    DECRYPT_RESULT_TYPE, KEY_ADMIN_TYPE, KEY_BLOCK_ACTION, KEY_CREATE_ACTION, KEY_DELETE_ACTION,
    KEY_DESCRIBE_TYPE, KEY_UNBLOCK_ACTION, NETWORK_ADMIN_TYPE, NETWORK_CREATE_ACTION,
    NETWORK_REVOKE_ACTION,
};
pub use service::{
    CreateNetworkRequest, DecryptTarget, EncryptionService, EncryptionServiceError,
    VerifiedDecrypt, WellKnownRecord,
};
pub use threshold::{
    ShareSource, ShareSourceBackend, ShareSourceError, ThresholdBackendError, ThresholdKeyBackend,
};
pub use types::{
    InlineEnvelope, KeyBackendKind, NetworkDescriptor, NetworkState, Threshold,
    ALG_X25519_AES256GCM, ALG_X25519_HKDF_AES256GCM,
};
