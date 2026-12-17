//! Credential presentation key binding.
//!
//! Some bindings answer questions about a verifiable credential the caller
//! presents. The runtime calls through a [`CredentialBinding`], which turns a
//! presentation and the caller DID into a [`HolderBinding`] the function may
//! read. The node uses [`NoCredentialBinding`], which refuses every request,
//! so bindings that need a credential are refused at admission.

use serde::{Deserialize, Serialize};

/// What the runtime asks a credential binding to check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HolderBindingRequest {
    /// The DID that signed the invocation.
    pub invoker_did: String,
    /// The space the binding belongs to.
    pub space: String,
    /// The binding being invoked.
    pub binding_id: String,
    /// The presented credential, as received.
    pub presentation: Vec<u8>,
}

/// A presentation accepted for this call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HolderBinding {
    /// The canonical claims the function may read.
    pub claims_json: Vec<u8>,
}

/// Why a presentation was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialBindingError {
    #[error("this node has no credential binding configured")]
    NotConfigured,
    #[error("presentation refused: {0}")]
    Refused(String),
}

/// Ties a presented credential to the invoking key.
pub trait CredentialBinding: Send + Sync {
    /// Whether this node can serve bindings that read a presentation.
    /// Binding admission refuses such bindings when this is `false`.
    fn is_configured(&self) -> bool {
        true
    }

    /// Checks `request` and returns the claims the function may read.
    fn holder_binding(
        &self,
        request: &HolderBindingRequest,
    ) -> Result<HolderBinding, CredentialBindingError>;
}

/// The default: no credential binding, every request refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoCredentialBinding;

impl CredentialBinding for NoCredentialBinding {
    fn is_configured(&self) -> bool {
        false
    }

    fn holder_binding(
        &self,
        _request: &HolderBindingRequest,
    ) -> Result<HolderBinding, CredentialBindingError> {
        Err(CredentialBindingError::NotConfigured)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_refuses() {
        let req = HolderBindingRequest {
            invoker_did: "did:key:z6Mk".into(),
            space: "s".into(),
            binding_id: "b".into(),
            presentation: b"{}".to_vec(),
        };
        assert!(!NoCredentialBinding.is_configured());
        assert_eq!(
            NoCredentialBinding.holder_binding(&req),
            Err(CredentialBindingError::NotConfigured)
        );
    }
}
