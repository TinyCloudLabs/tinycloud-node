//! Binding admission.
//!
//! A binding names a function by CID, the schema its answers must match, the
//! host that runs it and optional narrower resource limits. Before the node
//! stores or runs a binding it checks the artifact against the CID and the
//! tier ceilings, and it checks provenance:
//!
//! - A binding whose function and output schema match a pinned template from
//!   the node's [`TemplateRegistry`] is admitted directly.
//! - Any other binding is *custom code*: the space owner must confirm the
//!   exact function CID and output schema hash with a
//!   [`CustomCodeConfirmation`]. Without a matching confirmation admission
//!   fails with [`BindingError::CustomCodeNeedsConfirmation`], which carries
//!   the values a client shows the owner on the confirmation screen.
//!
//! [`AdmittedBinding`] can only be built by [`BindingSpec::admit`], so every
//! execution path starts from a binding that passed these checks.

use serde::{Deserialize, Serialize};

use crate::cid::FunctionCid;
use crate::credential::{CredentialBinding, CredentialBindingPolicy};
use crate::limits::{ComputeLimits, LimitsError, ResourceRequest};
use crate::routing::ComputeRouting;
use crate::schema::{canonicalize, ClampError, Schema};

/// Where a binding's function comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Provenance {
    /// A template from the node's registry.
    #[serde(rename_all = "camelCase")]
    Template { template_id: String },
    /// Owner-supplied code.
    Custom,
}

impl Provenance {
    /// Why a function with this stated provenance is custom code, or `None`
    /// when it is the pinned template it names, with the same output schema.
    pub fn custom_code_reason(
        &self,
        function_cid: &FunctionCid,
        output_schema_hash_hex: &str,
        templates: &dyn TemplateRegistry,
    ) -> Option<ConfirmationReason> {
        let Provenance::Template { template_id } = self else {
            return Some(ConfirmationReason::CustomCode);
        };
        match templates.template(template_id) {
            None => Some(ConfirmationReason::UnknownTemplate),
            Some(pin) if pin.function_cid != *function_cid => {
                Some(ConfirmationReason::TemplateFunctionChanged)
            }
            Some(pin) if pin.output_schema_hash_hex != output_schema_hash_hex => {
                Some(ConfirmationReason::TemplateSchemaChanged)
            }
            Some(_) => None,
        }
    }
}

/// A binding manifest as stored under the space's compute binding root.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BindingSpec {
    /// The space the binding belongs to.
    pub space: String,
    /// `^[a-z0-9][a-z0-9._-]{0,63}$`
    pub binding_id: String,
    /// The function artifact.
    pub function_cid: FunctionCid,
    /// Every answer must match this schema.
    pub output_schema: Schema,
    /// Inputs must match this schema when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Schema>,
    pub provenance: Provenance,
    pub routing: ComputeRouting,
    /// Narrower limits than the tier ceilings.
    #[serde(default)]
    pub resource_limits: ResourceRequest,
    /// Whether the function reads a caller's credential presentation.
    #[serde(default)]
    pub reads_presentation: bool,
    /// Mandatory scope policy when `reads_presentation` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_policy: Option<CredentialBindingPolicy>,
}

/// A template pinned by the node operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplatePin {
    pub function_cid: FunctionCid,
    pub output_schema_hash_hex: String,
}

/// The node's pinned templates.
pub trait TemplateRegistry: Send + Sync {
    /// The pin for `template_id`, if the node carries that template.
    fn template(&self, template_id: &str) -> Option<TemplatePin>;
}

/// A registry with no templates: every binding is custom code.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoTemplates;

impl TemplateRegistry for NoTemplates {
    fn template(&self, _template_id: &str) -> Option<TemplatePin> {
        None
    }
}

impl TemplateRegistry for std::collections::HashMap<String, TemplatePin> {
    fn template(&self, template_id: &str) -> Option<TemplatePin> {
        self.get(template_id).cloned()
    }
}

/// The owner's confirmation that a specific custom function may run with a
/// specific output schema. It is part of the owner-signed binding write; a
/// confirmation for a different CID or schema hash does not carry over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CustomCodeConfirmation {
    pub function_cid: FunctionCid,
    pub output_schema_hash_hex: String,
    /// The DID that confirmed; must be the space owner.
    pub confirmed_by: String,
}

/// Why a binding needs an owner confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfirmationReason {
    /// The binding declares custom code.
    CustomCode,
    /// The named template is not in this node's registry.
    UnknownTemplate,
    /// The function CID differs from the template's.
    TemplateFunctionChanged,
    /// The output schema differs from the template's.
    TemplateSchemaChanged,
    /// A confirmation was supplied for a different function, schema or DID.
    ConfirmationDoesNotMatch,
}

/// Why a binding was not admitted.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum BindingError {
    #[error("binding id must match ^[a-z0-9][a-z0-9._-]{{0,63}}$")]
    InvalidBindingId,
    #[error("function artifact is {len} bytes, above the {max}-byte limit")]
    ArtifactTooLarge { len: usize, max: u64 },
    #[error("function artifact hashes to {actual}, binding names {expected}")]
    ArtifactMismatch {
        expected: FunctionCid,
        actual: FunctionCid,
    },
    #[error(transparent)]
    Limits(#[from] LimitsError),
    #[error("output schema admits answers up to {bound} bytes, above the {max}-byte output limit")]
    OutputBoundAboveLimit { bound: u64, max: u64 },
    #[error("custom code needs the space owner's confirmation ({reason:?})")]
    CustomCodeNeedsConfirmation {
        function_cid: FunctionCid,
        output_schema_hash_hex: String,
        reason: ConfirmationReason,
    },
    #[error("this node does not accept bindings that read credential presentations")]
    PresentationUnavailable,
    #[error("invalid credential binding policy: {0}")]
    InvalidCredentialPolicy(String),
}

/// What [`BindingSpec::admit`] checks against.
pub struct AdmissionContext<'a> {
    /// The space owner's DID.
    pub owner_did: &'a str,
    /// The tier ceilings for the space.
    pub limits: &'a ComputeLimits,
    pub templates: &'a dyn TemplateRegistry,
    pub credentials: &'a dyn CredentialBinding,
    /// Extra witness origins/audiences configured on this node.
    pub witness_audiences: &'a [String],
    /// The confirmation carried by the binding write, if any.
    pub confirmation: Option<&'a CustomCodeConfirmation>,
}

/// Checks `id` against the binding id grammar.
pub fn validate_binding_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    match bytes.split_first() {
        Some((first, rest)) => {
            (first.is_ascii_lowercase() || first.is_ascii_digit())
                && rest.len() <= 63
                && rest.iter().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                })
        }
        None => false,
    }
}

/// Whether two principal DIDs name the same principal (`actual`, `expected`).
pub type PrincipalMatcher = fn(&str, &str) -> bool;

fn exact_principal_match(actual: &str, expected: &str) -> bool {
    actual == expected
}

impl BindingSpec {
    /// Admits the binding with the function `artifact` (the WebAssembly
    /// bytes the CID names). A confirmation's `confirmed_by` must equal the
    /// owner DID byte for byte; see [`Self::admit_with_principal_matcher`].
    pub fn admit(
        self,
        artifact: &[u8],
        ctx: &AdmissionContext<'_>,
    ) -> Result<AdmittedBinding, BindingError> {
        self.admit_with_principal_matcher(artifact, ctx, exact_principal_match)
    }

    /// As [`Self::admit`], comparing a confirmation's `confirmed_by` with the
    /// owner DID by `principal_matches(confirmed_by, owner_did)`.
    pub fn admit_with_principal_matcher(
        self,
        artifact: &[u8],
        ctx: &AdmissionContext<'_>,
        principal_matches: PrincipalMatcher,
    ) -> Result<AdmittedBinding, BindingError> {
        if !validate_binding_id(&self.binding_id) {
            return Err(BindingError::InvalidBindingId);
        }
        if artifact.len() as u64 > ctx.limits.max_artifact_bytes {
            return Err(BindingError::ArtifactTooLarge {
                len: artifact.len(),
                max: ctx.limits.max_artifact_bytes,
            });
        }
        let actual = FunctionCid::of(artifact);
        if actual != self.function_cid {
            return Err(BindingError::ArtifactMismatch {
                expected: self.function_cid,
                actual,
            });
        }
        let limits = ctx.limits.admit(&self.resource_limits)?;
        let bound = self.output_schema.max_canonical_bytes();
        if bound > limits.max_output_bytes {
            return Err(BindingError::OutputBoundAboveLimit {
                bound,
                max: limits.max_output_bytes,
            });
        }
        if self.reads_presentation && !ctx.credentials.is_configured() {
            return Err(BindingError::PresentationUnavailable);
        }
        if self.reads_presentation {
            let policy = self.credential_policy.as_ref().ok_or_else(|| {
                BindingError::InvalidCredentialPolicy(
                    "credentialPolicy is required when readsPresentation is true".into(),
                )
            })?;
            policy
                .validate(ctx.witness_audiences)
                .map_err(|e| BindingError::InvalidCredentialPolicy(e.to_string()))?;
        }
        let schema_hash = self.output_schema.hash_hex();
        if let Some(reason) = self.confirmation_reason(&schema_hash, ctx, principal_matches) {
            return Err(BindingError::CustomCodeNeedsConfirmation {
                function_cid: self.function_cid,
                output_schema_hash_hex: schema_hash,
                reason,
            });
        }
        Ok(AdmittedBinding {
            spec: self,
            limits,
            output_schema_hash_hex: schema_hash,
        })
    }

    /// `None` when the binding may run without a confirmation or carries a
    /// matching one.
    fn confirmation_reason(
        &self,
        schema_hash: &str,
        ctx: &AdmissionContext<'_>,
        principal_matches: PrincipalMatcher,
    ) -> Option<ConfirmationReason> {
        let reason =
            self.provenance
                .custom_code_reason(&self.function_cid, schema_hash, ctx.templates)?;
        match ctx.confirmation {
            None => Some(reason),
            Some(c)
                if c.function_cid == self.function_cid
                    && c.output_schema_hash_hex == schema_hash
                    && principal_matches(&c.confirmed_by, ctx.owner_did) =>
            {
                None
            }
            Some(_) => Some(ConfirmationReason::ConfirmationDoesNotMatch),
        }
    }
}

/// A binding that passed admission, with its effective limits.
#[derive(Clone, Debug, PartialEq)]
pub struct AdmittedBinding {
    spec: BindingSpec,
    limits: ComputeLimits,
    output_schema_hash_hex: String,
}

impl AdmittedBinding {
    pub fn space(&self) -> &str {
        &self.spec.space
    }

    pub fn binding_id(&self) -> &str {
        &self.spec.binding_id
    }

    pub fn function_cid(&self) -> &FunctionCid {
        &self.spec.function_cid
    }

    pub fn routing(&self) -> &ComputeRouting {
        &self.spec.routing
    }

    pub fn provenance(&self) -> &Provenance {
        &self.spec.provenance
    }

    /// The tier ceilings narrowed by the binding's own limits.
    pub fn limits(&self) -> &ComputeLimits {
        &self.limits
    }

    pub fn output_schema(&self) -> &Schema {
        &self.spec.output_schema
    }

    pub fn output_schema_hash_hex(&self) -> &str {
        &self.output_schema_hash_hex
    }

    /// The canonical input the function receives on stdin.
    pub fn prepare_input(&self, raw: &[u8]) -> Result<Vec<u8>, ClampError> {
        match &self.spec.input_schema {
            Some(schema) => schema.clamp(raw, self.limits.max_input_bytes),
            None => canonicalize(raw, self.limits.max_input_bytes),
        }
    }

    /// The canonical answer returned to the caller, or an error when the
    /// function's stdout does not match the output schema.
    pub fn clamp_output(&self, stdout: &[u8]) -> Result<Vec<u8>, ClampError> {
        self.spec
            .output_schema
            .clamp(stdout, self.limits.max_output_bytes)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::credential::NoCredentialBinding;
    use crate::limits::DailyCallLimit;
    use crate::routing::NodeDid;
    use serde_json::json;
    use std::collections::HashMap;

    const OWNER: &str = "did:key:z6MkOwner";

    fn artifact() -> Vec<u8> {
        wat::parse_str("(module (memory (export \"memory\") 1) (func (export \"_start\")))")
            .unwrap()
    }

    fn boolean_schema() -> Schema {
        Schema::compile(&json!({
            "type":"object","required":["present"],
            "properties":{"present":{"type":"boolean"}},
            "additionalProperties":false
        }))
        .unwrap()
    }

    fn spec(provenance: Provenance, primary: &NodeDid, daily: u64) -> BindingSpec {
        BindingSpec {
            space: "space-1".into(),
            binding_id: "geofence.sf-bay".into(),
            function_cid: FunctionCid::of(&artifact()),
            output_schema: boolean_schema(),
            input_schema: None,
            provenance,
            routing: ComputeRouting::PinnedPrimary {
                primary: primary.clone(),
            },
            resource_limits: ResourceRequest {
                max_daily_calls: Some(daily),
                ..ResourceRequest::default()
            },
            reads_presentation: false,
            credential_policy: None,
        }
    }

    fn ctx<'a>(
        templates: &'a dyn TemplateRegistry,
        confirmation: Option<&'a CustomCodeConfirmation>,
    ) -> AdmissionContext<'a> {
        AdmissionContext {
            owner_did: OWNER,
            limits: &ComputeLimits::FREE,
            templates,
            credentials: &NoCredentialBinding,
            witness_audiences: &[],
            confirmation,
        }
    }

    pub(crate) fn admitted_free_binding(primary: &NodeDid, daily: u64) -> AdmittedBinding {
        let s = spec(Provenance::Custom, primary, daily);
        let confirmation = CustomCodeConfirmation {
            function_cid: s.function_cid,
            output_schema_hash_hex: s.output_schema.hash_hex(),
            confirmed_by: OWNER.into(),
        };
        s.admit(&artifact(), &ctx(&NoTemplates, Some(&confirmation)))
            .unwrap()
    }

    fn primary() -> NodeDid {
        "did:web:node-a.example".parse().unwrap()
    }

    #[test]
    fn custom_code_needs_a_matching_owner_confirmation() {
        let s = spec(Provenance::Custom, &primary(), 10);
        let hash = s.output_schema.hash_hex();
        let cid = s.function_cid;
        match s.clone().admit(&artifact(), &ctx(&NoTemplates, None)) {
            Err(BindingError::CustomCodeNeedsConfirmation {
                function_cid,
                output_schema_hash_hex,
                reason: ConfirmationReason::CustomCode,
            }) => {
                assert_eq!(function_cid, cid);
                assert_eq!(output_schema_hash_hex, hash);
            }
            other => panic!("{other:?}"),
        }
        for wrong in [
            CustomCodeConfirmation {
                function_cid: FunctionCid::of(b"other"),
                output_schema_hash_hex: hash.clone(),
                confirmed_by: OWNER.into(),
            },
            CustomCodeConfirmation {
                function_cid: cid,
                output_schema_hash_hex: "00".repeat(32),
                confirmed_by: OWNER.into(),
            },
            CustomCodeConfirmation {
                function_cid: cid,
                output_schema_hash_hex: hash.clone(),
                confirmed_by: "did:key:z6MkSomeoneElse".into(),
            },
        ] {
            assert!(matches!(
                s.clone()
                    .admit(&artifact(), &ctx(&NoTemplates, Some(&wrong))),
                Err(BindingError::CustomCodeNeedsConfirmation {
                    reason: ConfirmationReason::ConfirmationDoesNotMatch,
                    ..
                })
            ));
        }
        let ok = CustomCodeConfirmation {
            function_cid: cid,
            output_schema_hash_hex: hash,
            confirmed_by: OWNER.into(),
        };
        let admitted = s.admit(&artifact(), &ctx(&NoTemplates, Some(&ok))).unwrap();
        assert_eq!(admitted.limits().daily_calls, DailyCallLimit::Limited(10));
        assert_eq!(admitted.limits().max_duration_ms, 100);
    }

    #[test]
    fn confirmation_owner_is_compared_with_the_principal_matcher() {
        fn ignore_ascii_case(actual: &str, expected: &str) -> bool {
            actual.eq_ignore_ascii_case(expected)
        }
        let s = spec(Provenance::Custom, &primary(), 10);
        let other_spelling = CustomCodeConfirmation {
            function_cid: s.function_cid,
            output_schema_hash_hex: s.output_schema.hash_hex(),
            confirmed_by: OWNER.to_ascii_uppercase(),
        };
        assert!(matches!(
            s.clone()
                .admit(&artifact(), &ctx(&NoTemplates, Some(&other_spelling))),
            Err(BindingError::CustomCodeNeedsConfirmation {
                reason: ConfirmationReason::ConfirmationDoesNotMatch,
                ..
            })
        ));
        assert!(s
            .clone()
            .admit_with_principal_matcher(
                &artifact(),
                &ctx(&NoTemplates, Some(&other_spelling)),
                ignore_ascii_case,
            )
            .is_ok());
        let someone_else = CustomCodeConfirmation {
            confirmed_by: "did:key:z6MkSomeoneElse".into(),
            ..other_spelling
        };
        assert!(matches!(
            s.admit_with_principal_matcher(
                &artifact(),
                &ctx(&NoTemplates, Some(&someone_else)),
                ignore_ascii_case,
            ),
            Err(BindingError::CustomCodeNeedsConfirmation {
                reason: ConfirmationReason::ConfirmationDoesNotMatch,
                ..
            })
        ));
    }

    #[test]
    fn pinned_templates_run_without_confirmation_until_they_change() {
        let p = primary();
        let template = Provenance::Template {
            template_id: "geofence-v1".into(),
        };
        let s = spec(template.clone(), &p, 10);
        let mut registry = HashMap::new();
        registry.insert(
            "geofence-v1".to_owned(),
            TemplatePin {
                function_cid: s.function_cid,
                output_schema_hash_hex: s.output_schema.hash_hex(),
            },
        );
        s.clone().admit(&artifact(), &ctx(&registry, None)).unwrap();

        let reason = |s: BindingSpec, art: &[u8], reg: &dyn TemplateRegistry| match s
            .admit(art, &ctx(reg, None))
        {
            Err(BindingError::CustomCodeNeedsConfirmation { reason, .. }) => reason,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            reason(s.clone(), &artifact(), &NoTemplates),
            ConfirmationReason::UnknownTemplate
        );
        let mut widened = s.clone();
        widened.output_schema = Schema::compile(&json!({
            "type":"object","required":["present"],
            "properties":{"present":{"type":"boolean"},"lat":{"type":"number"}},
            "additionalProperties":false
        }))
        .unwrap();
        assert_eq!(
            reason(widened, &artifact(), &registry),
            ConfirmationReason::TemplateSchemaChanged
        );
        let other_art =
            wat::parse_str("(module (memory (export \"memory\") 2) (func (export \"_start\")))")
                .unwrap();
        let mut swapped = s;
        swapped.function_cid = FunctionCid::of(&other_art);
        assert_eq!(
            reason(swapped, &other_art, &registry),
            ConfirmationReason::TemplateFunctionChanged
        );
    }

    #[test]
    fn artifact_and_limit_checks() {
        let p = primary();
        let s = spec(Provenance::Custom, &p, 10);
        assert!(matches!(
            s.clone()
                .admit(b"\0asm\x01\0\0\0", &ctx(&NoTemplates, None)),
            Err(BindingError::ArtifactMismatch { .. })
        ));
        let mut big = s.clone();
        let huge = vec![0u8; (ComputeLimits::FREE.max_artifact_bytes + 1) as usize];
        big.function_cid = FunctionCid::of(&huge);
        assert!(matches!(
            big.admit(&huge, &ctx(&NoTemplates, None)),
            Err(BindingError::ArtifactTooLarge { .. })
        ));
        let mut over = s.clone();
        over.resource_limits.max_daily_calls = Some(5_000);
        assert!(matches!(
            over.admit(&artifact(), &ctx(&NoTemplates, None)),
            Err(BindingError::Limits(LimitsError::AboveCeiling { .. }))
        ));
        let mut wide = s.clone();
        wide.output_schema =
            Schema::compile(&json!({"type":"string","maxLength":100_000})).unwrap();
        assert!(matches!(
            wide.admit(&artifact(), &ctx(&NoTemplates, None)),
            Err(BindingError::OutputBoundAboveLimit { .. })
        ));
        let mut cred = s.clone();
        cred.reads_presentation = true;
        assert_eq!(
            cred.admit(&artifact(), &ctx(&NoTemplates, None)),
            Err(BindingError::PresentationUnavailable)
        );
        for bad in ["", "Geo", "-geo", "geo/x", &"a".repeat(65)] {
            let mut b = s.clone();
            b.binding_id = bad.to_owned();
            assert_eq!(
                b.admit(&artifact(), &ctx(&NoTemplates, None)),
                Err(BindingError::InvalidBindingId),
                "{bad}"
            );
        }
        assert!(validate_binding_id(&"a".repeat(64)));
        assert!(validate_binding_id("0.geo_fence-v2"));
    }

    #[test]
    fn manifest_round_trip_and_io_clamping() {
        let p = primary();
        let s = spec(Provenance::Custom, &p, 10);
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["routing"]["mode"], "pinned-primary");
        assert_eq!(v["provenance"]["kind"], "custom");
        let back: BindingSpec = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(back, s);
        let mut extra = v;
        extra["unexpected"] = json!(1);
        assert!(serde_json::from_value::<BindingSpec>(extra).is_err());

        let b = admitted_free_binding(&p, 10);
        assert_eq!(
            b.prepare_input(b"{ \"b\":1, \"a\":2 }").unwrap(),
            br#"{"a":2,"b":1}"#
        );
        assert!(b.prepare_input(b"nope").is_err());
        assert_eq!(
            b.clamp_output(b"{\"present\": false}").unwrap(),
            br#"{"present":false}"#
        );
        assert!(b.clamp_output(br#"{"present":false,"lat":1}"#).is_err());
    }

    #[test]
    fn presentation_binding_requires_valid_credential_policy() {
        use crate::credential::{
            CredentialBindingPolicy, D2CredentialBinding, InMemorySealedSigner,
            StaticIssuerVerifier,
        };
        let p = primary();
        let mut s = spec(Provenance::Custom, &p, 10);
        s.reads_presentation = true;

        let confirmation = CustomCodeConfirmation {
            function_cid: s.function_cid,
            output_schema_hash_hex: s.output_schema.hash_hex(),
            confirmed_by: OWNER.into(),
        };
        let policy = CredentialBindingPolicy {
            allowed_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
            allowed_audiences: ["https://app.example".to_string()].into_iter().collect(),
            credential_profile: "tinycloud.email-key-held/v1".to_string(),
            credential_type: "opencredentials.email/v1".to_string(),
            max_ttl_seconds: 60,
            max_invocations: 5,
        };
        let signer = InMemorySealedSigner::new([0x33; 32], vec![]).unwrap();
        let d2 =
            D2CredentialBinding::new(policy.clone(), StaticIssuerVerifier::new(), signer, vec![])
                .unwrap();
        let configured_ctx = AdmissionContext {
            owner_did: OWNER,
            limits: &ComputeLimits::FREE,
            templates: &NoTemplates,
            credentials: &d2,
            witness_audiences: &[],
            confirmation: Some(&confirmation),
        };

        assert!(matches!(
            s.clone().admit(&artifact(), &configured_ctx),
            Err(BindingError::InvalidCredentialPolicy(_))
        ));

        let mut bad_policy = policy.clone();
        bad_policy
            .allowed_audiences
            .insert("https://witness.credentials.org".into());
        let mut s_bad = s.clone();
        s_bad.credential_policy = Some(bad_policy);
        assert!(matches!(
            s_bad.admit(&artifact(), &configured_ctx),
            Err(BindingError::InvalidCredentialPolicy(_))
        ));

        let extra = vec!["https://custom-witness.example".to_string()];
        let custom_witness_ctx = AdmissionContext {
            owner_did: OWNER,
            limits: &ComputeLimits::FREE,
            templates: &NoTemplates,
            credentials: &d2,
            witness_audiences: &extra,
            confirmation: Some(&confirmation),
        };
        let mut custom_bad_policy = policy.clone();
        custom_bad_policy
            .allowed_audiences
            .insert("https://custom-witness.example".into());
        let mut s_custom_bad = s.clone();
        s_custom_bad.credential_policy = Some(custom_bad_policy);
        assert!(matches!(
            s_custom_bad.admit(&artifact(), &custom_witness_ctx),
            Err(BindingError::InvalidCredentialPolicy(_))
        ));

        s.credential_policy = Some(policy);
        assert!(s.admit(&artifact(), &configured_ctx).is_ok());
    }
}
