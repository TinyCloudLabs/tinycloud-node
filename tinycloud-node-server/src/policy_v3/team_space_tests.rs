//! Team spaces: a space owner's policy that admits every holder of one org's
//! membership credential, with read access to the shared folder and write
//! access to the holder's own `shared/<address>/` subtree.

use super::*;
use crate::issuer_set::CredentialIssuerConfig;
use serde_json::json;
use tinycloud_auth::cacaos::siwe::encode_eip55;
use tinycloud_core::libp2p::identity::ed25519::Keypair;

const ORG_A: &str = "did:web:oabcdefghijklmnopqrstuvwxyz.orgs.credentials.org";
const ORG_B: &str = "did:web:o234567abcdefghijklmnopqrst.orgs.credentials.org";
const SPACE: &str = "tinycloud:pkh:eip155:1:0x1111111111111111111111111111111111111111:team";
const PAID: i64 = 31_536_000;
const FREE: i64 = 2_592_000;

fn digest(label: &str) -> String {
    encode_config(Sha256::digest(label.as_bytes()), URL_SAFE_NO_PAD)
}

fn account(byte: u8) -> (String, String) {
    let address = format!("0x{}", encode_eip55(&[byte; 20]));
    (format!("did:pkh:eip155:1:{address}"), address)
}

fn shared() -> String {
    format!("{SPACE}/kv/shared")
}

fn requirement(claims: Value) -> Value {
    json!({
        "type": "TinyCloudCredentialRequirement",
        "version": 1,
        "profile": {"id": ORG_MEMBERSHIP_PROFILE, "version": 1},
        "credentialType": {"id": ORG_MEMBERSHIP_VCT, "version": 1},
        "claims": claims,
        "maxAgeSeconds": PAID,
        "admittedRows": [
            {"profile": {"id": ORG_MEMBERSHIP_PROFILE, "version": 1}, "descriptorDigest": digest("paid")},
            {"profile": {"id": ORG_MEMBERSHIP_FREE_PROFILE, "version": 1}, "descriptorDigest": digest("free")}
        ]
    })
}

fn projection(requirement: &Value, issuer: &str) -> Value {
    json!({
        "type": POLICY_CREDENTIAL_REQUIREMENT_V1,
        "version": 1,
        "requirementDigest": canonical_digest_base64url(requirement),
        "descriptorDigest": digest("paid"),
        "issuerDid": issuer,
        "profile": {"id": ORG_MEMBERSHIP_PROFILE, "version": 1},
        "credentialType": {"id": ORG_MEMBERSHIP_VCT, "version": 1}
    })
}

fn issuer_config(did: &str, key: &Keypair, profiles: &[&str]) -> CredentialIssuerConfig {
    CredentialIssuerConfig {
        issuer_did: did.into(),
        kid: format!("{did}#org-1"),
        alg: "EdDSA".into(),
        public_key: encode_config(key.public().to_bytes(), URL_SAFE_NO_PAD),
        vcts: vec![ORG_MEMBERSHIP_VCT.into()],
        profiles: profiles.iter().map(|p| (*p).to_owned()).collect(),
        not_before: "2026-01-01T00:00:00Z".into(),
        retired_at: None,
        not_after: None,
    }
}

struct Org {
    did: &'static str,
    key: Keypair,
}

impl Org {
    fn new(did: &'static str) -> Self {
        Self {
            did,
            key: Keypair::generate(),
        }
    }

    fn set(&self) -> IssuerSet {
        IssuerSet::load(&[issuer_config(
            self.did,
            &self.key,
            &[ORG_MEMBERSHIP_PROFILE, ORG_MEMBERSHIP_FREE_PROFILE],
        )])
        .unwrap()
    }
}

/// The parts of an issued org credential a test varies.
struct Issue<'a> {
    profile: &'a str,
    subject: &'a str,
    claims: Value,
    lifetime: i64,
    binding_domain: &'a str,
}

impl<'a> Issue<'a> {
    fn paid(subject: &'a str) -> Self {
        Self {
            profile: ORG_MEMBERSHIP_PROFILE,
            subject,
            claims: json!({"role": "member", "membershipType": "staff"}),
            lifetime: 3600,
            binding_domain: ORG_MEMBERSHIP_BINDING_DOMAIN,
        }
    }
}

fn issue(org: &Org, issued: OffsetDateTime, spec: Issue<'_>) -> Value {
    let kid = format!("{}#org-1", org.did);
    let descriptor = if spec.profile == ORG_MEMBERSHIP_PROFILE {
        digest("paid")
    } else {
        digest("free")
    };
    let expires = issued + Duration::seconds(spec.lifetime);
    let claims = spec.claims.as_object().unwrap();
    let disclosures = claims
        .iter()
        .map(|(name, value)| {
            encode_config(
                canonical_json_value(&json!([format!("salt-{name}"), name, value])),
                URL_SAFE_NO_PAD,
            )
        })
        .collect::<Vec<_>>();
    let payload = json!({
        "iss": org.did,
        "sub": spec.subject,
        "iat": issued.unix_timestamp(),
        "nbf": issued.unix_timestamp(),
        "exp": expires.unix_timestamp(),
        "jti": format!("org-credential-{}", issued.unix_timestamp()),
        "vct": ORG_MEMBERSHIP_VCT,
        "profile": spec.profile,
        "profileVersion": 1,
        "descriptorDigest": descriptor,
        "holderBinding": {"did": spec.subject, "signingDomain": spec.binding_domain},
        "_sd_alg": "sha-256",
        "_sd": disclosures
            .iter()
            .map(|d| encode_config(Sha256::digest(d.as_bytes()), URL_SAFE_NO_PAD))
            .collect::<Vec<_>>()
    });
    let header = json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": kid});
    let signing_input = format!(
        "{}.{}",
        encode_config(canonical_json_value(&header), URL_SAFE_NO_PAD),
        encode_config(canonical_json_value(&payload), URL_SAFE_NO_PAD)
    );
    let mut compact = format!(
        "{signing_input}.{}",
        encode_config(org.key.sign(signing_input.as_bytes()), URL_SAFE_NO_PAD)
    );
    for disclosure in &disclosures {
        compact.push('~');
        compact.push_str(disclosure);
    }
    json!({
        "type": "OpenCredentialsIssuedCredential",
        "version": 1,
        "protocol": "tinycloud.credentials/acquisition/v1",
        "profile": {"id": spec.profile, "version": 1},
        "credentialType": {"id": ORG_MEMBERSHIP_VCT, "version": 1},
        "schema": ORG_MEMBERSHIP_VCT,
        "format": "vc+sd-jwt",
        "issuerDid": org.did,
        "issuerKid": kid,
        "subjectDid": spec.subject,
        "holderDid": spec.subject,
        "claims": spec.claims,
        "claimsDigest": canonical_digest_base64url(&spec.claims),
        "descriptorDigest": descriptor,
        "credentialId": payload["jti"],
        "issuedAt": format_time(issued),
        "notBefore": format_time(issued),
        "expiresAt": format_time(expires),
        "status": {"method": "none", "freshnessSeconds": 86400},
        "credential": compact
    })
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc().replace_nanosecond(0).unwrap()
}

fn verify(
    org_set: &IssuerSet,
    credential: &Value,
    requirement: &Value,
    issuer: &str,
    account: Option<&str>,
) -> Result<VerifiedOpenCredential, String> {
    let projection = projection(requirement, issuer);
    verify_opencredentials_credential_for(
        credential,
        requirement,
        projection.as_object().unwrap(),
        org_set,
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        account,
        now(),
    )
    .map_err(|(_, error)| error)
}

fn team_space_policy(requirement: Option<&Value>, ceiling: Vec<Value>) -> Value {
    let network = "urn:tinycloud:encryption:did:pkh:eip155:1:0x1111111111111111111111111111111111111111:default";
    let mut policy = json!({
        "contentSource": {
            "shareId": "team-1",
            "kvResource": shared(),
            "selector": "prefix",
            "encryptionNetwork": network,
            "encryptionKeyPath": "share/team-1",
            "encryptedSymmetricKeyDigestHex": "aa".repeat(32),
            "keyVersion": 1,
            "mode": "mutable"
        },
        "capabilityCeiling": ceiling,
    });
    if let Some(requirement) = requirement {
        policy["credentialRequirement"] = projection(requirement, ORG_A);
    }
    policy
}

fn team_space_ceiling() -> Vec<Value> {
    vec![
        json!({"kind": "kv", "resource": shared(), "selector": "prefix",
               "actions": ["tinycloud.kv/get", "tinycloud.kv/list", "tinycloud.kv/metadata"]}),
        json!({"kind": "kv", "resource": shared(), "selector": "writer-prefix",
               "actions": ["tinycloud.kv/del", "tinycloud.kv/put"]}),
        json!({"kind": "encryption",
               "resource": "urn:tinycloud:encryption:did:pkh:eip155:1:0x1111111111111111111111111111111111111111:default/share/team-1",
               "action": "tinycloud.encryption/decrypt"}),
    ]
}

#[test]
fn team_space_ceiling_merges_reads_and_writer_prefix_writes_on_one_resource() {
    let requirement = requirement(json!({}));
    let policy = team_space_policy(Some(&requirement), team_space_ceiling());
    let projections = registration_projections(&policy).unwrap();
    let caveat =
        json!([{"kind": "prefix", "type": "xyz.tinycloud.resource/selector", "value": shared()}]);
    assert_eq!(
        projections.attenuation[shared()],
        json!({
            "tinycloud.kv/del": caveat,
            "tinycloud.kv/get": caveat,
            "tinycloud.kv/list": caveat,
            "tinycloud.kv/metadata": caveat,
            "tinycloud.kv/put": caveat,
        })
    );
    // The native projection keeps the writer-prefix entry distinct from a
    // prefix grant of the same actions to every holder.
    let mut everyone = team_space_ceiling();
    everyone[0]["actions"] = json!([
        "tinycloud.kv/del",
        "tinycloud.kv/get",
        "tinycloud.kv/list",
        "tinycloud.kv/metadata",
        "tinycloud.kv/put"
    ]);
    everyone.remove(1);
    let everyone =
        registration_projections(&team_space_policy(Some(&requirement), everyone)).unwrap();
    assert_eq!(everyone.attenuation, projections.attenuation);
    assert_ne!(
        everyone.native_projection_hash_hex,
        projections.native_projection_hash_hex
    );
}

#[test]
fn writer_prefix_needs_an_org_membership_requirement_and_disjoint_actions() {
    // No credential requirement: holders are not accounts.
    let refused = registration_projections(&team_space_policy(None, team_space_ceiling()));
    assert_eq!(refused.err().unwrap().1, "capability-invalid");
    // Overlapping actions on the same resource are a duplicate.
    let requirement = requirement(json!({}));
    let mut overlap = team_space_ceiling();
    overlap[1]["actions"] = json!(["tinycloud.kv/get", "tinycloud.kv/put"]);
    assert_eq!(
        registration_projections(&team_space_policy(Some(&requirement), overlap))
            .err()
            .unwrap()
            .1,
        "capability-duplicate"
    );
    // kv/del is an ordinary kv action in every ceiling.
    assert_eq!(
        canonical_policy_actions(Some(&json!(["tinycloud.kv/del", "tinycloud.kv/get"])), true)
            .unwrap(),
        ["tinycloud.kv/del", "tinycloud.kv/get"]
    );
}

#[test]
fn writes_are_contained_to_the_authenticated_account_folder() {
    let ceiling = team_space_ceiling();
    let (_, alice) = account(0xab);
    let (_, bob) = account(0x5c);
    let write = |resource: String, selector: &str| {
        json!({"kind": "kv", "resource": resource, "selector": selector,
               "actions": ["tinycloud.kv/del", "tinycloud.kv/put"]})
    };
    let check = |capability: Value, scope: WriterScope<'_>| {
        validate_requested_policy_capabilities_for(&[capability], &ceiling, scope).is_ok()
    };
    let own = write(format!("{}/{alice}", shared()), "prefix");
    let deeper = write(format!("{}/{alice}/notes/today.md", shared()), "exact");
    assert!(check(own.clone(), WriterScope::Account(&alice)));
    assert!(check(deeper.clone(), WriterScope::Account(&alice)));
    assert!(check(own.clone(), WriterScope::Unbound));
    // Another member's folder, no account, the shared root itself.
    assert!(!check(own.clone(), WriterScope::Account(&bob)));
    assert!(!check(own, WriterScope::None));
    assert!(!check(
        write(shared(), "prefix"),
        WriterScope::Account(&alice)
    ));
    // The folder is the checksummed address, byte for byte.
    let lower = alice.to_ascii_lowercase();
    assert!(!check(
        write(format!("{}/{lower}", shared()), "prefix"),
        WriterScope::Account(&alice)
    ));
    assert!(!check(
        write(format!("{}/{lower}", shared()), "prefix"),
        WriterScope::Unbound
    ));
    for bad in ["a%2Fb", "a\\b", "a\u{7}b"] {
        assert!(
            !check(
                write(format!("{}/{alice}/{bad}", shared()), "exact"),
                WriterScope::Account(&alice)
            ),
            "{bad:?}"
        );
    }
    for bad in ["..", ".", ""] {
        assert!(!check(
            write(format!("{}/{alice}/{bad}/x", shared()), "exact"),
            WriterScope::Account(&alice)
        ));
    }
    // Reads stay on the plain prefix entry, for every holder.
    let read = json!({"kind": "kv", "resource": format!("{}/{bob}/a", shared()), "selector": "exact",
                      "actions": ["tinycloud.kv/get"]});
    assert!(check(read, WriterScope::Account(&alice)));
    // Writing through the read entry is not contained.
    assert!(!check(
        json!({"kind": "kv", "resource": shared(), "selector": "prefix",
               "actions": ["tinycloud.kv/get", "tinycloud.kv/put"]}),
        WriterScope::Account(&alice)
    ));
}

#[test]
fn session_attenuation_merges_reads_and_writes_on_one_resource() {
    let (_, alice) = account(0xab);
    let own = format!("{}/{alice}", shared());
    let caps = [
        json!({"kind": "kv", "resource": own, "selector": "prefix", "actions": ["tinycloud.kv/get"]}),
        json!({"kind": "kv", "resource": own, "selector": "prefix", "actions": ["tinycloud.kv/put"]}),
    ];
    let att = attenuation_for_policy_capabilities(&caps).unwrap();
    assert_eq!(att[&own].as_object().unwrap().len(), 2);
    let exact = [
        caps[0].clone(),
        json!({"kind": "kv", "resource": own, "selector": "exact", "actions": ["tinycloud.kv/put"]}),
    ];
    assert!(attenuation_for_policy_capabilities(&exact).is_err());
}

#[test]
fn org_requirement_projection_and_request_rules() {
    let open = requirement(json!({}));
    let projected = projection(&open, ORG_A);
    let projected = validate_policy_credential_requirement(&projected).unwrap();
    validate_request_local_requirement(&open, projected).unwrap();
    let typed = requirement(json!({"membershipType": "staff"}));
    validate_request_local_requirement(&typed, projection(&typed, ORG_A).as_object().unwrap())
        .unwrap();

    // The free row is never named by a policy; the org rows need an org
    // issuer; an org issuer vouches only for the org rows.
    let mut free = projection(&open, ORG_A);
    free["profile"]["id"] = json!(ORG_MEMBERSHIP_FREE_PROFILE);
    assert!(validate_policy_credential_requirement(&free).is_err());
    assert!(validate_policy_credential_requirement(&projection(
        &open,
        "did:web:issuer.credentials.org"
    ))
    .is_err());
    let mut email_from_org = projection(&open, ORG_A);
    email_from_org["profile"]["id"] = json!("tinycloud.email-held/v1");
    email_from_org["credentialType"]["id"] = json!("opencredentials.email/v1");
    assert!(validate_policy_credential_requirement(&email_from_org).is_err());

    let refused = |requirement: Value| {
        let projected = projection(&requirement, ORG_A);
        validate_request_local_requirement(&requirement, projected.as_object().unwrap()).is_err()
    };
    assert!(refused(requirement(json!({"email": "a@example.test"}))));
    assert!(refused(requirement(json!({"membershipType": "Staff"}))));
    assert!(refused(requirement(json!({"role": "owner"}))));
    let mut swapped = requirement(json!({}));
    swapped["admittedRows"] = json!([swapped["admittedRows"][1], swapped["admittedRows"][0]]);
    assert!(refused(swapped));
    let mut missing = requirement(json!({}));
    missing.as_object_mut().unwrap().remove("admittedRows");
    assert!(refused(missing));
    let mut too_old = requirement(json!({}));
    too_old["maxAgeSeconds"] = json!(PAID + 1);
    assert!(refused(too_old));

    // Outside the family: no admitted rows and at least one claim.
    let email = json!({
        "type": "TinyCloudCredentialRequirement",
        "version": 1,
        "profile": {"id": "tinycloud.email-proof/v1", "version": 1},
        "credentialType": {"id": "opencredentials.email/v1", "version": 1},
        "claims": {}
    });
    let email_projection = json!({
        "type": POLICY_CREDENTIAL_REQUIREMENT_V1,
        "version": 1,
        "requirementDigest": canonical_digest_base64url(&email),
        "descriptorDigest": digest("email"),
        "issuerDid": "did:web:issuer.credentials.org",
        "profile": {"id": "tinycloud.email-proof/v1", "version": 1},
        "credentialType": {"id": "opencredentials.email/v1", "version": 1}
    });
    assert!(
        validate_request_local_requirement(&email, email_projection.as_object().unwrap()).is_err()
    );
}

#[test]
fn org_members_are_admitted_with_open_or_matching_claims() {
    let org = Org::new(ORG_A);
    let set = org.set();
    let (alice_did, _) = account(0xab);
    let issued = now() - Duration::seconds(10);
    let credential = issue(&org, issued, Issue::paid(&alice_did));

    let verified = verify(
        &set,
        &credential,
        &requirement(json!({})),
        ORG_A,
        Some(&alice_did),
    )
    .unwrap();
    assert_eq!(verified.descriptor_digest, digest("paid"));
    assert_eq!(verified.expires_at, issued + Duration::seconds(3600));
    verify(
        &set,
        &credential,
        &requirement(json!({"membershipType": "staff"})),
        ORG_A,
        Some(&alice_did),
    )
    .unwrap();
    assert_eq!(
        verify(
            &set,
            &credential,
            &requirement(json!({"membershipType": "contractor"})),
            ORG_A,
            Some(&alice_did),
        )
        .err()
        .unwrap(),
        "credential-requirement-not-satisfied"
    );

    // The account is compared as a principal: a lowercase address in the
    // credential names the same account.
    let lower = alice_did.to_ascii_lowercase();
    let lowered = issue(&org, issued, Issue::paid(&lower));
    verify(
        &set,
        &lowered,
        &requirement(json!({})),
        ORG_A,
        Some(&alice_did),
    )
    .unwrap();
}

#[test]
fn free_row_is_admitted_within_its_own_lifetime() {
    let org = Org::new(ORG_A);
    let set = org.set();
    let (alice_did, _) = account(0xab);
    let issued = now() - Duration::seconds(10);
    let free = Issue {
        profile: ORG_MEMBERSHIP_FREE_PROFILE,
        lifetime: FREE,
        ..Issue::paid(&alice_did)
    };
    let verified = verify(
        &set,
        &issue(&org, issued, free),
        &requirement(json!({})),
        ORG_A,
        Some(&alice_did),
    )
    .unwrap();
    assert_eq!(verified.descriptor_digest, digest("free"));
    let too_long = Issue {
        profile: ORG_MEMBERSHIP_FREE_PROFILE,
        lifetime: FREE + 1,
        ..Issue::paid(&alice_did)
    };
    assert_eq!(
        verify(
            &set,
            &issue(&org, issued, too_long),
            &requirement(json!({})),
            ORG_A,
            Some(&alice_did)
        )
        .err()
        .unwrap(),
        "credential-time-invalid"
    );
    let paid_too_long = Issue {
        lifetime: PAID + 1,
        ..Issue::paid(&alice_did)
    };
    assert_eq!(
        verify(
            &set,
            &issue(&org, issued, paid_too_long),
            &requirement(json!({})),
            ORG_A,
            Some(&alice_did)
        )
        .err()
        .unwrap(),
        "credential-time-invalid"
    );
    // An issuer pinned for the paid row only cannot vouch for the free row.
    let paid_only =
        IssuerSet::load(&[issuer_config(ORG_A, &org.key, &[ORG_MEMBERSHIP_PROFILE])]).unwrap();
    let free = Issue {
        profile: ORG_MEMBERSHIP_FREE_PROFILE,
        ..Issue::paid(&alice_did)
    };
    assert_eq!(
        verify(
            &paid_only,
            &issue(&org, issued, free),
            &requirement(json!({})),
            ORG_A,
            Some(&alice_did)
        )
        .err()
        .unwrap(),
        "credential-issuer-untrusted"
    );
}

#[test]
fn non_members_and_other_orgs_are_refused() {
    let org_a = Org::new(ORG_A);
    let org_b = Org::new(ORG_B);
    let both = IssuerSet::load(&[
        issuer_config(ORG_A, &org_a.key, &[ORG_MEMBERSHIP_PROFILE]),
        issuer_config(ORG_B, &org_b.key, &[ORG_MEMBERSHIP_PROFILE]),
    ])
    .unwrap();
    let (alice_did, _) = account(0xab);
    let (mallory_did, _) = account(0x5c);
    let issued = now() - Duration::seconds(10);
    let open = requirement(json!({}));

    // A member of org B is not a member of org A.
    let other_org = issue(&org_b, issued, Issue::paid(&alice_did));
    assert_eq!(
        verify(&both, &other_org, &open, ORG_A, Some(&alice_did))
            .err()
            .unwrap(),
        "credential-envelope-invalid"
    );
    // Alice's credential does not admit Mallory's account.
    let alice = issue(&org_a, issued, Issue::paid(&alice_did));
    assert_eq!(
        verify(&both, &alice, &open, ORG_A, Some(&mallory_did))
            .err()
            .unwrap(),
        "credential-envelope-invalid"
    );
    // Without an account there is nothing to compare the subject with.
    assert_eq!(
        verify(&both, &alice, &open, ORG_A, None).err().unwrap(),
        "credential-profile-requires-account"
    );
    // The org rows use their own holder-binding domain.
    let wrong_domain = Issue {
        binding_domain: "tinycloud.credentials/holder-binding/v1",
        ..Issue::paid(&alice_did)
    };
    assert_eq!(
        verify(
            &both,
            &issue(&org_a, issued, wrong_domain),
            &open,
            ORG_A,
            Some(&alice_did)
        )
        .err()
        .unwrap(),
        "credential-holder-binding-invalid"
    );
    // A mixed-case address with a bad checksum is not the account.
    let mut flipped = alice_did.clone();
    let index = flipped.rfind(|c: char| c.is_ascii_uppercase()).unwrap();
    flipped.replace_range(index..=index, &flipped[index..=index].to_ascii_lowercase());
    assert!(verify(
        &both,
        &issue(&org_a, issued, Issue::paid(&flipped)),
        &open,
        ORG_A,
        Some(&alice_did)
    )
    .is_err());
}

#[test]
fn registration_needs_a_pinned_org_issuer() {
    let org = Org::new(ORG_A);
    let requirement = requirement(json!({}));
    let policy = team_space_policy(Some(&requirement), team_space_ceiling());
    require_pinned_org_issuer(&policy, &org.set()).unwrap();
    assert_eq!(
        require_pinned_org_issuer(&policy, &IssuerSet::default())
            .err()
            .unwrap()
            .1,
        "credential-issuer-untrusted"
    );
    let other = Org::new(ORG_B);
    assert!(require_pinned_org_issuer(&policy, &other.set()).is_err());
    // Policies outside the family are not affected.
    require_pinned_org_issuer(&team_space_policy(None, vec![]), &IssuerSet::default()).unwrap();
}

#[tokio::test]
async fn v3_admission_binds_the_account_and_v4_is_refused() {
    let org = Org::new(ORG_A);
    let (alice_did, _) = account(0xab);
    let holder_key = Keypair::generate();
    let holder_did = tinycloud_core::keys::public_key_to_did_key(
        tinycloud_core::libp2p::identity::Keypair::from(holder_key.clone()).public(),
    );
    let node_secret = StaticSecret::new(vec![31; 32]).unwrap();
    let node_did = node_secret.node_did();
    let db = tinycloud_core::sea_orm::Database::connect("sqlite::memory:")
        .await
        .unwrap();
    let runtime =
        PolicyV3Runtime::new(db, node_did.clone(), node_secret).with_credential_issuers(org.set());
    let now = now();
    let issued = now - Duration::seconds(10);
    let requirement = requirement(json!({}));
    let policy = team_space_policy(Some(&requirement), team_space_ceiling());
    let free = Issue {
        profile: ORG_MEMBERSHIP_FREE_PROFILE,
        ..Issue::paid(&alice_did)
    };
    let credential = issue(&org, issued, free);
    let (_, alice) = account(0xab);
    let requested = vec![
        json!({"kind": "kv", "resource": format!("{}/{alice}", shared()),
                                "selector": "prefix", "actions": ["tinycloud.kv/del", "tinycloud.kv/put"]}),
    ];
    let sign = |mut presentation: Value| {
        let mut unsigned = presentation.clone();
        unsigned.as_object_mut().unwrap().remove("signature");
        let mut preimage = CREDENTIAL_PRESENTATION_V3_DOMAIN.to_vec();
        preimage.extend_from_slice(&canonical_json_value(&unsigned));
        presentation["signature"]["value"] = json!(encode_config(
            holder_key.sign(&Sha256::digest(preimage)),
            URL_SAFE_NO_PAD
        ));
        presentation
    };
    let presentation = |descriptor: String| {
        sign(json!({
            "schema": CREDENTIAL_PRESENTATION_V3_SCHEMA,
            "jti": "presentation-team",
            "challengeId": "challenge-team",
            "nonce": "nonce-team",
            "policyCid": "policy-cid",
            "nodeAudience": node_did,
            "holderDid": holder_did,
            "subjectDid": holder_did,
            "credentialSpaceOwnerDid": alice_did,
            "credentialDigest": encode_config(
                Sha256::digest(credential["credential"].as_str().unwrap().as_bytes()),
                URL_SAFE_NO_PAD
            ),
            "requirementDigest": canonical_digest_base64url(&requirement),
            "descriptorDigest": descriptor,
            "requestedCapabilities": requested,
            "issuedAt": format_time(now),
            "expiresAt": format_time(now + Duration::seconds(60)),
            "signature": {"suite": "Ed25519", "signerDid": holder_did, "value": ""}
        }))
    };
    let context = ClaimPresentationContext {
        challenge_id: "challenge-team",
        nonce: "nonce-team",
        policy_cid: "policy-cid",
        owner_did: "did:key:owner",
        recipient_did: &holder_did,
        authenticated_account_owner: Some(&alice_did),
        now,
    };
    let admission = validate_credential_admission_v3(
        &requirement,
        &credential,
        &presentation(digest("free")),
        &policy,
        &context,
        &runtime,
        &requested,
    )
    .map_err(|(_, error)| error)
    .unwrap();
    assert_eq!(
        admission.credential_space_owner_did.as_deref(),
        Some(alice_did.as_str())
    );
    assert_eq!(
        admission.credential_expires_at,
        Some(issued + Duration::seconds(3600))
    );
    // The presentation binds the row the credential was issued under.
    assert!(validate_credential_admission_v3(
        &requirement,
        &credential,
        &presentation(digest("paid")),
        &policy,
        &context,
        &runtime,
        &requested,
    )
    .is_err());
    // A session is capped at the credential's expiry.
    let capped = session_expiry(
        now,
        Some(&format_time(now + Duration::days(30))),
        &format_time(now + Duration::days(60)),
        None,
        admission.credential_expires_at,
    )
    .unwrap();
    assert_eq!(capped, issued + Duration::seconds(3600));

    let refused = validate_credential_admission_v4(
        &requirement,
        &credential,
        &presentation(digest("free")),
        &policy,
        &ClaimPresentationContext {
            authenticated_account_owner: None,
            ..context
        },
        &runtime,
        &requested,
    );
    assert_eq!(
        refused.err().unwrap(),
        (
            Status::Forbidden,
            "credential-profile-requires-account".to_owned()
        )
    );
}

/// A team member writes into their own folder through `/invoke`, under a
/// session narrowed to `shared/<address>` below a root that grants the whole
/// `shared` prefix. The invocation carries the selector of the key it writes,
/// so every chain row must contain it: the session's folder prefix and the
/// root's wider prefix.
#[tokio::test]
async fn member_session_below_team_root_writes_own_folder_through_invoke() -> anyhow::Result<()> {
    use super::test_harness::{session_cid, text, Backend, Harness, Shape, Signer};
    use rocket::http::{ContentType, Header};
    use tinycloud_auth::{
        authorization::{HeaderEncode, TinyCloudDelegation},
        ssi::{claims::jwt::NumericDate, jwk::Algorithm, ucan::Payload},
    };
    type Cid = tinycloud_auth::ipld_core::cid::Cid;

    const VALUE: &str = "team member note";

    let Some(h) = Harness::new(Backend::Sqlite, Shape::KeySession, "team-space-invoke-put").await?
    else {
        anyhow::bail!("the SQLite harness is always available");
    };
    let (_, member_folder) = account(0xab);
    let shared = h
        .content_space
        .clone()
        .to_resource("kv".parse()?, Some("shared".parse()?), None, None)
        .to_string();
    let folder = format!("{shared}/{member_folder}");
    let key = format!("{folder}/note.txt");
    let kv = |resource: &str, selector: &str, actions: &[&str]| json!({"kind": "kv", "resource": resource, "selector": selector, "actions": actions});
    let attenuation = |capability: Value| -> anyhow::Result<_> {
        Ok(serde_json::from_value(
            attenuation_for_policy_capabilities(&[capability])
                .map_err(|(_, error)| anyhow::anyhow!(error))?,
        )?)
    };
    // One link of the chain: `signer` delegates `capability` to `audience`.
    let delegate = |signer: &Signer, audience: &str, capability: Value, proofs: &[Cid]| {
        let Signer::Key { jwk, vm, .. } = signer else {
            anyhow::bail!("chain links are signed by keys");
        };
        let at = now();
        Ok::<_, anyhow::Error>(
            TinyCloudDelegation::Ucan(Box::new(
                Payload {
                    issuer: vm.parse()?,
                    audience: audience.parse()?,
                    not_before: Some(NumericDate::try_from_seconds(
                        (at - Duration::seconds(30)).unix_timestamp() as f64,
                    )?),
                    expiration: NumericDate::try_from_seconds(
                        (at + Duration::hours(1)).unix_timestamp() as f64,
                    )?,
                    nonce: Some(super::test_harness::unique("tc4659delegation")),
                    facts: Some(vec![]),
                    proof: proofs.to_vec(),
                    attenuation: attenuation(capability)?,
                }
                .sign(Algorithm::EdDSA, jwk)?,
            ))
            .encode()?,
        )
    };
    let cid = |imported: String| imported.parse::<Cid>();

    // The team root (the space owner to the enforcer) grants the shared
    // prefix; the member session (the enforcer to the holder) is narrowed to
    // the member's own folder.
    let all = ["tinycloud.kv/get", "tinycloud.kv/put"];
    let root = cid(h
        .import(delegate(
            &h.space_owner,
            h.enforcer.did(),
            kv(&shared, "prefix", &all),
            &[],
        )?)
        .await?)?;
    let session = delegate(
        &h.enforcer,
        h.holder.did(),
        kv(&folder, "prefix", &all),
        &[root],
    )?;
    h.import(session.clone()).await?;
    let session = session_cid(&session)?;

    let invoke = |ability: &str| -> anyhow::Result<String> {
        h.holder
            .invoke(attenuation(kv(&key, "exact", &[ability]))?, session)
    };
    let put = h
        .client
        .post("/invoke")
        .header(Header::new("Authorization", invoke("tinycloud.kv/put")?))
        .header(ContentType::Plain)
        .body(VALUE)
        .dispatch()
        .await;
    let status = put.status();
    let body = put.into_string().await.unwrap_or_default();
    assert_eq!(status, Status::Ok, "put: {body}");

    let get = h
        .client
        .post("/invoke")
        .header(Header::new("Authorization", invoke("tinycloud.kv/get")?))
        .dispatch()
        .await;
    assert_eq!(get.status(), Status::Ok);
    assert_eq!(text(&get.into_bytes().await.unwrap_or_default()), VALUE);
    Ok(())
}

use rocket::http::{ContentType, Header};
use tinycloud_auth::{
    authorization::{HeaderEncode, TinyCloudDelegation},
    ssi::{claims::jwt::NumericDate, jwk::Algorithm, ucan::Payload},
    ucan_capabilities_object::Capabilities,
};
use tinycloud_core::encryption_network::{CreateNetworkRequest, EncryptionService, Threshold};

use super::test_harness::{
    policy_window, session_cid, text, unique, Backend, Harness, Shape, Signer, Window,
};

type Cid = tinycloud_auth::ipld_core::cid::Cid;

const GET: &str = "tinycloud.kv/get";
const PUT: &str = "tinycloud.kv/put";

fn kv_capability(resource: &str, selector: &str, actions: &[&str]) -> Value {
    json!({"kind": "kv", "resource": resource, "selector": selector, "actions": actions})
}

fn kv_attenuation(
    resource: &str,
    selector: &str,
    action: &str,
) -> anyhow::Result<Capabilities<Value>> {
    Ok(serde_json::from_value(
        attenuation_for_policy_capabilities(&[kv_capability(resource, selector, &[action])])
            .map_err(|(_, error)| anyhow::anyhow!(error))?,
    )?)
}

/// `/invoke` with `authorization`, and `body` when it writes.
async fn post_invoke(
    h: &Harness,
    authorization: String,
    body: Option<&'static str>,
) -> (Status, String) {
    let mut request = h
        .client
        .post("/invoke")
        .header(Header::new("Authorization", authorization));
    if let Some(body) = body {
        request = request.header(ContentType::Plain).body(body);
    }
    let response = request.dispatch().await;
    let status = response.status();
    (
        status,
        text(&response.into_bytes().await.unwrap_or_default()),
    )
}

/// The holder's `/invoke` of `ability` on the exact key `resource` under
/// `session`.
async fn holder_invoke(
    h: &Harness,
    session: Cid,
    resource: &str,
    ability: &str,
    body: Option<&'static str>,
) -> anyhow::Result<(Status, String)> {
    let authorization = h
        .holder
        .invoke(kv_attenuation(resource, "exact", ability)?, session)?;
    Ok(post_invoke(h, authorization, body).await)
}

/// A did:key-owned space's `shared` prefix as a team space holds it: the
/// space owner's root grants every holder the prefix, and the holder's
/// session reads all of `shared` but writes only its own `shared/<address>`.
struct MemberChain {
    shared: String,
    session: Cid,
}

async fn member_chain(h: &Harness) -> anyhow::Result<MemberChain> {
    let (_, address) = account(0xab);
    let shared = h
        .content_space
        .clone()
        .to_resource("kv".parse()?, Some("shared".parse()?), None, None)
        .to_string();
    let folder = format!("{shared}/{address}");
    // One link of the chain: `signer` delegates `capabilities` to `audience`.
    let delegate = |signer: &Signer, audience: &str, capabilities: &[Value], proofs: &[Cid]| {
        let Signer::Key { jwk, vm, .. } = signer else {
            anyhow::bail!("chain links are signed by keys");
        };
        let at = now();
        Ok::<_, anyhow::Error>(
            TinyCloudDelegation::Ucan(Box::new(
                Payload {
                    issuer: vm.parse()?,
                    audience: audience.parse()?,
                    not_before: Some(NumericDate::try_from_seconds(
                        (at - Duration::seconds(30)).unix_timestamp() as f64,
                    )?),
                    expiration: NumericDate::try_from_seconds(
                        (at + Duration::hours(1)).unix_timestamp() as f64,
                    )?,
                    nonce: Some(unique("tc4659delegation")),
                    facts: Some(vec![]),
                    proof: proofs.to_vec(),
                    attenuation: serde_json::from_value(
                        attenuation_for_policy_capabilities(capabilities)
                            .map_err(|(_, error)| anyhow::anyhow!(error))?,
                    )?,
                }
                .sign(Algorithm::EdDSA, jwk)?,
            ))
            .encode()?,
        )
    };
    let root = h
        .import(delegate(
            &h.space_owner,
            h.enforcer.did(),
            &[kv_capability(&shared, "prefix", &[GET, PUT])],
            &[],
        )?)
        .await?
        .parse::<Cid>()?;
    let session = delegate(
        &h.enforcer,
        h.holder.did(),
        &[
            kv_capability(&shared, "prefix", &[GET]),
            kv_capability(&folder, "prefix", &[PUT]),
        ],
        &[root],
    )?;
    h.import(session.clone()).await?;
    Ok(MemberChain {
        shared,
        session: session_cid(&session)?,
    })
}

/// Under a session narrowed to `shared/<address>` for writes, a put on
/// another member's folder and a put on the shared root itself are refused,
/// and neither key exists afterwards.
#[tokio::test]
async fn member_session_cannot_write_outside_own_folder_through_invoke() -> anyhow::Result<()> {
    let Some(h) = Harness::new(Backend::Sqlite, Shape::KeySession, "team-space-confine").await?
    else {
        anyhow::bail!("the SQLite harness is always available");
    };
    let chain = member_chain(&h).await?;
    let (_, other) = account(0x5c);
    let other_folder_key = format!("{}/{other}/x", chain.shared);
    let shared_key = format!("{}/x", chain.shared);
    for key in [&other_folder_key, &shared_key] {
        let (status, body) = holder_invoke(&h, chain.session, key, PUT, Some("outside")).await?;
        assert_eq!(status, Status::Unauthorized, "put {key}");
        assert_eq!(body, format!("Unauthorized Action: {key} / {PUT}"));
    }
    // The session reads all of `shared`, so a missing key answers 404 rather
    // than a refusal.
    for key in [&other_folder_key, &shared_key] {
        let (status, body) = holder_invoke(&h, chain.session, key, GET, None).await?;
        assert_eq!(status, Status::NotFound, "get {key}: {body}");
    }
    Ok(())
}

/// A team space as production builds it: the policy owner registers a
/// prefix team policy (reads on `shared`, writer-prefix writes) through
/// `/policy/v3/policies`; a member holding an org-membership credential
/// mints a session through `/policy/v3/delegations`, bound to their
/// SIWE-signed account; the session writes the member's own folder through
/// `/invoke` and reads the value back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn minted_team_session_writes_own_folder_through_invoke() -> anyhow::Result<()> {
    const VALUE: &str = "minted member note";

    let org = Org::new(ORG_A);
    let ledger = tempfile::tempdir()?;
    let Some(mut h) = Harness::new_with(
        Backend::Sqlite,
        Shape::PkhSession,
        "team-space-minted",
        |config| {
            config.encryption_network.named_keys_v1 = true;
            config.encryption_network.deletion_ledger_path =
                Some(ledger.path().join("deletion-ledger.jsonl"));
            config.share_email.credential_issuers.push(issuer_config(
                ORG_A,
                &org.key,
                &[ORG_MEMBERSHIP_PROFILE, ORG_MEMBERSHIP_FREE_PROFILE],
            ));
        },
    )
    .await?
    else {
        anyhow::bail!("the SQLite harness is always available");
    };
    h.network = format!("urn:tinycloud:encryption:{}:default", h.space_owner.did());
    h.client
        .rocket()
        .state::<EncryptionService>()
        .unwrap()
        .create_one_of_one_network(CreateNetworkRequest {
            name: "default".into(),
            owner_did: h.space_owner.did().into(),
            threshold: Threshold::one_of_one(),
        })
        .await?;

    // The policy owner holds what the roots grant: the shared prefix and
    // decrypt on the share key.
    let shared = h
        .content_space
        .clone()
        .to_resource("kv".parse()?, Some("shared".parse()?), None, None)
        .to_string();
    let leaf = format!("{}/share/team-1", h.network);
    let mut grants: Vec<(String, &str)> = [
        "tinycloud.kv/del",
        GET,
        "tinycloud.kv/list",
        "tinycloud.kv/metadata",
        PUT,
    ]
    .into_iter()
    .map(|ability| (shared.clone(), ability))
    .collect();
    grants.push((
        format!("{}/share/", h.network),
        "tinycloud.encryption/decrypt",
    ));
    h.grant_owner_with(&grants, Window::until(now() + Duration::days(2)))
        .await?;

    let requirement = requirement(json!({}));
    let (status, body, registered) = h
        .register_with(policy_window(), |policy| {
            policy["contentSource"] = json!({
                "shareId": "team-1",
                "kvResource": shared,
                "selector": "prefix",
                "encryptionNetwork": h.network,
                "encryptionKeyPath": "share/team-1",
                "encryptedSymmetricKeyDigestHex": "aa".repeat(32),
                "keyVersion": 1,
                "mode": "mutable"
            });
            policy["capabilityCeiling"] = json!([
                {"kind": "kv", "resource": shared, "selector": "prefix",
                 "actions": ["tinycloud.kv/get", "tinycloud.kv/list", "tinycloud.kv/metadata"]},
                {"kind": "kv", "resource": shared, "selector": "writer-prefix",
                 "actions": ["tinycloud.kv/del", "tinycloud.kv/put"]},
                {"kind": "encryption", "resource": leaf,
                 "action": "tinycloud.encryption/decrypt"},
            ]);
            policy["credentialRequirement"] = projection(&requirement, ORG_A);
        })
        .await?;
    assert_eq!(status, Status::Ok, "register: {body}");

    // The member: an account whose credentials space the holder key may act
    // for, holding an org-membership credential.
    let member = Signer::pkh();
    let member_did = member.did().to_owned();
    let address = member_did
        .strip_prefix("did:pkh:eip155:1:")
        .unwrap()
        .to_owned();
    let credentials: SpaceId = format!("tinycloud:pkh:eip155:1:{address}:credentials").parse()?;
    let account_authorization = h
        .import(
            member.delegate(
                h.holder.did(),
                &[(
                    credentials
                        .clone()
                        .to_resource("space".parse()?, None, None, None)
                        .to_string(),
                    "tinycloud.space/host",
                )],
                Window::until(now() + Duration::hours(1)),
                &[],
            )?,
        )
        .await?;
    let credential = issue(
        &org,
        now() - Duration::seconds(10),
        Issue::paid(&member_did),
    );

    let folder = format!("{shared}/{address}");
    let requested = vec![
        kv_capability(&shared, "prefix", &[GET]),
        kv_capability(&folder, "prefix", &[PUT]),
    ];
    let challenge = h
        .client
        .post("/policy/v3/challenges")
        .header(ContentType::JSON)
        .body(
            json!({
                "policyCid": registered.policy_cid,
                "recipientDid": h.holder.did(),
                "requestedCapabilities": requested,
            })
            .to_string(),
        )
        .dispatch()
        .await;
    let (challenge_status, challenge_body) = (
        challenge.status(),
        challenge.into_string().await.unwrap_or_default(),
    );
    assert_eq!(challenge_status, Status::Ok, "challenge: {challenge_body}");
    let challenge: Value = serde_json::from_str(&challenge_body)?;

    let issued = now();
    let Signer::Key { keypair, .. } = &h.holder else {
        unreachable!()
    };
    let mut presentation = json!({
        "schema": CREDENTIAL_PRESENTATION_V3_SCHEMA,
        "jti": unique("presentation-team-"),
        "challengeId": challenge["challengeId"],
        "nonce": challenge["nonce"],
        "policyCid": registered.policy_cid,
        "nodeAudience": h.node_did(),
        "holderDid": h.holder.did(),
        "subjectDid": h.holder.did(),
        "credentialSpaceOwnerDid": member_did,
        "credentialDigest": encode_config(
            Sha256::digest(credential["credential"].as_str().unwrap().as_bytes()),
            URL_SAFE_NO_PAD
        ),
        "requirementDigest": canonical_digest_base64url(&requirement),
        "descriptorDigest": digest("paid"),
        "requestedCapabilities": requested,
        "issuedAt": format_time(issued),
        "expiresAt": format_time(issued + Duration::seconds(60)),
        "signature": {"suite": "Ed25519", "signerDid": h.holder.did(), "value": ""}
    });
    let mut unsigned = presentation.clone();
    unsigned.as_object_mut().unwrap().remove("signature");
    let mut preimage = CREDENTIAL_PRESENTATION_V3_DOMAIN.to_vec();
    preimage.extend_from_slice(&canonical_json_value(&unsigned));
    presentation["signature"]["value"] = json!(encode_config(
        keypair.sign(&Sha256::digest(preimage)),
        URL_SAFE_NO_PAD
    ));
    let minted = h
        .client
        .post("/policy/v3/delegations")
        .header(ContentType::JSON)
        .body(
            json!({
                "policyCid": registered.policy_cid,
                "challengeId": challenge["challengeId"],
                "nonce": challenge["nonce"],
                "requirement": requirement,
                "credential": credential,
                "presentation": presentation,
                "accountAuthorizationCid": account_authorization,
                "credentialSpaceId": credentials.to_string(),
                "requestedExpiresAt": format_time(issued + Duration::seconds(300)),
            })
            .to_string(),
        )
        .dispatch()
        .await;
    let (minted_status, minted_body) = (
        minted.status(),
        minted.into_string().await.unwrap_or_default(),
    );
    assert_eq!(minted_status, Status::Ok, "mint: {minted_body}");
    let session = session_cid(
        serde_json::from_str::<Value>(&minted_body)?["authorization"]
            .as_str()
            .unwrap(),
    )?;

    let key = format!("{folder}/note.txt");
    let (status, body) = holder_invoke(&h, session, &key, PUT, Some(VALUE)).await?;
    assert_eq!(status, Status::Ok, "put: {body}");
    let (status, body) = holder_invoke(&h, session, &key, GET, None).await?;
    assert_eq!(status, Status::Ok, "get: {body}");
    assert_eq!(body, VALUE);

    // The minted session is the member's own folder only: another member's
    // folder is refused (a policy session's invocation may not widen its
    // grant), and nothing is written there.
    let (_, other) = account(0x5c);
    let other_key = format!("{shared}/{other}/x");
    let (status, body) = holder_invoke(&h, session, &other_key, PUT, Some("outside")).await?;
    assert_eq!(status, Status::Forbidden, "put {other_key}");
    assert_eq!(body, "policy-invocation-capability-widening");
    let (status, body) = holder_invoke(&h, session, &other_key, GET, None).await?;
    assert_eq!(status, Status::NotFound, "get {other_key}: {body}");
    Ok(())
}
