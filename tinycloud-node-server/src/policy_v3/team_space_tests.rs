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

#[test]
fn registration_checks_pinned_org_issuer_kid_and_active_window() {
    let org = Org::new(ORG_A);
    let other = Org::new(ORG_B);
    let requirement = requirement(json!({}));
    let base_now = OffsetDateTime::parse("2026-06-01T00:00:00Z", &Rfc3339).unwrap();

    // Pinned issuerKid: must exist for issuer, admit org profiles, and be currently active.
    let mut pinned = team_space_policy(Some(&requirement), team_space_ceiling());
    pinned["credentialRequirement"]["issuerKid"] = json!(format!("{ORG_A}#org-1"));
    require_pinned_org_issuer_at(&pinned, &org.set(), base_now).unwrap();

    // Unknown kid on the same issuer is refused even when another key for ORG_A is active.
    let mut wrong_kid = pinned.clone();
    wrong_kid["credentialRequirement"]["issuerKid"] = json!(format!("{ORG_A}#org-unknown"));
    assert_eq!(
        require_pinned_org_issuer_at(&wrong_kid, &org.set(), base_now)
            .err()
            .unwrap()
            .1,
        "credential-issuer-untrusted"
    );

    // Kid belonging to another org is refused.
    let mut other_kid = pinned.clone();
    other_kid["credentialRequirement"]["issuerKid"] = json!(format!("{ORG_B}#org-1"));
    assert!(require_pinned_org_issuer_at(&other_kid, &other.set(), base_now).is_err());

    // Stopped (elapsed not_after) and not-yet-valid (future not_before) entries are refused,
    // both with issuerKid and without issuerKid.
    let mut stopped_cfg = issuer_config(
        ORG_A,
        &org.key,
        &[ORG_MEMBERSHIP_PROFILE, ORG_MEMBERSHIP_FREE_PROFILE],
    );
    stopped_cfg.not_after = Some("2026-05-01T00:00:00Z".into());
    let stopped_set = IssuerSet::load(&[stopped_cfg]).unwrap();
    let unpinned = team_space_policy(Some(&requirement), team_space_ceiling());
    assert!(require_pinned_org_issuer_at(&pinned, &stopped_set, base_now).is_err());
    assert!(require_pinned_org_issuer_at(&unpinned, &stopped_set, base_now).is_err());

    let mut future_cfg = issuer_config(
        ORG_A,
        &org.key,
        &[ORG_MEMBERSHIP_PROFILE, ORG_MEMBERSHIP_FREE_PROFILE],
    );
    future_cfg.not_before = "2026-07-01T00:00:00Z".into();
    let future_set = IssuerSet::load(&[future_cfg]).unwrap();
    assert!(require_pinned_org_issuer_at(&pinned, &future_set, base_now).is_err());
    assert!(require_pinned_org_issuer_at(&unpinned, &future_set, base_now).is_err());

    // When issuerKid is omitted and one key is stopped, a second active key still admits registration.
    let mut rotated_stopped = issuer_config(ORG_A, &org.key, &[ORG_MEMBERSHIP_PROFILE]);
    rotated_stopped.kid = format!("{ORG_A}#org-old");
    rotated_stopped.not_after = Some("2026-05-01T00:00:00Z".into());
    let active_key = Keypair::generate();
    let mut rotated_active = issuer_config(ORG_A, &active_key, &[ORG_MEMBERSHIP_FREE_PROFILE]);
    rotated_active.kid = format!("{ORG_A}#org-2");
    let rotated_set = IssuerSet::load(&[rotated_stopped, rotated_active]).unwrap();
    require_pinned_org_issuer_at(&unpinned, &rotated_set, base_now).unwrap();
    let mut old_pinned = pinned;
    old_pinned["credentialRequirement"]["issuerKid"] = json!(format!("{ORG_A}#org-old"));
    assert!(require_pinned_org_issuer_at(&old_pinned, &rotated_set, base_now).is_err());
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
        admission.claim_jti,
        presentation_replay_key(
            CREDENTIAL_PRESENTATION_V3_SCHEMA,
            &holder_did,
            "presentation-team",
        )
    );
    assert_eq!(
        admission.presentation_jti.as_deref(),
        Some("presentation-team")
    );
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

async fn org_credential_admits_two_team_spaces_and_remint_while_replayed_presentation_is_409(
    backend: super::test_harness::Backend,
) -> anyhow::Result<()> {
    use super::test_harness::{policy_window, Harness, Shape, Signer, Window};
    use rocket::http::{ContentType, Status};
    use tinycloud_core::encryption_network::{CreateNetworkRequest, EncryptionService, Threshold};

    let org = Org::new(ORG_A);
    let ledger = tempfile::tempdir()?;
    let Some(mut h) = Harness::new_with(
        backend,
        Shape::KeySession,
        "team_space_multi_use",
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
        return Ok(());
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

    let space_1 = h.content_space.clone();
    let space_2 = SpaceId::new(h.space_owner.did().parse::<DIDBuf>()?, "team2".parse()?)?;
    let shared_1 = format!("{space_1}/kv/shared");
    let shared_2 = format!("{space_2}/kv/shared");
    let mut grants = Vec::new();
    for shared_res in [&shared_1, &shared_2] {
        for ability in [
            "tinycloud.kv/get",
            "tinycloud.kv/list",
            "tinycloud.kv/metadata",
            "tinycloud.kv/del",
            "tinycloud.kv/put",
        ] {
            grants.push((shared_res.clone(), ability));
        }
    }
    grants.push((
        format!("{}/share/", h.network),
        "tinycloud.encryption/decrypt",
    ));
    h.grant_owner_with(&grants, Window::until(now() + Duration::days(2)))
        .await?;

    let req = requirement(json!({}));
    let req_projection = projection(&req, ORG_A);
    let h_ref = &h;
    let register_team_space = |team_id: &str, shared_res: &str| {
        let ceiling = vec![
            json!({
                "kind": "kv",
                "resource": shared_res,
                "selector": "prefix",
                "actions": ["tinycloud.kv/get", "tinycloud.kv/list", "tinycloud.kv/metadata"]
            }),
            json!({
                "kind": "kv",
                "resource": shared_res,
                "selector": "writer-prefix",
                "actions": ["tinycloud.kv/del", "tinycloud.kv/put"]
            }),
            json!({
                "kind": "encryption",
                "resource": format!("{}/share/{team_id}", h_ref.network),
                "action": "tinycloud.encryption/decrypt"
            }),
        ];
        let team_id = team_id.to_owned();
        let shared_res = shared_res.to_owned();
        let network = h_ref.network.clone();
        let proj = req_projection.clone();
        async move {
            h_ref
                .register_with(policy_window(), |policy| {
                    policy["contentSource"] = json!({
                        "shareId": team_id,
                        "kvResource": shared_res,
                        "selector": "prefix",
                        "encryptionNetwork": network,
                        "encryptionKeyPath": format!("share/{team_id}"),
                        "encryptedSymmetricKeyDigestHex": "aa".repeat(32),
                        "keyVersion": 1,
                        "mode": "mutable"
                    });
                    policy["capabilityCeiling"] = Value::Array(ceiling);
                    policy["credentialRequirement"] = proj;
                })
                .await
        }
    };

    let (s1, b1, ts1) = register_team_space("team-one", &shared_1).await?;
    anyhow::ensure!(s1 == Status::Ok, "register ts1: {s1} {b1}");
    let (s2, b2, ts2) = register_team_space("team-two", &shared_2).await?;
    anyhow::ensure!(s2 == Status::Ok, "register ts2: {s2} {b2}");

    let alice = Signer::pkh();
    let alice_did = alice.did().to_owned();
    let alice_addr = alice_did
        .strip_prefix("did:pkh:eip155:1:")
        .expect("pkh did");
    let credentials_space = SpaceId::new(alice_did.parse::<DIDBuf>()?, "credentials".parse()?)?;
    space::ActiveModel {
        id: Set(SpaceIdWrap(credentials_space.clone())),
    }
    .insert(&h.client.rocket().state::<PolicyV3Runtime>().unwrap().conn)
    .await?;
    let cred_ns = credentials_space
        .clone()
        .to_resource("kv".parse()?, Some("v1/".parse()?), None, None)
        .to_string();

    let authorize_device = |key: &Keypair| {
        let holder_did = tinycloud_core::keys::public_key_to_did_key(
            tinycloud_core::libp2p::identity::Keypair::from(key.clone()).public(),
        );
        let auth = alice.delegate_with_scheme(
            Some("https"),
            &holder_did,
            &[
                (cred_ns.clone(), "tinycloud.kv/get"),
                (cred_ns.clone(), "tinycloud.kv/put"),
            ],
            Window::until(now() + Duration::days(2)),
            &[],
        )?;
        Ok::<_, anyhow::Error>((holder_did, auth))
    };

    let holder_1 = Keypair::generate();
    let (holder_1_did, auth_1) = authorize_device(&holder_1)?;
    let account_cid_1 = h.import(auth_1).await?;

    let holder_2 = Keypair::generate();
    let (holder_2_did, auth_2) = authorize_device(&holder_2)?;
    let account_cid_2 = h.import(auth_2).await?;

    let issued = now() - Duration::seconds(10);
    let credential = issue(&org, issued, Issue::paid(&alice_did));
    let credential_digest = encode_config(
        Sha256::digest(credential["credential"].as_str().unwrap().as_bytes()),
        URL_SAFE_NO_PAD,
    );
    let node_did = h.node_did();
    let req_digest = canonical_digest_base64url(&req);
    let paid_descriptor = digest("paid");

    let member_caps = |team_id: &str, shared_res: &str| {
        vec![
            json!({
                "kind": "kv",
                "resource": shared_res,
                "selector": "prefix",
                "actions": ["tinycloud.kv/get", "tinycloud.kv/list", "tinycloud.kv/metadata"]
            }),
            json!({
                "kind": "kv",
                "resource": format!("{shared_res}/{alice_addr}"),
                "selector": "prefix",
                "actions": ["tinycloud.kv/del", "tinycloud.kv/put"]
            }),
            json!({
                "kind": "encryption",
                "resource": format!("{}/share/{team_id}", h.network),
                "action": "tinycloud.encryption/decrypt"
            }),
        ]
    };

    let mint_with = |policy_cid: &str,
                     requested: &[Value],
                     holder_key: &Keypair,
                     holder_did: &str,
                     account_cid: &str,
                     jti: &str| {
        let policy_cid = policy_cid.to_owned();
        let requested = requested.to_vec();
        let holder_key = holder_key.clone();
        let holder_did = holder_did.to_owned();
        let account_cid = account_cid.to_owned();
        let jti = jti.to_owned();
        let client = &h.client;
        let cred = &credential;
        let r = &req;
        let cred_space = credentials_space.to_string();
        let alice_did = &alice_did;
        let credential_digest = &credential_digest;
        let node_did = &node_did;
        let req_digest = &req_digest;
        let paid_descriptor = &paid_descriptor;
        async move {
            let challenge_res = client
                .post("/policy/v3/challenges")
                .header(ContentType::JSON)
                .body(
                    json!({
                        "policyCid": policy_cid,
                        "recipientDid": holder_did,
                        "requestedCapabilities": requested,
                    })
                    .to_string(),
                )
                .dispatch()
                .await;
            anyhow::ensure!(challenge_res.status() == Status::Ok, "challenge failed");
            let challenge: Value = challenge_res.into_json().await.unwrap();
            let challenge_id = challenge["challengeId"].as_str().unwrap();
            let nonce = challenge["nonce"].as_str().unwrap();
            let pres_now = now();
            let mut pres = json!({
                "schema": CREDENTIAL_PRESENTATION_V3_SCHEMA,
                "jti": jti,
                "challengeId": challenge_id,
                "nonce": nonce,
                "policyCid": policy_cid,
                "nodeAudience": node_did,
                "holderDid": holder_did,
                "subjectDid": holder_did,
                "credentialSpaceOwnerDid": alice_did,
                "credentialDigest": credential_digest,
                "requirementDigest": req_digest,
                "descriptorDigest": paid_descriptor,
                "requestedCapabilities": requested,
                "issuedAt": format_time(pres_now),
                "expiresAt": format_time(pres_now + Duration::seconds(60)),
                "signature": {"suite": "Ed25519", "signerDid": holder_did, "value": ""}
            });
            let mut unsigned = pres.clone();
            unsigned.as_object_mut().unwrap().remove("signature");
            let mut preimage = CREDENTIAL_PRESENTATION_V3_DOMAIN.to_vec();
            preimage.extend_from_slice(&canonical_json_value(&unsigned));
            pres["signature"]["value"] = json!(encode_config(
                holder_key.sign(&Sha256::digest(preimage)),
                URL_SAFE_NO_PAD
            ));
            let res = client
                .post("/policy/v3/delegations")
                .header(ContentType::JSON)
                .body(
                    json!({
                        "policyCid": policy_cid,
                        "challengeId": challenge_id,
                        "nonce": nonce,
                        "requirement": r,
                        "credential": cred,
                        "accountAuthorizationCid": account_cid,
                        "credentialSpaceId": cred_space,
                        "presentation": pres,
                    })
                    .to_string(),
                )
                .dispatch()
                .await;
            let status = res.status();
            let body = res.into_string().await.unwrap_or_default();
            Ok::<_, anyhow::Error>((status, body))
        }
    };

    let caps_1 = member_caps("team-one", &shared_1);
    let caps_2 = member_caps("team-two", &shared_2);

    // (a) Same credential admits the member to Team Space 1, Team Space 2,
    // re-mints on Team Space 1, and admits a second device with fresh presentation JTIs.
    let (status, body) = mint_with(
        &ts1.policy_cid,
        &caps_1,
        &holder_1,
        &holder_1_did,
        &account_cid_1,
        "pres-team-1",
    )
    .await?;
    assert_eq!(status, Status::Ok, "ts1 mint: {body}");
    let minted_1: Value = serde_json::from_str(&body)?;
    assert_eq!(minted_1["admitted"], json!(true));
    let s0_1 = decode_delegation(minted_1["authorization"].as_str().unwrap())
        .map_err(|(_, e)| anyhow::anyhow!(e))?;
    assert_eq!(
        fact(&s0_1.0.delegation, "claimJti"),
        Some(
            presentation_replay_key(
                CREDENTIAL_PRESENTATION_V3_SCHEMA,
                &holder_1_did,
                "pres-team-1",
            )
            .as_str()
        )
    );

    let (status, body) = mint_with(
        &ts2.policy_cid,
        &caps_2,
        &holder_1,
        &holder_1_did,
        &account_cid_1,
        "pres-team-2",
    )
    .await?;
    assert_eq!(status, Status::Ok, "ts2 mint with same credential: {body}");

    let (status, body) = mint_with(
        &ts1.policy_cid,
        &caps_1,
        &holder_1,
        &holder_1_did,
        &account_cid_1,
        "pres-team-1-remint",
    )
    .await?;
    assert_eq!(status, Status::Ok, "ts1 remint with fresh jti: {body}");

    let (status, body) = mint_with(
        &ts1.policy_cid,
        &caps_1,
        &holder_2,
        &holder_2_did,
        &account_cid_2,
        "pres-device-2",
    )
    .await?;
    assert_eq!(status, Status::Ok, "ts1 second device mint: {body}");

    // (b) Replaying the same presentation jti fails with 409 Conflict.
    let (status, body) = mint_with(
        &ts1.policy_cid,
        &caps_1,
        &holder_1,
        &holder_1_did,
        &account_cid_1,
        "pres-team-1",
    )
    .await?;
    assert_eq!(status, Status::Conflict, "replay same jti on ts1: {body}");
    assert_eq!(body, "claim-jti-or-session-already-consumed");

    let (status, body) = mint_with(
        &ts2.policy_cid,
        &caps_2,
        &holder_1,
        &holder_1_did,
        &account_cid_1,
        "pres-team-1",
    )
    .await?;
    assert_eq!(status, Status::Conflict, "replay same jti on ts2: {body}");
    assert_eq!(body, "claim-jti-or-session-already-consumed");

    Ok(())
}

mod org_credential_multi_use {
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sqlite() -> anyhow::Result<()> {
        super::org_credential_admits_two_team_spaces_and_remint_while_replayed_presentation_is_409(
            super::super::test_harness::Backend::Sqlite,
        )
        .await
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres() -> anyhow::Result<()> {
        super::org_credential_admits_two_team_spaces_and_remint_while_replayed_presentation_is_409(
            super::super::test_harness::Backend::Postgres,
        )
        .await
    }
}
