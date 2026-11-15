//! TC-1149 single-row decode. Throwaway; never merged.
//!
//! Usage: `OWNER_DID=… tc1149_decode POLICY_BYTES_FILE GRANTS_FILE`
//!
//! - `POLICY_BYTES_FILE`: one `policy_v3_registration.policy_bytes` value, raw.
//! - `GRANTS_FILE`: one line per `delegation` row delegated to `OWNER_DID`,
//!   `delegator<TAB>expiry<TAB>parents`. `expiry` is RFC 3339 UTC, or empty
//!   for none; `parents` is the row's `parent_delegation` count.
//!
//! Prints exactly two lines on stdout:
//! - `same_principal=true|false|unknown`: a grant to the registering key comes
//!   straight from the space owner (no parent, so no principal between).
//! - `owner_grant_unexpired=true|false|unknown`: such a direct owner grant has
//!   no expiry, or one later than now (UTC).
//!
//! An `unknown` writes one fixed reason word per line to stderr. No input
//! value (DID, space, bytes) is ever printed, and a panic prints a fixed
//! string.

use std::str::FromStr;

use serde_json::Value;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tinycloud_auth::{identity::did_principal_matches, resource::ResourceId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    True,
    False,
    Unknown(&'static str),
}

impl Answer {
    fn text(self) -> &'static str {
        match self {
            Answer::True => "true",
            Answer::False => "false",
            Answer::Unknown(_) => "unknown",
        }
    }
}

struct Grant {
    delegator: String,
    expiry: Option<OffsetDateTime>,
    parents: u64,
}

fn parse_grants(text: &str) -> Result<Vec<Grant>, &'static str> {
    text.lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            let mut fields = line.split('\t');
            let (Some(delegator), Some(expiry), Some(parents), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err("grants_format");
            };
            if delegator.is_empty() {
                return Err("grants_format");
            }
            let expiry = if expiry.is_empty() {
                None
            } else {
                Some(OffsetDateTime::parse(expiry, &Rfc3339).map_err(|_| "grants_format")?)
            };
            let parents = parents.parse().map_err(|_| "grants_format")?;
            Ok(Grant {
                delegator: delegator.to_owned(),
                expiry,
                parents,
            })
        })
        .collect()
}

/// The two answers for one registration.
fn decide(
    policy_bytes: &[u8],
    owner_did: &str,
    grants_text: &str,
    now: OffsetDateTime,
) -> (Answer, Answer) {
    let both = |reason| (Answer::Unknown(reason), Answer::Unknown(reason));
    let Ok(policy) = serde_json::from_slice::<Value>(policy_bytes) else {
        return both("policy_json");
    };
    let Some(policy_owner) = policy.get("ownerDid").and_then(Value::as_str) else {
        return both("policy_owner");
    };
    if !did_principal_matches(policy_owner, owner_did) {
        return both("owner_mismatch");
    }
    let Some(resource) = policy
        .get("contentSource")
        .and_then(|source| source.get("kvResource"))
        .and_then(Value::as_str)
    else {
        return both("content_source");
    };
    let Ok(resource) = ResourceId::from_str(resource) else {
        return both("resource");
    };
    let space_owner = resource.space().did().as_str().to_owned();
    if did_principal_matches(&space_owner, owner_did) {
        // The space owner registered with its own key: there is no grant.
        return (Answer::True, Answer::Unknown("owner_is_registrant"));
    }
    let grants = match parse_grants(grants_text) {
        Ok(grants) => grants,
        Err(reason) => return both(reason),
    };
    if grants.is_empty() {
        return both("no_grants");
    }
    let direct: Vec<&Grant> = grants
        .iter()
        .filter(|grant| grant.parents == 0 && did_principal_matches(&grant.delegator, &space_owner))
        .collect();
    if direct.is_empty() {
        return (Answer::False, Answer::Unknown("not_direct"));
    }
    let unexpired = direct
        .iter()
        .any(|grant| grant.expiry.is_none_or(|expiry| expiry > now));
    (
        Answer::True,
        if unexpired { Answer::True } else { Answer::False },
    )
}

fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("tc1149_decode: internal error")));
    let args: Vec<String> = std::env::args().collect();
    let (same, unexpired) = match (args.get(1), args.get(2), std::env::var("OWNER_DID")) {
        (Some(policy_path), Some(grants_path), Ok(owner_did)) if args.len() == 3 => {
            match (std::fs::read(policy_path), std::fs::read_to_string(grants_path)) {
                (Ok(policy), Ok(grants)) => {
                    decide(&policy, &owner_did, &grants, OffsetDateTime::now_utc())
                }
                _ => (Answer::Unknown("input_read"), Answer::Unknown("input_read")),
            }
        }
        _ => (Answer::Unknown("usage"), Answer::Unknown("usage")),
    };
    println!("same_principal={}", same.text());
    println!("owner_grant_unexpired={}", unexpired.text());
    for answer in [same, unexpired] {
        if let Answer::Unknown(reason) = answer {
            eprintln!("{reason}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "did:pkh:eip155:1:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    const OWNER_LOWER: &str = "did:pkh:eip155:1:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
    const STRANGER: &str = "did:pkh:eip155:1:0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
    const SESSION: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    fn policy(owner_did: &str) -> Vec<u8> {
        let resource = format!(
            "tinycloud:pkh:eip155:1:{}:applications/kv/shares/tc-1149/report.pdf",
            OWNER.rsplit(':').next().unwrap()
        );
        serde_json::to_vec(&serde_json::json!({
            "schema": "xyz.tinycloud.policy/v1",
            "ownerDid": owner_did,
            "contentSource": { "shareId": "s", "kvResource": resource, "keyVersion": 1 },
        }))
        .unwrap()
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::parse("2026-11-15T12:00:00Z", &Rfc3339).unwrap()
    }

    fn run(grants: &str) -> (Answer, Answer) {
        decide(&policy(SESSION), SESSION, grants, now())
    }

    #[test]
    fn an_owner_grant_to_the_registering_key_is_the_same_principal() {
        assert_eq!(
            run(&format!("{OWNER}\t2026-12-01T00:00:00Z\t0\n")),
            (Answer::True, Answer::True)
        );
        // No expiry is unexpired; the owner's address in another case matches.
        assert_eq!(
            run(&format!("{OWNER_LOWER}#controller\t\t0\n")),
            (Answer::True, Answer::True)
        );
    }

    #[test]
    fn an_expired_owner_grant_is_reported_expired() {
        assert_eq!(
            run(&format!("{OWNER}\t2026-11-15T11:59:59Z\t0\n")),
            (Answer::True, Answer::False)
        );
        // Expiry exactly now is expired: it must be later than now.
        assert_eq!(
            run(&format!("{OWNER}\t2026-11-15T12:00:00Z\t0\n")),
            (Answer::True, Answer::False)
        );
        // One unexpired direct grant among expired ones is enough.
        assert_eq!(
            run(&format!(
                "{OWNER}\t2026-11-01T00:00:00Z\t0\n{OWNER}\t2026-12-01T00:00:00Z\t0\n"
            )),
            (Answer::True, Answer::True)
        );
    }

    #[test]
    fn a_third_party_grant_is_not_the_same_principal() {
        // Another principal delegated to the registering key.
        assert_eq!(
            run(&format!("{STRANGER}\t2026-12-01T00:00:00Z\t0\n")),
            (Answer::False, Answer::Unknown("not_direct"))
        );
        // The owner's DID with a parent: another principal stands between.
        assert_eq!(
            run(&format!("{OWNER}\t2026-12-01T00:00:00Z\t1\n")),
            (Answer::False, Answer::Unknown("not_direct"))
        );
    }

    #[test]
    fn what_the_inputs_do_not_carry_is_unknown() {
        assert_eq!(run(""), (Answer::Unknown("no_grants"), Answer::Unknown("no_grants")));
        assert_eq!(
            run("not a grant line"),
            (Answer::Unknown("grants_format"), Answer::Unknown("grants_format"))
        );
        assert_eq!(
            decide(b"\x00\x01", SESSION, "", now()),
            (Answer::Unknown("policy_json"), Answer::Unknown("policy_json"))
        );
        assert_eq!(
            decide(&policy(SESSION), STRANGER, "", now()),
            (Answer::Unknown("owner_mismatch"), Answer::Unknown("owner_mismatch"))
        );
        assert_eq!(
            decide(&policy(OWNER), OWNER, "", now()),
            (Answer::True, Answer::Unknown("owner_is_registrant"))
        );
    }
}
