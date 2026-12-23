//! Which approvals a node may show to become a peer.
use super::*;
use crate::{
    host_log::{sign_host_link_ucan, sign_host_ucan, HostSigner, PEER_PULL_ABILITY},
    keys::StaticSecret,
};
use tinycloud_auth::ipld_core::cid::Cid;

const NOW: i64 = 1_800_000_000;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(NOW).unwrap()
}

fn signer(seed: u8) -> HostSigner {
    let secret = StaticSecret::new(vec![seed; 32]).unwrap();
    HostSigner::from_libp2p_keypair(&secret.node_keypair()).unwrap()
}

fn space_of(owner: &HostSigner) -> SpaceId {
    let key = owner.host_did().strip_prefix("did:").unwrap();
    format!("tinycloud:{key}:applications").parse().unwrap()
}

/// A grant of `ability` on `space` that starts and ends this many seconds
/// from [`NOW`].
fn grant(
    from: &HostSigner,
    to: &HostSigner,
    space: &SpaceId,
    ability: &str,
    (start, end): (i64, i64),
    proof: Vec<Cid>,
) -> Vec<u8> {
    sign_host_ucan(
        from,
        to.host_did(),
        space,
        ability,
        Some(NOW + start),
        NOW + end,
        "nonce".into(),
        None,
        proof,
    )
    .unwrap()
    .into_bytes()
}

async fn check(
    owner: &[u8],
    link: Option<Vec<u8>>,
    space: &SpaceId,
    node: &HostSigner,
) -> Result<String, ApprovalError> {
    let approval = HostApproval {
        owner: owner.to_vec(),
        link,
    };
    approval.check(space, node.host_did(), now()).await
}

#[tokio::test]
async fn an_approval_is_the_owners_own_current_grant_of_hosting() {
    let (owner, node, other) = (signer(1), signer(2), signer(3));
    let space = space_of(&owner);
    let host = PEER_PULL_ABILITY;
    let approve = |from, to, ability, period| grant(from, to, &space, ability, period, vec![]);

    let good = approve(&owner, &node, host, (-10, 10));
    assert_eq!(
        check(&good, None, &space, &node).await.unwrap(),
        node.host_did()
    );

    let ended = approve(&owner, &node, host, (-10, 0));
    let later = approve(&owner, &node, host, (1, 10));
    for raw in [ended, later] {
        let result = check(&raw, None, &space, &node).await;
        assert!(matches!(result, Err(ApprovalError::Time)), "{result:?}");
    }

    let stranger = approve(&other, &node, host, (-10, 10));
    let passed_on = grant(
        &owner,
        &node,
        &space,
        host,
        (-10, 10),
        vec![hash(&good).to_cid(0x55)],
    );
    for raw in [stranger, passed_on] {
        let result = check(&raw, None, &space, &node).await;
        assert!(matches!(result, Err(ApprovalError::NotOwner)), "{result:?}");
    }

    let result = check(&good, None, &space, &other).await;
    assert!(
        matches!(result, Err(ApprovalError::OtherNode)),
        "{result:?}"
    );

    let more = approve(&owner, &node, "tinycloud.space/peers", (-10, 10));
    let elsewhere = grant(&owner, &node, &space_of(&other), host, (-10, 10), vec![]);
    for raw in [more, elsewhere] {
        let result = check(&raw, None, &space, &node).await;
        assert!(matches!(result, Err(ApprovalError::Scope)), "{result:?}");
    }

    let mut changed = good;
    let last = changed.len() - 3;
    changed[last] = if changed[last] == b'A' { b'B' } else { b'A' };
    let result = check(&changed, None, &space, &node).await;
    assert!(
        matches!(
            result,
            Err(ApprovalError::Signature | ApprovalError::Malformed)
        ),
        "{result:?}"
    );
}

#[tokio::test]
async fn a_link_counts_only_with_the_approval_it_names() {
    let (owner, key, node, other) = (signer(1), signer(2), signer(3), signer(4));
    let space = space_of(&owner);
    let host = PEER_PULL_ABILITY;
    let approval = grant(&owner, &key, &space, host, (-10, 10), vec![]);
    let link = |from: &HostSigner, to: &HostSigner, approval: &[u8], end| {
        sign_host_link_ucan(
            from,
            to.host_did(),
            &space,
            hash(approval).to_cid(0x55),
            Some(NOW - 10),
            Some(NOW + end),
        )
        .unwrap()
        .into_bytes()
    };

    let good = link(&key, &node, &approval, 10);
    assert_eq!(
        check(&approval, Some(good.clone()), &space, &node)
            .await
            .unwrap(),
        key.host_did()
    );

    // The link outlives neither itself nor the approval.
    let ended = grant(&owner, &key, &space, host, (-10, 0), vec![]);
    for (approval, link) in [
        (&approval, link(&key, &node, &approval, 0)),
        (&ended, link(&key, &node, &ended, 10)),
    ] {
        let result = check(approval, Some(link), &space, &node).await;
        assert!(matches!(result, Err(ApprovalError::Time)), "{result:?}");
    }

    let unrelated = grant(&owner, &key, &space, host, (-9, 10), vec![]);
    let result = check(&unrelated, Some(good.clone()), &space, &node).await;
    assert!(matches!(result, Err(ApprovalError::NotOwner)), "{result:?}");

    for (link, holder) in [(link(&other, &node, &approval, 10), &node), (good, &other)] {
        let result = check(&approval, Some(link), &space, holder).await;
        assert!(
            matches!(result, Err(ApprovalError::OtherNode)),
            "{result:?}"
        );
    }
}
