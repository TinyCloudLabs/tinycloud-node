//! What the grants under a Policy/v3 root answer before and after the root is
//! revoked, on every route a revocation can arrive on: the generic
//! `POST /revoke`, whose row is in `revocation`, and `RootRevocation/v1` on
//! either root, whose state is in the root registry (`policy_v3_root`). Run
//! with the auth graph cache cold, warm and off, and with a second node.
//!
//! Every grant and revocation goes over the HTTP routes. S0 is the session
//! the policy mints, D1 and D2 are the grants shared on from it.

use super::test_harness::*;
use super::*;
use rocket::futures::future::LocalBoxFuture;
use rocket::http::{ContentType, Header};
use rocket::local::asynchronous::{Client, LocalRequest};
use serde_json::json;
use tinycloud_auth::authorization::{
    make_invocation_from_uris, InvocationOptions, TinyCloudInvocation,
};
use tinycloud_auth::ssi::{claims::jwt::NumericDate, ucan::Payload};
use tinycloud_core::encryption_network::{
    backend::wrap_to_public_key, key_id::KeyLocation, CreateNetworkRequest, Threshold,
};
use tinycloud_core::events::Invocation;
use tinycloud_core::keys::StaticSecret;
use tinycloud_core::renewal::{StampIssue, RENEWER_KEY_CONTEXT};
use tinycloud_core::sea_orm::{ConnectionTrait, Statement};

type Cid = tinycloud_auth::ipld_core::cid::Cid;

const CONTENT: &str = "tc-1423-content";
const CONTENT_PATH: &str = "shares/tc-1423/document.txt";
const KEY_PATH: &str = "share/root-state";
const LEASE_REVOKED: &str = "renewal lease is revoked";

/// The route a revocation of the policy arrives on.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Revocation {
    /// `POST /revoke` with the policy owner's UCAN on the policy root.
    Generic,
    /// `RootRevocation/v1` by the policy owner on the policy root.
    PolicyRoot,
    /// `RootRevocation/v1` by the enforcer on the enforcement root.
    EnforcementRoot,
    None,
}

/// The node that answers, and the one that takes the revocation.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Node {
    /// One node with its auth graph cache: warm at the revocation, then empty
    /// after a restart.
    Cached,
    /// One node with the auth graph cache off.
    Uncached,
    /// A second node on the same database takes the revocation; the first,
    /// whose cache is warm, answers.
    Peer,
}

#[derive(Clone)]
struct Grant {
    name: &'static str,
    signer: Signer,
    cid: Cid,
    not_before: i64,
    expiry: i64,
    facts: Vec<Value>,
}

impl Grant {
    /// A stored session or shared grant from its encoding.
    fn session(encoded: &str, signer: Signer) -> anyhow::Result<Self> {
        let decoded = decode_delegation(encoded).map_err(|(_, error)| anyhow::anyhow!(error))?;
        let TinyCloudDelegation::Ucan(token) = &decoded.0.delegation else {
            anyhow::bail!("a policy session is a UCAN");
        };
        Ok(Self {
            name: "S0",
            signer,
            cid: decoded.content_hash().to_cid(0x55),
            not_before: decoded.0.not_before.unwrap().unix_timestamp(),
            expiry: decoded.0.expiry.unwrap().unix_timestamp(),
            facts: token.payload().facts.clone().unwrap(),
        })
    }
}

fn unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

async fn wait_until(at: i64) {
    let wait =
        i128::from(at) * 1000 + 50 - OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
    if let Ok(wait) = u64::try_from(wait) {
        tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
    }
}

fn sign(
    issuer: &Signer,
    audience: &str,
    attenuation: Value,
    facts: Vec<Value>,
    proof: Vec<Cid>,
    (not_before, expiry): (i64, i64),
) -> anyhow::Result<String> {
    let Signer::Key { jwk, vm, .. } = issuer else {
        anyhow::bail!("signed by keys");
    };
    Ok(Payload {
        issuer: vm.parse()?,
        audience: audience.parse()?,
        not_before: Some(NumericDate::try_from_seconds(not_before as f64)?),
        expiration: NumericDate::try_from_seconds(expiry as f64)?,
        nonce: Some(unique("rootstate")),
        facts: Some(facts),
        proof,
        attenuation: serde_json::from_value::<
            tinycloud_auth::ucan_capabilities_object::Capabilities<Value>,
        >(attenuation)?,
    }
    .sign(Algorithm::EdDSA, jwk)?
    .encode()?)
}

async fn answer(request: LocalRequest<'_>) -> (u16, String) {
    let response = request.dispatch().await;
    let status = response.status().code;
    (
        status,
        text(&response.into_bytes().await.unwrap_or_default()),
    )
}

fn cid_in(body: &str) -> anyhow::Result<String> {
    Ok(serde_json::from_str::<Value>(body)?["cid"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("no cid in {body}"))?
        .to_owned())
}

/// A policy with its grants, on one of the [`Node`] setups.
struct Rig {
    h: Harness,
    node: Node,
    policy: Registered,
    /// S0, D1 and D2; S0 only under a path-bound policy.
    chain: Vec<Grant>,
    /// Signed URLs made by the chain, by grant name.
    urls: Vec<(&'static str, String)>,
    ledgers: tempfile::TempDir,
}

// The setup is boxed: a debug build keeps nested futures on the stack, and a
// test thread has 2 MiB.
impl Rig {
    /// A policy that may be shared on, with a live S0, D1 and D2.
    fn shared_on(
        backend: Backend,
        node: Node,
        test: &str,
    ) -> LocalBoxFuture<'_, anyhow::Result<Option<Self>>> {
        Box::pin(async move {
            let ledgers = tempfile::tempdir()?;
            let Some(h) = Harness::new_with(
                backend,
                Shape::PkhSession,
                test,
                configure(node, &ledgers, 0),
            )
            .await?
            else {
                return Ok(None);
            };
            h.grant_owner(Window::until(now() + Duration::days(2)))
                .await?;
            let policy = h.register_ok(policy_window()).await?;
            let mut rig = Self::with_session(h, node, policy, ledgers).await?;
            for name in ["D1", "D2"] {
                let parent = rig.chain.last().unwrap().clone();
                let child = rig.share(&parent, name, parent.expiry - 1).await?;
                rig.chain.push(child);
            }
            rig.make_urls().await?;
            Ok(Some(rig))
        })
    }

    /// A Share policy bound to one key path; the owner's grants cover it.
    fn key_bound(
        backend: Backend,
        node: Node,
        test: &str,
    ) -> LocalBoxFuture<'_, anyhow::Result<Option<Self>>> {
        Box::pin(async move {
            let ledgers = tempfile::tempdir()?;
            let Some(mut h) = Harness::new_with(
                backend,
                Shape::PkhSession,
                test,
                configure(node, &ledgers, 0),
            )
            .await?
            else {
                return Ok(None);
            };
            h.network = h.default_network();
            let leaf = format!("{}/{KEY_PATH}", h.network);
            let service = h.client.rocket().state::<EncryptionService>().unwrap();
            let network = service
                .create_one_of_one_network(CreateNetworkRequest {
                    name: "default".into(),
                    owner_did: h.space_owner.did().into(),
                    threshold: Threshold::one_of_one(),
                })
                .await?;
            let public_key = service
                .public_key(&KeyLocation::new(&network.network_id, KEY_PATH)?)
                .await?
                .public_encryption_key;
            let digest = hex::encode(Sha256::digest(&wrap_to_public_key(
                &public_key,
                &[0xCD; 32],
            )?));
            let mut grants = h.owner_grants();
            grants[2].0 = leaf.clone();
            h.grant_owner_with(&grants, Window::until(now() + Duration::days(2)))
                .await?;
            let (status, body, policy) = h
                .register_with(policy_window(), |policy| {
                    policy["contentSource"]["shareId"] = json!("root-state");
                    policy["contentSource"]["mode"] = json!("mutable");
                    policy["contentSource"]["encryptionKeyPath"] = json!(KEY_PATH);
                    policy["contentSource"]["encryptedSymmetricKeyDigestHex"] = json!(digest);
                    policy["contentSource"]
                        .as_object_mut()
                        .unwrap()
                        .remove("initialCiphertextDigestHex");
                    policy["capabilityCeiling"][1]["resource"] = json!(leaf);
                })
                .await?;
            anyhow::ensure!(status == Status::Ok, "register: {status} {body}");
            let mut rig = Self::with_session(h, node, policy, ledgers).await?;
            rig.make_urls().await?;
            Ok(Some(rig))
        })
    }

    async fn with_session(
        h: Harness,
        node: Node,
        policy: Registered,
        ledgers: tempfile::TempDir,
    ) -> anyhow::Result<Self> {
        let session = Grant::session(&h.mint_ok(&policy).await?, h.holder.clone())?;
        Ok(Self {
            h,
            node,
            policy,
            chain: vec![session],
            urls: vec![],
            ledgers,
        })
    }

    async fn make_urls(&mut self) -> anyhow::Result<()> {
        for grant in &self.chain {
            let authorization = self.invocation(grant)?;
            let (status, body) = answer(
                self.h
                    .client
                    .post("/signed/kv")
                    .header(ContentType::JSON)
                    .header(Header::new("Authorization", authorization))
                    .body(
                        json!({"space": self.h.content_space.to_string(), "path": CONTENT_PATH})
                            .to_string(),
                    ),
            )
            .await;
            anyhow::ensure!(status == 200, "signed URL {}: {body}", grant.name);
            let ticket = serde_json::from_str::<Value>(&body)?["ticketId"]
                .as_str()
                .unwrap()
                .to_owned();
            self.urls.push((grant.name, ticket));
        }
        Ok(())
    }

    fn capabilities(&self) -> Value {
        attenuation_for_policy_capabilities(&self.policy.requested_capabilities).unwrap()
    }

    /// The holder of `parent` shares it on to a new key until `expiry`.
    async fn share(
        &self,
        parent: &Grant,
        name: &'static str,
        expiry: i64,
    ) -> anyhow::Result<Grant> {
        let signer = Signer::key();
        let not_before = parent.not_before + 1;
        let mut facts = parent.facts.clone();
        let depth = facts[0]["remainingRedelegationDepth"].as_u64().unwrap();
        facts[0]["remainingRedelegationDepth"] = json!(depth - 1);
        let encoded = sign(
            &parent.signer,
            signer.did(),
            self.capabilities(),
            facts.clone(),
            vec![parent.cid],
            (not_before, expiry),
        )?;
        // It must have begun when it is imported and when it is renewed.
        wait_until(not_before + 1).await;
        let (status, body) = self.h.delegate(encoded).await;
        anyhow::ensure!(status == Status::Ok, "share {name}: {status} {body}");
        Ok(Grant {
            name,
            signer,
            cid: cid_in(&body)?.parse()?,
            not_before,
            expiry,
            facts,
        })
    }

    /// A child of `parent` that ends in minutes, to be renewed.
    async fn renewable(&self, parent: &Grant) -> anyhow::Result<Grant> {
        self.share(parent, "renewable", unix() + 150).await
    }

    fn invocation(&self, grant: &Grant) -> anyhow::Result<String> {
        let read = attenuation_for_policy_capabilities(&[json!({
            "kind": "kv",
            "resource": self.h.content_resource.to_string(),
            "selector": "exact",
            "actions": ["tinycloud.kv/get"],
        })])
        .map_err(|(_, error)| anyhow::anyhow!(error))?;
        sign(
            &grant.signer,
            grant.signer.did(),
            read,
            vec![],
            vec![grant.cid],
            (unix(), unix() + 58),
        )
    }

    async fn read(&self, grant: &Grant) -> anyhow::Result<(u16, String)> {
        let authorization = self.invocation(grant)?;
        Ok(answer(
            self.h
                .client
                .post("/invoke")
                .header(Header::new("Authorization", authorization)),
        )
        .await)
    }

    /// `GET` of the key description of a path-bound policy.
    async fn describe_key(&self, grant: &Grant) -> anyhow::Result<(u16, String)> {
        let network = &self.h.network;
        let authorization = sign(
            &grant.signer,
            &self.h.node_did(),
            json!({format!("{network}/{KEY_PATH}"): {"tinycloud.encryption/decrypt": [{}]}}),
            vec![json!({
                "type": "tinycloud.encryption.key-describe/v1",
                "targetNode": self.h.node_did(),
                "networkId": network,
                "keyPath": KEY_PATH,
            })],
            vec![grant.cid],
            (unix(), unix() + 58),
        )?;
        Ok(answer(
            self.h
                .client
                .get(format!("/encryption/networks/{network}/keys/{KEY_PATH}"))
                .header(Header::new("Authorization", authorization)),
        )
        .await)
    }

    /// `POST /delegate` of a renewal lease on `original`, whose issuer is
    /// `delegator`.
    async fn lease(&self, delegator: &Signer, original: &Grant) -> anyhow::Result<(u16, String)> {
        let encoded = sign(
            delegator,
            &secret().renewal_did(),
            json!({format!("urn:cid:{}", original.cid): {"tinycloud.delegation/renew": [{}]}}),
            vec![],
            vec![],
            (original.not_before, original.expiry + 600),
        )?;
        let (status, body) = self.h.delegate(encoded).await;
        Ok((status.code, body))
    }

    /// The first lease on one of the policy's roots.
    async fn lease_root(&self, root_cid: &str) -> anyhow::Result<(u16, String)> {
        let root = Grant {
            name: "root",
            signer: self.h.owner.clone(),
            cid: root_cid.parse()?,
            ..self.chain[0].clone()
        };
        // Past the end of a root, which outlives the sessions under it.
        let root = Grant {
            expiry: unix() + 2 * 86_400,
            ..root
        };
        self.lease(&self.h.owner, &root).await
    }

    /// One stamp on a registered lease, as the scheduler asks for it.
    async fn stamp(&self, original: &Grant, lease: &str) -> anyhow::Result<Result<(), String>> {
        let secret = secret();
        let mut renewer = JWK::from(Params::OKP(OctetParams {
            curve: "Ed25519".to_owned(),
            public_key: Base64urlUInt(
                secret
                    .renewal_keypair()
                    .public()
                    .try_into_ed25519()?
                    .to_bytes()
                    .to_vec(),
            ),
            private_key: Some(Base64urlUInt(
                secret.derive_key(RENEWER_KEY_CONTEXT).to_vec(),
            )),
        }));
        renewer.algorithm = Some(Algorithm::EdDSA);
        let did = secret.renewal_did();
        let expiry = unix() + 30;
        let signed = make_invocation_from_uris(
            [(
                format!("urn:cid:{}", original.cid).parse()?,
                ["tinycloud.delegation/renew".parse()?],
            )],
            &lease.parse()?,
            &renewer,
            &format!("{did}#{}", did.rsplit(':').next().unwrap()),
            expiry as f64,
            InvocationOptions {
                nonce: Some(uuid::Uuid::new_v4().to_string()),
                proof: Some(vec![lease.parse()?]),
                ..Default::default()
            },
        )?;
        let invocation = Invocation::from_header_ser::<TinyCloudInvocation>(&signed.encode()?)
            .map_err(|error| anyhow::anyhow!("{error:?}"))?;
        let replay_hash = invocation.content_hash();
        Ok(self
            .tinycloud()
            .issue_renewal_stamp(StampIssue {
                invocation: invocation.0,
                original_cid: original.cid.to_string(),
                lease_cid: lease.to_owned(),
                replay_hash,
                replay_expires_at: expiry,
            })
            .await
            .map(|_| ())
            .map_err(|error| format!("{error:?}")))
    }

    fn tinycloud(&self) -> &crate::TinyCloud {
        self.h.client.rocket().state::<crate::TinyCloud>().unwrap()
    }

    async fn stamps(&self) -> anyhow::Result<i64> {
        let conn = &self
            .h
            .client
            .rocket()
            .state::<PolicyV3Runtime>()
            .unwrap()
            .conn;
        Ok(conn
            .query_one(Statement::from_string(
                conn.get_database_backend(),
                "SELECT COUNT(*) FROM renewal_stamp",
            ))
            .await?
            .unwrap()
            .try_get_by_index(0)?)
    }

    /// Revoke over `route`, on the node [`Node`] names.
    async fn revoke(&mut self, route: Revocation) -> anyhow::Result<()> {
        let peer = match self.node {
            Node::Peer => Some(
                self.h
                    .boot_again(configure(self.node, &self.ledgers, 1))
                    .await?,
            ),
            Node::Cached | Node::Uncached => None,
        };
        // The harness posts to its client: the peer's, for this call.
        let own = peer.map(|peer| std::mem::replace(&mut self.h.client, peer));
        let result = match route {
            Revocation::Generic => {
                self.h
                    .post_revoke(self.h.owner.revoke(&self.policy.policy_root_cid)?)
                    .await
            }
            Revocation::PolicyRoot => {
                self.h
                    .revoke_root_json(
                        &self.h.owner,
                        &self.policy.policy_root_cid,
                        "policy-authority",
                    )
                    .await?
            }
            Revocation::EnforcementRoot => {
                self.h
                    .revoke_root_json(
                        &self.h.enforcer,
                        &self.policy.enforcement_root_cid,
                        "policy-enforcement",
                    )
                    .await?
            }
            Revocation::None => (Status::Ok, String::new()),
        };
        if let Some(own) = own {
            self.h.client = own;
        }
        anyhow::ensure!(result.0 == Status::Ok, "revoke: {result:?}");
        Ok(())
    }

    /// Stop the node and start it on the same database, with an empty cache.
    async fn restart(&mut self) -> anyhow::Result<()> {
        let placeholder = Client::untracked(rocket::build()).await?;
        let stopped = std::mem::replace(&mut self.h.client, placeholder);
        drop(stopped.terminate().await);
        self.h.client = self
            .h
            .boot_again(configure(self.node, &self.ledgers, 0))
            .await?;
        Ok(())
    }

    /// What every grant of the chain answers: reads, the signed URLs made
    /// before, and `/delegation/status`.
    async fn assert_chain(&self, revoked: bool, at: &str) -> anyhow::Result<()> {
        for grant in &self.chain {
            let at = format!("{at} {}", grant.name);
            let expected = match revoked {
                true => (403, "root-revoked".to_owned()),
                false => (200, CONTENT.to_owned()),
            };
            assert_eq!(self.read(grant).await?, expected, "{at}: read");
            self.assert_status(grant, revoked, &at).await?;
        }
        for (name, ticket) in &self.urls {
            let expected = match revoked {
                true => (401, "signed URL authority revoked".to_owned()),
                false => (200, CONTENT.to_owned()),
            };
            assert_eq!(
                answer(self.h.client.get(format!("/signed/kv/{ticket}"))).await,
                expected,
                "{at} {name}: signed URL"
            );
        }
        Ok(())
    }

    /// `/delegation/status` gives an effective end to a live grant only.
    async fn assert_status(&self, grant: &Grant, revoked: bool, at: &str) -> anyhow::Result<()> {
        let status = self
            .h
            .delegation_status(&grant.signer, &grant.cid.to_string())
            .await?;
        if revoked {
            assert_eq!(status["status"], json!("revoked"), "{at}: {status}");
            assert_eq!(status["effective_expiry"], Value::Null, "{at}: {status}");
        } else {
            assert_eq!(status["status"], json!("active"), "{at}: {status}");
            assert!(
                status["effective_expiry"].as_i64() >= Some(grant.expiry),
                "{at}: {status}"
            );
        }
        Ok(())
    }

    /// The node answered from its cache, if it has one.
    fn assert_cache_in_use(&self) {
        let stats = self.tinycloud().auth_graph_cache_stats();
        assert_eq!(stats.enabled, self.node != Node::Uncached);
        assert_eq!(stats.hits > 0, stats.enabled, "{stats:?}");
    }
}

fn secret() -> StaticSecret {
    StaticSecret::new(vec![53; 32]).unwrap()
}

/// `node`: each live node has its own deletion ledger.
fn configure(
    setup: Node,
    ledgers: &tempfile::TempDir,
    node: usize,
) -> impl FnOnce(&mut crate::config::Config) {
    let ledger = ledgers.path().join(format!("deletion-ledger-{node}.jsonl"));
    move |config| {
        config.encryption_network.named_keys_v1 = true;
        config.encryption_network.deletion_ledger_path = Some(ledger);
        config.cache.auth_graph_enabled = setup != Node::Uncached;
    }
}

/// Reads, signed URLs, status, new leases and new stamps under a policy that
/// is shared on.
async fn shared_grants_follow_their_root(
    backend: Backend,
    node: Node,
    route: Revocation,
) -> anyhow::Result<()> {
    let test = format!("shared_grants_{node:?}_{route:?}").to_lowercase();
    let Some(mut rig) = Rig::shared_on(backend, node, &test).await? else {
        return Ok(());
    };
    let parents = [rig.chain[0].clone(), rig.chain[1].clone()];
    let mut leased = Vec::new();
    for parent in &parents {
        let grant = rig.renewable(parent).await?;
        let (status, body) = rig.lease(&parent.signer, &grant).await?;
        assert_eq!(status, 200, "lease before: {body}");
        leased.push((grant, cid_in(&body)?));
    }
    // Two rounds after the revocation, each with a grant without a lease.
    let mut unleased = Vec::new();
    for _ in 0..2 {
        for parent in &parents {
            unleased.push((parent.signer.clone(), rig.renewable(parent).await?));
        }
    }
    // Twice, so that the second pass finds the graph in the cache.
    rig.assert_chain(false, "before").await?;
    rig.assert_chain(false, "before").await?;
    rig.assert_cache_in_use();
    for (grant, lease) in &leased {
        assert_eq!(rig.stamp(grant, lease).await?, Ok(()));
    }

    rig.revoke(route).await?;
    let revoked = route != Revocation::None;
    for round in ["after", "after a restart"] {
        if round == "after a restart" {
            rig.restart().await?;
        }
        rig.assert_chain(revoked, round).await?;
        for (delegator, grant) in unleased.drain(..parents.len()) {
            let (status, body) = rig.lease(&delegator, &grant).await?;
            if revoked {
                assert_eq!((status, body.as_str()), (401, LEASE_REVOKED), "{round}");
            } else {
                assert_eq!(status, 200, "{round}: {body}");
            }
        }
        // A stamp moves the end by whole seconds.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        for (grant, lease) in &leased {
            let expected = match revoked {
                true => Err("LeaseUnavailable".to_owned()),
                false => Ok(()),
            };
            assert_eq!(rig.stamp(grant, lease).await?, expected, "{round}");
            rig.assert_status(grant, revoked, round).await?;
        }
        let root = match route {
            Revocation::EnforcementRoot => rig.policy.enforcement_root_cid.clone(),
            _ => rig.policy.policy_root_cid.clone(),
        };
        let (status, body) = rig.lease_root(&root).await?;
        if revoked {
            assert_eq!((status, body.as_str()), (401, LEASE_REVOKED), "{round}");
        } else if round == "after" {
            assert_eq!(status, 200, "{round}: {body}");
        }
        let root_status = rig.h.delegation_status(&rig.h.owner, &root).await?;
        assert_eq!(
            root_status["status"],
            json!(if revoked { "revoked" } else { "active" }),
            "{round}: {root_status}"
        );
        assert_eq!(
            root_status["effective_expiry"].is_null(),
            revoked,
            "{round}: {root_status}"
        );
    }
    Ok(())
}

/// The key description, a signed URL and the status of a session under a
/// Share policy bound to one key path.
async fn key_descriptions_follow_the_policy_root(
    backend: Backend,
    node: Node,
    route: Revocation,
) -> anyhow::Result<()> {
    let test = format!("key_descriptions_{node:?}_{route:?}").to_lowercase();
    let Some(mut rig) = Rig::key_bound(backend, node, &test).await? else {
        return Ok(());
    };
    let session = rig.chain[0].clone();
    for _ in 0..2 {
        rig.assert_chain(false, "before").await?;
        let (status, body) = rig.describe_key(&session).await?;
        assert_eq!(status, 200, "{body}");
    }
    rig.assert_cache_in_use();
    rig.revoke(route).await?;
    let revoked = route != Revocation::None;
    for round in ["after", "after a restart"] {
        if round == "after a restart" {
            rig.restart().await?;
        }
        let (status, body) = rig.describe_key(&session).await?;
        if revoked {
            let refusal: Value = serde_json::from_str(&body)?;
            assert_eq!(
                (status, &refusal["code"]),
                (401, &json!("parent_revoked")),
                "{round}: {body}"
            );
        } else {
            assert_eq!(status, 200, "{round}: {body}");
        }
        rig.assert_chain(revoked, round).await?;
    }
    Ok(())
}

/// A scheduler pass over two leases that are due.
async fn the_scheduler_follows_the_policy_root(
    backend: Backend,
    route: Revocation,
) -> anyhow::Result<()> {
    let test = format!("scheduler_{route:?}").to_lowercase();
    let Some(mut rig) = Rig::shared_on(backend, Node::Cached, &test).await? else {
        return Ok(());
    };
    let end = unix() + 40;
    for parent in &rig.chain[..2] {
        let grant = rig.share(parent, "renewable", end).await?;
        let (status, body) = rig.lease(&parent.signer, &grant).await?;
        assert_eq!(status, 200, "lease: {body}");
    }
    rig.revoke(route).await?;
    let before = rig.stamps().await?;
    // Due once less than half of the signed period is left.
    wait_until(end - 12).await;
    crate::renewal::scheduler_tick(rig.tinycloud(), &secret()).await?;
    let expected = match route {
        Revocation::None => 2,
        _ => 0,
    };
    assert_eq!(rig.stamps().await? - before, expected);
    Ok(())
}

/// One test per backend for a body that takes the backend and more arguments.
macro_rules! cases {
    ($($name:ident: $body:ident($($arg:expr),*);)*) => {$(
        mod $name {
            use super::*;
            fn run(backend: Backend) -> LocalBoxFuture<'static, anyhow::Result<()>> {
                Box::pin($body(backend, $($arg),*))
            }
            on_both_backends!(run);
        }
    )*};
}

cases! {
    shared_generic: shared_grants_follow_their_root(Node::Cached, Revocation::Generic);
    shared_policy_root: shared_grants_follow_their_root(Node::Cached, Revocation::PolicyRoot);
    shared_enforcement_root: shared_grants_follow_their_root(Node::Cached, Revocation::EnforcementRoot);
    shared_not_revoked: shared_grants_follow_their_root(Node::Cached, Revocation::None);
    shared_uncached_generic: shared_grants_follow_their_root(Node::Uncached, Revocation::Generic);
    shared_uncached_policy_root: shared_grants_follow_their_root(Node::Uncached, Revocation::PolicyRoot);
    shared_uncached_enforcement_root: shared_grants_follow_their_root(Node::Uncached, Revocation::EnforcementRoot);
    shared_uncached_not_revoked: shared_grants_follow_their_root(Node::Uncached, Revocation::None);
    shared_peer_generic: shared_grants_follow_their_root(Node::Peer, Revocation::Generic);
    shared_peer_policy_root: shared_grants_follow_their_root(Node::Peer, Revocation::PolicyRoot);
    shared_peer_enforcement_root: shared_grants_follow_their_root(Node::Peer, Revocation::EnforcementRoot);
    key_generic: key_descriptions_follow_the_policy_root(Node::Cached, Revocation::Generic);
    key_policy_root: key_descriptions_follow_the_policy_root(Node::Cached, Revocation::PolicyRoot);
    key_enforcement_root: key_descriptions_follow_the_policy_root(Node::Cached, Revocation::EnforcementRoot);
    key_not_revoked: key_descriptions_follow_the_policy_root(Node::Cached, Revocation::None);
    key_uncached_policy_root: key_descriptions_follow_the_policy_root(Node::Uncached, Revocation::PolicyRoot);
    key_uncached_not_revoked: key_descriptions_follow_the_policy_root(Node::Uncached, Revocation::None);
    key_peer_policy_root: key_descriptions_follow_the_policy_root(Node::Peer, Revocation::PolicyRoot);
    key_peer_enforcement_root: key_descriptions_follow_the_policy_root(Node::Peer, Revocation::EnforcementRoot);
    scheduler_generic: the_scheduler_follows_the_policy_root(Revocation::Generic);
    scheduler_policy_root: the_scheduler_follows_the_policy_root(Revocation::PolicyRoot);
    scheduler_enforcement_root: the_scheduler_follows_the_policy_root(Revocation::EnforcementRoot);
    scheduler_not_revoked: the_scheduler_follows_the_policy_root(Revocation::None);
}
