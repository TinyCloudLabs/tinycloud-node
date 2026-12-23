pub use tinycloud_core::renewal::{
    new_end, period_seconds, validate_stamp_end, verify_stamp_signature, OriginalFormat,
    RenewalError, RenewalSigner, RENEWER_KEY_CONTEXT, STAMP_DOMAIN,
};

use anyhow::{anyhow, Result};
use tinycloud_auth::{
    authorization::{make_invocation_from_uris, InvocationOptions, TinyCloudInvocation},
    ssi::jwk::{Algorithm, Base64urlUInt, OctetParams, Params, JWK},
};
use tinycloud_core::{
    events::Invocation,
    keys::StaticSecret,
    renewal::{self, LeaseRecord, RenewalStoreError, StampIssue},
};

use std::future::Future;
pub(crate) fn scheduler_interval() -> std::time::Duration {
    #[cfg(feature = "renewal-test-clock")]
    if std::env::var_os("TINYCLOUD_RENEWAL_TEST_CLOCK").is_some() {
        return std::time::Duration::from_millis(25);
    }
    std::time::Duration::from_secs(300)
}
const INVOCATION_LIFETIME_SECONDS: i64 = 300;

fn due_for_renewal(now: i64, end: i64, period_seconds: u64) -> bool {
    let horizon = now.saturating_add((period_seconds / 2).max(1).min(i64::MAX as u64) as i64);
    end <= horizon
}

fn renewal_invocation_signer(secret: &StaticSecret) -> Result<(JWK, String)> {
    let keypair = secret.renewal_keypair();
    let public_key = keypair
        .public()
        .try_into_ed25519()
        .map_err(|error| anyhow!("{error}"))?;
    let mut jwk = JWK::from(Params::OKP(OctetParams {
        curve: "Ed25519".to_owned(),
        public_key: Base64urlUInt(public_key.to_bytes().to_vec()),
        private_key: Some(Base64urlUInt(
            secret.derive_key(RENEWER_KEY_CONTEXT).to_vec(),
        )),
    }));
    jwk.algorithm = Some(Algorithm::EdDSA);
    let did = secret.renewal_did();
    let fragment = did
        .rsplit_once(':')
        .map(|(_, fragment)| fragment)
        .ok_or_else(|| anyhow!("renewal DID has no key fragment"))?;
    Ok((jwk, format!("{did}#{fragment}")))
}

fn build_scheduled_invocation(
    lease: &LeaseRecord,
    signer: &JWK,
    verification_method: &str,
    now: i64,
) -> Result<(TinyCloudInvocation, i64)> {
    let lease_cid = lease.lease_cid.parse()?;
    let expiry = now
        .checked_add(INVOCATION_LIFETIME_SECONDS)
        .ok_or_else(|| anyhow!("renewal invocation expiry overflow"))?;
    let invocation = make_invocation_from_uris(
        [(
            format!("urn:cid:{}", lease.original_cid).parse()?,
            ["tinycloud.delegation/renew".parse()?],
        )],
        &lease_cid,
        signer,
        verification_method,
        expiry as f64,
        InvocationOptions {
            nonce: Some(format!("urn:uuid:{}", uuid::Uuid::new_v4())),
            proof: Some(vec![lease_cid]),
            ..Default::default()
        },
    )?;
    Ok((invocation, expiry))
}

/// The switch could not be read; the pass fails closed and issues nothing.
#[derive(Debug, thiserror::Error)]
#[error("renewal switch unavailable")]
struct SwitchUnavailable;

/// Fixed code for a failed scheduler pass. Only this is logged: a raw `DbErr`
/// can carry SQL or database-generated text.
pub(crate) fn tick_failure_code(error: &anyhow::Error) -> &'static str {
    if error.is::<SwitchUnavailable>() {
        "renewal_switch_unavailable"
    } else if error.is::<tinycloud_core::sea_orm::DbErr>()
        || matches!(
            error.downcast_ref::<RenewalStoreError>(),
            Some(RenewalStoreError::Db(_))
        )
    {
        "renewal_db_unavailable"
    } else {
        "renewal_tick_failed"
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) async fn scheduler_tick(
    tinycloud: &crate::TinyCloud,
    secret: &StaticSecret,
) -> Result<()> {
    scheduler_tick_next_wait(tinycloud, secret)
        .await
        .map(|_| ())
}

const MIN_SCHEDULER_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

fn record_earliest_due(slot: &std::sync::Mutex<Option<i64>>, due_at: i64) {
    let mut guard = slot.lock().unwrap();
    *guard = Some(guard.map_or(due_at, |current| current.min(due_at)));
}

pub(crate) async fn scheduler_tick_next_wait(
    tinycloud: &crate::TinyCloud,
    secret: &StaticSecret,
) -> Result<std::time::Duration> {
    let max_wait = scheduler_interval();
    let now = renewal::verifier_now().unix_timestamp();
    let conn = tinycloud.connection();
    let read_conn = tinycloud.read_connection();
    // Paused node-wide: issue nothing and log nothing; the stamp transaction
    // re-checks the switch, so a pause landing mid-pass also stops stamps.
    if renewal::renewal_switch(conn)
        .await
        .map_err(|_| SwitchUnavailable)?
        .paused
    {
        return Ok(max_wait);
    }
    let identity = tinycloud
        .renewal_identity()
        .ok_or_else(|| anyhow!("node renewal identity is not initialized"))?;
    let (signer, verification_method) = renewal_invocation_signer(secret)?;
    let earliest_due_at = std::sync::Mutex::new(None::<i64>);
    let mut seen_leases =
        std::collections::HashSet::<(tinycloud_core::hash::Hash, tinycloud_core::hash::Hash)>::new(
        );
    let mut use_primary = !tinycloud.has_separate_read_pool();
    let mut cursor: Option<renewal::RenewalCandidateCursor> = None;

    loop {
        let (page, next_cursor) = if use_primary {
            renewal::active_lease_candidates_page(
                conn,
                identity,
                cursor.as_ref(),
                renewal::DEFAULT_RENEWAL_PAGE_SIZE,
            )
            .await?
        } else {
            match renewal::active_lease_candidates_page(
                read_conn,
                identity,
                cursor.as_ref(),
                renewal::DEFAULT_RENEWAL_PAGE_SIZE,
            )
            .await
            {
                Ok(res) => res,
                Err(_) => {
                    use_primary = true;
                    ::tracing::info!(
                        event = "renewal_discovery_replica_fallback",
                        "renewal candidate discovery failed on read pool; falling back to primary"
                    );
                    renewal::active_lease_candidates_page(
                        conn,
                        identity,
                        cursor.as_ref(),
                        renewal::DEFAULT_RENEWAL_PAGE_SIZE,
                    )
                    .await?
                }
            }
        };
        if page.is_empty() {
            break;
        }
        process_candidate_page(
            tinycloud,
            identity,
            now,
            page,
            &signer,
            &verification_method,
            &earliest_due_at,
            &mut seen_leases,
        )
        .await;
        match next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    // When discovery ran against a separate read replica, perform a bounded
    // Primary deadline sweep so newly created or `<600s` leases due within the
    // scheduler horizon are never delayed by replica lag.
    if tinycloud.has_separate_read_pool() && !use_primary {
        let primary_due = renewal::active_due_candidates_on_primary(
            conn,
            identity,
            now,
            max_wait.as_secs().max(1),
            renewal::DEFAULT_RENEWAL_PAGE_SIZE,
        )
        .await?;
        if !primary_due.is_empty() {
            process_candidate_page(
                tinycloud,
                identity,
                now,
                primary_due,
                &signer,
                &verification_method,
                &earliest_due_at,
                &mut seen_leases,
            )
            .await;
        }
    }

    let next_wait = match *earliest_due_at.lock().unwrap() {
        Some(due_at) if due_at > now => std::time::Duration::from_secs((due_at - now) as u64)
            .max(MIN_SCHEDULER_WAIT.min(max_wait))
            .min(max_wait),
        Some(_) => MIN_SCHEDULER_WAIT.min(max_wait),
        None => max_wait,
    };
    Ok(next_wait)
}

#[allow(clippy::too_many_arguments)]
async fn process_candidate_page(
    tinycloud: &crate::TinyCloud,
    identity: &renewal::RenewalNodeIdentity,
    now: i64,
    page: Vec<renewal::RenewalLeaseCandidate>,
    signer: &JWK,
    verification_method: &str,
    earliest_due_at: &std::sync::Mutex<Option<i64>>,
    seen_leases: &mut std::collections::HashSet<(
        tinycloud_core::hash::Hash,
        tinycloud_core::hash::Hash,
    )>,
) {
    let conn = tinycloud.connection();
    let mut by_original = std::collections::BTreeMap::<
        tinycloud_core::hash::Hash,
        Vec<renewal::RenewalLeaseCandidate>,
    >::new();
    for candidate in page {
        if !seen_leases.insert((candidate.original_hash, candidate.lease_hash)) {
            continue;
        }
        if candidate.record.state != "active"
            || candidate.record.renewer_did != identity.renewer_did
        {
            continue;
        }
        by_original
            .entry(candidate.original_hash)
            .or_default()
            .push(candidate);
    }

    // Split out leases that have a stamp hint strictly outside the renewal
    // horizon so Primary is queried only for leases due (or without a hint).
    let mut primary_candidates = Vec::new();
    let mut check_ids = Vec::new();
    for (_, mut group) in by_original {
        group.sort_by(|a, b| a.record.lease_cid.cmp(&b.record.lease_cid));
        for candidate in group {
            if let Some(hint_end) = candidate.latest_stamp_end {
                if !due_for_renewal(now, hint_end, candidate.record.period_seconds)
                    && candidate.record.lease_expiry > now
                {
                    let lead = (candidate.record.period_seconds / 2)
                        .max(1)
                        .min(i64::MAX as u64) as i64;
                    record_earliest_due(earliest_due_at, hint_end.saturating_sub(lead));
                    continue;
                }
            }
            check_ids.push(candidate.original_hash);
            check_ids.push(candidate.lease_hash);
            primary_candidates.push(candidate);
        }
    }
    if primary_candidates.is_empty() {
        return;
    }

    // One batched Primary chain-revocation check per page.
    let revoked = match renewal::revoked_chains_batch(conn, &check_ids).await {
        Ok(revoked) => revoked,
        Err(_) => {
            ::tracing::warn!(
                event = "renewal_scheduler_batch_revocation_check_failed",
                code = "renewal_db_unavailable",
                "internal renewal scheduler pass failed"
            );
            record_earliest_due(
                earliest_due_at,
                now.saturating_add(MIN_SCHEDULER_WAIT.as_secs() as i64),
            );
            return;
        }
    };

    let mut per_original =
        std::collections::BTreeMap::<tinycloud_core::hash::Hash, LeaseRecord>::new();
    let mut ambiguous = std::collections::HashSet::<tinycloud_core::hash::Hash>::new();
    for candidate in primary_candidates {
        if revoked.contains(&candidate.original_hash) || revoked.contains(&candidate.lease_hash) {
            continue;
        }
        if per_original.contains_key(&candidate.original_hash) {
            ambiguous.insert(candidate.original_hash);
            continue;
        }
        per_original.insert(candidate.original_hash, candidate.record);
    }
    let leases: Vec<LeaseRecord> = per_original
        .into_iter()
        .filter_map(|(orig, lease)| (!ambiguous.contains(&orig)).then_some(lease))
        .collect();

    for_each_scheduled_lease(leases, |lease| async move {
        let lead = (lease.period_seconds / 2).max(1).min(i64::MAX as u64) as i64;
        let end = match renewal::effective_end(
            conn,
            &lease.original_cid,
            &lease.lease_cid,
            now,
            identity,
        )
        .await
        {
            Ok(Some(end)) => end,
            Ok(None) => return Ok(()),
            Err(error) => {
                if !is_expected_skip_error(&error) {
                    record_earliest_due(
                        earliest_due_at,
                        now.saturating_add(MIN_SCHEDULER_WAIT.as_secs() as i64),
                    );
                }
                return Err(error.into());
            }
        };
        if !due_for_renewal(now, end, lease.period_seconds) {
            record_earliest_due(earliest_due_at, end.saturating_sub(lead));
            return Ok(());
        }
        let (signed, replay_expires_at) =
            build_scheduled_invocation(&lease, signer, verification_method, now)?;
        let encoded = signed.encode()?;
        let event = Invocation::from_header_ser::<TinyCloudInvocation>(&encoded)
            .map_err(|error| anyhow!("{error:?}"))?;
        let replay_hash = event.content_hash();
        let issue = StampIssue {
            invocation: event.0,
            original_cid: lease.original_cid,
            lease_cid: lease.lease_cid,
            replay_hash,
            replay_expires_at,
        };
        match tinycloud.issue_renewal_stamp(issue).await {
            Ok(record) => {
                record_earliest_due(earliest_due_at, record.new_end.saturating_sub(lead));
                Ok(())
            }
            Err(error) => {
                if !is_expected_skip_error(&error) {
                    record_earliest_due(
                        earliest_due_at,
                        now.saturating_add(MIN_SCHEDULER_WAIT.as_secs() as i64),
                    );
                }
                Err(error.into())
            }
        }
    })
    .await;
}

fn is_expected_skip_error(error: &RenewalStoreError) -> bool {
    matches!(
        error,
        RenewalStoreError::LeaseUnavailable
            | RenewalStoreError::IdentityEpoch
            | RenewalStoreError::Paused
            | RenewalStoreError::SessionRetired(_)
    )
}

async fn for_each_scheduled_lease<F, Fut>(leases: Vec<LeaseRecord>, mut process: F)
where
    F: FnMut(LeaseRecord) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    for lease in leases {
        let lease_cid = lease.lease_cid.clone();
        if let Err(error) = process(lease).await {
            let expected_skip = error
                .downcast_ref::<RenewalStoreError>()
                .is_some_and(|error| {
                    matches!(
                        error,
                        RenewalStoreError::LeaseUnavailable
                            | RenewalStoreError::IdentityEpoch
                            | RenewalStoreError::Paused
                            | RenewalStoreError::SessionRetired(_)
                    )
                });
            if expected_skip {
                ::tracing::debug!(
                    event = "renewal_scheduler_lease_skipped",
                    lease_cid = %lease_cid,
                );
            } else {
                ::tracing::warn!(
                    event = "renewal_scheduler_lease_failed",
                    lease_cid = %lease_cid,
                );
            }
        }
    }
}

#[cfg(test)]
mod scheduler_tests {
    use super::{build_scheduled_invocation, due_for_renewal, renewal_invocation_signer};
    use tinycloud_core::{
        keys::StaticSecret,
        renewal::{LeaseRecord, RenewalStoreError},
        util::InvocationInfo,
    };

    #[derive(Clone, Default)]
    struct CapturedLog(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLog {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLog {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn scheduler_logs_expected_skips_and_failures_with_only_lease_cid() {
        let captured = CapturedLog::default();
        let _subscriber = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .json()
                .with_writer(captured.clone())
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .finish(),
        );
        let lease_cid = "bafkr4ignh3iowa5gysgegtuosa62pdkw6mpvrhsr3umjey5x2zo4fvjgqq";
        let cases = [
            ("unavailable", "renewal_scheduler_lease_skipped", "DEBUG"),
            ("old-epoch", "renewal_scheduler_lease_skipped", "DEBUG"),
            ("unexpected", "renewal_scheduler_lease_failed", "WARN"),
        ];
        let leases = cases
            .iter()
            .map(|(original_cid, _, _)| LeaseRecord {
                original_cid: (*original_cid).to_owned(),
                lease_cid: lease_cid.to_owned(),
                grantor: "did:key:owner".to_owned(),
                renewer_did: "did:key:renewer".to_owned(),
                renewer_epoch: 1,
                lease_expiry: 2_000,
                period_seconds: 30,
                state: "active".to_owned(),
                generation: 1,
            })
            .collect();
        super::for_each_scheduled_lease(leases, |lease| async move {
            let error = match lease.original_cid.as_str() {
                "unavailable" => anyhow::Error::new(RenewalStoreError::LeaseUnavailable),
                "old-epoch" => anyhow::Error::new(RenewalStoreError::IdentityEpoch),
                _ => anyhow::anyhow!("private error detail"),
            };
            Err(error)
        })
        .await;

        let output = captured.0.lock().unwrap().clone();
        let output = String::from_utf8(output).expect("captured logs are UTF-8");
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).expect("log event is JSON"))
            .collect();
        assert_eq!(events.len(), cases.len(), "{output}");
        for (event, (_, expected_event, expected_level)) in events.iter().zip(cases) {
            assert_eq!(event["level"], expected_level);
            assert_eq!(
                event["fields"],
                serde_json::json!({
                    "event": expected_event,
                    "lease_cid": lease_cid,
                })
            );
        }
    }

    #[test]
    fn scheduler_builds_a_single_lease_bound_renewal_invocation() -> anyhow::Result<()> {
        let secret = StaticSecret::new(vec![0x73; 32]).unwrap();
        let expected_renewer_did = secret.renewal_did();
        let (signer, verification_method) = renewal_invocation_signer(&secret)?;
        let lease = LeaseRecord {
            original_cid: "bafkr4ibdtwxhoauccwuknmf7cd5m3o74rwek7al4wgs33ecoygubpmour4".to_owned(),
            lease_cid: "bafkr4ignh3iowa5gysgegtuosa62pdkw6mpvrhsr3umjey5x2zo4fvjgqq".to_owned(),
            grantor: "did:key:owner".to_owned(),
            renewer_did: expected_renewer_did.clone(),
            renewer_epoch: 7,
            lease_expiry: 2_000,
            period_seconds: 30,
            state: "active".to_owned(),
            generation: 1,
        };
        let (signed, expiry) =
            build_scheduled_invocation(&lease, &signer, &verification_method, 1_000)?;
        let info = InvocationInfo::try_from(signed)?;
        assert_eq!(info.invoker, expected_renewer_did);
        let fragment = lease.renewer_did.rsplit_once(':').unwrap().1;
        assert_eq!(
            verification_method,
            format!("{}#{fragment}", lease.renewer_did)
        );
        assert_eq!(info.parents.len(), 1);
        assert_eq!(info.parents[0].to_string(), lease.lease_cid);
        assert_eq!(info.capabilities.len(), 1);
        assert_eq!(
            info.capabilities[0].ability.as_ref().as_ref(),
            "tinycloud.delegation/renew"
        );
        assert_eq!(
            info.capabilities[0].resource.to_string(),
            format!("urn:cid:{}", lease.original_cid)
        );
        assert_eq!(expiry, 1_300);

        Ok(())
    }

    #[test]
    fn renewal_invocation_did_matches_jwk_multicodec_public_key() -> anyhow::Result<()> {
        use tinycloud_auth::{ipld_core::cid::multibase, ssi::jwk::Params};

        let secret = StaticSecret::new(vec![0x73; 32]).expect("fixed test secret is valid");
        let (jwk, _) = renewal_invocation_signer(&secret)?;
        let Params::OKP(params) = jwk.params else {
            panic!("renewal invocation key must be an OKP");
        };
        assert_eq!(params.curve, "Ed25519");
        let mut multicodec_public_key = vec![0xed, 0x01];
        multicodec_public_key.extend_from_slice(&params.public_key.0);
        let jwk_did = format!(
            "did:key:{}",
            multibase::encode(multibase::Base::Base58Btc, multicodec_public_key)
        );

        assert_eq!(jwk_did, secret.renewal_did());
        Ok(())
    }

    #[test]
    fn scheduler_waits_until_half_of_the_signed_period_remains() {
        assert!(!due_for_renewal(100, 116, 30));
        assert!(due_for_renewal(100, 115, 30));
        assert!(due_for_renewal(100, 101, 30));
        assert!(!due_for_renewal(100, 102, 1));
        assert!(due_for_renewal(100, 100, 1));
    }
    #[test]
    fn failed_passes_log_fixed_codes_never_database_text() {
        use super::{tick_failure_code, SwitchUnavailable};
        use tinycloud_core::sea_orm::DbErr;
        let sql = || DbErr::Custom("SELECT paused FROM renewal_switch WHERE id = 1".to_owned());
        assert_eq!(
            tick_failure_code(&anyhow::Error::new(SwitchUnavailable)),
            "renewal_switch_unavailable"
        );
        assert_eq!(
            tick_failure_code(&anyhow::Error::new(RenewalStoreError::Db(sql()))),
            "renewal_db_unavailable"
        );
        assert_eq!(
            tick_failure_code(&anyhow::Error::new(sql())),
            "renewal_db_unavailable"
        );
        assert_eq!(
            tick_failure_code(&anyhow::anyhow!("node renewal identity is not initialized")),
            "renewal_tick_failed"
        );
    }

    #[tokio::test]
    async fn scheduler_continues_after_a_lease_failure() {
        let lease = |original_cid: &str| LeaseRecord {
            original_cid: original_cid.to_owned(),
            lease_cid: "lease".to_owned(),
            grantor: "did:key:owner".to_owned(),
            renewer_did: "did:key:renewer".to_owned(),
            renewer_epoch: 1,
            lease_expiry: 2_000,
            period_seconds: 30,
            state: "active".to_owned(),
            generation: 1,
        };
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        super::for_each_scheduled_lease(vec![lease("bad"), lease("later")], {
            let seen = std::sync::Arc::clone(&seen);
            move |lease| {
                let seen = std::sync::Arc::clone(&seen);
                async move {
                    let fails = lease.original_cid == "bad";
                    seen.lock().unwrap().push(lease.original_cid);
                    if fails {
                        anyhow::bail!("invalid ancestor chain");
                    }
                    Ok(())
                }
            }
        })
        .await;
        assert_eq!(*seen.lock().unwrap(), ["bad", "later"]);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        new_end, period_seconds, validate_stamp_end, verify_stamp_signature, OriginalFormat,
        RenewalSigner, RENEWER_KEY_CONTEXT, STAMP_DOMAIN,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use tinycloud_core::keys::{Secrets, StaticSecret};

    #[test]
    fn frozen_domain_and_key_context_are_literal_contracts() {
        assert_eq!(STAMP_DOMAIN, "tinycloud/node/renewal-stamp/v1");
        assert_eq!(RENEWER_KEY_CONTEXT, b"tinycloud/node/renewer/v1");
    }

    #[test]
    fn period_uses_only_signed_original_anchor_and_cacao_issued_at_fallback() {
        assert_eq!(
            period_seconds(
                1_702_592_000,
                Some(1_700_000_000),
                None,
                OriginalFormat::Ucan
            )
            .unwrap(),
            2_592_000
        );
        assert_eq!(
            period_seconds(
                1_702_592_000,
                None,
                Some(1_700_000_000),
                OriginalFormat::Cacao
            )
            .unwrap(),
            2_592_000
        );
        assert!(period_seconds(
            1_702_592_000,
            None,
            Some(1_700_000_000),
            OriginalFormat::Ucan
        )
        .is_err());
        assert!(period_seconds(
            1_700_000_000,
            Some(1_700_000_000),
            None,
            OriginalFormat::Ucan
        )
        .is_err());
    }

    #[test]
    fn new_end_is_bounded_by_every_ancestor_as_well_as_lease_and_period() {
        let now = 1_702_000_000;
        let period = 2_592_000;
        let lease_expiry = 1_731_536_000;
        let ancestor_end = now + 100_000;
        assert_eq!(
            new_end(now, period, lease_expiry, &[ancestor_end]).unwrap(),
            ancestor_end
        );
        assert!(new_end(now, 0, lease_expiry, &[]).is_err());
    }

    #[test]
    fn stamp_bounds_are_checked_at_creation_and_acceptance() {
        let stamp_end = 1_702_100_000;
        let now = 1_702_000_000;
        let period = 2_592_000;
        assert!(
            validate_stamp_end(stamp_end, now, period, 1_731_536_000, &[1_702_200_000]).is_ok()
        );
        assert!(
            validate_stamp_end(stamp_end, now, period, 1_702_050_000, &[1_702_200_000]).is_err()
        );
        assert!(
            validate_stamp_end(stamp_end, now, period, 1_731_536_000, &[1_702_050_000]).is_err()
        );
        assert!(validate_stamp_end(now + period + 1, now, period, 1_731_536_000, &[]).is_err());
    }

    #[test]
    fn renewal_signer_is_the_lease_audience_key_not_the_stable_node_identity_key() {
        let node = StaticSecret::new(vec![0x42; 32]).unwrap();
        let signer = RenewalSigner::from_seed(node.renewal_seed().unwrap(), node.node_did(), 1);
        let (bytes, signature, _) = signer
            .sign_stamp("original", "lease", 1, "lease", "2024-01-12T22:13:20Z")
            .unwrap();
        assert_eq!(
            signer.public_key(),
            node.renewal_keypair()
                .public()
                .try_into_ed25519()
                .unwrap()
                .to_bytes()
        );
        verify_stamp_signature(&bytes, &signature, &signer.public_key()).unwrap();
        let node_public = node
            .node_keypair()
            .public()
            .try_into_ed25519()
            .unwrap()
            .to_bytes();
        assert!(verify_stamp_signature(&bytes, &signature, &node_public).is_err());
    }

    #[test]
    fn wrong_audience_key_rejects_a_stamp_signed_by_the_renewer() {
        let renewer = SigningKey::from_bytes(&[0x33; 32]);
        let node = SigningKey::from_bytes(&[0x44; 32]);
        let bytes = b"canonical renewal stamp bytes";
        let signature = renewer.sign(bytes);
        assert!(verify_stamp_signature(
            bytes,
            &signature.to_bytes(),
            &renewer.verifying_key().to_bytes()
        )
        .is_ok());
        assert!(verify_stamp_signature(
            bytes,
            &signature.to_bytes(),
            &node.verifying_key().to_bytes()
        )
        .is_err());
    }
}

#[cfg(test)]
#[path = "renewal_pr3_tests.rs"]
mod renewal_pr3_tests;
