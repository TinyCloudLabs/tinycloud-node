//! High-level actions invoked by the CLI: `enable`, `disable`, `status`,
//! `renew`, `start-url`, `wait-auth`, `auth`, `revoke`.
//!
//! These functions:
//!   1. Resolve the node identity via the `KeyProvider` (the CLI links the
//!      KeyProvider library in-process and holds secret material only long
//!      enough to sign OpenKey node proofs and compact UCAN invocations).
//!   2. Ensure an active OpenKey delegation (`dataPath/link/auth.json`) via
//!      `tinycloud.link`.
//!   3. Enumerate current LAN IPs and execute UCAN-authenticated `/v1/names`
//!      and `/v1/certs` requests.
//!   4. Persist `state.json`, `auth.json`, and TLS material under
//!      `dataPath/link/`.
use anyhow::{anyhow, Result};
use serde::Serialize;
use std::path::Path;
use std::time::{Duration, Instant};
use tinycloud_core::keys::Keypair;

use crate::link::{
    auth::{self, DelegationStatus},
    client::{CertIssuanceResponse, LinkClient},
    csr, ip,
    state::{self, LinkAuthState, LinkPaths, LinkState, StateLock},
    LinkError, DEFAULT_BIND_ADDR,
};
use crate::node_control::key_provider::{self, IdentityPurpose};

pub const DEFAULT_WAIT_TIMEOUT_SECS: u64 = auth::START_REQUEST_LIFETIME_SECS;
const AUTH_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Args for `link enable`.
#[derive(Debug, Clone, Default)]
pub struct EnableArgs {
    pub name: Option<String>,
    pub service_url: Option<String>,
    pub bind: Option<String>,
    pub days: Option<u16>,
    pub no_wait: bool,
}

/// Args for `link start-url`.
#[derive(Debug, Clone, Default)]
pub struct StartUrlArgs {
    pub name: Option<String>,
    pub days: Option<u16>,
    pub renew: bool,
    pub service_url: Option<String>,
}

/// Args for `link wait-auth`.
#[derive(Debug, Clone, Default)]
pub struct WaitAuthArgs {
    pub service_url: Option<String>,
    pub previous_cid: Option<String>,
    pub timeout_secs: Option<u64>,
}

/// Args for `link auth`.
#[derive(Debug, Clone, Default)]
pub struct AuthArgs {
    pub name: Option<String>,
    pub days: Option<u16>,
    pub renew: bool,
    pub no_wait: bool,
    pub timeout_secs: Option<u64>,
    pub service_url: Option<String>,
}

/// Args for `link revoke`.
#[derive(Debug, Clone, Default)]
pub struct RevokeArgs {
    pub service_url: Option<String>,
}

/// JSON emitted from `link enable`, `link renew`, `link disable`, and `link status`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkStatusReport {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    pub link_listener: LinkListenerState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation_cid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation_expires_at: Option<String>,
    pub delegation_status: DelegationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_code: Option<String>,
}

/// JSON emitted from `link start-url`.
///
/// `already_approved` is true when `--renew` is not set and `auth.json` holds a
/// usable delegation for `(service_url, node_did)`; callers can skip the
/// browser approval. The `delegation_*` / `owner_did` fields describe the
/// matching delegation (if any) so `--renew` callers can pass its CID to
/// `link wait-auth --previous-cid`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartUrlReport {
    pub already_approved: bool,
    pub start_url: String,
    pub node_did: String,
    pub node_code: String,
    pub service_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days: Option<u16>,
    pub renew: bool,
    pub expires_in_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation_cid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation_expires_at: Option<String>,
    pub delegation_status: DelegationStatus,
}

/// JSON emitted from `link auth` and `link wait-auth`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkAuthReport {
    pub authorized: bool,
    pub service_url: String,
    pub node_did: String,
    pub node_code: String,
    pub delegation_cid: String,
    pub owner_did: String,
    pub issued_at: String,
    pub delegation_expires_at: String,
    pub tos_version: String,
    pub delegation_status: DelegationStatus,
}

/// JSON emitted from `link revoke`. Revoking releases the claimed name,
/// revokes the delegation, and removes all local link and tunnel state, so the
/// node reports `enabled: false` and `delegationStatus: "missing"` afterwards.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeReport {
    pub revoked: bool,
    pub enabled: bool,
    pub service_url: String,
    pub node_did: String,
    pub node_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation_cid: Option<String>,
    pub delegation_status: DelegationStatus,
}

/// The observed state of the LAN TLS terminator.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum LinkListenerState {
    /// Link is not enabled — the LAN listener is intentionally absent.
    Disabled,
    /// Link is enabled but the listener has not been observed running yet
    /// (typically because `serve` is not running). It will start on next boot.
    Stopped,
    /// The LAN terminator is bound and accepting connections.
    Running,
}

fn resolve_node_signing_identity(
    keys: Option<&crate::config::KeysConfig>,
    data_root: &Path,
) -> Result<(String, Keypair)> {
    let identity_state =
        key_provider::resolve_identity_state(keys, data_root, IdentityPurpose::Backup)?;
    let secret = identity_state
        .secret
        .ok_or_else(|| anyhow!("node identity is not ready"))?;
    let node_did = identity_state
        .node_did
        .ok_or_else(|| anyhow!("node identity is not ready"))?;
    let keypair = secret.node_keypair();
    Ok((node_did, keypair))
}

fn resolve_effective_service_url(
    override_url: Option<String>,
    existing_state: Option<&LinkState>,
    existing_auth: Option<&LinkAuthState>,
) -> String {
    override_url
        .or_else(|| existing_state.map(|s| s.service_url.clone()))
        .or_else(|| existing_auth.map(|a| a.service_url.clone()))
        .unwrap_or_else(state::default_service_url)
}

fn auth_matches(auth_state: &LinkAuthState, service_url: &str, node_did: &str) -> bool {
    auth::normalize_service_url(&auth_state.service_url) == auth::normalize_service_url(service_url)
        && auth_state.node_did == node_did
}

fn print_authorization_prompt(start_url: &str, node_did: &str) {
    let code = auth::node_code(node_did);
    eprintln!();
    eprintln!("Open this URL to authorize this node with tinycloud.link:");
    eprintln!("  {start_url}");
    eprintln!("Verification code: {code}");
    eprintln!();
}

/// Ensure an active, unexpired `LinkAuthState` exists for `(service_url, node_did)`.
///
/// Checks `auth.json` first, then `GET /api/v1/nodes/{did}/delegation`. If no
/// valid delegation exists (or `renew` is true), builds a signed
/// `start-request/v1` URL, prints the verification prompt + `XXXX-XXXX-XXXX`
/// code to `stderr`, and either returns `DelegationRequired` (`no_wait`) or
/// polls until approved.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ensure_valid_auth(
    paths: &LinkPaths,
    existing_client: Option<&LinkClient>,
    keypair: &Keypair,
    node_did: &str,
    service_url: &str,
    name: Option<&str>,
    days: Option<u16>,
    renew: bool,
    no_wait: bool,
    timeout: Duration,
) -> Result<LinkAuthState> {
    let mut previous_cid: Option<String> = None;

    if !renew {
        if let Some(existing) = state::read_auth_state(paths)? {
            if auth::is_auth_usable(&existing, service_url, node_did) {
                return Ok(existing);
            }
        }
    }

    let owned_client;
    let client = match existing_client {
        Some(client) => client,
        None => {
            owned_client = LinkClient::new(service_url.to_string()).map_err(anyhow::Error::from)?;
            &owned_client
        }
    };

    if !renew {
        if let Some(resp) = client
            .get_delegation(node_did)
            .map_err(anyhow::Error::from)?
        {
            let candidate = resp.into_auth_state(service_url);
            if !auth::is_auth_expired(&candidate) {
                state::write_auth_state(paths, &candidate)?;
                return Ok(candidate);
            }
            previous_cid = Some(candidate.delegation_cid);
        }
    } else {
        previous_cid = client
            .get_delegation(node_did)
            .map_err(anyhow::Error::from)?
            .map(|r| r.cid)
            .or_else(|| {
                state::read_auth_state(paths)
                    .ok()
                    .flatten()
                    .filter(|a| auth_matches(a, service_url, node_did))
                    .map(|a| a.delegation_cid)
            });
    }

    let days = days.map(auth::clamp_delegation_days);
    let start_req = auth::sign_node_proof(
        keypair,
        node_did,
        auth::START_REQUEST_TYPE,
        auth::START_REQUEST_LIFETIME_SECS,
    )
    .map_err(anyhow::Error::from)?;
    let start_url = auth::build_start_url(service_url, node_did, &start_req, name, days, renew)
        .map_err(anyhow::Error::from)?;
    print_authorization_prompt(&start_url, node_did);

    if no_wait {
        let code = auth::node_code(node_did);
        return Err(anyhow!(LinkError::DelegationRequired {
            start_url: Some(start_url),
            message: format!("open authorization URL (verification code {code})"),
        }));
    }

    poll_for_delegation(
        paths,
        client,
        node_did,
        service_url,
        previous_cid.as_deref(),
        timeout,
    )
}

fn poll_for_delegation(
    paths: &LinkPaths,
    client: &LinkClient,
    node_did: &str,
    service_url: &str,
    previous_cid: Option<&str>,
    timeout: Duration,
) -> Result<LinkAuthState> {
    let deadline = Instant::now() + timeout;
    loop {
        match client.get_delegation(node_did) {
            Ok(Some(resp)) => {
                let is_new = previous_cid != Some(resp.cid.as_str());
                let candidate = resp.into_auth_state(service_url);
                if is_new && !auth::is_auth_expired(&candidate) {
                    state::write_auth_state(paths, &candidate)?;
                    return Ok(candidate);
                }
            }
            Ok(None) => {}
            Err(LinkError::RateLimited { retry_after, .. }) => {
                let secs = retry_after
                    .as_deref()
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(2)
                    .max(1);
                let now = Instant::now();
                if now >= deadline {
                    return Err(anyhow!(LinkError::ApprovalTimeout));
                }
                std::thread::sleep(Duration::from_secs(secs).min(deadline - now));
                continue;
            }
            Err(err) => return Err(anyhow!(err)),
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(anyhow!(LinkError::ApprovalTimeout));
        }
        std::thread::sleep(AUTH_POLL_INTERVAL.min(deadline - now));
    }
}

/// Resolve an existing valid delegation from `auth.json` or `GET /delegation`
/// without starting an interactive approval flow (used by `renew` and `disable`).
fn resolve_non_interactive_auth(
    paths: &LinkPaths,
    client: &LinkClient,
    service_url: &str,
    node_did: &str,
) -> Result<LinkAuthState> {
    let local_auth = state::read_auth_state(paths)?;
    if let Some(existing) = local_auth.as_ref() {
        if auth::is_auth_usable(existing, service_url, node_did) {
            return Ok(existing.clone());
        }
    }

    if let Some(resp) = client
        .get_delegation(node_did)
        .map_err(anyhow::Error::from)?
    {
        let candidate = resp.into_auth_state(service_url);
        if !auth::is_auth_expired(&candidate) {
            state::write_auth_state(paths, &candidate)?;
            return Ok(candidate);
        }
        return Err(anyhow!(LinkError::DelegationExpired));
    }

    if local_auth.is_some() {
        return Err(anyhow!(LinkError::DelegationExpired));
    }

    Err(anyhow!(LinkError::DelegationRequired {
        start_url: None,
        message: "node has no active delegation — run `tinycloud-node node link auth`".to_string(),
    }))
}

fn sync_refreshed_auth(paths: &LinkPaths, previous_cid: &str, auth: &LinkAuthState) -> Result<()> {
    if auth.delegation_cid != previous_cid {
        state::write_auth_state(paths, auth)?;
    }
    Ok(())
}

pub fn start_url(
    data_root: &Path,
    keys: Option<&crate::config::KeysConfig>,
    args: StartUrlArgs,
) -> Result<StartUrlReport> {
    let paths = LinkPaths::from_data_root(data_root);
    let existing_state = state::read_state(&paths)?;
    let existing_auth = state::read_auth_state(&paths)?;
    let (node_did, keypair) = resolve_node_signing_identity(keys, data_root)?;

    let name = args
        .name
        .map(|raw| crate::link::normalize_name_label(&raw))
        .transpose()
        .map_err(anyhow::Error::from)?;
    let days = args.days.map(auth::clamp_delegation_days);
    let service_url = resolve_effective_service_url(
        args.service_url,
        existing_state.as_ref(),
        existing_auth.as_ref(),
    );

    let start_req = auth::sign_node_proof(
        &keypair,
        &node_did,
        auth::START_REQUEST_TYPE,
        auth::START_REQUEST_LIFETIME_SECS,
    )
    .map_err(anyhow::Error::from)?;
    let start_url = auth::build_start_url(
        &service_url,
        &node_did,
        &start_req,
        name.as_deref(),
        days,
        args.renew,
    )
    .map_err(anyhow::Error::from)?;

    let mut matching_auth = existing_auth.filter(|a| auth_matches(a, &service_url, &node_did));
    if args.renew && matching_auth.is_none() {
        // Renewal callers need the current delegation CID for
        // `wait-auth --previous-cid`; look it up on the service when
        // `auth.json` does not have it. Best-effort: the start URL is valid
        // either way.
        matching_auth = LinkClient::new(service_url.clone())
            .ok()
            .and_then(|client| client.get_delegation(&node_did).ok().flatten())
            .map(|resp| resp.into_auth_state(&service_url));
    }
    let already_approved = !args.renew
        && matching_auth
            .as_ref()
            .is_some_and(|a| auth::is_auth_usable(a, &service_url, &node_did));
    let link_name = name
        .clone()
        .or_else(|| existing_state.as_ref().map(|s| s.name.clone()));

    Ok(StartUrlReport {
        already_approved,
        start_url,
        node_code: auth::node_code(&node_did),
        node_did,
        service_url,
        name,
        link_name,
        days,
        renew: args.renew,
        expires_in_secs: auth::START_REQUEST_LIFETIME_SECS,
        delegation_cid: matching_auth.as_ref().map(|a| a.delegation_cid.clone()),
        owner_did: matching_auth.as_ref().map(|a| a.root_did.clone()),
        delegation_expires_at: matching_auth.as_ref().map(|a| a.expires_at.clone()),
        delegation_status: auth::delegation_status(matching_auth.as_ref()),
    })
}

pub fn wait_auth(
    data_root: &Path,
    keys: Option<&crate::config::KeysConfig>,
    args: WaitAuthArgs,
) -> Result<LinkAuthReport> {
    let paths = LinkPaths::from_data_root(data_root);
    let existing_state = state::read_state(&paths)?;
    let existing_auth = state::read_auth_state(&paths)?;
    let (node_did, _keypair) = resolve_node_signing_identity(keys, data_root)?;

    let service_url = resolve_effective_service_url(
        args.service_url,
        existing_state.as_ref(),
        existing_auth.as_ref(),
    );
    let client = LinkClient::new(service_url.clone()).map_err(anyhow::Error::from)?;
    let timeout = Duration::from_secs(args.timeout_secs.unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS));

    let auth_state = poll_for_delegation(
        &paths,
        &client,
        &node_did,
        &service_url,
        args.previous_cid.as_deref(),
        timeout,
    )?;
    Ok(auth_report(&auth_state))
}

pub fn auth(
    data_root: &Path,
    keys: Option<&crate::config::KeysConfig>,
    args: AuthArgs,
) -> Result<LinkAuthReport> {
    let paths = LinkPaths::from_data_root(data_root);
    let existing_state = state::read_state(&paths)?;
    let existing_auth = state::read_auth_state(&paths)?;
    let (node_did, keypair) = resolve_node_signing_identity(keys, data_root)?;

    let name = args
        .name
        .map(|raw| crate::link::normalize_name_label(&raw))
        .transpose()
        .map_err(anyhow::Error::from)?;
    let service_url = resolve_effective_service_url(
        args.service_url,
        existing_state.as_ref(),
        existing_auth.as_ref(),
    );
    let timeout = Duration::from_secs(args.timeout_secs.unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS));

    let auth_state = ensure_valid_auth(
        &paths,
        None,
        &keypair,
        &node_did,
        &service_url,
        name.as_deref(),
        args.days,
        args.renew,
        args.no_wait,
        timeout,
    )?;
    Ok(auth_report(&auth_state))
}

pub fn revoke(
    data_root: &Path,
    keys: Option<&crate::config::KeysConfig>,
    args: RevokeArgs,
) -> Result<RevokeReport> {
    let paths = LinkPaths::from_data_root(data_root);
    let _lock = StateLock::acquire(&paths)?;

    let existing_state = state::read_state(&paths)?;
    let existing_auth = state::read_auth_state(&paths)?;
    let (node_did, keypair) = resolve_node_signing_identity(keys, data_root)?;

    let service_url = resolve_effective_service_url(
        args.service_url,
        existing_state.as_ref(),
        existing_auth.as_ref(),
    );
    let client = LinkClient::new(service_url.clone()).map_err(anyhow::Error::from)?;

    let matching_local = existing_auth.filter(|a| auth_matches(a, &service_url, &node_did));

    let target_auth = match matching_local {
        Some(local) => Some(local),
        None => client
            .get_delegation(&node_did)
            .map_err(anyhow::Error::from)?
            .map(|resp| resp.into_auth_state(&service_url)),
    };

    let mut delegation_cid = None;
    if let Some(mut auth_state) = target_auth {
        // Release the claimed name while the delegation can still sign for it.
        if let Some(link_state) = existing_state.as_ref() {
            if auth::is_auth_usable(&auth_state, &service_url, &node_did) {
                if let Err(err) = client.delete_name(&keypair, &mut auth_state, &link_state.name) {
                    tracing::debug!(%err, name = %link_state.name, "link revoke: name release skipped");
                }
            }
        }
        delegation_cid = Some(auth_state.delegation_cid.clone());
        match client.revoke_node_delegation(&keypair, &auth_state) {
            Ok(())
            | Err(LinkError::UnexpectedStatus { status: 404, .. })
            | Err(LinkError::DelegationRevoked) => {}
            Err(err) => return Err(anyhow!(err).context("DELETE /api/v1/nodes/{did}/delegation")),
        }
    }

    // Remove the delegation and all local link/tunnel state (`state.json`
    // including `tunnelEnabled`, TLS material, listener/tunnel runtime state)
    // so a restarted `serve` runs neither the LAN listener nor the tunnel.
    state::remove_auth_state(&paths)?;
    state::remove_link_dir(&paths)?;

    Ok(RevokeReport {
        revoked: true,
        enabled: false,
        service_url,
        node_code: auth::node_code(&node_did),
        node_did,
        delegation_cid,
        delegation_status: DelegationStatus::Missing,
    })
}

pub fn enable(
    data_root: &Path,
    keys: Option<&crate::config::KeysConfig>,
    args: EnableArgs,
) -> Result<LinkStatusReport> {
    let paths = LinkPaths::from_data_root(data_root);
    let existing_state = state::read_state(&paths)?;
    let existing_auth = state::read_auth_state(&paths)?;

    let raw_name = match args.name {
        Some(name) => name,
        None => existing_state
            .as_ref()
            .map(|s| s.name.clone())
            .unwrap_or_else(crate::link::generate_name_label),
    };

    // Normalize the name the same way the service does before it is used in
    // anything we sign or embed in the CSR.
    let name = crate::link::normalize_name_label(&raw_name).map_err(anyhow::Error::from)?;

    // Derive the node identity in-process.
    let (node_did, keypair) = resolve_node_signing_identity(keys, data_root)?;

    // Enumerate LAN IPs.
    let lan_ips = ip::discover_lan_ips().map_err(anyhow::Error::from)?;
    let lan_ip_strings = ip::format_lan_ips(&lan_ips);

    let service_url = resolve_effective_service_url(
        args.service_url,
        existing_state.as_ref(),
        existing_auth.as_ref(),
    );
    let bind = args
        .bind
        .or_else(|| existing_state.as_ref().and_then(|s| s.bind.clone()))
        .unwrap_or_else(|| DEFAULT_BIND_ADDR.to_string());

    let client = LinkClient::new(service_url.clone()).map_err(anyhow::Error::from)?;

    // Ensure valid OpenKey delegation before acquiring the state lock or calling
    // /v1/names and /v1/certs.
    let mut auth_state = ensure_valid_auth(
        &paths,
        Some(&client),
        &keypair,
        &node_did,
        &service_url,
        Some(&name),
        args.days,
        false,
        args.no_wait,
        Duration::from_secs(DEFAULT_WAIT_TIMEOUT_SECS),
    )?;

    let _lock = StateLock::acquire(&paths)?;
    let mut link_state = state::read_state(&paths)?
        .unwrap_or_else(|| LinkState::new(name.clone(), service_url.clone(), Some(bind.clone())));
    link_state.name = name.clone();
    link_state.service_url = service_url;
    link_state.bind = Some(bind);

    // Claim the name.
    let prev_cid = auth_state.delegation_cid.clone();
    let claim_res = client.put_name_claim(&keypair, &mut auth_state, &name, &lan_ip_strings);
    sync_refreshed_auth(&paths, &prev_cid, &auth_state)?;
    claim_res.map_err(|err| link_error_context(err, "PUT /v1/names/:name"))?;
    link_state.last_lan_ips = lan_ip_strings;
    state::write_state(&paths, &link_state)?;

    // Issue cert.
    let issuance = request_cert(
        &client,
        &keypair,
        &mut auth_state,
        &name,
        &mut link_state,
        &paths,
    )?;

    build_status(
        &paths,
        &link_state,
        Some(&issuance),
        Some(&auth_state),
        Some(&node_did),
    )
}

pub fn disable(
    data_root: &Path,
    keys: Option<&crate::config::KeysConfig>,
) -> Result<LinkStatusReport> {
    let paths = LinkPaths::from_data_root(data_root);
    let _lock = StateLock::acquire(&paths)?;
    let Some(link_state) = state::read_state(&paths)? else {
        return status_with_keys(data_root, keys);
    };

    let (node_did, keypair) = resolve_node_signing_identity(keys, data_root)?;
    let client = LinkClient::new(link_state.service_url.clone()).map_err(anyhow::Error::from)?;
    let name = link_state.name.clone();

    let delete_result =
        match resolve_non_interactive_auth(&paths, &client, &link_state.service_url, &node_did) {
            Ok(mut auth_state) => {
                let prev_cid = auth_state.delegation_cid.clone();
                let res = client.delete_name(&keypair, &mut auth_state, &name);
                sync_refreshed_auth(&paths, &prev_cid, &auth_state)?;
                match res {
                    Ok(()) | Err(LinkError::UnexpectedStatus { status: 404, .. }) => Ok(()),
                    Err(err) => Err(link_error_context(err, "DELETE /v1/names/:name")),
                }
            }
            Err(err) => Err(err),
        };

    // Clean up local link state regardless of the outcome above while keeping
    // `auth.json` intact (only `link revoke` deletes `auth.json`).
    state::remove_link_dir(&paths)?;

    if let Err(err) = delete_result {
        tracing::warn!(%err, %name, "link disable: service delete failed; local state removed anyway");
        return Err(err);
    }

    disabled_report(&paths, Some(&node_did))
}

fn disabled_report(paths: &LinkPaths, node_did: Option<&str>) -> Result<LinkStatusReport> {
    let auth_state = state::read_auth_state(paths)?;
    let delegation_status = auth::delegation_status(auth_state.as_ref());
    let node_code = auth_state
        .as_ref()
        .map(|a| auth::node_code(&a.node_did))
        .or_else(|| node_did.map(auth::node_code));

    Ok(LinkStatusReport {
        enabled: false,
        link_name: None,
        local_url: None,
        cert_not_after: None,
        service_url: None,
        bind: None,
        link_listener: LinkListenerState::Disabled,
        delegation_cid: auth_state.as_ref().map(|a| a.delegation_cid.clone()),
        owner_did: auth_state.as_ref().map(|a| a.root_did.clone()),
        delegation_expires_at: auth_state.as_ref().map(|a| a.expires_at.clone()),
        delegation_status,
        node_code,
    })
}

pub fn status(data_root: &Path) -> Result<LinkStatusReport> {
    status_with_keys(data_root, None)
}

pub fn status_with_keys(
    data_root: &Path,
    keys: Option<&crate::config::KeysConfig>,
) -> Result<LinkStatusReport> {
    let paths = LinkPaths::from_data_root(data_root);
    let auth_state = state::read_auth_state(&paths)?;
    let probed_node_did = if auth_state.is_none() {
        keys.and_then(|cfg| {
            key_provider::resolve_identity_state(Some(cfg), data_root, IdentityPurpose::Probe)
                .ok()
                .and_then(|s| s.node_did)
        })
    } else {
        None
    };

    let Some(link_state) = state::read_state(&paths)? else {
        return disabled_report(&paths, probed_node_did.as_deref());
    };
    build_status(
        &paths,
        &link_state,
        None,
        auth_state.as_ref(),
        probed_node_did.as_deref(),
    )
}

pub fn renew(
    data_root: &Path,
    keys: Option<&crate::config::KeysConfig>,
) -> Result<LinkStatusReport> {
    let paths = LinkPaths::from_data_root(data_root);
    let _lock = StateLock::acquire(&paths)?;
    let mut link_state = state::read_state(&paths)?.ok_or_else(|| {
        anyhow!("link is not enabled — run `tinycloud-node node link enable <name>`")
    })?;

    let (node_did, keypair) = resolve_node_signing_identity(keys, data_root)?;
    let client = LinkClient::new(link_state.service_url.clone()).map_err(anyhow::Error::from)?;
    let mut auth_state =
        resolve_non_interactive_auth(&paths, &client, &link_state.service_url, &node_did)?;

    // Re-claim if the IP set has changed since the last claim.
    let current_ips = ip::discover_lan_ips().map_err(anyhow::Error::from)?;
    let current_ip_strings = ip::format_lan_ips(&current_ips);
    if current_ip_strings != link_state.last_lan_ips {
        let name = link_state.name.clone();
        let prev_cid = auth_state.delegation_cid.clone();
        let claim_res =
            client.put_name_claim(&keypair, &mut auth_state, &name, &current_ip_strings);
        sync_refreshed_auth(&paths, &prev_cid, &auth_state)?;
        claim_res.map_err(|err| link_error_context(err, "PUT /v1/names/:name"))?;
        link_state.last_lan_ips = current_ip_strings;
        state::write_state(&paths, &link_state)?;
    }

    let name = link_state.name.clone();
    let issuance = request_cert(
        &client,
        &keypair,
        &mut auth_state,
        &name,
        &mut link_state,
        &paths,
    )?;
    build_status(
        &paths,
        &link_state,
        Some(&issuance),
        Some(&auth_state),
        Some(&node_did),
    )
}

/// Request a fresh cert for `name` and persist the resulting key/cert/notAfter.
fn request_cert(
    client: &LinkClient,
    keypair: &Keypair,
    auth_state: &mut LinkAuthState,
    name: &str,
    link_state: &mut LinkState,
    paths: &LinkPaths,
) -> Result<CertIssuanceResponse> {
    let bundle = csr::generate_csr(name).map_err(anyhow::Error::from)?;
    let prev_cid = auth_state.delegation_cid.clone();
    let cert_res = client.post_cert_request(keypair, auth_state, name, &bundle.csr_pem);
    sync_refreshed_auth(paths, &prev_cid, auth_state)?;
    let issuance = cert_res.map_err(|err| link_error_context(err, "POST /v1/certs/:name"))?;

    state::write_tls_material(paths, &bundle.private_key_pem, &issuance.cert_chain_pem)?;
    link_state.cert_not_after = Some(issuance.not_after.clone());
    state::write_state(paths, link_state)?;
    Ok(issuance)
}

fn auth_report(auth_state: &LinkAuthState) -> LinkAuthReport {
    LinkAuthReport {
        authorized: true,
        service_url: auth_state.service_url.clone(),
        node_code: auth::node_code(&auth_state.node_did),
        node_did: auth_state.node_did.clone(),
        delegation_cid: auth_state.delegation_cid.clone(),
        owner_did: auth_state.root_did.clone(),
        issued_at: auth_state.issued_at.clone(),
        delegation_expires_at: auth_state.expires_at.clone(),
        tos_version: auth_state.tos_version.clone(),
        delegation_status: auth::delegation_status(Some(auth_state)),
    }
}

fn build_status(
    _paths: &LinkPaths,
    link_state: &LinkState,
    issuance: Option<&CertIssuanceResponse>,
    auth_state: Option<&LinkAuthState>,
    node_did: Option<&str>,
) -> Result<LinkStatusReport> {
    let bind_port = link_state
        .bind
        .as_deref()
        .and_then(parse_bind_port)
        .unwrap_or(8443);
    let local_url = crate::link::local_url(&link_state.name, bind_port);
    let cert_not_after = issuance
        .map(|iss| iss.not_after.clone())
        .or_else(|| link_state.cert_not_after.clone());
    let delegation_status = auth::delegation_status(auth_state);
    let node_code = auth_state
        .map(|a| auth::node_code(&a.node_did))
        .or_else(|| node_did.map(auth::node_code));

    Ok(LinkStatusReport {
        enabled: true,
        link_name: Some(link_state.name.clone()),
        local_url: Some(local_url),
        cert_not_after,
        service_url: Some(link_state.service_url.clone()),
        bind: link_state.bind.clone(),
        // The CLI can't observe the running serve process; report Stopped and
        // let `service status --json` fill in Running from within `serve`.
        link_listener: LinkListenerState::Stopped,
        delegation_cid: auth_state.map(|a| a.delegation_cid.clone()),
        owner_did: auth_state.map(|a| a.root_did.clone()),
        delegation_expires_at: auth_state.map(|a| a.expires_at.clone()),
        delegation_status,
        node_code,
    })
}

fn parse_bind_port(bind: &str) -> Option<u16> {
    let (_host, port) = bind.rsplit_once(':')?;
    port.parse().ok()
}

fn link_error_context(err: LinkError, ctx: &str) -> anyhow::Error {
    anyhow!(err).context(ctx.to_string())
}

/// Load effective link state (used by `serve` bootstrapping).
pub fn load_state(data_root: &Path) -> Result<Option<LinkState>> {
    let paths = LinkPaths::from_data_root(data_root);
    state::read_state(&paths)
}

/// Read link state alongside the on-disk TLS material for the given data root.
pub fn load_tls_material(data_root: &Path) -> Result<Option<(LinkState, String, String)>> {
    let paths = LinkPaths::from_data_root(data_root);
    let Some(link_state) = state::read_state(&paths)? else {
        return Ok(None);
    };
    let (key_pem, cert_pem) = state::read_tls_material(&paths)?;
    Ok(Some((link_state, key_pem, cert_pem)))
}

/// Convenience for callers that want to derive the LAN bind address from the
/// stored state.
pub fn effective_bind_address(state: &LinkState) -> String {
    state
        .bind
        .clone()
        .unwrap_or_else(|| DEFAULT_BIND_ADDR.to_string())
}

/// The FQDN this node serves under, if link is enabled.
pub fn link_fqdn(state: &LinkState) -> String {
    crate::link::csr::fqdn_for_name(&state.name)
}

/// Where the loopback public API is bound. `serve` reads the port from Rocket
/// config and passes it through so the LAN proxy targets the same socket.
pub fn loopback_api_addr(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(value: &impl Serialize) -> Vec<String> {
        let mut keys: Vec<String> = serde_json::to_value(value)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    }

    fn sorted(keys: &[&str]) -> Vec<String> {
        let mut keys: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
        keys.sort();
        keys
    }

    fn sample_auth(service_url: &str, node_did: &str) -> LinkAuthState {
        LinkAuthState {
            version: 1,
            service_url: service_url.to_string(),
            delegation_cid: "cid-1".to_string(),
            root_did: "did:pkh:eip155:1:0x1111111111111111111111111111111111111111".to_string(),
            node_did: node_did.to_string(),
            issued_at: "2026-12-01T00:00:00Z".to_string(),
            expires_at: "2099-03-01T00:00:00Z".to_string(),
            tos_version: "2026-11-01".to_string(),
        }
    }

    #[::core::prelude::v1::test]
    fn start_url_report_omits_absent_delegation_fields() {
        let report = StartUrlReport {
            already_approved: false,
            start_url: "https://tinycloud.link/start?node=n&req=r".to_string(),
            node_did: "did:key:z6MkNode".to_string(),
            node_code: "0000-0000-0000".to_string(),
            service_url: "https://api.tinycloud.link".to_string(),
            name: None,
            link_name: None,
            days: None,
            renew: false,
            expires_in_secs: auth::START_REQUEST_LIFETIME_SECS,
            delegation_cid: None,
            owner_did: None,
            delegation_expires_at: None,
            delegation_status: DelegationStatus::Missing,
        };
        assert_eq!(
            keys(&report),
            sorted(&[
                "alreadyApproved",
                "startUrl",
                "nodeDid",
                "nodeCode",
                "serviceUrl",
                "renew",
                "expiresInSecs",
                "delegationStatus",
            ])
        );
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["alreadyApproved"], serde_json::json!(false));
        assert_eq!(value["delegationStatus"], serde_json::json!("missing"));
    }

    #[::core::prelude::v1::test]
    fn auth_report_uses_delegation_expires_at() {
        let auth_state = sample_auth("https://api.tinycloud.link", "did:key:z6MkNode");
        let report = auth_report(&auth_state);
        assert_eq!(
            keys(&report),
            sorted(&[
                "authorized",
                "serviceUrl",
                "nodeDid",
                "nodeCode",
                "delegationCid",
                "ownerDid",
                "issuedAt",
                "delegationExpiresAt",
                "tosVersion",
                "delegationStatus",
            ])
        );
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["authorized"], serde_json::json!(true));
        assert_eq!(
            value["delegationExpiresAt"],
            serde_json::json!("2099-03-01T00:00:00Z")
        );
    }

    #[::core::prelude::v1::test]
    fn revoke_report_reports_disabled_and_missing() {
        let report = RevokeReport {
            revoked: true,
            enabled: false,
            service_url: "https://api.tinycloud.link".to_string(),
            node_did: "did:key:z6MkNode".to_string(),
            node_code: "0000-0000-0000".to_string(),
            delegation_cid: None,
            delegation_status: DelegationStatus::Missing,
        };
        assert_eq!(
            keys(&report),
            sorted(&[
                "revoked",
                "enabled",
                "serviceUrl",
                "nodeDid",
                "nodeCode",
                "delegationStatus",
            ])
        );
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["enabled"], serde_json::json!(false));
        assert_eq!(value["delegationStatus"], serde_json::json!("missing"));
    }

    #[::core::prelude::v1::test]
    fn auth_matches_normalizes_service_url_and_checks_node_did() {
        let auth_state = sample_auth("https://api.tinycloud.link/", "did:key:z6MkNode");
        assert!(auth_matches(
            &auth_state,
            "https://api.tinycloud.link",
            "did:key:z6MkNode"
        ));
        assert!(!auth_matches(
            &auth_state,
            "https://staging.tinycloud.link",
            "did:key:z6MkNode"
        ));
        assert!(!auth_matches(
            &auth_state,
            "https://api.tinycloud.link",
            "did:key:z6MkOther"
        ));
    }
}
