//! TC-3443: `POST /session/retire` through the real node. A signed-in
//! session key retires itself; from then on it uses no delegated authority and a new
//! delegation it signs is refused, while a child it made before keeps
//! working.

use anyhow::{anyhow, ensure, Context, Result};
use k256::ecdsa::SigningKey;
use rocket::{
    figment::{providers::Serialized, Figment},
    http::{ContentType, Header, Status},
    local::asynchronous::Client,
};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::collections::{BTreeMap, HashMap};
use tinycloud_auth::{
    authorization::Cid,
    cacaos::{
        siwe::{encode_eip55, Message},
        siwe_cacao::Signature,
    },
    resolver::DID_METHODS,
    resource::{Path, Service, SpaceId},
    siwe_recap::Ability,
    ssi::{
        claims::jwt::NumericDate,
        jwk::{Algorithm, JWK},
        ucan::Payload,
    },
    ucan_capabilities_object::Capabilities,
};
use tinycloud_core::keys::StaticSecret;
use tinycloud_sdk_wasm::{
    host::{generate_host_siwe_message, siwe_to_delegation_headers, SignedMessage},
    session::{complete_session_setup, prepare_session, Session, SignedSession},
};

const SECRET: [u8; 32] = [77; 32];

async fn node(rate_limit_per_minute: u32) -> Result<(Client, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let mut config = tinycloud::config::Config::default();
    config.storage.datadir = dir.path().into();
    config.storage.database = Some("sqlite::memory:".into());
    config.keys = serde_json::from_value(json!({
        "type": "static",
        "secret": base64::encode_config(SECRET, base64::URL_SAFE_NO_PAD),
    }))?;
    config.session_retire.rate_limit_per_minute = rate_limit_per_minute;
    let figment = Figment::from(rocket::Config {
        log_level: rocket::config::LogLevel::Off,
        ..rocket::Config::default()
    })
    .merge(Serialized::defaults(&config));
    let rocket = tinycloud::app_with_control(&figment, &config, None).await?;
    Ok((Client::tracked(rocket).await?, dir))
}

fn node_did() -> String {
    StaticSecret::new(SECRET.to_vec()).unwrap().node_did()
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn sign(key: &SigningKey, message: &Message) -> Result<[u8; 65]> {
    let (signature, recovery) =
        key.sign_prehash_recoverable(&message.eip191_hash().map_err(|e| anyhow!("{e}"))?)?;
    let mut bytes = [0; 65];
    bytes[..64].copy_from_slice(&signature.to_bytes());
    bytes[64] = recovery.to_byte();
    Ok(bytes)
}

fn authorization(headers: &impl serde::Serialize) -> Result<String> {
    serde_json::to_value(headers)?["Authorization"]
        .as_str()
        .map(str::to_owned)
        .context("SDK delegation Authorization header")
}

async fn post(client: &Client, path: &str, authorization: &str) -> (Status, String) {
    let response = client
        .post(path.to_owned())
        .remote("127.0.0.1:9000".parse().unwrap())
        .header(Header::new("Authorization", authorization.to_owned()))
        .header(ContentType::Plain)
        .dispatch()
        .await;
    (
        response.status(),
        response.into_string().await.unwrap_or_default(),
    )
}

async fn retire_with_body(client: &Client, authorization: &str, body: String) -> (Status, String) {
    let response = client
        .post("/session/retire")
        .remote("127.0.0.1:9000".parse().unwrap())
        .header(Header::new("Authorization", authorization.to_owned()))
        .header(ContentType::JSON)
        .body(body)
        .dispatch()
        .await;
    (
        response.status(),
        response.into_string().await.unwrap_or_default(),
    )
}

/// A space and a session key that may get any key in it. The session's root
/// is posted only when `post_root`.
async fn sign_in(client: &Client, post_root: bool) -> Result<Session> {
    let key = SigningKey::from_bytes(&[78; 32].into())?;
    let public = key.verifying_key().to_encoded_point(false);
    let address: [u8; 20] = Keccak256::digest(&public.as_bytes()[1..])[12..].try_into()?;
    let space: SpaceId =
        format!("tinycloud:pkh:eip155:1:0x{}:retire", encode_eip55(&address)).parse()?;
    let peer = client
        .get(format!("/peer/generate/{space}"))
        .dispatch()
        .await
        .into_string()
        .await
        .context("peer DID")?;
    let rfc3339 = &time::format_description::well_known::Rfc3339;
    let now = time::OffsetDateTime::now_utc();
    let host = generate_host_siwe_message(serde_json::from_value(json!({
        "address": format!("0x{}", encode_eip55(&address)),
        "chainId": 1, "domain": "localhost",
        "issuedAt": (now - time::Duration::minutes(1)).format(rfc3339)?,
        "spaceId": space,
        "peerId": peer,
    }))?)?;
    let signature = sign(&key, &host)?;
    let host: SignedMessage = serde_json::from_value(json!({
        "siwe": host.to_string(), "signature": format!("0x{}", hex::encode(signature)),
    }))?;
    let (status, body) = post(
        client,
        "/delegate",
        &authorization(&siwe_to_delegation_headers(host))?,
    )
    .await;
    ensure!(status == Status::Ok, "host delegate: {status} {body}");

    let session = session_root(
        &JWK::generate_ed25519()?,
        &space,
        now - time::Duration::minutes(1),
        now + time::Duration::hours(1),
    )?;
    if post_root {
        let (status, body) = post(
            client,
            "/delegate",
            &authorization(&session.delegation_header)?,
        )
        .await;
        ensure!(status == Status::Ok, "session delegate: {status} {body}");
    }
    Ok(session)
}

/// A SIWE session root from the fixture's owner to `jwk` in `space`, valid
/// from `issued` until `expires`.
fn session_root(
    jwk: &JWK,
    space: &SpaceId,
    issued: time::OffsetDateTime,
    expires: time::OffsetDateTime,
) -> Result<Session> {
    let key = SigningKey::from_bytes(&[78; 32].into())?;
    let public = key.verifying_key().to_encoded_point(false);
    let address: [u8; 20] = Keccak256::digest(&public.as_bytes()[1..])[12..].try_into()?;
    let rfc3339 = &time::format_description::well_known::Rfc3339;
    let prepared = prepare_session(serde_json::from_value(json!({
        "abilities": {"kv": {"": ["tinycloud.kv/get"]}},
        "address": format!("0x{}", encode_eip55(&address)),
        "chainId": 1,
        "domain": "localhost",
        "issuedAt": issued.format(rfc3339)?,
        "expirationTime": expires.format(rfc3339)?,
        "spaceId": space,
        "jwk": jwk,
        "nonce": "tc3443retire",
    }))?)?;
    let signature = sign(&key, &prepared.siwe)?;
    Ok(complete_session_setup(SignedSession {
        session: prepared,
        signature: Signature::from(signature),
    })?)
}

/// A `kv/get` delegation from `session` to a fresh key, and that key as a
/// session (for invoking under it).
fn child_of(session: &Session) -> Result<(String, Session)> {
    let jwk = JWK::generate_ed25519()?;
    let did = DID_METHODS.generate(&jwk, "key")?.to_string();
    let vm = format!("{did}#{}", did.rsplit(':').next().unwrap());
    let abilities = HashMap::from([(
        "kv".parse::<Service>()?,
        HashMap::from([(
            "".parse::<Path>()?,
            vec!["tinycloud.kv/get".parse::<Ability>()?],
        )]),
    )]);
    let delegation = session.create_delegation(
        &did,
        &session.space_id,
        abilities,
        (now() + 600) as f64,
        None,
    )?;
    let mut child = session.clone();
    child.delegation_cid = delegation.cid.parse()?;
    child.jwk = jwk;
    child.verification_method = vm;
    Ok((delegation.delegation, child))
}

/// `session` reads a key in its space through `/invoke`.
async fn invoke(client: &Client, session: &Session) -> Result<(Status, String)> {
    let capabilities = [(
        session.space_id.clone().to_resource(
            "kv".parse::<Service>()?,
            Some("notes/a".parse::<Path>()?),
            None,
            None,
        ),
        ["tinycloud.kv/get".parse::<Ability>()?],
    )];
    let token = session.invoke_any(capabilities, None)?.encode()?;
    Ok(post(client, "/invoke", &token).await)
}

/// A retire UCAN signed by `key`, issued by `issuer`, with `edit` applied.
fn retire_token(key: &JWK, issuer: &str, edit: impl FnOnce(&mut Payload<Value>)) -> String {
    let mut caps = Capabilities::<Value>::new();
    caps.with_action(
        "urn:tinycloud:session:self".parse().unwrap(),
        "tinycloud.session/retire".parse().unwrap(),
        [BTreeMap::new()],
    );
    let mut payload = Payload::<Value> {
        issuer: issuer.parse().unwrap(),
        audience: node_did().parse().unwrap(),
        not_before: Some(NumericDate::try_from_seconds((now() - 1) as f64).unwrap()),
        expiration: NumericDate::try_from_seconds((now() + 60) as f64).unwrap(),
        nonce: Some(format!("retire-{}", rand::random::<u64>())),
        facts: None,
        proof: vec![],
        attenuation: caps,
    };
    edit(&mut payload);
    payload
        .sign(Algorithm::EdDSA, key)
        .unwrap()
        .encode()
        .unwrap()
}

fn session_retire_token(session: &Session, edit: impl FnOnce(&mut Payload<Value>)) -> String {
    retire_token(&session.jwk, &session.verification_method, edit)
}

#[tokio::test]
async fn retire_returns_the_first_retire_time_and_ends_only_the_session_key() -> Result<()> {
    let (client, _dir) = node(100).await?;
    let session = sign_in(&client, true).await?;
    let (early, early_child) = child_of(&session)?;
    let (status, body) = post(&client, "/delegate", &early).await;
    ensure!(status == Status::Ok, "pre-retire child: {status} {body}");
    let (status, body) = invoke(&client, &session).await?;
    ensure!(
        status != Status::Unauthorized,
        "before retire: {status} {body}"
    );

    let (status, body) = post(
        &client,
        "/session/retire",
        &format!("Bearer {}", session_retire_token(&session, |_| ())),
    )
    .await;
    ensure!(status == Status::Ok, "retire: {status} {body}");
    let first: Value = serde_json::from_str(&body)?;
    let did = session.verification_method.split('#').next().unwrap();
    ensure!(first["did"] == did, "{first}");
    let retired_at = first["retiredAt"].as_str().context("retiredAt")?;
    ensure!(first["recorded"] == true, "{first}");
    first["expiresAt"].as_str().context("expiresAt")?;
    time::OffsetDateTime::parse(retired_at, &time::format_description::well_known::Rfc3339)?;

    // Without the Bearer prefix, a repeat answers the first retire time.
    let (status, body) = post(
        &client,
        "/session/retire",
        &session_retire_token(&session, |_| ()),
    )
    .await;
    ensure!(status == Status::Ok, "repeat retire: {status} {body}");
    let again: Value = serde_json::from_str(&body)?;
    // It keeps the first retire time; its expiry may only be raised.
    ensure!(
        again["did"] == first["did"]
            && again["retiredAt"] == first["retiredAt"]
            && again["recorded"] == true,
        "{again} vs {first}"
    );
    let expiry = |value: &Value| -> Result<time::OffsetDateTime> {
        Ok(time::OffsetDateTime::parse(
            value["expiresAt"].as_str().context("expiresAt")?,
            &time::format_description::well_known::Rfc3339,
        )?)
    };
    ensure!(expiry(&again)? >= expiry(&first)?, "{again} vs {first}");

    // The session key itself uses no delegated authority.
    let (status, body) = invoke(&client, &session).await?;
    ensure!(
        status == Status::Unauthorized && body.starts_with("session_retired: "),
        "self invoke: {status} {body}"
    );
    // Its child stored before the retire still authorizes its holder.
    let (status, body) = invoke(&client, &early_child).await?;
    ensure!(
        status != Status::Unauthorized,
        "pre-retire child: {status} {body}"
    );
    // A child it signs now is refused.
    let (late, _) = child_of(&session)?;
    let (status, body) = post(&client, "/delegate", &late).await;
    ensure!(
        status == Status::Unauthorized && body.starts_with("session_retired: "),
        "post-retire child: {status} {body}"
    );
    // The stored child, resubmitted, answers as before.
    let (status, body) = post(&client, "/delegate", &early).await;
    ensure!(status == Status::Ok, "resubmitted child: {status} {body}");
    Ok(())
}

/// TC-3443 N2: the node has not stored the session's root. A retire that
/// carries it admits and covers it, so the root posted afterwards brings
/// nothing back; without it nothing is recorded, and the answer says so.
#[tokio::test]
async fn retire_carrying_the_session_root_covers_a_root_posted_later() -> Result<()> {
    let (client, _dir) = node(100).await?;
    let session = sign_in(&client, false).await?;
    let root = authorization(&session.delegation_header)?;
    let carrying = |roots: Vec<String>| json!({ "delegations": roots }).to_string();

    // Nothing stored, nothing carried: nothing recorded.
    let (status, body) = post(
        &client,
        "/session/retire",
        &session_retire_token(&session, |_| ()),
    )
    .await;
    ensure!(status == Status::Ok, "bare retire: {status} {body}");
    let bare: Value = serde_json::from_str(&body)?;
    ensure!(
        bare["recorded"] == false && bare.get("expiresAt").is_none(),
        "{bare}"
    );

    // Another key cannot carry this session's root.
    let other = JWK::generate_ed25519()?;
    let other_did = DID_METHODS.generate(&other, "key")?.to_string();
    let other_vm = format!("{other_did}#{}", other_did.rsplit(':').next().unwrap());
    let (status, body) = retire_with_body(
        &client,
        &retire_token(&other, &other_vm, |_| ()),
        carrying(vec![root.clone()]),
    )
    .await;
    ensure!(
        status == Status::Unauthorized
            && body.starts_with("session_retire_invalid: delegation 0: "),
        "foreign carry: {status} {body}"
    );
    // A malformed body and too many delegations are refused.
    for (case, body) in [
        ("not JSON", "nope".to_owned()),
        ("too many", carrying(vec![root.clone(); 9])),
        ("not a delegation", carrying(vec!["nope".to_owned()])),
    ] {
        let (status, body) =
            retire_with_body(&client, &session_retire_token(&session, |_| ()), body).await;
        ensure!(
            status == Status::Unauthorized && body.starts_with("session_retire_invalid: "),
            "{case}: {status} {body}"
        );
    }

    // An expired root to the key is skipped and reported; the live one is
    // admitted and covered.
    let expired = authorization(
        &session_root(
            &session.jwk,
            &session.space_id,
            time::OffsetDateTime::now_utc() - time::Duration::hours(2),
            time::OffsetDateTime::now_utc() - time::Duration::hours(1),
        )?
        .delegation_header,
    )?;
    let (status, body) = retire_with_body(
        &client,
        &session_retire_token(&session, |_| ()),
        carrying(vec![expired, root.clone()]),
    )
    .await;
    ensure!(status == Status::Ok, "carrying retire: {status} {body}");
    let carried: Value = serde_json::from_str(&body)?;
    ensure!(
        carried["recorded"] == true && carried["skipped"] == json!([0]),
        "{carried}"
    );
    let expires_at = carried["expiresAt"].as_str().context("expiresAt")?;
    let rfc3339 = &time::format_description::well_known::Rfc3339;
    ensure!(
        time::OffsetDateTime::parse(expires_at, rfc3339)?
            >= time::OffsetDateTime::now_utc() + time::Duration::days(29),
        "{carried}"
    );
    ensure!(bare.get("skipped").is_none(), "{bare}");

    // The thief posts the root: already stored, and the key stays retired.
    let (status, body) = post(&client, "/delegate", &root).await;
    ensure!(status == Status::Ok, "posted root: {status} {body}");
    let (status, body) = invoke(&client, &session).await?;
    ensure!(
        status == Status::Unauthorized && body.starts_with("session_retired: "),
        "self invoke: {status} {body}"
    );
    Ok(())
}

#[tokio::test]
async fn malformed_retire_requests_are_refused_401() -> Result<()> {
    let (client, _dir) = node(100).await?;
    let key = JWK::generate_ed25519()?;
    let did = DID_METHODS.generate(&key, "key")?.to_string();
    let vm = format!("{did}#{}", did.rsplit(':').next().unwrap());
    let cases: Vec<(&str, String)> = vec![
        (
            "wrong audience",
            retire_token(&key, &vm, |p| {
                p.audience = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
                    .parse()
                    .unwrap()
            }),
        ),
        (
            "exp beyond 120 s",
            retire_token(&key, &vm, |p| {
                // Well past 120 s, so a second ticking between signing and
                // checking cannot bring it within bounds; the exact
                // boundary is unit-tested in tinycloud-core.
                p.expiration = NumericDate::try_from_seconds((now() + 180) as f64).unwrap()
            }),
        ),
        (
            "non-did:key issuer",
            retire_token(&key, "did:web:example.com#key-1", |_| ()),
        ),
        (
            "wrong att",
            retire_token(&key, &vm, |p| {
                p.attenuation = Capabilities::new();
                p.attenuation.with_action(
                    "urn:tinycloud:session:self".parse().unwrap(),
                    "tinycloud.kv/get".parse().unwrap(),
                    [BTreeMap::new()],
                );
            }),
        ),
        ("not a UCAN", "Bearer nope".to_owned()),
    ];
    for (case, token) in cases {
        let (status, body) = post(&client, "/session/retire", &token).await;
        ensure!(
            status == Status::Unauthorized && body.starts_with("session_retire_invalid: "),
            "{case}: {status} {body}"
        );
    }
    let response = client
        .post("/session/retire")
        .remote("127.0.0.1:9000".parse().unwrap())
        .dispatch()
        .await;
    ensure!(response.status() == Status::Unauthorized, "missing header");
    Ok(())
}

#[tokio::test]
async fn retire_is_rate_limited_per_ip() -> Result<()> {
    let (client, _dir) = node(2).await?;
    let key = JWK::generate_ed25519()?;
    let did = DID_METHODS.generate(&key, "key")?.to_string();
    let vm = format!("{did}#{}", did.rsplit(':').next().unwrap());
    for _ in 0..2 {
        let (status, body) =
            post(&client, "/session/retire", &retire_token(&key, &vm, |_| ())).await;
        ensure!(status == Status::Ok, "within the limit: {status} {body}");
    }
    let (status, body) = post(&client, "/session/retire", &retire_token(&key, &vm, |_| ())).await;
    ensure!(
        status == Status::TooManyRequests,
        "over the limit: {status} {body}"
    );
    Ok(())
}

/// A delegation `session` issued, its holder and its renewal, all registered.
struct Renewed {
    holder: Session,
    lease: Cid,
}

fn cid_of(token: &str) -> Cid {
    tinycloud_core::hash::hash(token.as_bytes()).to_cid(0x55)
}

/// A UCAN signed by `session`'s key with one ability on one resource.
fn signed_by(
    session: &Session,
    audience: &str,
    resource: &str,
    ability: &str,
    caveat: Value,
    expires: i64,
) -> Result<String> {
    let mut caps = Capabilities::<Value>::new();
    let caveat: BTreeMap<String, Value> = serde_json::from_value(caveat)?;
    caps.with_action(resource.parse()?, ability.parse()?, [caveat]);
    let payload = Payload::<Value> {
        issuer: session.verification_method.parse()?,
        audience: audience.parse()?,
        not_before: Some(NumericDate::try_from_seconds((now() - 1) as f64)?),
        expiration: NumericDate::try_from_seconds(expires as f64)?,
        nonce: Some(format!("renewal-{}", rand::random::<u64>())),
        facts: None,
        proof: vec![],
        attenuation: caps,
    };
    Ok(payload.sign(Algorithm::EdDSA, &session.jwk)?.encode()?)
}

fn lease_of(session: &Session, original: &Cid) -> Result<String> {
    signed_by(
        session,
        &StaticSecret::new(SECRET.to_vec()).unwrap().renewal_did(),
        &format!("urn:cid:{original}"),
        "tinycloud.delegation/renew",
        json!({}),
        now() + 1800,
    )
}

/// A `kv/get` delegation from `session` to a fresh key, which can be renewed.
fn renewable(session: &Session) -> Result<(String, Session)> {
    let jwk = JWK::generate_ed25519()?;
    let did = DID_METHODS.generate(&jwk, "key")?.to_string();
    let abilities = HashMap::from([(
        "kv".parse::<Service>()?,
        HashMap::from([(
            "".parse::<Path>()?,
            vec!["tinycloud.kv/get".parse::<Ability>()?],
        )]),
    )]);
    let delegation = session.create_delegation(
        &did,
        &session.space_id,
        abilities,
        (now() + 600) as f64,
        Some((now() - 1) as f64),
    )?;
    let mut holder = session.clone();
    holder.delegation_cid = delegation.cid.parse()?;
    holder.verification_method = format!("{did}#{}", did.rsplit(':').next().unwrap());
    holder.jwk = jwk;
    Ok((delegation.delegation, holder))
}

async fn renewed(client: &Client, session: &Session) -> Result<Renewed> {
    let (original, holder) = renewable(session)?;
    let lease = lease_of(session, &holder.delegation_cid)?;
    for (name, delegation) in [("original", &original), ("renewal", &lease)] {
        let (status, body) = post(client, "/delegate", delegation).await;
        ensure!(status == Status::Ok, "{name}: {status} {body}");
    }
    Ok(Renewed {
        holder,
        lease: cid_of(&lease),
    })
}

/// Ask for `action` on `renewed`'s renewal, signed by `session`. The status
/// and either the state and generation, or the refusal's code.
async fn control(
    client: &Client,
    session: &Session,
    renewed: &Renewed,
    action: &str,
    generation: Option<u64>,
) -> Result<(Status, Value)> {
    let mut body = json!({ "version": 1, "leaseCid": renewed.lease.to_string() });
    let mut caveat = json!({});
    if let Some(generation) = generation {
        body["expectedGeneration"] = json!(generation);
        caveat["expectedGeneration"] = json!(generation);
    }
    let token = signed_by(
        session,
        &node_did(),
        &format!("urn:cid:{}", renewed.lease),
        &format!("tinycloud.delegation/{action}"),
        caveat,
        now() + 50,
    )?;
    let response = client
        .post("/delegation/renewal/state")
        .header(Header::new("Authorization", token))
        .header(ContentType::JSON)
        .body(body.to_string())
        .dispatch()
        .await;
    let status = response.status();
    let body: Value = response.into_json().await.context("JSON answer")?;
    Ok(if status == Status::Ok {
        (status, json!([body["state"], body["generation"]]))
    } else {
        ensure!(body["code"] == body["message"], "{body}");
        (status, body["code"].clone())
    })
}

/// The node's own renewal of `renewed`, as its scheduler asks for it.
async fn renew(client: &Client, renewed: &Renewed) -> Result<i64> {
    use tinycloud_auth::authorization::{make_invocation_from_uris, InvocationOptions};
    use tinycloud_core::renewal::{StampIssue, RENEWER_KEY_CONTEXT};
    let db = client.rocket().state::<tinycloud::TinyCloud>().unwrap();
    let renewer = db.renewal_identity().unwrap().renewer_did.clone();
    let seed = StaticSecret::new(SECRET.to_vec())
        .unwrap()
        .derive_key(RENEWER_KEY_CONTEXT);
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    let key: JWK = serde_json::from_value(json!({
        "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
        "x": base64::encode_config(public.to_bytes(), base64::URL_SAFE_NO_PAD),
        "d": base64::encode_config(seed, base64::URL_SAFE_NO_PAD),
    }))?;
    let original = renewed.holder.delegation_cid;
    let nonce = format!("stamp-{}", rand::random::<u64>());
    let invocation = make_invocation_from_uris(
        [(
            format!("urn:cid:{original}").parse()?,
            ["tinycloud.delegation/renew".parse()?],
        )],
        &renewed.lease,
        &key,
        &format!("{renewer}#{}", renewer.rsplit(':').next().unwrap()),
        (now() + 50) as f64,
        InvocationOptions {
            nonce: Some(nonce.clone()),
            proof: Some(vec![renewed.lease]),
            ..Default::default()
        },
    )?;
    let stamp = db
        .issue_renewal_stamp(StampIssue {
            invocation: invocation.try_into()?,
            original_cid: original.to_string(),
            lease_cid: renewed.lease.to_string(),
            replay_hash: tinycloud_core::hash::hash(nonce.as_bytes()),
            replay_expires_at: now() + 50,
        })
        .await?;
    Ok(stamp.new_end)
}

/// A key pauses and resumes the renewals it registered. Once retired it can
/// still stop them, and it cannot resume or register one.
#[tokio::test]
async fn a_retired_key_stops_its_renewals_and_resumes_none() -> Result<()> {
    let (client, _dir) = node(100).await?;
    let session = sign_in(&client, true).await?;
    let other = session_root(
        &JWK::generate_ed25519()?,
        &session.space_id,
        time::OffsetDateTime::now_utc() - time::Duration::minutes(1),
        time::OffsetDateTime::now_utc() + time::Duration::hours(1),
    )?;
    let (status, body) = post(
        &client,
        "/delegate",
        &authorization(&other.delegation_header)?,
    )
    .await;
    ensure!(status == Status::Ok, "other session: {status} {body}");
    let paused = renewed(&client, &session).await?;
    let running = renewed(&client, &session).await?;
    let others = renewed(&client, &other).await?;
    let (unrenewed, unrenewed_holder) = renewable(&session)?;
    let (status, body) = post(&client, "/delegate", &unrenewed).await;
    ensure!(status == Status::Ok, "no renewal: {status} {body}");

    let refused = (Status::Forbidden, json!("unauthorized_control"));
    for (action, generation, state) in [
        ("stop-renewal", 1, json!(["stopped", 2])),
        ("enable-renewal", 2, json!(["active", 3])),
        ("stop-renewal", 3, json!(["stopped", 4])),
    ] {
        let answer = control(&client, &session, &paused, action, Some(generation)).await?;
        ensure!(answer == (Status::Ok, state), "{action}: {answer:?}");
    }
    let answer = control(&client, &other, &others, "stop-renewal", Some(1)).await?;
    ensure!(answer == (Status::Ok, json!(["stopped", 2])), "{answer:?}");

    let (status, body) = post(
        &client,
        "/session/retire",
        &session_retire_token(&session, |_| ()),
    )
    .await;
    ensure!(status == Status::Ok, "retire: {status} {body}");

    // It resumes nothing, and a refusal changes nothing.
    for _ in 0..2 {
        let answer = control(&client, &session, &paused, "enable-renewal", Some(4)).await?;
        ensure!(answer == refused, "resume: {answer:?}");
    }
    let answer = control(&client, &session, &paused, "status", None).await?;
    ensure!(answer == (Status::Ok, json!(["stopped", 4])), "{answer:?}");
    // It registers no new renewal.
    let lease = lease_of(&session, &unrenewed_holder.delegation_cid)?;
    let (status, body) = post(&client, "/delegate", &lease).await;
    ensure!(
        status == Status::Unauthorized && body.starts_with("session_retired: "),
        "new renewal: {status} {body}"
    );

    // A renewal that was running goes on until it is stopped, which the key
    // can still do.
    let answer = control(&client, &session, &running, "status", None).await?;
    ensure!(answer == (Status::Ok, json!(["active", 1])), "{answer:?}");
    renew(&client, &running).await?;
    let answer = control(&client, &session, &running, "stop-renewal", Some(1)).await?;
    ensure!(answer == (Status::Ok, json!(["stopped", 2])), "{answer:?}");
    ensure!(renew(&client, &running).await.is_err());
    let answer = control(&client, &session, &running, "enable-renewal", Some(2)).await?;
    ensure!(answer == refused, "resume: {answer:?}");
    // The holders keep what they were given.
    for renewed in [&paused, &running] {
        let (status, body) = invoke(&client, &renewed.holder).await?;
        ensure!(status == Status::NotFound, "holder: {status} {body}");
    }

    // Another session of the same owner is not affected.
    let answer = control(&client, &other, &others, "enable-renewal", Some(2)).await?;
    ensure!(answer == (Status::Ok, json!(["active", 3])), "{answer:?}");
    Ok(())
}

/// A retire and a resume at the same time: one comes first, and afterwards
/// the key resumes nothing.
#[tokio::test]
async fn a_retire_and_a_resume_at_the_same_time_are_ordered() -> Result<()> {
    let (client, _dir) = node(100).await?;
    for _ in 0..5 {
        let session = sign_in_again(&client).await?;
        let renewal = renewed(&client, &session).await?;
        let answer = control(&client, &session, &renewal, "stop-renewal", Some(1)).await?;
        ensure!(answer == (Status::Ok, json!(["stopped", 2])), "{answer:?}");
        let retire = session_retire_token(&session, |_| ());
        let (resumed, (status, body)) = tokio::join!(
            control(&client, &session, &renewal, "enable-renewal", Some(2)),
            post(&client, "/session/retire", &retire),
        );
        ensure!(status == Status::Ok, "retire: {status} {body}");
        let resumed = resumed?;
        let expected = if resumed == (Status::Ok, json!(["active", 3])) {
            let stop = control(&client, &session, &renewal, "stop-renewal", Some(3)).await?;
            ensure!(stop == (Status::Ok, json!(["stopped", 4])), "{stop:?}");
            4
        } else {
            ensure!(
                resumed == (Status::Forbidden, json!("unauthorized_control")),
                "resume: {resumed:?}"
            );
            2
        };
        let answer = control(&client, &session, &renewal, "status", None).await?;
        ensure!(
            answer == (Status::Ok, json!(["stopped", expected])),
            "{answer:?}"
        );
        let answer = control(
            &client,
            &session,
            &renewal,
            "enable-renewal",
            Some(expected),
        )
        .await?;
        ensure!(answer.0 == Status::Forbidden, "{answer:?}");
    }
    Ok(())
}

/// A new session of the fixture's owner, whose root is posted.
async fn sign_in_again(client: &Client) -> Result<Session> {
    let first = sign_in(client, false).await?;
    let session = session_root(
        &JWK::generate_ed25519()?,
        &first.space_id,
        time::OffsetDateTime::now_utc() - time::Duration::minutes(1),
        time::OffsetDateTime::now_utc() + time::Duration::hours(1),
    )?;
    let (status, body) = post(
        client,
        "/delegate",
        &authorization(&session.delegation_header)?,
    )
    .await;
    ensure!(status == Status::Ok, "session: {status} {body}");
    Ok(session)
}
