//! Compare the same signed request and target against independent DB worlds.
use super::*;
use rocket::{
    http::{ContentType, Header, Status},
    local::asynchronous::Client,
};
use tinycloud_core::{sea_orm::TransactionTrait, space_purge_ledger::LedgerKeys};
async fn privacy_world(
    space: &SpaceId,
    hosted: bool,
    keys: Arc<tinycloud_core::space_purge_ledger::LedgerKeys>,
) -> Result<(
    Vec<TempDir>,
    rocket::Rocket<rocket::Build>,
    tinycloud_core::sea_orm::DatabaseConnection,
    Arc<tinycloud_core::space_purge_fence::SpacePurgeFence>,
)> {
    privacy_world_counted(space, hosted, keys, None).await
}
/// `counter`, when given, counts every statement sent on the world's database.
async fn privacy_world_counted(
    space: &SpaceId,
    hosted: bool,
    keys: Arc<tinycloud_core::space_purge_ledger::LedgerKeys>,
    counter: Option<Arc<std::sync::atomic::AtomicU64>>,
) -> Result<(
    Vec<TempDir>,
    rocket::Rocket<rocket::Build>,
    tinycloud_core::sea_orm::DatabaseConnection,
    Arc<tinycloud_core::space_purge_fence::SpacePurgeFence>,
)> {
    use tinycloud_core::models::space as space_model;
    use tinycloud_core::sea_orm::ActiveModelTrait;
    use tinycloud_core::sea_orm::ActiveValue::Set;
    use tinycloud_core::types::SpaceIdWrap;

    let mut config = Config::default();
    config.log.tracing.enabled = false;
    let fence = Arc::new(tinycloud_core::space_purge_fence::SpacePurgeFence::new(
        keys,
    ));
    let tempdir = TempDir::new()?;
    let mut db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string())).await?;
    if let Some(counter) = counter {
        db.set_metric_callback(move |_| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
    }
    let storage = NodeFileSystemConfig::new(tempdir.path()).open().await?;
    // Mirror what `StorageSetup::create` does for a newly-hosted space:
    // normally that runs as part of a `tinycloud.space/host` delegation
    // transaction (see `new_spaces` handling in `tinycloud-core::db`).
    // This harness hosts `space` directly via a DB row instead of that
    // transaction, so the block-store directory needs the same
    // provisioning here, or a KV write 500s on a missing directory.
    std::fs::create_dir_all(
        tempdir
            .path()
            .join(space.suffix())
            .join(space.name().as_str()),
    )?;
    let tinycloud = TinyCloud::new(
        db.clone().into(),
        Either::B(storage),
        StaticSecret::new(vec![0u8; 32]).unwrap(),
    )
    .await?
    .with_delegated_sql_caveats(config.sql.delegated_caveats_enforced)
    .with_named_keys(config.encryption_network.named_keys_v1)
    .with_space_purge_fence(fence.clone());
    let conn = db;
    if hosted {
        space_model::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&conn)
        .await?;
    }
    fence.set_serving_ready(true);

    let replay_db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string())).await?;
    Migrator::up(&replay_db, None).await?;
    let (sql_cache, sql_service) = fresh_sql_service().await;
    let hook_runtime = HookRuntime::new(HooksConfig::default(), [9u8; 32]);
    #[cfg(feature = "duckdb")]
    let duckdb_service = {
        let path = tempdir.path().join("duckdb");
        std::fs::create_dir_all(&path)?;
        let path = path.to_string_lossy().to_string();
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string())).await?;
        Migrator::up(&db, None).await?;
        let repo = Arc::new(SeaOrmDatabaseArtifactRepository::new(db));
        DuckDbService::new(path, u64::MAX, 300, "256MB".into(), repo)
    };
    let rocket = rocket::build()
        .mount("/", rocket::routes![invoke, info, delegate])
        .attach(crate::tracing::TracingFairing::for_test(
            &config.log.tracing,
        ))
        .attach(crate::space_lifecycle::leases::PurgeLeaseFairing)
        .manage(tinycloud)
        .manage(sql_service)
        .manage(None::<crate::tee::TeeContext>)
        .manage(config)
        .manage(QuotaCache::new(None, None))
        .manage(ReplayDb(replay_db.clone()))
        .manage(InvocationReplayCache::new(replay_db))
        .manage(hook_runtime)
        .manage(BlockStage::from(crate::config::StagingStorage::Memory));
    #[cfg(feature = "duckdb")]
    let rocket = rocket.manage(duckdb_service);
    let rocket = manage_tc405_test_state(rocket, conn.clone());
    Ok((vec![tempdir, sql_cache], rocket, conn, fence))
}

fn privacy_invocation(key: &JWK, issuer: &str, space: &SpaceId, expiration: f64) -> Result<String> {
    use tinycloud_auth::authorization::{make_invocation_from_uris, Cid, InvocationOptions};
    Ok(make_invocation_from_uris(
        [(
            format!("{space}/kv/doc").parse()?,
            ["tinycloud.kv/get".parse()?],
        )],
        &Cid::default(),
        key,
        issuer,
        expiration,
        InvocationOptions {
            not_before: None,
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            facts: None,
            proof: Some(vec![]),
        },
    )?
    .encode()?)
}
async fn raw(client: &Client, jwt: &str) -> (Status, Vec<(String, String)>, Vec<u8>) {
    let response = client
        .post("/invoke")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", jwt.to_owned()))
        .header(Header::new(
            "x-request-id",
            "00000000-0000-4000-8000-000000000123",
        ))
        .body("{}")
        .dispatch()
        .await;
    let status = response.status();
    let mut headers: Vec<_> = response
        .headers()
        .iter()
        .map(|h| (h.name().to_string(), h.value().to_string()))
        .collect();
    headers.sort();
    (
        status,
        headers,
        response.into_bytes().await.unwrap_or_default(),
    )
}
#[tokio::test]
async fn same_signed_non_owner_no_grant_matches_never_created_and_direct_owner_alone_gets_410(
) -> Result<()> {
    let mut owner_key = JWK::generate_secp256k1();
    owner_key.algorithm = Some(tinycloud_auth::ssi::jwk::Algorithm::ES256KR);
    let owner = tinycloud_auth::resolver::DID_METHODS
        .generate(&owner_key, "pkh:eip155")
        .unwrap()
        .to_string();
    let space = SpaceId::new(owner.parse()?, "privacy".parse()?)?;
    let keys = Arc::new(LedgerKeys::new(
        "test".into(),
        std::collections::BTreeMap::from([("test".into(), vec![7; 32])]),
    )?);
    let (_a_dirs, a, a_db, fence) = privacy_world(&space, true, keys.clone()).await?;
    let (_b_dirs, b, _, _) = privacy_world(&space, false, keys.clone()).await?;
    let tx = a_db.begin().await?;
    fence
        .fence_hmac(
            &tx,
            "space",
            "test",
            &keys.target_hmac("test", "space", &space.to_string())?,
        )
        .await?;
    tx.commit().await?;
    let a = Client::tracked(a).await?;
    let b = Client::tracked(b).await?;
    let outsider = JWK::generate_ed25519()?;
    let outsider_vm = tc341_verification_method(&outsider)?;
    let exp = OffsetDateTime::now_utc().unix_timestamp() as f64 + 300.0;
    let jwt = privacy_invocation(&outsider, &outsider_vm, &space, exp)?;
    assert!(
        raw(&a, &jwt).await == raw(&b, &jwt).await,
        "raw responses differ"
    );
    let owner_jwt = privacy_invocation(
        &owner_key,
        &format!("{owner}#blockchainAccountId"),
        &space,
        exp,
    )?;
    let owner_response = raw(&a, &owner_jwt).await;
    assert_eq!(owner_response.0, Status::Gone);
    let body: serde_json::Value = serde_json::from_slice(&owner_response.2)?;
    assert_eq!(body, serde_json::json!({"error":{"code":"space_deleted"}}));
    let mut invalid = owner_jwt.as_bytes().to_vec();
    let first_signature_byte = invalid.iter().rposition(|byte| *byte == b'.').unwrap() + 1;
    invalid[first_signature_byte] = if invalid[first_signature_byte] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let invalid = String::from_utf8(invalid)?;
    let left = raw(&a, &invalid).await;
    let right = raw(&b, &invalid).await;
    assert_eq!(left.0, Status::Unauthorized);
    assert!(left == right, "raw responses differ");
    let expired = privacy_invocation(
        &owner_key,
        &format!("{owner}#blockchainAccountId"),
        &space,
        1.0,
    )?;
    let left = raw(&a, &expired).await;
    let right = raw(&b, &expired).await;
    assert_eq!(left.0, Status::Unauthorized);
    assert!(left == right, "raw responses differ");
    Ok(())
}

fn signed_grant(
    owner_key: &JWK,
    owner: &str,
    device_did: &str,
    space: &SpaceId,
) -> Result<tinycloud_core::events::Delegation> {
    use tinycloud_auth::{
        authorization::{HeaderEncode, TinyCloudDelegation},
        ssi::{dids::DIDURLBuf, ucan::Payload},
        ucan_capabilities_object::Capabilities,
    };
    let mut caps = Capabilities::new();
    caps.with_action(
        format!("{space}/kv/doc").parse()?,
        "tinycloud.kv/get".parse::<UcanAbility>()?,
        [BTreeMap::<String, serde_json::Value>::new()],
    );
    let grant = Payload {
        issuer: format!("{owner}#blockchainAccountId").parse::<DIDURLBuf>()?,
        audience: device_did.parse()?,
        not_before: None,
        expiration: test_invocation_expiration(),
        nonce: Some(uuid::Uuid::new_v4().to_string()),
        facts: None,
        proof: vec![],
        attenuation: caps,
    }
    .sign(owner_key.get_algorithm().unwrap_or_default(), owner_key)?;
    let header = TinyCloudDelegation::Ucan(Box::new(grant)).encode()?;
    Ok(tinycloud_core::events::Delegation::from_header_ser::<
        TinyCloudDelegation,
    >(&header)?)
}
fn delegated_request(
    key: &JWK,
    issuer: &str,
    space: &SpaceId,
    parent: tinycloud_core::hash::Hash,
) -> Result<String> {
    use tinycloud_auth::authorization::{make_invocation_from_uris, Cid, InvocationOptions};
    Ok(make_invocation_from_uris(
        [(
            format!("{space}/kv/doc").parse()?,
            ["tinycloud.kv/get".parse()?],
        )],
        &Cid::default(),
        key,
        issuer,
        OffsetDateTime::now_utc().unix_timestamp() as f64 + 300.0,
        InvocationOptions {
            not_before: None,
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            facts: None,
            proof: Some(vec![parent.to_cid(0x55)]),
        },
    )?
    .encode()?)
}
#[tokio::test]
async fn once_valid_stored_and_revoked_chains_match_the_real_never_created_world() -> Result<()> {
    use tinycloud_core::{
        models::revocation,
        sea_orm::{ActiveModelTrait, ActiveValue::Set},
    };
    let mut owner_key = JWK::generate_secp256k1();
    owner_key.algorithm = Some(tinycloud_auth::ssi::jwk::Algorithm::ES256KR);
    let owner = tinycloud_auth::resolver::DID_METHODS
        .generate(&owner_key, "pkh:eip155")
        .unwrap()
        .to_string();
    let space = SpaceId::new(owner.parse()?, "privacy".parse()?)?;
    let keys = Arc::new(LedgerKeys::new(
        "test".into(),
        BTreeMap::from([("test".into(), vec![7; 32])]),
    )?);
    let (_a_dirs, a, a_db, fence) = privacy_world(&space, true, keys.clone()).await?;
    let (_b_dirs, b, b_db, _) = privacy_world(&space, false, keys.clone()).await?;
    let device = JWK::generate_ed25519()?;
    let device_vm = tc341_verification_method(&device)?;
    let device_did = device_vm.split('#').next().unwrap();
    let grant = signed_grant(&owner_key, &owner, device_did, &space)?;
    let parent = grant.content_hash();
    // The real registration handler validates these signed bytes in both
    // worlds. A proof can exist before its space has ever been hosted.
    a.state::<TinyCloud>()
        .unwrap()
        .delegate(grant.clone())
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    b.state::<TinyCloud>()
        .unwrap()
        .delegate(grant)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let tx = a_db.begin().await?;
    fence
        .fence_hmac(
            &tx,
            "space",
            "test",
            &keys.target_hmac("test", "space", &space.to_string())?,
        )
        .await?;
    tx.commit().await?;
    let a = Client::tracked(a).await?;
    let b = Client::tracked(b).await?;
    let jwt = delegated_request(&device, &device_vm, &space, parent)?;
    let left = raw(&a, &jwt).await;
    let right = raw(&b, &jwt).await;
    assert!(left == right, "raw responses differ");
    // Trusted stored revocation fixture, as used by the existing route tests;
    // the refusal itself is produced by the real request/grant verifier.
    for db in [&a_db, &b_db] {
        revocation::ActiveModel {
            id: Set(tinycloud_core::hash::hash(b"privacy-revocation")),
            revoker: Set(owner.clone()),
            revoked: Set(parent),
            serialization: Set(b"privacy-revocation".to_vec()),
            revoked_at: Set(None),
        }
        .insert(db)
        .await?;
    }
    let jwt = delegated_request(&device, &device_vm, &space, parent)?;
    let left = raw(&a, &jwt).await;
    let right = raw(&b, &jwt).await;
    assert_eq!(left.0, Status::Unauthorized);
    assert!(left == right, "raw responses differ");
    Ok(())
}

async fn raw_delegate(client: &Client, header: &str) -> (Status, Vec<(String, String)>, Vec<u8>) {
    let response = client
        .post("/delegate")
        .header(Header::new("Authorization", header.to_owned()))
        .header(Header::new(
            "x-request-id",
            "00000000-0000-4000-8000-000000000123",
        ))
        .dispatch()
        .await;
    let status = response.status();
    let mut headers: Vec<_> = response
        .headers()
        .iter()
        .map(|h| (h.name().to_string(), h.value().to_string()))
        .collect();
    headers.sort();
    (
        status,
        headers,
        response.into_bytes().await.unwrap_or_default(),
    )
}
fn child_grant(
    key: &JWK,
    issuer_vm: &str,
    device_did: &str,
    space: &SpaceId,
    parent: tinycloud_core::hash::Hash,
    parent_expiration: tinycloud_auth::ssi::claims::jwt::NumericDate,
) -> Result<String> {
    use tinycloud_auth::{
        authorization::{HeaderEncode, TinyCloudDelegation},
        ssi::{dids::DIDURLBuf, ucan::Payload},
        ucan_capabilities_object::Capabilities,
    };
    let mut caps = Capabilities::new();
    caps.with_action(
        format!("{space}/kv/doc").parse()?,
        "tinycloud.kv/get".parse::<UcanAbility>()?,
        [BTreeMap::<String, serde_json::Value>::new()],
    );
    Ok(TinyCloudDelegation::Ucan(Box::new(
        Payload {
            issuer: issuer_vm.parse::<DIDURLBuf>()?,
            audience: device_did.parse()?,
            not_before: None,
            expiration: parent_expiration,
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            facts: None,
            proof: vec![parent.to_cid(0x55)],
            attenuation: caps,
        }
        .sign(key.get_algorithm().unwrap_or_default(), key)?,
    ))
    .encode()?)
}
async fn metadata_counts(db: &tinycloud_core::sea_orm::DatabaseConnection) -> Result<Vec<i64>> {
    use tinycloud_core::sea_orm::{ConnectionTrait, Statement};
    let mut counts = Vec::new();
    for table in [
        "actor",
        "delegation",
        "ability",
        "parent_delegation",
        "epoch",
        "event_order",
    ] {
        let row = db
            .query_one(Statement::from_string(
                db.get_database_backend(),
                format!("SELECT COUNT(*) AS n FROM {table}"),
            ))
            .await?
            .unwrap();
        counts.push(row.try_get("", "n")?);
    }
    Ok(counts)
}
#[tokio::test]
async fn fenced_delegate_matches_genuine_revoked_chain_without_storing_metadata() -> Result<()> {
    use tinycloud_core::{
        models::revocation,
        sea_orm::{ActiveModelTrait, ActiveValue::Set},
    };
    let mut owner_key = JWK::generate_secp256k1();
    owner_key.algorithm = Some(tinycloud_auth::ssi::jwk::Algorithm::ES256KR);
    let owner = tinycloud_auth::resolver::DID_METHODS
        .generate(&owner_key, "pkh:eip155")
        .unwrap()
        .to_string();
    let space = SpaceId::new(owner.parse()?, "privacy".parse()?)?;
    let keys = Arc::new(LedgerKeys::new(
        "test".into(),
        BTreeMap::from([("test".into(), vec![7; 32])]),
    )?);
    let (_a_dirs, a, a_db, fence) = privacy_world(&space, true, keys.clone()).await?;
    let (_b_dirs, b, b_db, _) = privacy_world(&space, true, keys.clone()).await?;
    let device = JWK::generate_ed25519()?;
    let device_vm = tc341_verification_method(&device)?;
    let device_did = device_vm.split('#').next().unwrap();
    let root = signed_grant(&owner_key, &owner, device_did, &space)?;
    let tinycloud_auth::authorization::TinyCloudDelegation::Ucan(parent_ucan) = &root.0.delegation
    else {
        anyhow::bail!("expected UCAN fixture");
    };
    let parent_expiration = parent_ucan.payload().expiration;
    let parent = root.content_hash();
    let owner_header = tinycloud_auth::authorization::HeaderEncode::encode(&root.0.delegation)?;
    let (_c_dirs, c, c_db, c_fence) = privacy_world(&space, false, keys.clone()).await?;
    c.state::<TinyCloud>()
        .unwrap()
        .delegate(root.clone())
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let c_tx = c_db.begin().await?;
    c_fence
        .fence_hmac(
            &c_tx,
            "owner",
            "test",
            &keys.target_hmac("test", "owner", &owner)?,
        )
        .await?;
    c_tx.commit().await?;
    let c_before = metadata_counts(&c_db).await?;
    a.state::<TinyCloud>()
        .unwrap()
        .delegate(root.clone())
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    b.state::<TinyCloud>()
        .unwrap()
        .delegate(root)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let tx = a_db.begin().await?;
    fence
        .fence_hmac(
            &tx,
            "space",
            "test",
            &keys.target_hmac("test", "space", &space.to_string())?,
        )
        .await?;
    tx.commit().await?;
    revocation::ActiveModel {
        id: Set(tinycloud_core::hash::hash(b"privacy-delegate-revocation")),
        revoker: Set(owner.clone()),
        revoked: Set(parent),
        serialization: Set(b"privacy-delegate-revocation".to_vec()),
        revoked_at: Set(None),
    }
    .insert(&b_db)
    .await?;
    let header = child_grant(
        &device,
        &device_vm,
        device_did,
        &space,
        parent,
        parent_expiration,
    )?;
    let before = metadata_counts(&a_db).await?;
    let a = Client::tracked(a).await?;
    let b = Client::tracked(b).await?;
    let left = raw_delegate(&a, &header).await;
    let right = raw_delegate(&b, &header).await;
    assert_eq!(right.0, Status::Unauthorized);
    assert!(left == right, "raw responses differ");
    assert_eq!(metadata_counts(&a_db).await?, before);
    let owner_reply = raw_delegate(&a, &owner_header).await;
    assert_eq!(owner_reply.0, Status::Gone);
    assert_eq!(metadata_counts(&a_db).await?, before);
    let c = Client::tracked(c).await?;
    assert!(
        raw_delegate(&c, &header).await == right,
        "raw responses differ"
    );
    assert_eq!(metadata_counts(&c_db).await?, c_before);
    Ok(())
}

/// TC-4527: statements one delegated `kv/get` (a 404: the key is absent) sends
/// on the main database, hosted unfenced space, one stored grant, single-key
/// ledger; measured on the second request so first-use work is out of the
/// count. Purge-fence share: two admission checks (one each side of the
/// locks) plus core's one probe under the lease. Before TC-4527 this read sent
/// 14 statements, 11 after TC-4527, 10 after batching the policy_v3 single-
/// parent probe into one query, and 9 after AuthGraphCache serves the warm
/// chain-closure lookup.
#[tokio::test]
async fn a_delegated_read_sends_the_expected_statements() -> Result<()> {
    let mut owner_key = JWK::generate_secp256k1();
    owner_key.algorithm = Some(tinycloud_auth::ssi::jwk::Algorithm::ES256KR);
    let owner = tinycloud_auth::resolver::DID_METHODS
        .generate(&owner_key, "pkh:eip155")
        .unwrap()
        .to_string();
    let space = SpaceId::new(owner.parse()?, "privacy".parse()?)?;
    let keys = Arc::new(LedgerKeys::new(
        "test".into(),
        BTreeMap::from([("test".into(), vec![7; 32])]),
    )?);
    let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (_dirs, world, _db, _fence) =
        privacy_world_counted(&space, true, keys, Some(counter.clone())).await?;
    let device = JWK::generate_ed25519()?;
    let device_vm = tc341_verification_method(&device)?;
    let device_did = device_vm.split('#').next().unwrap();
    let grant = signed_grant(&owner_key, &owner, device_did, &space)?;
    let parent = grant.content_hash();
    world
        .state::<TinyCloud>()
        .unwrap()
        .delegate(grant)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let client = Client::tracked(world).await?;
    let warm = raw(
        &client,
        &delegated_request(&device, &device_vm, &space, parent)?,
    )
    .await;
    let before = counter.load(std::sync::atomic::Ordering::SeqCst);
    let measured = raw(
        &client,
        &delegated_request(&device, &device_vm, &space, parent)?,
    )
    .await;
    let sent = counter.load(std::sync::atomic::Ordering::SeqCst) - before;
    eprintln!("statements={sent} warm={} measured={}", warm.0, measured.0);
    assert_eq!(measured.0, warm.0);
    assert_eq!(
        sent, 9,
        "statements for one delegated read (14 before TC-4527, 11 before batched policy_v3 probe, 10 before AuthGraphCache)"
    );
    Ok(())
}

/// A signed invocation of `ability` on `resource`, valid for five minutes.
fn compute_invocation(key: &JWK, issuer: &str, resource: &str, ability: &str) -> Result<String> {
    use tinycloud_auth::authorization::{make_invocation_from_uris, Cid, InvocationOptions};
    let expiration = OffsetDateTime::now_utc().unix_timestamp() as f64 + 300.0;
    Ok(make_invocation_from_uris(
        [(resource.parse()?, [ability.parse()?])],
        &Cid::default(),
        key,
        issuer,
        expiration,
        InvocationOptions {
            not_before: None,
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            facts: None,
            proof: Some(vec![]),
        },
    )?
    .encode()?)
}

/// Every compute route answers the space owner `space_deleted` while the
/// space is being purged and after it was purged, and serves it while live.
#[tokio::test]
async fn compute_routes_refuse_a_purging_or_purged_space() -> Result<()> {
    use tinycloud_compute::binding::Provenance;
    use tinycloud_compute::limits::ResourceRequest;
    use tinycloud_compute::{
        BindingSpec, ComputeConfig, ComputeRouting, FunctionCid, NodeDid, NodeProfile, OutputSchema,
    };
    use tinycloud_core::models::{compute_binding, space as space_model};
    use tinycloud_core::sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter,
    };

    let mut owner_key = JWK::generate_secp256k1();
    owner_key.algorithm = Some(tinycloud_auth::ssi::jwk::Algorithm::ES256KR);
    let owner = tinycloud_auth::resolver::DID_METHODS
        .generate(&owner_key, "pkh:eip155")
        .unwrap()
        .to_string();
    let issuer = format!("{owner}#blockchainAccountId");
    let space = SpaceId::new(owner.parse()?, "compute".parse()?)?;
    let keys = Arc::new(LedgerKeys::new(
        "test".into(),
        std::collections::BTreeMap::from([("test".into(), vec![7; 32])]),
    )?);
    let (_dirs, rocket, db, fence) = privacy_world(&space, true, keys.clone()).await?;
    let compute = crate::compute::ComputeService::new(
        ComputeConfig {
            enabled: true,
            profile: NodeProfile::Local,
            ..ComputeConfig::default()
        },
        StaticSecret::new(vec![5; 32]).unwrap(),
    )
    .map_err(anyhow::Error::msg)?;

    // A binding registered before the purge begins.
    let binding_id = "purged.v1";
    let wasm = b"\0asm\x01\0\0\0".to_vec();
    let function_cid = FunctionCid::of(&wasm);
    let output_schema: OutputSchema = serde_json::from_value(serde_json::json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    }))?;
    let manifest = BindingSpec {
        space: space.to_string(),
        binding_id: binding_id.into(),
        function_cid,
        output_schema: output_schema.clone(),
        input_schema: None,
        provenance: Provenance::Custom,
        routing: ComputeRouting::PinnedPrimary {
            primary: compute.node_did().parse::<NodeDid>()?,
        },
        resource_limits: ResourceRequest::default(),
        reads_presentation: false,
        credential_policy: None,
    };
    let alias = crate::compute::ComputeService::generate_space_alias();
    compute_binding::ActiveModel {
        space_id: Set(space.to_string()),
        binding_id: Set(binding_id.into()),
        space_alias: Set(alias.clone()),
        function_cid: Set(function_cid.to_string()),
        output_schema_hash_hex: Set(output_schema.hash_hex()),
        manifest_json: Set(serde_json::to_string(&manifest)?),
        binding_root_cid: Set("bafkreibindingroot".into()),
        owner_did: Set(owner.clone()),
        confirmed_by: Set(Some(owner.clone())),
        created_at: Set("2026-01-01T00:00:00Z".into()),
        updated_at: Set("2026-01-01T00:00:00Z".into()),
        stamp_l: Set(None),
        stamp_c: Set(None),
        stamp_h: Set(None),
    }
    .insert(&db)
    .await?;

    // `invoke_binding` needs the replicator, as the node always manages it.
    let replicator = crate::replicator::Replicator::new(
        rocket
            .state::<TinyCloud>()
            .expect("privacy world manages TinyCloud")
            .clone(),
        rocket
            .state::<BlockStage>()
            .expect("privacy world manages the staging store")
            .clone(),
        crate::config::ReplicationConfig::default(),
        crate::egress::EgressPolicy::test_loopback(),
    )?;
    let rocket = rocket
        .mount("/", crate::routes::compute::compute_routes())
        .manage(compute)
        .manage(replicator);
    let client = Client::tracked(rocket).await?;
    let binding_resource = format!("{space}/compute/bindings/{binding_id}");
    let auth = |resource: &str, ability: &str| {
        Header::new(
            "Authorization",
            compute_invocation(&owner_key, &issuer, resource, ability).unwrap(),
        )
    };

    // Live: the space is served.
    let listed = client
        .get(format!("/{space}/compute/bindings"))
        .header(auth(
            &format!("{space}/compute/bindings/"),
            "tinycloud.compute/list",
        ))
        .dispatch()
        .await;
    assert_eq!(listed.status(), Status::Ok);
    let got = client
        .get(format!("/{space}/compute/bindings/{binding_id}"))
        .header(auth(&binding_resource, "tinycloud.compute/list"))
        .dispatch()
        .await;
    assert_eq!(got.status(), Status::Ok);

    let assert_refused = |stage: &'static str| {
        let client = &client;
        let auth = &auth;
        let space = &space;
        let alias = &alias;
        let binding_resource = &binding_resource;
        let wasm = &wasm;
        let manifest = &manifest;
        async move {
            let artifact_resource = format!("{space}/compute/artifacts/{function_cid}");
            let responses = [
                (
                    "put_artifact",
                    client
                        .put(format!("/{space}/compute/artifacts/{function_cid}"))
                        .header(auth(&artifact_resource, "tinycloud.compute/deploy"))
                        .body(wasm.clone())
                        .dispatch()
                        .await,
                ),
                (
                    "put_binding",
                    client
                        .put(format!("/{space}/compute/bindings/{binding_id}"))
                        .header(auth(binding_resource, "tinycloud.compute/bind"))
                        .header(ContentType::JSON)
                        .body(
                            serde_json::json!({
                                "manifest": manifest,
                                "bindingRoot": "unused",
                            })
                            .to_string(),
                        )
                        .dispatch()
                        .await,
                ),
                (
                    "invoke_binding",
                    client
                        .post(format!("/{space}/compute/bindings/{binding_id}/invoke"))
                        .header(auth(binding_resource, "tinycloud.compute/execute"))
                        .header(ContentType::JSON)
                        .body("{}")
                        .dispatch()
                        .await,
                ),
                (
                    "invoke_binding by alias",
                    client
                        .post(format!("/{alias}/compute/bindings/{binding_id}/invoke"))
                        .header(auth(binding_resource, "tinycloud.compute/execute"))
                        .header(ContentType::JSON)
                        .body("{}")
                        .dispatch()
                        .await,
                ),
                (
                    "list_bindings",
                    client
                        .get(format!("/{space}/compute/bindings"))
                        .header(auth(
                            &format!("{space}/compute/bindings/"),
                            "tinycloud.compute/list",
                        ))
                        .dispatch()
                        .await,
                ),
                (
                    "get_binding",
                    client
                        .get(format!("/{space}/compute/bindings/{binding_id}"))
                        .header(auth(binding_resource, "tinycloud.compute/list"))
                        .dispatch()
                        .await,
                ),
            ];
            for (route, response) in responses {
                assert_eq!(response.status(), Status::Gone, "{stage}: {route}");
                let body: serde_json::Value =
                    serde_json::from_slice(&response.into_bytes().await.unwrap_or_default())
                        .unwrap();
                assert_eq!(
                    body,
                    serde_json::json!({"error":{"code":"space_deleted"}}),
                    "{stage}: {route}"
                );
            }
        }
    };

    // Purging: the fence is set while the space row remains.
    let tx = db.begin().await?;
    fence
        .fence_hmac(
            &tx,
            "space",
            "test",
            &keys.target_hmac("test", "space", &space.to_string())?,
        )
        .await?;
    tx.commit().await?;
    assert_refused("purging").await;

    // Purged: the space row is gone and the fence stays.
    space_model::Entity::delete_many()
        .filter(space_model::Column::Id.eq(tinycloud_core::types::SpaceIdWrap(space.clone())))
        .exec(&db)
        .await?;
    assert_refused("purged").await;
    Ok(())
}
