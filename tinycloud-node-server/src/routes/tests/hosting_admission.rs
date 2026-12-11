use super::*;
use crate::config::{Config, HostingConfig, HostingMode};
use crate::routes::admin::{
    delete_owner, delete_quota, evict_owner, get_owners, get_quota, list_quotas, purge_owner,
    put_owner, set_quota,
};
use rocket::data::ByteUnit;
use rocket::{
    http::{ContentType, Header, Status},
    local::asynchronous::Client,
};
use serde_json::Value;
use tinycloud_auth::{
    ssi::{
        claims::jwt::NumericDate,
        dids::{DIDBuf, DIDURLBuf},
        ucan::Payload,
    },
    ucan_capabilities_object::Capabilities,
};
use tinycloud_core::operator_hosting::{
    get_owner, verify_hosting_acceptance, verify_hosting_eviction, HostingAcceptance,
    HostingEviction, OwnerStatus,
};
use tinycloud_core::sql::SqlRequest;

static ADMIN_SECRET_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct AdminSecretGuard {
    _lock: tokio::sync::MutexGuard<'static, ()>,
    prev: Option<String>,
}

impl AdminSecretGuard {
    async fn set(secret: &str) -> Self {
        let lock = ADMIN_SECRET_LOCK.lock().await;
        let prev = std::env::var("TINYCLOUD_ADMIN_SECRET").ok();
        std::env::set_var("TINYCLOUD_ADMIN_SECRET", secret);
        Self { _lock: lock, prev }
    }
}

impl Drop for AdminSecretGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(val) => std::env::set_var("TINYCLOUD_ADMIN_SECRET", val),
            None => std::env::remove_var("TINYCLOUD_ADMIN_SECRET"),
        }
    }
}

struct HostingTestHarness {
    _tempdir: TempDir,
    client: Client,
    conn: tinycloud_core::sea_orm::DatabaseConnection,
    quota_cache: QuotaCache,
    node_did: String,
    _admin: AdminSecretGuard,
}

// The parent `mod tests { .. }` is inline, so the UCAN resolver guard
// (`tests/did_resolution_single_entry.rs`) scans this file as production code
// unless the item carrying `config.storage.resolve()` (a datadir path
// resolver, not a DID resolver) is itself marked test-only.
#[cfg(test)]
impl HostingTestHarness {
    async fn new(hosting: HostingConfig) -> Result<Self> {
        let admin = AdminSecretGuard::set("test-hosting-admin-secret").await;
        let tempdir = TempDir::new()?;
        let mut config = Config::default();
        config.log.tracing.enabled = false;
        config.storage.datadir = tempdir.path().to_path_buf();
        config.hosting = hosting;
        config.storage.resolve();

        let db = Database::connect(ConnectOptions::new(format!(
            "sqlite://{}?mode=rwc",
            tempdir.path().join("caps.db").display()
        )))
        .await?;
        Migrator::up(&db, None).await?;
        let block_store = match &config.storage.blocks {
            crate::BlockConfig::B(fs) => Either::B(fs.open().await?),
            crate::BlockConfig::A(_) => unreachable!("local block store"),
        };
        let secret = StaticSecret::new(vec![7; 32]).unwrap();
        let node_did = secret.node_did();
        let sql_sizes = tinycloud_core::sql_sizes::SqlSizes::default();
        let tinycloud = TinyCloud::new(db.clone().into(), block_store, secret.clone())
            .await?
            .with_sql_sizes(sql_sizes.clone())
            .with_delegated_sql_caveats(config.sql.delegated_caveats_enforced)
            .with_named_keys(config.encryption_network.named_keys_v1);
        let raw_repo = crate::node_artifact_repository(&tinycloud);
        let repo: Arc<dyn tinycloud_core::database_artifacts::DatabaseArtifactRepository> =
            Arc::new(crate::SizeTrackingArtifactRepository::new(
                Arc::new(raw_repo),
                sql_sizes.clone(),
            ));
        sql_sizes.seed_from(&db).await?;
        tinycloud.seed_store_sizes().await?;
        let sql_service = SqlService::new(
            config.storage.sql.path.clone().expect("sql path"),
            config.storage.sql.memory_threshold.as_u64(),
            repo.clone(),
        );
        let replay_db =
            Database::connect(ConnectOptions::new("sqlite::memory:".to_string())).await?;
        Migrator::up(&replay_db, None).await?;
        let quota_cache = QuotaCache::new(config.storage.limit, None);

        let rocket = rocket::build()
            .mount(
                "/",
                rocket::routes![
                    invoke,
                    info,
                    delegate,
                    get_owners,
                    put_owner,
                    delete_owner,
                    evict_owner,
                    purge_owner,
                    set_quota,
                    delete_quota,
                    get_quota,
                    list_quotas,
                ],
            )
            .attach(crate::tracing::TracingFairing::for_test(
                &config.log.tracing,
            ))
            .manage(tinycloud)
            .manage(sql_service)
            .manage(None::<crate::tee::TeeContext>)
            .manage(config)
            .manage(quota_cache)
            .manage(ReplayDb(replay_db.clone()))
            .manage(InvocationReplayCache::new(replay_db))
            .manage(HookRuntime::new(HooksConfig::default(), [9u8; 32]))
            .manage(BlockStage::from(crate::config::StagingStorage::Memory));
        let rocket = manage_duckdb_test_state(rocket, db.clone());
        let rocket = manage_tc405_test_state(rocket, db.clone());
        let client = Client::tracked(rocket).await?;
        let quota_cache = QuotaCache::new(None, None);
        Ok(Self {
            _tempdir: tempdir,
            client,
            conn: db,
            quota_cache,
            node_did,
            _admin: admin,
        })
    }

    fn admin_header() -> Header<'static> {
        Header::new("Authorization", "Bearer test-hosting-admin-secret")
    }

    async fn create_owner(name: &str) -> Result<(JWK, String, String, SpaceId)> {
        let jwk = JWK::generate_ed25519()?;
        let vm = tc341_verification_method(&jwk)?;
        let did = vm.split('#').next().unwrap().to_string();
        let space = SpaceId::new(did.parse::<DIDBuf>()?, name.parse()?)?;
        Ok((jwk, vm, did, space))
    }

    fn host_delegation_header(
        &self,
        jwk: &JWK,
        vm: &str,
        space: &SpaceId,
        nonce: &str,
    ) -> Result<String> {
        let mut caps = Capabilities::new();
        caps.with_action(
            space
                .clone()
                .to_resource("space".parse::<Service>()?, None, None, None)
                .as_uri(),
            "tinycloud.space/host".parse::<UcanAbility>()?,
            [std::collections::BTreeMap::<String, Value>::new()],
        );
        Ok(Payload {
            issuer: vm.parse::<DIDURLBuf>()?,
            audience: self.node_did.parse::<DIDBuf>()?,
            not_before: None,
            expiration: NumericDate::try_from_seconds(
                whole_seconds_from_now(3600).unix_timestamp() as f64,
            )?,
            nonce: Some(nonce.to_string()),
            facts: Some(Vec::<Value>::new()),
            proof: vec![],
            attenuation: caps,
        }
        .sign(jwk.get_algorithm().unwrap_or_default(), jwk)?
        .encode()?)
    }

    async fn delegate_host(
        &self,
        jwk: &JWK,
        vm: &str,
        space: &SpaceId,
        nonce: &str,
    ) -> Result<(Status, Value)> {
        let header = self.host_delegation_header(jwk, vm, space, nonce)?;
        let resp = self
            .client
            .post("/delegate")
            .header(Header::new("Authorization", header))
            .dispatch()
            .await;
        let status = resp.status();
        let body = resp.into_string().await.unwrap_or_default();
        let json = serde_json::from_str(&body).unwrap_or(Value::String(body));
        Ok((status, json))
    }

    fn invoke_header(
        jwk: &JWK,
        vm: &str,
        space: &SpaceId,
        service: &str,
        ability: &str,
        path: Option<&str>,
        nonce: &str,
    ) -> Result<String> {
        use tinycloud_auth::authorization::{make_invocation_from_uris, Cid, InvocationOptions};
        let resource = space.clone().to_resource(
            service.parse::<Service>()?,
            path.map(|p| p.parse::<AuthPath>()).transpose()?,
            None,
            None,
        );
        Ok(make_invocation_from_uris(
            [(resource.as_uri(), [ability.parse()?])],
            &Cid::default(),
            jwk,
            vm,
            whole_seconds_from_now(300).unix_timestamp() as f64,
            InvocationOptions {
                not_before: None,
                nonce: Some(nonce.to_string()),
                facts: None,
                proof: Some(vec![]),
            },
        )?
        .encode()?)
    }

    async fn kv_put(
        &self,
        jwk: &JWK,
        vm: &str,
        space: &SpaceId,
        key: &str,
        bytes: &[u8],
        nonce: &str,
    ) -> Result<(Status, Value)> {
        let header =
            Self::invoke_header(jwk, vm, space, "kv", "tinycloud.kv/put", Some(key), nonce)?;
        let resp = self
            .client
            .post("/invoke")
            .header(Header::new("Authorization", header))
            .header(ContentType::Binary)
            .body(bytes)
            .dispatch()
            .await;
        let status = resp.status();
        let body = resp.into_string().await.unwrap_or_default();
        Ok((
            status,
            serde_json::from_str(&body).unwrap_or(Value::String(body)),
        ))
    }

    async fn kv_op(
        &self,
        jwk: &JWK,
        vm: &str,
        space: &SpaceId,
        ability: &str,
        key: &str,
        nonce: &str,
    ) -> Result<(Status, Value)> {
        let header = Self::invoke_header(jwk, vm, space, "kv", ability, Some(key), nonce)?;
        let resp = self
            .client
            .post("/invoke")
            .header(Header::new("Authorization", header))
            .header(ContentType::JSON)
            .body("{}")
            .dispatch()
            .await;
        let status = resp.status();
        let body = resp.into_string().await.unwrap_or_default();
        Ok((
            status,
            serde_json::from_str(&body).unwrap_or(Value::String(body)),
        ))
    }

    async fn sql_req(
        &self,
        jwk: &JWK,
        vm: &str,
        space: &SpaceId,
        ability: &str,
        req: &SqlRequest,
        nonce: &str,
    ) -> Result<(Status, Value)> {
        let header = Self::invoke_header(jwk, vm, space, "sql", ability, None, nonce)?;
        let resp = self
            .client
            .post("/invoke")
            .header(Header::new("Authorization", header))
            .header(ContentType::JSON)
            .body(serde_json::to_string(req)?)
            .dispatch()
            .await;
        let status = resp.status();
        let body = resp.into_string().await.unwrap_or_default();
        Ok((
            status,
            serde_json::from_str(&body).unwrap_or(Value::String(body)),
        ))
    }
}

#[tokio::test]
async fn owner_only_auto_pins_first_owner_and_refuses_second_owner() -> Result<()> {
    let hosting = HostingConfig {
        mode: HostingMode::OwnerOnly,
        ..Default::default()
    };
    let h = HostingTestHarness::new(hosting).await?;
    let (owner_jwk, owner_vm, owner_did, owner_space) =
        HostingTestHarness::create_owner("main").await?;
    let (guest_jwk, guest_vm, _, guest_space) = HostingTestHarness::create_owner("guest").await?;

    // First owner is auto-pinned and receives a valid signed acceptance receipt.
    let (status, json) = h
        .delegate_host(&owner_jwk, &owner_vm, &owner_space, "urn:uuid:pin-1")
        .await?;
    assert_eq!(status, Status::Ok, "auto-pin failed: {json}");
    let acceptance: HostingAcceptance = serde_json::from_value(json["hostingAcceptance"].clone())?;
    assert_eq!(acceptance.owner_did, owner_did);
    assert!(verify_hosting_acceptance(&acceptance)?);

    let stored = get_owner(&h.conn, &owner_did).await?.expect("owner row");
    assert_eq!(stored.status, OwnerStatus::Active);
    assert!(stored.acceptance_json.is_some());

    // A second owner is denied cleanly on owner_only.
    let (status, json) = h
        .delegate_host(&guest_jwk, &guest_vm, &guest_space, "urn:uuid:pin-2")
        .await?;
    assert_eq!(status, Status::Forbidden, "unexpected status: {json}");
    assert_eq!(json["error"], "hosting_not_allowed");
    Ok(())
}

#[tokio::test]
async fn owner_only_rejected_delegation_does_not_pin_allowlist() -> Result<()> {
    let hosting = HostingConfig {
        mode: HostingMode::OwnerOnly,
        ..Default::default()
    };
    let h = HostingTestHarness::new(hosting).await?;
    let (other_jwk, other_vm, other_did, other_space) =
        HostingTestHarness::create_owner("other").await?;
    let (owner_jwk, owner_vm, owner_did, owner_space) =
        HostingTestHarness::create_owner("owner").await?;

    // Expired hosting delegation must be rejected before touching operator_allowlist.
    let mut caps = Capabilities::new();
    caps.with_action(
        other_space
            .to_resource("space".parse::<Service>()?, None, None, None)
            .as_uri(),
        "tinycloud.space/host".parse::<UcanAbility>()?,
        [std::collections::BTreeMap::<String, Value>::new()],
    );
    let expired_header = Payload {
        issuer: other_vm.parse::<DIDURLBuf>()?,
        audience: h.node_did.parse::<DIDBuf>()?,
        not_before: None,
        expiration: NumericDate::try_from_seconds(
            whole_seconds_from_now(-3600).unix_timestamp() as f64
        )?,
        nonce: Some("urn:uuid:expired-pin".to_string()),
        facts: Some(Vec::<Value>::new()),
        proof: vec![],
        attenuation: caps,
    }
    .sign(other_jwk.get_algorithm().unwrap_or_default(), &other_jwk)?
    .encode()?;

    let resp = h
        .client
        .post("/delegate")
        .header(Header::new("Authorization", expired_header))
        .dispatch()
        .await;
    assert_ne!(resp.status(), Status::Ok);

    assert!(
        tinycloud_core::operator_hosting::list_owners(&h.conn)
            .await?
            .is_empty(),
        "rejected delegation must leave operator_allowlist empty"
    );
    assert!(get_owner(&h.conn, &other_did).await?.is_none());

    // The legitimate owner can still claim the node on owner_only.
    let (status, json) = h
        .delegate_host(&owner_jwk, &owner_vm, &owner_space, "urn:uuid:real-owner")
        .await?;
    assert_eq!(
        status,
        Status::Ok,
        "legitimate owner auto-pin failed: {json}"
    );
    assert!(get_owner(&h.conn, &owner_did).await?.is_some());
    Ok(())
}

#[tokio::test]
async fn allowlist_enforces_owner_policy_space_limit_and_quota_persistence() -> Result<()> {
    let _ = &HostingTestHarness::admin_header();
    let hosting = HostingConfig {
        mode: HostingMode::Allowlist,
        ..Default::default()
    };
    let h = HostingTestHarness::new(hosting).await?;
    let (friend_jwk, friend_vm, friend_did, space_one) =
        HostingTestHarness::create_owner("one").await?;
    // A second space of the same owner, so only the owner's maxSpaces refuses it.
    let space_two = SpaceId::new(friend_did.parse::<DIDBuf>()?, "two".parse()?)?;

    // Before allowlisting, hosting is refused.
    let (status, json) = h
        .delegate_host(&friend_jwk, &friend_vm, &space_one, "urn:uuid:allow-1")
        .await?;
    assert_eq!(status, Status::Forbidden);
    assert_eq!(json["error"], "hosting_not_allowed");

    // Admin adds owner with maxSpaces = 1.
    let put_resp = h
        .client
        .put(format!("/admin/owners/{friend_did}"))
        .header(HostingTestHarness::admin_header())
        .header(ContentType::JSON)
        .body(serde_json::json!({ "label": "Friend", "maxSpaces": 1 }).to_string())
        .dispatch()
        .await;
    assert_eq!(put_resp.status(), Status::Ok);

    // First space succeeds and issues a verified acceptance receipt.
    let (status, json) = h
        .delegate_host(&friend_jwk, &friend_vm, &space_one, "urn:uuid:allow-2")
        .await?;
    assert_eq!(status, Status::Ok, "{json}");
    let acceptance: HostingAcceptance = serde_json::from_value(json["hostingAcceptance"].clone())?;
    assert_eq!(acceptance.max_spaces, Some(1));
    assert!(verify_hosting_acceptance(&acceptance)?);

    // Second distinct space fails with space_limit_reached.
    let (status, json) = h
        .delegate_host(&friend_jwk, &friend_vm, &space_two, "urn:uuid:allow-3")
        .await?;
    assert_eq!(status, Status::Forbidden, "{json}");
    assert_eq!(json["error"], "space_limit_reached");
    assert_eq!(json["usedSpaces"], 1);
    assert_eq!(json["limitSpaces"], 1);

    // Per-space quota admin API persists to operator_space_quota.
    let quota_resp = h
        .client
        .put(format!("/admin/quota/{space_one}"))
        .header(HostingTestHarness::admin_header())
        .header(ContentType::JSON)
        .body(serde_json::json!({ "limit_bytes": 4096 }).to_string())
        .dispatch()
        .await;
    assert_eq!(quota_resp.status(), Status::Ok);
    let persisted = tinycloud_core::operator_hosting::list_space_quotas(&h.conn).await?;
    assert_eq!(persisted, vec![(space_one.to_string(), 4096)]);
    let _ = &h.quota_cache;
    Ok(())
}

#[tokio::test]
async fn owner_and_machine_storage_limits_enforce_402_and_507_without_manage_url() -> Result<()> {
    let hosting = HostingConfig {
        mode: HostingMode::Open,
        default_owner_storage_bytes: Some(ByteUnit::Byte(200)),
        machine_storage_limit: Some(ByteUnit::Byte(350)),
        manage_storage_url: None,
        ..Default::default()
    };
    let h = HostingTestHarness::new(hosting).await?;
    let (owner_a, owner_a_vm, owner_a_did, space_a1) =
        HostingTestHarness::create_owner("a1").await?;
    // Owner A's second space: the owner-wide 200-byte budget spans both.
    let space_a2 = SpaceId::new(owner_a_did.parse::<DIDBuf>()?, "a2".parse()?)?;
    let (owner_b, owner_b_vm, _, space_b1) = HostingTestHarness::create_owner("b1").await?;

    assert_eq!(
        h.delegate_host(&owner_a, &owner_a_vm, &space_a1, "urn:uuid:q-h1")
            .await?
            .0,
        Status::Ok
    );
    assert_eq!(
        h.delegate_host(&owner_a, &owner_a_vm, &space_a2, "urn:uuid:q-h2")
            .await?
            .0,
        Status::Ok
    );
    assert_eq!(
        h.delegate_host(&owner_b, &owner_b_vm, &space_b1, "urn:uuid:q-h3")
            .await?
            .0,
        Status::Ok
    );

    // Fill owner_a across space_a1 to exact 200 bytes.
    let (status, json) = h
        .kv_put(
            &owner_a,
            &owner_a_vm,
            &space_a1,
            "k1",
            &[b'a'; 200],
            "urn:uuid:q-p1",
        )
        .await?;
    assert_eq!(status, Status::Ok, "{json}");

    // Read tinycloud.space/info for empty space_a2: no manageUrl, account shows owner totals.
    let info_header = HostingTestHarness::invoke_header(
        &owner_a,
        &owner_a_vm,
        &space_a2,
        "space",
        "tinycloud.space/info",
        None,
        "urn:uuid:q-info",
    )?;
    let info_resp = h
        .client
        .post("/invoke")
        .header(Header::new("Authorization", info_header))
        .header(ContentType::JSON)
        .body("{}")
        .dispatch()
        .await;
    assert_eq!(info_resp.status(), Status::Ok);
    let info_json: Value = serde_json::from_str(&info_resp.into_string().await.unwrap())?;
    assert!(info_json.get("manageUrl").is_none(), "{info_json}");
    assert_eq!(info_json["account"]["usedBytes"], 200);
    assert_eq!(info_json["account"]["limitBytes"], 200);
    assert!(info_json["account"].get("plan").is_none(), "{info_json}");

    // Writing into empty space_a2 returns 402 with real owner totals, never Limit: 0 bytes.
    let (status, json) = h
        .kv_put(
            &owner_a,
            &owner_a_vm,
            &space_a2,
            "k2",
            b"x",
            "urn:uuid:q-p2",
        )
        .await?;
    assert_eq!(status, Status::new(402), "{json}");
    assert_eq!(json["error"], "storage_quota_exceeded");
    assert_eq!(json["account"]["usedBytes"], 200);
    assert_eq!(json["account"]["limitBytes"], 200);
    assert!(
        !json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("Limit: 0 bytes"),
        "{json}"
    );

    // Owner B fills remaining machine budget (200 + 150 == 350).
    let (status, json) = h
        .kv_put(
            &owner_b,
            &owner_b_vm,
            &space_b1,
            "b1",
            &[b'b'; 150],
            "urn:uuid:q-p3",
        )
        .await?;
    assert_eq!(status, Status::Ok, "{json}");

    // Next write from Owner B hits machine_storage_limit (350/350) -> 507 node_storage_full.
    let (status, json) = h
        .kv_put(
            &owner_b,
            &owner_b_vm,
            &space_b1,
            "b2",
            b"z",
            "urn:uuid:q-p4",
        )
        .await?;
    assert_eq!(status, Status::InsufficientStorage, "{json}");
    assert_eq!(json["error"], "node_storage_full");
    assert_eq!(json["node"]["usedBytes"], 350);
    assert_eq!(json["node"]["limitBytes"], 350);
    Ok(())
}

#[tokio::test]
async fn evicting_keeps_reads_exports_and_kv_del_then_purge_marks_evicted() -> Result<()> {
    let hosting = HostingConfig {
        mode: HostingMode::Open,
        ..Default::default()
    };
    let h = HostingTestHarness::new(hosting).await?;
    let (owner_jwk, owner_vm, owner_did, space) = HostingTestHarness::create_owner("ev").await?;

    assert_eq!(
        h.delegate_host(&owner_jwk, &owner_vm, &space, "urn:uuid:ev-h1")
            .await?
            .0,
        Status::Ok
    );
    assert_eq!(
        h.kv_put(
            &owner_jwk,
            &owner_vm,
            &space,
            "notes/a",
            b"hello",
            "urn:uuid:ev-p1"
        )
        .await?
        .0,
        Status::Ok
    );
    // Schema changes need `tinycloud.sql/schema`; row writes need `tinycloud.sql/write`.
    let (status, json) = h
        .sql_req(
            &owner_jwk,
            &owner_vm,
            &space,
            "tinycloud.sql/schema",
            &SqlRequest::Execute {
                schema: None,
                sql: "CREATE TABLE items (v TEXT)".to_string(),
                params: vec![],
            },
            "urn:uuid:ev-s0",
        )
        .await?;
    assert_eq!(status, Status::Ok, "sql schema: {json}");
    let (status, json) = h
        .sql_req(
            &owner_jwk,
            &owner_vm,
            &space,
            "tinycloud.sql/write",
            &SqlRequest::Execute {
                schema: None,
                sql: "INSERT INTO items VALUES ('ok')".to_string(),
                params: vec![],
            },
            "urn:uuid:ev-s1",
        )
        .await?;
    assert_eq!(status, Status::Ok, "sql write: {json}");

    // Evict owner: defaults to 7 day grace and returns signed eviction notice.
    let evict_resp = h
        .client
        .post(format!("/admin/owners/{owner_did}/evict"))
        .header(HostingTestHarness::admin_header())
        .header(ContentType::JSON)
        .body("{}")
        .dispatch()
        .await;
    assert_eq!(evict_resp.status(), Status::Ok);
    let evict_json: Value = serde_json::from_str(&evict_resp.into_string().await.unwrap())?;
    let eviction: HostingEviction = serde_json::from_value(evict_json["eviction"].clone())?;
    assert!(verify_hosting_eviction(&eviction)?);

    // Under evicting: KV read, SQL read, SQL export, and KV delete all work.
    assert_eq!(
        h.kv_op(
            &owner_jwk,
            &owner_vm,
            &space,
            "tinycloud.kv/get",
            "notes/a",
            "urn:uuid:ev-g1"
        )
        .await?
        .0,
        Status::Ok
    );
    assert_eq!(
        h.sql_req(
            &owner_jwk,
            &owner_vm,
            &space,
            "tinycloud.sql/read",
            &SqlRequest::Query {
                sql: "SELECT v FROM items".to_string(),
                params: vec![],
                max_rows: None,
                max_bytes: None,
            },
            "urn:uuid:ev-sr1",
        )
        .await?
        .0,
        Status::Ok
    );
    assert_eq!(
        h.sql_req(
            &owner_jwk,
            &owner_vm,
            &space,
            "tinycloud.sql/read",
            &SqlRequest::Export,
            "urn:uuid:ev-sx1",
        )
        .await?
        .0,
        Status::Ok
    );
    assert_eq!(
        h.kv_op(
            &owner_jwk,
            &owner_vm,
            &space,
            "tinycloud.kv/del",
            "notes/a",
            "urn:uuid:ev-d1"
        )
        .await?
        .0,
        Status::Ok
    );

    // Under evicting: KV put and SQL write are refused with 403 hosting_evicting + graceUntil.
    let (status, json) = h
        .kv_put(
            &owner_jwk,
            &owner_vm,
            &space,
            "notes/b",
            b"new",
            "urn:uuid:ev-p2",
        )
        .await?;
    assert_eq!(status, Status::Forbidden, "{json}");
    assert_eq!(json["error"], "hosting_evicting");
    assert!(json["graceUntil"].as_str().is_some());

    let (status, json) = h
        .sql_req(
            &owner_jwk,
            &owner_vm,
            &space,
            "tinycloud.sql/write",
            &SqlRequest::Execute {
                schema: None,
                sql: "INSERT INTO items VALUES ('blocked')".to_string(),
                params: vec![],
            },
            "urn:uuid:ev-s2",
        )
        .await?;
    assert_eq!(status, Status::Forbidden, "{json}");
    assert_eq!(json["error"], "hosting_evicting");

    // Purge owner spaces and mark owner evicted.
    let purge_resp = h
        .client
        .post(format!("/admin/owners/{owner_did}/purge"))
        .header(HostingTestHarness::admin_header())
        .dispatch()
        .await;
    assert_eq!(purge_resp.status(), Status::Ok);
    let purge_json: Value = serde_json::from_str(&purge_resp.into_string().await.unwrap())?;
    assert_eq!(
        purge_json["purgedSpaces"],
        serde_json::json!([space.to_string()])
    );
    let row = get_owner(&h.conn, &owner_did).await?.expect("evicted row");
    assert_eq!(row.status, OwnerStatus::Evicted);

    // Under evicted: both reads and writes are refused with 403 hosting_evicted.
    let (status, json) = h
        .kv_op(
            &owner_jwk,
            &owner_vm,
            &space,
            "tinycloud.kv/get",
            "notes/a",
            "urn:uuid:ev-g2",
        )
        .await?;
    assert_eq!(status, Status::Forbidden, "{json}");
    assert_eq!(json["error"], "hosting_evicted");

    let (status, json) = h
        .sql_req(
            &owner_jwk,
            &owner_vm,
            &space,
            "tinycloud.sql/read",
            &SqlRequest::Query {
                sql: "SELECT 1".to_string(),
                params: vec![],
                max_rows: None,
                max_bytes: None,
            },
            "urn:uuid:ev-sr2",
        )
        .await?;
    assert_eq!(status, Status::Forbidden, "{json}");
    assert_eq!(json["error"], "hosting_evicted");
    Ok(())
}
