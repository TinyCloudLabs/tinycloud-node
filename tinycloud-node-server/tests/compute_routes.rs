use std::path::PathBuf;

use base64::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use rocket::figment::providers::Serialized;
use rocket::figment::Figment;
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};
use tinycloud::compute::{ComputeService, COMPUTE_RECEIPT_SCHEMA, COMPUTE_ROOT_PROFILE_FACT_KEY};
use tinycloud::config::Config;
use tinycloud::TinyCloud;
use tinycloud_auth::ipld_core::cid::Cid;
use tinycloud_compute::worker::NetworkIsolation;
use tinycloud_compute::{FunctionCid, HostCallError, NodeDid, NodeProfile};
use tinycloud_core::database_migration;
use tinycloud_core::models::{compute_artifact, compute_binding_root, delegation};
use tinycloud_core::sea_orm::{
    ActiveValue::Set, ColumnTrait, ConnectionTrait, Database, EntityTrait, QueryFilter,
};

const OWNER_SEED: [u8; 32] = [0x11; 32];
const CALLER_SEED: [u8; 32] = [0x22; 32];

struct Identity {
    did: String,
    key: SigningKey,
}

impl Identity {
    fn from_seed(seed: [u8; 32]) -> Self {
        let key = SigningKey::from_bytes(&seed);
        let pub_bytes = key.verifying_key().to_bytes();
        let mut multicodec = Vec::with_capacity(34);
        multicodec.extend_from_slice(&[0xed, 0x01]);
        multicodec.extend_from_slice(&pub_bytes);
        let did = format!("did:key:z{}", bs58::encode(multicodec).into_string());
        Self { did, key }
    }

    fn space_id(&self, name: &str) -> String {
        let suffix = self.did.strip_prefix("did:").expect("did: prefix");
        format!("tinycloud:{suffix}:{name}")
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_ucan(
        &self,
        aud: &str,
        att: Value,
        fct: Option<Vec<Value>>,
        prf: Vec<String>,
        nbf: i64,
        exp: i64,
        nonce: Option<&str>,
    ) -> String {
        let pub_b64 = base64::encode_config(self.key.verifying_key().to_bytes(), URL_SAFE_NO_PAD);
        let header = json!({
            "alg": "EdDSA",
            "jwk": {
                "alg": "EdDSA",
                "crv": "Ed25519",
                "kty": "OKP",
                "x": pub_b64,
            },
            "typ": "JWT",
            "ucv": "0.10.0",
        });
        let mut payload = json!({
            "att": att,
            "aud": aud,
            "exp": exp,
            "iss": self.did,
            "nbf": nbf,
            "prf": prf,
        });
        if let Some(fct) = fct {
            payload["fct"] = Value::Array(fct);
        }
        if let Some(nonce) = nonce {
            payload["nnc"] = Value::String(nonce.to_owned());
        }
        let h_seg = base64::encode_config(serde_json::to_vec(&header).unwrap(), URL_SAFE_NO_PAD);
        let p_seg = base64::encode_config(serde_json::to_vec(&payload).unwrap(), URL_SAFE_NO_PAD);
        let signing_input = format!("{h_seg}.{p_seg}");
        let sig = self.key.sign(signing_input.as_bytes());
        let s_seg = base64::encode_config(sig.to_bytes(), URL_SAFE_NO_PAD);
        format!("{signing_input}.{s_seg}")
    }
}

fn now_secs() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn schema_hash_hex(schema: &Value) -> String {
    let compiled: tinycloud_compute::OutputSchema = serde_json::from_value(schema.clone()).unwrap();
    compiled.hash_hex()
}

fn wat_fixed_json(body: &str) -> Vec<u8> {
    let src = format!(
        r#"
(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 256) "{}")
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 512))
    (i32.store (i32.const 4) (i32.const 1024))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
    (i32.store (i32.const 0) (i32.const 256))
    (i32.store (i32.const 4) (i32.const {}))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))))
"#,
        body.replace('\\', "\\\\").replace('"', "\\\""),
        body.len()
    );
    wat::parse_str(src).unwrap()
}

fn wat_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn wat_kv_sql_guest() -> Vec<u8> {
    let req_kv = r#"{"op":"kv-get","key":"public/rate"}"#;
    let req_sql =
        r#"{"op":"sql-query","database":"appdb","sql":"SELECT score FROM metrics WHERE id = 1"}"#;
    let req_write =
        r#"{"op":"sql-query","database":"appdb","sql":"INSERT INTO metrics VALUES (2, 99)"}"#;
    let req_unauth = r#"{"op":"kv-get","key":"private/secret"}"#;
    let template = r#"{"kvErr":0,"kvMatched":false,"sqlErr":0,"sqlMatched":false,"writeErr":0,"unauthKvErr":0}"#;

    let off_kv_err = 3072 + template.find("\"kvErr\":0").unwrap() + "\"kvErr\":".len();
    let off_kv_match =
        3072 + template.find("\"kvMatched\":false").unwrap() + "\"kvMatched\":".len();
    let off_sql_err = 3072 + template.find("\"sqlErr\":0").unwrap() + "\"sqlErr\":".len();
    let off_sql_match =
        3072 + template.find("\"sqlMatched\":false").unwrap() + "\"sqlMatched\":".len();
    let off_write_err = 3072 + template.find("\"writeErr\":0").unwrap() + "\"writeErr\":".len();
    let off_unauth_err =
        3072 + template.find("\"unauthKvErr\":0").unwrap() + "\"unauthKvErr\":".len();

    let src = format!(
        r#"
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "tinycloud_compute_v1" "host_call" (func $host_call (param i32 i32 i32) (result i32)))
  (import "tinycloud_compute_v1" "host_read_response" (func $host_read (param i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 512) "{req_kv_esc}")
  (data (i32.const 1024) "{req_sql_esc}")
  (data (i32.const 1536) "{req_write_esc}")
  (data (i32.const 2048) "{req_unauth_esc}")
  (data (i32.const 2560) "aGVsbG8")
  (data (i32.const 2600) "77")
  (data (i32.const 2640) "true ")
  (data (i32.const 3072) "{template_esc}")

  (func $copy5 (param $dst i32) (param $src i32)
    (i32.store8 (local.get $dst) (i32.load8_u (local.get $src)))
    (i32.store8 (i32.add (local.get $dst) (i32.const 1)) (i32.load8_u (i32.add (local.get $src) (i32.const 1))))
    (i32.store8 (i32.add (local.get $dst) (i32.const 2)) (i32.load8_u (i32.add (local.get $src) (i32.const 2))))
    (i32.store8 (i32.add (local.get $dst) (i32.const 3)) (i32.load8_u (i32.add (local.get $src) (i32.const 3))))
    (i32.store8 (i32.add (local.get $dst) (i32.const 4)) (i32.load8_u (i32.add (local.get $src) (i32.const 4)))))

  (func $contains (param $hay i32) (param $hay_len i32) (param $pat i32) (param $pat_len i32) (result i32)
    (local $i i32)
    (local $j i32)
    (local $limit i32)
    (local $ok i32)
    (if (i32.lt_u (local.get $hay_len) (local.get $pat_len))
      (then (return (i32.const 0))))
    (local.set $limit (i32.add (i32.sub (local.get $hay_len) (local.get $pat_len)) (i32.const 1)))
    (local.set $i (i32.const 0))
    (block $done
      (loop $outer
        (br_if $done (i32.ge_u (local.get $i) (local.get $limit)))
        (local.set $j (i32.const 0))
        (local.set $ok (i32.const 1))
        (block $inner_done
          (loop $inner
            (br_if $inner_done (i32.ge_u (local.get $j) (local.get $pat_len)))
            (if (i32.ne
                  (i32.load8_u (i32.add (local.get $hay) (i32.add (local.get $i) (local.get $j))))
                  (i32.load8_u (i32.add (local.get $pat) (local.get $j))))
              (then
                (local.set $ok (i32.const 0))
                (br $inner_done)))
            (local.set $j (i32.add (local.get $j) (i32.const 1)))
            (br $inner)))
        (if (local.get $ok)
          (then (return (i32.const 1))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $outer)))
    (i32.const 0))

  (func (export "_start")
    (local $err i32)
    (local $len i32)

    ;; 1. kv-get authorized key
    (local.set $err (call $host_call (i32.const 512) (i32.const {req_kv_len}) (i32.const 64)))
    (i32.store8 (i32.const {off_kv_err}) (i32.add (i32.const 48) (local.get $err)))
    (if (i32.eq (local.get $err) (i32.const 0))
      (then
        (local.set $len (i32.load (i32.const 64)))
        (drop (call $host_read (i32.const 4096) (local.get $len)))
        (if (call $contains (i32.const 4096) (local.get $len) (i32.const 2560) (i32.const 7))
          (then (call $copy5 (i32.const {off_kv_match}) (i32.const 2640))))))

    ;; 2. sql-query read
    (local.set $err (call $host_call (i32.const 1024) (i32.const {req_sql_len}) (i32.const 68)))
    (i32.store8 (i32.const {off_sql_err}) (i32.add (i32.const 48) (local.get $err)))
    (if (i32.eq (local.get $err) (i32.const 0))
      (then
        (local.set $len (i32.load (i32.const 68)))
        (drop (call $host_read (i32.const 8192) (local.get $len)))
        (if (call $contains (i32.const 8192) (local.get $len) (i32.const 2600) (i32.const 2))
          (then (call $copy5 (i32.const {off_sql_match}) (i32.const 2640))))))

    ;; 3. sql-query mutation attempt (refused)
    (local.set $err (call $host_call (i32.const 1536) (i32.const {req_write_len}) (i32.const 72)))
    (i32.store8 (i32.const {off_write_err}) (i32.add (i32.const 48) (local.get $err)))

    ;; 4. unauthorized kv-get outside root scope (refused)
    (local.set $err (call $host_call (i32.const 2048) (i32.const {req_unauth_len}) (i32.const 76)))
    (i32.store8 (i32.const {off_unauth_err}) (i32.add (i32.const 48) (local.get $err)))

    ;; write result JSON
    (i32.store (i32.const 0) (i32.const 3072))
    (i32.store (i32.const 4) (i32.const {template_len}))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))))
"#,
        req_kv_esc = wat_escape(req_kv),
        req_sql_esc = wat_escape(req_sql),
        req_write_esc = wat_escape(req_write),
        req_unauth_esc = wat_escape(req_unauth),
        template_esc = wat_escape(template),
        req_kv_len = req_kv.len(),
        req_sql_len = req_sql.len(),
        req_write_len = req_write.len(),
        req_unauth_len = req_unauth.len(),
        template_len = template.len(),
    );
    wat::parse_str(src).unwrap()
}

fn wat_kv_sql_probes_guest() -> Vec<u8> {
    let req_kv = r#"{"op":"kv-get","key":"public/rate"}"#;
    let req_pragma = r#"{"op":"sql-query","database":"appdb","sql":"PRAGMA table_info(metrics)"}"#;
    let req_attach =
        r#"{"op":"sql-query","database":"appdb","sql":"ATTACH DATABASE ':memory:' AS aux"}"#;
    let req_cte = r#"{"op":"sql-query","database":"appdb","sql":"WITH ins AS (INSERT INTO metrics VALUES (3, 100) RETURNING id) SELECT * FROM ins"}"#;
    let template = r#"{"kvErr":0,"pragmaErr":0,"attachErr":0,"cteErr":0}"#;

    let off_kv_err = 3072 + template.find("\"kvErr\":0").unwrap() + "\"kvErr\":".len();
    let off_pragma_err = 3072 + template.find("\"pragmaErr\":0").unwrap() + "\"pragmaErr\":".len();
    let off_attach_err = 3072 + template.find("\"attachErr\":0").unwrap() + "\"attachErr\":".len();
    let off_cte_err = 3072 + template.find("\"cteErr\":0").unwrap() + "\"cteErr\":".len();

    let src = format!(
        r#"
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "tinycloud_compute_v1" "host_call" (func $host_call (param i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 512) "{req_kv_esc}")
  (data (i32.const 1024) "{req_pragma_esc}")
  (data (i32.const 1536) "{req_attach_esc}")
  (data (i32.const 2048) "{req_cte_esc}")
  (data (i32.const 3072) "{template_esc}")
  (func (export "_start")
    (local $err i32)
    (local.set $err (call $host_call (i32.const 512) (i32.const {req_kv_len}) (i32.const 64)))
    (i32.store8 (i32.const {off_kv_err}) (i32.add (i32.const 48) (local.get $err)))
    (local.set $err (call $host_call (i32.const 1024) (i32.const {req_pragma_len}) (i32.const 68)))
    (i32.store8 (i32.const {off_pragma_err}) (i32.add (i32.const 48) (local.get $err)))
    (local.set $err (call $host_call (i32.const 1536) (i32.const {req_attach_len}) (i32.const 72)))
    (i32.store8 (i32.const {off_attach_err}) (i32.add (i32.const 48) (local.get $err)))
    (local.set $err (call $host_call (i32.const 2048) (i32.const {req_cte_len}) (i32.const 76)))
    (i32.store8 (i32.const {off_cte_err}) (i32.add (i32.const 48) (local.get $err)))
    (i32.store (i32.const 0) (i32.const 3072))
    (i32.store (i32.const 4) (i32.const {template_len}))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))))
"#,
        req_kv_esc = wat_escape(req_kv),
        req_pragma_esc = wat_escape(req_pragma),
        req_attach_esc = wat_escape(req_attach),
        req_cte_esc = wat_escape(req_cte),
        template_esc = wat_escape(template),
        req_kv_len = req_kv.len(),
        req_pragma_len = req_pragma.len(),
        req_attach_len = req_attach.len(),
        req_cte_len = req_cte.len(),
        template_len = template.len(),
    );
    wat::parse_str(src).unwrap()
}

async fn boot_node_with(
    compute_enabled: bool,
    configure: impl FnOnce(&mut Config),
) -> (Client, tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.storage.datadir = dir.path().to_path_buf();
    cfg.compute.enabled = compute_enabled;
    cfg.compute.profile = NodeProfile::Local;
    cfg.compute.network_isolation = Some(NetworkIsolation::BestEffort);
    if compute_enabled {
        cfg.compute.signing_deletion_ledger_path = Some(dir.path().join("signing-deletions.jsonl"));
    }
    configure(&mut cfg);

    let figment = Figment::from(rocket::Config::default()).merge(Serialized::defaults(cfg.clone()));
    let worker_bin = PathBuf::from(env!("CARGO_BIN_EXE_tinycloud-node"));
    let rocket = tinycloud::app_with_compute_worker(&figment, &cfg, worker_bin)
        .await
        .unwrap();
    let client = Client::tracked(rocket).await.unwrap();
    let info_resp = client.get("/info").dispatch().await;
    assert_eq!(info_resp.status(), Status::Ok);
    let info: Value = serde_json::from_str(&info_resp.into_string().await.unwrap()).unwrap();
    let node_did = info["nodeId"].as_str().unwrap().to_owned();
    (client, dir, node_did)
}

async fn boot_node(compute_enabled: bool) -> (Client, tempfile::TempDir, String) {
    boot_node_with(compute_enabled, |_| {}).await
}

#[allow(clippy::too_many_arguments)]
fn binding_root_token_with_prf(
    owner: &Identity,
    node_did: &str,
    space: &str,
    binding_id: &str,
    function_cid: &FunctionCid,
    output_schema_hash_hex: &str,
    caps: Value,
    prf: Vec<String>,
) -> String {
    let now = now_secs();
    owner.sign_ucan(
        node_did,
        caps,
        Some(vec![json!({
            COMPUTE_ROOT_PROFILE_FACT_KEY: {
                "profile": "compute-binding-root/v1",
                "space": space,
                "bindingId": binding_id,
                "functionCid": function_cid.to_string(),
                "outputSchemaHashHex": output_schema_hash_hex,
                "nonTransferable": true,
            }
        })]),
        prf,
        now - 10,
        now + 3600,
        Some(&uuid::Uuid::new_v4().to_string()),
    )
}

fn binding_root_token(
    owner: &Identity,
    node_did: &str,
    space: &str,
    binding_id: &str,
    function_cid: &FunctionCid,
    output_schema_hash_hex: &str,
    caps: Value,
) -> String {
    binding_root_token_with_prf(
        owner,
        node_did,
        space,
        binding_id,
        function_cid,
        output_schema_hash_hex,
        caps,
        vec![],
    )
}

async fn deploy_artifact(
    client: &Client,
    owner: &Identity,
    node_did: &str,
    space: &str,
    wasm: &[u8],
) -> (Status, Value, FunctionCid) {
    let cid = FunctionCid::of(wasm);
    let now = now_secs();
    let auth = owner.sign_ucan(
        node_did,
        json!({ format!("{space}/compute/artifacts/{cid}"): { "tinycloud.compute/deploy": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some(&uuid::Uuid::new_v4().to_string()),
    );
    let resp = client
        .put(format!("/{space}/compute/artifacts/{cid}"))
        .header(Header::new("Authorization", auth))
        .body(wasm)
        .dispatch()
        .await;
    let status = resp.status();
    let body =
        serde_json::from_str(&resp.into_string().await.unwrap_or_default()).unwrap_or(Value::Null);
    (status, body, cid)
}

#[allow(clippy::too_many_arguments)]
async fn put_binding_req(
    client: &Client,
    owner: &Identity,
    node_did: &str,
    space: &str,
    binding_id: &str,
    function_cid: FunctionCid,
    output_schema: &Value,
    root_caps: Value,
    resource_limits: Value,
    reads_presentation: bool,
    confirmed: bool,
) -> (Status, Value) {
    let node_did_typed: NodeDid = node_did.parse().unwrap();
    let schema_hash = schema_hash_hex(output_schema);
    let root = binding_root_token(
        owner,
        node_did,
        space,
        binding_id,
        &function_cid,
        &schema_hash,
        root_caps,
    );
    let mut payload = json!({
        "manifest": {
            "space": space,
            "bindingId": binding_id,
            "functionCid": function_cid.to_string(),
            "outputSchema": output_schema,
            "provenance": { "kind": "custom" },
            "routing": { "mode": "pinned-primary", "primary": node_did_typed.as_str() },
            "resourceLimits": resource_limits,
            "readsPresentation": reads_presentation,
        },
        "bindingRoot": root,
    });
    if confirmed {
        payload["confirmation"] = json!({
            "functionCid": function_cid.to_string(),
            "outputSchemaHashHex": schema_hash,
            "confirmedBy": owner.did,
        });
    }
    let now = now_secs();
    let nonce = uuid::Uuid::new_v4().to_string();
    let auth = owner.sign_ucan(
        node_did,
        json!({ format!("{space}/compute/bindings/{binding_id}"): { "tinycloud.compute/bind": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some(&nonce),
    );
    let resp = client
        .put(format!("/{space}/compute/bindings/{binding_id}"))
        .header(Header::new("Authorization", auth))
        .header(ContentType::JSON)
        .body(payload.to_string())
        .dispatch()
        .await;
    let status = resp.status();
    let body =
        serde_json::from_str(&resp.into_string().await.unwrap_or_default()).unwrap_or(Value::Null);
    (status, body)
}

#[allow(clippy::too_many_arguments)]
async fn invoke_path(
    client: &Client,
    caller: &Identity,
    node_did: &str,
    space: &str,
    binding_id: &str,
    path: &str,
    proof: Vec<String>,
    input: Value,
) -> (Status, Value) {
    let now = now_secs();
    let nonce = uuid::Uuid::new_v4().to_string();
    let auth = caller.sign_ucan(
        node_did,
        json!({ format!("{space}/compute/bindings/{binding_id}"): { "tinycloud.compute/execute": [{}] } }),
        None,
        proof,
        now - 10,
        now + 300,
        Some(&nonce),
    );
    let resp = client
        .post(path)
        .header(Header::new("Authorization", auth))
        .header(ContentType::JSON)
        .body(input.to_string())
        .dispatch()
        .await;
    let status = resp.status();
    let text = resp.into_string().await.unwrap_or_default();
    let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, body)
}

#[tokio::test]
async fn compute_routes_return_404_when_disabled() {
    let (client, _dir, node_did) = boot_node(false).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");
    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (status, _, _) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(status, Status::NotFound);

    let resp = client
        .get(format!("/{space}/compute/bindings"))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::NotFound);

    let resp = client
        .post("/ca_00000000000000000000000000000000/compute/bindings/b1/invoke")
        .body("{}")
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::NotFound);
}

#[tokio::test]
async fn artifact_upload_validates_cid_shape_and_compiles() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");

    let valid_wasm = wat_fixed_json(r#"{"present":true}"#);
    let valid_cid = FunctionCid::of(&valid_wasm);

    // Mismatched body against valid CID -> 400
    let now = now_secs();
    let auth = owner.sign_ucan(
        &node_did,
        json!({ format!("{space}/compute/artifacts/{valid_cid}"): { "tinycloud.compute/deploy": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some("mismatch-1"),
    );
    let mismatch_resp = client
        .put(format!("/{space}/compute/artifacts/{valid_cid}"))
        .header(Header::new("Authorization", auth))
        .body(b"\0asm\x01\0\0\0".as_slice())
        .dispatch()
        .await;
    assert_eq!(mismatch_resp.status(), Status::BadRequest);

    // Invalid WASM shape (missing memory export) matching its own CID -> 400 from compile worker
    let bad_shape_wasm = wat::parse_str(r#"(module (func (export "_start")))"#).unwrap();
    let (bad_status, bad_body, _) =
        deploy_artifact(&client, &owner, &node_did, &space, &bad_shape_wasm).await;
    assert_eq!(bad_status, Status::BadRequest, "{bad_body}");
    assert_eq!(bad_body["error"], "module_invalid");

    // Valid WASM -> 200
    let (ok_status, ok_body, cid) =
        deploy_artifact(&client, &owner, &node_did, &space, &valid_wasm).await;
    assert_eq!(ok_status, Status::Ok, "{ok_body}");
    assert_eq!(ok_body["cid"], cid.to_string());
    assert_eq!(ok_body["tier"], "cranelift");
}

#[tokio::test]
async fn binding_admission_execution_receipt_and_listing() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let caller = Identity::from_seed(CALLER_SEED);
    let space = owner.space_id("default");
    let binding_id = "geofence.v1";

    let wasm = wat_fixed_json(r#"{ "present" : true , "count" : 42 }"#);
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);

    let schema = json!({
        "type": "object",
        "required": ["present", "count"],
        "properties": {
            "present": { "type": "boolean" },
            "count": { "type": "integer" }
        },
        "additionalProperties": false
    });
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });

    // Without custom-code confirmation -> 409 custom_code_confirmation_required
    let (unconfirmed_status, unconfirmed_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        root_caps.clone(),
        json!({}),
        false,
        false,
    )
    .await;
    assert_eq!(unconfirmed_status, Status::Conflict, "{unconfirmed_body}");
    assert_eq!(
        unconfirmed_body["error"],
        "custom_code_confirmation_required"
    );

    // With confirmation -> 200 with ca_... alias
    let (ok_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        root_caps.clone(),
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(ok_status, Status::Ok, "{bind_body}");
    let alias = bind_body["spaceAlias"].as_str().unwrap().to_owned();
    assert!(alias.starts_with("ca_") && alias.len() == 35, "{alias}");
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();
    assert_eq!(
        invoke_url,
        format!("/{alias}/compute/bindings/{binding_id}/invoke")
    );

    // Updating the binding preserves spaceAlias
    let (upd_status, upd_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        root_caps,
        json!({ "maxDailyCalls": 10 }),
        false,
        true,
    )
    .await;
    assert_eq!(upd_status, Status::Ok, "{upd_body}");
    assert_eq!(upd_body["spaceAlias"], alias);

    // List and get bindings
    let now = now_secs();
    let list_auth = owner.sign_ucan(
        &node_did,
        json!({ format!("{space}/compute"): { "tinycloud.compute/list": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some("list-1"),
    );
    let list_resp = client
        .get(format!("/{space}/compute/bindings"))
        .header(Header::new("Authorization", list_auth))
        .dispatch()
        .await;
    assert_eq!(list_resp.status(), Status::Ok);
    let list_json: Value = serde_json::from_str(&list_resp.into_string().await.unwrap()).unwrap();
    assert_eq!(list_json.as_array().unwrap().len(), 1);
    assert_eq!(list_json[0]["spaceAlias"], alias);

    let get_auth = owner.sign_ucan(
        &node_did,
        json!({ format!("{space}/compute/bindings/{binding_id}"): { "tinycloud.compute/list": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some("get-1"),
    );
    let get_resp = client
        .get(format!("/{space}/compute/bindings/{binding_id}"))
        .header(Header::new("Authorization", get_auth))
        .dispatch()
        .await;
    assert_eq!(get_resp.status(), Status::Ok);

    // Owner delegates tinycloud.compute/execute to caller and caller invokes via opaque alias URL
    let grant = owner.sign_ucan(
        &caller.did,
        json!({ format!("{space}/compute/bindings/{binding_id}"): { "tinycloud.compute/execute": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 600,
        Some("grant-exec"),
    );
    let del_resp = client
        .post("/delegate")
        .header(Header::new("Authorization", grant.clone()))
        .dispatch()
        .await;
    assert_eq!(del_resp.status(), Status::Ok);
    let grant_cid = serde_json::from_str::<Value>(&del_resp.into_string().await.unwrap()).unwrap()
        ["cid"]
        .as_str()
        .unwrap()
        .to_owned();

    let (inv_status, inv_body) = invoke_path(
        &client,
        &caller,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![grant_cid],
        json!({ "lat": 37.7 }),
    )
    .await;
    assert_eq!(inv_status, Status::Ok, "{inv_body}");
    assert_eq!(inv_body["output"], json!({ "count": 42, "present": true }));

    let receipt = &inv_body["receipt"];
    assert_eq!(receipt["schema"], COMPUTE_RECEIPT_SCHEMA);
    assert_eq!(receipt["space"], alias);
    let receipt_str = receipt.to_string();
    assert!(
        !receipt_str.contains(&space),
        "canonical space leaked into receipt"
    );
    assert!(receipt.get("fuelConsumed").is_none());
    assert!(receipt.get("sqlRowsScanned").is_none());
    assert!(receipt.get("durationMs").is_none());
    ComputeService::verify_receipt(receipt, &node_did).unwrap();
}

#[tokio::test]
async fn host_proxy_serves_kv_and_read_only_sql_and_blocks_mutations() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");
    let now = now_secs();

    // Host space on the node before seeding KV/SQL via /invoke
    let peer = client
        .get(format!("/peer/generate/{space}"))
        .dispatch()
        .await
        .into_string()
        .await
        .unwrap();
    let host_auth = owner.sign_ucan(
        peer.trim(),
        json!({ format!("{space}/space"): { "tinycloud.space/host": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some("host-space"),
    );
    let host_resp = client
        .post("/delegate")
        .header(Header::new("Authorization", host_auth))
        .dispatch()
        .await;
    assert_eq!(host_resp.status(), Status::Ok);

    // Seed KV keys: public/rate -> "hello", private/secret -> "hidden"
    for (k, v) in [("public/rate", "hello"), ("private/secret", "hidden")] {
        let auth = owner.sign_ucan(
            &node_did,
            json!({ format!("{space}/kv/{k}"): { "tinycloud.kv/put": [{}] } }),
            None,
            vec![],
            now - 10,
            now + 300,
            Some(&format!("kv-{k}")),
        );
        let resp = client
            .post("/invoke")
            .header(Header::new("Authorization", auth))
            .body(v.as_bytes())
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    // Seed SQLite database `appdb` via `/invoke`
    let ddl_auth = owner.sign_ucan(
        &node_did,
        json!({
            format!("{space}/sql/appdb"): {
                "tinycloud.sql/schema": [{}]
            }
        }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some("sql-seed-ddl"),
    );
    let ddl_resp = client
        .post("/invoke")
        .header(Header::new("Authorization", ddl_auth))
        .header(ContentType::JSON)
        .body(
            json!({
                "action": "execute",
                "sql": "CREATE TABLE metrics (id INTEGER PRIMARY KEY, score INTEGER)",
                "params": []
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(ddl_resp.status(), Status::Ok);

    let insert_auth = owner.sign_ucan(
        &node_did,
        json!({
            format!("{space}/sql/appdb"): {
                "tinycloud.sql/write": [{}]
            }
        }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some("sql-seed-insert"),
    );
    let seed_resp = client
        .post("/invoke")
        .header(Header::new("Authorization", insert_auth))
        .header(ContentType::JSON)
        .body(
            json!({
                "action": "execute",
                "sql": "INSERT INTO metrics VALUES (1, 77)",
                "params": []
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(seed_resp.status(), Status::Ok);

    // Deploy host-calling WASM guest & bind with read-only scopes on kv/public/* and sql/appdb
    let wasm = wat_kv_sql_guest();
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);

    let schema = json!({
        "type": "object",
        "required": ["kvErr", "kvMatched", "sqlErr", "sqlMatched", "writeErr", "unauthKvErr"],
        "properties": {
            "kvErr": { "type": "integer" },
            "kvMatched": { "type": "boolean" },
            "sqlErr": { "type": "integer" },
            "sqlMatched": { "type": "boolean" },
            "writeErr": { "type": "integer" },
            "unauthKvErr": { "type": "integer" }
        },
        "additionalProperties": false
    });
    let root_caps = json!({
        format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] },
        format!("{space}/sql/appdb"): { "tinycloud.sql/read": [{}] }
    });
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        "reader.v1",
        cid,
        &schema,
        root_caps,
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();

    let (inv_status, inv_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        "reader.v1",
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(inv_status, Status::Ok, "{inv_body}");
    assert_eq!(
        inv_body["output"],
        json!({
            "kvErr": 0,
            "kvMatched": true,
            "sqlErr": 0,
            "sqlMatched": true,
            "writeErr": 4,
            "unauthKvErr": 3,
        })
    );

    // Verify guest INSERT did not modify metrics table
    let q_auth = owner.sign_ucan(
        &node_did,
        json!({ format!("{space}/sql/appdb"): { "tinycloud.sql/read": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some("sql-verify"),
    );
    let q_resp = client
        .post("/invoke")
        .header(Header::new("Authorization", q_auth))
        .header(ContentType::JSON)
        .body(
            json!({"action":"query","sql":"SELECT count(*) FROM metrics","params":[]}).to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(q_resp.status(), Status::Ok);
    let q_json: Value = serde_json::from_str(&q_resp.into_string().await.unwrap()).unwrap();
    assert_eq!(q_json["rows"][0][0], json!(1));
}

/// A function's SQL read follows the SQL identity fence: it is refused while
/// the durable or the configured fence is on and answers while both are off.
/// Its KV reads do not depend on the fence.
#[tokio::test]
async fn function_sql_reads_follow_the_identity_fence() {
    let shared = tempfile::tempdir().unwrap();
    let boot = |write_fence: bool| {
        let datadir = shared.path().to_path_buf();
        boot_node_with(true, move |cfg| {
            cfg.compute.signing_deletion_ledger_path =
                Some(datadir.join("signing-deletions.jsonl"));
            cfg.storage.datadir = datadir;
            cfg.database.write_fence = write_fence;
        })
    };
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");
    let schema = json!({
        "type": "object",
        "required": ["kvErr", "kvMatched", "sqlErr", "sqlMatched", "writeErr", "unauthKvErr"],
        "properties": {
            "kvErr": { "type": "integer" },
            "kvMatched": { "type": "boolean" },
            "sqlErr": { "type": "integer" },
            "sqlMatched": { "type": "boolean" },
            "writeErr": { "type": "integer" },
            "unauthKvErr": { "type": "integer" }
        },
        "additionalProperties": false
    });
    let output = |fenced: bool| {
        json!({
            "kvErr": 0,
            "kvMatched": true,
            "sqlErr": if fenced { HostCallError::InternalError.code() } else { 0 },
            "sqlMatched": !fenced,
            "writeErr": HostCallError::CaveatViolation.code(),
            "unauthKvErr": HostCallError::CapabilityDenied.code(),
        })
    };

    let (client, _dir, node_did) = boot(false).await;
    host_space_with_kv_and_metrics(&client, &owner, &node_did, &space).await;
    let (status, body, cid) =
        deploy_artifact(&client, &owner, &node_did, &space, &wat_kv_sql_guest()).await;
    assert_eq!(status, Status::Ok, "{body}");
    let (status, body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        "reader.v1",
        cid,
        &schema,
        json!({
            format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] },
            format!("{space}/sql/appdb"): { "tinycloud.sql/read": [{}] }
        }),
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let path = body["invokePath"].as_str().unwrap().to_owned();

    let conn = Database::connect(format!(
        "sqlite://{}",
        shared.path().join("caps.db").display()
    ))
    .await
    .unwrap();
    for fenced in [false, true, false] {
        database_migration::set_fence(&conn, fenced).await.unwrap();
        let (status, body) = invoke_path(
            &client,
            &owner,
            &node_did,
            &space,
            "reader.v1",
            &path,
            vec![],
            json!({}),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(body["output"], output(fenced), "durable fence {fenced}");
    }
    conn.close().await.unwrap();
    drop(client);

    // The same node started with `database.write_fence` on.
    let (client, _dir, node_did) = boot(true).await;
    let (status, body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        "reader.v1",
        &path,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["output"], output(true), "configured fence");
}

#[tokio::test]
async fn output_schema_violation_and_presentation_unavailable_are_refused() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");

    let bad_out_wasm = wat_fixed_json(r#"{"extra":"nope","present":true}"#);
    let (dep_status, _, cid) =
        deploy_artifact(&client, &owner, &node_did, &space, &bad_out_wasm).await;
    assert_eq!(dep_status, Status::Ok);

    let schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });

    // readsPresentation: true -> 403 presentation_unavailable (NoCredentialBinding fail-closed)
    let (pres_status, pres_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        "pres.v1",
        cid,
        &schema,
        root_caps.clone(),
        json!({}),
        true,
        true,
    )
    .await;
    assert_eq!(pres_status, Status::Forbidden, "{pres_body}");
    assert_eq!(pres_body["error"], "presentation_unavailable");

    // Bad guest output -> 502 compute_output_schema_violation
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        "badout.v1",
        cid,
        &schema,
        root_caps,
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();
    let (inv_status, inv_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        "badout.v1",
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(inv_status, Status::BadGateway, "{inv_body}");
    assert_eq!(inv_body["error"], "compute_output_schema_violation");
}

#[tokio::test]
async fn half_a_root_is_non_transferable_and_revocation_takes_effect_immediately() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let caller = Identity::from_seed(CALLER_SEED);
    let space = owner.space_id("default");
    let binding_id = "revokable.v1";

    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);

    let schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        root_caps.clone(),
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let binding_root_cid = bind_body["bindingRootCid"].as_str().unwrap().to_owned();
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();

    // Re-depositing the Half A root via POST /delegate is rejected
    let now = now_secs();
    let fresh_root = binding_root_token(
        &owner,
        &node_did,
        &space,
        binding_id,
        &cid,
        &schema_hash_hex(&schema),
        root_caps,
    );
    let del_root = client
        .post("/delegate")
        .header(Header::new("Authorization", fresh_root))
        .dispatch()
        .await;
    assert_eq!(del_root.status(), Status::Unauthorized);
    assert!(del_root
        .into_string()
        .await
        .unwrap()
        .contains("compute-authority-root-non-transferable"));

    // Citing bindingRootCid as proof on POST /invoke -> 401 non-transferable
    let kv_with_root = caller.sign_ucan(
        &node_did,
        json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } }),
        None,
        vec![binding_root_cid.clone()],
        now - 10,
        now + 300,
        Some("steal-kv"),
    );
    let inv_kv = client
        .post("/invoke")
        .header(Header::new("Authorization", kv_with_root))
        .dispatch()
        .await;
    assert_eq!(inv_kv.status(), Status::Unauthorized);
    assert!(inv_kv
        .into_string()
        .await
        .unwrap()
        .contains("compute-authority-root-non-transferable"));

    // Citing bindingRootCid as proof on compute invoke -> 401 non-transferable
    let (stealth_status, stealth_body) = invoke_path(
        &client,
        &caller,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![binding_root_cid.clone()],
        json!({}),
    )
    .await;
    assert_eq!(stealth_status, Status::Unauthorized);
    assert!(stealth_body
        .to_string()
        .contains("compute-authority-root-non-transferable"));

    // Owner call succeeds before revoke
    let (before_status, _) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(before_status, Status::Ok);

    // Revoke bindingRootCid via POST /revoke -> immediately blocks Half B
    let revoke_token = owner.sign_ucan(
        &node_did,
        json!({ format!("urn:cid:{binding_root_cid}"): { "tinycloud.delegation/revoke": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some("revoke-root"),
    );
    let rev_resp = client
        .post("/revoke")
        .header(Header::new("Authorization", revoke_token))
        .dispatch()
        .await;
    assert_eq!(rev_resp.status(), Status::Ok);

    let (after_status, after_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(after_status, Status::Unauthorized, "{after_body}");
    assert_eq!(after_body["error"], "compute_binding_root_revoked");
}

#[tokio::test]
async fn daily_quota_enforces_limit_with_opaque_alias() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");

    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);

    let schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        "capped.v1",
        cid,
        &schema,
        root_caps,
        json!({ "maxDailyCalls": 1 }),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let alias = bind_body["spaceAlias"].as_str().unwrap().to_owned();
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();

    let (first_status, _) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        "capped.v1",
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(first_status, Status::Ok);

    let (second_status, second_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        "capped.v1",
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(second_status, Status::TooManyRequests, "{second_body}");
    assert_eq!(second_body["error"], "compute_quota_exhausted");
    assert_eq!(second_body["spaceAlias"], alias);
    assert!(!second_body.to_string().contains(&space));
}

#[allow(clippy::too_many_arguments)]
async fn put_binding_custom(
    client: &Client,
    invoker: &Identity,
    node_did: &str,
    space: &str,
    binding_id: &str,
    function_cid: FunctionCid,
    output_schema: &Value,
    root: String,
    bind_caveats: Value,
    proof: Vec<String>,
    resource_limits: Value,
    confirmed_by: Option<&str>,
) -> (Status, Value) {
    let node_did_typed: NodeDid = node_did.parse().unwrap();
    let schema_hash = schema_hash_hex(output_schema);
    let mut payload = json!({
        "manifest": {
            "space": space,
            "bindingId": binding_id,
            "functionCid": function_cid.to_string(),
            "outputSchema": output_schema,
            "provenance": { "kind": "custom" },
            "routing": { "mode": "pinned-primary", "primary": node_did_typed.as_str() },
            "resourceLimits": resource_limits,
            "readsPresentation": false,
        },
        "bindingRoot": root,
    });
    if let Some(did) = confirmed_by {
        payload["confirmation"] = json!({
            "functionCid": function_cid.to_string(),
            "outputSchemaHashHex": schema_hash,
            "confirmedBy": did,
        });
    }
    let now = now_secs();
    let nonce = uuid::Uuid::new_v4().to_string();
    let auth = invoker.sign_ucan(
        node_did,
        json!({ format!("{space}/compute/bindings/{binding_id}"): { "tinycloud.compute/bind": bind_caveats } }),
        None,
        proof,
        now - 10,
        now + 300,
        Some(&nonce),
    );
    let resp = client
        .put(format!("/{space}/compute/bindings/{binding_id}"))
        .header(Header::new("Authorization", auth))
        .header(ContentType::JSON)
        .body(payload.to_string())
        .dispatch()
        .await;
    let status = resp.status();
    let text = resp.into_string().await.unwrap_or_default();
    let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, body)
}

async fn host_space_with_kv_and_metrics(
    client: &Client,
    owner: &Identity,
    node_did: &str,
    space: &str,
) {
    let now = now_secs();
    let peer = client
        .get(format!("/peer/generate/{space}"))
        .dispatch()
        .await
        .into_string()
        .await
        .unwrap();
    let host_auth = owner.sign_ucan(
        peer.trim(),
        json!({ format!("{space}/space"): { "tinycloud.space/host": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some(&uuid::Uuid::new_v4().to_string()),
    );
    let host_resp = client
        .post("/delegate")
        .header(Header::new("Authorization", host_auth))
        .dispatch()
        .await;
    assert_eq!(host_resp.status(), Status::Ok);

    let kv_auth = owner.sign_ucan(
        node_did,
        json!({ format!("{space}/kv/public/rate"): { "tinycloud.kv/put": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some(&uuid::Uuid::new_v4().to_string()),
    );
    let kv_resp = client
        .post("/invoke")
        .header(Header::new("Authorization", kv_auth))
        .body(b"hello".as_slice())
        .dispatch()
        .await;
    assert_eq!(kv_resp.status(), Status::Ok);

    let ddl_auth = owner.sign_ucan(
        node_did,
        json!({ format!("{space}/sql/appdb"): { "tinycloud.sql/schema": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some(&uuid::Uuid::new_v4().to_string()),
    );
    let ddl_resp = client
        .post("/invoke")
        .header(Header::new("Authorization", ddl_auth))
        .header(ContentType::JSON)
        .body(
            json!({
                "action": "execute",
                "sql": "CREATE TABLE metrics (id INTEGER PRIMARY KEY, score INTEGER)",
                "params": []
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(ddl_resp.status(), Status::Ok);

    let insert_auth = owner.sign_ucan(
        node_did,
        json!({ format!("{space}/sql/appdb"): { "tinycloud.sql/write": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some(&uuid::Uuid::new_v4().to_string()),
    );
    let insert_resp = client
        .post("/invoke")
        .header(Header::new("Authorization", insert_auth))
        .header(ContentType::JSON)
        .body(
            json!({
                "action": "execute",
                "sql": "INSERT INTO metrics VALUES (1, 77)",
                "params": []
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(insert_resp.status(), Status::Ok);
}

#[tokio::test]
async fn alias_errors_omit_canonical_space_id_and_match_unknown_aliases() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let stranger = Identity::from_seed(CALLER_SEED);
    let victim_space = owner.space_id("default");
    let stranger_space = stranger.space_id("default");
    let binding_id = "private.v1";

    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) =
        deploy_artifact(&client, &owner, &node_did, &victim_space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);

    let schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let root_caps = json!({ format!("{victim_space}/kv/public"): { "tinycloud.kv/get": [{}] } });
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &victim_space,
        binding_id,
        cid,
        &schema,
        root_caps,
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let real_invoke = bind_body["invokePath"].as_str().unwrap().to_owned();
    let missing_invoke = format!(
        "/ca_{}/compute/bindings/{binding_id}/invoke",
        "ff".repeat(16)
    );

    // Stranger self-signing execute on stranger's own space gets the exact same 403 error
    // against both the victim's existing alias and an unknown alias, with zero victim IDs.
    let (real_status, real_body) = invoke_path(
        &client,
        &stranger,
        &node_did,
        &stranger_space,
        binding_id,
        &real_invoke,
        vec![],
        json!({}),
    )
    .await;
    let (miss_status, miss_body) = invoke_path(
        &client,
        &stranger,
        &node_did,
        &stranger_space,
        binding_id,
        &missing_invoke,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(real_status, Status::Forbidden);
    assert_eq!(miss_status, Status::Forbidden);
    assert_eq!(real_body, miss_body);
    assert_eq!(real_body["error"], "compute_access_denied");
    let real_text = real_body.to_string();
    assert!(!real_text.contains(&victim_space), "{real_text}");
    assert!(!real_text.contains(&owner.did), "{real_text}");

    // Wrong capability on victim's alias also leaks neither space_id nor DID.
    let now = now_secs();
    let list_ucan = stranger.sign_ucan(
        &node_did,
        json!({ format!("{stranger_space}/compute/bindings/{binding_id}"): { "tinycloud.compute/list": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some("wrong-ability-alias"),
    );
    let wrong_resp = client
        .post(&real_invoke)
        .header(Header::new("Authorization", list_ucan))
        .header(ContentType::JSON)
        .body("{}")
        .dispatch()
        .await;
    assert_eq!(wrong_resp.status(), Status::Forbidden);
    let wrong_text = wrong_resp.into_string().await.unwrap();
    assert!(!wrong_text.contains(&victim_space), "{wrong_text}");
    assert!(!wrong_text.contains(&owner.did), "{wrong_text}");

    // Unauthenticated requests return identical 401 on existing vs unknown alias.
    let real_unauth = client
        .post(&real_invoke)
        .header(ContentType::JSON)
        .body("{}")
        .dispatch()
        .await;
    let miss_unauth = client
        .post(&missing_invoke)
        .header(ContentType::JSON)
        .body("{}")
        .dispatch()
        .await;
    assert_eq!(real_unauth.status(), Status::Unauthorized);
    assert_eq!(miss_unauth.status(), Status::Unauthorized);
    let real_unauth_text = real_unauth.into_string().await.unwrap_or_default();
    let miss_unauth_text = miss_unauth.into_string().await.unwrap_or_default();
    assert_eq!(real_unauth_text, miss_unauth_text);
    assert!(!real_unauth_text.contains(&victim_space));
    assert!(!real_unauth_text.contains(&owner.did));
}

#[tokio::test]
async fn delegated_bind_enforces_owner_confirmation_and_caveats() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let delegate = Identity::from_seed(CALLER_SEED);
    let space = owner.space_id("default");
    let binding_id = "delegated.v1";

    let wasm_a = wat_fixed_json(r#"{"present":true}"#);
    let wasm_b = wat_fixed_json(r#"{"present":false}"#);
    let (s1, _, cid_a) = deploy_artifact(&client, &owner, &node_did, &space, &wasm_a).await;
    assert_eq!(s1, Status::Ok);
    let (s2, _, cid_b) = deploy_artifact(&client, &owner, &node_did, &space, &wasm_b).await;
    assert_eq!(s2, Status::Ok);

    let schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let schema_hash = schema_hash_hex(&schema);
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });
    let now = now_secs();

    // 1. Delegate holds tinycloud.compute/bind and tries spoofing confirmedBy = owner.did
    let bind_grant = owner.sign_ucan(
        &delegate.did,
        json!({ format!("{space}/compute/bindings/{binding_id}"): { "tinycloud.compute/bind": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 600,
        Some("grant-bind-1"),
    );
    let del_resp = client
        .post("/delegate")
        .header(Header::new("Authorization", bind_grant))
        .dispatch()
        .await;
    assert_eq!(del_resp.status(), Status::Ok);
    let bind_grant_cid = serde_json::from_str::<Value>(&del_resp.into_string().await.unwrap())
        .unwrap()["cid"]
        .as_str()
        .unwrap()
        .to_owned();

    let owner_root = binding_root_token(
        &owner,
        &node_did,
        &space,
        binding_id,
        &cid_a,
        &schema_hash,
        root_caps.clone(),
    );
    let (spoof_status, spoof_body) = put_binding_custom(
        &client,
        &delegate,
        &node_did,
        &space,
        binding_id,
        cid_a,
        &schema,
        owner_root.clone(),
        json!([{}]),
        vec![bind_grant_cid.clone()],
        json!({}),
        Some(&owner.did),
    )
    .await;
    assert_eq!(spoof_status, Status::Forbidden, "{spoof_body}");
    assert_eq!(spoof_body["error"], "custom_code_confirmation_unauthorized");

    // 2. Owner invokes PUT directly, but supplies a delegate-issued bindingRoot -> 403
    let kv_grant = owner.sign_ucan(
        &delegate.did,
        root_caps.clone(),
        None,
        vec![],
        now - 10,
        now + 600,
        Some("grant-kv-delegate"),
    );
    let kv_del_resp = client
        .post("/delegate")
        .header(Header::new("Authorization", kv_grant))
        .dispatch()
        .await;
    assert_eq!(kv_del_resp.status(), Status::Ok);
    let kv_grant_cid = serde_json::from_str::<Value>(&kv_del_resp.into_string().await.unwrap())
        .unwrap()["cid"]
        .as_str()
        .unwrap()
        .to_owned();
    let delegate_root = binding_root_token_with_prf(
        &delegate,
        &node_did,
        &space,
        binding_id,
        &cid_a,
        &schema_hash,
        root_caps.clone(),
        vec![kv_grant_cid],
    );
    let (root_spoof_status, root_spoof_body) = put_binding_custom(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid_a,
        &schema,
        delegate_root,
        json!([{}]),
        vec![],
        json!({}),
        Some(&owner.did),
    )
    .await;
    assert_eq!(root_spoof_status, Status::Forbidden, "{root_spoof_body}");
    assert_eq!(
        root_spoof_body["error"],
        "custom_code_confirmation_unauthorized"
    );

    // 3. Delegated bind caveat checking: functionCid mismatch and allowCustomCode: false
    let grant_cid_cav = owner.sign_ucan(
        &delegate.did,
        json!({ format!("{space}/compute/bindings/{binding_id}"): { "tinycloud.compute/bind": [{ "functionCid": cid_b.to_string() }] } }),
        None,
        vec![],
        now - 10,
        now + 600,
        Some("grant-bind-cid"),
    );
    let cav_resp = client
        .post("/delegate")
        .header(Header::new("Authorization", grant_cid_cav))
        .dispatch()
        .await;
    assert_eq!(cav_resp.status(), Status::Ok);
    let cav_cid = serde_json::from_str::<Value>(&cav_resp.into_string().await.unwrap()).unwrap()
        ["cid"]
        .as_str()
        .unwrap()
        .to_owned();
    let (mismatch_status, mismatch_body) = put_binding_custom(
        &client,
        &delegate,
        &node_did,
        &space,
        binding_id,
        cid_a,
        &schema,
        owner_root.clone(),
        json!([{ "functionCid": cid_b.to_string() }]),
        vec![cav_cid],
        json!({}),
        None,
    )
    .await;
    assert_eq!(mismatch_status, Status::Forbidden, "{mismatch_body}");
    assert_eq!(mismatch_body["error"], "bind_caveat_violation");

    let grant_no_custom = owner.sign_ucan(
        &delegate.did,
        json!({ format!("{space}/compute/bindings/{binding_id}"): { "tinycloud.compute/bind": [{ "allowCustomCode": false }] } }),
        None,
        vec![],
        now - 10,
        now + 600,
        Some("grant-bind-nocustom"),
    );
    let nc_resp = client
        .post("/delegate")
        .header(Header::new("Authorization", grant_no_custom))
        .dispatch()
        .await;
    assert_eq!(nc_resp.status(), Status::Ok);
    let nc_cid = serde_json::from_str::<Value>(&nc_resp.into_string().await.unwrap()).unwrap()
        ["cid"]
        .as_str()
        .unwrap()
        .to_owned();
    let (nc_status, nc_body) = put_binding_custom(
        &client,
        &delegate,
        &node_did,
        &space,
        binding_id,
        cid_a,
        &schema,
        owner_root.clone(),
        json!([{ "allowCustomCode": false }]),
        vec![nc_cid],
        json!({}),
        None,
    )
    .await;
    assert_eq!(nc_status, Status::Forbidden, "{nc_body}");
    assert_eq!(nc_body["error"], "bind_caveat_violation");

    // 4. Limit caveat & unknown caveat enforcement
    let (over_status, over_body) = put_binding_custom(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid_a,
        &schema,
        owner_root.clone(),
        json!([{ "maxDurationMs": 50 }]),
        vec![],
        json!({ "maxDurationMs": 80 }),
        Some(&owner.did),
    )
    .await;
    assert_eq!(over_status, Status::Forbidden, "{over_body}");
    assert_eq!(over_body["error"], "bind_caveat_violation");

    let (unk_status, unk_body) = put_binding_custom(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid_a,
        &schema,
        owner_root.clone(),
        json!([{ "unknownBindCaveat": true }]),
        vec![],
        json!({}),
        Some(&owner.did),
    )
    .await;
    assert_eq!(unk_status, Status::Forbidden, "{unk_body}");
    assert_eq!(unk_body["error"], "bind_caveat_violation");

    let (ok_status, ok_body) = put_binding_custom(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid_a,
        &schema,
        owner_root,
        json!([{ "maxDurationMs": 50 }]),
        vec![],
        json!({ "maxDurationMs": 40 }),
        Some(&owner.did),
    )
    .await;
    assert_eq!(ok_status, Status::Ok, "{ok_body}");
}

#[tokio::test]
async fn replay_is_rejected_before_compile_and_before_quota() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");
    let now = now_secs();

    // 1. Artifact deploy replay must fail BEFORE compile (invalid WASM returns 400 on first
    // attempt; replaying the exact same authorization header must return 401 rather than 400).
    let bad_shape = wat::parse_str(r#"(module (func (export "_start")))"#).unwrap();
    let bad_cid = FunctionCid::of(&bad_shape);
    let deploy_auth = owner.sign_ucan(
        &node_did,
        json!({ format!("{space}/compute/artifacts/{bad_cid}"): { "tinycloud.compute/deploy": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some("replay-deploy-fixed"),
    );
    let first_dep = client
        .put(format!("/{space}/compute/artifacts/{bad_cid}"))
        .header(Header::new("Authorization", deploy_auth.clone()))
        .body(bad_shape.clone())
        .dispatch()
        .await;
    assert_eq!(first_dep.status(), Status::BadRequest);
    let replay_dep = client
        .put(format!("/{space}/compute/artifacts/{bad_cid}"))
        .header(Header::new("Authorization", deploy_auth))
        .body(bad_shape)
        .dispatch()
        .await;
    assert_eq!(replay_dep.status(), Status::Conflict);

    // 2. Invoke replay must fail BEFORE daily quota accounting so replayed headers cannot
    // exhaust quota slots.
    let valid_wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) =
        deploy_artifact(&client, &owner, &node_did, &space, &valid_wasm).await;
    assert_eq!(dep_status, Status::Ok);
    let schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        "replay-quota.v1",
        cid,
        &schema,
        root_caps,
        json!({ "maxDailyCalls": 2 }),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();

    let fixed_inv_auth = owner.sign_ucan(
        &node_did,
        json!({ format!("{space}/compute/bindings/replay-quota.v1"): { "tinycloud.compute/execute": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some("replay-inv-fixed"),
    );
    let call1 = client
        .post(&invoke_url)
        .header(Header::new("Authorization", fixed_inv_auth.clone()))
        .header(ContentType::JSON)
        .body("{}")
        .dispatch()
        .await;
    assert_eq!(call1.status(), Status::Ok);

    for _ in 0..2 {
        let rep = client
            .post(&invoke_url)
            .header(Header::new("Authorization", fixed_inv_auth.clone()))
            .header(ContentType::JSON)
            .body("{}")
            .dispatch()
            .await;
        assert_eq!(rep.status(), Status::Conflict);
    }

    // Slot 2 of 2 is still intact for a fresh valid invocation.
    let (call2_status, call2_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        "replay-quota.v1",
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(call2_status, Status::Ok, "{call2_body}");

    // Slot 3 of 2 hits exact quota ceiling.
    let (call3_status, call3_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        "replay-quota.v1",
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(call3_status, Status::TooManyRequests, "{call3_body}");
}

#[tokio::test]
async fn binding_root_refusal_blocks_alternate_cid_codecs_and_non_compute_routes() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let caller = Identity::from_seed(CALLER_SEED);
    let space = owner.space_id("default");
    let binding_id = "codec.v1";

    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);

    let schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        root_caps,
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let raw_root_cid: Cid = bind_body["bindingRootCid"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let dag_cbor_cid = Cid::new_v1(0x71, *raw_root_cid.hash()).to_string();
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();
    let now = now_secs();

    // 1. /invoke with dag-cbor re-encoded bindingRoot CID -> 401
    let kv_auth = caller.sign_ucan(
        &node_did,
        json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } }),
        None,
        vec![dag_cbor_cid.clone()],
        now - 10,
        now + 300,
        Some("alt-codec-kv"),
    );
    let kv_resp = client
        .post("/invoke")
        .header(Header::new("Authorization", kv_auth))
        .dispatch()
        .await;
    assert_eq!(kv_resp.status(), Status::Unauthorized);
    assert!(kv_resp
        .into_string()
        .await
        .unwrap()
        .contains("compute-authority-root-non-transferable"));

    // 2. Compute invoke with dag-cbor re-encoded bindingRoot CID -> 401
    let (comp_status, comp_body) = invoke_path(
        &client,
        &caller,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![dag_cbor_cid.clone()],
        json!({}),
    )
    .await;
    assert_eq!(comp_status, Status::Unauthorized, "{comp_body}");
    assert!(comp_body
        .to_string()
        .contains("compute-authority-root-non-transferable"));

    // 3. /delegate citing dag-cbor re-encoded bindingRoot CID -> 401
    let del_auth = owner.sign_ucan(
        &caller.did,
        json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } }),
        None,
        vec![dag_cbor_cid.clone()],
        now - 10,
        now + 300,
        Some("alt-codec-del"),
    );
    let del_resp = client
        .post("/delegate")
        .header(Header::new("Authorization", del_auth))
        .dispatch()
        .await;
    assert_eq!(del_resp.status(), Status::Unauthorized);
    assert!(del_resp
        .into_string()
        .await
        .unwrap()
        .contains("compute-authority-root-non-transferable"));

    // 4. Non-compute route (/hooks/tickets) via centralized policy_v3 gate -> 401
    let hooks_auth = owner.sign_ucan(
        &node_did,
        json!({ format!("{space}/hooks/kv/public/"): { "tinycloud.hooks/subscribe": [{}] } }),
        None,
        vec![dag_cbor_cid],
        now - 10,
        now + 300,
        Some("alt-codec-hooks"),
    );
    let hooks_resp = client
        .post("/hooks/tickets")
        .header(Header::new("Authorization", hooks_auth))
        .header(ContentType::JSON)
        .body(
            json!({
                "subscriptions": [{
                    "space": space,
                    "service": "kv",
                    "pathPrefix": "public/",
                }]
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(hooks_resp.status(), Status::Unauthorized);
    assert!(hooks_resp
        .into_string()
        .await
        .unwrap()
        .contains("compute-authority-root-non-transferable"));
}

#[tokio::test]
async fn tampered_or_stale_precompiled_cache_triggers_safe_recompile() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");
    let binding_id = "mac-cache.v1";

    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);

    let schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        root_caps,
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();

    let tinycloud = client.rocket().state::<TinyCloud>().unwrap();
    let compute = client.rocket().state::<ComputeService>().unwrap();

    // 1. Corrupt precompiled_bytes without updating MAC -> invoke must recompile and refresh DB
    compute_artifact::Entity::update(compute_artifact::ActiveModel {
        space_id: Set(space.clone()),
        function_cid: Set(cid.to_string()),
        precompiled_bytes: Set(b"corrupted-not-elf".to_vec()),
        ..Default::default()
    })
    .exec(tinycloud.connection())
    .await
    .unwrap();

    let (inv1_status, inv1_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(inv1_status, Status::Ok, "{inv1_body}");
    assert_eq!(inv1_body["output"], json!({ "present": true }));
    let refreshed = compute_artifact::Entity::find_by_id((space.clone(), cid.to_string()))
        .one(tinycloud.connection())
        .await
        .unwrap()
        .unwrap();
    assert!(compute.verify_precompiled_artifact(&refreshed, "cranelift"));

    // 2. Stale wasmtime version -> invoke must recompile and stamp current version
    compute_artifact::Entity::update(compute_artifact::ActiveModel {
        space_id: Set(space.clone()),
        function_cid: Set(cid.to_string()),
        precompiled_wasmtime_version: Set("0.0.0-stale".to_string()),
        ..Default::default()
    })
    .exec(tinycloud.connection())
    .await
    .unwrap();

    let (inv2_status, inv2_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(inv2_status, Status::Ok, "{inv2_body}");
    let updated = compute_artifact::Entity::find_by_id((space, cid.to_string()))
        .one(tinycloud.connection())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        updated.precompiled_wasmtime_version,
        ComputeService::precompiled_wasmtime_version()
    );
    assert!(compute.verify_precompiled_artifact(&updated, "cranelift"));
}

#[tokio::test]
async fn concurrency_semaphores_and_per_space_artifact_caps_are_enforced() {
    let (client, _dir, node_did) = boot_node_with(true, |cfg| {
        cfg.compute.max_artifacts_per_space = Some(2);
        cfg.compute.max_concurrent_compiles = Some(1);
        cfg.compute.max_concurrent_executions = Some(1);
    })
    .await;
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");
    let compute = client.rocket().state::<ComputeService>().unwrap();

    let w1 = wat_fixed_json(r#"{"present":true}"#);
    let w2 = wat_fixed_json(r#"{"present":false}"#);
    let w3 = wat_fixed_json(r#"{"present":true,"tag":"3"}"#);
    let w4 = wat_fixed_json(r#"{"present":false,"tag":"4"}"#);

    let (s1, _, cid1) = deploy_artifact(&client, &owner, &node_did, &space, &w1).await;
    assert_eq!(s1, Status::Ok);
    let (s2, _, _) = deploy_artifact(&client, &owner, &node_did, &space, &w2).await;
    assert_eq!(s2, Status::Ok);
    // Re-uploading existing CID stays within 2-artifact cap.
    let (s1_again, _, _) = deploy_artifact(&client, &owner, &node_did, &space, &w1).await;
    assert_eq!(s1_again, Status::Ok);
    // 3rd distinct artifact exceeds max_artifacts_per_space = 2 -> 413
    let (s3, b3, _) = deploy_artifact(&client, &owner, &node_did, &space, &w3).await;
    assert_eq!(s3, Status::PayloadTooLarge, "{b3}");
    assert_eq!(b3["error"], "artifact_count_limit_exceeded");

    // Exhaust compile semaphore in a second space -> 503 compute_busy
    let space2 = owner.space_id("alt");
    let compile_permit = compute.try_acquire_compile().unwrap();
    let (busy_c, busy_c_body, _) = deploy_artifact(&client, &owner, &node_did, &space2, &w4).await;
    assert_eq!(busy_c, Status::ServiceUnavailable, "{busy_c_body}");
    assert_eq!(busy_c_body["error"], "compute_busy");
    drop(compile_permit);
    let (ok_c, _, _) = deploy_artifact(&client, &owner, &node_did, &space2, &w4).await;
    assert_eq!(ok_c, Status::Ok);

    // Exhaust execute semaphore -> 503 compute_busy
    let schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });
    let (bs, bbody) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        "busy.v1",
        cid1,
        &schema,
        root_caps,
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bs, Status::Ok, "{bbody}");
    let invoke_url = bbody["invokePath"].as_str().unwrap().to_owned();

    let exec_permit = compute.try_acquire_execute().unwrap();
    let (busy_e, busy_e_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        "busy.v1",
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(busy_e, Status::ServiceUnavailable, "{busy_e_body}");
    assert_eq!(busy_e_body["error"], "compute_busy");
    drop(exec_permit);
    let (ok_e, _) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        "busy.v1",
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(ok_e, Status::Ok);

    // Per-space byte cap enforcement
    let row = compute_artifact::Entity::find_by_id((space.clone(), cid1.to_string()))
        .one(client.rocket().state::<TinyCloud>().unwrap().connection())
        .await
        .unwrap()
        .unwrap();
    let single_size = (row.size_bytes + row.precompiled_size_bytes) as u64;
    let (byte_client, _bdir, bnode_did) = boot_node_with(true, move |cfg| {
        cfg.compute.max_space_artifact_bytes = Some(single_size + 64);
    })
    .await;
    let (bs1, _, _) = deploy_artifact(&byte_client, &owner, &bnode_did, &space, &w1).await;
    assert_eq!(bs1, Status::Ok);
    let (bs2, bb2, _) = deploy_artifact(&byte_client, &owner, &bnode_did, &space, &w2).await;
    assert_eq!(bs2, Status::PayloadTooLarge, "{bb2}");
    assert_eq!(bb2["error"], "artifact_space_quota_exceeded");
}

async fn daily_quota_counters(tinycloud: &TinyCloud) -> Vec<i64> {
    tinycloud_core::models::compute_quota_daily::Entity::find()
        .all(tinycloud.connection())
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.used)
        .collect()
}

#[tokio::test]
async fn busy_response_leaves_the_daily_quota_unchanged() {
    let (client, _dir, node_did) = boot_node_with(true, |cfg| {
        cfg.compute.max_concurrent_compiles = Some(1);
        cfg.compute.max_concurrent_executions = Some(1);
    })
    .await;
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");
    let binding_id = "busy-quota.v1";
    let tinycloud = client.rocket().state::<TinyCloud>().unwrap();
    let compute = client.rocket().state::<ComputeService>().unwrap();

    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);
    let schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        root_caps,
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();
    let invoke = || {
        invoke_path(
            &client,
            &owner,
            &node_did,
            &space,
            binding_id,
            &invoke_url,
            vec![],
            json!({}),
        )
    };

    // No execution slot: the call is refused before it is counted.
    let exec_permit = compute.try_acquire_execute().unwrap();
    let (busy_status, busy_body) = invoke().await;
    assert_eq!(busy_status, Status::ServiceUnavailable, "{busy_body}");
    assert_eq!(busy_body["error"], "compute_busy");
    assert!(daily_quota_counters(tinycloud)
        .await
        .iter()
        .all(|used| *used == 0));
    drop(exec_permit);

    let (ok_status, ok_body) = invoke().await;
    assert_eq!(ok_status, Status::Ok, "{ok_body}");
    let counters = daily_quota_counters(tinycloud).await;
    assert!(!counters.is_empty());
    assert!(counters.iter().all(|used| *used == 1), "{counters:?}");

    // A call that needs a recompile with no compile slot is not counted either.
    compute_artifact::Entity::update(compute_artifact::ActiveModel {
        space_id: Set(space.clone()),
        function_cid: Set(cid.to_string()),
        precompiled_bytes: Set(b"needs-recompile".to_vec()),
        ..Default::default()
    })
    .exec(tinycloud.connection())
    .await
    .unwrap();
    let compile_permit = compute.try_acquire_compile().unwrap();
    let (busy_status, busy_body) = invoke().await;
    assert_eq!(busy_status, Status::ServiceUnavailable, "{busy_body}");
    assert_eq!(busy_body["error"], "compute_busy");
    let counters = daily_quota_counters(tinycloud).await;
    assert!(counters.iter().all(|used| *used == 1), "{counters:?}");
    drop(compile_permit);

    let (ok_status, ok_body) = invoke().await;
    assert_eq!(ok_status, Status::Ok, "{ok_body}");
    let counters = daily_quota_counters(tinycloud).await;
    assert!(counters.iter().all(|used| *used == 2), "{counters:?}");
}

#[tokio::test]
async fn cache_refresh_beyond_the_space_byte_cap_runs_without_storing() {
    const CAP: u64 = 8 << 20;
    let (client, _dir, node_did) = boot_node_with(true, |cfg| {
        cfg.compute.max_space_artifact_bytes = Some(CAP);
    })
    .await;
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");
    let binding_id = "refresh-cap.v1";
    let tinycloud = client.rocket().state::<TinyCloud>().unwrap();
    let compute = client.rocket().state::<ComputeService>().unwrap();

    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);
    let schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        root_caps,
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();

    let row = compute_artifact::Entity::find_by_id((space.clone(), cid.to_string()))
        .one(tinycloud.connection())
        .await
        .unwrap()
        .unwrap();
    let entry_bytes = (row.size_bytes + row.precompiled_size_bytes) as u64;
    assert!(entry_bytes < CAP / 2, "{entry_bytes}");

    // Another artifact leaves room for this one's stored size, but not for a
    // full refreshed entry.
    let other_bytes = CAP - entry_bytes / 2;
    compute_artifact::Entity::insert(compute_artifact::ActiveModel {
        space_id: Set(space.clone()),
        function_cid: Set("other-artifact".to_string()),
        wasm_bytes: Set(Vec::new()),
        precompiled_tier: Set(row.precompiled_tier.clone()),
        precompiled_wasmtime_version: Set(row.precompiled_wasmtime_version.clone()),
        precompiled_target_triple: Set(row.precompiled_target_triple.clone()),
        precompiled_bytes: Set(Vec::new()),
        precompiled_mac: Set(Vec::new()),
        size_bytes: Set(other_bytes as i64),
        precompiled_size_bytes: Set(0),
        created_at: Set(row.created_at.clone()),
    })
    .exec(tinycloud.connection())
    .await
    .unwrap();
    compute_artifact::Entity::update(compute_artifact::ActiveModel {
        space_id: Set(space.clone()),
        function_cid: Set(cid.to_string()),
        precompiled_bytes: Set(b"needs-recompile".to_vec()),
        precompiled_size_bytes: Set(0),
        ..Default::default()
    })
    .exec(tinycloud.connection())
    .await
    .unwrap();

    let (status, body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["output"], json!({ "present": true }));
    let stored = compute_artifact::Entity::find_by_id((space.clone(), cid.to_string()))
        .one(tinycloud.connection())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.precompiled_bytes, b"needs-recompile".to_vec());
    assert_eq!(stored.precompiled_size_bytes, 0);
    assert!(!compute.verify_precompiled_artifact(&stored, "cranelift"));

    // With room again, the next call stores the refreshed module.
    compute_artifact::Entity::delete_by_id((space.clone(), "other-artifact".to_string()))
        .exec(tinycloud.connection())
        .await
        .unwrap();
    let (status, body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let stored = compute_artifact::Entity::find_by_id((space, cid.to_string()))
        .one(tinycloud.connection())
        .await
        .unwrap()
        .unwrap();
    assert!(compute.verify_precompiled_artifact(&stored, "cranelift"));
}

#[tokio::test]
async fn restricted_spaces_kv_caveats_and_sql_probes_are_refused() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let default_space = owner.space_id("default");
    host_space_with_kv_and_metrics(&client, &owner, &node_did, &default_space).await;

    // 1. Restricted spaces (`secrets`, `biometrics`) are rejected on compute endpoints
    let simple_wasm = wat_fixed_json(r#"{"present":true}"#);
    for restricted in ["secrets", "biometrics"] {
        let rspace = owner.space_id(restricted);
        let (st, body, _) =
            deploy_artifact(&client, &owner, &node_did, &rspace, &simple_wasm).await;
        assert_eq!(st, Status::BadRequest, "{restricted}: {body}");
        assert_eq!(body["error"], "compute_space_restricted");
    }

    // 2. Unrecognized caveats on tinycloud.kv/get are rejected at put_binding AND in proxy
    let (dep_simple, _, simple_cid) =
        deploy_artifact(&client, &owner, &node_did, &default_space, &simple_wasm).await;
    assert_eq!(dep_simple, Status::Ok);
    let simple_schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let cav_root_caps = json!({ format!("{default_space}/kv/public"): { "tinycloud.kv/get": [{ "prefix": "public/" }] } });
    let (bad_cav_status, bad_cav_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &default_space,
        "kv-cav.v1",
        simple_cid,
        &simple_schema,
        cav_root_caps.clone(),
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bad_cav_status, Status::BadRequest, "{bad_cav_body}");
    assert_eq!(bad_cav_body["error"], "invalid_binding_root");

    // 3. Negative SQL proxy probes (PRAGMA, ATTACH, write CTE) and proxy kv/get caveat refusal
    let probe_wasm = wat_kv_sql_probes_guest();
    let (dep_probe, _, probe_cid) =
        deploy_artifact(&client, &owner, &node_did, &default_space, &probe_wasm).await;
    assert_eq!(dep_probe, Status::Ok);
    let probe_schema = json!({
        "type": "object",
        "required": ["kvErr", "pragmaErr", "attachErr", "cteErr"],
        "properties": {
            "kvErr": { "type": "integer" },
            "pragmaErr": { "type": "integer" },
            "attachErr": { "type": "integer" },
            "cteErr": { "type": "integer" }
        },
        "additionalProperties": false
    });
    let good_root_caps = json!({
        format!("{default_space}/kv/public"): { "tinycloud.kv/get": [{}] },
        format!("{default_space}/sql/appdb"): { "tinycloud.sql/read": [{}] }
    });
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &default_space,
        "sql-probes.v1",
        probe_cid,
        &probe_schema,
        good_root_caps,
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();
    let root_cid = bind_body["bindingRootCid"].as_str().unwrap().to_owned();

    let (inv_status, inv_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &default_space,
        "sql-probes.v1",
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(inv_status, Status::Ok, "{inv_body}");
    let out = &inv_body["output"];
    assert_eq!(out["kvErr"], json!(0), "{out}");
    assert_ne!(out["pragmaErr"], json!(0), "{out}");
    assert_ne!(out["attachErr"], json!(0), "{out}");
    assert_ne!(out["cteErr"], json!(0), "{out}");

    // Verify CTE INSERT did not alter metrics table
    let now = now_secs();
    let q_auth = owner.sign_ucan(
        &node_did,
        json!({ format!("{default_space}/sql/appdb"): { "tinycloud.sql/read": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some("sql-probes-count"),
    );
    let q_resp = client
        .post("/invoke")
        .header(Header::new("Authorization", q_auth))
        .header(ContentType::JSON)
        .body(
            json!({"action":"query","sql":"SELECT count(*) FROM metrics","params":[]}).to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(q_resp.status(), Status::Ok);
    let q_json: Value = serde_json::from_str(&q_resp.into_string().await.unwrap()).unwrap();
    assert_eq!(q_json["rows"][0][0], json!(1));

    // Also verify runtime matching_kv_cap rejects unrecognized caveats on stored binding roots
    let modified_root = binding_root_token(
        &owner,
        &node_did,
        &default_space,
        "sql-probes.v1",
        &probe_cid,
        &schema_hash_hex(&probe_schema),
        cav_root_caps,
    );
    compute_binding_root::Entity::update(compute_binding_root::ActiveModel {
        root_cid: Set(root_cid),
        authorization_bytes: Set(modified_root.into_bytes()),
        ..Default::default()
    })
    .exec(client.rocket().state::<TinyCloud>().unwrap().connection())
    .await
    .unwrap();
    let (kv_cav_inv, kv_cav_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &default_space,
        "sql-probes.v1",
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(kv_cav_inv, Status::Ok, "{kv_cav_body}");
    assert_eq!(kv_cav_body["output"]["kvErr"], json!(4), "{kv_cav_body}");
}

/// Posts a delegation and returns its CID.
async fn post_delegation_cid(client: &Client, token: String) -> String {
    let resp = client
        .post("/delegate")
        .header(Header::new("Authorization", token))
        .dispatch()
        .await;
    let status = resp.status();
    let text = resp.into_string().await.unwrap_or_default();
    assert_eq!(status, Status::Ok, "{text}");
    serde_json::from_str::<Value>(&text).unwrap()["cid"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn present_schema() -> Value {
    json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    })
}

/// A binding root citing a grant is refused at bind and at invoke once that
/// grant is revoked, though the root itself is not.
#[tokio::test]
async fn binding_root_citing_a_revoked_grant_is_refused() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let caller = Identity::from_seed(CALLER_SEED);
    let space = owner.space_id("default");
    let binding_id = "chained.v1";

    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);
    let schema = present_schema();
    let schema_hash = schema_hash_hex(&schema);
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });

    let now = now_secs();
    let grant_cid = post_delegation_cid(
        &client,
        owner.sign_ucan(
            &caller.did,
            root_caps.clone(),
            None,
            vec![],
            now - 10,
            now + 600,
            Some(&uuid::Uuid::new_v4().to_string()),
        ),
    )
    .await;

    let root = binding_root_token_with_prf(
        &owner,
        &node_did,
        &space,
        binding_id,
        &cid,
        &schema_hash,
        root_caps.clone(),
        vec![grant_cid.clone()],
    );
    let (bind_status, bind_body) = put_binding_custom(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        root,
        json!([{}]),
        vec![],
        json!({}),
        Some(&owner.did),
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();

    let (before_status, before_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(before_status, Status::Ok, "{before_body}");

    let revoke_token = owner.sign_ucan(
        &node_did,
        json!({ format!("urn:cid:{grant_cid}"): { "tinycloud.delegation/revoke": [{}] } }),
        None,
        vec![],
        now - 10,
        now + 300,
        Some(&uuid::Uuid::new_v4().to_string()),
    );
    let rev_resp = client
        .post("/revoke")
        .header(Header::new("Authorization", revoke_token))
        .dispatch()
        .await;
    assert_eq!(rev_resp.status(), Status::Ok);

    let (after_status, after_body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(after_status, Status::Unauthorized, "{after_body}");
    assert_eq!(after_body["error"], "compute_binding_root_revoked");

    let fresh_root = binding_root_token_with_prf(
        &owner,
        &node_did,
        &space,
        binding_id,
        &cid,
        &schema_hash,
        root_caps,
        vec![grant_cid],
    );
    let (rebind_status, rebind_body) = put_binding_custom(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        fresh_root,
        json!([{}]),
        vec![],
        json!({}),
        Some(&owner.did),
    )
    .await;
    assert_eq!(rebind_status, Status::Unauthorized, "{rebind_body}");
    assert_eq!(rebind_body["error"], "compute_binding_root_revoked");
}

/// A SQL read capability with a delegated `tables` caveat is accepted in a
/// binding root only where the node reads delegated SQL caveats, and a
/// delegated root is held to what its issuer was granted.
#[tokio::test]
async fn binding_root_sql_caveats_follow_the_node_delegation_rules() {
    let owner = Identity::from_seed(OWNER_SEED);
    let delegate = Identity::from_seed(CALLER_SEED);
    let space = owner.space_id("default");
    let binding_id = "sqlform.v1";
    let sql_res = format!("{space}/sql/appdb");
    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let schema = present_schema();
    let schema_hash = schema_hash_hex(&schema);
    let form_caps = |tables: Value| json!({ sql_res.clone(): { "tinycloud.sql/read": [{ "tables": tables }] } });

    // Without delegated SQL caveats the form is refused.
    {
        let (client, _dir, node_did) = boot_node(true).await;
        let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
        assert_eq!(dep_status, Status::Ok);
        let root = binding_root_token(
            &owner,
            &node_did,
            &space,
            binding_id,
            &cid,
            &schema_hash,
            form_caps(json!(["items"])),
        );
        let (status, body) = put_binding_custom(
            &client,
            &owner,
            &node_did,
            &space,
            binding_id,
            cid,
            &schema,
            root,
            json!([{}]),
            vec![],
            json!({}),
            Some(&owner.did),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        assert_eq!(body["error"], "invalid_binding_root");
    }

    let (client, _dir, node_did) =
        boot_node_with(true, |cfg| cfg.sql.delegated_caveats_enforced = true).await;
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);

    let owner_root = binding_root_token(
        &owner,
        &node_did,
        &space,
        binding_id,
        &cid,
        &schema_hash,
        form_caps(json!(["items"])),
    );
    let (owner_status, owner_body) = put_binding_custom(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        owner_root,
        json!([{}]),
        vec![],
        json!({}),
        Some(&owner.did),
    )
    .await;
    assert_eq!(owner_status, Status::Ok, "{owner_body}");

    let now = now_secs();
    let grant_cid = post_delegation_cid(
        &client,
        owner.sign_ucan(
            &delegate.did,
            form_caps(json!(["items", "orders"])),
            None,
            vec![],
            now - 10,
            now + 7200,
            Some(&uuid::Uuid::new_v4().to_string()),
        ),
    )
    .await;
    let delegated_bind = |caps: Value| {
        binding_root_token_with_prf(
            &delegate,
            &node_did,
            &space,
            binding_id,
            &cid,
            &schema_hash,
            caps,
            vec![grant_cid.clone()],
        )
    };

    // Within the grant: the root passes the authority check and reaches
    // custom code admission.
    let (narrow_status, narrow_body) = put_binding_custom(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        delegated_bind(form_caps(json!(["items"]))),
        json!([{}]),
        vec![],
        json!({}),
        None,
    )
    .await;
    assert_eq!(narrow_status, Status::Conflict, "{narrow_body}");
    assert_eq!(narrow_body["error"], "custom_code_confirmation_required");

    // Beyond the grant: refused as authority the issuer does not hold.
    for wider in [
        form_caps(json!(["items", "secrets"])),
        json!({ sql_res.clone(): { "tinycloud.sql/read": [{}] } }),
    ] {
        let (status, body) = put_binding_custom(
            &client,
            &owner,
            &node_did,
            &space,
            binding_id,
            cid,
            &schema,
            delegated_bind(wider),
            json!([{}]),
            vec![],
            json!({}),
            None,
        )
        .await;
        assert_eq!(status, Status::Forbidden, "{body}");
        assert_eq!(body["error"], "binding_root_authority_denied");
    }
}

/// A binding root carries the profile fact and nothing else.
#[tokio::test]
async fn binding_root_with_facts_beside_the_profile_is_refused() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");
    let binding_id = "facts.v1";
    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);
    let schema = present_schema();
    let profile = json!({
        "profile": "compute-binding-root/v1",
        "space": space,
        "bindingId": binding_id,
        "functionCid": cid.to_string(),
        "outputSchemaHashHex": schema_hash_hex(&schema),
        "nonTransferable": true,
    });
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });
    let now = now_secs();
    for facts in [
        vec![
            json!({ COMPUTE_ROOT_PROFILE_FACT_KEY: profile.clone() }),
            json!({ "note": "extra" }),
        ],
        vec![json!({ COMPUTE_ROOT_PROFILE_FACT_KEY: profile.clone(), "note": "extra" })],
    ] {
        let root = owner.sign_ucan(
            &node_did,
            root_caps.clone(),
            Some(facts),
            vec![],
            now - 10,
            now + 3600,
            Some(&uuid::Uuid::new_v4().to_string()),
        );
        let (status, body) = put_binding_custom(
            &client,
            &owner,
            &node_did,
            &space,
            binding_id,
            cid,
            &schema,
            root,
            json!([{}]),
            vec![],
            json!({}),
            Some(&owner.did),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        assert_eq!(body["error"], "invalid_binding_root");
    }
}

/// The registration response names the alias the stored binding row carries.
#[tokio::test]
async fn binding_registration_returns_the_stored_space_alias() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let space = owner.space_id("default");
    let binding_id = "aliased.v1";
    let stored_alias = "ca_00112233445566778899aabbccddeeff";
    client
        .rocket()
        .state::<TinyCloud>()
        .unwrap()
        .connection()
        .execute_unprepared(&format!(
            "CREATE TRIGGER compute_binding_alias_fixture AFTER INSERT ON compute_binding \
             BEGIN UPDATE compute_binding SET space_alias = '{stored_alias}' \
             WHERE space_id = NEW.space_id AND binding_id = NEW.binding_id; END;"
        ))
        .await
        .unwrap();

    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);
    let schema = present_schema();
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } }),
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    assert_eq!(bind_body["spaceAlias"], stored_alias);
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();
    assert!(invoke_url.contains(stored_alias), "{invoke_url}");

    let (status, body) = invoke_path(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![],
        json!({}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
}

/// A binding root stored encrypted at rest is refused as a proof even when
/// its fact index and its `compute_binding_root` row are gone.
#[tokio::test]
async fn encrypted_binding_root_is_refused_as_a_proof_without_its_index_rows() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let caller = Identity::from_seed(CALLER_SEED);
    let space = owner.space_id("default");
    let binding_id = "atrest.v1";
    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);
    let schema = present_schema();
    let root_caps = json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } });
    let (bind_status, bind_body) = put_binding_req(
        &client,
        &owner,
        &node_did,
        &space,
        binding_id,
        cid,
        &schema,
        root_caps.clone(),
        json!({}),
        false,
        true,
    )
    .await;
    assert_eq!(bind_status, Status::Ok, "{bind_body}");
    let root_cid_str = bind_body["bindingRootCid"].as_str().unwrap().to_owned();
    let invoke_url = bind_body["invokePath"].as_str().unwrap().to_owned();

    let tinycloud = client.rocket().state::<TinyCloud>().unwrap();
    let conn = tinycloud.connection();
    let root_hash = tinycloud_core::hash::Hash::from(root_cid_str.parse::<Cid>().unwrap());
    let stored = delegation::Entity::find_by_id(root_hash)
        .one(conn)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.serialization_format, 2, "stored encrypted");
    assert!(!delegation::stored_bytes_have_compute_root_fact(
        &stored.serialization
    ));
    compute_binding_root::Entity::delete_by_id(root_cid_str.clone())
        .exec(conn)
        .await
        .unwrap();
    delegation::Entity::update_many()
        .col_expr(
            delegation::Column::Facts,
            tinycloud_core::sea_orm::sea_query::Expr::value(Option::<String>::None),
        )
        .filter(delegation::Column::Id.eq(root_hash))
        .exec(conn)
        .await
        .unwrap();

    let now = now_secs();
    let child = caller.sign_ucan(
        &owner.did,
        root_caps.clone(),
        None,
        vec![root_cid_str.clone()],
        now - 10,
        now + 300,
        Some(&uuid::Uuid::new_v4().to_string()),
    );
    let del_resp = client
        .post("/delegate")
        .header(Header::new("Authorization", child))
        .dispatch()
        .await;
    assert_eq!(del_resp.status(), Status::Unauthorized);
    assert!(del_resp
        .into_string()
        .await
        .unwrap()
        .contains("compute-authority-root-non-transferable"));

    let kv_with_root = caller.sign_ucan(
        &node_did,
        root_caps,
        None,
        vec![root_cid_str.clone()],
        now - 10,
        now + 300,
        Some(&uuid::Uuid::new_v4().to_string()),
    );
    let inv_kv = client
        .post("/invoke")
        .header(Header::new("Authorization", kv_with_root))
        .dispatch()
        .await;
    assert_eq!(inv_kv.status(), Status::Unauthorized);
    assert!(inv_kv
        .into_string()
        .await
        .unwrap()
        .contains("compute-authority-root-non-transferable"));

    let (status, body) = invoke_path(
        &client,
        &caller,
        &node_did,
        &space,
        binding_id,
        &invoke_url,
        vec![root_cid_str],
        json!({}),
    )
    .await;
    assert_eq!(status, Status::Unauthorized, "{body}");
    assert!(body
        .to_string()
        .contains("compute-authority-root-non-transferable"));
}

/// `allowCustomCode: false` on a `tinycloud.compute/bind` grant covers every
/// function that needs the owner's confirmation.
#[tokio::test]
async fn bind_caveat_against_custom_code_covers_unmatched_templates() {
    let (client, _dir, node_did) = boot_node(true).await;
    let owner = Identity::from_seed(OWNER_SEED);
    let delegate = Identity::from_seed(CALLER_SEED);
    let space = owner.space_id("default");
    let binding_id = "template.v1";
    let resource = format!("{space}/compute/bindings/{binding_id}");
    let wasm = wat_fixed_json(r#"{"present":true}"#);
    let (dep_status, _, cid) = deploy_artifact(&client, &owner, &node_did, &space, &wasm).await;
    assert_eq!(dep_status, Status::Ok);
    let schema = present_schema();
    let schema_hash = schema_hash_hex(&schema);
    let root = binding_root_token(
        &owner,
        &node_did,
        &space,
        binding_id,
        &cid,
        &schema_hash,
        json!({ format!("{space}/kv/public"): { "tinycloud.kv/get": [{}] } }),
    );

    let bind = async |invoker: &Identity, caveats: Value, confirmed: bool| {
        let now = now_secs();
        let caps = json!({ resource.clone(): { "tinycloud.compute/bind": [caveats] } });
        let nonce = || uuid::Uuid::new_v4().to_string();
        let mut proof = vec![];
        if invoker.did != owner.did {
            let grant = owner.sign_ucan(
                &invoker.did,
                caps.clone(),
                None,
                vec![],
                now - 10,
                now + 600,
                Some(&nonce()),
            );
            proof.push(post_delegation_cid(&client, grant).await);
        }
        let mut body = json!({
            "manifest": {
                "space": space,
                "bindingId": binding_id,
                "functionCid": cid,
                "outputSchema": schema,
                "provenance": { "kind": "template", "templateId": "unlisted.v1" },
                "routing": { "mode": "pinned-primary", "primary": node_did },
            },
            "bindingRoot": root,
        });
        if confirmed {
            body["confirmation"] = json!({
                "functionCid": cid,
                "outputSchemaHashHex": schema_hash,
                "confirmedBy": owner.did,
            });
        }
        let auth = invoker.sign_ucan(
            &node_did,
            caps,
            None,
            proof,
            now - 10,
            now + 300,
            Some(&nonce()),
        );
        let resp = client
            .put(format!("/{resource}"))
            .header(Header::new("Authorization", auth))
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await;
        let status = resp.status();
        let body: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
        (status, body["error"].as_str().map(str::to_owned))
    };

    let refused = |error: &str| Some(error.to_owned());
    let no_custom_code = json!({ "allowCustomCode": false });
    let results = [
        // Without the caveat a delegate is told that the owner must confirm.
        bind(&delegate, json!({}), false).await,
        bind(&delegate, no_custom_code.clone(), false).await,
        bind(&delegate, no_custom_code.clone(), true).await,
        // An invocation that carries the caveat is held to it even when the
        // owner confirms the function; without it the binding is made.
        bind(&owner, no_custom_code, true).await,
        bind(&owner, json!({}), true).await,
    ];
    assert_eq!(
        results,
        [
            (
                Status::Conflict,
                refused("custom_code_confirmation_required")
            ),
            (Status::Forbidden, refused("bind_caveat_violation")),
            (Status::Forbidden, refused("bind_caveat_violation")),
            (Status::Forbidden, refused("bind_caveat_violation")),
            (Status::Ok, None),
        ]
    );
}
