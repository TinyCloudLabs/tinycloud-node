use super::*;
use crate::{storage::file_system::FileSystemConfig as NodeFileSystemConfig, TinyCloud};
use hyper::{
    service::{make_service_fn, service_fn},
    Body, Request, Response, Server, StatusCode,
};
use std::{convert::Infallible, net::TcpListener};
use tempfile::TempDir;
use time::format_description::well_known::Rfc3339;
use tinycloud_core::{
    db::{NextWebhookWake, HOOK_DELIVERY_STATUS_PENDING, HOOK_DELIVERY_STATUS_RETRYING},
    keys::StaticSecret,
    models::{hook_delivery, hook_subscription},
    sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ConnectOptions, ConnectionTrait, Database,
        DatabaseConnection, DbBackend, Statement,
    },
    storage::{either::Either, StorageConfig as _},
};

const OWNER_DID: &str = "did:key:z6Mkpcii8rkJV79k3JV37Wm5utAU6WkRsziqXf6mpMs734vB";
const SPACE_ID: &str = "tinycloud:key:z6Mkpcii8rkJV79k3JV37Wm5utAU6WkRsziqXf6mpMs734vB:files";

async fn setup_sqlite() -> Result<(TempDir, TinyCloud, DatabaseConnection, ColumnEncryption)> {
    let tempdir = TempDir::new()?;
    let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string())).await?;
    let storage = NodeFileSystemConfig::new(tempdir.path()).open().await?;
    let encryption = ColumnEncryption::new([9u8; 32]);
    let tinycloud = TinyCloud::new_with_encryption(
        db.clone().into(),
        Either::B(storage),
        StaticSecret::new(vec![0u8; 32]).unwrap(),
        Some(encryption.clone()),
    )
    .await?;
    Ok((tempdir, tinycloud, db, encryption))
}

async fn insert_sub(
    db: &DatabaseConnection,
    encryption: &ColumnEncryption,
    url: &str,
    sub_id: &str,
) -> Result<()> {
    let secret = encryption.encrypt(
        b"webhook-secret",
        RowBinding::new(
            "hook_subscription",
            "encrypted_secret",
            &[sub_id.as_bytes()],
        ),
    );
    hook_subscription::ActiveModel {
        id: Set(sub_id.to_owned()),
        subscriber_did: Set(OWNER_DID.to_owned()),
        space_id: Set(SPACE_ID.to_owned()),
        target_service: Set("kv".to_owned()),
        path_prefix: Set(None),
        abilities_json: Set(None),
        callback_url: Set(url.to_owned()),
        encrypted_secret: Set(secret),
        encrypted_secret_format: Set(2),
        header_names_json: Set(None),
        encrypted_headers: Set(None),
        encrypted_headers_format: Set(0),
        secret_key_id: Set(PRIMARY_SECRET_KEY_ID.to_owned()),
        active: Set(true),
        created_at: Set("2026-04-09T00:00:00Z".to_owned()),
    }
    .insert(db)
    .await?;
    Ok(())
}

#[tokio::test]
async fn event_driven_loop_wakes_immediately_on_enqueue_and_retry() -> Result<()> {
    let (_tempdir, tinycloud, db, encryption) = setup_sqlite().await?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}/hook", listener.local_addr()?);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(8);
    let make_service = make_service_fn(move |_| {
        let tx = tx.clone();
        async move {
            Ok::<_, Infallible>(service_fn(move |req: Request<Body>| {
                let tx = tx.clone();
                async move {
                    let event_id = req
                        .headers()
                        .get("X-TinyCloud-Event-Id")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    let _ = tx.send(event_id).await;
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Body::empty())
                            .unwrap(),
                    )
                }
            }))
        }
    });
    tokio::spawn(Server::from_tcp(listener)?.serve(make_service));
    insert_sub(&db, &encryption, &url, "sub_pr3").await?;
    assert_eq!(tinycloud.next_webhook_wake().await?, NextWebhookWake::Idle);

    let dispatcher = WebhookDispatcher::new(
        tinycloud.clone(),
        HooksConfig::default(),
        encryption,
        EgressPolicy::test_loopback(),
    )?;
    let handle = tokio::spawn(run_webhook_dispatcher_loop(
        dispatcher,
        Duration::from_secs(60),
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let started = std::time::Instant::now();
    tinycloud
        .enqueue_hook_deliveries(vec![hook_delivery::Model {
            id: "del_pr3_1".into(),
            subscription_id: "sub_pr3".into(),
            event_id: "ev_pr3_1".into(),
            payload_json: serde_json::json!({"id": "ev_pr3_1", "space": SPACE_ID}).to_string(),
            status: HOOK_DELIVERY_STATUS_PENDING.into(),
            attempts: 0,
            next_attempt_at: None,
            last_error: None,
            created_at: "2026-04-09T00:00:00Z".into(),
            delivered_at: None,
        }])
        .await?;
    let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await?
        .expect("callback");
    assert_eq!(event, "ev_pr3_1");
    assert!(started.elapsed() < Duration::from_secs(2));

    // Schedule a retry row 200 ms out with fractional precision and notify once.
    let retry_at = OffsetDateTime::now_utc() + TimeDuration::milliseconds(200);
    hook_delivery::ActiveModel::from(hook_delivery::Model {
        id: "del_pr3_2".into(),
        subscription_id: "sub_pr3".into(),
        event_id: "ev_pr3_2".into(),
        payload_json: serde_json::json!({"id": "ev_pr3_2", "space": SPACE_ID}).to_string(),
        status: HOOK_DELIVERY_STATUS_RETRYING.into(),
        attempts: 1,
        next_attempt_at: Some(retry_at.format(&Rfc3339)?),
        last_error: Some("transient".into()),
        created_at: "2026-04-09T00:00:00Z".into(),
        delivered_at: None,
    })
    .insert(&db)
    .await?;
    assert!(matches!(
        tinycloud.next_webhook_wake().await?,
        NextWebhookWake::RetryAt(_)
    ));
    let retry_start = std::time::Instant::now();
    tinycloud.webhook_notify().notify_one();
    let ev2 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await?
        .expect("retry callback");
    assert_eq!(ev2, "ev_pr3_2");
    assert!(retry_start.elapsed() >= Duration::from_millis(140));
    assert!(retry_start.elapsed() < Duration::from_secs(2));

    handle.abort();
    Ok(())
}

#[tokio::test]
async fn next_webhook_wake_and_skip_locked_claim_handle_mixed_rfc3339_precision_on_postgres(
) -> Result<()> {
    let Some(url) = std::env::var("TINYCLOUD_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        return Ok(());
    };
    if std::env::var("TINYCLOUD_ALLOW_LOCAL_PG").as_deref() != Ok("1")
        && std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
    {
        return Ok(());
    }
    let schema = format!(
        "tc_wh_pr3_{}_{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    );
    let admin = Database::connect(ConnectOptions::new(url.clone())).await?;
    admin
        .execute(Statement::from_string(
            DbBackend::Postgres,
            format!("CREATE SCHEMA {schema}"),
        ))
        .await?;
    let make_pool = |schema_name: String| {
        let mut opts = ConnectOptions::new(url.clone());
        opts.max_connections(2).set_schema_search_path(schema_name);
        Database::connect(opts)
    };
    let db_a = make_pool(schema.clone()).await?;
    let db_b = make_pool(schema.clone()).await?;
    let tempdir = TempDir::new()?;
    let encryption = ColumnEncryption::new([9u8; 32]);
    let tc_a = TinyCloud::new_with_encryption(
        db_a.clone().into(),
        Either::B(NodeFileSystemConfig::new(tempdir.path()).open().await?),
        StaticSecret::new(vec![0u8; 32]).unwrap(),
        Some(encryption.clone()),
    )
    .await?;
    let tc_b = TinyCloud::new_with_encryption(
        db_b.clone().into(),
        Either::B(NodeFileSystemConfig::new(tempdir.path()).open().await?),
        StaticSecret::new(vec![0u8; 32]).unwrap(),
        Some(encryption.clone()),
    )
    .await?;
    insert_sub(&db_a, &encryption, "http://127.0.0.1:9/hook", "sub_pg").await?;

    // Insert mixed fractional-second precision timestamps where ASCII ordering
    // would be wrong (e.g., ".999Z" < "Z" lexicographically, yet later in time).
    let base = (OffsetDateTime::now_utc() + TimeDuration::seconds(30))
        .replace_nanosecond(0)
        .unwrap();
    let earlier_whole = base.format(&Rfc3339)?;
    let later_frac = (base + TimeDuration::milliseconds(900)).format(&Rfc3339)?;
    let earliest_offset = (base - TimeDuration::seconds(5))
        .to_offset(time::UtcOffset::from_hms(2, 0, 0).unwrap())
        .format(&Rfc3339)?;
    for (id, next_at) in [
        ("d_frac", later_frac),
        ("d_whole", earlier_whole),
        ("d_offset", earliest_offset),
    ] {
        hook_delivery::ActiveModel::from(hook_delivery::Model {
            id: id.into(),
            subscription_id: "sub_pg".into(),
            event_id: format!("ev_{id}"),
            payload_json: "{}".into(),
            status: HOOK_DELIVERY_STATUS_RETRYING.into(),
            attempts: 1,
            next_attempt_at: Some(next_at),
            last_error: None,
            created_at: "2026-04-09T00:00:00Z".into(),
            delivered_at: None,
        })
        .insert(&db_a)
        .await?;
    }
    match tc_a.next_webhook_wake().await? {
        NextWebhookWake::RetryAt(at) => {
            assert_eq!(
                at.unix_timestamp(),
                (base - TimeDuration::seconds(5)).unix_timestamp()
            );
        }
        other => panic!("expected RetryAt(earliest_offset), got {other:?}"),
    }

    // Make 4 rows immediately due and claim concurrently from two pools via
    // single-step FOR UPDATE SKIP LOCKED.
    db_a.execute(Statement::from_string(
        DbBackend::Postgres,
        "DELETE FROM hook_delivery",
    ))
    .await?;
    for i in 0..4 {
        hook_delivery::ActiveModel::from(hook_delivery::Model {
            id: format!("due_{i}"),
            subscription_id: "sub_pg".into(),
            event_id: format!("ev_due_{i}"),
            payload_json: "{}".into(),
            status: HOOK_DELIVERY_STATUS_PENDING.into(),
            attempts: 0,
            next_attempt_at: None,
            last_error: None,
            created_at: format!("2026-04-09T00:00:0{i}Z"),
            delivered_at: None,
        })
        .insert(&db_a)
        .await?;
    }
    let (res_a, res_b) = tokio::join!(
        tc_a.claim_due_webhook_deliveries(2, Duration::from_secs(60)),
        tc_b.claim_due_webhook_deliveries(2, Duration::from_secs(60)),
    );
    let ids_a: std::collections::HashSet<_> = res_a?.into_iter().map(|d| d.id).collect();
    let ids_b: std::collections::HashSet<_> = res_b?.into_iter().map(|d| d.id).collect();
    assert_eq!(ids_a.len(), 2);
    assert_eq!(ids_b.len(), 2);
    assert!(
        ids_a.is_disjoint(&ids_b),
        "SKIP LOCKED claims overlapped: {ids_a:?} vs {ids_b:?}"
    );

    admin
        .execute(Statement::from_string(
            DbBackend::Postgres,
            format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
        ))
        .await?;
    Ok(())
}
