use super::*;
use crate::quota::restart_tests::{
    answered_limit, held_service, limit_for_write, remember_for, Billing, Reply,
};
use rocket::http::{ContentType, Header};
use rocket::local::asynchronous::Client;

async fn kv_setup(name: &str) -> Result<(MeteredSqlHttp, [TempDir; 2])> {
    use tinycloud_core::{
        models::abilities,
        sea_orm::{ActiveModelTrait, ActiveValue::Set},
        types::Caveats,
    };
    let mut setup = metered_sql_http_setup(name).await?;
    setup.resource = setup.space.clone().to_resource(
        "kv".parse::<Service>()?,
        Some("allowed".parse::<AuthPath>()?),
        None,
        None,
    );
    abilities::ActiveModel {
        delegation: Set(setup.parent_cid.into()),
        resource: Set(Resource::TinyCloud(setup.resource.clone())),
        ability: Set(Ability::try_from("tinycloud.kv/put".to_string()).unwrap()),
        caveats: Set(Caveats(Default::default())),
    }
    .insert(&setup.replay_db)
    .await?;
    std::fs::create_dir_all(
        setup
            ._storage_dir
            .path()
            .join(setup.space.suffix())
            .join(setup.space.name().as_str()),
    )?;
    let dirs = hold_dirs(&mut setup)?;
    Ok((setup, dirs))
}

fn hold_dirs(setup: &mut MeteredSqlHttp) -> Result<[TempDir; 2]> {
    Ok([
        std::mem::replace(&mut setup._storage_dir, TempDir::new()?),
        std::mem::replace(&mut setup._cache_dir, TempDir::new()?),
    ])
}

/// The public save route, after a restart: ordinary writes do not wait, while
/// an over-limit write does wait for billing, including an upgrade or downgrade.
#[tokio::test]
async fn kv_remembered_limit_admits_but_never_refuses_on_its_own() -> Result<()> {
    for (name, old, reply, status) in [
        ("ordinary", u64::MAX, 1, Status::Ok),
        ("over-limit", 1, 1, Status::new(402)),
        ("upgrade", 1, u64::MAX, Status::Ok),
    ] {
        let (setup, _dirs) = kv_setup(name).await?;
        let sid = setup.space.clone();
        let auth = sql_invocation_header(&setup, "tinycloud.kv/put", name)?;
        let second = sql_invocation_header(&setup, "tinycloud.kv/put", &format!("{name}-again"))?;
        let body = format!(r#"{{"storage_limit_bytes":{reply}}}"#);
        let (url, arrived, release, server) = held_service(body, 200).await;
        let dir = TempDir::new()?;
        let quota = QuotaCache::new(None, Some(url)).with_remembered_limits(dir.path());
        remember_for(&quota, &sid, old).await;
        let client = Client::tracked(metered_sql_rocket_with_quota(setup, quota)).await?;
        let save = client
            .post("/invoke")
            .header(Header::new("Authorization", auth))
            .header(Header::new("Content-Length", "12"))
            .body("allowed data")
            .dispatch();
        tokio::pin!(save);
        if name == "ordinary" {
            let response = timeout(Duration::from_secs(2), &mut save).await?;
            assert_eq!(response.status(), status);
            arrived.await?;
        } else {
            tokio::select! {
                result = &mut save => panic!("save answered {} before billing", result.status()),
                result = arrived => result?,
            }
            assert!(
                timeout(Duration::from_millis(50), &mut save).await.is_err(),
                "{name} must wait"
            );
        }
        release.send(()).unwrap();
        if name != "ordinary" {
            let response = save.await;
            assert_eq!(
                response.status(),
                status,
                "{name}: {:?}",
                response.into_string().await
            );
        }
        server.await?;
        // A lowered limit is enforced after the first lookup: not just tested
        // as a returned number, but by a second write through /invoke.
        if name == "ordinary" {
            let quota = client.rocket().state::<QuotaCache>().unwrap();
            answered_limit(quota, &sid).await;
            assert_eq!(quota.get_limit(&sid).await.map(|l| l.as_u64()), Some(1));
            let refused = client
                .post("/invoke")
                .header(Header::new("Authorization", second))
                .body("more")
                .dispatch()
                .await;
            assert_eq!(
                refused.status(),
                Status::new(402),
                "the lowered limit applies after its answer"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn kv_a_failed_confirmation_is_retryable_and_the_node_keeps_asking() -> Result<()> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;
    let (setup, _dirs) = kv_setup("retry-after-outage").await?;
    let sid = setup.space.clone();
    let first = sql_invocation_header(&setup, "tinycloud.kv/put", "first")?;
    let second = sql_invocation_header(&setup, "tinycloud.kv/put", "second")?;
    let up = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let (responding, counted) = (up.clone(), calls.clone());
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            counted.fetch_add(1, Ordering::SeqCst);
            let (status, body) = if responding.load(Ordering::SeqCst) {
                (200, r#"{"storage_limit_bytes":18446744073709551615}"#)
            } else {
                (503, "")
            };
            let response = format!("HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    let dir = TempDir::new()?;
    let quota = QuotaCache::new(None, Some(url)).with_remembered_limits(dir.path());
    remember_for(&quota, &sid, 1).await;
    let client = Client::tracked(
        metered_sql_rocket_with_quota(setup, quota).attach(crate::retry_after_fairing()),
    )
    .await?;
    let response = client
        .post("/invoke")
        .header(Header::new("Authorization", first))
        .body("new data")
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::ServiceUnavailable);
    assert_eq!(response.headers().get_one("Retry-After"), Some("1"));
    let body = response.into_string().await.unwrap();
    assert!(body.starts_with("unavailable_retryable:"), "{body}");
    assert!(!body.contains("storage_quota_exceeded") && !body.contains("usedBytes"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // No new request prompts this lookup: background retry notices recovery.
    up.store(true, Ordering::SeqCst);
    let quota = client.rocket().state::<QuotaCache>().unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            if limit_for_write(quota, &sid).await.confirmed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let response = client
        .post("/invoke")
        .header(Header::new("Authorization", second))
        .body("new data")
        .dispatch()
        .await;
    assert_eq!(
        response.status(),
        Status::Ok,
        "{:?}",
        response.into_string().await
    );
    server.abort();
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn sql_a_remembered_budget_that_would_refuse_waits_for_the_upgrade() -> Result<()> {
    let mut setup = metered_sql_http_setup("sql-quota-upgrade").await?;
    let _dirs = hold_dirs(&mut setup)?;
    let sid = setup.space.clone();
    let old = setup.used + 1;
    let auth = sql_invocation_header(&setup, "tinycloud.sql/write", "upgraded-sql")?;
    let (url, arrived, release, server) =
        held_service(r#"{"storage_limit_bytes":18446744073709551615}"#, 200).await;
    let dir = TempDir::new()?;
    let quota = QuotaCache::new(None, Some(url)).with_remembered_limits(dir.path());
    remember_for(&quota, &sid, old).await;
    let client = Client::tracked(metered_sql_rocket_with_quota(setup, quota)).await?;
    let save = client
        .post("/invoke")
        .header(Header::new("Authorization", auth))
        .header(ContentType::JSON)
        .body(serde_json::to_string(&growing_insert())?)
        .dispatch();
    tokio::pin!(save);
    tokio::select! {
        result = &mut save => panic!("save answered {} before billing", result.status()),
        result = arrived => result?,
    }
    assert!(timeout(Duration::from_millis(50), &mut save).await.is_err());
    release.send(()).unwrap();
    let response = save.await;
    assert_eq!(
        response.status(),
        Status::Ok,
        "{:?}",
        response.into_string().await
    );
    server.await?;
    Ok(())
}

#[tokio::test]
async fn ordinary_concurrent_first_saves_to_one_space_share_a_lookup() -> Result<()> {
    let (setup, _dirs) = kv_setup("concurrent-first-saves").await?;
    let headers: Vec<_> = (0..8)
        .map(|n| sql_invocation_header(&setup, "tinycloud.kv/put", &format!("first-{n}")))
        .collect::<Result<_>>()?;
    let (url, arrived, release, server) =
        held_service(r#"{"storage_limit_bytes":18446744073709551615}"#, 200).await;
    let quota = QuotaCache::new(None, Some(url));
    let client = Client::tracked(metered_sql_rocket_with_quota(setup, quota)).await?;
    let saves = futures::future::join_all(headers.into_iter().map(|auth| {
        client
            .post("/invoke")
            .header(Header::new("Authorization", auth))
            .body("data")
            .dispatch()
    }));
    tokio::pin!(saves);
    tokio::select! {
        _ = &mut saves => panic!("saves answered before quota"),
        result = arrived => result?,
    }
    release.send(()).unwrap();
    for response in saves.await {
        assert_eq!(
            response.status(),
            Status::Ok,
            "{:?}",
            response.into_string().await
        );
    }
    server.await?;
    Ok(())
}

/// The space is not full, but this body is larger than what the old limit
/// leaves: that too must ask before it refuses. Then an upgrade that lands
/// while a lookup is under way counts for the save that follows it.
#[tokio::test]
async fn kv_a_body_too_big_for_the_old_limit_waits_for_an_answer_as_new_as_the_save() -> Result<()>
{
    let (setup, _dirs) = kv_setup("body-size").await?;
    let sid = setup.space.clone();
    let old = setup.used + 5;
    let auth = |n| sql_invocation_header(&setup, "tinycloud.kv/put", n);
    let (before, after) = (auth("before")?, auth("after")?);
    let billing = Billing::new(Reply::Limit(old), 1500).await;
    let dir = TempDir::new()?;
    let quota = QuotaCache::new(None, Some(billing.url.clone())).with_remembered_limits(dir.path());
    remember_for(&quota, &sid, old).await;
    let client = Client::tracked(metered_sql_rocket_with_quota(setup, quota)).await?;
    let save = |auth| {
        client
            .post("/invoke")
            .header(Header::new("Authorization", auth))
            .header(Header::new("Content-Length", "12"))
            .body("allowed data")
            .dispatch()
    };
    let (before, after) = tokio::join!(save(before), async {
        billing.asked(1).await;
        billing.now(Reply::Limit(u64::MAX), 0);
        save(after).await
    });
    assert_eq!(before.status(), Status::PayloadTooLarge);
    assert_eq!(
        after.status(),
        Status::Ok,
        "{:?}",
        after.into_string().await
    );
    Ok(())
}
