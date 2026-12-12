use rocket::figment::{providers::Serialized, Figment};
use serde_json::json;

fn test_config(datadir: &std::path::Path) -> (tinycloud::config::Config, Figment) {
    let mut config = tinycloud::config::Config::default();
    config.storage.datadir = datadir.into();
    config.storage.database = Some("sqlite::memory:".into());
    config.keys = serde_json::from_value(
        json!({"type": "static", "secret": base64::encode_config([42; 32], base64::URL_SAFE_NO_PAD)}),
    )
    .unwrap();
    let figment = Figment::from(rocket::Config {
        address: "127.0.0.1".parse().unwrap(),
        log_level: rocket::config::LogLevel::Off,
        ..rocket::Config::default()
    })
    .merge(Serialized::defaults(&config));
    (config, figment)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_initializes_within_default_tokio_worker_stack() {
    let dir = tempfile::tempdir().unwrap();
    let (config, figment) = test_config(dir.path());
    {
        let app_fut = tinycloud::app(&figment);
        let ctrl_fut = tinycloud::app_with_control(&figment, &config, None);
        let reconcile_fut = tinycloud::reconcile_purge_ledger(&config);
        assert!(
            std::mem::size_of_val(&app_fut) <= 16 * 1024,
            "tinycloud::app future too large: {} bytes",
            std::mem::size_of_val(&app_fut)
        );
        assert!(
            std::mem::size_of_val(&ctrl_fut) <= 4 * 1024,
            "tinycloud::app_with_control future too large: {} bytes",
            std::mem::size_of_val(&ctrl_fut)
        );
        assert!(
            std::mem::size_of_val(&reconcile_fut) <= 4 * 1024,
            "tinycloud::reconcile_purge_ledger future too large: {} bytes",
            std::mem::size_of_val(&reconcile_fut)
        );
    }

    // Initialize both directly on the default 2 MiB test thread and inside
    // a spawned Tokio multi-thread worker (also 2 MiB default stack).
    let rocket = tinycloud::app(&figment).await.unwrap();
    let client = rocket::local::asynchronous::Client::tracked(rocket)
        .await
        .unwrap();
    assert_eq!(
        client.get("/healthz").dispatch().await.status(),
        rocket::http::Status::Ok
    );
    drop(client);

    let dir2 = tempfile::tempdir().unwrap();
    let (config2, figment2) = test_config(dir2.path());
    tokio::spawn(async move {
        let rocket = tinycloud::app_with_control(&figment2, &config2, None)
            .await
            .unwrap();
        let client = rocket::local::asynchronous::Client::tracked(rocket)
            .await
            .unwrap();
        assert_eq!(
            client.get("/healthz").dispatch().await.status(),
            rocket::http::Status::Ok
        );
    })
    .await
    .unwrap();
}
