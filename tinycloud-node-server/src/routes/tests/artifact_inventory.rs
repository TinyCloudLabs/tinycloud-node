//! SQL and DuckDB requests while the artifact inventory has no usable answer:
//! a retryable `503` that leaves no record. KV requests do not need it.

use super::*;
use rocket::http::{ContentType, Header};
use std::time::Duration;
use tinycloud_core::{
    database_migration::MigrationError,
    models::{invocation, invocation_replay},
    request_telemetry::RequestContext,
    sea_orm::{ConnectionTrait, PaginatorTrait},
    telemetry::Pseudonymizer,
};

const BODY: &str = "unavailable_retryable: SQL is temporarily unavailable, retry";

async fn send(
    fixture: &KvSyncFixture,
    header: &str,
    content_type: ContentType,
    body: &str,
) -> (Status, Option<String>, String) {
    let response = fixture
        .client
        .post("/invoke")
        .header(Header::new("Authorization", header.to_owned()))
        .header(content_type)
        .body(body)
        .dispatch()
        .await;
    let retry_after = response.headers().get_one("Retry-After").map(str::to_owned);
    (
        response.status(),
        retry_after,
        response.into_string().await.unwrap_or_default(),
    )
}

/// Replay rows and recorded invocations.
async fn records(fixture: &KvSyncFixture) -> (u64, u64) {
    let replay = &fixture.client.rocket().state::<ReplayDb>().unwrap().0;
    (
        invocation_replay::Entity::find()
            .count(replay)
            .await
            .unwrap(),
        invocation::Entity::find()
            .count(&fixture.conn)
            .await
            .unwrap(),
    )
}

async fn refused_then_served(service: &str, ability: &str) -> Result<()> {
    let fixture =
        KvSyncFixture::new_with(|rocket| rocket.attach(crate::retry_after_fairing())).await?;
    fixture
        .conn
        .execute_unprepared("ALTER TABLE database_legacy_artifact RENAME TO moved")
        .await?;
    let (header, _) = tc409_root_invocation(
        &fixture.owner,
        &fixture.owner_vm,
        service,
        ability,
        Some("main"),
        &fixture.next_nonce(),
    )?;
    let request = r#"{"action":"execute","sql":"CREATE TABLE t (v TEXT)","params":[]}"#;

    let before = records(&fixture).await;
    let refused = send(&fixture, &header, ContentType::JSON, request).await;
    assert_eq!(
        refused,
        (
            Status::ServiceUnavailable,
            Some("1".to_owned()),
            BODY.to_owned()
        )
    );
    assert_eq!(records(&fixture).await, before, "nothing recorded");
    fixture.owner_write("notes/a", Some(b"kv")).await?;

    fixture
        .conn
        .execute_unprepared("ALTER TABLE moved RENAME TO database_legacy_artifact")
        .await?;
    // The very same signed request is accepted once a scan has succeeded.
    let (status, _, body) = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let reply = send(&fixture, &header, ContentType::JSON, request).await;
            if reply.2 != BODY {
                return reply;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await?;
    assert_eq!(status, Status::Ok, "{body}");
    Ok(())
}

#[tokio::test]
async fn sql_is_retryable_and_leaves_no_record_without_an_inventory() -> Result<()> {
    refused_then_served("sql", "tinycloud.sql/schema").await
}

#[cfg(feature = "duckdb")]
#[tokio::test]
async fn duckdb_is_retryable_and_leaves_no_record_without_an_inventory() -> Result<()> {
    refused_then_served("duckdb", "tinycloud.duckdb/write").await
}

#[test]
fn inventory_errors_are_retryable_and_not_reported_as_a_fence() {
    for (error, code) in [
        (MigrationError::InventoryPending, ErrorCode::DbTimeout),
        (MigrationError::InventoryExpired, ErrorCode::DbError),
    ] {
        let context = RequestContext::new(
            uuid::Uuid::new_v4(),
            Arc::new(Pseudonymizer::new(&StaticSecret::new(vec![7; 32]).unwrap())),
        );
        let _guard = tinycloud_core::request_telemetry::enter(Some(context.clone()));
        assert_eq!(
            identity_resolution_error(error),
            (Status::ServiceUnavailable, BODY.to_owned())
        );
        assert_eq!(context.error_code(), Some(code));
    }
}
