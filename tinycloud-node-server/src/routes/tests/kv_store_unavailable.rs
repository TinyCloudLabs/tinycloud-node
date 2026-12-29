//! A permanent block-store error is neither a missing key nor an
//! authorization refusal. Filesystem details stay out of the response.
#![cfg(unix)]

use super::*;
use std::{
    fs::{self, Permissions},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

fn files_with(dir: &Path, bytes: &[u8], found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_with(&path, bytes, found);
        } else if fs::read(&path).unwrap() == bytes {
            found.push(path);
        }
    }
}

#[tokio::test]
async fn a_kv_store_permission_failure_is_redacted() -> Result<()> {
    let fixture = KvSyncFixture::new().await?;
    let value = b"a value of its own";
    fixture.owner_write("notes/a", Some(value)).await?;
    let get = |key: &str| {
        fixture.owner_invocation(&[(
            fixture.kv_resource(key)?.as_uri().to_string(),
            "tinycloud.kv/get",
        )])
    };
    let check = |reply: &SyncReply| {
        assert_eq!(reply.status, Status::InternalServerError, "{}", reply.body);
        assert_eq!(reply.body, "The data store could not complete the request");
    };
    let mut blocks = Vec::new();
    for dir in &fixture._tempdirs {
        files_with(dir.path(), value, &mut blocks);
    }
    let [block] = blocks.as_slice() else {
        anyhow::bail!("one stored block: {blocks:?}");
    };
    let dir = block.parent().unwrap();

    fs::set_permissions(block, Permissions::from_mode(0o000))?;
    check(&fixture.dispatch(get("notes/a")?, &[]).await);
    fs::set_permissions(dir, Permissions::from_mode(0o500))?;
    let put = fixture.owner_invocation(&[(
        fixture.kv_resource("notes/b")?.as_uri().to_string(),
        "tinycloud.kv/put",
    )])?;
    let save = fixture
        .client
        .post("/invoke")
        .header(rocket::http::Header::new("Authorization", put))
        .header(rocket::http::ContentType::Plain)
        .body("another")
        .dispatch()
        .await;
    assert_eq!(save.status(), Status::InternalServerError);
    assert_eq!(save.headers().get_one("Retry-After"), None);
    assert_eq!(
        save.into_string().await.as_deref(),
        Some("The data store could not complete the request"),
    );

    // The store is back: the value reads, the failed save left nothing, and a
    // missing key is still a missing key.
    fs::set_permissions(dir, Permissions::from_mode(0o700))?;
    fs::set_permissions(block, Permissions::from_mode(0o600))?;
    let reply = fixture.dispatch(get("notes/a")?, &[]).await;
    assert_eq!(
        (reply.status, reply.body.as_bytes()),
        (Status::Ok, &value[..])
    );
    let reply = fixture.dispatch(get("notes/b")?, &[]).await;
    assert_eq!(reply.status, Status::NotFound, "{}", reply.body);
    Ok(())
}

#[tokio::test]
async fn file_staging_failures_are_redacted_for_plain_and_multipart_put() -> Result<()> {
    // The staging tempfile uses the process temp directory. Isolate that
    // directory in a subprocess so concurrent fixtures never see it fail.
    const CHILD: &str = "TC1347_FILE_STAGING_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let temp = tempfile::Builder::new()
            .prefix("private-stage-path-")
            .tempdir()?;
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                concat!(
                    module_path!(),
                    "::file_staging_failures_are_redacted_for_plain_and_multipart_put"
                )
                .strip_prefix(concat!(env!("CARGO_CRATE_NAME"), "::"))
                .unwrap(),
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("TMPDIR", temp.path())
            .output()?;
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return Ok(());
    }

    let mut config = Config::default();
    config.storage.staging = crate::config::StagingStorage::FileSystem.into();
    let fixture =
        KvSyncFixture::new_configured(config, |r| r.attach(crate::retry_after_fairing())).await?;
    let temp = std::env::temp_dir();
    let mut replies = Vec::new();
    fs::set_permissions(&temp, Permissions::from_mode(0o500))?;
    for (content_type, body) in [
        (rocket::http::ContentType::Plain, "ordinary value"),
        (rocket::http::ContentType::new("multipart", "form-data").with_params(("boundary", "fixture")),
         "--fixture\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"sample.txt\"\r\nContent-Type: text/plain\r\n\r\nordinary value\r\n--fixture--\r\n"),
    ] {
        let token = fixture.owner_invocation(&[(
            fixture.kv_resource("doc")?.as_uri().to_string(), "tinycloud.kv/put",
        )])?;
        let response = fixture.client.post("/invoke")
            .header(rocket::http::Header::new("Authorization", token))
            .header(content_type)
            .body(body)
            .dispatch().await;
        replies.push((response.status(), response.headers().get_one("Retry-After").map(str::to_owned), response.into_string().await));
    }
    fs::set_permissions(&temp, Permissions::from_mode(0o700))?;
    for (status, retry, body) in replies {
        assert_eq!(status, Status::InternalServerError);
        assert_eq!(retry, None);
        assert_eq!(
            body.as_deref(),
            Some("The data store could not complete the request")
        );
    }
    fixture.owner_write("doc", Some(b"ordinary value")).await?;
    Ok(())
}

#[tokio::test]
async fn buffered_batch_body_failure_is_redacted_before_headers() -> Result<()> {
    let fixture = KvSyncFixture::new_with(|r| r.attach(crate::retry_after_fairing())).await?;
    let value = b"second block for the batch fixture";
    fixture.owner_write("notes/a", Some(b"first block")).await?;
    fixture.owner_write("notes/b", Some(value)).await?;
    let mut blocks = Vec::new();
    for dir in &fixture._tempdirs {
        files_with(dir.path(), value, &mut blocks);
    }
    let [block] = blocks.as_slice() else {
        anyhow::bail!("expected one stored block");
    };
    fs::remove_file(block)?;
    // Linux permits open/stat on a directory, but attempting to read its
    // body fails, after the store has already returned a readable block.
    fs::create_dir(block)?;
    let token = fixture.owner_invocation(&[
        (
            fixture.kv_resource("notes/a")?.as_uri().to_string(),
            "tinycloud.kv/get",
        ),
        (
            fixture.kv_resource("notes/b")?.as_uri().to_string(),
            "tinycloud.kv/get",
        ),
    ])?;
    let response = fixture
        .client
        .post("/invoke")
        .header(rocket::http::Header::new("Authorization", token))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::InternalServerError);
    assert_eq!(response.headers().get_one("Retry-After"), None);
    assert_eq!(
        response.into_string().await.as_deref(),
        Some("The data store could not complete the request")
    );
    Ok(())
}

#[rocket::get("/sealed-header/<fixture>")]
async fn sealed_header_failure(fixture: &str) -> InvokeError {
    use crate::storage::{file_system::FileSystemStoreError, sealed};
    use futures::{stream, TryStreamExt};
    use std::io::{Error, ErrorKind};
    use tinycloud_core::storage::either::EitherError;

    let error = if fixture != "short" {
        let timeout = || Error::new(ErrorKind::TimedOut, "private backend diagnostic");
        let io = match fixture {
            "timeout" => timeout(),
            "s3-timeout" => Error::from(aws_sdk_s3::primitives::ByteStreamError::from(timeout())),
            _ => Error::new(ErrorKind::UnexpectedEof, "private backend diagnostic"),
        };
        let input = stream::iter([Ok(bytes::Bytes::from_static(b"TCE")), Err(io)]);
        sealed::read_header(&mut input.into_async_read())
            .await
            .unwrap_err()
    } else {
        sealed::read_header(&mut &b"TCE"[..]).await.unwrap_err()
    };
    let error = TxStoreError::StoreRead(EitherError::B(FileSystemStoreError::AtRest(error)));
    if let Some(status) = at_rest_invoke_status(&error) {
        (status, error.to_string()).into()
    } else {
        kv_invoke_store_failure(&error).unwrap().into()
    }
}

#[tokio::test]
async fn a_sealed_header_timeout_is_not_truncation() -> Result<()> {
    let client = rocket::local::asynchronous::Client::tracked(
        rocket::build()
            .mount("/", rocket::routes![sealed_header_failure])
            .attach(crate::retry_after_fairing()),
    )
    .await?;
    for fixture in ["timeout", "s3-timeout"] {
        let response = client
            .get(format!("/sealed-header/{fixture}"))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::ServiceUnavailable, "{fixture}");
        assert_eq!(
            response.headers().get_one("Retry-After"),
            Some("1"),
            "{fixture}"
        );
        assert_eq!(
            response.into_string().await.as_deref(),
            Some("unavailable_retryable: the data store did not answer"),
            "{fixture}"
        );
    }
    let stream_error = client.get("/sealed-header/stream-eof").dispatch().await;
    assert_eq!(stream_error.status(), Status::InternalServerError);
    assert_eq!(stream_error.headers().get_one("Retry-After"), None);
    assert_eq!(
        stream_error.into_string().await.as_deref(),
        Some("The data store could not complete the request")
    );
    let short = client.get("/sealed-header/short").dispatch().await;
    assert_eq!(short.status(), Status::InternalServerError);
    assert_eq!(short.headers().get_one("Retry-After"), None);
    assert_eq!(
        short.into_string().await.as_deref(),
        Some("stored object failed integrity checks: object shorter than its header")
    );
    Ok(())
}

#[rocket::get("/<fixture>")]
fn typed_store_failure(fixture: &str) -> InvokeError {
    use crate::storage::s3::S3StoreError;
    use aws_sdk_s3::{
        config::http::HttpResponse,
        error::{ErrorMetadata, SdkError},
        operation::get_object::GetObjectError,
        primitives::SdkBody,
    };
    use std::io::{Error, ErrorKind};
    use tinycloud_core::storage::either::EitherError;

    let diagnostic = || Error::other("private backend diagnostic");
    let provider = |status: u16, code: &str| {
        S3StoreError::from_sdk(SdkError::service_error(
            GetObjectError::generic(
                ErrorMetadata::builder()
                    .code(code)
                    .message("private backend diagnostic")
                    .build(),
            ),
            HttpResponse::new(status.try_into().unwrap(), SdkBody::empty()),
        ))
    };
    let error = match fixture {
        "io-timeout" => TxStoreError::Io(Error::new(ErrorKind::TimedOut, diagnostic())),
        "s3-timeout" => {
            TxStoreError::StoreRead(EitherError::A(S3StoreError::from_sdk(SdkError::<
                GetObjectError,
            >::timeout_error(
                diagnostic()
            ))))
        }
        "s3-slowdown" => TxStoreError::StoreRead(EitherError::A(provider(503, "SlowDown"))),
        "s3-denied" => TxStoreError::StoreRead(EitherError::A(provider(403, "AccessDenied"))),
        "s3-unclassified" => TxStoreError::StoreRead(EitherError::A(provider(500, "Unclassified"))),
        _ => unreachable!(),
    };
    kv_invoke_store_failure(&error).unwrap().into()
}

#[tokio::test]
async fn only_typed_transient_store_failures_get_retry_after() -> Result<()> {
    let client = rocket::local::asynchronous::Client::tracked(
        rocket::build()
            .mount("/", rocket::routes![typed_store_failure])
            .attach(crate::retry_after_fairing()),
    )
    .await?;
    for (fixture, transient) in [
        ("io-timeout", true),
        ("s3-timeout", true),
        ("s3-slowdown", true),
        ("s3-denied", false),
        ("s3-unclassified", false),
    ] {
        let response = client.get(format!("/{fixture}")).dispatch().await;
        let (status, retry_after, body) = if transient {
            (
                Status::ServiceUnavailable,
                Some("1"),
                "unavailable_retryable: the data store did not answer",
            )
        } else {
            (
                Status::InternalServerError,
                None,
                "The data store could not complete the request",
            )
        };
        assert_eq!(response.status(), status, "{fixture}");
        assert_eq!(
            response.headers().get_one("Retry-After"),
            retry_after,
            "{fixture}"
        );
        assert_eq!(
            response.into_string().await.as_deref(),
            Some(body),
            "{fixture}"
        );
    }
    Ok(())
}
