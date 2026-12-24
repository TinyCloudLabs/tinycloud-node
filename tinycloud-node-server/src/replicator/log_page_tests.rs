//! The size limit on a peer's log page answer.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The answer of a server that sends `head` and then `body`, and closes.
async fn answer(head: &'static str, body: Vec<u8>) -> reqwest::Response {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = socket.read(&mut request).await;
        let _ = socket.write_all(head.as_bytes()).await;
        let _ = socket.write_all(&body).await;
        let _ = socket.shutdown().await;
    });
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn a_page_within_the_limit_is_read_whole() {
    let resp = answer(
        "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n",
        vec![b'a'; 100],
    )
    .await;
    assert_eq!(
        read_log_page_body(resp, 100).await.unwrap(),
        vec![b'a'; 100]
    );
}

#[tokio::test]
async fn a_page_past_the_limit_is_refused_with_and_without_a_length() {
    for head in [
        "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\ncontent-length: 101\r\nconnection: close\r\n\r\n",
    ] {
        let resp = answer(head, vec![b'a'; 101]).await;
        let err = read_log_page_body(resp, 100).await.unwrap_err();
        assert!(err.is::<LogPageTooLarge>(), "{err:#}");
    }
}

#[test]
fn a_page_with_more_entries_than_asked_for_is_refused() {
    let entry = HostLogEntry {
        space: "tinycloud:key:z6Mk:applications".into(),
        host_did: "did:key:z6Mk".into(),
        host_seq: 1,
        prev_hash: [0; 32],
        kind: HOST_LOG_KIND_AUTH.into(),
        stamp: HlcStamp {
            l: 1,
            c: 0,
            h: [0; 32],
        },
        payload_json: "{}".into(),
        entry_hash: [0; 32],
    };
    let page = |entries| {
        serde_json::to_vec(&LogResponse {
            head: None,
            entries: vec![entry.clone(); entries],
            auth_objects: vec![],
        })
        .unwrap()
    };
    assert_eq!(parse_log_page(&page(2), 2).unwrap().entries.len(), 2);
    let err = parse_log_page(&page(3), 2).unwrap_err();
    assert!(
        err.to_string().contains("more than the 2 entries"),
        "{err:#}"
    );
}

#[tokio::test]
async fn a_page_that_is_too_large_is_asked_for_in_smaller_parts() {
    let asked = std::sync::Mutex::new(Vec::new());
    let fits = |most: u64| {
        let asked = &asked;
        move |limit: u64| async move {
            asked.lock().unwrap().push(limit);
            if limit > most {
                return Err(LogPageTooLarge.into());
            }
            Ok(limit)
        }
    };
    assert_eq!(fitting_log_page(100, fits(10)).await.unwrap(), (10, 10));
    assert_eq!(fitting_log_page(100, fits(1)).await.unwrap(), (1, 1));
    let err = fitting_log_page(100, fits(0)).await.unwrap_err();
    assert!(err.is::<LogPageTooLarge>(), "{err:#}");
    assert_eq!(*asked.lock().unwrap(), [100, 10, 100, 10, 1, 100, 10, 1]);
}

#[test]
fn pages_grow_again_after_a_large_entry() {
    assert_eq!(next_page_limit(1, MAX_LOG_PAGE_BYTES), 1);
    assert_eq!(next_page_limit(1, 1000), 10);
    assert_eq!(next_page_limit(10, 1000), PAGE_LIMIT);
    assert_eq!(next_page_limit(PAGE_LIMIT, 1000), PAGE_LIMIT);
}
