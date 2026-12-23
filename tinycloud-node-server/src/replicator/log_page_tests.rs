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
