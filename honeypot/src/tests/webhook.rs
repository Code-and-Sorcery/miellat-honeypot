use super::*;
use crate::config::Options;
use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

/// Gives each connection the next canned answer and returns what it received.
async fn server(answers: Vec<&'static str>) -> (String, UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = unbounded_channel();
    tokio::spawn(async move {
        for answer in answers {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = vec![0; 8192];
            let mut n = 0;
            loop {
                n += stream.read(&mut data[n..]).await.unwrap();
                let text = String::from_utf8_lossy(&data[..n]).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n")
                    && head.contains(&format!("Content-Length: {}\r", body.len()))
                {
                    tx.send(text).unwrap();
                    break;
                }
            }
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
        std::future::pending::<()>().await;
    });
    (base, rx)
}

const OK: &str = "HTTP/1.0 200 OK\r\n\r\nhello";

#[tokio::test]
async fn request_format() {
    let (base, mut seen) = server(vec![OK, OK]).await;
    let answer = request(&format!("{base}/"), "GET", "/a", Some("tok"), "").await;
    assert_eq!(answer.unwrap(), (200, "hello".into()));
    let text = seen.recv().await.unwrap();
    assert!(text.starts_with("GET /a HTTP/1.0\r\nHost: 127.0.0.1:"));
    assert!(text.contains("\r\nAuthorization: Bearer tok\r\n"));
    request(&base, "POST", "/b", None, "{}").await.unwrap();
    let text = seen.recv().await.unwrap();
    assert!(!text.contains("Authorization"));
    assert!(text.ends_with("\r\n\r\n{}"));
}

#[tokio::test]
async fn request_errors() {
    let kind = |r: Result<(u16, String)>| r.unwrap_err().kind();
    let r = request("https://x", "GET", "/", None, "").await;
    assert_eq!(kind(r), ErrorKind::InvalidInput);
    let (base, _seen) = server(vec!["garbage"]).await;
    let r = request(&base, "GET", "/", None, "").await;
    assert_eq!(kind(r), ErrorKind::InvalidData);
    // Accepts connections but never answers.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", silent.local_addr().unwrap());
    let r = request(&base, "GET", "/", None, "").await;
    assert_eq!(kind(r), ErrorKind::TimedOut);
    // No port in the URL means port 80: fails or answers, but must not be rejected as invalid.
    if let Err(e) = request("http://127.0.0.1", "GET", "/", None, "").await {
        assert_ne!(e.kind(), ErrorKind::InvalidInput);
    }
}

#[tokio::test]
async fn alerts_are_retried_in_order() {
    let (base, mut seen) = server(vec!["HTTP/1.0 503 Down\r\n\r\n", OK, OK]).await;
    let options = Options {
        webhook_id: Some("abc".into()),
        ..Options::default()
    };
    let hub = Arc::new(Hub::new(&options, "/nonexistent/s.json".into()).unwrap());
    let task = tokio::spawn(deliver(hub.clone(), base, "abc".into()));
    tokio::task::yield_now().await;
    let ip = "192.168.1.7".parse().unwrap();
    use crate::event::{Kind, Service};
    hub.observe(ip, Service::Ftp, Kind::Connection, None, None);
    hub.observe(ip, Service::Ssh, Kind::Connection, None, None);
    for service in ["ftp", "ftp", "ssh"] {
        let text = seen.recv().await.unwrap();
        assert!(text.starts_with("POST /api/webhook/abc HTTP/1.0\r\n"));
        assert!(
            text.contains(&format!(r#""service":"{service}""#)),
            "{text}"
        );
    }
    task.abort();
}

#[tokio::test]
async fn heartbeat_recovers_from_errors() {
    let (base, mut seen) = server(vec!["HTTP/1.0 502 Bad\r\n\r\n", OK]).await;
    let task = tokio::spawn(heartbeat(base, "beat".into()));
    for _ in 0..2 {
        let text = seen.recv().await.unwrap();
        assert!(text.starts_with("POST /api/webhook/beat "));
        assert!(text.contains("heartbeat"));
    }
    // After a success the next one is much later than a retry.
    assert!(timeout(TIMEOUT * 3, seen.recv()).await.is_err());
    task.abort();
}

#[tokio::test]
async fn unreachable_or_broken_server() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            stream.set_zero_linger().unwrap();
            stream.readable().await.unwrap();
        }
    });
    // Reset while the answer is awaited, then while a large request is being sent.
    assert!(request(&base, "POST", "/", None, "{}").await.is_err());
    assert!(
        request(&base, "POST", "/", None, &"x".repeat(20_000_000))
            .await
            .is_err()
    );
    server.await.unwrap();
    assert!(post(&base, "x", "{}").await.is_err());
}

#[tokio::test]
async fn webhooks_created_later_are_used() {
    let (base, mut seen) = server(vec![OK, OK]).await;
    let path = std::env::temp_dir().join("honeypot-none/s.json");
    let hub = Arc::new(Hub::new(&Options::default(), path).unwrap());
    let task = tokio::spawn(created(hub.clone(), base));
    assert!(timeout(SECOND / 5, seen.recv()).await.is_err());
    hub.create_webhooks().unwrap();
    hub.test();
    let [alert, life] = hub.webhooks().unwrap();
    let both = [seen.recv().await.unwrap(), seen.recv().await.unwrap()].concat();
    assert!(both.contains(&alert) && both.contains(&life), "{both}");
    task.abort();
}

#[test]
fn retries_slow_down_to_one_minute() {
    let waits: Vec<_> = std::iter::successors(Some(1), |w| Some(longer(*w)))
        .take(8)
        .collect();
    assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);
}
