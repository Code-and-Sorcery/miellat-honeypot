use super::*;
use crate::config::Options;
use crate::event::{Kind, Service};
use serde_json::Value;

async fn panel(proxy: &str) -> (Arc<Hub>, std::net::SocketAddr) {
    let options = Options {
        webhook_id: Some("x".into()),
        ..Options::default()
    };
    let hub = Arc::new(Hub::new(&options, "/nonexistent/s.json".into()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, proxy.parse().unwrap(), hub.clone()));
    (hub, address)
}

async fn ask(address: std::net::SocketAddr, request: &str) -> (String, String) {
    let mut client = TcpStream::connect(address).await.unwrap();
    let _ = client.write_all(request.as_bytes()).await;
    let mut raw = Vec::new();
    let _ = client.read_to_end(&mut raw).await;
    let text = String::from_utf8(raw).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("", ""));
    (head.into(), body.into())
}

fn post(path: &str, header: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\n{header}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn pages() {
    let (hub, address) = panel("127.0.0.1").await;
    let (head, body) = ask(address, "GET / HTTP/1.1\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 200") && head.contains("default-src 'none'"));
    // Pictures only from the page itself: nothing is fetched elsewhere.
    assert!(head.contains("img-src data:;"));
    assert!(head.contains("text/html") && body.ends_with("</html>\n"));
    let ip = "10.0.0.1".parse().unwrap();
    hub.observe(ip, Service::Ftp, Kind::Connection, None, None);
    let (head, body) = ask(address, "GET /data HTTP/1.1\r\n\r\n").await;
    assert!(head.contains("application/json"));
    let data: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(data["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(data["summary"]["total"], 1);
    assert_eq!(data["details"]["recent"][0]["ip"], "10.0.0.1");
    let (_, body) = ask(address, "GET /alerts HTTP/1.1\r\n\r\n").await;
    let alerts: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(alerts[0]["ip"], "10.0.0.1");
    for (file, kind) in [
        ("miellat.csv", "text/csv"),
        ("miellat.json", "application/json"),
    ] {
        let (head, body) = ask(address, &format!("GET /{file} HTTP/1.1\r\n\r\n")).await;
        assert!(head.contains(kind) && body.contains("10.0.0.1"));
    }
    let (_, body) = ask(address, "GET /devices HTTP/1.1\r\n\r\n").await;
    let devices: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (&devices[0]["ip"], &devices[0]["alerts"]),
        (&"10.0.0.1".into(), &1.into())
    );
    hub.test();
    let (_, body) = ask(address, "GET /notices HTTP/1.1\r\n\r\n").await;
    let notices: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(notices[0]["event_type"], "test");
    ask(
        address,
        &post(
            "/command",
            "X-Miellat: 1\r\n",
            r#"{"action":"pause","minutes":5}"#,
        ),
    )
    .await;
    let (_, body) = ask(address, "GET /acts HTTP/1.1\r\n\r\n").await;
    let acts: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (&acts[0]["what"], &acts[0]["by"]),
        (&"paused".into(), &"panel".into())
    );
    let host = r#"{"action":"hosts","hosts":[{"ip":"10.0.0.7","name":"NAS"}]}"#;
    ask(address, &post("/command", "X-Miellat: 1\r\n", host)).await;
    let request = "GET /network HTTP/1.1\r\nX-Forwarded-For: 10.0.0.7, 172.30.32.1, ?\r\n\r\n";
    let (_, body) = ask(address, request).await;
    let devices: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (&devices[0]["name"], &devices[0]["guard"]),
        (&"NAS".into(), &"viewer".into())
    );
    let (head, _) = ask(address, "GET /other HTTP/1.1\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 404"));
}

#[tokio::test]
async fn actions_need_the_header() {
    let (hub, address) = panel("127.0.0.1").await;
    let ip = "10.0.0.1".parse().unwrap();
    hub.observe(ip, Service::Ftp, Kind::Connection, None, None);
    let known = r#"{"action":"known","ip":"10.0.0.2"}"#;
    for request in [post("/command", "", known), post("/reset", "", "")] {
        assert!(ask(address, &request).await.0.starts_with("HTTP/1.1 403"));
    }
    let (_, body) = ask(address, &post("/command", "X-Miellat: 1\r\n", known)).await;
    assert!(body.contains(r#""known":["10.0.0.2"]"#) && body.contains(r#""total":1"#));
    let (_, body) = ask(address, &post("/reset", "x-miellat: 1\r\n", "")).await;
    assert!(body.contains(r#""known":["10.0.0.2"]"#) && body.contains(r#""total":0"#));
    assert!(
        ask(address, &post("/webhooks", "", ""))
            .await
            .0
            .starts_with("HTTP/1.1 403")
    );
    let (_, body) = ask(address, &post("/webhooks", "X-Miellat: 1\r\n", "")).await;
    assert!(body.contains(&hub.webhooks().unwrap()[0]));
    let request = post("/nope", "X-Miellat: 1\r\n", "");
    assert!(ask(address, &request).await.0.starts_with("HTTP/1.1 403"));
}

#[tokio::test]
async fn only_the_proxy_is_answered() {
    let (_, address) = panel(PROXY).await;
    assert_eq!(ask(address, "GET / HTTP/1.1\r\n\r\n").await.0, "");
}

#[tokio::test]
async fn oversized_or_slow_requests_end() {
    let (_, address) = panel("127.0.0.1").await;
    let long = format!("GET /{}", "a".repeat(MAX_HEAD - 5));
    assert!(ask(address, &long).await.0.starts_with("HTTP/1.1 404"));
    // Nothing is sent: the connection is closed after the timeout.
    let mut client = TcpStream::connect(address).await.unwrap();
    assert_eq!(client.read(&mut [0; 8]).await.unwrap(), 0);
}

#[tokio::test]
async fn port_is_the_ingress_one() {
    let first = listen().await.unwrap();
    assert_eq!(first.local_addr().unwrap().port(), 8099);
    assert!(listen().await.is_err());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn accept_errors_do_not_stop_the_panel() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let copy = listener.try_clone().unwrap();
    let listener = TcpListener::from_std(listener).unwrap();
    let hub = Arc::new(Hub::new(&Options::default(), "/nonexistent/s.json".into()).unwrap());
    let task = tokio::spawn(serve(listener, PROXY.parse().unwrap(), hub));
    socket2::SockRef::from(&copy)
        .shutdown(std::net::Shutdown::Both)
        .unwrap();
    assert!(timeout(SECOND * 2, task).await.is_err(), "still running");
}
