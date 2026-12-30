use super::*;
use crate::config::Options;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::ReadBuf;
use tokio::net::TcpStream;

/// A connection that breaks after a number of writes.
struct Fragile {
    input: &'static [u8],
    writes: usize,
}

impl AsyncRead for Fragile {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        if self.input.is_empty() {
            return Poll::Ready(Err(ErrorKind::ConnectionReset.into()));
        }
        let n = buffer.remaining().min(self.input.len());
        buffer.put_slice(&self.input[..n]);
        self.input = &self.input[n..];
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Fragile {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<Result<usize>> {
        Poll::Ready(if self.writes == 0 {
            Err(ErrorKind::BrokenPipe.into())
        } else {
            self.writes -= 1;
            Ok(data.len())
        })
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(start_paused = true)]
async fn broken_connections_end_the_visit() {
    let hub = Arc::new(Hub::new(&Options::default(), "/nonexistent/s.json".into()).unwrap());
    for (service, input, writes) in [
        (Service::Ssh, b"x".as_slice(), 2),
        (Service::Redis, b"x", 2),
        (Service::Http, b"GET / HTTP/1.1\r\n\r\n", 1),
        (Service::Telnet, b"a\nb\na\nb\na\nb\n", 9),
        (Service::Ftp, b"SYST\nLIST\nUSER a\nPASS b\nQUIT\n", 6),
    ] {
        for allowed in 0..=writes {
            let visit = Visit {
                stream: BufReader::new(Box::new(Fragile {
                    input,
                    writes: allowed,
                })),
                ip: Ipv4Addr::LOCALHOST.into(),
                service,
                hub: hub.clone(),
                decoy: Arc::new(Decoy::new(Profile::Nas, None)),
            };
            let result = visit.run().await;
            // An empty write needs no connection: only the banner or answer counts.
            let needed = if matches!(service, Service::Ssh | Service::Redis) {
                1
            } else {
                writes
            };
            assert_eq!(result.is_ok(), allowed >= needed, "{service:?} {allowed}");
        }
    }
}

#[test]
fn parsing() {
    let r = parse_head("POST /login HTTP/1.1\r\nContent-Length: 12\r\nauthorization: x\r\n\r\n");
    assert_eq!((r.method, r.path, r.length), ("POST", "/login", 12));
    assert!(r.authorization);
    assert_eq!(trap_path("/ADMIN/index.php"), Some("/admin"));
    assert_eq!(trap_path("/"), None);
    assert_eq!(
        form_username("password=x&username=a%40b.c+d%").as_deref(),
        Some("a@b.c d%")
    );
    assert_eq!(url_decode("%é%zz"), "%é%zz");
}

/// Throws pseudo-random bytes at every decoy: none may panic or stop answering.
#[tokio::test(start_paused = true)]
async fn survives_garbage() {
    let path = std::env::temp_dir().join("honeypot-traps-test/none.json");
    let hub = Arc::new(Hub::new(&Options::default(), path).unwrap());
    let decoy = Arc::new(Decoy::new(Profile::Nas, None));
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    for service in Service::ALL {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        for round in 0..200 {
            let mut data = match round % 4 {
                0 => b"GET / HTTP/1.1\r\nContent-Length: ".to_vec(),
                1 => b"POST /%".to_vec(),
                2 => b"USER ".to_vec(),
                _ => vec![],
            };
            for _ in 0..round * 3 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                data.push(seed as u8);
            }
            let mut client = TcpStream::connect(address).await.unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            let visit = Visit {
                stream: BufReader::new(Box::new(stream)),
                ip: peer.ip(),
                service,
                hub: hub.clone(),
                decoy: decoy.clone(),
            };
            let task = tokio::spawn(visit.run());
            let _ = client.write_all(&data).await;
            drop(client);
            if let Err(e) = task.await {
                panic!("{service:?} round {round}: {e}");
            }
        }
    }
}

struct Lab {
    hub: Arc<Hub>,
    address: SocketAddr,
}

async fn lab(service: Service, profile: Profile) -> Lab {
    let options = Options {
        webhook_id: Some("x".into()),
        ..Options::default()
    };
    let hub = Arc::new(Hub::new(&options, "/nonexistent/s.json".into()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let decoy = Arc::new(Decoy::new(profile, None));
    tokio::spawn(serve(listener, service, hub.clone(), decoy));
    Lab { hub, address }
}

impl Lab {
    /// Sends everything at once and returns the whole answer.
    async fn talk(&self, data: &[u8]) -> String {
        let mut client = TcpStream::connect(self.address).await.unwrap();
        client.write_all(data).await.unwrap();
        let mut answer = Vec::new();
        let _ = client.read_to_end(&mut answer).await;
        String::from_utf8_lossy(&answer).into_owned()
    }

    fn events(&self) -> Vec<(Kind, Option<String>, Option<String>)> {
        std::iter::from_fn(|| self.hub.next_queued())
            .map(|e| (e.kind, e.username, e.detail))
            .collect()
    }
}

#[tokio::test]
async fn http_pages() {
    let lab = lab(Service::Http, Profile::Nas).await;
    let home = lab.talk(b"GET /?x HTTP/1.1\r\nHost: a\r\n\r\n").await;
    assert!(home.starts_with("HTTP/1.1 200 OK\r\nServer: nginx\r\n"));
    assert!(home.contains("<h1>NAS-Backup</h1>"));
    assert!(
        lab.talk(b"GET /favicon.ico\n\n")
            .await
            .starts_with("HTTP/1.1 404")
    );
    let head = lab.talk(b"HEAD / HTTP/1.1\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 200") && head.ends_with("\r\n\r\n"));
    assert_eq!(lab.events(), vec![(Kind::Connection, None, None)]);
    let trap = lab.talk(b"GET /.env HTTP/1.1\r\n\r\n").await;
    assert!(trap.starts_with("HTTP/1.1 403"));
    assert_eq!(
        lab.events(),
        vec![(Kind::TrapPath, None, Some("/.env".into()))]
    );
    let too_long = [b"GET /".as_slice(), &[b'a'; MAX_HEAD - 5]].concat();
    assert_eq!(lab.talk(&too_long).await, "");
}

#[tokio::test]
async fn http_login_never_leaks_the_password() {
    let lab = lab(Service::Http, Profile::Camera).await;
    let body = "username=bob%3Cb%3E&password=hunter2";
    let post = format!(
        "POST /login HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let answer = lab.talk(post.as_bytes()).await;
    assert!(answer.starts_with("HTTP/1.1 401") && answer.contains("IP Camera"));
    let json: Vec<_> = std::iter::from_fn(|| lab.hub.next_queued())
        .map(|e| serde_json::to_string(&e).unwrap())
        .collect();
    assert_eq!(json.len(), 2);
    assert!(json[1].contains("bob?b?"));
    assert!(!json.concat().contains("hunter2"));
    let basic = lab
        .talk(b"GET / HTTP/1.1\r\nAuthorization: Basic eDp5\r\n\r\n")
        .await;
    assert!(basic.starts_with("HTTP/1.1 401"));
}

#[tokio::test]
async fn ftp_dialogue() {
    let lab = lab(Service::Ftp, Profile::Printer).await;
    let answer = lab
        .talk(b"SYST\r\nLIST\r\nuser bob\r\nPASS hunter2\r\nQUIT\r\n")
        .await;
    let codes: Vec<_> = answer.lines().map(|l| &l[..3]).collect();
    assert_eq!(codes, ["220", "215", "530", "331", "530", "221"]);
    assert!(answer.contains("printer"));
    assert_eq!(
        lab.events(),
        vec![
            (Kind::Connection, None, None),
            (Kind::LoginAttempt, Some("bob".into()), None)
        ]
    );
    let answer = lab.talk(&b"PASS x\r\n".repeat(LOGIN_TRIES)).await;
    assert_eq!(answer.matches("530").count(), LOGIN_TRIES);
    let answer = lab.talk(&b"NOOP\r\n".repeat(50)).await;
    assert_eq!(answer.matches("530").count(), 50);
    assert_eq!(lab.talk(&[b'a'; MAX_LINE + 1]).await.lines().count(), 1);
}

#[tokio::test]
async fn telnet_dialogue() {
    let lab = lab(Service::Telnet, Profile::Nas).await;
    // Negotiation (DO, sub-negotiation, NOP), a corrected typo, then three logins.
    let answer = lab
        .talk(b"\xff\xfd\x01\xff\xfa\x18\x00x\xff\xf0\xff\xf1rootx\x7f\r\nhunter2\r\nb\r\0c\r\0d\ne\n")
        .await;
    assert_eq!(answer.matches("nas-backup login: ").count(), 3);
    assert_eq!(answer.matches("Login incorrect").count(), 3);
    assert_eq!(
        lab.events()[1],
        (Kind::LoginAttempt, Some("root".into()), None)
    );
}

#[tokio::test]
async fn simple_decoys() {
    for (service, hello, expected) in [
        (Service::Ssh, "SSH-2.0-x\r\n", "SSH-2.0-OpenSSH"),
        (Service::Vnc, "RFB 003.008\n", "RFB 003.008\n"),
        (Service::Mysql, "x", "Host is not allowed!"),
        (Service::Redis, "INFO\r\n", "-NOAUTH"),
        (Service::Rtsp, "OPTIONS\r\n", "RTSP/1.0 401"),
        (Service::Smb, "x", ""),
        (Service::Rdp, "x", ""),
        (Service::Mqtt, "x", ""),
        (Service::Printer, "x", ""),
    ] {
        let lab = lab(service, Profile::Nas).await;
        let answer = lab.talk(hello.as_bytes()).await;
        assert!(answer.contains(expected), "{service:?}: {answer}");
        assert_eq!(lab.events(), vec![(Kind::Connection, None, None)]);
    }
}

#[tokio::test]
async fn idle_visitors_are_disconnected_and_limited() {
    let lab = lab(Service::Smb, Profile::Nas).await;
    let mut idle = Vec::new();
    for _ in 0..8 {
        idle.push(TcpStream::connect(lab.address).await.unwrap());
    }
    // The ninth is closed at once, the others when the session times out.
    let start = std::time::Instant::now();
    assert_eq!(lab.talk(b"").await, "");
    assert!(start.elapsed() < SESSION / 2);
    assert_eq!(idle[0].read(&mut [0; 8]).await.unwrap(), 0);
    assert!(start.elapsed() >= SESSION / 2);
}

#[tokio::test]
async fn busy_port_is_an_error() {
    let first = listen(Service::Rtsp).await.unwrap();
    assert_eq!(first.local_addr().unwrap().port(), 8554);
    assert!(listen(Service::Rtsp).await.is_err());
}

#[test]
fn custom_page_replaces_the_default() {
    let decoy = Decoy::new(Profile::Printer, Some("mine".into()));
    assert_eq!(decoy.page, "mine");
    assert_eq!(decoy.server(), "HTTP/1.1 Embedded");
    assert_eq!(Decoy::new(Profile::Camera, None).host(), "ipcam");
}

/// A visitor can leave after any byte: the visit ends, without a false login alert.
#[tokio::test(start_paused = true)]
async fn visitors_leaving_in_the_middle() {
    for (service, dialogue) in [
        (
            Service::Telnet,
            b"\xff\xfa\x18\xff\xf0\xff\xfd\x01bob\r\npw\r".as_slice(),
        ),
        (Service::Telnet, b"\rbob\r\rpw\r"),
        (Service::Ftp, b"USER bob\r\nPASS pw\n"),
        (
            Service::Http,
            b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nuser=bobx",
        ),
    ] {
        for cut in 0..=dialogue.len() {
            let options = Options {
                webhook_id: Some("x".into()),
                ..Options::default()
            };
            let hub = Arc::new(Hub::new(&options, "/nonexistent/s.json".into()).unwrap());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            client.write_all(&dialogue[..cut]).await.unwrap();
            client.shutdown().await.unwrap();
            let visit = Visit {
                stream: BufReader::new(Box::new(stream)),
                ip: peer.ip(),
                service,
                hub: hub.clone(),
                decoy: Arc::new(Decoy::new(Profile::Nas, None)),
            };
            let _ = visit.run().await;
            let complete = cut == dialogue.len();
            assert_eq!(hub.next_queued().is_some(), complete, "{service:?} {cut}");
        }
    }
}

#[tokio::test]
async fn reset_before_any_data() {
    let hub = Arc::new(Hub::new(&Options::default(), "/nonexistent/s.json".into()).unwrap());
    for service in Service::ALL {
        let visit = Visit {
            stream: BufReader::new(Box::new(Fragile {
                input: b"",
                writes: 9,
            })),
            ip: Ipv4Addr::LOCALHOST.into(),
            service,
            hub: hub.clone(),
            decoy: Arc::new(Decoy::new(Profile::Nas, None)),
        };
        assert!(visit.run().await.is_err());
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn accept_errors_do_not_stop_the_decoy() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    // Shutting down a copy makes every accept() fail.
    let copy = listener.try_clone().unwrap();
    let listener = TcpListener::from_std(listener).unwrap();
    let hub = Arc::new(Hub::new(&Options::default(), "/nonexistent/s.json".into()).unwrap());
    let decoy = Arc::new(Decoy::new(Profile::Nas, None));
    let task = tokio::spawn(serve(listener, Service::Smb, hub, decoy));
    socket2::SockRef::from(&copy)
        .shutdown(std::net::Shutdown::Both)
        .unwrap();
    assert!(timeout(SECOND * 2, task).await.is_err(), "still running");
}

async fn visit(service: Service, input: &'static [u8]) -> (Result<()>, Arc<Hub>) {
    let options = Options {
        webhook_id: Some("x".into()),
        ..Options::default()
    };
    let hub = Arc::new(Hub::new(&options, "/nonexistent/s.json".into()).unwrap());
    let visit = Visit {
        stream: BufReader::new(Box::new(Fragile { input, writes: 99 })),
        ip: Ipv4Addr::LOCALHOST.into(),
        service,
        hub: hub.clone(),
        decoy: Arc::new(Decoy::new(Profile::Nas, None)),
    };
    (visit.run().await, hub)
}

#[tokio::test(start_paused = true)]
async fn ftp_stops_after_three_tries() {
    // A fourth read would hit the end of the input, which is an error here.
    let (result, _) = visit(Service::Ftp, b"PASS a\nPASS b\nPASS c\n").await;
    assert!(result.is_ok());
}

#[tokio::test(start_paused = true)]
async fn telnet_codes_are_only_skipped_for_telnet() {
    let (_, hub) = visit(Service::Ftp, b"USER a\xff\xfbbc\nPASS x\n").await;
    assert_eq!(
        hub.next_queued().unwrap().username.as_deref(),
        Some("a??bc")
    );
}

#[tokio::test(start_paused = true)]
async fn line_length_limit() {
    let line = |n: usize| -> &'static [u8] {
        Box::leak(
            format!("QUIT{}\n", " ".repeat(n - 4))
                .into_bytes()
                .into_boxed_slice(),
        )
    };
    assert!(visit(Service::Ftp, line(MAX_LINE)).await.0.is_ok());
    let error = visit(Service::Ftp, line(MAX_LINE + 1)).await.0.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
}

#[tokio::test]
async fn silent_visitors_get_no_answer() {
    let lab = lab(Service::Redis, Profile::Nas).await;
    let mut client = TcpStream::connect(lab.address).await.unwrap();
    client.shutdown().await.unwrap();
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await.unwrap();
    assert!(answer.is_empty());
}

#[tokio::test]
async fn a_decoy_turned_off_hangs_up_in_silence() {
    let lab = lab(Service::Ftp, Profile::Nas).await;
    let order = |on| format!(r#"{{"action":"decoy","service":"ftp","on":{on}}}"#);
    lab.hub.command(order(false).as_bytes(), false);
    assert_eq!(lab.talk(b"").await, "");
    assert_eq!(lab.hub.panel()["summary"]["total"], 0);
    lab.hub.command(order(true).as_bytes(), false);
    assert!(lab.talk(b"QUIT\r\n").await.starts_with("220"));
}
