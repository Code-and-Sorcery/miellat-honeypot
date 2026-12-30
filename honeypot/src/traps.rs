//! Fake services. They only read a few bytes and never run or store anything.
//! Passwords are read and dropped at once: they are never logged or sent.

use crate::config::Profile;
use crate::event::{Kind, SECOND, Service, sanitize};
use crate::hub::Hub;
use std::io::{ErrorKind, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};

const SESSION: Duration = SECOND.saturating_mul(60);
const MAX_LINE: usize = 256;
const MAX_HEAD: usize = 8_192;
const MAX_BODY: usize = 4_096;
const LOGIN_TRIES: usize = 3;

const TRAP_PATHS: [&str; 10] = [
    "/admin",
    "/backup.zip",
    "/backup.sql",
    "/passwords.txt",
    "/config.json",
    "/.env",
    "/.git",
    "/phpmyadmin",
    "/wp-login.php",
    "/cgi-bin",
];

pub struct Decoy {
    profile: Profile,
    page: String,
}

impl Decoy {
    pub fn new(profile: Profile, custom_page: Option<String>) -> Self {
        let title = match profile {
            Profile::Nas => "NAS-Backup",
            Profile::Camera => "IP Camera",
            Profile::Printer => "Network Printer",
        };
        Decoy {
            profile,
            page: custom_page
                .unwrap_or_else(|| include_str!("login.html").replace("{{title}}", title)),
        }
    }

    fn server(&self) -> &'static str {
        match self.profile {
            Profile::Nas => "nginx",
            Profile::Camera => "mini_httpd/1.30",
            Profile::Printer => "HTTP/1.1 Embedded",
        }
    }

    fn host(&self) -> &'static str {
        match self.profile {
            Profile::Nas => "nas-backup",
            Profile::Camera => "ipcam",
            Profile::Printer => "printer",
        }
    }
}

pub async fn listen(service: Service) -> Result<TcpListener> {
    let port = service.port();
    // The IPv6 socket also accepts IPv4; fall back when IPv6 is disabled.
    match TcpListener::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))).await {
        Ok(listener) => Ok(listener),
        Err(_) => TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).await,
    }
}

pub async fn serve(listener: TcpListener, service: Service, hub: Arc<Hub>, decoy: Arc<Decoy>) {
    loop {
        let (stream, ip) = match listener.accept().await {
            Ok((stream, peer)) => (stream, peer.ip().to_canonical()),
            Err(_) => {
                sleep(SECOND / 5).await;
                continue;
            }
        };
        if !hub.decoy_on(service) {
            continue;
        }
        // Reported before any limit applies, so a flood cannot hide a visit.
        hub.observe(ip, service, Kind::Connection, None, None);
        let Some(slot) = hub.slot(ip) else { continue };
        let visit = Visit {
            stream: BufReader::with_capacity(512, Box::new(stream)),
            ip,
            service,
            hub: hub.clone(),
            decoy: decoy.clone(),
        };
        tokio::spawn(async move {
            let _slot = slot;
            let _ = timeout(SESSION, visit.run()).await;
        });
    }
}

/// Any connection: a real one, or a fake one in tests.
trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

struct Visit {
    stream: BufReader<Box<dyn Stream>>,
    ip: IpAddr,
    service: Service,
    hub: Arc<Hub>,
    decoy: Arc<Decoy>,
}

impl Visit {
    async fn run(mut self) -> Result<()> {
        match self.service {
            Service::Http => self.http().await,
            Service::Ftp => self.ftp().await,
            Service::Telnet => self.telnet().await,
            Service::Ssh => self.greet(b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n", b"").await,
            Service::Vnc => self.greet(b"RFB 003.008\n", b"").await,
            Service::Mysql => {
                self.greet(b"\x17\x00\x00\x00\xff\x6a\x04Host is not allowed!", b"")
                    .await
            }
            Service::Redis => {
                self.greet(b"", b"-NOAUTH Authentication required.\r\n")
                    .await
            }
            Service::Rtsp => {
                self.greet(b"", b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n\r\n")
                    .await
            }
            Service::Smb | Service::Rdp | Service::Mqtt | Service::Printer => {
                self.greet(b"", b"").await
            }
        }
    }

    fn report(&self, kind: Kind, username: Option<&str>, detail: Option<String>) {
        self.hub.observe(
            self.ip,
            self.service,
            kind,
            username.and_then(sanitize),
            detail,
        );
    }

    async fn say(&mut self, data: &[u8]) -> Result<()> {
        self.stream.get_mut().write_all(data).await
    }

    /// Simple decoys: a banner, one read, a canned answer.
    async fn greet(&mut self, banner: &[u8], answer: &[u8]) -> Result<()> {
        self.say(banner).await?;
        let mut buffer = [0; 256];
        if self.stream.read(&mut buffer).await? > 0 {
            self.say(answer).await?;
        }
        Ok(())
    }

    /// Reads one line. Telnet negotiation is skipped, over-long lines end the visit.
    async fn line(&mut self) -> Result<String> {
        let mut line = Vec::new();
        loop {
            match self.stream.read_u8().await? {
                b'\n' => break,
                b'\r' if self.service == Service::Telnet => break,
                b'\r' | 0 => {}
                255 if self.service == Service::Telnet => {
                    // WILL, WONT, DO and DONT are followed by one option byte.
                    let command = self.stream.read_u8().await?;
                    if (251..=254).contains(&command) {
                        self.stream.read_u8().await?;
                    } else if command == 250 {
                        while self.stream.read_u8().await? != 240 {}
                    }
                }
                8 | 127 => {
                    line.pop();
                }
                byte => line.push(byte),
            }
            if line.len() > MAX_LINE {
                return Err(ErrorKind::InvalidData.into());
            }
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    async fn telnet(&mut self) -> Result<()> {
        let host = self.decoy.host();
        for _ in 0..LOGIN_TRIES {
            self.say(format!("\r\n{host} login: ").as_bytes()).await?;
            let mut user = self.line().await?;
            // "\r\n" and "\r\0" leave an empty line behind.
            if user.is_empty() {
                user = self.line().await?;
            }
            // IAC WILL ECHO hides the password on the visitor's screen.
            self.say(b"\xff\xfb\x01Password: ").await?;
            let mut password = self.line().await?;
            if password.is_empty() {
                password = self.line().await?;
            }
            drop(password);
            self.report(Kind::LoginAttempt, Some(&user), None);
            sleep(SECOND).await;
            self.say(b"\xff\xfc\x01\r\nLogin incorrect\r\n").await?;
        }
        Ok(())
    }

    async fn ftp(&mut self) -> Result<()> {
        let host = self.decoy.host();
        self.say(format!("220 {host} FTP server ready.\r\n").as_bytes())
            .await?;
        let (mut user, mut tries) = (String::new(), 0);
        // The session timeout bounds this loop as well.
        for _ in 0..50 {
            let line = self.line().await?;
            let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
            match command.to_ascii_uppercase().as_str() {
                "USER" => {
                    user = argument.to_string();
                    self.say(b"331 Password required.\r\n").await?;
                }
                "PASS" => {
                    self.report(Kind::LoginAttempt, Some(&user), None);
                    sleep(SECOND).await;
                    self.say(b"530 Login incorrect.\r\n").await?;
                    tries += 1;
                    if tries >= LOGIN_TRIES {
                        break;
                    }
                }
                "QUIT" => {
                    self.say(b"221 Goodbye.\r\n").await?;
                    break;
                }
                "SYST" => self.say(b"215 UNIX Type: L8\r\n").await?,
                _ => {
                    self.say(b"530 Please login with USER and PASS.\r\n")
                        .await?
                }
            }
        }
        Ok(())
    }

    async fn http(&mut self) -> Result<()> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") && !head.ends_with(b"\n\n") {
            if head.len() >= MAX_HEAD {
                return Ok(());
            }
            head.push(self.stream.read_u8().await?);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        let request = parse_head(&head);

        let mut username = None;
        let mut login = request.authorization;
        if request.method == "POST" {
            let mut body = vec![0; request.length.min(MAX_BODY)];
            self.stream.read_exact(&mut body).await?;
            username = form_username(&String::from_utf8_lossy(&body));
            login = true;
        }
        let trap = trap_path(request.path);
        if let Some(path) = trap {
            self.report(Kind::TrapPath, None, Some(path.to_string()));
        }
        if login {
            self.report(Kind::LoginAttempt, username.as_deref(), None);
            sleep(SECOND).await;
        }
        let path = request.path.split('?').next().unwrap_or("/");
        let decoy = self.decoy.clone();
        let (status, body) = if login {
            ("401 Unauthorized", decoy.page.as_str())
        } else if trap.is_some() {
            ("403 Forbidden", "Forbidden")
        } else if path == "/" {
            ("200 OK", decoy.page.as_str())
        } else {
            ("404 Not Found", "Not Found")
        };
        let answer = format!(
            "HTTP/1.1 {status}\r\nServer: {}\r\nContent-Type: text/html; charset=utf-8\r\n\
             Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            decoy.server(),
            body.len(),
            if request.method == "HEAD" { "" } else { body },
        );
        self.say(answer.as_bytes()).await?;
        self.stream.get_mut().shutdown().await
    }
}

pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub length: usize,
    authorization: bool,
}

pub fn parse_head(head: &str) -> Request<'_> {
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or("").split(' ');
    let mut request = Request {
        method: first.next().unwrap_or(""),
        path: first.next().unwrap_or("/"),
        length: 0,
        authorization: false,
    };
    for (name, value) in lines.filter_map(|l| l.split_once(':')) {
        if name.eq_ignore_ascii_case("content-length") {
            request.length = value.trim().parse().unwrap_or(0);
        } else if name.eq_ignore_ascii_case("authorization") {
            request.authorization = true;
        }
    }
    request
}

/// Returns our own copy of the path, never the visitor's text.
fn trap_path(path: &str) -> Option<&'static str> {
    let path = path.to_ascii_lowercase();
    TRAP_PATHS.into_iter().find(|t| path.starts_with(t))
}

fn form_username(body: &str) -> Option<String> {
    body.split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| matches!(*key, "username" | "user" | "login" | "email"))
        .map(|(_, value)| url_decode(value))
}

fn url_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = (bytes[i] == b'%')
            .then(|| text.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[i], hex) {
            (_, Some(byte)) => {
                out.push(byte);
                i += 2;
            }
            (b'+', _) => out.push(b' '),
            (byte, _) => out.push(byte),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
#[path = "tests/traps.rs"]
mod tests;
