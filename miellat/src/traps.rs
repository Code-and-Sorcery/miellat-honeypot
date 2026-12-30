//! Fake services. They only read a few bytes and never run or store anything.
//! Passwords are only compared with our own fake one, then dropped: never logged, kept or sent.

use crate::check;
use crate::clues;
use crate::config::{Custom, Options, Profile};
use crate::event::{Kind, SECOND, Service, sanitize, unix_now};
use crate::hub::Hub;
use crate::shell;
use crate::smb;
use std::io::{ErrorKind, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

const SESSION: Duration = SECOND.saturating_mul(60);
const MAX_LINE: usize = 256;
const MAX_HEAD: usize = 8_192;
const MAX_BODY: usize = 4_096;
const LOGIN_TRIES: usize = 3;
/// Longer for the decoys that can be visited.
const LONG_SESSION: Duration = SECOND.saturating_mul(300);
const MAX_COMMANDS: usize = 50;

const TRAP_PATHS: [&str; 11] = [
    "/admin",
    "/archive",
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

/// Goes with the fake passwords.
const BAIT_USER: &str = "backup";
/// Shown to those who ignore what is forbidden to robots.
const ROBOTS: &str = "User-agent: *\nDisallow: /archive/\nDisallow: /admin\n";
/// Versions seen on real devices: a decoy that never changes ends up being known.
const SSH: [&[u8]; 3] = [
    b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n",
    b"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3\r\n",
    b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.11\r\n",
];
const FTP: [&str; 3] = [
    "FTP server ready.",
    "FTP server (Version 6.4) ready.",
    "ProFTPD Server ready.",
];

/// Changes every month.
fn monthly<T: Copy>(choices: [T; 3]) -> T {
    choices[(unix_now() / (30 * 86_400) % 3) as usize]
}

pub struct Decoy {
    profile: Profile,
    page: String,
    custom: Vec<Custom>,
}

impl Decoy {
    pub fn new(options: &Options, custom_page: Option<String>) -> Self {
        let (title, color) = match options.profile {
            Profile::Nas => ("NAS-Backup", "#1769aa"),
            Profile::Camera => ("IP Camera", "#b3261e"),
            Profile::Printer => ("Network Printer", "#00695c"),
            Profile::Router => ("Wireless Router", "#c75000"),
            Profile::Hub => ("Home Controller", "#3949ab"),
        };
        let page = include_str!("login.html")
            .replace("{{title}}", title)
            .replace("{{color}}", color);
        Decoy {
            profile: options.profile,
            custom: options.custom_decoys.clone(),
            page: custom_page.unwrap_or(page),
        }
    }

    /// Text of the user for the two decoys left to them.
    fn custom(&self, service: Service) -> Custom {
        let place = match service {
            Service::Custom1 => 0,
            Service::Custom2 => 1,
            _ => return Custom::default(),
        };
        self.custom.get(place).cloned().unwrap_or_default()
    }

    fn server(&self) -> &'static str {
        match self.profile {
            Profile::Nas => "nginx",
            Profile::Camera => "mini_httpd/1.30",
            Profile::Printer => "HTTP/1.1 Embedded",
            Profile::Router => "micro_httpd",
            Profile::Hub => "lighttpd/1.4.59",
        }
    }

    /// Small devices all use the same small server.
    fn ssh(&self) -> &'static [u8] {
        match self.profile {
            Profile::Nas | Profile::Printer => monthly(SSH),
            Profile::Camera | Profile::Router | Profile::Hub => b"SSH-2.0-dropbear_2020.81\r\n",
        }
    }

    fn host(&self) -> &'static str {
        match self.profile {
            Profile::Nas => "nas-backup",
            Profile::Camera => "ipcam",
            Profile::Printer => "printer",
            Profile::Router => "router",
            Profile::Hub => "homehub",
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
        let (mut stream, peer) = match listener.accept().await {
            Ok((stream, peer)) => (
                stream,
                SocketAddr::new(peer.ip().to_canonical(), peer.port()),
            ),
            Err(_) => {
                sleep(SECOND / 5).await;
                continue;
            }
        };
        if hub.is_own(peer) {
            let _ = stream.write_all(check::HELLO).await;
            continue;
        }
        let ip = peer.ip();
        if !hub.decoy_on(service) {
            continue;
        }
        // Reported before any limit applies, so a flood cannot hide a visit.
        let name = sanitize(&decoy.custom(service).name);
        hub.observe(ip, service, Kind::Connection, None, name);
        let Some(slot) = hub.slot(ip) else { continue };
        let visit = Visit {
            stream: BufReader::with_capacity(512, Box::new(stream)),
            ip,
            service,
            hub: hub.clone(),
            decoy: decoy.clone(),
            typed: Vec::new(),
        };
        let limit = match service {
            Service::Ftp | Service::Telnet => LONG_SESSION,
            _ => SESSION,
        };
        tokio::spawn(async move {
            let _slot = slot;
            let _ = timeout(limit, visit.run()).await;
        });
    }
}

pub async fn listen_udp(service: Service) -> Result<UdpSocket> {
    let port = service.port();
    match UdpSocket::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))).await {
        Ok(socket) => Ok(socket),
        Err(_) => UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).await,
    }
}

/// UDP decoys never answer: the sender's address can be forged, and an answer would then
/// hit someone else.
pub async fn serve_udp(socket: UdpSocket, service: Service, hub: Arc<Hub>) {
    let mut data = [0; 512];
    loop {
        let Ok((size, peer)) = socket.recv_from(&mut data).await else {
            sleep(SECOND / 5).await;
            continue;
        };
        let address = SocketAddr::new(peer.ip().to_canonical(), peer.port());
        if hub.is_own(address) {
            let _ = socket.send_to(check::HELLO, peer).await;
        } else if hub.decoy_on(service) {
            let file = clues::tftp_file(&data[..size]).filter(|_| service == Service::Tftp);
            match file.as_deref().and_then(sanitize) {
                Some(file) => {
                    hub.observe(address.ip(), service, Kind::TrapPath, None, Some(file));
                }
                None => hub.observe(address.ip(), service, Kind::Connection, None, None),
            }
        }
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
    /// What was typed, passwords excepted.
    typed: Vec<String>,
}

/// However the visit ends, what was typed is kept.
impl Drop for Visit {
    fn drop(&mut self) {
        self.hub.keep(self.ip, self.service, &self.typed);
    }
}

impl Visit {
    fn note(&mut self, text: &str) {
        if self.typed.len() < MAX_COMMANDS {
            self.typed.push(text.into());
        }
    }

    async fn run(mut self) -> Result<()> {
        match self.service {
            Service::Http | Service::Elastic | Service::Docker => self.http().await,
            Service::Ftp => self.ftp().await,
            Service::Telnet => self.telnet().await,
            Service::Ssh => {
                let banner = self.decoy.ssh();
                self.greet(banner, b"").await
            }
            Service::Vnc => self.greet(b"RFB 003.008\n", b"").await,
            Service::Mysql => self.mysql().await,
            Service::Redis => self.redis().await,
            Service::Rdp => self.rdp().await,
            Service::Mqtt => self.mqtt().await,
            Service::Rtsp => {
                self.greet(b"", b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n\r\n")
                    .await
            }
            Service::Smb => self.smb().await,
            Service::Printer
            | Service::Mongodb
            | Service::Modbus
            | Service::Snmp
            | Service::Tftp
            | Service::Ntp => self.greet(b"", b"").await,
            Service::Postgres => self.postgres().await,
            Service::Smtp => self.smtp().await,
            Service::Sip => {
                let answer =
                    b"SIP/2.0 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"pbx\", \
                    nonce=\"5f1d7a90\"\r\nContent-Length: 0\r\n\r\n";
                self.greet(b"", answer).await
            }
            Service::Custom1 | Service::Custom2 => {
                let custom = self.decoy.custom(self.service);
                self.greet(custom.banner.as_bytes(), custom.answer.as_bytes())
                    .await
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

    /// True when the visitor may believe they are in: with a password they found, or after
    /// a few tries.
    fn welcome(&mut self, username: &str, password: &str, tries: usize) -> bool {
        let stolen = self.login(Some(username), password);
        let open = self.hub.lets_in() && (stolen || tries >= LOGIN_TRIES);
        if open {
            self.note(&format!("[{username}]"));
            self.report(Kind::Intrusion, Some(username), None);
        }
        open
    }

    /// Something typed once inside.
    fn command(&mut self, line: &str) {
        self.note(line);
        if let Some(name) = shell::installs(line) {
            self.report(Kind::Malware, None, Some(name.into()));
        }
    }

    /// The password is compared, then forgotten. True when it is one of ours.
    fn login(&self, username: Option<&str>, password: &str) -> bool {
        if let Some(botnet) = clues::botnet(password) {
            self.hub.recognize(self.ip, self.service, botnet);
        }
        let place = self.hub.stolen(password);
        let stolen = place.is_some();
        let kind = if stolen {
            Kind::BaitLogin
        } else {
            Kind::LoginAttempt
        };
        self.report(kind, username, place);
        stolen
    }

    async fn say(&mut self, data: &[u8]) -> Result<()> {
        if !data.is_empty() {
            sleep(SECOND * self.hub.slowness(self.ip)).await;
        }
        self.stream.get_mut().write_all(data).await
    }

    /// Simple decoys: a banner, one read, a canned answer.
    async fn greet(&mut self, banner: &[u8], answer: &[u8]) -> Result<()> {
        self.exchange(banner, answer).await.map(|_| ())
    }

    /// The same, for those who need to know what was sent.
    async fn exchange(&mut self, banner: &[u8], answer: &[u8]) -> Result<Vec<u8>> {
        self.say(banner).await?;
        let mut data = vec![0; 512];
        let size = self.stream.read(&mut data).await?;
        data.truncate(size);
        self.recognize(&String::from_utf8_lossy(&data));
        if size > 0 {
            self.say(answer).await?;
        }
        Ok(data)
    }

    fn recognize(&self, text: &str) {
        if let Some(tool) = clues::tool(text) {
            self.hub.recognize(self.ip, self.service, tool);
        }
    }

    async fn rdp(&mut self) -> Result<()> {
        let data = self.exchange(b"", b"").await?;
        if let Some(user) = clues::rdp_user(&data) {
            self.report(Kind::LoginAttempt, Some(&user), None);
        }
        Ok(())
    }

    async fn mqtt(&mut self) -> Result<()> {
        // Connection refused: not authorized.
        let data = self.exchange(b"", b"\x20\x02\x00\x05").await?;
        if let Some((user, password)) = clues::mqtt_login(&data) {
            self.login(user.as_deref(), &password);
        }
        Ok(())
    }

    async fn smb(&mut self) -> Result<()> {
        // Two or three messages are enough to log in.
        for _ in 0..8 {
            let size = self.stream.read_u32().await? as usize;
            if size > MAX_BODY {
                break;
            }
            let mut request = vec![0; size];
            self.stream.read_exact(&mut request).await?;
            let Some((answer, visitor)) = smb::answer(&request, self.decoy.host()) else {
                break;
            };
            // Windows first tries without a name.
            if let Some(visitor) = visitor.filter(|v| !v.user.is_empty()) {
                let computer = sanitize(&visitor.computer);
                self.report(Kind::LoginAttempt, Some(&visitor.user), computer);
            }
            self.say(&answer).await?;
        }
        Ok(())
    }

    async fn mysql(&mut self) -> Result<()> {
        let mut hello = b"\x0a8.0.36\0\x2a\0\0\0q7Lw2pXe\0\xff\xf7\x21\x02\0\xff\xff\x15".to_vec();
        hello.extend([0; 10]);
        hello.extend(b"n4Rk8sVb1TzC\0mysql_native_password\0");
        let data = self.exchange(&packet(0, &hello), b"").await?;
        if let Some(user) = clues::mysql_user(&data) {
            self.report(Kind::LoginAttempt, Some(&user), None);
        }
        self.say(&packet(2, b"\xff\x15\x04#28000Access denied"))
            .await
    }

    async fn postgres(&mut self) -> Result<()> {
        let mut data = self.exchange(b"", b"").await?;
        // Encryption is asked for first, and refused.
        if data.get(4..8) == Some(&80_877_103_u32.to_be_bytes()) {
            data = self.exchange(b"N", b"").await?;
        }
        let Some(user) = clues::postgres_user(&data) else {
            return Ok(());
        };
        let data = self.exchange(b"R\0\0\0\x08\0\0\0\x03", b"").await?;
        let password = data.get(5..).unwrap_or_default().split(|b| *b == 0).next();
        let password = String::from_utf8_lossy(password.unwrap_or_default()).into_owned();
        self.login(Some(&user), &password);
        let error = b"SFATAL\0C28P01\0Mpassword authentication failed\0\0";
        let size = (error.len() as u32 + 4).to_be_bytes();
        self.say(&[b"E", &size[..], error].concat()).await
    }

    async fn smtp(&mut self) -> Result<()> {
        let host = self.decoy.host();
        self.say(format!("220 {host} ESMTP Postfix\r\n").as_bytes())
            .await?;
        for _ in 0..20 {
            let line = self.line().await?;
            let mut words = line.split(' ');
            let command = words.next().unwrap_or_default().to_ascii_uppercase();
            let method = words.next().unwrap_or_default().to_ascii_uppercase();
            match (command.as_str(), method.as_str()) {
                ("EHLO", _) => {
                    self.say(format!("250-{host}\r\n250 AUTH LOGIN PLAIN\r\n").as_bytes())
                        .await?;
                }
                ("AUTH", "PLAIN" | "LOGIN") => {
                    let mut first = words.next().unwrap_or_default().to_string();
                    if first.is_empty() {
                        self.say(b"334 VXNlcm5hbWU6\r\n").await?;
                        first = self.line().await?;
                    }
                    let first = clues::decode64(&first);
                    let (user, password) = if method == "PLAIN" {
                        let mut parts = first.split('\0').skip(1).map(String::from);
                        (
                            parts.next().unwrap_or_default(),
                            parts.next().unwrap_or_default(),
                        )
                    } else {
                        self.say(b"334 UGFzc3dvcmQ6\r\n").await?;
                        (first, clues::decode64(&self.line().await?))
                    };
                    self.login(Some(&user), &password);
                    self.say(b"535 5.7.8 Authentication failed\r\n").await?;
                }
                ("QUIT", _) => return self.say(b"221 2.0.0 Bye\r\n").await,
                _ => self.say(b"530 5.7.0 Authentication required\r\n").await?,
            }
        }
        Ok(())
    }

    async fn redis(&mut self) -> Result<()> {
        let mut data = [0; 512];
        for _ in 0..10 {
            let size = self.stream.read(&mut data).await.unwrap_or(0);
            if size == 0 {
                break;
            }
            self.recognize(&String::from_utf8_lossy(&data[..size]));
            let answer: &[u8] = if let Some((user, password)) = clues::redis_login(&data[..size]) {
                self.login(user.as_deref(), &password);
                b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"
            } else {
                b"-NOAUTH Authentication required.\r\n"
            };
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
        for tries in 1..=LOGIN_TRIES {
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
            let open = self.welcome(&user, &password, tries);
            drop(password);
            sleep(SECOND).await;
            if open {
                self.say(b"\xff\xfc\x01\r\n").await?;
                return self.terminal().await;
            }
            self.say(b"\xff\xfc\x01\r\nLogin incorrect\r\n").await?;
        }
        Ok(())
    }

    async fn terminal(&mut self) -> Result<()> {
        let host = self.decoy.host();
        let bait = self.hub.bait("/passwords.txt").unwrap_or_default();
        for _ in 0..MAX_COMMANDS {
            self.say(b"$ ").await?;
            let mut line = String::new();
            // "\r\n" leaves an empty line behind.
            while line.trim().is_empty() {
                line = self.line().await?;
            }
            self.command(&line);
            let Some(answer) = shell::answer(&line, host, &bait) else {
                break;
            };
            self.say(answer.as_bytes()).await?;
        }
        Ok(())
    }

    async fn ftp(&mut self) -> Result<()> {
        let host = self.decoy.host();
        self.say(format!("220 {host} {}\r\n", monthly(FTP)).as_bytes())
            .await?;
        let (mut user, mut tries, mut inside) = (String::new(), 0, false);
        let mut port = 0;
        let bait = self.hub.bait("/passwords.txt").unwrap_or_default();
        // The session timeout bounds this loop as well.
        for _ in 0..MAX_COMMANDS {
            let line = self.line().await?;
            let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
            let command = command.to_ascii_uppercase();
            // A password typed again must not be kept either.
            if inside && command != "PASS" {
                self.command(&line);
            }
            if inside && self.files(&command, argument, &mut port, &bait).await? {
                continue;
            }
            match command.as_str() {
                "USER" => {
                    user = argument.to_string();
                    self.say(b"331 Password required.\r\n").await?;
                }
                "PASS" => {
                    tries += 1;
                    inside = self.welcome(&user, argument, tries);
                    sleep(SECOND).await;
                    if inside {
                        self.say(b"230 Login successful.\r\n").await?;
                        continue;
                    }
                    self.say(b"530 Login incorrect.\r\n").await?;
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

    /// FTP commands that only work once inside. False for the others.
    async fn files(
        &mut self,
        command: &str,
        argument: &str,
        port: &mut u16,
        bait: &str,
    ) -> Result<bool> {
        let answer: &[u8] = match command {
            "USER" | "PASS" | "QUIT" | "SYST" => return Ok(false),
            "PWD" => b"257 \"/\" is the current directory\r\n",
            "CWD" | "TYPE" | "NOOP" => b"200 OK\r\n",
            "PORT" | "EPRT" => {
                *port = data_port(argument);
                b"200 PORT command successful\r\n"
            }
            "LIST" | "NLST" => self.transfer(*port, shell::listing()).await?,
            "RETR" => match shell::file(argument, bait) {
                Some(text) => self.transfer(*port, text).await?,
                None => b"550 Permission denied.\r\n",
            },
            "STOR" | "DELE" | "MKD" | "RMD" => b"550 Permission denied.\r\n",
            // Among them the passive mode, which would need one more open port.
            _ => b"502 Command not implemented.\r\n",
        };
        self.say(answer).await?;
        Ok(true)
    }

    /// Sends a text the old way: the server calls the visitor, and nobody else.
    async fn transfer(&mut self, port: u16, text: String) -> Result<&'static [u8]> {
        let address = SocketAddr::from((self.ip, port));
        // Below 1024 are services, not visitors waiting for a file.
        let call = async {
            if port < 1024 {
                return Err(ErrorKind::InvalidInput.into());
            }
            TcpStream::connect(address).await
        };
        let Ok(Ok(mut data)) = timeout(SECOND * 5, call).await else {
            return Ok(b"425 Can't open data connection.\r\n");
        };
        self.say(b"150 Opening data connection.\r\n").await?;
        let _ = data.write_all(text.as_bytes()).await;
        drop(data);
        Ok(b"226 Transfer complete.\r\n")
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

        let (mut username, mut password) = (None, String::new());
        let mut login = false;
        let mut asked = url_decode(request.path);
        // One probe of Nmap has no name but a very special address.
        let probe = asked.contains("Trinity.txt.bak");
        self.recognize(if probe { &asked } else { request.agent });
        if let Some(basic) = request.authorization {
            let basic = clues::decode64(basic);
            let (user, word) = basic.split_once(':').unwrap_or_default();
            (username, password) = (Some(user.to_string()), word.to_string());
            login = true;
        }
        if request.method == "POST" {
            let mut body = vec![0; request.length.min(MAX_BODY)];
            self.stream.read_exact(&mut body).await?;
            let body = String::from_utf8_lossy(&body);
            username = form_field(&body, &["username", "user", "login", "email"]);
            password =
                form_field(&body, &["password", "pass", "passwd", "pwd"]).unwrap_or_default();
            asked = asked + "\n" + &url_decode(&body);
            // The two others have no login form.
            login = self.service == Service::Http;
        }
        let path = request.path.split('?').next().unwrap_or("/");
        // Without the question, which may hold a password.
        self.note(&format!("{} {path}", request.method));
        let trap = trap_path(path);
        let link = path
            .strip_prefix("/s/")
            .and_then(|token| self.hub.trap(token));
        let lang = self.hub.lang();
        if let Some(name) = clues::web_attack(&asked, &head, lang) {
            self.report(Kind::WebAttack, None, Some(name.into()));
        } else if self.service == Service::Docker && request.method == "POST" {
            self.report(Kind::WebAttack, None, Some("Docker".into()));
        } else if let Some(name) = &link {
            self.report(Kind::TrapLink, None, Some(name.clone()));
        } else if let Some(path) = trap {
            self.report(Kind::TrapPath, None, Some(path.to_string()));
        }
        if login {
            self.login(username.as_deref(), &password);
            sleep(SECOND).await;
        }
        let bait = trap.and_then(|path| Some((path, self.hub.bait(path)?)));
        let home = self.decoy.page.clone();
        let (status, kind, body) = if login {
            ("401 Unauthorized", "text/html", home)
        } else if self.service != Service::Http {
            ("200 OK", "application/json", api(self.service, path).into())
        } else if let Some((path, bait)) = bait {
            ("200 OK", "text/plain", bait_file(path, &bait))
        } else if trap == Some("/archive") {
            ("200 OK", "text/html", maze(path))
        } else if trap.is_some() {
            ("403 Forbidden", "text/html", "Forbidden".into())
        } else if path == "/robots.txt" {
            ("200 OK", "text/plain", ROBOTS.into())
        } else if path == "/" || link.is_some() {
            ("200 OK", "text/html", home)
        } else {
            ("404 Not Found", "text/html", "Not Found".into())
        };
        let answer = format!(
            "HTTP/1.1 {status}\r\nServer: {}\r\nContent-Type: {kind}; charset=utf-8\r\n\
             Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            self.decoy.server(),
            body.len(),
            if request.method == "HEAD" { "" } else { &body },
        );
        self.say(answer.as_bytes()).await?;
        self.stream.get_mut().shutdown().await
    }
}

/// What the two decoys made for programs answer.
fn api(service: Service, path: &str) -> &'static str {
    match (service, path) {
        (Service::Elastic, "/") => {
            r#"{"name":"node-1","cluster_name":"backup","version":{"number":"7.17.9"},"tagline":"You Know, for Search"}"#
        }
        (Service::Docker, _) if path.ends_with("/version") => {
            r#"{"Version":"24.0.7","ApiVersion":"1.43","Os":"linux","Arch":"amd64"}"#
        }
        _ => "[]",
    }
}

/// Pages that only lead to other pages, without end: robots waste their time there.
fn maze(path: &str) -> String {
    let mut out = String::from("<!doctype html><title>Archive</title><h1>Archive</h1><ul>");
    // FNV-1a: the same page always shows the same links.
    let mut hash = path.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
    });
    for name in [
        "2021", "2022", "2023", "backup", "clients", "photos", "scans",
    ] {
        hash = hash.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        out += &format!("<li><a href=\"/archive/{:08x}/\">{name}</a>", hash >> 32);
    }
    out + "</ul>"
}

pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub length: usize,
    /// Software, as it presents itself.
    agent: &'a str,
    /// What follows "Basic".
    authorization: Option<&'a str>,
}

pub fn parse_head(head: &str) -> Request<'_> {
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or("").split(' ');
    let mut request = Request {
        method: first.next().unwrap_or(""),
        path: first.next().unwrap_or("/"),
        length: 0,
        agent: "",
        authorization: None,
    };
    for (name, value) in lines.filter_map(|l| l.split_once(':')) {
        if name.eq_ignore_ascii_case("content-length") {
            request.length = value.trim().parse().unwrap_or(0);
        } else if name.eq_ignore_ascii_case("user-agent") {
            request.agent = value.trim();
        } else if name.eq_ignore_ascii_case("authorization") {
            let value = value.trim();
            request.authorization = Some(value.strip_prefix("Basic ").unwrap_or(value));
        }
    }
    request
}

/// Returns our own copy of the path, never the visitor's text.
fn trap_path(path: &str) -> Option<&'static str> {
    let path = path.to_ascii_lowercase();
    TRAP_PATHS.into_iter().find(|t| path.starts_with(t))
}

/// Port of "PORT 192,168,1,2,200,10" or "EPRT |1|192.168.1.2|51210|". The address is not
/// looked at: only the visitor is ever called.
fn data_port(argument: &str) -> u16 {
    if let Some(port) = argument.split('|').nth(3) {
        return port.parse().unwrap_or(0);
    }
    let numbers: Vec<u16> = argument
        .split(',')
        .filter_map(|n| n.trim().parse().ok())
        .collect();
    match numbers[..] {
        [_, _, _, _, high @ 0..=255, low @ 0..=255] => high * 256 + low,
        _ => 0,
    }
}

/// MySQL packet: size on 3 bytes, then its number.
fn packet(number: u8, content: &[u8]) -> Vec<u8> {
    let mut packet = vec![content.len() as u8, 0, 0, number];
    packet.extend(content);
    packet
}

/// Files that hold a fake password.
fn bait_file(path: &str, bait: &str) -> String {
    match path {
        "/.env" => format!("FTP_USER={BAIT_USER}\nFTP_PASSWORD={bait}\n"),
        "/config.json" => {
            serde_json::json!({"ftp": {"user": BAIT_USER, "password": bait}}).to_string()
        }
        _ => format!("FTP\r\nuser: {BAIT_USER}\r\npassword: {bait}\r\n"),
    }
}

fn form_field(body: &str, names: &[&str]) -> Option<String> {
    body.split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| names.contains(key))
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
