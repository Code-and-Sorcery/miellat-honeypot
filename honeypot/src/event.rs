//! Events, severity levels, wording and sanitising of attacker-controlled text.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Service {
    Http,
    Ftp,
    Telnet,
    Ssh,
    Smb,
    Rdp,
    Vnc,
    Mysql,
    Redis,
    Mqtt,
    Printer,
    Rtsp,
}

impl Service {
    pub const ALL: [Service; 12] = [
        Service::Http,
        Service::Ftp,
        Service::Telnet,
        Service::Ssh,
        Service::Smb,
        Service::Rdp,
        Service::Vnc,
        Service::Mysql,
        Service::Redis,
        Service::Mqtt,
        Service::Printer,
        Service::Rtsp,
    ];

    /// Port inside the container. Always above 1024: the process is not root.
    pub fn port(self) -> u16 {
        match self {
            Service::Http => 8080,
            Service::Ftp => 2121,
            Service::Telnet => 2323,
            Service::Ssh => 2222,
            Service::Smb => 4450,
            Service::Rdp => 3390,
            Service::Vnc => 5901,
            Service::Mysql => 3307,
            Service::Redis => 6380,
            Service::Mqtt => 1884,
            Service::Printer => 9101,
            Service::Rtsp => 8554,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Service::Http => "http",
            Service::Ftp => "ftp",
            Service::Telnet => "telnet",
            Service::Ssh => "ssh",
            Service::Smb => "smb",
            Service::Rdp => "rdp",
            Service::Vnc => "vnc",
            Service::Mysql => "mysql",
            Service::Redis => "redis",
            Service::Mqtt => "mqtt",
            Service::Printer => "printer",
            Service::Rtsp => "rtsp",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Connection,
    LoginAttempt,
    TrapPath,
    BruteForce,
    PortScan,
    /// Protection was reduced by a command: pause, decoy turned off, alerts cleared.
    Setting,
    Test,
}

impl Kind {
    pub const NAMES: [&'static str; 7] = [
        "connection",
        "login_attempt",
        "trap_path",
        "brute_force",
        "port_scan",
        "setting",
        "test",
    ];

    pub fn severity(self) -> Severity {
        match self {
            Kind::Test => Severity::Test,
            Kind::Setting => Severity::Info,
            Kind::Connection => Severity::Low,
            Kind::LoginAttempt | Kind::TrapPath => Severity::High,
            Kind::BruteForce | Kind::PortScan => Severity::Critical,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Test,
    Info,
    Low,
    High,
    Critical,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    En,
    Fr,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    #[serde(rename = "event_type")]
    pub kind: Kind,
    pub severity: Severity,
    pub service: Option<Service>,
    pub ip: Option<IpAddr>,
    pub username: Option<String>,
    pub detail: Option<String>,
    /// Similar events that were grouped since the previous alert.
    pub grouped: u32,
    /// True when the address belongs to Home Assistant's own Docker network.
    pub masked: bool,
    pub timestamp: String,
    pub title: String,
    pub message: String,
}

impl Event {
    pub fn new(
        kind: Kind,
        service: Option<Service>,
        ip: Option<IpAddr>,
        username: Option<String>,
        detail: Option<String>,
        grouped: u32,
        lang: Lang,
    ) -> Self {
        let masked = ip.is_some_and(is_supervisor_network);
        let mut event = Event {
            kind,
            severity: kind.severity(),
            service,
            ip,
            username,
            detail,
            grouped,
            masked,
            timestamp: iso8601(unix_now()),
            title: String::new(),
            message: String::new(),
        };
        event.describe(lang);
        event
    }

    fn describe(&mut self, lang: Lang) {
        let fr = lang == Lang::Fr;
        let title = match (self.kind, fr) {
            (Kind::Connection, true) => "Honeypot : connexion suspecte",
            (Kind::Connection, false) => "Honeypot: suspicious connection",
            (Kind::LoginAttempt, true) => "Honeypot : tentative d'identification",
            (Kind::LoginAttempt, false) => "Honeypot: login attempt",
            (Kind::TrapPath, true) => "Honeypot : page piège consultée",
            (Kind::TrapPath, false) => "Honeypot: trap page requested",
            (Kind::BruteForce, true) => "Honeypot : attaque répétée",
            (Kind::BruteForce, false) => "Honeypot: repeated attack",
            (Kind::PortScan, true) => "Honeypot : balayage de ports",
            (Kind::PortScan, false) => "Honeypot: port scan",
            (Kind::Setting, true) => "Honeypot : réglage modifié",
            (Kind::Setting, false) => "Honeypot: setting changed",
            (Kind::Test, true) => "Honeypot : test",
            (Kind::Test, false) => "Honeypot: test",
        };
        self.title = title.to_string();
        if self.kind == Kind::Test {
            self.message = if fr {
                "Alerte de test : la chaîne d'alerte fonctionne."
            } else {
                "Test alert: the alert chain works."
            }
            .to_string();
            return;
        }
        if self.kind == Kind::Setting {
            self.message = self.detail.clone().unwrap_or_default();
            return;
        }
        let mut m = self.ip.map(|ip| ip.to_string()).unwrap_or_default();
        if let Some(service) = self.service {
            m += &format!(" → {}", service.key().to_uppercase());
        }
        if let Some(user) = &self.username {
            m += &if fr {
                format!(", identifiant « {user} »")
            } else {
                format!(", username \"{user}\"")
            };
        }
        if let Some(detail) = &self.detail {
            m += &format!(", {detail}");
        }
        if self.grouped > 0 {
            m += &if fr {
                format!(" (+{} événements similaires)", self.grouped)
            } else {
                format!(" (+{} similar events)", self.grouped)
            };
        }
        if self.masked {
            m += if fr {
                ". Adresse interne à Home Assistant : l'adresse réelle est peut-être masquée."
            } else {
                ". Address internal to Home Assistant: the real address may be hidden."
            };
        }
        self.message = m;
    }
}

/// 172.30.32.0/23 is the network shared by Home Assistant and its apps.
fn is_supervisor_network(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if matches!(v4.octets(), [172, 30, 32 | 33, _]))
}

/// Attacker-controlled text ends up in notifications, which may render HTML or
/// Markdown: only a small set of harmless characters is kept.
pub fn sanitize(raw: &str) -> Option<String> {
    let clean: String = raw
        .trim()
        .chars()
        .take(48)
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '+' | ' ' | '/') {
                c
            } else {
                '?'
            }
        })
        .collect();
    (!clean.is_empty()).then_some(clean)
}

/// Error to text, for `map_err`.
pub fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// One second, shortened in unit tests so that delays do not slow them down.
pub const SECOND: Duration = Duration::from_millis(if cfg!(test) { 10 } else { 1000 });

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// UTC timestamp, without pulling in a date library (Howard Hinnant's algorithm).
pub fn iso8601(unix: u64) -> String {
    let (days, secs) = (unix / 86_400, unix % 86_400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}+00:00",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(test)]
#[path = "tests/event.rs"]
mod tests;
