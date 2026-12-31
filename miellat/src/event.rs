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
    Postgres,
    Mongodb,
    Elastic,
    Docker,
    Smtp,
    Sip,
    Modbus,
    Custom1,
    Custom2,
    Snmp,
    Tftp,
    Ntp,
}

impl Service {
    pub const ALL: [Service; 24] = [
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
        Service::Postgres,
        Service::Mongodb,
        Service::Elastic,
        Service::Docker,
        Service::Smtp,
        Service::Sip,
        Service::Modbus,
        Service::Custom1,
        Service::Custom2,
        Service::Snmp,
        Service::Tftp,
        Service::Ntp,
    ];

    pub fn is_udp(self) -> bool {
        matches!(self, Service::Snmp | Service::Tftp | Service::Ntp)
    }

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
            Service::Postgres => 5433,
            Service::Mongodb => 27018,
            Service::Elastic => 9201,
            Service::Docker => 2376,
            Service::Smtp => 2525,
            Service::Sip => 5061,
            Service::Modbus => 5020,
            Service::Custom1 => 7001,
            Service::Custom2 => 7002,
            Service::Snmp => 1161,
            Service::Tftp => 6969,
            Service::Ntp => 1230,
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
            Service::Postgres => "postgres",
            Service::Mongodb => "mongodb",
            Service::Elastic => "elastic",
            Service::Docker => "docker",
            Service::Smtp => "smtp",
            Service::Sip => "sip",
            Service::Modbus => "modbus",
            Service::Custom1 => "custom1",
            Service::Custom2 => "custom2",
            Service::Snmp => "snmp",
            Service::Tftp => "tftp",
            Service::Ntp => "ntp",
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
    /// The fake password left in the trap pages was used.
    BaitLogin,
    /// A tool made to explore or to attack.
    Tool,
    /// A request that only makes sense against a flaw.
    WebAttack,
    /// Several decoys touched within a day, slowly enough to go unnoticed.
    SlowScan,
    /// The same username tried from several devices.
    Spread,
    /// A link sown by the user was opened.
    TrapLink,
    /// An intruder believes they are inside a decoy.
    Intrusion,
    /// Once inside, they try to install something.
    Malware,
    /// A decoy no longer answers.
    Fault,
    /// A device never seen before answered the network scan.
    NewDevice,
    /// Miellat asks by itself for a device to be cut off.
    Isolation,
    /// Protection was reduced by a command: pause, decoy turned off, alerts cleared.
    Setting,
    Test,
}

impl Kind {
    pub const NAMES: [&'static str; 18] = [
        "connection",
        "login_attempt",
        "trap_path",
        "brute_force",
        "port_scan",
        "bait_login",
        "tool",
        "web_attack",
        "slow_scan",
        "spread",
        "trap_link",
        "intrusion",
        "malware",
        "fault",
        "new_device",
        "isolation",
        "setting",
        "test",
    ];

    pub fn severity(self) -> Severity {
        match self {
            Kind::Test => Severity::Test,
            Kind::Setting | Kind::Fault | Kind::NewDevice | Kind::Isolation => Severity::Info,
            Kind::Connection => Severity::Low,
            Kind::LoginAttempt | Kind::TrapPath | Kind::Tool | Kind::SlowScan => Severity::High,
            Kind::BruteForce
            | Kind::PortScan
            | Kind::BaitLogin
            | Kind::WebAttack
            | Kind::TrapLink
            | Kind::Intrusion
            | Kind::Malware
            | Kind::Spread => Severity::Critical,
        }
    }

    /// In a few words.
    pub fn name(self, lang: Lang) -> &'static str {
        match (self, lang == Lang::Fr) {
            (Kind::Connection, true) => "connexion suspecte",
            (Kind::Connection, false) => "suspicious connection",
            (Kind::LoginAttempt, true) => "tentative d'identification",
            (Kind::LoginAttempt, false) => "login attempt",
            (Kind::TrapPath, true) => "page piège consultée",
            (Kind::TrapPath, false) => "trap page requested",
            (Kind::BruteForce, true) => "attaque répétée",
            (Kind::BruteForce, false) => "repeated attack",
            (Kind::PortScan, true) => "balayage de ports",
            (Kind::PortScan, false) => "port scan",
            (Kind::BaitLogin, true) => "mot de passe piège utilisé",
            (Kind::BaitLogin, false) => "trap password used",
            (Kind::Tool, true) => "outil d'attaque reconnu",
            (Kind::Tool, false) => "attack tool recognized",
            (Kind::WebAttack, true) => "attaque web",
            (Kind::WebAttack, false) => "web attack",
            (Kind::SlowScan, true) => "exploration discrète",
            (Kind::SlowScan, false) => "discreet exploration",
            (Kind::Spread, true) => "attaque depuis plusieurs appareils",
            (Kind::Spread, false) => "attack from several devices",
            (Kind::TrapLink, true) => "lien piège ouvert",
            (Kind::TrapLink, false) => "trap link opened",
            (Kind::Intrusion, true) => "intrus dans un leurre",
            (Kind::Intrusion, false) => "intruder inside a decoy",
            (Kind::Malware, true) => "installation tentée",
            (Kind::Malware, false) => "installation attempted",
            (Kind::Fault, true) => "leurre en panne",
            (Kind::Fault, false) => "decoy out of order",
            (Kind::NewDevice, true) => "nouvel appareil",
            (Kind::NewDevice, false) => "new device",
            (Kind::Isolation, true) => "appareil isolé",
            (Kind::Isolation, false) => "device isolated",
            (Kind::Setting, true) => "réglage modifié",
            (Kind::Setting, false) => "setting changed",
            (Kind::Test, true) => "test",
            (Kind::Test, false) => "test",
        }
    }

    /// Technique in MITRE ATT&CK, the vocabulary shared by security tools.
    fn technique(self) -> Option<&'static str> {
        Some(match self {
            Kind::Connection | Kind::PortScan | Kind::SlowScan | Kind::Tool => "T1046",
            Kind::LoginAttempt | Kind::BruteForce => "T1110",
            Kind::TrapPath | Kind::TrapLink => "T1083",
            Kind::BaitLogin | Kind::Intrusion => "T1078",
            Kind::Malware => "T1105",
            Kind::WebAttack => "T1210",
            Kind::Spread => "T1021",
            Kind::Setting | Kind::Fault | Kind::NewDevice | Kind::Isolation | Kind::Test => {
                return None;
            }
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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
    /// What to do about it.
    #[serde(default)]
    pub advice: Option<String>,
    /// Software recognized on this device.
    #[serde(default)]
    pub tool: Option<String>,
    /// The device was already reported for something serious: one level more severe.
    #[serde(default)]
    pub returning: bool,
    #[serde(default)]
    pub technique: Option<String>,
    /// Alerts of the same device, close in time, belong together.
    #[serde(default)]
    pub incident: Option<Incident>,
    /// Seal of this alert and of all those before it.
    #[serde(default)]
    pub seal: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub id: u64,
    pub alerts: u32,
    pub text: String,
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
            advice: advice(kind, masked, lang).map(Into::into),
            tool: None,
            returning: false,
            technique: kind.technique().map(Into::into),
            incident: None,
            seal: None,
        };
        event.describe(lang);
        event
    }

    /// Tells a notification from the others, the same way as the panel.
    pub fn key(&self) -> String {
        let ip = self.ip.map(|ip| ip.to_string()).unwrap_or_default();
        let kind = serde_json::json!(self.kind);
        format!(
            "{}|{}|{ip}",
            self.timestamp,
            kind.as_str().unwrap_or_default()
        )
    }

    /// Adds what is known about the device.
    pub fn enrich(mut self, tool: Option<&str>, returning: bool, lang: Lang) -> Self {
        self.tool = tool.map(Into::into);
        self.returning = returning;
        self.severity = match self.severity {
            Severity::Low if returning => Severity::High,
            Severity::High if returning => Severity::Critical,
            same => same,
        };
        self.describe(lang);
        self
    }

    fn describe(&mut self, lang: Lang) {
        let fr = lang == Lang::Fr;
        let separator = if fr { " : " } else { ": " };
        self.title = format!("Miellat{separator}{}", self.kind.name(lang));
        if self.kind == Kind::Test {
            self.message = if fr {
                "Alerte de test : la chaîne d'alerte fonctionne."
            } else {
                "Test alert: the alert chain works."
            }
            .to_string();
            return;
        }
        if matches!(
            self.kind,
            Kind::Setting | Kind::Fault | Kind::NewDevice | Kind::Isolation
        ) {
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
        if let Some(tool) = &self.tool
            && self.detail.as_ref() != Some(tool)
        {
            m += &if fr {
                format!(", outil : {tool}")
            } else {
                format!(", tool: {tool}")
            };
        }
        if self.returning {
            m += if fr {
                " (appareil déjà signalé)"
            } else {
                " (device already reported)"
            };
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

/// What to do, in one or two sentences that need no technical knowledge.
fn advice(kind: Kind, masked: bool, lang: Lang) -> Option<&'static str> {
    let (fr, en) = match kind {
        Kind::Test => return None,
        Kind::Setting => (
            "Si ce n'est pas vous, changez le mot de passe de votre broker MQTT.",
            "If it was not you, change the password of your MQTT broker.",
        ),
        Kind::Fault => (
            "Redémarrez l'app. Si cela continue, ouvrez un ticket avec son journal.",
            "Restart the app. If it goes on, open an issue with its log.",
        ),
        Kind::Isolation => (
            "Si c'est une erreur, rétablissez-le dans l'onglet Appareils de Miellat, puis choisissez « Ne jamais isoler ».",
            "If this is a mistake, restore it in the Devices tab of Miellat, then choose \"Never isolate\".",
        ),
        Kind::NewDevice => (
            "Si vous ne le reconnaissez pas, ouvrez l'onglet Appareils de Miellat, puis changez le mot de passe du Wi-Fi.",
            "If you do not recognize it, open the Devices tab of Miellat, then change the Wi-Fi password.",
        ),
        _ if masked => (
            "Cherchez dans votre routeur quel appareil était connecté à cette heure.",
            "Look in your router for the devices connected at that time.",
        ),
        Kind::Connection => (
            "Si c'est l'un de vos appareils, ce n'est sans doute rien : certains explorent le réseau. Sinon, cherchez à qui il appartient.",
            "If it is one of your devices, it is probably nothing: some explore the network. Otherwise, find out whose it is.",
        ),
        Kind::LoginAttempt => (
            "Si ce n'est ni vous ni un proche, coupez le Wi-Fi de cet appareil le temps de le vérifier.",
            "If it was neither you nor someone you know, turn off the Wi-Fi of this device while you check it.",
        ),
        Kind::TrapPath => (
            "Un programme ou une personne cherche des fichiers sensibles. Lancez un antivirus sur cet appareil.",
            "A program or a person is looking for sensitive files. Run an antivirus on this device.",
        ),
        Kind::BruteForce => (
            "Déconnectez cet appareil du réseau, puis vérifiez-le avant de le reconnecter.",
            "Disconnect this device from the network, then check it before connecting it again.",
        ),
        Kind::PortScan => (
            "Si vous n'avez pas lancé d'outil d'analyse du réseau, déconnectez cet appareil et vérifiez-le.",
            "If you did not run a network analysis tool, disconnect this device and check it.",
        ),
        Kind::Tool => (
            "Cet outil sert à explorer un réseau. Si ce n'est ni vous ni Home Assistant (intégration Nmap), déconnectez cet appareil.",
            "This tool explores networks. If it is neither you nor Home Assistant (Nmap integration), disconnect this device.",
        ),
        Kind::WebAttack => (
            "Un programme essaie une faille connue. Déconnectez cet appareil et mettez à jour vos caméras, votre NAS et votre routeur.",
            "A program is trying a known flaw. Disconnect this device, and update your cameras, NAS and router.",
        ),
        Kind::SlowScan => (
            "Cet appareil a touché plusieurs leurres dans la journée. Vérifiez à qui il appartient et ce qui y est installé.",
            "This device touched several decoys during the day. Check whose it is and what is installed on it.",
        ),
        Kind::Spread => (
            "Le même identifiant est essayé depuis plusieurs appareils : un virus se propage peut-être. Déconnectez-les et vérifiez-les un par un.",
            "The same username is tried from several devices: a virus may be spreading. Disconnect them and check them one by one.",
        ),
        Kind::TrapLink => (
            "Quelqu'un a fouillé l'endroit où vous aviez laissé ce piège. Vérifiez qui y a accès, puis changez vos mots de passe.",
            "Someone searched the place where you left this trap. Check who can reach it, then change your passwords.",
        ),
        Kind::Intrusion => (
            "Quelqu'un a insisté et croit être entré. Rien de vrai n'est accessible. Déconnectez cet appareil, puis lisez sa fiche dans le panneau.",
            "Someone insisted and believes they are in. Nothing real can be reached. Disconnect this device, then read its page in the panel.",
        ),
        Kind::Malware => (
            "Un virus essaie de s'installer sur ce qu'il croit être un vrai appareil. Déconnectez l'appareil qui l'envoie : il est sans doute infecté.",
            "A virus is trying to settle in what it takes for a real device. Disconnect the device that sends it: it is probably infected.",
        ),
        Kind::BaitLogin => (
            "Ce n'est pas un hasard : le faux mot de passe a été lu, puis essayé. Déconnectez cet appareil et changez le mot de passe du Wi-Fi.",
            "This is no accident: the fake password was read, then tried. Disconnect this device and change the Wi-Fi password.",
        ),
    };
    Some(if lang == Lang::Fr { fr } else { en })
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

/// What an intruder typed, to be read in the panel only. Wider than `sanitize`, but
/// without anything a screen could obey.
pub fn printable(raw: &str) -> String {
    let clean = raw.trim().chars().take(120);
    clean
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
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
