//! Counters and ignored devices, kept across restarts.

use crate::defense::Defense;
use crate::event::{Event, Kind, Lang, Service, Severity};
use crate::network::Network;
use crate::seal::sha256;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::path::Path;

const HOURS: usize = 24 * 7;
/// In seconds, without anything new, before the threat goes down one level.
const CALM: u64 = 30 * 60;
const MAX_KNOWN: usize = 256;
const MAX_DEVICES: usize = 256;
/// In seconds. A device quiet for this long starts a new visit.
const VISIT: u64 = 3600;
const MAX_RECENT: usize = 200;
const MAX_NOTICES: usize = 50;
const MAX_ACTS: usize = 200;
const MAX_READ: usize = 200;
const MAX_SESSIONS: usize = 30;
const MAX_LINES: usize = 50;
/// In seconds, between the start of a session and what still belongs to it.
const SESSION: u64 = 600;
/// Usernames kept for each device.
const MAX_NAMES: usize = 10;
/// Sent at each refresh of the panel; the others only when asked for.
const FIRST: usize = 20;

/// Who is behind an action.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum By {
    Panel,
    /// Home Assistant, over MQTT.
    Home,
    /// Nobody: the app itself.
    #[default]
    Miellat,
}

/// One line of the history of what was done, by the user or by the app.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Act {
    pub at: u64,
    pub what: String,
    pub by: By,
    pub ip: Option<IpAddr>,
    /// Name of the device, of the trap or of the decoy.
    pub name: Option<String>,
    /// Minutes, port or devices.
    pub count: Option<u64>,
    /// Turned on or off.
    pub on: Option<bool>,
}

impl Act {
    pub fn new(what: &str, by: By) -> Self {
        Act {
            what: what.into(),
            by,
            ..Act::default()
        }
    }
}

/// To leave anywhere: a link and a password that nobody has a reason to use.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Trap {
    pub token: String,
    pub password: String,
    pub created: u64,
    /// Last time someone fell for it.
    pub used: Option<u64>,
    /// Last time the user opened it in the panel.
    #[serde(default)]
    pub seen: Option<u64>,
}

/// What a device has done, whatever its later alerts say.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    first: u64,
    last: u64,
    alerts: u32,
    worst: Severity,
    /// Serious alerts were raised during an earlier visit.
    returning: bool,
    #[serde(default)]
    services: BTreeMap<String, u32>,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    tool: Option<String>,
}

impl Device {
    /// From 0 to 100, to sort devices and to show at a glance.
    fn risk(&self) -> u32 {
        let base = match self.worst {
            Severity::Critical => 70,
            Severity::High => 40,
            _ => 10,
        };
        base + self.alerts.min(20) + 5 * self.services.len().min(2) as u32
    }
}

/// What a visitor typed, without the passwords.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    pub ip: IpAddr,
    pub service: Service,
    pub at: u64,
    pub lines: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Devices ignored for good. The name is kept from the first version.
    pub known: Vec<IpAddr>,
    /// Decoys turned off.
    pub off: Vec<Service>,
    pub total: u64,
    pub services: BTreeMap<String, u64>,
    pub last: Option<Event>,
    /// Language of Home Assistant, once the panel has told it.
    pub language: Option<Lang>,
    /// The Home Assistant automation has already answered.
    pub linked: bool,
    /// The user does not want to be offered phone notifications.
    pub no_phone: bool,
    /// Alert and heartbeat webhook IDs created by the app, for homes without MQTT.
    pub webhooks: Option<[String; 2]>,
    /// Fake passwords, different in each home and in each trap page.
    pub baits: BTreeMap<String, String>,
    /// Traps sown by the user, by name.
    pub traps: BTreeMap<String, Trap>,
    /// Last time a decoy was touched, and last critical alert.
    pub touched: Option<u64>,
    attacked: Option<u64>,
    pub devices: BTreeMap<IpAddr, Device>,
    pub sessions: VecDeque<Session>,
    pub incidents: u64,
    pub network: Network,
    pub defense: Defense,
    /// Messages that are not alerts about an intruder, newest first: test, new device…
    pub notices: VecDeque<Event>,
    /// What was done, newest first, and how many since the start.
    pub acts: VecDeque<Act>,
    pub acted: u64,
    /// Notifications up to this date have been read, and some of the later ones.
    pub read: Option<u64>,
    pub read_too: Vec<String>,
    /// Seal of the last alert.
    seal: String,
    /// Latest alerts for the panel, newest first.
    recent: VecDeque<Event>,
    /// Alerts per hour over 7 days, indexed by hour modulo 168.
    hourly: Vec<u32>,
    hour: u64,
}

fn sealed(before: &str, event: &Event) -> String {
    let event = Event {
        seal: None,
        ..event.clone()
    };
    sha256(&format!("{before}{}", serde_json::json!(event)))
}

impl State {
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::json!(self).to_string())?;
        std::fs::rename(tmp, path)
    }

    fn advance(&mut self, unix: u64) {
        self.hourly.resize(HOURS, 0);
        let hour = unix / 3600;
        let elapsed = hour.saturating_sub(self.hour).min(HOURS as u64);
        for i in 0..elapsed {
            self.hourly[((hour - i) % HOURS as u64) as usize] = 0;
        }
        self.hour = self.hour.max(hour);
    }

    /// True when this device comes back after something serious. To ask before each alert.
    pub fn visit(&mut self, unix: u64, ip: IpAddr) -> bool {
        if self.devices.len() >= MAX_DEVICES
            && !self.devices.contains_key(&ip)
            && let Some((oldest, _)) = self.devices.iter().min_by_key(|(_, d)| d.last)
        {
            let oldest = *oldest;
            self.devices.remove(&oldest);
        }
        let device = self.devices.entry(ip).or_insert(Device {
            first: unix,
            last: unix,
            alerts: 0,
            worst: Severity::Low,
            returning: false,
            services: BTreeMap::new(),
            names: Vec::new(),
            tool: None,
        });
        if unix.saturating_sub(device.last) >= VISIT {
            device.returning = device.worst >= Severity::High;
        }
        device.last = unix;
        device.returning
    }

    pub fn record(&mut self, unix: u64, event: &Event) {
        self.advance(unix);
        self.hourly[(self.hour % HOURS as u64) as usize] += 1;
        self.total += 1;
        self.touched = Some(unix);
        if event.severity == Severity::Critical {
            self.attacked = Some(unix);
        }
        if let Some(service) = event.service {
            *self.services.entry(service.key().into()).or_default() += 1;
        }
        if let Some(device) = event.ip.and_then(|ip| self.devices.get_mut(&ip)) {
            device.alerts = device.alerts.saturating_add(1);
            // Not the raised severity: a harmless device would stay suspicious forever.
            device.worst = device.worst.max(event.kind.severity());
            if let Some(service) = event.service {
                *device.services.entry(service.key().into()).or_default() += 1;
            }
            if let Some(name) = &event.username
                && !device.names.contains(name)
                && device.names.len() < MAX_NAMES
            {
                device.names.push(name.clone());
            }
            if event.tool.is_some() {
                device.tool.clone_from(&event.tool);
            }
        }
        if matches!(event.kind, Kind::TrapLink | Kind::BaitLogin)
            && let Some(trap) = event.detail.as_ref().and_then(|d| self.traps.get_mut(d))
        {
            trap.used = Some(unix);
        }
        self.last = Some(event.clone());
        self.recent.push_front(event.clone());
        self.recent.truncate(MAX_RECENT);
    }

    /// Keeps a message sent to the user that is not an alert.
    pub fn notice(&mut self, event: Event) {
        self.notices.push_front(event);
        self.notices.truncate(MAX_NOTICES);
    }

    /// Adds a line to the history.
    pub fn act(&mut self, unix: u64, act: Act) {
        let known = |ip| match ip {
            IpAddr::V4(ip) => self.network.name(ip).map(String::from),
            IpAddr::V6(_) => None,
        };
        let name = act.name.clone().or_else(|| act.ip.and_then(known));
        self.acts.push_front(Act {
            at: unix,
            name,
            ..act
        });
        self.acts.truncate(MAX_ACTS);
        self.acted += 1;
    }

    /// One notification has been read, or all of them.
    pub fn read(&mut self, unix: u64, key: Option<String>) {
        let Some(key) = key else {
            self.read = Some(unix);
            self.read_too.clear();
            return;
        };
        if !self.read_too.contains(&key) {
            self.read_too.push(key);
        }
        if self.read_too.len() > MAX_READ {
            self.read_too.remove(0);
        }
    }

    pub fn last_hours(&mut self, unix: u64, hours: u64) -> u32 {
        self.advance(unix);
        (0..hours.min(HOURS as u64).min(self.hour + 1))
            .map(|i| self.hourly[((self.hour - i) % HOURS as u64) as usize])
            .sum()
    }

    /// Goes up at once, and down one level at a time.
    fn threat(&self, unix: u64) -> &'static str {
        let since = |at: Option<u64>| at.map_or(u64::MAX, |at| unix.saturating_sub(at));
        let (touched, attacked) = (since(self.touched), since(self.attacked));
        if attacked < CALM {
            "attack"
        } else if attacked < 2 * CALM || touched < CALM {
            "suspicious"
        } else {
            "calm"
        }
    }

    /// False when the list is full.
    pub fn add_known(&mut self, ip: IpAddr) -> bool {
        if !self.known.contains(&ip) {
            if self.known.len() >= MAX_KNOWN {
                return false;
            }
            self.known.push(ip);
        }
        true
    }

    /// Forgets every alert, but keeps the setup and the ignored devices.
    pub fn reset(&mut self) {
        self.defense.forget();
        *self = State {
            known: std::mem::take(&mut self.known),
            off: std::mem::take(&mut self.off),
            language: self.language,
            linked: self.linked,
            no_phone: self.no_phone,
            webhooks: self.webhooks.take(),
            baits: std::mem::take(&mut self.baits),
            traps: std::mem::take(&mut self.traps)
                .into_iter()
                .map(|(name, trap)| {
                    (
                        name,
                        Trap {
                            used: None,
                            seen: None,
                            ..trap
                        },
                    )
                })
                .collect(),
            incidents: self.incidents,
            network: std::mem::take(&mut self.network),
            defense: std::mem::take(&mut self.defense),
            acts: std::mem::take(&mut self.acts),
            acted: self.acted,
            read: self.read,
            seal: std::mem::take(&mut self.seal),
            ..State::default()
        };
    }

    /// What the panel shows on top of the summary. Hours go from oldest to newest.
    pub fn details(&mut self, unix: u64) -> serde_json::Value {
        self.advance(unix);
        let next = (self.hour + 1) as usize % HOURS;
        let hourly = [&self.hourly[next..], &self.hourly[..next]].concat();
        let first: Vec<_> = self.recent.iter().take(FIRST).collect();
        let kept = self.recent.len();
        // Tells the panel that a visitor has typed something new.
        let typed = self.sessions.front().map(|s| (s.at, s.lines.len()));
        serde_json::json!({"hourly": hourly, "hour": self.hour, "recent": first, "kept": kept, "typed": typed})
    }

    /// Ties an alert to all those before it.
    pub fn seal(&mut self, event: &mut Event) {
        event.seal = None;
        self.seal = sealed(&self.seal, event);
        event.seal = Some(self.seal.clone());
    }

    /// False when an alert was changed, added or removed behind our back.
    pub fn intact(&self) -> bool {
        // Alerts of the first versions have no seal.
        let mut later = self
            .recent
            .iter()
            .take_while(|e| e.seal.is_some())
            .peekable();
        if later
            .peek()
            .is_some_and(|e| e.seal.as_ref() != Some(&self.seal))
        {
            return false;
        }
        while let Some(event) = later.next() {
            // Nothing is known of what came before the oldest one.
            if let Some(before) = later.peek().and_then(|e| e.seal.as_deref())
                && event.seal.as_deref() != Some(&sealed(before, event))
            {
                return false;
            }
        }
        true
    }

    pub fn keep(&mut self, session: Session) {
        // Each web page is one more connection: they are read together.
        if let Some(last) = self.sessions.front_mut()
            && (last.ip, last.service) == (session.ip, session.service)
            && session.at.saturating_sub(last.at) < SESSION
            && last.lines.len() < MAX_LINES
        {
            last.lines.extend(session.lines);
            return;
        }
        self.sessions.push_front(session);
        self.sessions.truncate(MAX_SESSIONS);
    }

    /// Every device seen, the most worrying first, with what it typed.
    pub fn devices(&self) -> serde_json::Value {
        let mut devices: Vec<_> = self.devices.iter().filter(|(_, d)| d.alerts > 0).collect();
        devices.sort_by_key(|(_, d)| std::cmp::Reverse((d.risk(), d.last)));
        let describe = |(ip, device): (&IpAddr, &Device)| {
            let sessions: Vec<_> = self.sessions.iter().filter(|s| s.ip == *ip).collect();
            let mut sheet = serde_json::json!(device);
            sheet["ip"] = serde_json::json!(ip);
            sheet["risk"] = device.risk().into();
            sheet["sessions"] = serde_json::json!(sessions);
            sheet
        };
        devices.into_iter().map(describe).collect()
    }

    /// One line per alert, for a spreadsheet.
    pub fn csv(&self) -> String {
        let cell = |text: &str| {
            // A cell starting like a formula would be run by the spreadsheet.
            let formula = text.starts_with(['=', '+', '-', '@']);
            let quote = if formula { "'" } else { "" };
            format!("\"{quote}{}\"", text.replace('"', "\"\""))
        };
        let mut out = String::from("date,type,severity,technique,decoy,ip,username,detail,tool\n");
        for event in &self.recent {
            let event = serde_json::json!(event);
            let column = |name| cell(event[name].as_str().unwrap_or_default());
            let line = [
                "timestamp",
                "event_type",
                "severity",
                "technique",
                "service",
                "ip",
                "username",
                "detail",
                "tool",
            ];
            out += &(line.map(column).join(",") + "\n");
        }
        out
    }

    /// Every alert still kept, newest first.
    pub fn alerts(&self) -> serde_json::Value {
        serde_json::json!(self.recent)
    }

    /// What Home Assistant entities read.
    pub fn summary(&mut self, unix: u64) -> serde_json::Value {
        let services: BTreeMap<&str, u64> = Service::ALL
            .iter()
            .map(|s| (s.key(), self.services.get(s.key()).copied().unwrap_or(0)))
            .collect();
        let decoys: BTreeMap<&str, bool> = Service::ALL
            .iter()
            .map(|s| (s.key(), !self.off.contains(s)))
            .collect();
        serde_json::json!({
            "alerts_24h": self.last_hours(unix, 24),
            "alerts_7d": self.last_hours(unix, 168),
            "total": self.total,
            "threat": self.threat(unix),
            "services": services,
            "decoys": decoys,
            "known": self.known,
            "to_check": self.network.to_check(),
            "isolated": self.defense.isolated.keys().collect::<Vec<_>>(),
            "last": self.last,
        })
    }
}

#[cfg(test)]
#[path = "tests/state.rs"]
mod tests;
