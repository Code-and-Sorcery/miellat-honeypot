//! Central point: every observation goes in, alerts go out.

use crate::clues::Tool;
use crate::config::{Network, Options};
use crate::defense::{MAX_ISOLATED, Means, Order};
use crate::event::{
    Event, Incident, Kind, Lang, Service, Severity, iso8601, printable, sanitize, text, unix_now,
};
use crate::network::{self, Host, Place};
use crate::state::{Act, By, Session, State, Trap};
use crate::tracker::Tracker;
use rumqttc::{AsyncClient, QoS};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const MAX_CONNECTIONS: usize = 64;
const MAX_CONNECTIONS_PER_IP: usize = 8;
const MAX_QUEUE: usize = 200;
const MAX_MUTED: usize = 256;
const MAX_TRAPS: usize = 50;
/// The user decides about this device. The other reasons allow nobody to isolate it.
const CHOSEN: &str = "chosen";
/// Trap pages that show a fake password.
pub const BAITS: [&str; 3] = ["/passwords.txt", "/.env", "/config.json"];
/// In minutes. A longer pause would be forgotten: decoys can be turned off instead.
const MAX_PAUSE: u64 = 24 * 60;
/// Fewer than what the MQTT client and the automation can take at once.
const MAX_RESENT: usize = 32;

pub const TOPIC_STATE: &str = "miellat/state";
pub const TOPIC_EVENT: &str = "miellat/event";
/// Read by the automation, which answers with a "received" command.
pub const TOPIC_NOTIFY: &str = "miellat/notify";
/// Answers to the commands received over MQTT.
pub const TOPIC_RESULT: &str = "miellat/result";
/// Read by the automations that isolate devices, which answer.
pub const TOPIC_ISOLATE: &str = "miellat/isolate";
/// Version of the messages, raised when a change breaks automations.
const API: u8 = 1;
/// Without an answer after this time, the automation is probably missing.
const LATE: Duration = Duration::from_secs(120);

/// End of a pause or of an ignored device: for this process, and for people.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct End {
    at: Instant,
    unix: u64,
    /// Duration chosen at the start, in minutes.
    total: u64,
}

impl End {
    fn after(minutes: u64) -> Self {
        End {
            at: Instant::now() + Duration::from_secs(minutes * 60),
            unix: unix_now() + minutes * 60,
            total: minutes,
        }
    }

    fn minutes(self) -> u64 {
        let left = self.at.saturating_duration_since(Instant::now());
        left.as_secs().div_ceil(60)
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Command {
    Test,
    Ignore {
        ip: IpAddr,
        minutes: u64,
    },
    #[serde(alias = "ignore_always")]
    Known {
        ip: IpAddr,
    },
    Watch {
        ip: IpAddr,
    },
    Forget,
    Pause {
        minutes: u64,
    },
    Resume,
    Decoy {
        service: Service,
        on: bool,
    },
    /// Turns every decoy on.
    AllDecoys,
    Clear,
    Language {
        language: Lang,
    },
    /// Creates a link and a password to leave somewhere.
    Trap {
        name: String,
    },
    Untrap {
        name: String,
    },
    Received {
        id: u64,
    },
    /// A trap was opened in the panel.
    Seen {
        name: String,
    },
    /// Where Home Assistant is, told by the panel.
    Place {
        address: String,
        gateway: Option<Ipv4Addr>,
        #[serde(default)]
        offset: i64,
    },
    /// Devices known to Home Assistant, told by the panel.
    Hosts {
        hosts: Vec<Host>,
    },
    Scan,
    Nightly {
        on: bool,
    },
    TellNew {
        on: bool,
    },
    /// The user does not want to be offered phone notifications.
    NoPhone {
        on: bool,
    },
    /// The user knows this device or, with a port, accepts what is open there. Or no longer does.
    Accept {
        ip: Ipv4Addr,
        port: Option<u16>,
        on: bool,
    },
    ForgetNetwork,
    /// Without minutes: until the user decides.
    Isolate {
        ip: Ipv4Addr,
        mac: String,
        minutes: Option<u64>,
        /// The automation to try. Otherwise the one that suits the device best.
        way: Option<String>,
    },
    Restore {
        ip: Ipv4Addr,
    },
    /// Isolates by itself the devices behind an alert.
    AutoIsolate {
        on: bool,
    },
    /// How long for an alert of this level. Without minutes: until the user decides.
    /// Zero: never.
    AutoLasts {
        level: Severity,
        minutes: Option<u64>,
    },
    /// Ask the user before isolating this device.
    Protect {
        ip: Ipv4Addr,
        on: bool,
    },
    /// The user has decided not to isolate a device that was waiting.
    Spare {
        ip: Ipv4Addr,
    },
    /// The alerts of this device are dealt with.
    Settle {
        ip: Ipv4Addr,
    },
    /// A notification was read in the panel. Without a key: all of them.
    Read {
        key: Option<String>,
    },
    /// Asks the automations which devices they can isolate.
    Check,
    /// Answers of an automation, with its entity. Without a list: any device.
    Ready {
        id: String,
        kind: Means,
        macs: Option<Vec<String>>,
        #[serde(default)]
        shared: bool,
    },
    Isolated {
        id: String,
        ip: Ipv4Addr,
        on: bool,
    },
    /// The user has seen this automation work.
    Tried {
        way: String,
    },
}

impl Command {
    /// Whoever reaches the broker must not be able to cut a device off, nor to hide one.
    fn panel_only(&self) -> bool {
        matches!(
            self,
            Command::Place { .. }
                | Command::Hosts { .. }
                | Command::Accept { .. }
                | Command::ForgetNetwork
                | Command::Isolate { .. }
                | Command::AutoIsolate { .. }
                | Command::AutoLasts { .. }
                | Command::Protect { .. }
                | Command::Tried { .. }
                | Command::Spare { .. }
                | Command::NoPhone { .. }
                | Command::Read { .. }
        )
    }
}

/// Without a new alert for this long, the next one starts another incident.
const INCIDENT: Duration = Duration::from_secs(30 * 60);

struct Current {
    id: u64,
    start: Instant,
    last: Instant,
    alerts: u32,
    kinds: Vec<Kind>,
}

struct Waiting {
    id: u64,
    since: Instant,
    event: Event,
}

pub struct Hub {
    /// Chosen in the options, whatever Home Assistant uses.
    forced: Option<Lang>,
    ignored: Vec<Network>,
    /// The same addresses, as written in the options.
    configured: Vec<String>,
    muted: Mutex<HashMap<IpAddr, End>>,
    paused: Mutex<Option<End>>,
    /// Last state sent to Home Assistant.
    published: Mutex<String>,
    tracker: Mutex<Tracker>,
    connections: Mutex<HashMap<IpAddr, usize>>,
    pub state: Mutex<State>,
    state_path: PathBuf,
    webhook: bool,
    heartbeat: bool,
    slow_down: bool,
    syslog: Option<UdpSocket>,
    /// Our own connections, which check that the decoys still answer.
    own: Mutex<Vec<SocketAddr>>,
    broken: Mutex<Vec<Service>>,
    incidents: Mutex<HashMap<IpAddr, Current>>,
    open_decoys: bool,
    queue: Mutex<VecDeque<Event>>,
    pub queued: Notify,
    pub mqtt: OnceLock<AsyncClient>,
    /// Connected to the broker right now.
    pub online: AtomicBool,
    waiting: Mutex<VecDeque<Waiting>>,
    last_id: AtomicU64,
    pub scan_asked: Notify,
    /// Who has asked for the scan.
    scan_by: Mutex<By>,
    /// Addresses looked at, and to look at. Zero when no scan is running.
    scan_done: AtomicUsize,
    scan_total: AtomicUsize,
    /// Devices looking at the panel: isolating one of them would be a trap.
    viewers: Mutex<Vec<IpAddr>>,
}

/// A poisoned lock only means another connection panicked: the data is still usable.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A server that does not exist must not prevent the app from starting.
fn syslog(server: &str) -> std::io::Result<UdpSocket> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_nonblocking(true)?;
    if server.contains(':') {
        socket.connect(server)?;
    } else {
        socket.connect((server, 514))?;
    }
    Ok(socket)
}

fn random_hex(bytes: usize) -> std::io::Result<String> {
    let mut random = vec![0; bytes];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    Ok(random.iter().map(|b| format!("{b:02x}")).collect())
}

/// Frees the connection slot when the connection ends, however it ends.
pub struct Slot {
    hub: Arc<Hub>,
    ip: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = lock(&self.hub.connections);
        open.entry(self.ip).and_modify(|n| *n -= 1);
        open.retain(|_, n| *n > 0);
    }
}

impl Hub {
    pub fn new(options: &Options, state_path: PathBuf) -> Result<Self, String> {
        let mut state = State::load(&state_path);
        let new = state.baits.is_empty();
        if new {
            for page in BAITS {
                let bait = format!("Bkp-{}", random_hex(5).map_err(text)?);
                state.baits.insert(page.into(), bait);
            }
        }
        let server = options.syslog_server.as_deref().filter(|s| !s.is_empty());
        let syslog = server.and_then(|server| {
            let socket = syslog(server);
            socket.map_err(|e| eprintln!("syslog disabled: {e}")).ok()
        });
        let hub = Hub {
            forced: options.language,
            ignored: options.networks()?,
            configured: options.ignored_ips.clone(),
            muted: Mutex::default(),
            paused: Mutex::default(),
            published: Mutex::default(),
            tracker: Mutex::new(Tracker::new(Duration::from_secs(options.cooldown_seconds))),
            connections: Mutex::default(),
            state: Mutex::new(state),
            state_path,
            webhook: options.webhook_id.is_some(),
            heartbeat: options.heartbeat_webhook_id.is_some(),
            slow_down: options.slow_down,
            syslog,
            own: Mutex::default(),
            broken: Mutex::default(),
            incidents: Mutex::default(),
            open_decoys: options.open_decoys,
            queue: Mutex::default(),
            queued: Notify::new(),
            mqtt: OnceLock::new(),
            online: AtomicBool::new(false),
            waiting: Mutex::default(),
            last_id: AtomicU64::new(0),
            scan_asked: Notify::new(),
            scan_by: Mutex::default(),
            scan_done: AtomicUsize::new(0),
            scan_total: AtomicUsize::new(0),
            viewers: Mutex::default(),
        };
        // What came before the first start of the panel is not new.
        lock(&hub.state).read.get_or_insert(unix_now());
        // Kept at once: a password read before a restart must still be known after it.
        if new {
            hub.save();
        }
        Ok(hub)
    }

    /// Fake password of a trap page.
    pub fn bait(&self, page: &str) -> Option<String> {
        lock(&self.state).baits.get(page).cloned()
    }

    /// Where this password was found, when it is one of ours.
    pub fn stolen(&self, password: &str) -> Option<String> {
        let state = lock(&self.state);
        let pages = state.baits.iter().find(|(_, bait)| *bait == password);
        let mut traps = state.traps.iter();
        pages.map(|(page, _)| page.clone()).or_else(|| {
            let trap = traps.find(|(_, trap)| trap.password == password);
            trap.map(|(name, _)| name.clone())
        })
    }

    /// Name of the trap this link belongs to.
    pub fn trap(&self, token: &str) -> Option<String> {
        let state = lock(&self.state);
        let trap = state.traps.iter().find(|(_, trap)| trap.token == token);
        trap.map(|(name, _)| name.clone())
    }

    pub fn add_own(&self, address: SocketAddr) {
        lock(&self.own).push(address);
    }

    /// True once for each of our own connections.
    pub fn is_own(&self, address: SocketAddr) -> bool {
        let mut own = lock(&self.own);
        let before = own.len();
        own.retain(|other| *other != address);
        own.len() < before
    }

    /// Result of the regular check. The phone is told once.
    pub fn set_broken(&self, broken: Vec<Service>) {
        let before = std::mem::replace(&mut *lock(&self.broken), broken.clone());
        if broken.is_empty() || broken == before {
            return;
        }
        let names: Vec<_> = broken.iter().map(|s| s.key().to_uppercase()).collect();
        let names = Some(names.join(", "));
        self.send(Event::new(
            Kind::Fault,
            None,
            None,
            None,
            names,
            0,
            self.lang(),
        ));
    }

    /// Seconds to wait before each answer to this device.
    pub fn slowness(&self, ip: IpAddr) -> u32 {
        if !self.slow_down || self.paused().is_some() || self.is_ignored(ip) {
            return 0;
        }
        lock(&self.tracker).slowness(ip)
    }

    pub fn lang(&self) -> Lang {
        let learned = lock(&self.state).language;
        self.forced.or(learned).unwrap_or_default()
    }

    pub fn slot(self: &Arc<Self>, ip: IpAddr) -> Option<Slot> {
        let mut open = lock(&self.connections);
        if open.values().sum::<usize>() >= MAX_CONNECTIONS {
            return None;
        }
        let mine = open.entry(ip).or_default();
        if *mine >= MAX_CONNECTIONS_PER_IP {
            return None;
        }
        *mine += 1;
        Some(Slot {
            hub: self.clone(),
            ip,
        })
    }

    fn is_ignored(&self, ip: IpAddr) -> bool {
        if self.ignored.iter().any(|n| n.contains(ip)) || lock(&self.state).known.contains(&ip) {
            return true;
        }
        let mut muted = lock(&self.muted);
        let now = Instant::now();
        muted.retain(|_, end| end.at > now);
        muted.contains_key(&ip)
    }

    #[cfg(test)]
    pub fn understands(&self, order: &str) -> bool {
        let value: Value = serde_json::from_str(order).unwrap();
        Command::deserialize(&value).is_ok()
    }

    /// Makes every temporary exception end now.
    #[cfg(test)]
    pub fn end_ignored(&self) {
        lock(&self.muted).clear();
    }

    pub fn decoy_on(&self, service: Service) -> bool {
        !lock(&self.state).off.contains(&service)
    }

    fn paused(&self) -> Option<End> {
        lock(&self.paused).filter(|end| end.at > Instant::now())
    }

    /// Ignored devices: the longest time left first, then those ignored for good.
    fn ignored(&self) -> Vec<(IpAddr, Option<End>)> {
        let known = lock(&self.state).known.clone();
        let mut muted = lock(&self.muted);
        let now = Instant::now();
        muted.retain(|_, end| end.at > now);
        let mut muted: Vec<_> = muted.iter().map(|(ip, end)| (*ip, Some(*end))).collect();
        muted.sort_by_key(|(ip, end)| (Reverse(*end), *ip));
        muted.extend(known.into_iter().map(|ip| (ip, None)));
        muted
    }

    /// What Home Assistant reads.
    fn summary(&self) -> Value {
        let date = |end: End| iso8601(end.unix);
        let ignored = self.ignored().into_iter();
        let ignored: Vec<_> = ignored
            .map(|(ip, end)| json!({"ip": ip, "until": end.map(date)}))
            .collect();
        let mut summary = lock(&self.state).summary(unix_now());
        summary["api"] = API.into();
        summary["language"] = json!(self.lang());
        summary["ignored"] = ignored.into();
        summary["broken"] = json!(*lock(&self.broken));
        summary["paused_until"] = self.paused().map(date).into();
        summary
    }

    pub fn observe(
        &self,
        ip: IpAddr,
        service: Service,
        kind: Kind,
        username: Option<String>,
        detail: Option<String>,
    ) {
        if self.paused().is_some() || self.is_ignored(ip) {
            return;
        }
        let mut tracker = lock(&self.tracker);
        let mut alerts = tracker.observe(Instant::now(), ip, service, kind);
        if matches!(kind, Kind::LoginAttempt | Kind::BaitLogin)
            && let Some(name) = &username
            && tracker.spreads(Instant::now(), ip, name)
        {
            alerts.push((Kind::Spread, Some(service), 0));
        }
        let tool = tracker.tool(ip);
        let seen = service;
        drop(tracker);
        // Grouped events send nothing, but the threat is still there.
        lock(&self.state).touched = Some(unix_now());
        for (kind, service, grouped) in alerts {
            // A scan covers several services: a username would be misleading.
            let (user, detail) = match kind {
                Kind::PortScan | Kind::SlowScan => (None, None),
                _ => (username.clone(), detail.clone()),
            };
            let event = Event::new(kind, service, Some(ip), user, detail, grouped, self.lang());
            let returning = lock(&self.state).visit(unix_now(), ip);
            let mut event = event.enrich(tool, returning, self.lang());
            event.incident = Some(self.incident(ip, event.kind));
            let mut state = lock(&self.state);
            state.seal(&mut event);
            state.record(unix_now(), &event);
            drop(state);
            let severity = event.severity;
            self.send(event);
            self.react(ip, seen, severity);
        }
    }

    /// Isolates a device by itself, when the user has asked for it.
    fn react(&self, ip: IpAddr, service: Service, severity: Severity) {
        let (on, minutes) = {
            let defense = &mut lock(&self.state).defense;
            (defense.auto, *defense.lasts.of(severity))
        };
        // The sender of a UDP packet can be forged: anyone could have a device cut off.
        if !on || severity < Severity::Low || minutes == Some(0) || service.is_udp() {
            return;
        }
        let Ok(ip) = network::v4(ip) else {
            return;
        };
        let Ok(name) = self.isolate(ip, None, minutes, None) else {
            lock(&self.state).defense.hold(unix_now(), ip, minutes);
            return self.missed(ip);
        };
        self.save();
        self.tell(
            Kind::Isolation,
            if self.lang() == Lang::Fr {
                format!("{name} ({ip}) : isolement automatique demandé.")
            } else {
                format!("{name} ({ip}): automatic isolation requested.")
            },
        );
    }

    /// The user counts on automatic isolation: they must know when it could not act, either because
    /// no automation suits the device, or because they wanted to decide by themselves.
    fn missed(&self, ip: Ipv4Addr) {
        let mut state = lock(&self.state);
        let Some(mac) = state.network.mac(ip) else {
            return;
        };
        let covered = state.defense.way(mac, None).is_some();
        let chosen = match self.guard(&state, ip) {
            None => false,
            Some(CHOSEN) => true,
            Some(_) => return,
        };
        if state.defense.isolated.contains_key(&ip) {
            return;
        }
        let tell = match (covered, chosen) {
            (true, true) => state.defense.wait(unix_now(), ip),
            (true, false) => false,
            (false, _) => state.defense.miss(unix_now(), ip),
        };
        if !tell {
            return;
        }
        let name = state.network.name(ip).and_then(sanitize);
        let name = name.map_or(ip.to_string(), |name| format!("{name} ({ip})"));
        drop(state);
        self.tell(
            Kind::Isolation,
            match (self.lang(), covered) {
                (Lang::Fr, true) => {
                    format!("{name} attend votre décision : ouvrez Miellat pour l'isoler ou non.")
                }
                (Lang::Fr, false) => {
                    format!("{name} n'a pas été isolé : aucun de vos moyens ne peut le couper.")
                }
                (_, true) => {
                    format!("{name} waits for your decision: open Miellat to isolate it or not.")
                }
                (_, false) => {
                    format!("{name} was not isolated: none of your means can cut it off.")
                }
            },
        );
    }

    /// Asks for a device to be cut off. The MAC address is the one the user has confirmed;
    /// without it, Miellat decides by itself. Gives back the name of the device.
    fn isolate(
        &self,
        ip: Ipv4Addr,
        confirmed: Option<&str>,
        minutes: Option<u64>,
        wanted: Option<&str>,
    ) -> Result<String, String> {
        if !self.online.load(Relaxed) {
            return Err("isolating a device needs MQTT".into());
        }
        let mut state = lock(&self.state);
        if !state.defense.ready() {
            return Err("no automation can isolate".into());
        }
        // What the user wants to decide, only they can ask for.
        let allowed = |guard: &str| guard == CHOSEN && confirmed.is_some();
        if self.guard(&state, ip).is_some_and(|guard| !allowed(guard)) {
            return Err("this device is protected".into());
        }
        // What the user has read and confirmed must still be true.
        let known = state.network.mac(ip).map(String::from);
        let same =
            |mac: &String| confirmed.is_none_or(|text| network::mac(text).as_ref() == Some(mac));
        let mac = known.filter(same);
        let mac = mac.ok_or("the MAC address of this device is unknown or has changed")?;
        if state.defense.isolated.len() >= MAX_ISOLATED {
            return Err("too many isolated devices".into());
        }
        if state.defense.isolated.contains_key(&ip) {
            return Err("this device is already isolated".into());
        }
        let way = state.defense.way(&mac, wanted);
        let way = way.ok_or("no automation can isolate this device")?;
        let name = state.network.name(ip).map(String::from);
        let name = name.unwrap_or_else(|| ip.to_string());
        let auto = confirmed.is_none();
        state
            .defense
            .isolate(unix_now(), ip, mac, name.clone(), minutes, auto, way);
        drop(state);
        println!("asked Home Assistant to isolate {ip}");
        self.order(&Order { ip, isolate: true });
        Ok(sanitize(&name).unwrap_or_default())
    }

    /// Adds an alert to the current incident of a device, or starts one.
    fn incident(&self, ip: IpAddr, kind: Kind) -> Incident {
        let now = Instant::now();
        let mut incidents = lock(&self.incidents);
        incidents.retain(|_, current| now - current.last < INCIDENT);
        let current = incidents.entry(ip).or_insert_with(|| {
            let mut state = lock(&self.state);
            state.incidents += 1;
            Current {
                id: state.incidents,
                start: now,
                last: now,
                alerts: 0,
                kinds: Vec::new(),
            }
        });
        current.last = now;
        current.alerts += 1;
        if !current.kinds.contains(&kind) {
            current.kinds.push(kind);
        }
        let lang = self.lang();
        let kinds: Vec<_> = current.kinds.iter().map(|kind| kind.name(lang)).collect();
        let (alerts, minutes) = (current.alerts, (now - current.start).as_secs().div_ceil(60));
        let kinds = kinds.join(", ");
        Incident {
            id: current.id,
            alerts,
            text: if lang == Lang::Fr {
                format!("{alerts} alertes en {} min : {kinds}", minutes.max(1))
            } else {
                format!("{alerts} alerts in {} min: {kinds}", minutes.max(1))
            },
        }
    }

    /// True when a decoy may pretend to open.
    pub fn lets_in(&self) -> bool {
        self.open_decoys
    }

    /// Keeps what a visitor typed, for the page of the device.
    pub fn keep(&self, ip: IpAddr, service: Service, lines: &[String]) {
        if lines.is_empty() || self.paused().is_some() || self.is_ignored(ip) {
            return;
        }
        let session = Session {
            ip,
            service,
            at: unix_now(),
            lines: lines.iter().map(|line| printable(line)).collect(),
        };
        lock(&self.state).keep(session);
    }

    pub fn devices(&self) -> Value {
        lock(&self.state).devices()
    }

    /// Remembers the software of a device, and reports it when it is made to attack.
    pub fn recognize(&self, ip: IpAddr, service: Service, tool: Tool) {
        lock(&self.tracker).recognize(ip, tool.name);
        if tool.hostile {
            self.observe(ip, service, Kind::Tool, None, Some(tool.name.into()));
        }
    }

    pub fn test(&self) {
        self.send(Event::new(
            Kind::Test,
            None,
            None,
            None,
            None,
            0,
            self.lang(),
        ));
    }

    fn send(&self, event: Event) {
        println!("[{:?}] {}", event.severity, event.message);
        if event.severity < Severity::Low {
            lock(&self.state).notice(event.clone());
        }
        if let Some(client) = self.mqtt.get()
            && let Ok(json) = serde_json::to_vec(&event)
            && client
                .try_publish(TOPIC_EVENT, QoS::AtLeastOnce, false, json)
                .is_err()
        {
            eprintln!("MQTT queue is full, event not sent there");
        }
        if let Some(syslog) = &self.syslog {
            // Facility 4, security. A lost message is not worth waiting for.
            let level = match event.severity {
                Severity::Critical => 2,
                Severity::High => 4,
                Severity::Low => 5,
                Severity::Info | Severity::Test => 6,
            };
            let (date, json) = (&event.timestamp, json!(event));
            let line = format!("<{}>1 {date} miellat miellat - - - {json}", 4 * 8 + level);
            let _ = syslog.send(line.as_bytes());
        }
        self.notify(&event);
        self.publish_state();
        if self.webhook || lock(&self.state).webhooks.is_some() {
            self.requeue(event, false);
            self.queued.notify_one();
        }
    }

    /// Hands an alert to the automation, and keeps it until the answer.
    fn notify(&self, event: &Event) {
        let id = self.last_id.fetch_add(1, Relaxed) + 1;
        self.publish_alert(id, event);
        if !lock(&self.state).linked {
            return;
        }
        let mut waiting = lock(&self.waiting);
        if waiting.len() >= MAX_QUEUE {
            waiting.pop_front();
        }
        waiting.push_back(Waiting {
            id,
            since: Instant::now(),
            event: event.clone(),
        });
    }

    fn publish_alert(&self, id: u64, event: &Event) {
        if self.online.load(Relaxed)
            && let Some(client) = self.mqtt.get()
        {
            let mut alert = json!(event);
            alert["id"] = id.into();
            alert["language"] = json!(self.lang());
            let _ = client.try_publish(TOPIC_NOTIFY, QoS::AtLeastOnce, false, alert.to_string());
        }
    }

    /// Sends again the alerts older than this without an answer: Home Assistant was restarting.
    pub fn resend(&self, older_than: Duration) {
        for alert in lock(&self.waiting).iter().take(MAX_RESENT) {
            if alert.since.elapsed() >= older_than {
                self.publish_alert(alert.id, &alert.event);
            }
        }
    }

    pub fn webhooks(&self) -> Option<[String; 2]> {
        lock(&self.state).webhooks.clone()
    }

    /// Creates secret webhook IDs, once, for homes without MQTT.
    pub fn create_webhooks(&self) -> std::io::Result<()> {
        if self.webhooks().is_some() {
            return Ok(());
        }
        let ids = [
            format!("miellat-{}", random_hex(16)?),
            format!("miellat-life-{}", random_hex(16)?),
        ];
        lock(&self.state).webhooks = Some(ids);
        self.save();
        self.queued.notify_one();
        Ok(())
    }

    pub fn publish_state(&self) {
        if let Some(client) = self.mqtt.get() {
            let summary = self.summary().to_string();
            lock(&self.published).clone_from(&summary);
            let _ = client.try_publish(TOPIC_STATE, QoS::AtLeastOnce, true, summary);
        }
    }

    /// Tells Home Assistant when a pause or an ignored device has come to its end.
    pub fn refresh_state(&self) {
        let summary = self.summary().to_string();
        if self.online.load(Relaxed) && *lock(&self.published) != summary {
            self.publish_state();
        }
    }

    pub fn next_queued(&self) -> Option<Event> {
        lock(&self.queue).pop_front()
    }

    /// Adds an alert to the webhook queue; the oldest is dropped when it is full.
    pub fn requeue(&self, event: Event, front: bool) {
        let mut queue = lock(&self.queue);
        if queue.len() >= MAX_QUEUE {
            if front {
                return;
            }
            queue.pop_front();
        }
        if front {
            queue.push_front(event);
        } else {
            queue.push_back(event);
        }
    }

    pub fn save(&self) {
        if let Err(e) = lock(&self.state).save(&self.state_path) {
            eprintln!("cannot save state: {e}");
        }
    }

    pub fn csv(&self) -> String {
        lock(&self.state).csv()
    }

    /// Messages sent to the user that are not alerts.
    pub fn notices(&self) -> Value {
        json!(lock(&self.state).notices)
    }

    /// What was done, by the user or by the app.
    pub fn acts(&self) -> Value {
        json!(lock(&self.state).acts)
    }

    pub fn alerts(&self) -> Value {
        lock(&self.state).alerts()
    }

    pub fn set_viewers(&self, viewers: Vec<IpAddr>) {
        *lock(&self.viewers) = viewers;
    }

    /// True when Home Assistant knows a device at this address.
    pub fn expects(&self, ip: Ipv4Addr) -> bool {
        lock(&self.state).network.hosts.contains_key(&ip)
    }

    /// Where to scan, when a scan is due.
    pub fn scan_place(&self, due: impl Fn(&network::Network, u64) -> bool) -> Option<Place> {
        let state = lock(&self.state);
        let place = state.network.place;
        place.filter(|_| due(&state.network, unix_now()))
    }

    pub fn scan_start(&self, total: usize) {
        self.scan_done.store(0, Relaxed);
        self.scan_total.store(total, Relaxed);
        println!("scan of {total} addresses");
    }

    pub fn scan_step(&self) {
        self.scan_done.fetch_add(1, Relaxed);
    }

    /// Each night, nobody has asked for it.
    pub fn scan_end(&self, results: Vec<(Ipv4Addr, Vec<u16>)>, asked: bool) {
        self.scan_total.store(0, Relaxed);
        println!("{} devices answered the scan", results.len());
        let by = *lock(&self.scan_by);
        let scan = Act {
            count: Some(results.len() as u64),
            ..Act::new("scan", if asked { by } else { By::Miellat })
        };
        let mut state = lock(&self.state);
        state.act(unix_now(), scan);
        let new = state.network.record(unix_now(), results);
        let name = |ip: &Ipv4Addr| match state.network.name(*ip) {
            Some(name) => format!("{} ({ip})", sanitize(name).unwrap_or_default()),
            None => ip.to_string(),
        };
        let names: Vec<_> = new.iter().take(5).map(name).collect();
        let tell = state.network.tell && !new.is_empty();
        drop(state);
        self.save();
        if tell {
            let more = if new.len() > names.len() { "…" } else { "" };
            self.tell(Kind::NewDevice, names.join(", ") + more);
        } else {
            self.publish_state();
        }
    }

    pub fn network(&self) -> Value {
        let state = lock(&self.state);
        let mut devices = state.network.devices();
        for device in devices.as_array_mut().into_iter().flatten() {
            let ip = Ipv4Addr::deserialize(&device["ip"]).ok();
            device["guard"] = ip.and_then(|ip| self.guard(&state, ip)).into();
        }
        devices
    }

    /// An ignored device has nothing left to decide about.
    fn decided(&self, ip: IpAddr) {
        if let Ok(ip) = network::v4(ip) {
            lock(&self.state).defense.decide(ip);
        }
    }

    /// Why a device must not be isolated.
    fn guard(&self, state: &State, ip: Ipv4Addr) -> Option<&'static str> {
        let network = &state.network;
        let mac = network.mac(ip);
        // The same device may have several addresses.
        let same = |other: Ipv4Addr| other == ip || mac.is_some() && network.mac(other) == mac;
        let viewers = lock(&self.viewers);
        let mut viewers = viewers.iter().filter_map(|ip| network::v4(*ip).ok());
        if network.place.is_some_and(|place| same(place.address)) {
            Some("home")
        } else if network
            .place
            .and_then(|place| place.gateway)
            .is_some_and(same)
        {
            Some("router")
        } else if network
            .hosts
            .iter()
            .any(|(other, host)| host.phone && same(*other))
        {
            Some("phone")
        } else if viewers.any(same) {
            Some("viewer")
        } else if mac.is_some_and(|mac| state.defense.protected.contains(mac)) {
            Some(CHOSEN)
        } else {
            None
        }
    }

    /// Says something that is not an alert about an intruder.
    fn tell(&self, kind: Kind, text: String) {
        let text = Some(text);
        self.send(Event::new(kind, None, None, None, text, 0, self.lang()));
    }

    /// Hands a request to the automation in charge, which alone can cut a device off.
    fn order(&self, order: &Order) {
        let mut state = lock(&self.state);
        let Some(isolation) = state.defense.charge(order.ip) else {
            return;
        };
        self.publish_order(json!({
            "action": if order.isolate { "isolate" } else { "restore" },
            "way": isolation.way,
            "ip": order.ip,
            "mac": isolation.mac,
            "name": sanitize(&isolation.name),
            "minutes": isolation.minutes,
        }));
    }

    fn publish_order(&self, order: Value) {
        if let Some(client) = self.mqtt.get() {
            let _ = client.try_publish(TOPIC_ISOLATE, QoS::AtLeastOnce, false, order.to_string());
        }
    }

    pub fn ask_ready(&self) {
        self.publish_order(json!({"action": "check"}));
    }

    /// Repeats the requests without an answer, and ends the isolations that are over.
    pub fn defend(&self) {
        if !self.online.load(Relaxed) || lock(&self.state).defense.isolated.is_empty() {
            return;
        }
        let (orders, failed) = lock(&self.state).defense.tick(unix_now());
        orders.iter().for_each(|order| self.order(order));
        for act in failed {
            lock(&self.state).act(unix_now(), act.clone());
            // What the user has asked for from the panel, they see there.
            let stuck = act.what == "stuck";
            let Some(ip) = act.ip.filter(|_| stuck || act.by == By::Miellat) else {
                continue;
            };
            self.tell(
                Kind::Setting,
                match (self.lang(), stuck) {
                    (Lang::Fr, true) => {
                        format!("{ip} n'a pas pu être rétabli : Home Assistant ne confirme pas.")
                    }
                    (Lang::Fr, false) => {
                        format!("{ip} n'est peut-être pas isolé : Home Assistant ne confirme pas.")
                    }
                    (_, true) => {
                        format!("{ip} could not be restored: Home Assistant does not confirm it.")
                    }
                    (_, false) => {
                        format!("{ip} may not be isolated: Home Assistant does not confirm it.")
                    }
                },
            );
        }
        self.save();
    }

    /// Everything the panel shows.
    pub fn panel(&self) -> Value {
        let ignored = self.ignored().into_iter();
        let ignored: Vec<_> = ignored
            .map(|(ip, end)| {
                let total = end.map(|end| end.total);
                json!({"ip": ip, "minutes": end.map(End::minutes), "total": total})
            })
            .collect();
        let summary = self.summary();
        let language = self.lang();
        let waiting: Vec<_> = lock(&self.waiting)
            .iter()
            .filter(|alert| alert.since.elapsed() >= LATE)
            .map(|alert| alert.event.key())
            .collect();
        let mut state = lock(&self.state);
        state.defense.prune(unix_now());
        let mut network = state.network.summary();
        let total = self.scan_total.load(Relaxed);
        let done = self.scan_done.load(Relaxed);
        network["scanning"] = (total > 0).then(|| json!([done, total])).into();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "language": language,
            "network": network,
            "defense": state.defense.panel(),
            "forced": self.forced.is_some(),
            "summary": summary,
            "paused": self.paused().map(End::minutes),
            "details": state.details(unix_now()),
            "ignored": ignored,
            "configured": self.configured,
            "webhook": self.webhook,
            "heartbeat": self.heartbeat,
            "mqtt": self.online.load(Relaxed),
            "linked": state.linked,
            "no_phone": state.no_phone,
            "late": !waiting.is_empty(),
            "inbox": {
                "read": state.read,
                "read_too": state.read_too,
                "waiting": waiting,
                // Tells the panel that there is something new to fetch.
                "newest": state.notices.front().map(|event| (event.key(), state.notices.len())),
                "acted": state.acted,
            },
            "webhooks": state.webhooks,
            "traps": state.traps,
            "intact": state.intact(),
        })
    }

    /// Commands sent by the panel, or by Home Assistant over MQTT, which gets an answer.
    pub fn command(&self, payload: &[u8], remote: bool) {
        let value: Value = serde_json::from_slice(payload).unwrap_or_default();
        let result = Command::deserialize(&value)
            .map_err(text)
            .and_then(|command| {
                if remote && command.panel_only() {
                    return Err("only from the panel".into());
                }
                self.run(command, remote)
            });
        if let Err(e) = &result {
            eprintln!("command refused: {e}");
        }
        if remote
            && !["received", "ready", "isolated"]
                .map(Value::from)
                .contains(&value["action"])
            && let Some(client) = self.mqtt.get()
        {
            let answer = json!({
                "action": value["action"],
                "request": value["request"],
                "ok": result.is_ok(),
                "error": result.err(),
            });
            let _ = client.try_publish(TOPIC_RESULT, QoS::AtLeastOnce, false, answer.to_string());
        }
    }

    fn run(&self, command: Command, remote: bool) -> Result<(), String> {
        // Whoever reaches the broker could hide with these: the phone is told.
        let announce = |fr: String, en: String| {
            if remote {
                let text = if self.lang() == Lang::Fr { fr } else { en };
                self.tell(Kind::Setting, text);
            }
        };
        let by = if remote { By::Home } else { By::Panel };
        let about = |what: &str, ip: IpAddr| Act {
            ip: Some(ip),
            ..Act::new(what, by)
        };
        let switched = |what: &str, on: bool| Act {
            on: Some(on),
            ..Act::new(what, by)
        };
        let named = |what: &str, name: &str| Act {
            name: Some(name.into()),
            ..Act::new(what, by)
        };
        // For the history: only what has really changed something.
        let mut done = None;
        match command {
            Command::Test => {
                self.test();
                return Ok(());
            }
            Command::Received { id } => {
                lock(&self.waiting).retain(|alert| alert.id != id);
                let known = std::mem::replace(&mut lock(&self.state).linked, true);
                if !known {
                    println!("the Home Assistant automation answers");
                    self.save();
                }
                return Ok(());
            }
            Command::Ignore { ip, minutes } => {
                let always = lock(&self.state).known.contains(&ip);
                let mut muted = lock(&self.muted);
                if !always {
                    if muted.len() >= MAX_MUTED && !muted.contains_key(&ip) {
                        return Err("too many ignored devices".into());
                    }
                    let minutes = minutes.clamp(1, 7 * 24 * 60);
                    muted.insert(ip, End::after(minutes));
                    drop(muted);
                    self.decided(ip);
                    println!("{ip} ignored for {minutes} min");
                    done = Some(Act {
                        count: Some(minutes),
                        ..about("ignored", ip)
                    });
                }
            }
            Command::Known { ip } => {
                let mut state = lock(&self.state);
                done = (!state.known.contains(&ip)).then(|| about("ignored", ip));
                if !state.add_known(ip) {
                    return Err("too many ignored devices".into());
                }
                drop(state);
                lock(&self.muted).remove(&ip);
                self.decided(ip);
                println!("{ip} always ignored");
            }
            Command::Watch { ip } => {
                let muted = lock(&self.muted).remove(&ip).is_some();
                let mut state = lock(&self.state);
                done = (muted || state.known.contains(&ip)).then(|| about("watched", ip));
                state.known.retain(|known| *known != ip);
                println!("{ip} no longer ignored");
            }
            Command::Forget => {
                let known = std::mem::take(&mut lock(&self.state).known);
                let muted = std::mem::take(&mut *lock(&self.muted));
                let any = !known.is_empty() || !muted.is_empty();
                done = any.then(|| Act::new("unignored", by));
                println!("no more ignored devices");
            }
            Command::Pause { minutes } => {
                let minutes = minutes.clamp(1, MAX_PAUSE);
                *lock(&self.paused) = Some(End::after(minutes));
                println!("alerts paused for {minutes} min");
                done = Some(Act {
                    count: Some(minutes),
                    ..Act::new("paused", by)
                });
                announce(
                    format!("Alertes en pause pendant {minutes} min (commande MQTT)."),
                    format!("Alerts paused for {minutes} min (MQTT command)."),
                );
            }
            Command::Resume => {
                let paused = lock(&self.paused).take();
                println!("alerts resumed");
                done = paused.map(|_| Act::new("resumed", by));
            }
            Command::Decoy { service, on } => {
                let name = service.key().to_uppercase();
                let was_on = self.decoy_on(service);
                let mut state = lock(&self.state);
                state.off.retain(|other| *other != service);
                if !on {
                    state.off.push(service);
                }
                drop(state);
                println!("decoy {name} turned {}", if on { "on" } else { "off" });
                done = (was_on != on).then(|| Act {
                    on: Some(on),
                    ..named("decoy", service.key())
                });
                if was_on && !on {
                    announce(
                        format!("Leurre {name} coupé (commande MQTT)."),
                        format!("Decoy {name} turned off (MQTT command)."),
                    );
                }
            }
            Command::AllDecoys => {
                let off = std::mem::take(&mut lock(&self.state).off);
                done = (!off.is_empty()).then(|| Act::new("decoys", by));
                println!("all decoys turned on");
            }
            Command::Trap { name } => {
                let name = sanitize(&name).ok_or("a trap needs a name")?;
                let mut state = lock(&self.state);
                if state.traps.contains_key(&name) {
                    return Err("this trap already exists".into());
                }
                if state.traps.len() >= MAX_TRAPS {
                    return Err("too many traps".into());
                }
                let token = random_hex(6).map_err(text)?;
                let password = format!("Bkp-{}", random_hex(5).map_err(text)?);
                println!("trap created: {name}");
                done = Some(Act {
                    on: Some(true),
                    ..named("trap", &name)
                });
                let trap = Trap {
                    token,
                    password,
                    created: unix_now(),
                    used: None,
                    seen: None,
                };
                state.traps.insert(name, trap);
            }
            Command::Untrap { name } => {
                if lock(&self.state).traps.remove(&name).is_none() {
                    return Err("unknown trap".into());
                }
                println!("trap removed: {name}");
                done = Some(Act {
                    on: Some(false),
                    ..named("trap", &name)
                });
                announce(
                    format!("Piège « {name} » supprimé (commande MQTT)."),
                    format!("Trap \"{name}\" removed (MQTT command)."),
                );
            }
            Command::Seen { name } => {
                let mut state = lock(&self.state);
                let trap = state.traps.get_mut(&name).ok_or("unknown trap")?;
                trap.seen = Some(unix_now());
            }
            Command::Place {
                address,
                gateway,
                offset,
            } => {
                let place = Place::new(&address, gateway, offset)?;
                lock(&self.state).network.place = Some(place);
            }
            Command::Hosts { hosts } => {
                if !lock(&self.state).network.learn(hosts) {
                    return Ok(());
                }
            }
            Command::Scan => {
                if lock(&self.state).network.place.is_none() {
                    return Err("the network is not known yet: open the panel".into());
                }
                *lock(&self.scan_by) = by;
                self.scan_asked.notify_one();
                return Ok(());
            }
            Command::Nightly { on } => {
                let was = std::mem::replace(&mut lock(&self.state).network.nightly, on);
                done = (was != on).then(|| switched("nightly", on));
            }
            Command::TellNew { on } => {
                let was = std::mem::replace(&mut lock(&self.state).network.tell, on);
                done = (was != on).then(|| switched("tell_new", on));
            }
            Command::NoPhone { on } => {
                let was = std::mem::replace(&mut lock(&self.state).no_phone, on);
                done = (was != on).then(|| switched("no_phone", on));
            }
            Command::Accept { ip, port, on } => {
                if !lock(&self.state).network.accept(ip, port, on) {
                    return Err("unknown device".into());
                }
                done = Some(Act {
                    count: port.map(u64::from),
                    on: Some(on),
                    ..about("accepted", ip.into())
                });
            }
            Command::ForgetNetwork => {
                lock(&self.state).network.forget();
                println!("devices of the network forgotten");
                done = Some(Act::new("forgotten", by));
            }
            Command::Isolate {
                ip,
                mac,
                minutes,
                way,
            } => {
                let minutes = minutes.map(|minutes| minutes.clamp(1, 7 * 24 * 60));
                self.isolate(ip, Some(&mac), minutes, way.as_deref())?;
            }
            Command::AutoIsolate { on } => {
                let was = std::mem::replace(&mut lock(&self.state).defense.auto, on);
                done = (was != on).then(|| switched("auto", on));
            }
            Command::AutoLasts { level, minutes } => {
                if level < Severity::Low {
                    return Err("unknown level".into());
                }
                let minutes = minutes.map(|minutes| minutes.min(7 * 24 * 60));
                let mut state = lock(&self.state);
                let was = std::mem::replace(state.defense.lasts.of(level), minutes);
                done = (was != minutes).then(|| Act {
                    name: json!(level).as_str().map(String::from),
                    count: minutes,
                    ..Act::new("lasts", by)
                });
            }
            Command::Restore { ip } => {
                let back = lock(&self.state).defense.restore(ip, by);
                if back.is_empty() {
                    return Err("this device is not isolated".into());
                }
                for ip in back {
                    println!("asked Home Assistant to restore {ip}");
                    self.order(&Order { ip, isolate: false });
                }
                announce(
                    format!("Appareil {ip} rétabli (commande MQTT)."),
                    format!("Device {ip} restored (MQTT command)."),
                );
            }
            Command::Protect { ip, on } => {
                let mut state = lock(&self.state);
                let mac = state.network.mac(ip).map(String::from);
                let mac = mac.ok_or("the MAC address of this device is not known")?;
                let changed = if on {
                    state.defense.protected.insert(mac)
                } else {
                    state.defense.protected.remove(&mac)
                };
                done = changed.then(|| Act {
                    on: Some(on),
                    ..about("protected", ip.into())
                });
                state.network.touch();
            }
            Command::Spare { ip } => {
                let decided = lock(&self.state).defense.decide(ip);
                done = decided.then(|| about("spared", ip.into()));
            }
            Command::Settle { ip } => lock(&self.state).defense.settle(unix_now(), ip),
            Command::Read { key } => {
                if key.as_ref().is_some_and(|key| key.len() > 100) {
                    return Err("unknown notification".into());
                }
                lock(&self.state).read(unix_now(), key);
            }
            Command::Check => {
                if !remote {
                    lock(&self.state).defense.ask(unix_now());
                }
                self.ask_ready();
                return Ok(());
            }
            Command::Ready {
                id,
                kind,
                macs,
                shared,
            } => {
                let mut state = lock(&self.state);
                if !state.defense.answer(unix_now(), id, kind, macs, shared)? {
                    return Ok(());
                }
            }
            Command::Isolated { id, ip, on } => {
                done = lock(&self.state).defense.confirm(ip, &id, on);
            }
            Command::Tried { way } => {
                if !lock(&self.state).defense.tried(unix_now(), &way) {
                    return Err("unknown automation".into());
                }
            }
            Command::Language { language } => {
                lock(&self.state).language = Some(language);
                crate::mqtt::describe(self);
            }
            Command::Clear => {
                lock(&self.state).reset();
                println!("alerts and counters cleared");
                done = Some(Act::new("cleared", by));
                announce(
                    "Alertes et compteurs effacés (commande MQTT).".into(),
                    "Alerts and counters cleared (MQTT command).".into(),
                );
            }
        }
        if let Some(act) = done {
            lock(&self.state).act(unix_now(), act);
        }
        self.save();
        self.publish_state();
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/hub.rs"]
mod tests;
