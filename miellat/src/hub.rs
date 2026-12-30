//! Central point: every observation goes in, alerts go out.

use crate::clues::Tool;
use crate::config::{Network, Options};
use crate::event::{
    Event, Incident, Kind, Lang, Service, Severity, iso8601, printable, sanitize, text, unix_now,
};
use crate::state::{Session, State, Trap};
use crate::tracker::Tracker;
use rumqttc::{AsyncClient, QoS};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const MAX_CONNECTIONS: usize = 64;
const MAX_CONNECTIONS_PER_IP: usize = 8;
const MAX_QUEUE: usize = 200;
const MAX_MUTED: usize = 256;
const MAX_TRAPS: usize = 50;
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
        };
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
            self.send(event);
        }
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

    pub fn alerts(&self) -> Value {
        lock(&self.state).alerts()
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
        let late = lock(&self.waiting)
            .front()
            .is_some_and(|alert| alert.since.elapsed() >= LATE);
        let mut state = lock(&self.state);
        json!({
            "language": language,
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
            "late": late,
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
            .and_then(|command| self.run(command, remote));
        if let Err(e) = &result {
            eprintln!("command refused: {e}");
        }
        if remote
            && value["action"] != "received"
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
                let kind = Kind::Setting;
                self.send(Event::new(
                    kind,
                    None,
                    None,
                    None,
                    Some(text),
                    0,
                    self.lang(),
                ));
            }
        };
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
                    println!("{ip} ignored for {minutes} min");
                }
            }
            Command::Known { ip } => {
                if !lock(&self.state).add_known(ip) {
                    return Err("too many ignored devices".into());
                }
                lock(&self.muted).remove(&ip);
                println!("{ip} always ignored");
            }
            Command::Watch { ip } => {
                lock(&self.muted).remove(&ip);
                lock(&self.state).known.retain(|known| *known != ip);
                println!("{ip} no longer ignored");
            }
            Command::Forget => {
                lock(&self.state).known.clear();
                lock(&self.muted).clear();
                println!("no more ignored devices");
            }
            Command::Pause { minutes } => {
                let minutes = minutes.clamp(1, MAX_PAUSE);
                *lock(&self.paused) = Some(End::after(minutes));
                println!("alerts paused for {minutes} min");
                announce(
                    format!("Alertes en pause pendant {minutes} min (commande MQTT)."),
                    format!("Alerts paused for {minutes} min (MQTT command)."),
                );
            }
            Command::Resume => {
                *lock(&self.paused) = None;
                println!("alerts resumed");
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
                if was_on && !on {
                    announce(
                        format!("Leurre {name} coupé (commande MQTT)."),
                        format!("Decoy {name} turned off (MQTT command)."),
                    );
                }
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
                let trap = Trap {
                    token,
                    password,
                    created: unix_now(),
                    used: None,
                };
                state.traps.insert(name, trap);
            }
            Command::Untrap { name } => {
                if lock(&self.state).traps.remove(&name).is_none() {
                    return Err("unknown trap".into());
                }
                println!("trap removed: {name}");
                announce(
                    format!("Piège « {name} » supprimé (commande MQTT)."),
                    format!("Trap \"{name}\" removed (MQTT command)."),
                );
            }
            Command::Language { language } => {
                lock(&self.state).language = Some(language);
                crate::mqtt::describe(self);
            }
            Command::Clear => {
                lock(&self.state).reset();
                println!("alerts and counters cleared");
                announce(
                    "Alertes et compteurs effacés (commande MQTT).".into(),
                    "Alerts and counters cleared (MQTT command).".into(),
                );
            }
        }
        self.save();
        self.publish_state();
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/hub.rs"]
mod tests;
