//! Central point: every observation goes in, alerts go out.

use crate::config::{Network, Options};
use crate::event::{Event, Kind, Lang, Service, unix_now};
use crate::state::State;
use crate::tracker::Tracker;
use rumqttc::{AsyncClient, QoS};
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const MAX_CONNECTIONS: usize = 64;
const MAX_CONNECTIONS_PER_IP: usize = 8;
const MAX_QUEUE: usize = 200;
const MAX_MUTED: usize = 256;
/// Fewer than what the MQTT client and the automation can take at once.
const MAX_RESENT: usize = 32;

pub const TOPIC_STATE: &str = "honeypot/state";
pub const TOPIC_EVENT: &str = "honeypot/event";
/// Read by the automation, which answers with a "received" command.
pub const TOPIC_NOTIFY: &str = "honeypot/notify";
/// Without an answer after this time, the automation is probably missing.
const LATE: Duration = Duration::from_secs(120);

struct Waiting {
    id: u64,
    since: Instant,
    event: Event,
}

pub struct Hub {
    lang: Lang,
    ignored: Vec<Network>,
    /// The same addresses, as written in the options.
    configured: Vec<String>,
    muted: Mutex<HashMap<IpAddr, Instant>>,
    tracker: Mutex<Tracker>,
    connections: Mutex<HashMap<IpAddr, usize>>,
    pub state: Mutex<State>,
    state_path: PathBuf,
    webhook: bool,
    heartbeat: bool,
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
        Ok(Hub {
            lang: options.language,
            ignored: options.networks()?,
            configured: options.ignored_ips.clone(),
            muted: Mutex::default(),
            tracker: Mutex::new(Tracker::new(Duration::from_secs(options.cooldown_seconds))),
            connections: Mutex::default(),
            state: Mutex::new(State::load(&state_path)),
            state_path,
            webhook: options.webhook_id.is_some(),
            heartbeat: options.heartbeat_webhook_id.is_some(),
            queue: Mutex::default(),
            queued: Notify::new(),
            mqtt: OnceLock::new(),
            online: AtomicBool::new(false),
            waiting: Mutex::default(),
            last_id: AtomicU64::new(0),
        })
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
        muted.retain(|_, until| *until > now);
        muted.contains_key(&ip)
    }

    pub fn observe(
        &self,
        ip: IpAddr,
        service: Service,
        kind: Kind,
        username: Option<String>,
        detail: Option<String>,
    ) {
        if self.is_ignored(ip) {
            return;
        }
        let alerts = lock(&self.tracker).observe(Instant::now(), ip, service, kind);
        for (kind, service, grouped) in alerts {
            // A scan covers several services: a username would be misleading.
            let (user, detail) = match kind {
                Kind::PortScan => (None, None),
                _ => (username.clone(), detail.clone()),
            };
            let event = Event::new(kind, service, Some(ip), user, detail, grouped, self.lang);
            lock(&self.state).record(unix_now(), &event);
            self.send(event);
        }
    }

    pub fn test(&self) {
        self.send(Event::new(Kind::Test, None, None, None, None, 0, self.lang));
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
            let mut alert = serde_json::json!(event);
            alert["id"] = id.into();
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
        let mut random = [0; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let ids = [
            format!("honeypot-{}", hex(&random[..16])),
            format!("honeypot-life-{}", hex(&random[16..])),
        ];
        lock(&self.state).webhooks = Some(ids);
        self.save();
        self.queued.notify_one();
        Ok(())
    }

    pub fn publish_state(&self) {
        if let Some(client) = self.mqtt.get() {
            let summary = lock(&self.state).summary(unix_now()).to_string();
            let _ = client.try_publish(TOPIC_STATE, QoS::AtLeastOnce, true, summary);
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

    /// Everything the panel shows.
    pub fn panel(&self) -> serde_json::Value {
        let mut ignored: Vec<_> = lock(&self.state)
            .known
            .iter()
            .map(|ip| serde_json::json!({"ip": ip, "minutes": null}))
            .collect();
        {
            let mut muted = lock(&self.muted);
            let now = Instant::now();
            muted.retain(|_, until| *until > now);
            let mut soonest: Vec<_> = muted.iter().map(|(ip, until)| (*until, *ip)).collect();
            soonest.sort();
            ignored.extend(soonest.iter().map(|(until, ip)| {
                let minutes = (*until - now).as_secs().div_ceil(60);
                serde_json::json!({"ip": ip, "minutes": minutes})
            }));
        }
        let late = lock(&self.waiting)
            .front()
            .is_some_and(|alert| alert.since.elapsed() >= LATE);
        let mut state = lock(&self.state);
        let now = unix_now();
        serde_json::json!({
            "language": if self.lang == Lang::Fr { "fr" } else { "en" },
            "summary": state.summary(now),
            "details": state.details(now),
            "ignored": ignored,
            "configured": self.configured,
            "webhook": self.webhook,
            "heartbeat": self.heartbeat,
            "mqtt": self.online.load(Relaxed),
            "linked": state.linked,
            "late": late,
            "webhooks": state.webhooks,
        })
    }

    /// Only offered by the panel: over MQTT, an intruder could use it to hide.
    pub fn reset(&self) {
        lock(&self.state).reset();
        println!("alerts and counters cleared");
        self.save();
        self.publish_state();
    }

    /// Commands sent by the panel, or by Home Assistant over MQTT.
    pub fn command(&self, payload: &[u8]) {
        #[derive(serde::Deserialize)]
        #[serde(tag = "action", rename_all = "snake_case")]
        enum Command {
            Test,
            Ignore { ip: IpAddr, minutes: u64 },
            Known { ip: IpAddr },
            Watch { ip: IpAddr },
            Forget,
            Received { id: u64 },
        }
        match serde_json::from_slice(payload) {
            Ok(Command::Test) => self.test(),
            Ok(Command::Ignore { ip, minutes }) => {
                if lock(&self.state).known.contains(&ip) {
                    return; // Already ignored for good.
                }
                let minutes = minutes.clamp(1, 7 * 24 * 60);
                let mut muted = lock(&self.muted);
                if muted.len() < MAX_MUTED {
                    muted.insert(ip, Instant::now() + Duration::from_secs(minutes * 60));
                    println!("{ip} ignored for {minutes} min");
                }
            }
            Ok(Command::Known { ip }) => {
                lock(&self.muted).remove(&ip);
                if lock(&self.state).add_known(ip) {
                    println!("{ip} always ignored");
                    self.save();
                    self.publish_state();
                }
            }
            Ok(Command::Watch { ip }) => {
                lock(&self.muted).remove(&ip);
                lock(&self.state).known.retain(|known| *known != ip);
                println!("{ip} no longer ignored");
                self.save();
                self.publish_state();
            }
            Ok(Command::Forget) => {
                lock(&self.state).known.clear();
                lock(&self.muted).clear();
                println!("no more ignored devices");
                self.save();
                self.publish_state();
            }
            Ok(Command::Received { id }) => {
                lock(&self.waiting).retain(|alert| alert.id != id);
                let known = std::mem::replace(&mut lock(&self.state).linked, true);
                if !known {
                    println!("the Home Assistant automation answers");
                    self.save();
                }
            }
            Err(e) => eprintln!("invalid command: {e}"),
        }
    }
}

#[cfg(test)]
#[path = "tests/hub.rs"]
mod tests;
