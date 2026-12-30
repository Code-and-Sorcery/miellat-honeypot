//! Central point: every observation goes in, alerts go out.

use crate::config::{Network, Options};
use crate::event::{Event, Kind, Lang, Service, unix_now};
use crate::state::State;
use crate::tracker::Tracker;
use rumqttc::{AsyncClient, QoS};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const MAX_CONNECTIONS: usize = 64;
const MAX_CONNECTIONS_PER_IP: usize = 8;
const MAX_QUEUE: usize = 200;
const MAX_MUTED: usize = 256;

pub const TOPIC_STATE: &str = "honeypot/state";
pub const TOPIC_EVENT: &str = "honeypot/event";

pub struct Hub {
    lang: Lang,
    ignored: Vec<Network>,
    muted: Mutex<HashMap<IpAddr, Instant>>,
    tracker: Mutex<Tracker>,
    connections: Mutex<HashMap<IpAddr, usize>>,
    pub state: Mutex<State>,
    state_path: PathBuf,
    webhook: bool,
    queue: Mutex<VecDeque<Event>>,
    pub queued: Notify,
    pub mqtt: OnceLock<AsyncClient>,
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
            muted: Mutex::default(),
            tracker: Mutex::new(Tracker::new(Duration::from_secs(options.cooldown_seconds))),
            connections: Mutex::default(),
            state: Mutex::new(State::load(&state_path)),
            state_path,
            webhook: options.webhook_id.is_some(),
            queue: Mutex::default(),
            queued: Notify::new(),
            mqtt: OnceLock::new(),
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
        self.publish_state();
        if self.webhook {
            self.requeue(event, false);
            self.queued.notify_one();
        }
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

    /// Commands sent by Home Assistant over MQTT.
    pub fn command(&self, payload: &[u8]) {
        #[derive(serde::Deserialize)]
        #[serde(tag = "action", rename_all = "snake_case")]
        enum Command {
            Test,
            Ignore { ip: IpAddr, minutes: u64 },
            Known { ip: IpAddr },
            Forget,
        }
        match serde_json::from_slice(payload) {
            Ok(Command::Test) => self.test(),
            Ok(Command::Ignore { ip, minutes }) => {
                let minutes = minutes.clamp(1, 7 * 24 * 60);
                let mut muted = lock(&self.muted);
                if muted.len() < MAX_MUTED {
                    muted.insert(ip, Instant::now() + Duration::from_secs(minutes * 60));
                    println!("{ip} ignored for {minutes} min");
                }
            }
            Ok(Command::Known { ip }) => {
                if lock(&self.state).add_known(ip) {
                    println!("{ip} marked as known");
                    self.save();
                    self.publish_state();
                }
            }
            Ok(Command::Forget) => {
                lock(&self.state).known.clear();
                lock(&self.muted).clear();
                println!("ignored and known addresses cleared");
                self.save();
                self.publish_state();
            }
            Err(e) => eprintln!("invalid MQTT command: {e}"),
        }
    }
}

#[cfg(test)]
#[path = "tests/hub.rs"]
mod tests;
