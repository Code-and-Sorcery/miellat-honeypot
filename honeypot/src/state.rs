//! Counters and ignored devices, kept across restarts.

use crate::event::{Event, Lang, Service};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::path::Path;

const HOURS: usize = 24 * 7;
const MAX_KNOWN: usize = 256;
const MAX_RECENT: usize = 200;
/// Sent at each refresh of the panel; the others only when asked for.
const FIRST: usize = 20;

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
    /// Alert and heartbeat webhook IDs created by the app, for homes without MQTT.
    pub webhooks: Option<[String; 2]>,
    /// Latest alerts for the panel, newest first.
    recent: VecDeque<Event>,
    /// Alerts per hour over 7 days, indexed by hour modulo 168.
    hourly: Vec<u32>,
    hour: u64,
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

    pub fn record(&mut self, unix: u64, event: &Event) {
        self.advance(unix);
        self.hourly[(self.hour % HOURS as u64) as usize] += 1;
        self.total += 1;
        if let Some(service) = event.service {
            *self.services.entry(service.key().into()).or_default() += 1;
        }
        self.last = Some(event.clone());
        self.recent.push_front(event.clone());
        self.recent.truncate(MAX_RECENT);
    }

    pub fn last_hours(&mut self, unix: u64, hours: u64) -> u32 {
        self.advance(unix);
        (0..hours.min(HOURS as u64).min(self.hour + 1))
            .map(|i| self.hourly[((self.hour - i) % HOURS as u64) as usize])
            .sum()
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
        *self = State {
            known: std::mem::take(&mut self.known),
            off: std::mem::take(&mut self.off),
            language: self.language,
            linked: self.linked,
            webhooks: self.webhooks.take(),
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
        serde_json::json!({"hourly": hourly, "hour": self.hour, "recent": first, "kept": kept})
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
            "services": services,
            "decoys": decoys,
            "known": self.known,
            "last": self.last,
        })
    }
}

#[cfg(test)]
#[path = "tests/state.rs"]
mod tests;
