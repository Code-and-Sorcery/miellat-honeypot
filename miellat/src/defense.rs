//! Isolated devices, and the attacks the user has dealt with. Miellat only asks:
//! Home Assistant automations cut a device off, each in its own way.

use crate::event::Severity;
use crate::network;
use crate::state::{Act, By};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// Requests without an answer, one every 30 seconds, before giving up.
const TRIES: u32 = 4;
/// More when giving a device its connection back: Home Assistant may be restarting.
const RESTORE_TRIES: u32 = 20;
const MAX_SETTLED: usize = 256;
pub const MAX_ISOLATED: usize = 32;
const MAX_WAYS: usize = 64;
/// In seconds: an automation that has not answered by then is gone.
const ANSWER: u64 = 5;
/// In seconds, before telling again that a device cannot be isolated.
const REMIND: u64 = 24 * 3600;

/// What an automation acts on. The first one that suits a device is used: the closest to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Means {
    Plug,
    Tplink,
    Unifi,
    Netgear,
    Script,
    Wifi,
}

/// An automation that can isolate devices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Way {
    pub kind: Means,
    /// The only devices it can isolate. None: any of them.
    macs: Option<BTreeSet<String>>,
    /// Cuts off several devices at once, like a whole Wi-Fi.
    shared: bool,
    /// Last answer.
    #[serde(skip)]
    seen: u64,
    /// Last time the user has seen it work.
    #[serde(default)]
    tested: Option<u64>,
}

impl Way {
    fn covers(&self, mac: &str) -> bool {
        self.macs.as_ref().is_none_or(|macs| macs.contains(mac))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// Asked to Home Assistant, no answer yet.
    Asked,
    Isolated,
    /// No answer: the device may or may not be cut off.
    Failed,
    Restoring,
    /// Home Assistant did not confirm that the device is back.
    Stuck,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Isolation {
    pub mac: String,
    pub name: String,
    pub since: u64,
    /// None: until the user decides.
    pub until: Option<u64>,
    pub minutes: Option<u64>,
    pub phase: Phase,
    /// The automation in charge of it.
    #[serde(default)]
    pub way: String,
    /// Decided by Miellat after an alert, not by the user.
    #[serde(default)]
    pub auto: bool,
    /// Who gives the connection back.
    #[serde(default)]
    back: By,
    tries: u32,
}

impl Isolation {
    fn act(&self, ip: Ipv4Addr, what: &str) -> Act {
        let back = matches!(what, "restored" | "stuck");
        let by = match (back, self.auto) {
            (true, _) => self.back,
            (_, true) => By::Miellat,
            _ => By::Panel,
        };
        Act {
            ip: Some(ip.into()),
            name: Some(self.name.clone()),
            count: self.minutes.filter(|_| !back),
            ..Act::new(what, by)
        }
    }
}

/// A request for Home Assistant.
#[derive(Debug, PartialEq, Eq)]
pub struct Order {
    pub ip: Ipv4Addr,
    pub isolate: bool,
}

/// How long Miellat isolates a device by itself, in minutes, for each level of alert.
/// None: until the user decides. Zero: an alert of this level does not isolate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Lasts {
    low: Option<u64>,
    high: Option<u64>,
    critical: Option<u64>,
}

impl Default for Lasts {
    fn default() -> Self {
        Self {
            low: Some(24 * 60),
            high: Some(7 * 24 * 60),
            critical: None,
        }
    }
}

impl Lasts {
    /// The setting of a level, to read or to change.
    pub fn of(&mut self, level: Severity) -> &mut Option<u64> {
        match level {
            Severity::Critical => &mut self.critical,
            Severity::High => &mut self.high,
            _ => &mut self.low,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Defense {
    /// The automations that can isolate, by entity.
    pub ways: BTreeMap<String, Way>,
    /// Devices that automatic isolation has left to the user, and since when.
    waiting: BTreeMap<Ipv4Addr, u64>,
    /// When they were asked, while answers are still expected.
    #[serde(skip)]
    asked: Option<u64>,
    /// Devices that could not be isolated, and when the user was told.
    #[serde(skip)]
    missed: BTreeMap<Ipv4Addr, u64>,
    /// Alerts isolate their device. Otherwise only the user does.
    #[serde(deserialize_with = "chosen")]
    pub auto: bool,
    pub lasts: Lasts,
    pub isolated: BTreeMap<Ipv4Addr, Isolation>,
    /// MAC addresses of the devices the user wants to decide about: never isolated without them.
    pub protected: BTreeSet<String>,
    /// Date until which the alerts of a device are dealt with.
    settled: BTreeMap<Ipv4Addr, u64>,
}

/// A level was saved here before each one had its own time. It is not taken for a yes:
/// more alerts isolate now, and only the user can want it.
fn chosen<'de, D: serde::Deserializer<'de>>(saved: D) -> Result<bool, D::Error> {
    Ok(Value::deserialize(saved)? == true)
}

impl Defense {
    /// Home Assistant runs, as the panel is open: an automation that does not answer is gone.
    pub fn ask(&mut self, unix: u64) {
        self.prune(unix);
        self.asked.get_or_insert(unix);
    }

    pub fn prune(&mut self, unix: u64) {
        if let Some(asked) = self.asked.filter(|asked| unix >= asked + ANSWER) {
            self.ways.retain(|_, way| way.seen >= asked);
            self.asked = None;
        }
    }

    /// An automation says what it can do. True when this is new.
    pub fn answer(
        &mut self,
        unix: u64,
        id: String,
        kind: Means,
        macs: Option<Vec<String>>,
        shared: bool,
    ) -> Result<bool, String> {
        let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
        let valid = id
            .strip_prefix("automation.")
            .is_some_and(|name| !name.is_empty() && name.len() <= 255 && name.chars().all(plain));
        if !valid {
            return Err("this is not an automation".into());
        }
        let old = self.ways.get(&id);
        if old.is_none() && self.ways.len() >= MAX_WAYS {
            return Err("too many ways to isolate".into());
        }
        let macs = macs.map(|macs| macs.iter().filter_map(|mac| network::mac(mac)).collect());
        let way = Way {
            kind,
            macs,
            shared,
            seen: unix,
            // Another means under the same name was never tried.
            tested: old
                .filter(|old| old.kind == kind)
                .and_then(|old| old.tested),
        };
        let same = |old: &Way| (old.kind, &old.macs, old.shared) == (kind, &way.macs, shared);
        let new = !old.is_some_and(same);
        self.ways.insert(id, way);
        Ok(new)
    }

    /// At least one device can be isolated.
    pub fn ready(&self) -> bool {
        let some = |way: &Way| way.macs.as_ref().is_none_or(|macs| !macs.is_empty());
        self.ways.values().any(some)
    }

    /// The automation that suits a device best, or the one the user wants to try.
    pub fn way(&self, mac: &str, wanted: Option<&str>) -> Option<String> {
        self.ways
            .iter()
            .filter(|(id, way)| way.covers(mac) && wanted.is_none_or(|wanted| wanted == *id))
            .min_by_key(|(_, way)| way.kind)
            .map(|(id, _)| id.clone())
    }

    /// The user has seen a device cut off, then back.
    pub fn tried(&mut self, unix: u64, id: &str) -> bool {
        let Some(way) = self.ways.get_mut(id) else {
            return false;
        };
        way.tested = Some(unix);
        true
    }

    /// True when the user must be told that this device cannot be isolated.
    pub fn miss(&mut self, unix: u64, ip: Ipv4Addr) -> bool {
        self.missed.retain(|_, at| unix < *at + REMIND);
        self.missed.insert(ip, unix).is_none()
    }

    /// This device waits for the decision of the user. True when they must be told.
    pub fn wait(&mut self, unix: u64, ip: Ipv4Addr) -> bool {
        let new = !self.waiting.contains_key(&ip);
        self.waiting.entry(ip).or_insert(unix);
        self.miss(unix, ip) || new
    }

    /// The user has decided. False when nothing was waiting.
    pub fn decide(&mut self, ip: Ipv4Addr) -> bool {
        self.waiting.remove(&ip).is_some()
    }

    /// The automation to ask. Another one takes over when the first is gone.
    pub fn charge(&mut self, ip: Ipv4Addr) -> Option<&Isolation> {
        let isolation = self.isolated.get(&ip)?;
        if !self.ways.contains_key(&isolation.way)
            && let Some(way) = self.way(&isolation.mac, None)
        {
            self.isolated.get_mut(&ip)?.way = way;
        }
        self.isolated.get(&ip)
    }

    fn shares(&self, way: &str) -> bool {
        self.ways.get(way).is_some_and(|way| way.shared)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn isolate(
        &mut self,
        unix: u64,
        ip: Ipv4Addr,
        mac: String,
        name: String,
        minutes: Option<u64>,
        auto: bool,
        way: String,
    ) {
        let isolation = Isolation {
            mac,
            name,
            since: unix,
            until: minutes.map(|minutes| unix + minutes * 60),
            minutes,
            phase: Phase::Asked,
            way,
            auto,
            back: By::Miellat,
            tries: 0,
        };
        self.decide(ip);
        self.isolated.insert(ip, isolation);
    }

    /// The attack has become more serious: a device isolated by Miellat stays so for longer,
    /// never for less. What the user has decided does not change.
    pub fn hold(&mut self, unix: u64, ip: Ipv4Addr, minutes: Option<u64>) {
        if let Some(isolation) = self.isolated.get_mut(&ip).filter(|i| i.auto)
            && let Some(now) = isolation.minutes
            && minutes.is_none_or(|minutes| minutes > now)
        {
            isolation.minutes = minutes;
            isolation.until = minutes.map(|minutes| unix + minutes * 60);
        }
    }

    /// The devices to restore: none when this one is not isolated, several when they were cut
    /// off together.
    pub fn restore(&mut self, ip: Ipv4Addr, by: By) -> Vec<Ipv4Addr> {
        let Some(way) = self
            .isolated
            .get(&ip)
            .map(|isolation| isolation.way.clone())
        else {
            return Vec::new();
        };
        let together = self.shares(&way);
        let mut back = Vec::new();
        for (other, isolation) in &mut self.isolated {
            if *other == ip || together && isolation.way == way {
                (isolation.phase, isolation.back, isolation.tries) = (Phase::Restoring, by, 0);
                back.push(*other);
            }
        }
        back
    }

    /// Answer of the automation in charge. One that comes too late, or twice, changes nothing.
    pub fn confirm(&mut self, ip: Ipv4Addr, id: &str, isolated: bool) -> Option<Act> {
        let isolation = self.isolated.get_mut(&ip).filter(|i| i.way == id)?;
        match (isolation.phase, isolated) {
            (Phase::Asked | Phase::Failed, true) => {
                isolation.phase = Phase::Isolated;
                Some(isolation.act(ip, "isolated"))
            }
            (Phase::Restoring | Phase::Stuck, false) => {
                let isolation = self.isolated.remove(&ip)?;
                Some(isolation.act(ip, "restored"))
            }
            _ => None,
        }
    }

    /// To call regularly while Home Assistant can be reached. Gives back what to ask
    /// again, and what has failed.
    pub fn tick(&mut self, unix: u64) -> (Vec<Order>, Vec<Act>) {
        let (mut orders, mut failed) = (Vec::new(), Vec::new());
        let ended = |isolation: &Isolation| isolation.until.is_some_and(|until| until <= unix);
        // Cut off together, they come back together: when the last one is over.
        let held: BTreeSet<String> = self
            .isolated
            .values()
            .filter(|i| !ended(i) && !matches!(i.phase, Phase::Restoring | Phase::Stuck))
            .filter(|i| self.shares(&i.way))
            .map(|i| i.way.clone())
            .collect();
        for (ip, isolation) in &mut self.isolated {
            let over = ended(isolation) && !held.contains(&isolation.way);
            if over && !matches!(isolation.phase, Phase::Restoring | Phase::Stuck) {
                (isolation.phase, isolation.tries) = (Phase::Restoring, 0);
                isolation.back = By::Miellat;
            }
            let (isolate, tries) = match isolation.phase {
                Phase::Asked => (true, TRIES),
                Phase::Restoring => (false, RESTORE_TRIES),
                _ => continue,
            };
            isolation.tries += 1;
            if isolation.tries <= tries {
                orders.push(Order { ip: *ip, isolate });
            } else if isolate {
                isolation.phase = Phase::Failed;
                failed.push(isolation.act(*ip, "failed"));
            } else {
                isolation.phase = Phase::Stuck;
                failed.push(isolation.act(*ip, "stuck"));
            }
        }
        (orders, failed)
    }

    /// The user has read the advice. It comes back with the next serious alert.
    pub fn settle(&mut self, unix: u64, ip: Ipv4Addr) {
        self.settled.insert(ip, unix);
        if self.settled.len() > MAX_SETTLED
            && let Some((oldest, _)) = self.settled.iter().min_by_key(|(_, at)| **at)
        {
            let oldest = *oldest;
            self.settled.remove(&oldest);
        }
    }

    /// Alerts were cleared: nothing left to deal with. Isolated devices stay isolated.
    pub fn forget(&mut self) {
        self.settled.clear();
        self.waiting.clear();
    }

    pub fn panel(&self) -> Value {
        json!({
            "ready": self.ready(),
            "ways": self.ways,
            "auto": self.auto,
            "lasts": self.lasts,
            "isolated": self.isolated,
            "settled": self.settled,
            "waiting": self.waiting,
        })
    }
}

#[cfg(test)]
#[path = "tests/defense.rs"]
mod tests;
