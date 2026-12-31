//! Isolated devices, and the attacks the user has dealt with. Miellat only asks:
//! the Home Assistant automation cuts a device off, the way the user chose.

use crate::event::Severity;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv4Addr;

/// Requests without an answer, one every 30 seconds, before giving up.
const TRIES: u32 = 4;
/// More when giving a device its connection back: Home Assistant may be restarting.
const RESTORE_TRIES: u32 = 20;
const MAX_LOG: usize = 20;
const MAX_SETTLED: usize = 256;
pub const MAX_ISOLATED: usize = 32;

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
    /// Only in the log.
    Restored,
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
    /// Decided by Miellat after an alert, not by the user.
    #[serde(default)]
    pub auto: bool,
    tries: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Act {
    at: u64,
    ip: Ipv4Addr,
    name: String,
    what: Phase,
}

/// A request for Home Assistant.
#[derive(Debug, PartialEq, Eq)]
pub struct Order {
    pub ip: Ipv4Addr,
    pub isolate: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Defense {
    /// The automation knows how to isolate and to restore.
    pub ready: bool,
    /// Alerts from this level on isolate their device. None: only the user does.
    pub auto: Option<Severity>,
    pub isolated: BTreeMap<Ipv4Addr, Isolation>,
    /// MAC addresses chosen by the user, never isolated.
    pub protected: BTreeSet<String>,
    /// Date until which the alerts of a device are dealt with.
    settled: BTreeMap<Ipv4Addr, u64>,
    log: VecDeque<Act>,
}

impl Defense {
    fn note(&mut self, unix: u64, ip: Ipv4Addr, name: String, what: Phase) {
        self.log.push_front(Act {
            at: unix,
            ip,
            name,
            what,
        });
        self.log.truncate(MAX_LOG);
    }

    pub fn isolate(
        &mut self,
        unix: u64,
        ip: Ipv4Addr,
        mac: String,
        name: String,
        minutes: Option<u64>,
        auto: bool,
    ) {
        let isolation = Isolation {
            mac,
            name,
            since: unix,
            until: minutes.map(|minutes| unix + minutes * 60),
            minutes,
            phase: Phase::Asked,
            auto,
            tries: 0,
        };
        self.isolated.insert(ip, isolation);
    }

    /// The attack has become critical: a device isolated by Miellat no longer comes back
    /// by itself. What the user has decided does not change.
    pub fn hold(&mut self, ip: Ipv4Addr) {
        if let Some(isolation) = self.isolated.get_mut(&ip).filter(|i| i.auto) {
            (isolation.until, isolation.minutes) = (None, None);
        }
    }

    /// False when this device is not isolated.
    pub fn restore(&mut self, ip: Ipv4Addr) -> bool {
        let Some(isolation) = self.isolated.get_mut(&ip) else {
            return false;
        };
        (isolation.phase, isolation.tries) = (Phase::Restoring, 0);
        true
    }

    /// Answer of the automation. One that comes too late, or twice, changes nothing.
    pub fn confirm(&mut self, unix: u64, ip: Ipv4Addr, isolated: bool) {
        let Some(isolation) = self.isolated.get_mut(&ip) else {
            return;
        };
        let name = isolation.name.clone();
        match (isolation.phase, isolated) {
            (Phase::Asked | Phase::Failed, true) => {
                isolation.phase = Phase::Isolated;
                self.note(unix, ip, name, Phase::Isolated);
            }
            (Phase::Restoring | Phase::Stuck, false) => {
                self.isolated.remove(&ip);
                self.note(unix, ip, name, Phase::Restored);
            }
            _ => {}
        }
    }

    /// To call regularly while Home Assistant can be reached. Gives back what to ask
    /// again, and the devices that could not be restored.
    pub fn tick(&mut self, unix: u64) -> (Vec<Order>, Vec<Ipv4Addr>) {
        let (mut orders, mut failed, mut stuck) = (Vec::new(), Vec::new(), Vec::new());
        for (ip, isolation) in &mut self.isolated {
            let over = isolation.until.is_some_and(|until| until <= unix);
            if over && !matches!(isolation.phase, Phase::Restoring | Phase::Stuck) {
                (isolation.phase, isolation.tries) = (Phase::Restoring, 0);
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
                failed.push((*ip, isolation.name.clone(), Phase::Failed));
            } else {
                isolation.phase = Phase::Stuck;
                failed.push((*ip, isolation.name.clone(), Phase::Stuck));
                stuck.push(*ip);
            }
        }
        for (ip, name, what) in failed {
            self.note(unix, ip, name, what);
        }
        (orders, stuck)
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
    }

    pub fn panel(&self) -> Value {
        json!({
            "ready": self.ready,
            "auto": self.auto,
            "isolated": self.isolated,
            "settled": self.settled,
            "log": self.log,
        })
    }
}

#[cfg(test)]
#[path = "tests/defense.rs"]
mod tests;
