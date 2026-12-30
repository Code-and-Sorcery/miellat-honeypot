//! Turns raw observations into alerts: grouping, brute force and scan detection.

use crate::event::{Kind, Service};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);
const DAY: Duration = Duration::from_secs(24 * 3600);
const SCAN_SERVICES: usize = 3;
/// Devices trying the same username within a day.
const SPREAD_DEVICES: usize = 2;
const MAX_NAMES: usize = 256;
const BRUTE_FORCE_ATTEMPTS: usize = 5;
/// Actions answered at full speed, then the longest wait, in seconds.
const PATIENCE: u32 = 5;
const SLOWEST: u32 = 5;
/// A device quiet for this long starts again at full speed.
const QUIET: Duration = Duration::from_secs(600);
const MAX_SOURCES: usize = 1024;

struct Source {
    seen: Instant,
    /// Actions since the last quiet time.
    actions: u32,
    services: HashMap<Service, Instant>,
    /// Software recognized on this device.
    tool: Option<&'static str>,
    /// Last alert about a scan, fast or slow.
    scanned: Option<Instant>,
    logins: Vec<Instant>,
    /// Last alert per (service, kind), and what was grouped since.
    alerts: HashMap<(Option<Service>, Kind), (Instant, u32)>,
}

pub struct Tracker {
    cooldown: Duration,
    sources: HashMap<IpAddr, Source>,
    /// Who tried each username, and when it was last seen.
    names: HashMap<String, (Instant, HashSet<IpAddr>)>,
}

/// An alert to send: kind, service, number of grouped events.
pub type Alert = (Kind, Option<Service>, u32);

impl Tracker {
    pub fn new(cooldown: Duration) -> Self {
        Tracker {
            cooldown,
            sources: HashMap::new(),
            names: HashMap::new(),
        }
    }

    /// Seconds to wait before each answer: the more a device insists, the slower it gets.
    pub fn slowness(&self, ip: IpAddr) -> u32 {
        let actions = self.sources.get(&ip).map_or(0, |source| source.actions);
        actions.saturating_sub(PATIENCE).min(SLOWEST)
    }

    pub fn recognize(&mut self, ip: IpAddr, tool: &'static str) {
        if let Some(source) = self.sources.get_mut(&ip) {
            source.tool = Some(tool);
        }
    }

    pub fn tool(&self, ip: IpAddr) -> Option<&'static str> {
        self.sources.get(&ip)?.tool
    }

    /// True when this username has just been tried from one more device. IPv6 is left out:
    /// a single device has several addresses there.
    pub fn spreads(&mut self, now: Instant, ip: IpAddr, username: &str) -> bool {
        self.names.retain(|_, (at, _)| now - *at < DAY);
        if ip.is_ipv6() || self.names.len() >= MAX_NAMES && !self.names.contains_key(username) {
            return false;
        }
        let entry = self.names.entry(username.into());
        let (at, devices) = entry.or_insert_with(|| (now, HashSet::new()));
        *at = now;
        devices.len() < MAX_NAMES && devices.insert(ip) && devices.len() >= SPREAD_DEVICES
    }

    pub fn observe(
        &mut self,
        now: Instant,
        ip: IpAddr,
        service: Service,
        kind: Kind,
    ) -> Vec<Alert> {
        if self.sources.len() >= MAX_SOURCES
            && !self.sources.contains_key(&ip)
            && let Some(oldest) = self
                .sources
                .iter()
                .min_by_key(|(_, s)| s.seen)
                .map(|(ip, _)| *ip)
        {
            self.sources.remove(&oldest);
        }
        let cooldown = self.cooldown;
        let source = self.sources.entry(ip).or_insert_with(|| Source {
            seen: now,
            actions: 0,
            services: HashMap::new(),
            tool: None,
            scanned: None,
            logins: Vec::new(),
            alerts: HashMap::new(),
        });
        if now - source.seen >= QUIET {
            source.actions = 0;
        }
        source.actions = source.actions.saturating_add(1);
        source.seen = now;
        source.services.insert(service, now);
        source.services.retain(|_, at| now - *at < DAY);
        let recent = source.services.values();
        let recent = recent.filter(|at| now - **at < WINDOW).count();

        let mut found = Vec::new();
        if recent >= SCAN_SERVICES {
            found.push((Kind::PortScan, None));
            source.scanned = Some(now);
        } else if source.services.len() >= SCAN_SERVICES
            && source.scanned.is_none_or(|at| now - at >= DAY)
        {
            found.push((Kind::SlowScan, None));
            source.scanned = Some(now);
        }
        if matches!(kind, Kind::LoginAttempt | Kind::BaitLogin) {
            source.logins.push(now);
            source.logins.retain(|at| now - *at < WINDOW);
            if source.logins.len() >= BRUTE_FORCE_ATTEMPTS {
                // Keeps the list bounded whatever the attack rate.
                source.logins.remove(0);
                found.push((Kind::BruteForce, Some(service)));
            }
        }
        // During a scan, one alert is enough: no extra one per open port.
        let scanning = !found.is_empty() && found[0].0 == Kind::PortScan
            || source
                .alerts
                .get(&(None, Kind::PortScan))
                .is_some_and(|(at, _)| now - *at < cooldown);
        if !(scanning && kind == Kind::Connection) {
            found.push((kind, Some(service)));
        }

        found
            .into_iter()
            .filter_map(
                |(kind, service)| match source.alerts.get_mut(&(service, kind)) {
                    Some((at, grouped)) if now - *at < cooldown => {
                        *grouped = grouped.saturating_add(1);
                        None
                    }
                    previous => {
                        let grouped = previous.map_or(0, |(_, n)| *n);
                        source.alerts.insert((service, kind), (now, 0));
                        Some((kind, service, grouped))
                    }
                },
            )
            .collect()
    }
}

#[cfg(test)]
#[path = "tests/tracker.rs"]
mod tests;
