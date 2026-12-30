//! Turns raw observations into alerts: grouping, brute force and scan detection.

use crate::event::{Kind, Service};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);
const SCAN_SERVICES: usize = 3;
const BRUTE_FORCE_ATTEMPTS: usize = 5;
const MAX_SOURCES: usize = 1024;

struct Source {
    seen: Instant,
    services: HashMap<Service, Instant>,
    logins: Vec<Instant>,
    /// Last alert per (service, kind), and what was grouped since.
    alerts: HashMap<(Option<Service>, Kind), (Instant, u32)>,
}

pub struct Tracker {
    cooldown: Duration,
    sources: HashMap<IpAddr, Source>,
}

/// An alert to send: kind, service, number of grouped events.
pub type Alert = (Kind, Option<Service>, u32);

impl Tracker {
    pub fn new(cooldown: Duration) -> Self {
        Tracker {
            cooldown,
            sources: HashMap::new(),
        }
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
            services: HashMap::new(),
            logins: Vec::new(),
            alerts: HashMap::new(),
        });
        source.seen = now;
        source.services.insert(service, now);
        source.services.retain(|_, at| now - *at < WINDOW);

        let mut found = Vec::new();
        if source.services.len() >= SCAN_SERVICES {
            found.push((Kind::PortScan, None));
        }
        if kind == Kind::LoginAttempt {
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
