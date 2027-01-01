//! What is connected to the home network, and what is open on it. The panel tells what
//! Home Assistant knows (names, MAC addresses); the scan only opens and closes connections.

use crate::event::SECOND;
use crate::hub::Hub;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

/// Port, service, and how worrying it is at home: 0 normal, 1 to check, 2 to close.
/// The first ones are enough to know whether a device is there.
/// Raw printing (9100) is left out: some printers print whatever touches it.
const PORTS: [(u16, &str, u8); 22] = [
    (80, "http", 0),
    (443, "https", 0),
    (22, "ssh", 0),
    (445, "smb", 1),
    (21, "ftp", 1),
    (23, "telnet", 2),
    (554, "rtsp", 0),
    (631, "printer", 0),
    (1883, "mqtt", 0),
    (2323, "telnet", 2),
    (2375, "docker", 2),
    (3306, "mysql", 1),
    (3389, "rdp", 1),
    (5432, "postgres", 1),
    (5555, "adb", 2),
    (5900, "vnc", 1),
    (6379, "redis", 2),
    (8080, "http", 0),
    (8443, "https", 0),
    (9200, "elastic", 2),
    (27017, "mongodb", 2),
    (32400, "media", 0),
];
/// Ports tried before giving up on an address where nothing is expected.
const FIRST: usize = 4;
const WAIT: Duration = SECOND;
/// Addresses looked at together: slow enough for any router.
const TOGETHER: usize = 16;
const EVERY: Duration = SECOND.saturating_mul(if cfg!(test) { 5 } else { 600 });
/// Hour of the night scan, where the home is.
const NIGHT: i64 = 3;
/// In seconds. A device not seen for this long is forgotten.
const GONE: u64 = 90 * 24 * 3600;
const MAX_HOSTS: usize = 512;

/// Where Home Assistant is on the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    pub address: Ipv4Addr,
    pub prefix: u32,
    pub gateway: Option<Ipv4Addr>,
    /// Minutes between UTC and the time of the home.
    pub offset: i64,
}

impl Place {
    /// Refuses anything but a home network: the scan must never leave it.
    pub fn new(address: &str, gateway: Option<Ipv4Addr>, offset: i64) -> Result<Self, String> {
        let bad = || format!("not a home network: {address}");
        let (ip, prefix) = address.split_once('/').ok_or_else(bad)?;
        let ip: Ipv4Addr = ip.parse().map_err(|_| bad())?;
        let prefix: u32 = prefix.parse().map_err(|_| bad())?;
        if !ip.is_private() || prefix > 30 {
            return Err(bad());
        }
        Ok(Place {
            address: ip,
            // On a very large network, only the part around Home Assistant.
            prefix: if prefix < 22 { 24 } else { prefix },
            gateway,
            offset: offset.clamp(-14 * 60, 14 * 60),
        })
    }

    /// Every address to look at. Not ours: the decoys would answer.
    fn addresses(&self) -> Vec<Ipv4Addr> {
        let size = 1u32 << (32 - self.prefix);
        let start = self.address.to_bits() & !(size - 1);
        (start + 1..start + size - 1)
            .map(Ipv4Addr::from_bits)
            .filter(|ip| *ip != self.address)
            .collect()
    }

    fn hour(&self, unix: u64) -> i64 {
        (unix as i64 / 60 + self.offset).rem_euclid(24 * 60) / 60
    }
}

/// What Home Assistant knows about a device.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Host {
    pub ip: Option<Ipv4Addr>,
    pub name: String,
    pub mac: Option<String>,
    /// Receives the alerts: never isolated.
    pub phone: bool,
}

/// "AA:BB:CC:DD:EE:FF", whatever the separators. None for anything else.
pub fn mac(text: &str) -> Option<String> {
    let digits: String = text
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    if digits.len() != 12 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let digits = digits.to_ascii_uppercase();
    let pairs: Vec<_> = (0..6).map(|i| &digits[2 * i..2 * i + 2]).collect();
    Some(pairs.join(":"))
}

/// A device that answered a scan.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Found {
    first: u64,
    last: u64,
    mac: Option<String>,
    open: Vec<u16>,
    /// Ports that need no attention, open or not.
    normal: BTreeSet<u16>,
    /// False for a device that appeared after the first scan.
    known: bool,
}

fn level(port: u16) -> u8 {
    let found = PORTS.iter().find(|(other, ..)| *other == port);
    found.map_or(0, |(_, _, level)| *level)
}

fn harmless(open: &[u16]) -> BTreeSet<u16> {
    let open = open.iter().copied();
    open.filter(|port| level(*port) == 0).collect()
}

impl Found {
    fn new(unix: u64, open: Vec<u16>) -> Self {
        Found {
            first: unix,
            last: unix,
            mac: None,
            normal: harmless(&open),
            open,
            known: false,
        }
    }

    fn to_check(&self) -> bool {
        !self.known || self.open.iter().any(|port| !self.normal.contains(port))
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Network {
    pub place: Option<Place>,
    pub hosts: BTreeMap<Ipv4Addr, Host>,
    found: BTreeMap<Ipv4Addr, Found>,
    pub scanned: Option<u64>,
    /// A scan each night.
    pub nightly: bool,
    /// The phone is told about new devices.
    pub tell: bool,
    /// Raised at each change, so that the panel only asks for what it does not have.
    #[serde(skip)]
    revision: u64,
}

impl Network {
    /// Replaces what Home Assistant knows. True when something is new.
    pub fn learn(&mut self, hosts: Vec<Host>) -> bool {
        let hosts: BTreeMap<_, _> = hosts
            .into_iter()
            .take(MAX_HOSTS)
            .filter_map(|host| {
                let mac = host.mac.as_deref().and_then(mac);
                let name = crate::event::printable(&host.name);
                host.ip.map(|ip| (ip, Host { mac, name, ..host }))
            })
            .collect();
        if hosts == self.hosts {
            return false;
        }
        self.hosts = hosts;
        let found: Vec<_> = self.found.keys().copied().collect();
        found.into_iter().for_each(|ip| self.identify(ip));
        self.revision += 1;
        true
    }

    /// Follows a device whose address has changed, and notices when an address has
    /// been given to another device.
    fn identify(&mut self, ip: Ipv4Addr) {
        let mac = self.hosts.get(&ip).and_then(|host| host.mac.clone());
        let device = mac.and_then(|mac| Some((mac, self.found.remove(&ip)?)));
        let Some((mac, mut here)) = device else {
            return;
        };
        if here.mac.as_ref() != Some(&mac) {
            // A device with two addresses answers on both: it has not moved.
            let same = |found: &Found| found.mac.as_ref() == Some(&mac) && found.last < here.last;
            let before = self.found.iter().find(|(_, found)| same(found));
            let before = before.map(|(ip, _)| *ip);
            if let Some(before) = before.and_then(|ip| self.found.remove(&ip)) {
                here = Found {
                    open: here.open,
                    last: here.last,
                    ..before
                };
            } else if here.mac.is_some() {
                here = Found::new(here.last, here.open);
            }
            here.mac = Some(mac);
        }
        self.found.insert(ip, here);
    }

    /// Result of a scan. Gives back the devices never seen before.
    pub fn record(&mut self, unix: u64, results: Vec<(Ipv4Addr, Vec<u16>)>) -> Vec<Ipv4Addr> {
        // There is always a first time: those devices are the starting point.
        let baseline = self.scanned.is_none();
        let answered: Vec<_> = results.iter().map(|(ip, _)| *ip).collect();
        for (ip, open) in results {
            if let Some(found) = self.found.get_mut(&ip) {
                (found.last, found.open) = (unix, open);
            } else {
                self.found.insert(ip, Found::new(unix, open));
            }
        }
        for ip in &answered {
            self.identify(*ip);
        }
        self.found.retain(|_, found| {
            found.known |= baseline;
            unix.saturating_sub(found.last) < GONE
        });
        self.scanned = Some(unix);
        self.revision += 1;
        let new = |ip: &Ipv4Addr| {
            let found = self.found.get(ip);
            found.is_some_and(|found| !found.known && found.first == unix)
        };
        answered.into_iter().filter(new).collect()
    }

    /// The user knows a device or accepts one of its open ports, or changes their mind.
    /// False when it is unknown.
    pub fn accept(&mut self, ip: Ipv4Addr, port: Option<u16>, on: bool) -> bool {
        let Some(found) = self.found.get_mut(&ip) else {
            return false;
        };
        match port {
            None => found.known = on,
            Some(port) if !found.open.contains(&port) => return false,
            Some(port) if on => {
                found.normal.insert(port);
            }
            Some(port) => {
                found.normal.remove(&port);
            }
        }
        self.revision += 1;
        true
    }

    /// Forgets the devices, but keeps the choices.
    pub fn forget(&mut self) {
        *self = Network {
            place: self.place,
            nightly: self.nightly,
            tell: self.tell,
            revision: self.revision + 1,
            ..Network::default()
        };
    }

    /// Something shown with the devices has changed.
    pub fn touch(&mut self) {
        self.revision += 1;
    }

    pub fn to_check(&self) -> usize {
        self.found.values().filter(|found| found.to_check()).count()
    }

    pub fn name(&self, ip: Ipv4Addr) -> Option<&str> {
        let name = self.hosts.get(&ip).map(|host| host.name.as_str());
        name.filter(|name| !name.is_empty())
    }

    pub fn mac(&self, ip: Ipv4Addr) -> Option<&str> {
        let host = self.hosts.get(&ip).and_then(|host| host.mac.as_deref());
        host.or_else(|| self.found.get(&ip).and_then(|found| found.mac.as_deref()))
    }

    fn due(&self, unix: u64) -> bool {
        let night = self.place.is_some_and(|place| place.hour(unix) == NIGHT);
        let recent = |at| unix.saturating_sub(at) < 12 * 3600;
        self.nightly && night && !self.scanned.is_some_and(recent)
    }

    /// Short: sent at each refresh of the panel.
    pub fn summary(&self) -> Value {
        json!({
            "ready": self.place.is_some(),
            "revision": self.revision,
            "to_check": self.to_check(),
            "scanned": self.scanned,
            "nightly": self.nightly,
            "tell": self.tell,
        })
    }

    /// Every device, those that answered a scan and those Home Assistant knows.
    pub fn devices(&self) -> Value {
        let mut addresses: BTreeSet<_> = self.found.keys().collect();
        addresses.extend(self.hosts.keys());
        let describe = |ip: &Ipv4Addr| {
            let found = self.found.get(ip);
            let open = found.map_or(&[][..], |found| &found.open).iter();
            let open: Vec<_> = open
                .map(|port| {
                    let service = PORTS.iter().find(|(other, ..)| other == port);
                    let normal = found.is_some_and(|found| found.normal.contains(port));
                    json!({
                        "port": port,
                        "service": service.map(|(_, service, _)| service),
                        "level": level(*port),
                        "normal": normal,
                    })
                })
                .collect();
            json!({
                "ip": ip,
                "name": self.name(*ip),
                "mac": self.mac(*ip),
                "first": found.map(|found| found.first),
                "last": found.map(|found| found.last),
                "new": found.is_some_and(|found| !found.known),
                "open": open,
            })
        };
        addresses.into_iter().map(describe).collect()
    }
}

/// Some(true) when open, Some(false) when the device is there but refuses.
async fn touch(ip: Ipv4Addr, port: u16) -> Option<bool> {
    match timeout(WAIT, TcpStream::connect((ip, port))).await {
        Ok(Ok(_)) => Some(true),
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => Some(false),
        _ => None,
    }
}

/// Open ports of a device, or nothing when nobody answers.
async fn examine(ip: Ipv4Addr, ports: &[u16], expected: bool) -> Option<Vec<u16>> {
    let mut open = None;
    for (i, port) in ports.iter().enumerate() {
        if i == FIRST && open.is_none() && !expected {
            break;
        }
        if let Some(answer) = touch(ip, *port).await {
            open.get_or_insert_with(Vec::new)
                .extend(answer.then_some(*port));
        }
    }
    open
}

type Shared<T> = Arc<Mutex<T>>;

/// Looks at each address once, a few at a time.
async fn look(
    hub: &Arc<Hub>,
    addresses: Vec<Ipv4Addr>,
    ports: Vec<u16>,
) -> Vec<(Ipv4Addr, Vec<u16>)> {
    let left: Shared<VecDeque<_>> = Arc::new(Mutex::new(addresses.into()));
    let mut workers = JoinSet::new();
    for _ in 0..TOGETHER {
        let (hub, left, ports) = (hub.clone(), left.clone(), ports.clone());
        workers.spawn(async move {
            let mut results = Vec::new();
            loop {
                let next = left
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_front();
                let Some(ip) = next else { return results };
                if let Some(open) = examine(ip, &ports, hub.expects(ip)).await {
                    results.push((ip, open));
                }
                hub.scan_step();
            }
        });
    }
    let results = workers.join_all().await;
    results.into_iter().flatten().collect()
}

/// Scans when the user asks for it, or each night when they chose to.
pub async fn watch(hub: Arc<Hub>) {
    loop {
        let asked = timeout(EVERY, hub.scan_asked.notified()).await.is_ok();
        let due = |network: &Network, unix| asked || network.due(unix);
        let Some(place) = hub.scan_place(due) else {
            continue;
        };
        let addresses = place.addresses();
        hub.scan_start(addresses.len());
        let ports = PORTS.map(|(port, ..)| port).to_vec();
        let results = look(&hub, addresses, ports).await;
        hub.scan_end(results, asked);
        // Never one right after the other.
        sleep(SECOND).await;
    }
}

/// Address of a device on the home network. IPv6 is not scanned.
pub fn v4(ip: IpAddr) -> Result<Ipv4Addr, String> {
    match ip {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(_) => Err("only IPv4 addresses can be used here".into()),
    }
}

#[cfg(test)]
#[path = "tests/network.rs"]
mod tests;
