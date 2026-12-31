use super::*;
use crate::config::Options;
use tokio::net::TcpListener;

const DAY: u64 = 24 * 3600;

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 168, 1, last)
}

fn host(last: u8, mac: &str) -> Host {
    Host {
        ip: Some(ip(last)),
        name: format!("Device {mac}"),
        mac: Some(format!("02:00:5e:10:00:{mac}")),
        phone: false,
    }
}

fn place() -> Place {
    Place::new("192.168.1.2/24", Some(ip(1)), 60).unwrap()
}

fn device(network: &Network, last: u8) -> Value {
    let devices = network.devices();
    let found = devices.as_array().unwrap().iter();
    let mut found = found.filter(|d| d["ip"] == ip(last).to_string());
    found.next().cloned().unwrap_or_default()
}

#[test]
fn only_home_networks() {
    let addresses = place().addresses();
    assert_eq!((addresses.len(), addresses[0]), (253, ip(1)));
    assert!(!addresses.contains(&ip(2)) && !addresses.contains(&ip(255)));
    let wide = Place::new("10.1.2.3/8", None, 99999).unwrap();
    assert_eq!((wide.prefix, wide.offset), (24, 840));
    assert_eq!(wide.addresses()[0], Ipv4Addr::new(10, 1, 2, 1));
    for bad in [
        "8.8.8.8/24",
        "127.0.0.1/8",
        "192.168.1.2",
        "192.168.1.2/31",
        "192.168.1.2/x",
        "home/24",
    ] {
        assert!(Place::new(bad, None, 0).is_err(), "{bad}");
    }
}

#[test]
fn mac_addresses() {
    let expected = Some("02:00:5E:10:00:57".to_string());
    for text in ["02:00:5e:10:00:57", "02-00-5E-10-00-57", "02005e100057"] {
        assert_eq!(mac(text), expected);
    }
    for text in ["", "02:00:5e:10:00", "02:00:5e:10:00:zz", "é2005e10005"] {
        assert_eq!(mac(text), None);
    }
}

#[test]
fn first_scan_then_changes() {
    let mut network = Network::default();
    let first = vec![(ip(57), vec![80, 23]), (ip(10), vec![443])];
    assert!(network.record(100, first).is_empty(), "the starting point");
    // Telnet is worrying from the start, the rest is not.
    assert_eq!(network.to_check(), 1);
    let camera = device(&network, 57);
    assert_eq!(
        (&camera["new"], &camera["first"]),
        (&json!(false), &json!(100))
    );
    let telnet = json!({"port": 23, "service": "telnet", "level": 2, "normal": false});
    assert_eq!(camera["open"][1], telnet);
    assert_eq!(camera["open"][0]["normal"], true);

    assert!(network.accept(ip(57), Some(23), true));
    assert_eq!(network.to_check(), 0);
    assert!(network.accept(ip(57), Some(23), false));
    assert_eq!(network.to_check(), 1);
    assert!(!network.accept(ip(99), None, true));
    assert!(!network.accept(ip(57), Some(22), true), "not open");

    // A new device, and a harmless service that was not there before.
    let next = vec![(ip(74), vec![80]), (ip(10), vec![443, 22])];
    assert_eq!(network.record(200, next), [ip(74)]);
    assert_eq!(network.to_check(), 3);
    assert_eq!(device(&network, 74)["new"], true);
    network.accept(ip(74), None, true);
    assert_eq!(device(&network, 74)["new"], false);
    network.accept(ip(10), Some(22), true);
    // Closed, then open again: already accepted.
    network.record(300, vec![(ip(10), vec![443])]);
    assert!(
        network
            .record(400, vec![(ip(10), vec![443, 22])])
            .is_empty()
    );
    assert_eq!(network.to_check(), 1);

    network.record(100 + 91 * DAY, vec![]);
    assert_eq!(network.devices(), json!([]));
}

#[test]
fn devices_are_followed() {
    let mut network = Network::default();
    assert!(network.learn(vec![host(20, "20"), host(30, "30")]));
    assert!(!network.learn(vec![host(20, "20"), host(30, "30")]));
    network.record(
        100,
        vec![(ip(20), vec![]), (ip(30), vec![23]), (ip(40), vec![])],
    );
    network.accept(ip(30), Some(23), true);
    assert_eq!(network.mac(ip(20)), Some("02:00:5E:10:00:20"));
    assert_eq!(network.name(ip(20)), Some("Device 20"));
    assert_eq!((network.name(ip(40)), network.mac(ip(40))), (None, None));

    // The same device at another address: not a new one, and still accepted.
    assert!(network.learn(vec![host(20, "20"), host(31, "30")]));
    assert!(network.record(200, vec![(ip(31), vec![23])]).is_empty());
    assert_eq!(network.to_check(), 0);
    assert_eq!(device(&network, 31)["first"], 100);
    assert!(device(&network, 30).is_null());

    // Another device at the same address.
    network.learn(vec![host(20, "99")]);
    assert_eq!(network.record(300, vec![(ip(20), vec![])]).len(), 0);
    assert_eq!(device(&network, 20)["new"], true);

    // One device with two addresses stays at both.
    network.learn(vec![host(50, "50"), host(51, "50")]);
    let both = || vec![(ip(50), vec![]), (ip(51), vec![])];
    assert_eq!(network.record(400, both()).len(), 2);
    network.accept(ip(50), None, true);
    network.accept(ip(51), None, true);
    assert!(network.record(500, both()).is_empty());

    // Known to Home Assistant, but silent.
    network.learn(vec![host(60, "60")]);
    assert!(device(&network, 60)["last"].is_null());
    network.nightly = true;
    network.forget();
    assert_eq!(network.devices(), json!([]));
    assert!(network.nightly && network.scanned.is_none());
}

#[test]
fn night_scans() {
    let mut network = Network::default();
    // 02:30 UTC is 03:30 at home.
    let night = 1000 * DAY + 2 * 3600 + 1800;
    assert!(!network.due(night));
    network.place = Some(place());
    assert!(!network.due(night));
    network.nightly = true;
    assert!(network.due(night) && !network.due(night + 3600));
    network.scanned = Some(night - 600);
    assert!(!network.due(night) && network.due(night + DAY));
}

#[tokio::test]
async fn looks_at_open_ports() {
    let hub = Arc::new(Hub::new(&Options::default(), "/nonexistent/s.json".into()).unwrap());
    let open = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open = (open.local_addr().unwrap().port(), open);
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let here = Ipv4Addr::LOCALHOST;
    let results = look(&hub, vec![here], vec![port, open.0]).await;
    assert_eq!(results, [(here, vec![open.0])]);
    // Nobody there: the last ports are not even tried.
    let nobody = Ipv4Addr::new(192, 0, 2, 1);
    assert_eq!(examine(nobody, &[1, 2, 3, 4, 5], false).await, None);
    assert_eq!(examine(nobody, &[1], true).await, None);
}

#[tokio::test]
async fn scans_when_asked() {
    let hub = Arc::new(Hub::new(&Options::default(), "/nonexistent/s.json".into()).unwrap());
    let task = tokio::spawn(watch(hub.clone()));
    // Without a request nothing happens, however long it takes.
    sleep(EVERY * 3).await;
    let scan = br#"{"action":"scan"}"#;
    hub.command(scan, false);
    assert!(hub.panel()["network"]["scanned"].is_null());
    // Documentation addresses are not private: the smallest private network does.
    let place = br#"{"action":"place","address":"10.255.255.253/30","gateway":null}"#;
    hub.command(place, false);
    hub.command(scan, false);
    let done = async {
        while hub.panel()["network"]["scanned"].is_null() {
            sleep(SECOND / 5).await;
        }
    };
    timeout(SECOND * 500, done).await.unwrap();
    assert!(hub.panel()["network"]["scanning"].is_null());
    task.abort();
}

#[test]
fn only_ipv4() {
    assert!(v4("::1".parse().unwrap()).is_err());
    assert_eq!(
        v4("10.0.0.1".parse().unwrap()),
        Ok(Ipv4Addr::new(10, 0, 0, 1))
    );
}
