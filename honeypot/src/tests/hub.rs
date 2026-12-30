use super::*;

fn hub(ignored: &[&str]) -> Arc<Hub> {
    let options = Options {
        webhook_id: Some("x".into()),
        ignored_ips: ignored.iter().map(|s| s.to_string()).collect(),
        ..Options::default()
    };
    let path = std::env::temp_dir().join("honeypot-hub-test/none.json");
    Arc::new(Hub::new(&options, path).unwrap())
}

fn see(hub: &Hub, ip: &str) -> usize {
    hub.observe(
        ip.parse().unwrap(),
        Service::Ftp,
        Kind::Connection,
        None,
        None,
    );
    std::iter::from_fn(|| hub.next_queued()).count()
}

#[test]
fn ignored_known_and_muted() {
    let hub = hub(&["10.0.0.0/8"]);
    assert_eq!(see(&hub, "10.1.2.3"), 0);
    assert_eq!(see(&hub, "192.168.1.1"), 1);
    hub.command(br#"{"action":"ignore","ip":"192.168.1.2","minutes":60}"#);
    assert_eq!(see(&hub, "192.168.1.2"), 0);
    hub.command(br#"{"action":"known","ip":"192.168.1.3"}"#);
    assert_eq!(see(&hub, "192.168.1.3"), 0);
    hub.command(br#"{"action":"forget"}"#);
    assert_eq!(see(&hub, "192.168.1.2"), 1);
    assert_eq!(see(&hub, "192.168.1.3"), 1);
    hub.command(b"garbage");
    hub.command(br#"{"action":"known","ip":"192.168.1.3"}"#);
    hub.command(br#"{"action":"known","ip":"192.168.1.3"}"#);
    assert_eq!(lock(&hub.state).known.len(), 1);
    hub.command(br#"{"action":"test"}"#);
    assert_eq!(hub.next_queued().unwrap().kind, Kind::Test);
}

#[test]
fn slots_are_limited_and_released() {
    let hub = hub(&[]);
    let ip = |n: u32| IpAddr::V4(n.into());
    let mine: Vec<_> = (0..20).filter_map(|_| hub.slot(ip(1))).collect();
    assert_eq!(mine.len(), MAX_CONNECTIONS_PER_IP);
    let all: Vec<_> = (2..200).filter_map(|n| hub.slot(ip(n))).collect();
    assert_eq!(mine.len() + all.len(), MAX_CONNECTIONS);
    drop((mine, all));
    assert!(hub.slot(ip(1)).is_some());
    assert!(lock(&hub.connections).is_empty());
}

#[test]
fn queue_is_bounded() {
    let hub = hub(&[]);
    (0..500).for_each(|_| hub.test());
    assert_eq!(std::iter::from_fn(|| hub.next_queued()).count(), MAX_QUEUE);
}

#[test]
fn retry_goes_first_unless_the_queue_is_full() {
    let hub = hub(&[]);
    let event = |name: &str| {
        Event::new(
            Kind::Connection,
            None,
            None,
            Some(name.into()),
            None,
            0,
            Lang::En,
        )
    };
    hub.requeue(event("second"), false);
    hub.requeue(event("first"), true);
    assert_eq!(
        hub.next_queued().unwrap().username.as_deref(),
        Some("first")
    );
    (0..MAX_QUEUE).for_each(|_| hub.requeue(event("new"), false));
    hub.requeue(event("late"), true);
    assert_eq!(hub.next_queued().unwrap().username.as_deref(), Some("new"));
}

#[test]
fn scan_alert_has_no_username() {
    let hub = hub(&[]);
    let ip = "192.168.1.1".parse().unwrap();
    for service in [Service::Ftp, Service::Http, Service::Telnet] {
        hub.observe(ip, service, Kind::LoginAttempt, Some("bob".into()), None);
    }
    let events: Vec<_> = std::iter::from_fn(|| hub.next_queued()).collect();
    assert_eq!(events.len(), 4);
    for e in &events {
        assert_eq!(e.username.is_none(), e.kind == Kind::PortScan);
    }
    assert_eq!(lock(&hub.state).total, 4);
}

#[test]
fn muting_expires_and_is_bounded() {
    let hub = hub(&[]);
    let ip: IpAddr = "192.168.1.1".parse().unwrap();
    lock(&hub.muted).insert(ip, Instant::now());
    assert!(!hub.is_ignored(ip));
    assert!(lock(&hub.muted).is_empty());
    for i in 0..300 {
        let json = format!(
            r#"{{"action":"ignore","ip":"10.0.{}.{}","minutes":0}}"#,
            i / 200,
            i % 200
        );
        hub.command(json.as_bytes());
    }
    assert_eq!(lock(&hub.muted).len(), MAX_MUTED);
    // Zero is rounded up to one minute.
    assert!(hub.is_ignored("10.0.0.1".parse().unwrap()));
}

#[test]
fn ignore_lasts_at_most_a_week() {
    let hub = hub(&[]);
    hub.command(br#"{"action":"ignore","ip":"10.0.0.1","minutes":99999999}"#);
    hub.command(br#"{"action":"ignore","ip":"10.0.0.2","minutes":60}"#);
    let left = |ip: &str| lock(&hub.muted)[&ip.parse::<IpAddr>().unwrap()] - Instant::now();
    let week = Duration::from_secs(7 * 24 * 3600);
    assert!(left("10.0.0.1") <= week && left("10.0.0.1") > week - Duration::from_secs(9));
    let hour = Duration::from_secs(3600);
    assert!(left("10.0.0.2") <= hour && left("10.0.0.2") > hour - Duration::from_secs(9));
}

#[test]
fn full_mqtt_queue_does_not_block() {
    let hub = hub(&[]);
    let (client, _events) = AsyncClient::new(rumqttc::MqttOptions::new("t", "localhost", 1), 1);
    assert!(hub.mqtt.set(client).is_ok());
    hub.test();
    hub.test();
    assert_eq!(std::iter::from_fn(|| hub.next_queued()).count(), 2);
}

#[test]
fn without_webhook_nothing_is_queued() {
    let hub = Hub::new(&Options::default(), "/nonexistent/s.json".into()).unwrap();
    hub.test();
    assert!(hub.next_queued().is_none());
}

#[test]
fn a_panic_elsewhere_does_not_block_alerts() {
    let hub = hub(&[]);
    let other = hub.clone();
    let result = std::thread::spawn(move || {
        let _guard = other.state.lock().unwrap();
        panic!("expected by the test");
    })
    .join();
    assert!(result.is_err());
    assert_eq!(see(&hub, "192.168.1.1"), 1);
}

#[test]
fn invalid_ignored_ip_is_refused() {
    let options = Options {
        ignored_ips: vec!["bad".into()],
        ..Options::default()
    };
    assert!(Hub::new(&options, "x".into()).is_err());
}

#[test]
fn closing_one_connection_keeps_the_others_counted() {
    let hub = hub(&[]);
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    let (first, _second) = (hub.slot(ip), hub.slot(ip));
    drop(first);
    assert_eq!(lock(&hub.connections)[&ip], 1);
}
