use super::*;

fn hub(ignored: &[&str]) -> Arc<Hub> {
    let options = Options {
        webhook_id: Some("x".into()),
        ignored_ips: ignored.iter().map(|s| s.to_string()).collect(),
        ..Options::default()
    };
    let path = std::env::temp_dir().join("miellat-hub-test/none.json");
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
    hub.command(
        br#"{"action":"ignore","ip":"192.168.1.2","minutes":60}"#,
        false,
    );
    assert_eq!(see(&hub, "192.168.1.2"), 0);
    hub.command(br#"{"action":"known","ip":"192.168.1.3"}"#, false);
    assert_eq!(see(&hub, "192.168.1.3"), 0);
    hub.command(br#"{"action":"forget"}"#, false);
    assert_eq!(see(&hub, "192.168.1.2"), 1);
    assert_eq!(see(&hub, "192.168.1.3"), 1);
    hub.command(b"garbage", false);
    hub.command(br#"{"action":"known","ip":"192.168.1.3"}"#, false);
    hub.command(br#"{"action":"known","ip":"192.168.1.3"}"#, false);
    assert_eq!(lock(&hub.state).known.len(), 1);
    hub.command(br#"{"action":"test"}"#, false);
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
    lock(&hub.muted).insert(ip, End::after(0));
    assert!(!hub.is_ignored(ip));
    assert!(lock(&hub.muted).is_empty());
    for i in 0..300 {
        let json = format!(
            r#"{{"action":"ignore","ip":"10.0.{}.{}","minutes":0}}"#,
            i / 200,
            i % 200
        );
        hub.command(json.as_bytes(), false);
    }
    assert_eq!(lock(&hub.muted).len(), MAX_MUTED);
    // Zero is rounded up to one minute.
    assert!(hub.is_ignored("10.0.0.1".parse().unwrap()));
}

#[test]
fn ignore_lasts_at_most_a_week() {
    let hub = hub(&[]);
    hub.command(
        br#"{"action":"ignore","ip":"10.0.0.1","minutes":99999999}"#,
        false,
    );
    hub.command(
        br#"{"action":"ignore","ip":"10.0.0.2","minutes":60}"#,
        false,
    );
    let left = |ip: &str| lock(&hub.muted)[&ip.parse::<IpAddr>().unwrap()].at - Instant::now();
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

#[test]
fn panel_data() {
    let options = Options {
        language: Some(Lang::Fr),
        heartbeat_webhook_id: Some("b".into()),
        ..Options::default()
    };
    let hub = Hub::new(&options, "/nonexistent/s.json".into()).unwrap();
    hub.command(br#"{"action":"ignore","ip":"10.0.0.1","minutes":5}"#, false);
    lock(&hub.muted).insert("10.0.0.2".parse().unwrap(), End::after(0));
    let data = hub.panel();
    assert_eq!(data["language"], "fr");
    let left = serde_json::json!([{"ip": "10.0.0.1", "minutes": 5, "total": 5}]);
    assert_eq!(data["ignored"], left);
    assert_eq!(
        (&data["webhook"], &data["heartbeat"], &data["mqtt"]),
        (&false.into(), &true.into(), &false.into())
    );
    assert_eq!(hub_language(Lang::En), "en");
}

fn hub_language(language: Lang) -> String {
    let options = Options {
        language: Some(language),
        ..Options::default()
    };
    let hub = Hub::new(&options, "/nonexistent/s.json".into()).unwrap();
    hub.panel()["language"].as_str().unwrap().into()
}

#[test]
fn reset_is_not_available_over_mqtt() {
    let hub = hub(&[]);
    see(&hub, "192.168.1.1");
    hub.command(br#"{"action":"reset"}"#, false);
    assert_eq!(lock(&hub.state).total, 1);
    hub.command(br#"{"action":"clear"}"#, false);
    assert_eq!(lock(&hub.state).total, 0);
}

/// A hub connected to nothing, whose messages stay in the client's queue.
fn online() -> (Arc<Hub>, rumqttc::EventLoop) {
    let hub = hub(&[]);
    let options = rumqttc::MqttOptions::new("test", "127.0.0.1", 1);
    let (client, events) = AsyncClient::new(options, 64);
    let _ = hub.mqtt.set(client);
    hub.online.store(true, Relaxed);
    (hub, events)
}

fn waiting(hub: &Hub) -> Vec<u64> {
    lock(&hub.waiting).iter().map(|alert| alert.id).collect()
}

#[test]
fn alerts_wait_for_the_automation() {
    let (hub, _events) = online();
    hub.test();
    assert!(
        waiting(&hub).is_empty(),
        "no automation yet: nothing to wait for"
    );
    assert_eq!(hub.panel()["linked"], false);
    hub.command(br#"{"action":"received","id":1}"#, false);
    assert_eq!(hub.panel()["linked"], true);
    hub.test();
    hub.test();
    assert_eq!(waiting(&hub), [2, 3]);
    hub.command(br#"{"action":"received","id":2}"#, false);
    assert_eq!(waiting(&hub), [3]);
    assert_eq!(hub.panel()["late"], false);
    lock(&hub.waiting)[0].since -= LATE;
    assert_eq!(hub.panel()["late"], true);
    hub.command(br#"{"action":"clear"}"#, false);
    assert_eq!(hub.panel()["linked"], true, "the setup survives a reset");
    (0..500).for_each(|_| hub.test());
    assert_eq!(waiting(&hub).len(), MAX_QUEUE);
}

#[test]
fn webhooks_are_created_once() {
    let dir = std::env::temp_dir().join(format!("miellat-ids-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.json");
    let new = || Hub::new(&Options::default(), path.clone()).unwrap();
    let hub = new();
    hub.test();
    assert!(hub.webhooks().is_none() && hub.next_queued().is_none());
    hub.create_webhooks().unwrap();
    let ids = hub.webhooks().unwrap();
    assert!(ids[0].len() >= 32 && ids[1].len() >= 32 && ids[0][9..] != ids[1][14..]);
    hub.create_webhooks().unwrap();
    assert_eq!(hub.webhooks().unwrap(), ids);
    assert_eq!(new().webhooks().unwrap(), ids, "kept after a restart");
    hub.test();
    assert!(hub.next_queued().is_some());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn ignored_devices() {
    let hub = hub(&["10.9.0.0/16"]);
    let ignored = || hub.panel()["ignored"].to_string();
    assert_eq!(hub.panel()["configured"][0], "10.9.0.0/16");
    hub.command(
        br#"{"action":"ignore","ip":"10.0.0.1","minutes":60}"#,
        false,
    );
    hub.command(br#"{"action":"ignore","ip":"10.0.0.2","minutes":5}"#, false);
    hub.command(br#"{"action":"known","ip":"10.0.0.3"}"#, false);
    let list = r#"[{"ip":"10.0.0.1","minutes":60,"total":60},{"ip":"10.0.0.2","minutes":5,"total":5},{"ip":"10.0.0.3","minutes":null,"total":null}]"#;
    assert_eq!(ignored(), list, "the longest time left first, then always");
    // One device is listed once: "always" wins.
    hub.command(br#"{"action":"known","ip":"10.0.0.2"}"#, false);
    hub.command(br#"{"action":"ignore","ip":"10.0.0.3","minutes":5}"#, false);
    assert_eq!(ignored().matches("ip").count(), 3);
    for (n, left) in [(1, 2), (2, 1), (3, 0)] {
        let command = format!(r#"{{"action":"watch","ip":"10.0.0.{n}"}}"#);
        hub.command(command.as_bytes(), false);
        assert_eq!(ignored().matches("ip").count(), left);
        assert_eq!(see(&hub, &format!("10.0.0.{n}")), 1, "alerts are back");
    }
}

#[test]
fn pause_ends_by_itself() {
    let hub = hub(&[]);
    hub.command(br#"{"action":"pause","minutes":99999}"#, false);
    assert_eq!(hub.panel()["paused"], MAX_PAUSE);
    assert!(hub.summary()["paused_until"].is_string());
    assert_eq!(see(&hub, "10.0.0.1"), 0);
    assert_eq!(lock(&hub.state).total, 0);
    hub.command(br#"{"action":"resume"}"#, false);
    assert_eq!(see(&hub, "10.0.0.1"), 1);
    *lock(&hub.paused) = Some(End::after(0));
    assert_eq!(see(&hub, "10.0.0.2"), 1);
    assert!(hub.summary()["paused_until"].is_null());
}

#[test]
fn decoys_can_be_turned_off() {
    let hub = hub(&[]);
    hub.command(br#"{"action":"decoy","service":"ftp","on":false}"#, false);
    hub.command(br#"{"action":"decoy","service":"ftp","on":false}"#, false);
    assert!(!hub.decoy_on(Service::Ftp) && hub.decoy_on(Service::Http));
    assert_eq!(hub.summary()["decoys"]["ftp"], false);
    hub.command(br#"{"action":"clear"}"#, false);
    assert!(!hub.decoy_on(Service::Ftp), "clearing keeps the setup");
    hub.command(br#"{"action":"decoy","service":"ftp","on":true}"#, false);
    assert!(hub.decoy_on(Service::Ftp));
}

#[test]
fn less_protection_is_announced_when_asked_over_mqtt() {
    for lang in [Lang::Fr, Lang::En] {
        let options = Options {
            language: Some(lang),
            webhook_id: Some("x".into()),
            ..Options::default()
        };
        let hub = Hub::new(&options, "/nonexistent/s.json".into()).unwrap();
        let told = |command: &str, remote| {
            hub.command(command.as_bytes(), remote);
            let events = std::iter::from_fn(|| hub.next_queued());
            events.map(|e| e.message).collect::<Vec<_>>()
        };
        let off = r#"{"action":"decoy","service":"ftp","on":false}"#;
        for command in [
            r#"{"action":"pause","minutes":5}"#,
            off,
            r#"{"action":"clear"}"#,
        ] {
            let messages = told(command, true);
            assert!(messages.len() == 1 && messages[0].contains("MQTT"));
            assert!(told(command, false).is_empty(), "the panel needs no alert");
        }
        assert!(told(off, true).is_empty(), "already off");
        assert_eq!(hub.panel()["summary"]["total"], 0);
    }
}

#[test]
fn full_lists_are_reported() {
    let hub = hub(&[]);
    let run = |json: String| {
        let value: Value = serde_json::from_str(&json).unwrap();
        hub.run(Command::deserialize(&value).unwrap(), true)
    };
    let command = |action: &str, n: usize| {
        let ip = IpAddr::V4((n as u32).into());
        format!(r#"{{"action":"{action}","ip":"{ip}","minutes":5}}"#)
    };
    for action in ["ignore", "ignore_always"] {
        for n in 0..256 {
            run(command(action, n)).unwrap();
        }
        assert!(run(command(action, 256)).is_err());
        run(command(action, 1)).unwrap();
        run(r#"{"action":"forget"}"#.into()).unwrap();
    }
}

#[test]
fn language_of_home_assistant() {
    let hub = hub(&[]);
    let title = || {
        hub.test();
        hub.next_queued().unwrap().title
    };
    assert_eq!(
        title(),
        "Miellat: test",
        "English until Home Assistant is known"
    );
    hub.command(br#"{"action":"language","language":"fr"}"#, false);
    assert_eq!(title(), "Miellat : test");
    hub.command(br#"{"action":"clear"}"#, false);
    assert_eq!(
        hub.panel()["language"],
        "fr",
        "kept when alerts are cleared"
    );
    assert_eq!(hub.panel()["forced"], false);
    let options = Options {
        language: Some(Lang::En),
        ..Options::default()
    };
    let hub = Hub::new(&options, "/nonexistent/s.json".into()).unwrap();
    hub.command(br#"{"action":"language","language":"fr"}"#, false);
    assert_eq!(hub.panel()["language"], "en", "the option wins");
}

#[test]
fn the_fake_password_is_different_in_each_home_and_kept() {
    let dir = std::env::temp_dir().join(format!("miellat-bait-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let new = |file| Hub::new(&Options::default(), dir.join(file)).unwrap();
    let bait = new("a.json").bait("/.env").unwrap();
    assert!(bait.len() >= 14, "{bait}");
    assert_eq!(
        new("a.json").bait("/.env").unwrap(),
        bait,
        "kept after a restart"
    );
    assert_ne!(new("b.json").bait("/.env").unwrap(), bait);
    let hub = new("a.json");
    assert!(!hub.panel().to_string().contains(&bait), "shown nowhere");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn only_watched_devices_are_slowed_down() {
    let ip: IpAddr = "192.168.1.1".parse().unwrap();
    let insist = |hub: &Hub| {
        for _ in 0..20 {
            hub.observe(ip, Service::Ftp, Kind::Connection, None, None);
        }
    };
    let watching = hub(&[]);
    insist(&watching);
    assert_eq!(watching.slowness(ip), 5);
    watching.command(br#"{"action":"pause","minutes":5}"#, false);
    assert_eq!(watching.slowness(ip), 0);
    watching.command(br#"{"action":"resume"}"#, false);
    watching.command(br#"{"action":"known","ip":"192.168.1.1"}"#, false);
    assert_eq!(watching.slowness(ip), 0);
    let options = Options {
        slow_down: false,
        ..Options::default()
    };
    let off = Hub::new(&options, "/nonexistent/s.json".into()).unwrap();
    insist(&off);
    assert_eq!(off.slowness(ip), 0);
}

#[test]
fn grouped_events_keep_the_threat_up() {
    let hub = hub(&[]);
    see(&hub, "192.168.1.1");
    lock(&hub.state).touched = Some(0);
    assert_eq!(hub.panel()["summary"]["threat"], "calm");
    assert_eq!(see(&hub, "192.168.1.1"), 0, "grouped");
    assert_eq!(hub.panel()["summary"]["threat"], "suspicious");
}

#[test]
fn the_same_username_from_two_devices() {
    let hub = hub(&[]);
    let mut kinds = Vec::new();
    for ip in ["192.168.1.1", "192.168.1.2"] {
        let user = Some("bob".into());
        hub.observe(
            ip.parse().unwrap(),
            Service::Ftp,
            Kind::LoginAttempt,
            user,
            None,
        );
        kinds.extend(std::iter::from_fn(|| hub.next_queued()).map(|e| (e.kind, e.username)));
    }
    let bob = Some("bob".to_string());
    let expected = [Kind::LoginAttempt, Kind::LoginAttempt, Kind::Spread];
    assert_eq!(kinds, expected.map(|kind| (kind, bob.clone())));
}

#[test]
fn traps_are_created_and_removed() {
    let hub = hub(&[]);
    let run = |name: &str, action: &str| {
        let command: Command =
            serde_json::from_value(json!({"action": action, "name": name})).unwrap();
        hub.run(command, true)
    };
    run("Cloud", "trap").unwrap();
    let trap = lock(&hub.state).traps["Cloud"].clone();
    assert_eq!(hub.trap(&trap.token).as_deref(), Some("Cloud"));
    assert_eq!(hub.stolen(&trap.password).as_deref(), Some("Cloud"));
    assert_eq!(
        hub.stolen(&hub.bait("/.env").unwrap()).as_deref(),
        Some("/.env")
    );
    assert_eq!((hub.stolen(""), hub.trap("")), (None, None));
    assert!(run("Cloud", "trap").is_err() && run(" ", "trap").is_err());
    assert!(
        !hub.summary().to_string().contains(&trap.password),
        "not sent over MQTT"
    );
    run("Cloud", "untrap").unwrap();
    let told = hub.next_queued().unwrap();
    assert!(told.kind == Kind::Setting && told.message.contains("Cloud"));
    assert!(run("Cloud", "untrap").is_err() && hub.trap(&trap.token).is_none());
    for n in 0..MAX_TRAPS {
        run(&n.to_string(), "trap").unwrap();
    }
    assert!(run("more", "trap").is_err());
}

#[test]
fn alerts_reach_a_syslog_server() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let new = |address: &str| {
        let options = Options {
            syslog_server: Some(address.into()),
            ..Options::default()
        };
        Hub::new(&options, "/nonexistent/s.json".into()).unwrap()
    };
    let hub = new(&server.local_addr().unwrap().to_string());
    let receive = || {
        let mut data = [0; 2048];
        let size = server.recv(&mut data).unwrap();
        String::from_utf8_lossy(&data[..size]).into_owned()
    };
    hub.test();
    let line = receive();
    assert!(
        line.starts_with("<38>1 20") && line.contains(r#""event_type":"test""#),
        "{line}"
    );
    let ip = "192.168.1.1".parse().unwrap();
    for (kind, level) in [
        (Kind::Connection, "<37>"),
        (Kind::TrapPath, "<36>"),
        (Kind::WebAttack, "<34>"),
    ] {
        hub.observe(ip, Service::Http, kind, None, None);
        assert!(receive().starts_with(level));
    }
    assert!(new("127.0.0.1").syslog.is_some(), "usual port");
    assert!(
        new("not an address:x").syslog.is_none(),
        "the app starts anyway"
    );
    assert!(new("").syslog.is_none());
}

#[test]
fn alerts_of_a_device_make_one_incident() {
    let hub = hub(&[]);
    let raise = |ip: &str, kind| {
        hub.observe(ip.parse().unwrap(), Service::Ftp, kind, None, None);
        hub.next_queued().unwrap().incident.unwrap()
    };
    let first = raise("10.0.0.1", Kind::Connection);
    assert_eq!(first.text, "1 alerts in 1 min: suspicious connection");
    let second = raise("10.0.0.1", Kind::TrapPath);
    assert_eq!((second.id, second.alerts), (first.id, 2));
    assert!(
        second
            .text
            .ends_with("suspicious connection, trap page requested")
    );
    assert_ne!(raise("10.0.0.2", Kind::Connection).id, first.id);
    // Quiet for long enough: another incident starts.
    let long_ago = Instant::now().checked_sub(INCIDENT).unwrap();
    for current in lock(&hub.incidents).values_mut() {
        current.last = long_ago;
    }
    hub.command(br#"{"action":"language","language":"fr"}"#, false);
    let later = raise("10.0.0.1", Kind::WebAttack);
    assert!(later.id > second.id && later.alerts == 1);
    assert_eq!(later.text, "1 alertes en 1 min : attaque web");
}

#[test]
fn nothing_is_kept_from_ignored_devices() {
    let hub = hub(&["10.0.0.1"]);
    let ip = |text: &str| text.parse().unwrap();
    hub.keep(ip("10.0.0.1"), Service::Ftp, &["PWD".into()]);
    hub.keep(ip("10.0.0.2"), Service::Ftp, &[]);
    assert!(lock(&hub.state).sessions.is_empty());
    hub.keep(ip("10.0.0.2"), Service::Ftp, &["PWD".into()]);
    assert_eq!(lock(&hub.state).sessions.len(), 1);
}

/// The answer of an automation that isolates any device.
const READY: &[u8] = br#"{"action":"ready","id":"automation.cut","kind":"tplink","macs":null}"#;
const CAMERA: &str = "02:00:5E:10:00:57";

/// A home with a router, Home Assistant, a phone and a camera.
fn at_home() -> Arc<Hub> {
    let hub = hub(&[]);
    let place =
        br#"{"action":"place","address":"192.168.1.2/24","gateway":"192.168.1.1","offset":60}"#;
    hub.command(place, false);
    let hosts = json!({"action": "hosts", "hosts": [
        {"ip": "192.168.1.1", "name": "Router", "mac": "02:00:5E:10:00:01"},
        {"ip": "192.168.1.20", "name": "Phone", "mac": "02:00:5E:10:00:20", "phone": true},
        {"ip": "192.168.1.21", "name": "", "mac": "02:00:5E:10:00:20"},
        {"ip": "192.168.1.57", "name": "Camera", "mac": CAMERA},
        {"ip": "192.168.1.58", "name": "No MAC"},
        {"ip": "192.168.1.59", "name": "", "mac": "02:00:5E:10:00:59"},
    ]});
    hub.command(hosts.to_string().as_bytes(), false);
    hub.command(hosts.to_string().as_bytes(), false);
    hub
}

fn guards(hub: &Hub) -> Value {
    let devices = hub.network();
    let pair = |d: &Value| (d["ip"].as_str().unwrap().to_string(), d["guard"].clone());
    devices.as_array().unwrap().iter().map(pair).collect()
}

fn refused(hub: &Hub, order: Value, remote: bool) -> String {
    let command = Command::deserialize(&order).unwrap();
    let before = lock(&hub.state).defense.isolated.len();
    hub.command(order.to_string().as_bytes(), remote);
    assert_eq!(lock(&hub.state).defense.isolated.len(), before);
    hub.run(command, remote).err().unwrap_or_default()
}

#[test]
fn some_devices_are_never_isolated() {
    let hub = at_home();
    hub.set_viewers(vec![
        "192.168.1.58".parse().unwrap(),
        "::1".parse().unwrap(),
    ]);
    let expected = json!({"192.168.1.1": "router", "192.168.1.20": "phone",
        "192.168.1.21": "phone", "192.168.1.57": null, "192.168.1.58": "viewer",
        "192.168.1.59": null});
    assert_eq!(guards(&hub), expected);
    let state = lock(&hub.state);
    assert_eq!(
        hub.guard(&state, Ipv4Addr::new(192, 168, 1, 2)),
        Some("home")
    );
    drop(state);
    hub.command(
        br#"{"action":"protect","ip":"192.168.1.57","on":true}"#,
        false,
    );
    assert_eq!(guards(&hub)["192.168.1.57"], "chosen");
    hub.command(
        br#"{"action":"protect","ip":"192.168.1.57","on":false}"#,
        false,
    );
    assert!(guards(&hub)["192.168.1.57"].is_null());
    let unknown = json!({"action": "protect", "ip": "192.168.1.58", "on": true});
    assert!(refused(&hub, unknown, false).contains("not known"));
}

#[test]
fn isolating_needs_everything_to_be_right() {
    let hub = at_home();
    let order =
        |ip: &str, mac: &str| json!({"action": "isolate", "ip": ip, "mac": mac, "minutes": 60});
    let camera = order("192.168.1.57", CAMERA);
    assert!(refused(&hub, camera.clone(), false).contains("MQTT"));
    hub.online.store(true, Relaxed);
    assert!(refused(&hub, camera.clone(), false).contains("no automation"));
    hub.command(READY, true);
    hub.command(READY, true);
    assert_eq!(hub.panel()["defense"]["ready"], true);
    let phone = order("192.168.1.20", "02:00:5E:10:00:20");
    assert!(refused(&hub, phone, false).contains("protected"));
    for (ip, mac) in [
        ("192.168.1.57", "02:00:5E:10:00:58"),
        ("192.168.1.58", CAMERA),
        ("192.168.1.58", ""),
    ] {
        assert!(refused(&hub, order(ip, mac), false).contains("changed"));
    }
    // Whoever reaches the broker cannot cut a device off.
    hub.command(camera.to_string().as_bytes(), true);
    assert!(lock(&hub.state).defense.isolated.is_empty());

    hub.command(camera.to_string().as_bytes(), false);
    assert_eq!(
        hub.panel()["defense"]["isolated"]["192.168.1.57"]["phase"],
        "asked"
    );
    assert!(refused(&hub, camera.clone(), false).contains("already"));
    hub.command(
        br#"{"action":"isolated","id":"automation.cut","ip":"192.168.1.57","on":true}"#,
        true,
    );
    assert_eq!(
        hub.panel()["defense"]["isolated"]["192.168.1.57"]["phase"],
        "isolated"
    );
    assert_eq!(hub.panel()["summary"]["isolated"][0], "192.168.1.57");

    // Restored from the broker: the phone is told.
    while hub.next_queued().is_some() {}
    let restore = json!({"action": "restore", "ip": "192.168.1.57"});
    hub.command(restore.to_string().as_bytes(), true);
    assert_eq!(hub.next_queued().unwrap().kind, Kind::Setting);
    hub.command(
        br#"{"action":"isolated","id":"automation.cut","ip":"192.168.1.57","on":false}"#,
        true,
    );
    assert!(refused(&hub, restore, false).contains("not isolated"));
    // The order arrives after the end: nothing to send.
    hub.order(&Order {
        ip: Ipv4Addr::new(192, 168, 1, 57),
        isolate: false,
    });

    // Without a name, the address does.
    let unnamed = order("192.168.1.59", "02-00-5e-10-00-59");
    hub.command(unnamed.to_string().as_bytes(), false);
    let isolated = &hub.panel()["defense"]["isolated"];
    assert_eq!(isolated["192.168.1.59"]["name"], "192.168.1.59");
    assert_eq!(isolated["192.168.1.59"]["mac"], "02:00:5E:10:00:59");

    let mut state = lock(&hub.state);
    for i in 0..MAX_ISOLATED as u32 {
        let ip = Ipv4Addr::from_bits(i);
        state.defense.isolate(
            0,
            ip,
            String::new(),
            String::new(),
            None,
            false,
            String::new(),
        );
    }
    drop(state);
    assert!(refused(&hub, camera, false).contains("too many"));
}

#[test]
fn a_device_that_does_not_come_back_is_told() {
    for (language, words) in [(Lang::Fr, "rétabli"), (Lang::En, "restored")] {
        let hub = at_home();
        lock(&hub.state).language = Some(language);
        hub.defend();
        let ip = Ipv4Addr::new(192, 168, 1, 57);
        let mac = CAMERA.to_string();
        lock(&hub.state).defense.isolate(
            0,
            ip,
            mac,
            "Camera".into(),
            Some(1),
            false,
            String::new(),
        );
        hub.defend();
        assert_eq!(
            hub.panel()["defense"]["isolated"]["192.168.1.57"]["phase"],
            "asked"
        );
        hub.online.store(true, Relaxed);
        (0..30).for_each(|_| hub.defend());
        assert_eq!(
            hub.panel()["defense"]["isolated"]["192.168.1.57"]["phase"],
            "stuck"
        );
        assert!(hub.next_queued().unwrap().message.contains(words));
        assert!(hub.next_queued().is_none());
    }
}

#[test]
fn every_decoy_is_turned_on_at_once() {
    let hub = at_home();
    let on = |hub: &Hub| {
        let panel = hub.panel();
        let decoys = panel["summary"]["decoys"].as_object().unwrap().clone();
        decoys.values().filter(|on| **on == true).count()
    };
    let all = on(&hub);
    for service in ["ftp", "ssh"] {
        let order = json!({"action": "decoy", "service": service, "on": false});
        hub.command(order.to_string().as_bytes(), false);
    }
    assert_eq!(on(&hub), all - 2);
    hub.command(br#"{"action":"all_decoys"}"#, false);
    assert_eq!(on(&hub), all);
}

#[test]
fn phone_notifications_are_no_longer_offered() {
    let hub = at_home();
    let order = |on: bool| json!({"action": "no_phone", "on": on}).to_string();
    assert_eq!(hub.panel()["no_phone"], false);
    hub.command(order(true).as_bytes(), true);
    assert_eq!(hub.panel()["no_phone"], false, "only from the panel");
    hub.command(order(true).as_bytes(), false);
    hub.command(br#"{"action":"clear"}"#, false);
    assert_eq!(
        hub.panel()["no_phone"],
        true,
        "kept when alerts are cleared"
    );
    hub.command(order(false).as_bytes(), false);
    assert_eq!(hub.panel()["no_phone"], false);
}

#[test]
fn new_devices_are_told_when_asked() {
    let hub = at_home();
    assert!(hub.expects(Ipv4Addr::new(192, 168, 1, 57)));
    hub.scan_start(2);
    hub.scan_step();
    assert_eq!(hub.panel()["network"]["scanning"], json!([1, 2]));
    let found = |last: u8| (Ipv4Addr::new(192, 168, 1, last), vec![80]);
    hub.scan_end(vec![found(1)], true);
    hub.scan_end(vec![found(100)], true);
    assert!(hub.next_queued().is_none(), "off by default");
    for order in ["tell_new", "nightly"] {
        let order = json!({"action": order, "on": true});
        hub.command(order.to_string().as_bytes(), false);
    }
    assert_eq!(hub.panel()["network"]["nightly"], true);
    std::thread::sleep(Duration::from_millis(1100));
    hub.scan_end(vec![found(57), found(101)], true);
    let event = hub.next_queued().unwrap();
    assert_eq!(event.kind, Kind::NewDevice);
    assert_eq!(event.message, "Camera (192.168.1.57), 192.168.1.101");
    std::thread::sleep(Duration::from_millis(1100));
    hub.scan_end((110..120).map(found).collect(), true);
    assert!(
        hub.next_queued()
            .unwrap()
            .message
            .ends_with("192.168.1.114…")
    );

    assert_eq!(hub.panel()["network"]["to_check"], 13);
    let accept = |ip: &str| json!({"action": "accept", "ip": ip, "on": true});
    hub.command(accept("192.168.1.101").to_string().as_bytes(), false);
    assert_eq!(hub.panel()["summary"]["to_check"], 12);
    assert!(refused(&hub, accept("192.168.1.200"), false).contains("unknown"));
    hub.command(br#"{"action":"forget_network"}"#, false);
    assert_eq!(hub.network(), json!([]));
}

#[test]
fn settling_traps_and_clearing() {
    let hub = at_home();
    hub.command(br#"{"action":"settle","ip":"10.0.0.1"}"#, false);
    assert!(hub.panel()["defense"]["settled"]["10.0.0.1"].is_u64());
    hub.command(br#"{"action":"trap","name":"NAS"}"#, false);
    hub.command(br#"{"action":"seen","name":"NAS"}"#, false);
    assert!(hub.panel()["traps"]["NAS"]["seen"].is_u64());
    let other = json!({"action": "seen", "name": "other"});
    assert!(refused(&hub, other, false).contains("unknown"));
    hub.command(br#"{"action":"check"}"#, false);
    hub.command(br#"{"action":"clear"}"#, false);
    let panel = hub.panel();
    assert_eq!(panel["defense"]["settled"], json!({}));
    assert_eq!(panel["network"]["ready"], true);
}

fn auto(hub: &Hub, order: &str) {
    hub.command(order.as_bytes(), false);
}

fn attack(hub: &Hub, ip: &str, service: Service, kind: Kind) {
    hub.observe(ip.parse().unwrap(), service, kind, None, None);
}

#[test]
fn devices_are_isolated_by_themselves_when_asked() {
    let hub = at_home();
    hub.online.store(true, Relaxed);
    hub.command(READY, true);
    let isolated = |ip: &str| hub.panel()["defense"]["isolated"][ip].clone();
    let camera = "192.168.1.57";

    // Never without the user's choice, which only the panel can give.
    attack(&hub, camera, Service::Ftp, Kind::Malware);
    assert!(isolated(camera).is_null());
    let order = json!({"action": "auto_isolate", "on": true}).to_string();
    hub.command(order.as_bytes(), true);
    assert_eq!(hub.panel()["defense"]["auto"], false);
    auto(&hub, &order);
    assert_eq!(hub.panel()["defense"]["auto"], true);

    // A level that does not isolate, a forged address, a protected or unknown device: nothing.
    auto(
        &hub,
        r#"{"action":"auto_lasts","level":"high","minutes":0}"#,
    );
    attack(&hub, camera, Service::Telnet, Kind::LoginAttempt);
    attack(&hub, camera, Service::Snmp, Kind::Malware);
    attack(&hub, "192.168.1.1", Service::Telnet, Kind::Malware);
    attack(&hub, "192.168.1.58", Service::Telnet, Kind::Malware);
    attack(&hub, "fd00::1", Service::Telnet, Kind::Malware);
    assert!(lock(&hub.state).defense.isolated.is_empty());

    // Critical: until the user decides, and the phone is told.
    while hub.next_queued().is_some() {}
    attack(&hub, camera, Service::Telnet, Kind::Malware);
    assert!(isolated(camera)["until"].is_null());
    assert_eq!(isolated(camera)["auto"], true);
    assert_eq!(hub.next_queued().unwrap().kind, Kind::Malware);
    let told = hub.next_queued().unwrap();
    assert_eq!(told.kind, Kind::Isolation);
    assert!(told.message.contains("Camera (192.168.1.57)"));

    // The slightest contact, in the language of the user.
    auto(&hub, r#"{"action":"language","language":"fr"}"#);
    while hub.next_queued().is_some() {}
    let other = "192.168.1.59";
    attack(&hub, other, Service::Smb, Kind::Connection);
    assert_eq!(isolated(other)["minutes"], 24 * 60);
    let told: Vec<_> = std::iter::from_fn(|| hub.next_queued()).collect();
    assert!(
        told.iter()
            .any(|event| event.message.contains("automatique"))
    );
    auto(&hub, r#"{"action":"auto_isolate","on":false}"#);
    assert_eq!(hub.panel()["defense"]["auto"], false);
}

#[test]
fn each_level_isolates_for_its_own_time() {
    let hub = at_home();
    hub.online.store(true, Relaxed);
    hub.command(READY, true);
    let isolated = |ip: &str| hub.panel()["defense"]["isolated"][ip].clone();
    let lasts = || hub.panel()["defense"]["lasts"].clone();
    let set = |level: &str, minutes: Value| json!({"action": "auto_lasts", "level": level, "minutes": minutes});
    assert_eq!(
        lasts(),
        json!({"low": 24 * 60, "high": 7 * 24 * 60, "critical": null})
    );

    // Only the panel can change it, for a level that isolates, and for a week at most.
    hub.command(set("critical", json!(1)).to_string().as_bytes(), true);
    assert!(lasts()["critical"].is_null());
    assert!(refused(&hub, set("info", json!(60)), false).contains("level"));
    auto(&hub, &set("low", json!(1)).to_string());
    auto(&hub, &set("high", json!(360)).to_string());
    auto(&hub, &set("critical", json!(999_999)).to_string());
    assert_eq!(
        lasts(),
        json!({"low": 1, "high": 360, "critical": 7 * 24 * 60})
    );

    // A more serious alert makes it longer. The others change nothing.
    auto(&hub, r#"{"action":"auto_isolate","on":true}"#);
    let camera = "192.168.1.57";
    for (kind, minutes) in [
        (Kind::Connection, 1),
        (Kind::LoginAttempt, 360),
        (Kind::Connection, 360),
        (Kind::Malware, 7 * 24 * 60),
        (Kind::LoginAttempt, 7 * 24 * 60),
    ] {
        attack(&hub, camera, Service::Telnet, kind);
        assert_eq!(isolated(camera)["minutes"], minutes);
        let (since, until) = (&isolated(camera)["since"], &isolated(camera)["until"]);
        let length = until.as_u64().unwrap() - since.as_u64().unwrap();
        assert!((minutes * 60..minutes * 60 + 5).contains(&length));
    }

    // A level that does not isolate leaves what is already isolated as it is.
    auto(&hub, &set("critical", json!(0)).to_string());
    attack(&hub, camera, Service::Telnet, Kind::Malware);
    assert_eq!(isolated(camera)["minutes"], 7 * 24 * 60);
    auto(&hub, &set("critical", json!(60)).to_string());

    // Until the user decides: nothing shortens it.
    auto(&hub, &set("low", Value::Null).to_string());
    let other = "192.168.1.59";
    attack(&hub, other, Service::Telnet, Kind::Connection);
    attack(&hub, other, Service::Telnet, Kind::Malware);
    assert!(isolated(other)["until"].is_null());
}

#[test]
fn a_choice_of_the_user_is_not_extended() {
    let hub = at_home();
    let ip = Ipv4Addr::new(192, 168, 1, 57);
    let mut state = lock(&hub.state);
    let mac = CAMERA.to_string();
    state
        .defense
        .isolate(0, ip, mac, "Camera".into(), Some(5), false, String::new());
    state.defense.hold(0, ip, None);
    assert_eq!(state.defense.isolated[&ip].minutes, Some(5));
}

#[test]
fn notifications_are_kept_and_read() {
    let hub = at_home();
    let inbox = || hub.panel()["inbox"].clone();
    assert!(inbox()["read"].as_u64().is_some());
    assert!(inbox()["newest"].is_null());
    // Alerts have their own list.
    see(&hub, "192.168.1.57");
    assert_eq!(hub.notices(), json!([]));
    hub.test();
    assert_eq!(hub.notices()[0]["event_type"], "test");
    let key = inbox()["newest"][0].as_str().unwrap().to_string();
    assert!(key.ends_with("|test|"));

    let read = |key: Value| json!({"action": "read", "key": key}).to_string();
    auto(&hub, &read(json!(key)));
    auto(&hub, &read(json!(key)));
    assert_eq!(inbox()["read_too"], json!([key]));
    // Not from the broker: an intruder could hide what was sent.
    hub.command(read(Value::Null).as_bytes(), true);
    auto(&hub, &read(json!("x".repeat(101))));
    assert_eq!(inbox()["read_too"], json!([key]));
    (0..300).for_each(|n| auto(&hub, &read(json!(n.to_string()))));
    assert_eq!(inbox()["read_too"].as_array().unwrap().len(), 200);
    auto(&hub, &read(Value::Null));
    assert_eq!(inbox()["read_too"], json!([]));
    (0..60).for_each(|_| hub.test());
    assert_eq!(hub.notices().as_array().unwrap().len(), 50);

    // Without an answer from Home Assistant.
    lock(&hub.state).linked = true;
    hub.test();
    assert_eq!(inbox()["waiting"], json!([]));
    for alert in lock(&hub.waiting).iter_mut() {
        alert.since = Instant::now().checked_sub(LATE).unwrap();
    }
    assert!(inbox()["waiting"][0].as_str().unwrap().ends_with("|test|"));
    assert_eq!(hub.panel()["late"], true);
    auto(&hub, r#"{"action":"clear"}"#);
    assert_eq!(hub.notices(), json!([]));
    assert!(inbox()["read"].as_u64().is_some());
}

/// The newest action: what, by whom, which device, name, number, on or off.
fn newest(hub: &Hub) -> Value {
    let act = hub.acts()[0].clone();
    json!([
        act["what"],
        act["by"],
        act["ip"],
        act["name"],
        act["count"],
        act["on"]
    ])
}

#[test]
fn what_is_done_is_kept() {
    let hub = at_home();
    hub.scan_end(vec![(Ipv4Addr::new(192, 168, 1, 57), vec![80])], false);
    assert_eq!(
        newest(&hub),
        json!(["scan", "miellat", null, null, 1, null])
    );
    let (ip, other) = ("192.168.1.57", "192.168.1.58");
    let same = json!({"action": "watch", "ip": other});
    auto(&hub, &same.to_string());
    for (order, expected) in [
        (
            json!({"action": "ignore", "ip": ip, "minutes": 60}),
            json!(["ignored", "panel", ip, "Camera", 60, null]),
        ),
        (
            json!({"action": "watch", "ip": ip}),
            json!(["watched", "panel", ip, "Camera", null, null]),
        ),
        (
            json!({"action": "known", "ip": "fd00::1"}),
            json!(["ignored", "panel", "fd00::1", null, null, null]),
        ),
        (
            json!({"action": "forget"}),
            json!(["unignored", "panel", null, null, null, null]),
        ),
        (
            json!({"action": "pause", "minutes": 60}),
            json!(["paused", "panel", null, null, 60, null]),
        ),
        (
            json!({"action": "resume"}),
            json!(["resumed", "panel", null, null, null, null]),
        ),
        (
            json!({"action": "decoy", "service": "ftp", "on": false}),
            json!(["decoy", "panel", null, "ftp", null, false]),
        ),
        (
            json!({"action": "all_decoys"}),
            json!(["decoys", "panel", null, null, null, null]),
        ),
        (
            json!({"action": "trap", "name": "Note"}),
            json!(["trap", "panel", null, "Note", null, true]),
        ),
        (
            json!({"action": "untrap", "name": "Note"}),
            json!(["trap", "panel", null, "Note", null, false]),
        ),
        (
            json!({"action": "nightly", "on": true}),
            json!(["nightly", "panel", null, null, null, true]),
        ),
        (
            json!({"action": "tell_new", "on": true}),
            json!(["tell_new", "panel", null, null, null, true]),
        ),
        (
            json!({"action": "no_phone", "on": true}),
            json!(["no_phone", "panel", null, null, null, true]),
        ),
        (
            json!({"action": "accept", "ip": ip, "port": 80, "on": true}),
            json!(["accepted", "panel", ip, "Camera", 80, true]),
        ),
        (
            json!({"action": "auto_isolate", "on": true}),
            json!(["auto", "panel", null, null, null, true]),
        ),
        (
            json!({"action": "auto_isolate", "on": false}),
            json!(["auto", "panel", null, null, null, false]),
        ),
        (
            json!({"action": "auto_lasts", "level": "high", "minutes": 1440}),
            json!(["lasts", "panel", null, "high", 1440, null]),
        ),
        (
            json!({"action": "auto_lasts", "level": "high"}),
            json!(["lasts", "panel", null, "high", null, null]),
        ),
        (
            json!({"action": "protect", "ip": ip, "on": true}),
            json!(["protected", "panel", ip, "Camera", null, true]),
        ),
        (
            json!({"action": "protect", "ip": ip, "on": false}),
            json!(["protected", "panel", ip, "Camera", null, false]),
        ),
        (
            json!({"action": "clear"}),
            json!(["cleared", "panel", null, null, null, null]),
        ),
        (
            json!({"action": "forget_network"}),
            json!(["forgotten", "panel", null, null, null, null]),
        ),
    ] {
        auto(&hub, &order.to_string());
        assert_eq!(newest(&hub), expected);
    }
    // Nothing was lost when the alerts were cleared, and nothing is said that changed nothing.
    let acted = || hub.panel()["inbox"]["acted"].clone();
    assert_eq!(hub.acts().as_array().unwrap().len(), 23);
    assert_eq!(acted(), 23);
    for order in [
        json!({"action": "forget"}),
        json!({"action": "watch", "ip": other}),
        json!({"action": "resume"}),
        json!({"action": "all_decoys"}),
        json!({"action": "decoy", "service": "ftp", "on": true}),
        json!({"action": "nightly", "on": true}),
        json!({"action": "auto_isolate", "on": false}),
        json!({"action": "auto_lasts", "level": "critical"}),
        json!({"action": "language", "language": "fr"}),
    ] {
        auto(&hub, &order.to_string());
    }
    assert_eq!(acted(), 23);
}

#[test]
fn who_did_it_is_told() {
    let hub = at_home();
    hub.online.store(true, Relaxed);
    hub.command(READY, true);
    let ip = "192.168.1.57";
    let isolated = |on: bool| {
        json!({"action": "isolated", "id": "automation.cut", "ip": ip, "on": on}).to_string()
    };
    auto(
        &hub,
        &json!({"action": "isolate", "ip": ip, "mac": CAMERA, "minutes": 60}).to_string(),
    );
    assert_eq!(hub.acts(), json!([]), "not before it is done");
    hub.command(isolated(true).as_bytes(), true);
    assert_eq!(
        newest(&hub),
        json!(["isolated", "panel", ip, "Camera", 60, null])
    );
    let restore = json!({"action": "restore", "ip": ip}).to_string();
    hub.command(restore.as_bytes(), true);
    hub.command(isolated(false).as_bytes(), true);
    assert_eq!(
        newest(&hub),
        json!(["restored", "home", ip, "Camera", null, null])
    );

    // Decided by Miellat, and never confirmed.
    lock(&hub.state).defense.isolate(
        unix_now(),
        Ipv4Addr::new(192, 168, 1, 57),
        CAMERA.into(),
        "Camera".into(),
        None,
        true,
        String::new(),
    );
    (0..10).for_each(|_| hub.defend());
    assert_eq!(
        newest(&hub),
        json!(["failed", "miellat", ip, "Camera", null, null])
    );

    hub.command(br#"{"action":"scan"}"#, true);
    hub.scan_end(vec![], true);
    assert_eq!(newest(&hub), json!(["scan", "home", null, null, 0, null]));

    for _ in 0..150 {
        auto(&hub, r#"{"action":"pause","minutes":5}"#);
        auto(&hub, r#"{"action":"resume"}"#);
    }
    assert_eq!(hub.acts().as_array().unwrap().len(), 200);
}

/// Every message sent to the phone.
fn messages(hub: &Hub) -> Vec<String> {
    std::iter::from_fn(|| hub.next_queued())
        .map(|event| event.message)
        .collect()
}

#[test]
fn a_device_that_no_automation_can_isolate_is_told() {
    for (language, words) in [("fr", "n'a pas été isolé"), ("en", "was not isolated")] {
        let hub = at_home();
        auto(
            &hub,
            &json!({"action": "language", "language": language}).to_string(),
        );
        hub.online.store(true, Relaxed);
        // A plug for another device.
        hub.command(
            br#"{"action":"ready","id":"automation.cut","kind":"plug","macs":["02:00:5E:10:00:99"]}"#,
            true,
        );
        let camera =
            json!({"action": "isolate", "ip": "192.168.1.57", "mac": CAMERA, "minutes": 60});
        assert!(refused(&hub, camera, false).contains("this device"));
        auto(&hub, r#"{"action":"auto_isolate","on":true}"#);
        messages(&hub);
        // Neither the router nor an unknown device could have been.
        for ip in ["192.168.1.1", "192.168.1.58"] {
            attack(&hub, ip, Service::Telnet, Kind::Malware);
        }
        assert!(!messages(&hub).iter().any(|text| text.contains(words)));
        attack(&hub, "192.168.1.57", Service::Telnet, Kind::Malware);
        attack(&hub, "192.168.1.57", Service::Ftp, Kind::Malware);
        let told = messages(&hub);
        let told: Vec<_> = told.iter().filter(|text| text.contains(words)).collect();
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains("Camera (192.168.1.57)"));
    }
}

#[test]
fn an_automatic_isolation_without_an_answer_is_told() {
    for (language, words) in [("fr", "peut-être pas isolé"), ("en", "may not be isolated")] {
        let hub = at_home();
        auto(
            &hub,
            &json!({"action": "language", "language": language}).to_string(),
        );
        hub.online.store(true, Relaxed);
        hub.command(READY, true);
        auto(&hub, r#"{"action":"auto_isolate","on":true}"#);
        attack(&hub, "192.168.1.57", Service::Telnet, Kind::Malware);
        messages(&hub);
        (0..10).for_each(|_| hub.defend());
        let told = messages(&hub);
        assert!(told.len() == 1 && told[0].contains(words), "{told:?}");
        // Asked from the panel, where it is shown: no message.
        hub.command(
            br#"{"action":"isolate","ip":"192.168.1.59","mac":"02:00:5E:10:00:59"}"#,
            false,
        );
        (0..10).for_each(|_| hub.defend());
        let phase = hub.panel()["defense"]["isolated"]["192.168.1.59"]["phase"].clone();
        assert_eq!((phase, messages(&hub).len()), (json!("failed"), 0));
    }
}

#[test]
fn an_automation_is_tried_by_the_user() {
    let hub = at_home();
    hub.online.store(true, Relaxed);
    hub.command(READY, true);
    hub.command(
        br#"{"action":"ready","id":"automation.wifi","kind":"wifi","macs":null,"shared":true}"#,
        true,
    );
    let tried = json!({"action": "tried", "way": "automation.wifi"});
    hub.command(tried.to_string().as_bytes(), true);
    assert!(hub.panel()["defense"]["ways"]["automation.wifi"]["tested"].is_null());
    hub.command(tried.to_string().as_bytes(), false);
    let panel = hub.panel();
    assert!(panel["defense"]["ways"]["automation.wifi"]["tested"].is_u64());
    assert!(panel["defense"]["ways"]["automation.cut"]["tested"].is_null());
    let gone = json!({"action": "tried", "way": "automation.gone"});
    assert!(refused(&hub, gone, false).contains("unknown"));
    let forged = json!({"action": "ready", "id": "x", "kind": "plug", "macs": null});
    assert!(refused(&hub, forged, true).contains("not an automation"));

    // Chosen for the trial, although the router comes first.
    let order = json!({"action": "isolate", "ip": "192.168.1.57", "mac": CAMERA,
        "minutes": 5, "way": "automation.wifi"});
    hub.command(order.to_string().as_bytes(), false);
    let way = |hub: &Hub| hub.panel()["defense"]["isolated"]["192.168.1.57"]["way"].clone();
    assert_eq!(way(&hub), "automation.wifi");
    // Another automation cannot answer for it.
    hub.command(
        br#"{"action":"isolated","id":"automation.cut","ip":"192.168.1.57","on":true}"#,
        true,
    );
    assert_eq!(
        hub.panel()["defense"]["isolated"]["192.168.1.57"]["phase"],
        "asked"
    );
    // The panel asks who is there.
    hub.command(br#"{"action":"check"}"#, false);
    hub.command(br#"{"action":"check"}"#, true);
    assert_eq!(hub.panel()["defense"]["ready"], true);
}

#[test]
fn the_user_is_asked_about_the_devices_they_have_chosen() {
    for (language, words) in [
        ("fr", "attend votre décision"),
        ("en", "waits for your decision"),
    ] {
        let hub = at_home();
        let run = |command: Value| hub.command(command.to_string().as_bytes(), false);
        let ip = "192.168.1.57";
        let waits = || !hub.panel()["defense"]["waiting"][ip].is_null();
        run(json!({"action": "language", "language": language}));
        hub.online.store(true, Relaxed);
        hub.command(READY, true);
        run(json!({"action": "auto_isolate", "on": true}));
        run(json!({"action": "protect", "ip": ip, "on": true}));
        messages(&hub);
        attack(&hub, ip, Service::Telnet, Kind::Malware);
        attack(&hub, ip, Service::Ftp, Kind::Malware);
        assert!(waits() && lock(&hub.state).defense.isolated.is_empty());
        let told = messages(&hub);
        assert_eq!(told.iter().filter(|text| text.contains(words)).count(), 1);

        // Whoever reaches the broker cannot answer for the user.
        let spare = json!({"action": "spare", "ip": ip});
        hub.command(spare.to_string().as_bytes(), true);
        assert!(waits());
        run(spare.clone());
        assert!(!waits());
        let acts = hub.acts();
        assert_eq!(acts[0]["what"], "spared");
        run(spare);
        assert_eq!(hub.acts(), acts, "nothing was waiting");

        // An ignored device is decided about too.
        for ignore in [
            json!({"action": "ignore", "ip": ip, "minutes": 1}),
            json!({"action": "known", "ip": ip}),
        ] {
            lock(&hub.state)
                .defense
                .wait(1, Ipv4Addr::new(192, 168, 1, 57));
            run(ignore);
            assert!(!waits());
        }
        run(json!({"action": "known", "ip": "fd00::1"}));

        // The user can always isolate it.
        lock(&hub.state)
            .defense
            .wait(1, Ipv4Addr::new(192, 168, 1, 57));
        run(json!({"action": "isolate", "ip": ip, "mac": CAMERA}));
        assert_eq!(hub.panel()["defense"]["isolated"][ip]["auto"], false);
        assert!(!waits());
        // Without Home Assistant, the other devices do not wait for the user.
        hub.online.store(false, Relaxed);
        messages(&hub);
        attack(&hub, "192.168.1.59", Service::Telnet, Kind::Malware);
        assert!(hub.panel()["defense"]["waiting"]["192.168.1.59"].is_null());
        assert!(!messages(&hub).iter().any(|text| text.contains(words)));
        hub.online.store(true, Relaxed);
        // Already isolated: nothing left to ask.
        run(json!({"action": "watch", "ip": ip}));
        attack(&hub, ip, Service::Smb, Kind::Malware);
        assert!(!waits());
    }
}
