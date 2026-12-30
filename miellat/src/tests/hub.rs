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
