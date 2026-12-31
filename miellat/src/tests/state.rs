use super::*;
use crate::event::Lang;

fn event() -> Event {
    Event::new(
        Kind::Connection,
        Some(Service::Ftp),
        None,
        None,
        None,
        0,
        Lang::En,
    )
}

#[test]
fn rolling_counters() {
    let mut s = State::default();
    let t = 1_800_000_000;
    s.record(t, &event());
    s.record(t + 3600, &event());
    assert_eq!(s.last_hours(t + 3600, 24), 2);
    assert_eq!(s.last_hours(t + 24 * 3600, 24), 1);
    assert_eq!(s.last_hours(t + 48 * 3600, 24), 0);
    assert_eq!(s.last_hours(t + 48 * 3600, 168), 2);
    assert_eq!(s.last_hours(t + 400 * 3600, 168), 0);
    assert_eq!(s.total, 2);
}

#[test]
fn clock_going_backwards_is_harmless() {
    let mut s = State::default();
    s.record(1_800_000_000, &event());
    s.record(0, &event());
    assert_eq!(s.last_hours(0, 24), 2);
}

#[test]
fn survives_restart() {
    let path = std::env::temp_dir().join(format!("miellat-{}.json", std::process::id()));
    let mut s = State::default();
    s.record(1_800_000_000, &event());
    s.add_known("192.168.1.2".parse().unwrap());
    s.save(&path).unwrap();
    let mut back = State::load(&path);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(back.known.len(), 1);
    assert_eq!(back.last_hours(1_800_000_000, 24), 1);
    assert!(back.last.is_some());
}

#[test]
fn known_devices_are_unique_and_bounded() {
    let mut s = State::default();
    let ip = |n: u32| IpAddr::V4(n.into());
    assert!(s.add_known(ip(1)));
    assert!(s.add_known(ip(1)));
    assert_eq!((0..1000).filter(|n| s.add_known(ip(*n))).count(), 256);
    assert_eq!(s.known.len(), 256);
}

#[test]
fn summary_lists_every_service() {
    let mut s = State::default();
    s.record(1_800_000_000, &event());
    let summary = s.summary(1_800_000_000);
    assert_eq!(summary["alerts_24h"], 1);
    assert_eq!(summary["alerts_7d"], 1);
    assert_eq!(summary["total"], 1);
    assert_eq!(summary["services"]["ftp"], 1);
    assert_eq!(summary["services"]["rtsp"], 0);
    assert_eq!(summary["last"]["event_type"], "connection");
}

#[test]
fn corrupt_or_missing_file_starts_fresh() {
    let path = std::env::temp_dir().join(format!("miellat-bad-{}.json", std::process::id()));
    assert_eq!(State::load(&path).total, 0);
    std::fs::write(&path, "{oops").unwrap();
    assert_eq!(State::load(&path).total, 0);
    std::fs::remove_file(&path).unwrap();
    assert!(
        State::default()
            .save(Path::new("/nonexistent/state.json"))
            .is_err()
    );
}

#[test]
fn works_before_the_clock_is_set() {
    let mut s = State::default();
    s.record(0, &event());
    assert_eq!(s.last_hours(0, 24), 1);
    s.record(3600, &event());
    assert_eq!(s.last_hours(3600, 24), 2);
}

#[test]
fn only_alerts_older_than_a_week_are_forgotten() {
    let mut s = State::default();
    let hour = |n: u64| (500_000 + n) * 3600;
    for n in [0, 1, 2, 2] {
        s.record(hour(n), &event());
    }
    assert_eq!(s.last_hours(hour(100), 168), 4);
    assert_eq!(s.last_hours(hour(169), 168), 2);
}

#[test]
fn details_go_from_oldest_to_newest() {
    let mut s = State::default();
    let hour = |n: u64| (500_000 + n) * 3600;
    s.record(hour(0), &event());
    s.record(hour(2), &event());
    s.record(hour(2), &event());
    let details = s.details(hour(3));
    let hourly = details["hourly"].as_array().unwrap();
    assert_eq!(hourly.len(), HOURS);
    let last: Vec<_> = hourly[HOURS - 5..]
        .iter()
        .map(|n| n.as_u64().unwrap())
        .collect();
    assert_eq!(last, [0, 1, 0, 2, 0]);
    assert_eq!(details["hour"], 500_003);
}

#[test]
fn recent_alerts_are_bounded_and_newest_first() {
    let mut s = State::default();
    for n in 0..230 {
        let mut e = event();
        e.message = n.to_string();
        s.record(1_800_000_000, &e);
    }
    let details = s.details(1_800_000_000);
    let recent = details["recent"].as_array().unwrap();
    assert_eq!(recent.len(), 20);
    assert_eq!(recent[0]["message"], "229");
    assert_eq!(details["kept"], 200);
    let all = s.alerts();
    assert_eq!(all.as_array().unwrap().len(), 200);
    assert_eq!(all[199]["message"], "30");
}

#[test]
fn reset_keeps_known_devices() {
    let mut s = State::default();
    s.record(1_800_000_000, &event());
    s.add_known("10.0.0.1".parse().unwrap());
    s.reset();
    assert_eq!((s.total, s.known.len(), s.last.is_none()), (0, 1, true));
    assert_eq!(s.last_hours(1_800_000_000, 168), 0);
}

#[test]
fn threat_goes_up_at_once_and_down_step_by_step() {
    let mut s = State::default();
    let start = 1_800_000_000;
    let threat = |s: &mut State, after: u64| s.summary(start + after)["threat"].clone();
    assert_eq!(threat(&mut s, 0), "calm");
    s.record(start, &event());
    let low = event().severity;
    assert_ne!(low, Severity::Critical);
    assert_eq!(threat(&mut s, CALM - 1), "suspicious");
    assert_eq!(threat(&mut s, CALM), "calm");
    let mut attack = event();
    attack.severity = Severity::Critical;
    s.record(start, &attack);
    assert_eq!(threat(&mut s, CALM - 1), "attack");
    assert_eq!(threat(&mut s, CALM), "suspicious");
    assert_eq!(threat(&mut s, 2 * CALM - 1), "suspicious");
    assert_eq!(threat(&mut s, 2 * CALM), "calm");
    s.record(start, &attack);
    s.baits.insert("a".into(), "kept".into());
    s.reset();
    assert_eq!(threat(&mut s, 0), "calm");
    assert_eq!(s.baits["a"], "kept");
}

#[test]
fn devices_that_come_back() {
    let mut s = State::default();
    let (start, day) = (1_800_000_000, 86_400);
    let ip = IpAddr::V4(9_999_999.into());
    let raise = |s: &mut State, at, kind| {
        let returning = s.visit(at, ip);
        s.record(
            at,
            &Event::new(kind, None, Some(ip), None, None, 0, Lang::En),
        );
        returning
    };
    // Harmless visits never add up.
    assert!(!raise(&mut s, start, Kind::Connection));
    assert!(!raise(&mut s, start + day, Kind::Connection));
    // Something serious: the same visit goes on, the next one is judged more severely.
    assert!(!raise(&mut s, start + 2 * day, Kind::LoginAttempt));
    assert!(!raise(
        &mut s,
        start + 2 * day + VISIT - 1,
        Kind::Connection
    ));
    assert!(raise(&mut s, start + 3 * day, Kind::Connection));
    assert!(raise(&mut s, start + 3 * day + 1, Kind::Connection));
    assert_eq!(s.devices[&ip].alerts, 6);
    // Kept across restarts, and bounded: the oldest leaves first.
    let text = serde_json::to_string(&s).unwrap();
    let mut s: State = serde_json::from_str(&text).unwrap();
    for n in 0..300_u32 {
        s.visit(start + 4 * day + u64::from(n), IpAddr::V4(n.into()));
    }
    assert_eq!(s.devices.len(), MAX_DEVICES);
    assert!(!s.devices.contains_key(&ip));
}

#[test]
fn spreadsheet() {
    let mut s = State::default();
    let user = Some("=1+1\"".to_string());
    let ip = Some(IpAddr::V4(1.into()));
    let event = Event::new(
        Kind::LoginAttempt,
        Some(Service::Ftp),
        ip,
        user,
        None,
        0,
        Lang::En,
    );
    s.record(1_800_000_000, &event);
    let csv = s.csv();
    let lines: Vec<_> = csv.lines().collect();
    assert!(lines[0].starts_with("date,type,severity"));
    let end = r#","login_attempt","high","T1110","ftp","0.0.0.1","'=1+1""","","""#;
    assert!(lines.len() == 2 && lines[1].ends_with(end), "{csv}");
}

#[test]
fn device_pages() {
    let mut s = State::default();
    let ip = |n: u32| IpAddr::V4(n.into());
    let at = 1_800_000_000;
    let mut raise = |n, kind, service, user: Option<&str>, tool| {
        s.visit(at, ip(n));
        let user = user.map(String::from);
        let event = Event::new(kind, Some(service), Some(ip(n)), user, None, 0, Lang::En);
        s.record(at, &event.enrich(tool, false, Lang::En));
    };
    raise(1, Kind::Connection, Service::Http, None, None);
    raise(
        2,
        Kind::LoginAttempt,
        Service::Ftp,
        Some("bob"),
        Some("curl"),
    );
    raise(2, Kind::LoginAttempt, Service::Ftp, Some("bob"), None);
    raise(3, Kind::PortScan, Service::Ftp, None, None);
    for n in 0..20 {
        raise(
            3,
            Kind::LoginAttempt,
            Service::Http,
            Some(&n.to_string()),
            None,
        );
    }
    s.visit(at, ip(4));
    let session = |n, at, lines: usize| Session {
        ip: ip(n),
        service: Service::Http,
        at,
        lines: vec!["GET /".into(); lines],
    };
    s.keep(session(2, at, 1));
    s.keep(session(2, at + SESSION - 1, MAX_LINES));
    s.keep(session(2, at + 1, 1));
    s.keep(session(2, at + SESSION + 1, 1));
    let list = s.devices();
    let order: Vec<_> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["ip"].as_str().unwrap(), d["risk"].as_u64().unwrap()))
        .collect();
    assert_eq!(
        order,
        [("0.0.0.3", 100), ("0.0.0.2", 47), ("0.0.0.1", 16)],
        "never without an alert"
    );
    assert_eq!(list[0]["names"].as_array().unwrap().len(), MAX_NAMES);
    assert_eq!(list[1]["names"], serde_json::json!(["bob"]));
    assert_eq!(
        (&list[1]["tool"], &list[1]["services"]["ftp"]),
        (&"curl".into(), &2.into())
    );
    let sizes: Vec<_> = list[1]["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["lines"].as_array().unwrap().len())
        .collect();
    assert_eq!(sizes, [1, 1, MAX_LINES + 1], "read together, up to a point");
    for n in 0..50 {
        s.keep(session(n, at, 1));
    }
    assert_eq!(s.sessions.len(), MAX_SESSIONS);
}

#[test]
fn a_changed_history_is_noticed() {
    let new = || {
        let mut s = State::default();
        for n in 0..5 {
            let mut e = event();
            e.message = n.to_string();
            s.seal(&mut e);
            s.record(1_800_000_000, &e);
        }
        s
    };
    assert!(State::default().intact() && new().intact());
    // Written, read again, then continued: still whole.
    let mut s: State = serde_json::from_str(&serde_json::to_string(&new()).unwrap()).unwrap();
    let mut e = event();
    s.seal(&mut e);
    s.record(1_800_000_000, &e);
    assert!(s.intact());
    let mut s = new();
    s.recent[2].message = "nothing to see".into();
    assert!(!s.intact(), "changed");
    let mut s = new();
    s.recent.remove(2);
    assert!(!s.intact(), "removed from the middle");
    let mut s = new();
    s.recent.pop_front();
    assert!(!s.intact(), "last one removed");
    let mut s = new();
    s.recent.pop_back();
    assert!(s.intact(), "the oldest ones leave by themselves");
    s.reset();
    assert!(s.intact());
    s.record(1_800_000_000, &event());
    assert!(s.intact(), "without a seal, like the first versions");
}

#[test]
fn clearing_alerts_keeps_traps_but_not_their_use() {
    let mut s = State::default();
    let trap = Trap {
        token: "t".into(),
        password: "p".into(),
        created: 5,
        used: None,
        seen: None,
    };
    s.traps.insert("NAS".into(), trap);
    let used = |place: &str| {
        let detail = Some(place.to_string());
        Event::new(Kind::TrapLink, None, None, None, detail, 0, Lang::En)
    };
    s.record(1_800_000_000, &used("elsewhere"));
    assert_eq!(s.traps["NAS"].used, None);
    s.record(1_800_000_000, &used("NAS"));
    assert_eq!(s.traps["NAS"].used, Some(1_800_000_000));
    s.reset();
    assert_eq!((s.traps["NAS"].created, s.traps["NAS"].used), (5, None));
}
