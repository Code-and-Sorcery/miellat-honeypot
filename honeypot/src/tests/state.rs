use super::*;
use crate::event::{Kind, Lang};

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
    let path = std::env::temp_dir().join(format!("honeypot-{}.json", std::process::id()));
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
    let path = std::env::temp_dir().join(format!("honeypot-bad-{}.json", std::process::id()));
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
