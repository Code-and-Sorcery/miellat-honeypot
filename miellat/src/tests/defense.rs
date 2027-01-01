use super::*;

const CUT: &str = "automation.cut";
const IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 57);

fn isolated(minutes: Option<u64>) -> Defense {
    let mut defense = Defense::default();
    let mac = "02:00:5E:10:00:57".to_string();
    defense.isolate(1000, IP, mac, "Camera".into(), minutes, false, CUT.into());
    defense
}

fn phase(defense: &Defense) -> Option<Phase> {
    defense.isolated.get(&IP).map(|isolation| isolation.phase)
}

#[test]
fn from_the_request_to_the_end() {
    let mut defense = isolated(Some(60));
    let asked = Order {
        ip: IP,
        isolate: true,
    };
    assert_eq!(defense.tick(1030), (vec![asked], vec![]));
    // An answer to something else changes nothing.
    assert_eq!(defense.confirm(IP, CUT, false), None);
    assert_eq!(phase(&defense), Some(Phase::Asked));
    let act = defense.confirm(IP, CUT, true).unwrap();
    let told = (act.what.as_str(), act.by, act.count, act.name.as_deref());
    assert_eq!(told, ("isolated", By::Panel, Some(60), Some("Camera")));
    assert_eq!(phase(&defense), Some(Phase::Isolated));
    assert_eq!(defense.tick(1060), (vec![], vec![]));
    let back = Order {
        ip: IP,
        isolate: false,
    };
    assert_eq!(defense.tick(1000 + 3600), (vec![back], vec![]));
    assert_eq!(defense.confirm(IP, CUT, true), None);
    assert_eq!(phase(&defense), Some(Phase::Restoring));
    // Nobody has asked for it: the time was over.
    let act = defense.confirm(IP, CUT, false).unwrap();
    assert_eq!(
        (act.what.as_str(), act.by, act.count),
        ("restored", By::Miellat, None)
    );
    assert_eq!(phase(&defense), None);
    assert_eq!(defense.confirm(IP, CUT, false), None);
    assert!(defense.restore(IP, By::Panel).is_empty());
}

#[test]
fn without_an_answer() {
    let mut defense = isolated(None);
    for _ in 0..TRIES {
        assert_eq!(defense.tick(2000).0.len(), 1);
    }
    let (orders, failed) = defense.tick(2000);
    assert!(orders.is_empty() && failed.len() == 1 && failed[0].what == "failed");
    assert_eq!(phase(&defense), Some(Phase::Failed));
    // The device may be cut off all the same: it can be restored.
    assert_eq!(defense.restore(IP, By::Home), [IP]);
    for _ in 0..RESTORE_TRIES {
        assert_eq!(defense.tick(u64::MAX).0.len(), 1);
    }
    let (orders, stuck) = defense.tick(3000);
    assert!(orders.is_empty() && stuck.len() == 1);
    assert_eq!((stuck[0].what.as_str(), stuck[0].by), ("stuck", By::Home));
    assert_eq!(phase(&defense), Some(Phase::Stuck));
    assert_eq!(defense.tick(3000), (vec![], vec![]));
    assert!(defense.confirm(IP, CUT, false).is_some());
    assert_eq!(phase(&defense), None);
}

#[test]
fn a_late_answer_is_still_true() {
    let mut defense = isolated(None);
    (0..=TRIES).for_each(|_| drop(defense.tick(2000)));
    assert!(defense.confirm(IP, CUT, true).is_some());
    assert_eq!(phase(&defense), Some(Phase::Isolated));
}

#[test]
fn dealt_with_until_the_next_alert() {
    let mut defense = Defense::default();
    defense.settle(13, IP);
    assert_eq!(defense.panel()["settled"], json!({"192.168.1.57": 13}));
    defense.forget();
    assert_eq!(defense.panel()["settled"], json!({}));
}

#[test]
fn nothing_grows_forever() {
    let mut defense = Defense::default();
    for i in 0..1000 {
        let ip = Ipv4Addr::from_bits(i);
        defense.settle(i.into(), ip);
    }
    assert_eq!(defense.settled.len(), MAX_SETTLED);
    assert!(defense.settled.contains_key(&Ipv4Addr::from_bits(999)));
    assert!(!defense.settled.contains_key(&Ipv4Addr::from_bits(0)));
}

#[test]
fn settings_saved_before_the_times_existed_are_kept() {
    for (auto, on) in [
        (json!("high"), false),
        (json!(null), false),
        (json!(true), true),
    ] {
        let old: Defense = serde_json::from_value(json!({"auto": auto})).unwrap();
        assert_eq!(old.auto, on);
    }
    let old: Defense = serde_json::from_value(json!({})).unwrap();
    assert_eq!(old.lasts, Lasts::default());
    let mut lasts: Lasts = serde_json::from_value(json!({"high": null})).unwrap();
    assert_eq!(*lasts.of(Severity::High), None);
    assert_eq!(*lasts.of(Severity::Low), Some(24 * 60));
}

const CAMERA: &str = "02:00:5E:10:00:57";
const OTHER: &str = "02:00:5E:10:00:58";

fn answer(defense: &mut Defense, unix: u64, id: &str, kind: Means, macs: Option<&[&str]>) -> bool {
    let macs = macs.map(|macs| macs.iter().map(|mac| mac.to_string()).collect());
    let shared = kind == Means::Wifi;
    defense
        .answer(unix, id.into(), kind, macs, shared)
        .unwrap_or_else(|e| panic!("{id}: {e}"))
}

#[test]
fn the_automation_closest_to_the_device_is_used() {
    let mut defense = Defense::default();
    assert!(!defense.ready());
    // Set up, but for no device yet.
    assert!(answer(
        &mut defense,
        1,
        "automation.unifi",
        Means::Unifi,
        Some(&[])
    ));
    assert!(!defense.ready());
    assert_eq!(defense.way(CAMERA, None), None);
    assert!(answer(
        &mut defense,
        1,
        "automation.wifi",
        Means::Wifi,
        None
    ));
    assert!(defense.ready());
    assert!(answer(
        &mut defense,
        1,
        "automation.router",
        Means::Tplink,
        None
    ));
    // Written in any way, what is not an address is left out.
    let plug = ["02-00-5e-10-00-57", "camera"];
    assert!(answer(
        &mut defense,
        1,
        "automation.plug",
        Means::Plug,
        Some(&plug)
    ));
    assert!(!answer(
        &mut defense,
        2,
        "automation.plug",
        Means::Plug,
        Some(&plug)
    ));
    let way = |mac, wanted| defense.way(mac, wanted);
    assert_eq!(way(CAMERA, None).unwrap(), "automation.plug");
    assert_eq!(way(OTHER, None).unwrap(), "automation.router");
    assert_eq!(
        way(OTHER, Some("automation.wifi")).unwrap(),
        "automation.wifi"
    );
    assert_eq!(way(OTHER, Some("automation.plug")), None);
}

#[test]
fn a_deleted_automation_is_forgotten_but_not_during_a_restart() {
    let mut defense = Defense::default();
    answer(&mut defense, 100, "automation.old", Means::Tplink, None);
    answer(&mut defense, 100, "automation.new", Means::Wifi, None);
    // Nobody has asked: silence says nothing.
    defense.prune(9000);
    assert_eq!(defense.ways.len(), 2);
    defense.ask(9000);
    answer(&mut defense, 9001, "automation.new", Means::Wifi, None);
    defense.ask(9003);
    defense.prune(9004);
    assert_eq!(defense.ways.len(), 2);
    defense.ask(9005);
    assert!(defense.ways.keys().eq(["automation.new"]));
}

#[test]
fn only_automations_are_accepted() {
    let mut defense = Defense::default();
    let mut add = |id: &str| defense.answer(1, id.into(), Means::Script, None, false);
    for id in [
        "",
        "automation.",
        "script.x",
        "automation.a b",
        "automation.<b>",
    ] {
        assert!(add(id).is_err(), "{id}");
    }
    for i in 0..MAX_WAYS {
        assert!(add(&format!("automation.a{i}")).unwrap());
    }
    assert!(add("automation.more").unwrap_err().contains("too many"));
    assert!(!add("automation.a0").unwrap());
}

#[test]
fn what_was_tried_is_remembered() {
    let mut defense = Defense::default();
    assert!(!defense.tried(5, CUT));
    answer(&mut defense, 1, CUT, Means::Tplink, None);
    assert!(defense.tried(5, CUT));
    answer(&mut defense, 6, CUT, Means::Tplink, None);
    assert_eq!(defense.panel()["ways"][CUT]["tested"], 5);
    // The same name now stands for something else.
    answer(&mut defense, 7, CUT, Means::Wifi, None);
    assert_eq!(defense.ways[CUT].tested, None);
}

#[test]
fn only_the_automation_in_charge_is_believed() {
    let mut defense = isolated(None);
    assert_eq!(defense.confirm(IP, "automation.other", true), None);
    assert_eq!(phase(&defense), Some(Phase::Asked));
    // Gone, another one takes over.
    assert_eq!(defense.charge(IP).unwrap().way, CUT);
    answer(&mut defense, 1, "automation.other", Means::Tplink, None);
    assert_eq!(defense.charge(IP).unwrap().way, "automation.other");
    assert!(defense.charge(Ipv4Addr::LOCALHOST).is_none());
}

#[test]
fn cut_off_together_back_together() {
    let other = Ipv4Addr::new(192, 168, 1, 58);
    let both = || {
        let mut defense = isolated(Some(1));
        answer(&mut defense, 1, CUT, Means::Wifi, None);
        defense.isolate(
            1000,
            other,
            OTHER.into(),
            "TV".into(),
            Some(60),
            true,
            CUT.into(),
        );
        for ip in [IP, other] {
            defense.confirm(ip, CUT, true).unwrap();
        }
        defense
    };
    // The first one is over, but the Wi-Fi stays off for the second one.
    let mut defense = both();
    assert!(defense.tick(1000 + 120).0.is_empty());
    assert_eq!(defense.tick(1000 + 3600).0.len(), 2);
    let mut defense = both();
    assert_eq!(defense.restore(IP, By::Panel), [IP, other]);
    // A router cuts them off one by one.
    let mut defense = both();
    answer(&mut defense, 2, CUT, Means::Tplink, None);
    assert_eq!(defense.restore(IP, By::Panel), [IP]);
}

#[test]
fn the_user_decides_about_some_devices() {
    let mut defense = Defense::default();
    assert!(defense.wait(1000, IP));
    assert!(!defense.wait(2000, IP));
    assert_eq!(defense.panel()["waiting"], json!({"192.168.1.57": 1000}));
    assert!(defense.decide(IP));
    assert!(!defense.decide(IP));
    // Another alert asks again, without waiting for a day.
    assert!(defense.wait(3000, IP));
    defense.forget();
    assert!(defense.waiting.is_empty());
    defense.wait(4000, IP);
    defense.isolate(
        5000,
        IP,
        CAMERA.into(),
        "Camera".into(),
        None,
        false,
        CUT.into(),
    );
    assert!(defense.waiting.is_empty());
}

#[test]
fn a_device_left_out_is_told_once_a_day() {
    let mut defense = Defense::default();
    assert!(defense.miss(1000, IP));
    assert!(!defense.miss(2000, IP));
    assert!(defense.miss(2000 + REMIND, IP));
}
