use super::*;

const IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 57);

fn isolated(minutes: Option<u64>) -> Defense {
    let mut defense = Defense::default();
    let mac = "02:00:5E:10:00:57".to_string();
    defense.isolate(1000, IP, mac, "Camera".into(), minutes, false);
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
    defense.confirm(1031, IP, false);
    assert_eq!(phase(&defense), Some(Phase::Asked));
    defense.confirm(1031, IP, true);
    assert_eq!(phase(&defense), Some(Phase::Isolated));
    assert_eq!(defense.tick(1060), (vec![], vec![]));
    let back = Order {
        ip: IP,
        isolate: false,
    };
    assert_eq!(defense.tick(1000 + 3600), (vec![back], vec![]));
    defense.confirm(4700, IP, true);
    assert_eq!(phase(&defense), Some(Phase::Restoring));
    defense.confirm(4700, IP, false);
    assert_eq!(phase(&defense), None);
    defense.confirm(4701, IP, false);
    let panel = defense.panel();
    assert_eq!(panel["log"][0]["what"], "restored");
    assert_eq!(panel["log"][1]["what"], "isolated");
    assert!(!defense.restore(IP));
}

#[test]
fn without_an_answer() {
    let mut defense = isolated(None);
    for _ in 0..TRIES {
        assert_eq!(defense.tick(2000).0.len(), 1);
    }
    assert_eq!(defense.tick(2000), (vec![], vec![]));
    assert_eq!(phase(&defense), Some(Phase::Failed));
    // The device may be cut off all the same: it can be restored.
    assert!(defense.restore(IP));
    for _ in 0..RESTORE_TRIES {
        assert_eq!(defense.tick(u64::MAX).0.len(), 1);
    }
    assert_eq!(defense.tick(3000), (vec![], vec![IP]));
    assert_eq!(phase(&defense), Some(Phase::Stuck));
    assert_eq!(defense.tick(3000), (vec![], vec![]));
    defense.confirm(3001, IP, false);
    assert_eq!(phase(&defense), None);
}

#[test]
fn a_late_answer_is_still_true() {
    let mut defense = isolated(None);
    (0..=TRIES).for_each(|_| drop(defense.tick(2000)));
    defense.confirm(2100, IP, true);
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
        defense.note(i.into(), ip, String::new(), Phase::Isolated);
    }
    let sizes = (defense.settled.len(), defense.log.len());
    assert_eq!(sizes, (MAX_SETTLED, MAX_LOG));
    assert!(defense.settled.contains_key(&Ipv4Addr::from_bits(999)));
    assert!(!defense.settled.contains_key(&Ipv4Addr::from_bits(0)));
}
