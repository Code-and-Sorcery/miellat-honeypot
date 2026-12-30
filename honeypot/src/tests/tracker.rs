use super::*;

fn ip(n: u32) -> IpAddr {
    IpAddr::V4(n.into())
}

#[test]
fn groups_then_reports_count() {
    let mut t = Tracker::new(Duration::from_secs(300));
    let now = Instant::now();
    let see = |t: &mut Tracker, s| {
        t.observe(
            now + Duration::from_secs(s),
            ip(1),
            Service::Http,
            Kind::Connection,
        )
    };
    assert_eq!(see(&mut t, 0).len(), 1);
    assert!(see(&mut t, 10).is_empty());
    assert!(see(&mut t, 20).is_empty());
    assert_eq!(
        see(&mut t, 400),
        vec![(Kind::Connection, Some(Service::Http), 2)]
    );
}

#[test]
fn detects_scan_once() {
    let mut t = Tracker::new(Duration::from_secs(300));
    let now = Instant::now();
    let alerts: Vec<_> = Service::ALL
        .iter()
        .flat_map(|s| t.observe(now, ip(1), *s, Kind::Connection))
        .collect();
    assert_eq!(alerts.len(), 3);
    assert_eq!(alerts[2], (Kind::PortScan, None, 0));
}

#[test]
fn slow_visits_are_not_a_scan() {
    let mut t = Tracker::new(Duration::from_secs(300));
    let now = Instant::now();
    for (i, s) in Service::ALL.iter().enumerate() {
        let at = now + Duration::from_secs(61 * i as u64);
        assert!(
            !t.observe(at, ip(1), *s, Kind::Connection)
                .iter()
                .any(|a| a.0 == Kind::PortScan)
        );
    }
}

#[test]
fn detects_brute_force_once() {
    let mut t = Tracker::new(Duration::from_secs(300));
    let now = Instant::now();
    let alerts: Vec<_> = (0..50)
        .flat_map(|_| t.observe(now, ip(1), Service::Ftp, Kind::LoginAttempt))
        .collect();
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[1].0, Kind::BruteForce);
}

#[test]
fn memory_is_bounded() {
    let mut t = Tracker::new(Duration::from_secs(300));
    for i in 0..5000 {
        t.observe(Instant::now(), ip(i), Service::Http, Kind::Connection);
    }
    assert_eq!(t.sources.len(), MAX_SOURCES);
}

#[test]
fn detection_thresholds() {
    let now = Instant::now();
    let mut t = Tracker::new(Duration::from_secs(300));
    for _ in 0..4 {
        assert!(
            !t.observe(now, ip(1), Service::Ftp, Kind::LoginAttempt)
                .iter()
                .any(|a| a.0 == Kind::BruteForce)
        );
    }
    // The four first attempts are now too old to count.
    let later = now + Duration::from_secs(60);
    assert!(
        t.observe(later, ip(1), Service::Ftp, Kind::LoginAttempt)
            .is_empty()
    );
    let mut scan = Tracker::new(Duration::from_secs(300));
    scan.observe(now, ip(1), Service::Ftp, Kind::Connection);
    let two = scan.observe(now, ip(1), Service::Ssh, Kind::Connection);
    assert_eq!(two, vec![(Kind::Connection, Some(Service::Ssh), 0)]);
}

#[test]
fn login_during_scan_is_still_reported() {
    let mut t = Tracker::new(Duration::from_secs(300));
    let now = Instant::now();
    for s in &Service::ALL[..3] {
        t.observe(now, ip(1), *s, Kind::Connection);
    }
    // After the scan window but within its cooldown.
    let later = now + Duration::from_secs(120);
    assert!(
        t.observe(later, ip(1), Service::Rdp, Kind::Connection)
            .is_empty()
    );
    assert_eq!(
        t.observe(later, ip(1), Service::Ftp, Kind::LoginAttempt),
        vec![(Kind::LoginAttempt, Some(Service::Ftp), 0)]
    );
    let after = now + Duration::from_secs(300);
    assert_eq!(
        t.observe(after, ip(1), Service::Rdp, Kind::Connection)
            .len(),
        1
    );
}

#[test]
fn oldest_source_is_evicted_first() {
    let mut t = Tracker::new(Duration::from_secs(300));
    let now = Instant::now();
    for i in 0..MAX_SOURCES as u32 {
        let at = now + Duration::from_millis(i.into());
        t.observe(at, ip(i), Service::Http, Kind::Connection);
    }
    let at = now + Duration::from_secs(10);
    t.observe(at, ip(5), Service::Http, Kind::Connection);
    assert_eq!(t.sources.len(), MAX_SOURCES);
    t.observe(at, ip(999_999), Service::Http, Kind::Connection);
    assert!(!t.sources.contains_key(&ip(0)));
    assert!(t.sources.contains_key(&ip(1)));
}

#[test]
fn scan_window_is_exactly_one_minute() {
    let now = Instant::now();
    let scan_after = |seconds| {
        let mut t = Tracker::new(Duration::from_secs(300));
        t.observe(now, ip(1), Service::Ftp, Kind::Connection);
        t.observe(now, ip(1), Service::Ssh, Kind::Connection);
        let at = now + Duration::from_secs(seconds);
        t.observe(at, ip(1), Service::Rdp, Kind::Connection)[0].0 == Kind::PortScan
    };
    assert!(scan_after(59));
    assert!(!scan_after(60));
}

#[test]
fn grouping_ends_exactly_with_the_cooldown() {
    let mut t = Tracker::new(Duration::from_secs(300));
    let now = Instant::now();
    let mut see = |s| {
        let at = now + Duration::from_secs(s);
        t.observe(at, ip(1), Service::Http, Kind::Connection).len()
    };
    assert_eq!((see(0), see(299), see(300)), (1, 0, 1));
}
