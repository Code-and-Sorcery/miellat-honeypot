use super::*;

#[test]
fn dates() {
    assert_eq!(iso8601(0), "1970-01-01T00:00:00+00:00");
    assert_eq!(iso8601(951_782_400), "2000-02-29T00:00:00+00:00");
    assert_eq!(iso8601(1_798_675_199), "2026-12-30T23:59:59+00:00");
}

#[test]
fn sanitizing_removes_markup() {
    assert_eq!(sanitize("admin").as_deref(), Some("admin"));
    assert_eq!(
        sanitize("<a href=x>[y](z)\n").as_deref(),
        Some("?a href?x??y??z?")
    );
    assert_eq!(sanitize(" \r\n"), None);
    assert_eq!(sanitize(&"x".repeat(500)).unwrap().len(), 48);
}

#[test]
fn kind_names_match_serde() {
    for (kind, name) in [
        Kind::Connection,
        Kind::LoginAttempt,
        Kind::TrapPath,
        Kind::BruteForce,
        Kind::PortScan,
        Kind::BaitLogin,
        Kind::Tool,
        Kind::WebAttack,
        Kind::SlowScan,
        Kind::Spread,
        Kind::TrapLink,
        Kind::Intrusion,
        Kind::Malware,
        Kind::Fault,
        Kind::NewDevice,
        Kind::Isolation,
        Kind::Setting,
        Kind::Test,
    ]
    .iter()
    .zip(Kind::NAMES)
    {
        assert_eq!(serde_json::to_value(kind).unwrap(), name);
    }
}

#[test]
fn docker_address_is_flagged() {
    let ip = "172.30.32.1".parse().ok();
    let e = Event::new(Kind::Connection, None, ip, None, None, 0, Lang::En);
    assert!(e.masked);
}

fn message(kind: Kind, lang: Lang, grouped: u32, ip: &str) -> String {
    Event::new(
        kind,
        Some(Service::Ftp),
        ip.parse().ok(),
        Some("bob".into()),
        Some("/admin".into()),
        grouped,
        lang,
    )
    .message
}

#[test]
fn messages_in_both_languages() {
    assert_eq!(
        message(Kind::LoginAttempt, Lang::Fr, 2, "192.168.1.9"),
        "192.168.1.9 → FTP, identifiant « bob », /admin (+2 événements similaires)"
    );
    assert_eq!(
        message(Kind::LoginAttempt, Lang::En, 2, "192.168.1.9"),
        "192.168.1.9 → FTP, username \"bob\", /admin (+2 similar events)"
    );
    assert!(message(Kind::Connection, Lang::Fr, 0, "172.30.33.4").contains("masquée"));
    assert!(message(Kind::Connection, Lang::En, 0, "172.30.33.4").contains("hidden"));
    assert!(!message(Kind::Connection, Lang::En, 0, "172.30.34.4").contains("hidden"));
    assert!(message(Kind::Test, Lang::Fr, 0, "::1").contains("fonctionne"));
    assert!(message(Kind::Test, Lang::En, 0, "::1").contains("works"));
}

#[test]
fn titles_and_severities() {
    let expected = [
        (
            Kind::Connection,
            Severity::Low,
            "connexion suspecte",
            "suspicious connection",
        ),
        (
            Kind::LoginAttempt,
            Severity::High,
            "identification",
            "login attempt",
        ),
        (Kind::TrapPath, Severity::High, "page piège", "trap page"),
        (
            Kind::BruteForce,
            Severity::Critical,
            "attaque répétée",
            "repeated attack",
        ),
        (Kind::PortScan, Severity::Critical, "balayage", "port scan"),
        (
            Kind::BaitLogin,
            Severity::Critical,
            "mot de passe piège",
            "trap password",
        ),
        (Kind::Tool, Severity::High, "outil", "tool"),
        (Kind::WebAttack, Severity::Critical, "web", "web"),
        (Kind::SlowScan, Severity::High, "discrète", "discreet"),
        (Kind::Spread, Severity::Critical, "plusieurs", "several"),
        (Kind::TrapLink, Severity::Critical, "lien", "link"),
        (Kind::Intrusion, Severity::Critical, "intrus", "intruder"),
        (
            Kind::Malware,
            Severity::Critical,
            "installation",
            "installation",
        ),
        (Kind::Fault, Severity::Info, "panne", "out of order"),
        (Kind::NewDevice, Severity::Info, "nouvel", "new device"),
        (Kind::Isolation, Severity::Info, "isolé", "isolated"),
        (Kind::Test, Severity::Test, "test", "test"),
    ];
    for (kind, severity, fr, en) in expected {
        let title = |lang| Event::new(kind, None, None, None, None, 0, lang).title;
        assert!(title(Lang::Fr).contains(fr));
        assert!(title(Lang::En).contains(en));
        assert_eq!(kind.severity(), severity);
    }
}

#[test]
fn services_have_unique_unprivileged_ports_and_keys() {
    let mut ports: Vec<_> = Service::ALL.iter().map(|s| s.port()).collect();
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(ports.len(), Service::ALL.len());
    assert!(ports[0] > 1024);
    for service in Service::ALL {
        assert_eq!(serde_json::to_value(service).unwrap(), service.key());
    }
}

#[test]
fn clock_is_after_2025() {
    assert!(unix_now() > 1_735_689_600);
}

/// Compares every day until 2401 with a plain calendar.
#[test]
fn every_date_is_right() {
    let (mut year, mut month, mut day) = (1970, 1, 1);
    for n in 0..157_500 {
        let expected = format!("{year:04}-{month:02}-{day:02}T00:00:00+00:00");
        assert_eq!(iso8601(n * 86_400), expected);
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let length = match month {
            2 => 28 + i32::from(leap),
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        day += 1;
        if day > length {
            (day, month) = (1, month + 1);
        }
        if month > 12 {
            (month, year) = (1, year + 1);
        }
    }
    assert_eq!(year, 2401);
}

#[test]
fn advice_for_every_alert() {
    let advice =
        |kind, ip: &str, lang| Event::new(kind, None, ip.parse().ok(), None, None, 0, lang).advice;
    let mut seen = std::collections::HashSet::new();
    for name in Kind::NAMES {
        let kind: Kind = serde_json::from_value(name.into()).unwrap();
        let [fr, en] = [Lang::Fr, Lang::En].map(|lang| advice(kind, "192.168.1.9", lang));
        assert_eq!(fr.is_none(), kind == Kind::Test);
        assert!(fr.is_none() || fr != en && seen.insert(fr) && seen.insert(en));
    }
    // Without the real address, the router is the only way to find the device.
    let hidden = advice(Kind::PortScan, "172.30.32.1", Lang::En).unwrap();
    assert!(hidden.contains("router"));
}

#[test]
fn known_devices_are_judged_more_severely() {
    let event = |kind, returning, lang| {
        Event::new(kind, None, "10.0.0.1".parse().ok(), None, None, 0, lang).enrich(
            Some("curl"),
            returning,
            lang,
        )
    };
    for (kind, first, then) in [
        (Kind::Connection, Severity::Low, Severity::High),
        (Kind::LoginAttempt, Severity::High, Severity::Critical),
        (Kind::PortScan, Severity::Critical, Severity::Critical),
    ] {
        assert_eq!(event(kind, false, Lang::En).severity, first);
        assert_eq!(event(kind, true, Lang::En).severity, then);
    }
    let message = |returning, lang| event(Kind::Connection, returning, lang).message;
    assert_eq!(message(false, Lang::En), "10.0.0.1, tool: curl");
    assert_eq!(
        message(true, Lang::En),
        "10.0.0.1, tool: curl (device already reported)"
    );
    assert_eq!(
        message(true, Lang::Fr),
        "10.0.0.1, outil : curl (appareil déjà signalé)"
    );
    let named = Event::new(
        Kind::Tool,
        None,
        None,
        None,
        Some("Nmap".into()),
        0,
        Lang::En,
    );
    assert_eq!(
        named.enrich(Some("Nmap"), false, Lang::En).message,
        ", Nmap"
    );
}

#[test]
fn what_is_typed_is_made_harmless() {
    assert_eq!(printable(" ls;\u{1b}[2J \u{7} "), "ls;?[2J ?");
    assert_eq!(printable(&"x".repeat(500)).len(), 120);
}

#[test]
fn a_notification_has_its_own_key() {
    let ip = Some("10.0.0.1".parse().unwrap());
    let event = Event::new(Kind::Connection, None, ip, None, None, 0, Lang::En);
    let expected = format!("{}|connection|10.0.0.1", event.timestamp);
    assert_eq!(event.key(), expected);
}
