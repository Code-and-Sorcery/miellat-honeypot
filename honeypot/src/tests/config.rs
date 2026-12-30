use super::*;

#[test]
fn networks() {
    let has = |net: &str, ip: &str| Network::parse(net).unwrap().contains(ip.parse().unwrap());
    assert!(has("192.168.1.0/24", "192.168.1.77"));
    assert!(!has("192.168.1.0/24", "192.168.2.1"));
    assert!(has("192.168.1.5", "192.168.1.5"));
    assert!(!has("192.168.1.5", "192.168.1.4"));
    assert!(has("0.0.0.0/0", "8.8.8.8"));
    assert!(has("fd00::/8", "fd12::1"));
    assert!(!has("0.0.0.0/0", "::1"));
    assert!(Network::parse("192.168.1.0/33").is_err());
    assert!(Network::parse("nope").is_err());
}

#[test]
fn options() {
    let o = Options::parse(r#"{"language":"fr","webhook_id":""}"#).unwrap();
    assert_eq!(o.language, Some(Lang::Fr));
    assert_eq!(o.webhook_id, None);
    assert_eq!(o.cooldown_seconds, 300);
    assert!(Options::parse(r#"{"webhook_id":"a b"}"#).is_err());
    assert!(Options::parse(r#"{"webhook_id":"a","heartbeat_webhook_id":"a"}"#).is_err());
}

#[test]
fn invalid_networks_and_json() {
    for bad in ["1.2.3.4/x", "::1/129"] {
        assert!(Network::parse(bad).unwrap_err().contains(bad));
    }
    assert!(Options::parse("{").is_err());
    assert!(Options::parse(r#"{"heartbeat_webhook_id":"../x"}"#).is_err());
    let o = Options::parse(r#"{"ignored_ips":["10.0.0.1"],"webhook_id":"a-B_9"}"#).unwrap();
    assert_eq!(o.networks().unwrap().len(), 1);
    let o = Options::parse(r#"{"ignored_ips":["bad"]}"#).unwrap();
    assert!(o.networks().is_err());
}

#[test]
fn language() {
    let language = |json| Options::parse(json).map(|o| o.language);
    assert_eq!(language("{}"), Ok(None));
    assert_eq!(language(r#"{"language":"auto"}"#), Ok(None));
    assert_eq!(language(r#"{"language":"fr"}"#), Ok(Some(Lang::Fr)));
    assert!(language(r#"{"language":"xx"}"#).is_err());
}
