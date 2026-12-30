use super::*;

#[test]
fn tools_are_recognized() {
    for (text, name, hostile) in [
        (
            "Mozilla/5.0 (compatible; Nmap Scripting Engine)",
            "Nmap",
            true,
        ),
        ("Mozilla/5.0 (Hydra)", "Hydra", true),
        ("SSH-2.0-libssh_0.10.6", "libssh", false),
        ("curl/8.7.1", "curl", false),
        ("Python-urllib/3.12", "Python", false),
    ] {
        assert_eq!(tool(text), Some(Tool { name, hostile }), "{text}");
    }
    assert_eq!(tool("Mozilla/5.0 (Macintosh) Safari/605"), None);
    assert_eq!(botnet("xc3511").unwrap().name, "Mirai");
    assert_eq!(botnet("hunter2"), None);
}

#[test]
fn web_attacks_are_recognized() {
    for (asked, headers, name) in [
        ("/?q=1' OR 1=1", "", "SQL injection"),
        ("/../../etc/passwd", "", "file access"),
        ("/x?a=${jndi:ldap://a}", "", "Log4Shell"),
        ("/", "User-Agent: ${JNDI:dns://a}", "Log4Shell"),
        ("/", "User-Agent: () { :; }; echo", "Shellshock"),
        ("/shell?cd+/tmp", "", "video recorder flaw"),
        ("/ping?ip=1;wget http://a", "", "command injection"),
    ] {
        assert_eq!(web_attack(asked, headers, Lang::En), Some(name), "{asked}");
    }
    assert_eq!(
        web_attack("/HNAP1/", "", Lang::Fr),
        Some("faille de routeur")
    );
    // An honest browser, with cookies that look bad.
    let cookies = "Accept: text/html;q=0.9\r\nCookie: a=../x; b=$(c); d=<script";
    assert_eq!(web_attack("/admin?a=b c", cookies, Lang::En), None);
}

#[test]
fn usernames_of_binary_protocols() {
    let rdp = b"\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00Cookie: mstshash=bob\r\n\x01\x00";
    assert_eq!(rdp_user(rdp).as_deref(), Some("bob"));
    assert_eq!(rdp_user(b"Cookie: mstshash=\r\n"), None);
    assert_eq!(rdp_user(b"nothing"), None);

    let mysql = [&[1; 36][..], b"root\0secret"].concat();
    assert_eq!(mysql_user(&mysql).as_deref(), Some("root"));
    assert_eq!(mysql_user(&[1; 36]), None);
    assert_eq!(mysql_user(b"short"), None);

    let login =
        |user: Option<&str>, password: &str| Some((user.map(String::from), password.into()));
    assert_eq!(redis_login(b"AUTH secret\r\n"), login(None, "secret"));
    let program = b"*3\r\n$4\r\nauth\r\n$3\r\nbob\r\n$6\r\nsecret\r\n";
    assert_eq!(redis_login(program), login(Some("bob"), "secret"));
    assert_eq!(redis_login(b"INFO\r\n"), None);
}

/// Cut anywhere, a request must be refused, never misread.
#[test]
fn mqtt_requests() {
    let login =
        |user: Option<&str>, password: &str| Some((user.map(String::from), password.into()));
    let three = b"\x10\x1c\0\x04MQTT\x04\xc6\0\x3c\0\x01c\0\x01t\0\x01m\0\x03bob\0\x02pw";
    let five = b"\x10\x1c\0\x04MQTT\x05\xc6\0\x3c\x02\x21\x01\0\x01c\x01\x01\0\x01t\0\x01m\0\x03bob\0\x02pw";
    for request in [&three[..], &five[..]] {
        assert_eq!(mqtt_login(request), login(Some("bob"), "pw"));
        for cut in 0..request.len() {
            assert_eq!(mqtt_login(&request[..cut]), None, "{cut}");
        }
    }
    assert_eq!(
        mqtt_login(b"\x10\x10\0\x04MQTT\x04\x80\0\x3c\0\0\0\x01a"),
        login(Some("a"), "")
    );
    assert_eq!(
        mqtt_login(b"\x10\x10\0\x04MQTT\x04\x40\0\x3c\0\0\0\x01a"),
        login(None, "a")
    );
    assert_eq!(
        mqtt_login(b"\x10\x0c\0\x04MQTT\x04\x02\0\x3c\0\0"),
        None,
        "nobody"
    );
    assert_eq!(mqtt_login(b"\x20\x0c\0\x04MQTT"), None);
    assert_eq!(
        mqtt_login(b"\x10\xff\xff\xff\xff\x01"),
        None,
        "endless size"
    );
}

#[test]
fn postgres_requests() {
    let start = b"\0\0\0\x20\0\x03\0\0database\0x\0user\0bob\0\0";
    assert_eq!(postgres_user(start).as_deref(), Some("bob"));
    assert_eq!(postgres_user(b"\0\0\0\x20\0\x03\0\0database\0x\0\0"), None);
    assert_eq!(postgres_user(b"short"), None);
}

#[test]
fn base64_texts() {
    for (text, plain) in [
        ("", ""),
        ("YTp+", "a:~"),
        ("YWI=", "ab"),
        ("Yz8/ ZA==", "c??d"),
        ("!", ""),
    ] {
        assert_eq!(decode64(text), plain);
    }
}
