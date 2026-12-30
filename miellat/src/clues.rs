//! Recognizes tools, web attacks and usernames in what visitors send.
//! Only our own words come out of here, except usernames, cleaned by the caller.

use crate::event::Lang;

/// What the visitor's text reveals, and whether honest software also uses it.
const TOOLS: [(&str, &str, bool); 26] = [
    ("nmap", "Nmap", true),
    ("trinity.txt.bak", "Nmap", true),
    ("masscan", "Masscan", true),
    ("zgrab", "ZGrab", true),
    ("nikto", "Nikto", true),
    ("sqlmap", "sqlmap", true),
    ("gobuster", "Gobuster", true),
    ("dirbuster", "DirBuster", true),
    ("feroxbuster", "feroxbuster", true),
    ("fuzz faster", "ffuf", true),
    ("wfuzz", "Wfuzz", true),
    ("wpscan", "WPScan", true),
    ("hydra", "Hydra", true),
    ("nuclei", "Nuclei", true),
    ("nessus", "Nessus", true),
    ("openvas", "OpenVAS", true),
    ("metasploit", "Metasploit", true),
    ("l9explore", "LeakIX", true),
    ("libssh", "libssh", false),
    ("paramiko", "Paramiko", false),
    ("python", "Python", false),
    ("go-http-client", "Go", false),
    ("ssh-2.0-go", "Go", false),
    ("curl/", "curl", false),
    ("wget", "Wget", false),
    ("openssh", "OpenSSH", false),
];

/// Passwords built into the Mirai family, which takes over cameras and routers.
const MIRAI: [&str; 10] = [
    "xc3511",
    "vizxv",
    "7ujMko0admin",
    "7ujMko0vizxv",
    "juantech",
    "Zte521",
    "hi3518",
    "klv1234",
    "jvbzd",
    "ikwb",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tool {
    pub name: &'static str,
    /// Made to explore or to attack.
    pub hostile: bool,
}

pub fn tool(text: &str) -> Option<Tool> {
    let text = text.to_lowercase();
    TOOLS
        .iter()
        .find(|(sign, ..)| text.contains(sign))
        .map(|&(_, name, hostile)| Tool { name, hostile })
}

/// Compared, never kept.
pub fn botnet(password: &str) -> Option<Tool> {
    MIRAI.contains(&password).then_some(Tool {
        name: "Mirai",
        hostile: true,
    })
}

/// Known attacks: sign, French name, English name.
const ATTACKS: [(&str, &str, &str); 27] = [
    ("union select", "injection SQL", "SQL injection"),
    ("' or ", "injection SQL", "SQL injection"),
    ("'or'", "injection SQL", "SQL injection"),
    ("sleep(", "injection SQL", "SQL injection"),
    ("../", "lecture de fichiers", "file access"),
    ("/etc/passwd", "lecture de fichiers", "file access"),
    ("win.ini", "lecture de fichiers", "file access"),
    ("<script", "injection de script", "script injection"),
    (";wget", "injection de commande", "command injection"),
    ("; wget", "injection de commande", "command injection"),
    (";curl", "injection de commande", "command injection"),
    ("; curl", "injection de commande", "command injection"),
    ("|sh", "injection de commande", "command injection"),
    ("$(", "injection de commande", "command injection"),
    (
        "/shell?",
        "faille d'enregistreur vidéo",
        "video recorder flaw",
    ),
    (
        "/device.rsp",
        "faille d'enregistreur vidéo",
        "video recorder flaw",
    ),
    ("/sdk/weblanguage", "faille de caméra", "camera flaw"),
    ("/setup.cgi", "faille de routeur", "router flaw"),
    ("/hnap1", "faille de routeur", "router flaw"),
    ("/goform/", "faille de routeur", "router flaw"),
    ("/boaform/", "faille de routeur", "router flaw"),
    ("/gponform/", "faille de routeur", "router flaw"),
    ("/cgi-bin/luci", "faille de routeur", "router flaw"),
    ("eval-stdin.php", "faille PHP", "PHP flaw"),
    ("allow_url_include", "faille PHP", "PHP flaw"),
    ("/wls-wsat", "faille WebLogic", "WebLogic flaw"),
    ("/actuator/", "faille Spring", "Spring flaw"),
];

/// Looks at the address and the form. Headers only count for the two attacks that use
/// them: the cookies of an honest browser can hold anything.
pub fn web_attack(asked: &str, headers: &str, lang: Lang) -> Option<&'static str> {
    let (asked, headers) = (asked.to_lowercase(), headers.to_lowercase());
    if asked.contains("${jndi:") || headers.contains("${jndi:") {
        return Some("Log4Shell");
    }
    if headers.contains("() {") {
        return Some("Shellshock");
    }
    ATTACKS
        .iter()
        .find(|(sign, ..)| asked.contains(sign))
        .map(|&(_, fr, en)| if lang == Lang::Fr { fr } else { en })
}

/// Username, then password, as far as the protocol shows them.
pub type Login = (Option<String>, String);

fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (taken, rest) = data.split_at_checked(n)?;
    *data = rest;
    Some(taken)
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Remote desktop: the client says who it is before anything else.
pub fn rdp_user(data: &[u8]) -> Option<String> {
    let text = lossy(data);
    let user = text.split_once("mstshash=")?.1.split(['\r', '\n']).next()?;
    (!user.is_empty()).then(|| user.to_string())
}

/// MySQL answer to our greeting: 4 bytes of header, 32 of options, then the name.
pub fn mysql_user(data: &[u8]) -> Option<String> {
    let name = data.get(36..)?.split(|b| *b == 0).next()?;
    (!name.is_empty()).then(|| lossy(name))
}

/// TFTP: read (1) or write (2), then the name of the file.
pub fn tftp_file(data: &[u8]) -> Option<String> {
    let name = data.strip_prefix(&[0, 1]).or(data.strip_prefix(&[0, 2]))?;
    name.split(|b| *b == 0).next().map(lossy)
}

/// PostgreSQL: a list of names and values after 8 bytes.
pub fn postgres_user(data: &[u8]) -> Option<String> {
    let mut words = data.get(8..)?.split(|b| *b == 0);
    while let (Some(name), Some(value)) = (words.next(), words.next()) {
        if name == b"user" {
            return Some(lossy(value));
        }
    }
    None
}

/// Anything that is not base64 is skipped.
pub fn decode64(text: &str) -> String {
    let (mut bits, mut count, mut out) = (0_u32, 0, Vec::new());
    for letter in text.bytes() {
        let digit = match letter {
            b'A'..=b'Z' => letter - b'A',
            b'a'..=b'z' => letter - b'a' + 26,
            b'0'..=b'9' => letter - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        bits = bits << 6 | u32::from(digit);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    lossy(&out)
}

fn mqtt_number(data: &mut &[u8]) -> Option<usize> {
    let mut value = 0;
    for shift in 0..4 {
        let byte = take(data, 1)?[0];
        value |= usize::from(byte & 127) << (7 * shift);
        if byte < 128 {
            return Some(value);
        }
    }
    None
}

fn mqtt_text(data: &mut &[u8]) -> Option<String> {
    let size = take(data, 2)?;
    let size = usize::from(size[0]) << 8 | usize::from(size[1]);
    take(data, size).map(lossy)
}

/// MQTT connection request, versions 3 and 5.
pub fn mqtt_login(mut data: &[u8]) -> Option<Login> {
    let data = &mut data;
    if take(data, 1)?[0] != 0x10 {
        return None;
    }
    mqtt_number(data)?;
    mqtt_text(data)?;
    let start = take(data, 4)?;
    let (five, flags) = (start[0] == 5, start[1]);
    let options = |data: &mut &[u8]| {
        let size = if five { mqtt_number(data)? } else { 0 };
        take(data, size).map(|_| ())
    };
    options(data)?;
    mqtt_text(data)?;
    if flags & 4 != 0 {
        options(data)?;
        mqtt_text(data)?;
        mqtt_text(data)?;
    }
    if flags & 0xC0 == 0 {
        return None;
    }
    let user = if flags & 0x80 != 0 {
        Some(mqtt_text(data)?)
    } else {
        None
    };
    let password = if flags & 0x40 != 0 {
        mqtt_text(data)?
    } else {
        String::new()
    };
    Some((user, password))
}

/// Redis: "AUTH [user] password", typed or sent by a program.
pub fn redis_login(data: &[u8]) -> Option<Login> {
    let text = lossy(data);
    let mut words = text
        .split_whitespace()
        .filter(|word| !word.starts_with(['*', '$']))
        .skip_while(|word| !word.eq_ignore_ascii_case("auth"))
        .skip(1);
    let first = words.next()?.to_string();
    Some(match words.next() {
        Some(password) => (Some(first), password.to_string()),
        None => (None, first),
    })
}

#[cfg(test)]
#[path = "tests/clues.rs"]
mod tests;
