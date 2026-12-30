use super::*;

/// A request as a client sends it: header, then body.
pub fn request(command: u8, body: &[u8]) -> Vec<u8> {
    let mut out = b"\xfeSMB\x40\0\0\0\0\0\0\0".to_vec();
    out.extend([command, 0]);
    out.resize(64, 0);
    out[24] = 7;
    out.extend(body);
    out
}

pub fn setup(token: &[u8]) -> Vec<u8> {
    let mut body = b"\x19\0\0\x01\0\0\0\0\0\0\0\0".to_vec();
    body.extend(88_u16.to_le_bytes());
    body.extend((token.len() as u16).to_le_bytes());
    body.extend([0; 8]);
    body.extend(token);
    request(1, &body)
}

/// Last message of the login, which gives the names.
pub fn names(user: &str, computer: &str, unicode: bool) -> Vec<u8> {
    let text = |t: &str| {
        if unicode {
            utf16(t)
        } else {
            t.as_bytes().to_vec()
        }
    };
    let (user, computer) = (text(user), text(computer));
    let mut out = [NTLM, b"\x03\0\0\0"].concat();
    out.resize(36, 0);
    let mut start = 64;
    for field in [&user, &computer] {
        let size = (field.len() as u16).to_le_bytes();
        out.extend([size, size].concat());
        out.extend((start as u32).to_le_bytes());
        start += field.len();
    }
    out.resize(60, 0);
    out.extend([u8::from(unicode), 0, 0, 0]);
    out.extend(user);
    out.extend(computer);
    out
}

fn status(answer: &[u8]) -> u32 {
    u32::from_le_bytes(answer[12..16].try_into().unwrap())
}

#[test]
fn a_whole_login() {
    let old = [b"\xffSMB\x72".as_slice(), b"SMB 2.???"].concat();
    let (hello, nobody) = answer(&old, "nas").unwrap();
    assert!(nobody.is_none() && hello[72..74] == [0xff, 2]);
    let (hello, _) = answer(&request(0, b""), "nas").unwrap();
    assert_eq!((hello[72..74].to_vec(), hello[28]), (vec![0x10, 2], 7));
    assert_eq!(
        hello.len() - 4,
        u32::from_be_bytes(hello[..4].try_into().unwrap()) as usize
    );

    let first = [NTLM, b"\x01\0\0\0"].concat();
    let host = utf16("NAS");
    for (token, tag) in [
        (first.clone(), b'N'),
        ([&b"\x60\x10"[..], &first].concat(), 0xa1),
    ] {
        let (challenge, nobody) = answer(&setup(&token), "nas").unwrap();
        assert!(nobody.is_none() && status(&challenge) == MORE);
        assert_eq!(challenge[76], tag, "same wrapping as the request");
        assert!(challenge.windows(host.len()).any(|w| w == host));
    }
    for unicode in [true, false] {
        let (end, visitor) = answer(&setup(&names("bob", "PC-1", unicode)), "nas").unwrap();
        assert_eq!(status(&end), REFUSED);
        let expected = Visitor {
            user: "bob".into(),
            computer: "PC-1".into(),
        };
        assert_eq!(visitor, Some(expected));
    }
}

#[test]
fn long_and_broken_messages() {
    assert_eq!(wrapped(4, &[0; 200])[..3], [4, 0x81, 200]);
    assert_eq!(answer(b"GET / HTTP/1.1", "nas"), None);
    assert_eq!(answer(&request(5, b""), "nas"), None);
    assert_eq!(answer(&setup(b"no login here"), "nas"), None);
    // Cut anywhere, or with sizes that point elsewhere: never a crash, never a wrong name.
    let whole = setup(&names("bob", "PC-1", true));
    for cut in 0..whole.len() {
        let visitor = answer(&whole[..cut], "nas").and_then(|(_, visitor)| visitor);
        assert_eq!(visitor, None, "{cut}");
    }
    for at in 88..whole.len() {
        let mut wrong = whole.clone();
        wrong[at] = 0xff;
        let _ = answer(&wrong, "nas");
    }
}
