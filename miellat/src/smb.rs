//! Windows file sharing, up to the login: enough to learn who knocks, with which name and
//! from which computer. Nobody gets further.

/// Known by every client since Windows 7.
const DIALECT: u16 = 0x0210;
const MORE: u32 = 0xC000_0016;
const REFUSED: u32 = 0xC000_006D;
/// Only NTLM is offered.
const OFFER: [u8; 30] = [
    0x60, 0x1c, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, 0xa0, 0x12, 0x30, 0x10, 0xa0, 0x0e,
    0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
];
const NTLM: &[u8] = b"NTLMSSP\0";

/// Username and computer.
#[derive(Debug, PartialEq, Eq)]
pub struct Visitor {
    pub user: String,
    pub computer: String,
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn number(data: &[u8], at: usize, size: usize) -> Option<usize> {
    let bytes = data.get(at..at + size)?;
    Some(bytes.iter().rev().fold(0, |n, b| n << 8 | usize::from(*b)))
}

/// Header of an answer: the command and the numbers of the request are sent back.
fn message(request: &[u8], status: u32, body: &[u8]) -> Vec<u8> {
    let copy = |from: usize, to: usize| request.get(from..to).unwrap_or(&[0; 8][..to - from]);
    let mut out = b"\xfeSMB\x40\0\0\0".to_vec();
    out.extend(status.to_le_bytes());
    out.extend(copy(12, 14));
    // One credit, "answer", no other message behind.
    out.extend(b"\x01\0\x01\0\0\0\0\0\0\0");
    out.extend(copy(24, 32));
    out.extend([0; 8]);
    out.extend(b"\x01\0\0\0\0\0\0\0");
    out.extend([0; 16]);
    out.extend(body);
    framed(&out)
}

fn framed(message: &[u8]) -> Vec<u8> {
    let size = (message.len() as u32).to_be_bytes();
    [&size[..], message].concat()
}

fn negotiate(request: &[u8], dialect: u16) -> Vec<u8> {
    let mut body = b"\x41\0\x01\0".to_vec();
    body.extend(dialect.to_le_bytes());
    body.extend([0; 2]);
    body.extend(b"miellat-nas-0001");
    body.extend([0; 4]);
    for _ in 0..3 {
        body.extend(65_536_u32.to_le_bytes());
    }
    body.extend([0; 16]);
    body.extend(128_u16.to_le_bytes());
    body.extend((OFFER.len() as u16).to_le_bytes());
    body.extend([0; 4]);
    body.extend(OFFER);
    message(request, 0, &body)
}

/// Length of ASN.1, for less than 256 bytes.
fn wrapped(tag: u8, content: &[u8]) -> Vec<u8> {
    let size = content.len() as u8;
    let head = if size < 128 {
        vec![tag, size]
    } else {
        vec![tag, 0x81, size]
    };
    [head, content.to_vec()].concat()
}

fn challenge(host: &str) -> Vec<u8> {
    let name = utf16(&host.to_uppercase());
    let size = (name.len() as u16).to_le_bytes();
    let mut pairs = Vec::new();
    for kind in [2, 1] {
        pairs.extend([kind, 0]);
        pairs.extend(size);
        pairs.extend(&name);
    }
    pairs.extend([0; 4]);
    let pairs_size = (pairs.len() as u16).to_le_bytes();
    let mut out = [NTLM, b"\x02\0\0\0"].concat();
    out.extend([size, size].concat());
    out.extend(56_u32.to_le_bytes());
    out.extend(0x628A_8205_u32.to_le_bytes());
    out.extend(b"\x4d\x69\x65\x6c\x6c\x61\x74\x21");
    out.extend([0; 8]);
    out.extend([pairs_size, pairs_size].concat());
    out.extend((56 + name.len() as u32).to_le_bytes());
    out.extend(b"\x0a\0\x61\x4a\0\0\0\x0f");
    out.extend(name);
    out.extend(pairs);
    out
}

fn session(request: &[u8], status: u32, token: &[u8]) -> Vec<u8> {
    let mut body = b"\x09\0\0\0\x48\0".to_vec();
    body.extend((token.len() as u16).to_le_bytes());
    body.extend(token);
    message(request, status, &body)
}

fn visitor(ntlm: &[u8]) -> Option<Visitor> {
    let field = |at: usize| {
        let (size, start) = (number(ntlm, at, 2)?, number(ntlm, at + 4, 4)?);
        let bytes = ntlm.get(start..start.checked_add(size)?)?;
        let unicode = number(ntlm, 60, 4)? & 1 == 1;
        Some(if unicode {
            let pairs = bytes.as_chunks().0.iter();
            let letters: Vec<_> = pairs.map(|pair| u16::from_le_bytes(*pair)).collect();
            String::from_utf16_lossy(&letters)
        } else {
            String::from_utf8_lossy(bytes).into_owned()
        })
    };
    Some(Visitor {
        user: field(36)?,
        computer: field(44)?,
    })
}

/// What to answer to a message, and who sent it once they say so. None: end of the visit.
pub fn answer(request: &[u8], host: &str) -> Option<(Vec<u8>, Option<Visitor>)> {
    // Old clients start with the first version, and are asked to come back with the second.
    if request.starts_with(b"\xffSMB\x72") {
        return Some((negotiate(&[], 0x02FF), None));
    }
    if !request.starts_with(b"\xfeSMB") {
        return None;
    }
    match number(request, 12, 2)? {
        0 => Some((negotiate(request, DIALECT), None)),
        1 => {
            let start = request.windows(NTLM.len()).position(|w| w == NTLM)?;
            let ntlm = &request[start..];
            if number(ntlm, 8, 4)? == 3 {
                return Some((session(request, REFUSED, &[]), visitor(ntlm)));
            }
            let token = challenge(host);
            // Sent back in the same wrapping as the request, if any.
            let bare = number(request, 76, 2)? == start;
            let token = if bare {
                token
            } else {
                let state = b"\xa0\x03\x0a\x01\x01";
                let method = wrapped(0xa1, &OFFER[18..]);
                let token = wrapped(0xa2, &wrapped(0x04, &token));
                let all = [&state[..], &method, &token].concat();
                wrapped(0xa1, &wrapped(0x30, &all))
            };
            Some((session(request, MORE, &token), None))
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "tests/smb.rs"]
pub mod tests;
