//! The page shown inside Home Assistant (Ingress). Home Assistant authenticates users;
//! this server only talks to its proxy.

use crate::event::SECOND;
use crate::hub::Hub;
use crate::traps::parse_head;
use std::io::Result;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

/// Address of the Home Assistant proxy, the only allowed client.
pub const PROXY: &str = "172.30.32.2";
const PORT: u16 = 8099;
const TIMEOUT: Duration = SECOND.saturating_mul(10);
const MAX_HEAD: usize = 16_384;
/// The list of the devices of the home is the longest request.
const MAX_BODY: usize = 65_536;

pub async fn listen() -> Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::UNSPECIFIED, PORT)).await
}

pub async fn serve(listener: TcpListener, proxy: IpAddr, hub: Arc<Hub>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) if peer.ip() == proxy => {
                let hub = hub.clone();
                tokio::spawn(async move { timeout(TIMEOUT, answer(stream, &hub)).await });
            }
            // Anyone else is disconnected without a word.
            Ok(_) => {}
            Err(_) => sleep(SECOND / 5).await,
        }
    }
}

/// Devices this request comes from, as told by the Home Assistant proxy.
fn viewers(head: &str) -> Vec<IpAddr> {
    let forwarded = head.lines().filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("x-forwarded-for")
            .then_some(value)
    });
    let addresses = forwarded.flat_map(|value| value.split(','));
    addresses.filter_map(|ip| ip.trim().parse().ok()).collect()
}

async fn answer(stream: TcpStream, hub: &Hub) -> Result<()> {
    let mut stream = BufReader::new(stream);
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") && head.len() < MAX_HEAD {
        head.push(stream.read_u8().await?);
    }
    let head = String::from_utf8_lossy(&head);
    let request = parse_head(&head);
    let mut body = vec![0; request.length.min(MAX_BODY)];
    stream.read_exact(&mut body).await?;

    // A page from another site cannot add this header without permission.
    let ours = head.to_ascii_lowercase().contains("\r\nx-miellat: 1\r\n");
    hub.set_viewers(viewers(&head));
    let (status, kind, content) = match (request.method, request.path) {
        ("GET", "/") => (
            "200 OK",
            "text/html",
            include_str!("panel.html").to_string(),
        ),
        ("GET", "/data") => ("200 OK", "application/json", hub.panel().to_string()),
        ("GET", "/alerts") => ("200 OK", "application/json", hub.alerts().to_string()),
        ("GET", "/acts") => ("200 OK", "application/json", hub.acts().to_string()),
        ("GET", "/notices") => ("200 OK", "application/json", hub.notices().to_string()),
        ("GET", "/devices") => ("200 OK", "application/json", hub.devices().to_string()),
        ("GET", "/network") => ("200 OK", "application/json", hub.network().to_string()),
        ("GET", "/miellat.json") => ("200 OK", "application/json", hub.alerts().to_string()),
        ("GET", "/miellat.csv") => ("200 OK", "text/csv", hub.csv()),
        ("POST", "/command") if ours => {
            hub.command(&body, false);
            ("200 OK", "application/json", hub.panel().to_string())
        }
        ("POST", "/reset") if ours => {
            hub.command(br#"{"action":"clear"}"#, false);
            ("200 OK", "application/json", hub.panel().to_string())
        }
        ("POST", "/webhooks") if ours => {
            hub.create_webhooks()?;
            ("200 OK", "application/json", hub.panel().to_string())
        }
        ("POST", _) => ("403 Forbidden", "text/plain", String::new()),
        _ => ("404 Not Found", "text/plain", String::new()),
    };
    let answer = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; \
         script-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'self'\r\n\
         Connection: close\r\n\r\n{content}",
        content.len(),
    );
    stream.write_all(answer.as_bytes()).await?;
    stream.shutdown().await
}

#[cfg(test)]
#[path = "tests/panel.rs"]
mod tests;
