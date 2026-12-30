//! Minimal HTTP client for the local Home Assistant and Supervisor, and alert delivery.

use crate::event::SECOND;
use crate::hub::Hub;
use serde_json::json;
use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

const TIMEOUT: Duration = SECOND.saturating_mul(10);
const MAX_RESPONSE: u64 = 65_536;
const HEARTBEAT: Duration = SECOND.saturating_mul(300);

/// Sends one request. HTTP/1.0 keeps the answer simple: no chunks, no keep-alive.
pub async fn request(
    base: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> Result<(u16, String)> {
    let host = base
        .strip_prefix("http://")
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "only http:// URLs are supported"))?
        .trim_end_matches('/');
    let address = if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:80")
    };
    let auth = token.map_or(String::new(), |t| format!("Authorization: Bearer {t}\r\n"));
    let request = format!(
        "{method} {path} HTTP/1.0\r\nHost: {host}\r\n{auth}Content-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    timeout(TIMEOUT, async {
        let mut stream = TcpStream::connect(address).await?;
        stream.write_all(request.as_bytes()).await?;
        let mut raw = Vec::new();
        stream.take(MAX_RESPONSE).read_to_end(&mut raw).await?;
        let text = String::from_utf8_lossy(&raw);
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "invalid HTTP answer"))?;
        Ok((status, body.to_string()))
    })
    .await
    .map_err(|_| Error::new(ErrorKind::TimedOut, "no answer"))?
}

async fn post(base: &str, id: &str, body: &str) -> Result<()> {
    let (status, _) = request(base, "POST", &format!("/api/webhook/{id}"), None, body).await?;
    if status == 200 {
        Ok(())
    } else {
        Err(Error::other(format!("HTTP {status}")))
    }
}

/// Waits 1, 2, 4... seconds between attempts, up to one minute.
fn longer(wait: u32) -> u32 {
    (wait * 2).min(60)
}

/// Delivers queued alerts in order, and keeps them while Home Assistant is down.
pub async fn deliver(hub: Arc<Hub>, base: String, id: String) {
    let mut wait = 1;
    loop {
        let Some(event) = hub.next_queued() else {
            hub.queued.notified().await;
            continue;
        };
        let body = serde_json::to_string(&event).unwrap_or_default();
        match post(&base, &id, &body).await {
            Ok(()) => wait = 1,
            Err(e) => {
                eprintln!("webhook failed, retry in {wait} s: {e}");
                hub.requeue(event, true);
                sleep(SECOND.saturating_mul(wait)).await;
                wait = longer(wait);
            }
        }
    }
}

/// Webhooks created from the panel: starts as soon as they exist.
pub async fn created(hub: Arc<Hub>, base: String) {
    let [alert, life] = loop {
        if let Some(ids) = hub.webhooks() {
            break ids;
        }
        hub.queued.notified().await;
    };
    tokio::spawn(deliver(hub, base.clone(), alert));
    tokio::spawn(heartbeat(base, life));
}

/// Regular sign of life: Home Assistant raises the alarm when it stops.
pub async fn heartbeat(base: String, id: String) {
    let body = json!({"event_type": "heartbeat"}).to_string();
    loop {
        let result = post(&base, &id, &body).await;
        if let Err(e) = &result {
            eprintln!("heartbeat failed: {e}");
        }
        sleep(if result.is_ok() { HEARTBEAT } else { TIMEOUT }).await;
    }
}

#[cfg(test)]
#[path = "tests/webhook.rs"]
mod tests;
