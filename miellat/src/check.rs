//! Regular check that every decoy still answers: a broken honeypot looks like a healthy network.

use crate::event::{SECOND, Service};
use crate::hub::Hub;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpSocket, UdpSocket};
use tokio::time::{sleep, timeout};

/// What a decoy says to our own connections, and only to them.
pub const HELLO: &[u8] = b"miellat";
const TIMEOUT: Duration = SECOND.saturating_mul(5);
const EVERY: Duration = SECOND.saturating_mul(if cfg!(test) { 5 } else { 3600 });

async fn answers_udp(hub: &Hub, port: u16) -> std::io::Result<bool> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let own = socket.local_addr()?;
    hub.add_own(own);
    let mut hello = [0; HELLO.len()];
    let visit = async {
        socket.connect((Ipv4Addr::LOCALHOST, port)).await?;
        socket.send(b"?").await?;
        socket.recv(&mut hello).await
    };
    let result = timeout(TIMEOUT, visit).await;
    hub.is_own(own);
    result??;
    Ok(hello == HELLO)
}

async fn answers(hub: &Hub, port: u16) -> std::io::Result<bool> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let own = socket.local_addr()?;
    // Told before connecting: the visit must raise no alert.
    hub.add_own(own);
    let visit = async {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut stream = socket.connect(address).await?;
        let mut hello = Vec::new();
        stream.read_to_end(&mut hello).await?;
        Ok(hello == HELLO)
    };
    let result = timeout(TIMEOUT, visit).await;
    hub.is_own(own);
    result?
}

pub async fn broken(hub: &Hub, services: &[(Service, u16)]) -> Vec<Service> {
    let mut broken = Vec::new();
    for (service, port) in services {
        let answer = if service.is_udp() {
            answers_udp(hub, *port).await
        } else {
            answers(hub, *port).await
        };
        if !matches!(answer, Ok(true)) {
            broken.push(*service);
        }
    }
    broken
}

pub async fn watch(hub: Arc<Hub>, services: Vec<(Service, u16)>) {
    loop {
        sleep(EVERY).await;
        hub.set_broken(broken(&hub, &services).await);
    }
}

#[cfg(test)]
#[path = "tests/check.rs"]
mod tests;
