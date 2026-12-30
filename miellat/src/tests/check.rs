use super::*;
use crate::config::Options;
use crate::event::Kind;
use crate::traps::serve_udp;
use crate::traps::{Decoy, serve};
use tokio::net::TcpListener;

#[tokio::test]
async fn broken_decoys_are_told_once() {
    let options = Options {
        webhook_id: Some("x".into()),
        ..Options::default()
    };
    let hub = Arc::new(Hub::new(&options, "/nonexistent/s.json".into()).unwrap());
    let decoy = Arc::new(Decoy::new(&options, None));
    let mut services = Vec::new();
    let mut tasks = Vec::new();
    for service in [Service::Http, Service::Ftp, Service::Ssh] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        services.push((service, listener.local_addr().unwrap().port()));
        tasks.push(tokio::spawn(serve(
            listener,
            service,
            hub.clone(),
            decoy.clone(),
        )));
    }
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    services.push((Service::Snmp, socket.local_addr().unwrap().port()));
    tasks.push(tokio::spawn(serve_udp(socket, Service::Snmp, hub.clone())));
    assert!(broken(&hub, &services).await.is_empty());
    tasks[3].abort();
    let _ = (&mut tasks[3]).await;
    assert_eq!(broken(&hub, &services).await, [Service::Snmp]);
    services.pop();
    assert!(hub.next_queued().is_none(), "our own visits raise no alert");
    // One is stopped, another accepts connections without ever answering.
    tasks[0].abort();
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    services[1].1 = silent.local_addr().unwrap().port();
    let watching = tokio::spawn(watch(hub.clone(), services));
    let told = loop {
        if let Some(event) = hub.next_queued() {
            break event;
        }
        sleep(SECOND).await;
    };
    assert_eq!(
        (told.kind, told.message.as_str()),
        (Kind::Fault, "HTTP, FTP")
    );
    assert_eq!(hub.panel()["summary"]["broken"][1], "ftp");
    watching.abort();
    hub.set_broken(vec![Service::Http, Service::Ftp]);
    assert!(hub.next_queued().is_none(), "already told");
    hub.set_broken(Vec::new());
    assert!(hub.next_queued().is_none());
    assert_eq!(
        hub.panel()["summary"]["broken"].as_array().unwrap().len(),
        0
    );
}
