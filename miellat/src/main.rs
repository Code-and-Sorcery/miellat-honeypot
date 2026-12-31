//! Lightweight LAN honeypot for Home Assistant.

mod check;
mod clues;
mod config;
mod defense;
mod event;
mod hub;
mod mqtt;
mod network;
mod panel;
mod seal;
mod shell;
mod smb;
mod state;
mod tracker;
mod traps;
mod webhook;

use config::Options;
use event::{Service, text};
use hub::Hub;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};

#[cfg(target_os = "linux")]
const NOBODY: u32 = 65534;
const MAX_PAGE: u64 = 262_144;

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}

/// Gives up root for good. Options and the custom page are read before this.
#[cfg(target_os = "linux")]
fn drop_privileges(state_dir: &Path) -> Result<(), String> {
    use nix::unistd::{Gid, Uid, getuid, setgid, setgroups, setuid};
    if !getuid().is_root() {
        return Ok(());
    }
    let (uid, gid) = (Uid::from_raw(NOBODY), Gid::from_raw(NOBODY));
    std::os::unix::fs::chown(state_dir, Some(NOBODY), Some(NOBODY)).map_err(text)?;
    setgroups(&[])
        .and_then(|()| setgid(gid))
        .and_then(|()| setuid(uid))
        .map_err(|e| format!("cannot give up root: {e}"))?;
    // Must fail: otherwise the honeypot would still be able to become root again.
    expect_refused(setuid(Uid::from_raw(0)).is_err())
}

#[cfg(target_os = "linux")]
fn expect_refused(refused: bool) -> Result<(), String> {
    refused
        .then_some(())
        .ok_or_else(|| "root privileges are still available".into())
}

#[cfg(not(target_os = "linux"))]
fn drop_privileges(_: &Path) -> Result<(), String> {
    Ok(())
}

fn custom_page(path: &str) -> Option<String> {
    let size = std::fs::metadata(path).ok()?.len();
    if size > MAX_PAGE {
        eprintln!("{path} is larger than 256 KB: ignored");
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn start() -> Result<(), String> {
    let path = env("MIELLAT_OPTIONS", "/data/options.json");
    let json = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let options = Options::parse(&json)?;
    let page = custom_page(&env("MIELLAT_PAGE", "/config/index.html"));
    let state_dir = PathBuf::from(env("MIELLAT_STATE", "/data/state"));
    std::fs::create_dir_all(&state_dir).map_err(|e| format!("{}: {e}", state_dir.display()))?;
    drop_privileges(&state_dir)?;

    let hub = Arc::new(Hub::new(&options, state_dir.join("state.json"))?);
    let decoy = Arc::new(traps::Decoy::new(&options, page));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(text)?
        .block_on(run(options, hub, decoy))
}

async fn run(options: Options, hub: Arc<Hub>, decoy: Arc<traps::Decoy>) -> Result<(), String> {
    let mut stop = signal(SignalKind::terminate()).map_err(text)?;

    for service in Service::ALL {
        if service.is_udp() {
            let socket = traps::listen_udp(service)
                .await
                .map_err(|e| format!("{}: {e}", service.key()))?;
            tokio::spawn(traps::serve_udp(socket, service, hub.clone()));
            continue;
        }
        let listener = traps::listen(service)
            .await
            .map_err(|e| format!("{}: {e}", service.key()))?;
        tokio::spawn(traps::serve(listener, service, hub.clone(), decoy.clone()));
    }
    let proxy = env("MIELLAT_PANEL_CLIENT", panel::PROXY);
    let proxy = proxy.parse().map_err(text)?;
    let listener = panel::listen().await.map_err(|e| format!("panel: {e}"))?;
    tokio::spawn(panel::serve(listener, proxy, hub.clone()));
    println!("miellat {} ready", env!("CARGO_PKG_VERSION"));

    let base = options.homeassistant_url;
    if options.webhook_id.is_none() && options.heartbeat_webhook_id.is_none() {
        tokio::spawn(webhook::created(hub.clone(), base.clone()));
    }
    if let Some(id) = options.webhook_id {
        tokio::spawn(webhook::deliver(hub.clone(), base.clone(), id));
    }
    // Only started once every decoy listens: a heartbeat means "really running".
    if let Some(id) = options.heartbeat_webhook_id {
        tokio::spawn(webhook::heartbeat(base, id));
    }
    if options.mqtt
        && let Ok(token) = std::env::var("SUPERVISOR_TOKEN")
    {
        let supervisor = env("MIELLAT_SUPERVISOR", "http://supervisor");
        tokio::spawn(mqtt::run(hub.clone(), supervisor, token));
    }
    if options.test_on_start {
        hub.test();
    }

    let ports = Service::ALL.map(|service| (service, service.port()));
    tokio::spawn(check::watch(hub.clone(), ports.to_vec()));
    tokio::spawn(network::watch(hub.clone()));
    tokio::spawn(maintain(hub.clone(), Duration::from_secs(600)));
    tokio::select! {
        _ = stop.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    hub.save();
    mqtt::say_goodbye(&hub).await;
    Ok(())
}

/// Saves the counters, and refreshes the 24 h and 7 day ones as time passes.
async fn maintain(hub: Arc<Hub>, period: Duration) {
    loop {
        tokio::time::sleep(period).await;
        hub.save();
        hub.publish_state();
    }
}

fn main() -> ExitCode {
    match start() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fatal: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[path = "tests/main.rs"]
mod tests;
