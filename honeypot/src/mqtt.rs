//! Home Assistant entities through MQTT discovery.

use crate::event::{Kind, SECOND, Service, text};
use crate::hub::{Hub, TOPIC_EVENT, TOPIC_STATE};
use crate::webhook::request;
use rumqttc::{AsyncClient, Event, LastWill, MqttOptions, Packet, QoS};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use tokio::time::sleep;

const BROKER_RETRY: Duration = SECOND.saturating_mul(60);
const RECONNECT: Duration = SECOND.saturating_mul(10);
const RESEND: Duration = SECOND.saturating_mul(30);
const TOPIC_STATUS: &str = "honeypot/status";
const TOPIC_COMMAND: &str = "honeypot/command";
const TOPIC_DISCOVERY: &str = "homeassistant/device/honeypot/config";

#[derive(Deserialize)]
struct Broker {
    host: String,
    port: u16,
    #[serde(default)]
    ssl: bool,
    username: Option<String>,
    password: Option<String>,
}

/// The Supervisor hands out broker credentials: nothing to configure.
async fn broker(supervisor: &str, token: &str) -> Result<Broker, String> {
    let (status, body) = request(supervisor, "GET", "/services/mqtt", Some(token), "")
        .await
        .map_err(text)?;
    if status != 200 {
        return Err(format!("no MQTT broker available (HTTP {status})"));
    }
    #[derive(Deserialize)]
    struct Answer {
        data: Broker,
    }
    let broker = serde_json::from_str::<Answer>(&body).map_err(text)?.data;
    if broker.ssl {
        return Err("MQTT over TLS is not supported".into());
    }
    Ok(broker)
}

pub async fn run(hub: Arc<Hub>, supervisor: String, token: String) {
    let mut last_error = String::new();
    let broker = loop {
        match broker(&supervisor, &token).await {
            Ok(broker) => break broker,
            Err(e) => {
                if e != last_error {
                    eprintln!("MQTT entities disabled for now: {e}");
                    last_error = e;
                }
                sleep(BROKER_RETRY).await;
            }
        }
    };
    let mut options = MqttOptions::new("home-assistant-honeypot", broker.host, broker.port);
    options.set_keep_alive(Duration::from_secs(60));
    options.set_max_packet_size(8_192, 32_768);
    options.set_last_will(LastWill::new(
        TOPIC_STATUS,
        "offline",
        QoS::AtLeastOnce,
        true,
    ));
    if let Some(user) = broker.username {
        options.set_credentials(user, broker.password.unwrap_or_default());
    }
    let (client, mut events) = AsyncClient::new(options, 64);
    let _ = hub.mqtt.set(client.clone());
    let again = hub.clone();
    tokio::spawn(async move {
        loop {
            sleep(RESEND).await;
            again.resend(RESEND);
        }
    });
    loop {
        match events.poll().await {
            Ok(Event::Incoming(Packet::ConnAck(_))) => {
                println!("MQTT connected");
                hub.online.store(true, Relaxed);
                let _ = client.try_subscribe(TOPIC_COMMAND, QoS::AtLeastOnce);
                let config = discovery().to_string();
                let _ = client.try_publish(TOPIC_DISCOVERY, QoS::AtLeastOnce, true, config);
                let _ = client.try_publish(TOPIC_STATUS, QoS::AtLeastOnce, true, "online");
                hub.publish_state();
            }
            // A retained command would be replayed at every start: ignored.
            Ok(Event::Incoming(Packet::Publish(p))) if p.topic == TOPIC_COMMAND && !p.retain => {
                hub.command(&p.payload);
            }
            Ok(_) => {}
            Err(e) => {
                hub.online.store(false, Relaxed);
                eprintln!("MQTT connection lost, retrying: {e}");
                sleep(RECONNECT).await;
            }
        }
    }
}

pub async fn say_goodbye(hub: &Hub) {
    if let Some(client) = hub.mqtt.get() {
        let _ = client.try_publish(TOPIC_STATUS, QoS::AtLeastOnce, true, "offline");
        sleep(Duration::from_millis(300)).await;
    }
}

/// Adds the keys of a JSON object to another one.
fn merge(mut a: Value, b: Value) -> Value {
    for (key, value) in b.as_object().into_iter().flatten() {
        a[key] = value.clone();
    }
    a
}

fn discovery() -> Value {
    let mut components = Map::new();
    let mut add = |id: &str, platform: &str, name: &str, icon: &str, extra: Value| {
        let mut c = json!({
            "platform": platform,
            "unique_id": format!("honeypot_{id}"),
            "default_entity_id": format!("{platform}.honeypot_{id}"),
            "name": name,
        });
        if !icon.is_empty() {
            c["icon"] = icon.into();
        }
        if id != "running" {
            c["availability_topic"] = TOPIC_STATUS.into();
        }
        components.insert(id.to_string(), merge(c, extra));
    };
    let state = |template: &str| json!({"state_topic": TOPIC_STATE, "value_template": template});

    add(
        "running",
        "binary_sensor",
        "Running",
        "",
        json!({
            "state_topic": TOPIC_STATUS, "payload_on": "online", "payload_off": "offline",
            "device_class": "running", "entity_category": "diagnostic",
        }),
    );
    add(
        "alert",
        "event",
        "Alert",
        "mdi:shield-alert",
        json!({"state_topic": TOPIC_EVENT, "event_types": Kind::NAMES}),
    );
    add(
        "last_alert",
        "sensor",
        "Last alert",
        "",
        merge(
            state("{{ value_json.last.timestamp if value_json.last else None }}"),
            json!({
                "device_class": "timestamp",
                "json_attributes_topic": TOPIC_STATE,
                "json_attributes_template": "{{ (value_json.last or {}) | tojson }}",
            }),
        ),
    );
    add(
        "last_ip",
        "sensor",
        "Last IP address",
        "mdi:ip-network",
        state("{{ value_json.last.ip if value_json.last else None }}"),
    );
    add(
        "last_severity",
        "sensor",
        "Last severity",
        "mdi:alert",
        merge(
            state("{{ value_json.last.severity if value_json.last else None }}"),
            json!({"device_class": "enum", "options": ["low", "high", "critical"]}),
        ),
    );
    for (id, name) in [
        ("alerts_24h", "Alerts 24 h"),
        ("alerts_7d", "Alerts 7 days"),
    ] {
        add(
            id,
            "sensor",
            name,
            "mdi:counter",
            merge(
                state(&format!("{{{{ value_json.{id} }}}}")),
                json!({"state_class": "measurement"}),
            ),
        );
    }
    add(
        "known_devices",
        "sensor",
        "Known devices",
        "mdi:check-network",
        merge(
            state("{{ value_json.known | count }}"),
            json!({
                "entity_category": "diagnostic",
                "json_attributes_topic": TOPIC_STATE,
                "json_attributes_template": "{{ {'addresses': value_json.known} | tojson }}",
            }),
        ),
    );
    for service in Service::ALL {
        let key = service.key();
        add(
            &format!("alerts_{key}"),
            "sensor",
            &format!("Alerts {}", key.to_uppercase()),
            "mdi:lan-pending",
            merge(
                state(&format!("{{{{ value_json.services.{key} }}}}")),
                json!({
                    "state_class": "total_increasing",
                    "entity_category": "diagnostic",
                    "enabled_by_default":
                        matches!(service, Service::Http | Service::Ftp | Service::Telnet),
                }),
            ),
        );
    }
    add(
        "test",
        "button",
        "Send test alert",
        "mdi:bell-check",
        json!({"command_topic": TOPIC_COMMAND, "payload_press": r#"{"action":"test"}"#}),
    );
    add(
        "forget",
        "button",
        "Clear ignored and known devices",
        "mdi:playlist-remove",
        json!({
            "command_topic": TOPIC_COMMAND, "payload_press": r#"{"action":"forget"}"#,
            "entity_category": "config",
        }),
    );

    json!({
        "device": {
            "identifiers": ["home_assistant_honeypot"],
            "name": "Honeypot",
            "manufacturer": "Code and Sorcery",
            "model": "Home Assistant Honeypot",
            "sw_version": env!("CARGO_PKG_VERSION"),
        },
        "origin": {"name": "home-assistant-honeypot", "sw_version": env!("CARGO_PKG_VERSION")},
        "components": components,
    })
}

#[cfg(test)]
#[path = "tests/mqtt.rs"]
mod tests;
