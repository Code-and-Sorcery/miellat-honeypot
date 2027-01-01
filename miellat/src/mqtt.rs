//! Home Assistant entities through MQTT discovery.

use crate::event::{Kind, Lang, SECOND, Service, text};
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
/// In rounds of RESEND. An automation may have been added, or its list of devices changed.
const ASK: u32 = 10;
const TOPIC_STATUS: &str = "miellat/status";
const TOPIC_COMMAND: &str = "miellat/command";
const TOPIC_DISCOVERY: &str = "homeassistant/device/miellat/config";

/// Decoys whose port is open by default.
const DEFAULT: [Service; 3] = [Service::Http, Service::Ftp, Service::Telnet];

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
    let mut options = MqttOptions::new("miellat-honeypot", broker.host, broker.port);
    options.set_keep_alive(Duration::from_secs(60));
    options.set_max_packet_size(8_192, 65_536);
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
        let mut round = 0;
        loop {
            sleep(RESEND).await;
            round = (round + 1) % ASK;
            if round == 0 {
                again.ask_ready();
            }
            again.resend(RESEND);
            again.defend();
            again.refresh_state();
        }
    });
    loop {
        match events.poll().await {
            Ok(Event::Incoming(Packet::ConnAck(_))) => {
                println!("MQTT connected");
                hub.online.store(true, Relaxed);
                let _ = client.try_subscribe(TOPIC_COMMAND, QoS::AtLeastOnce);
                describe(&hub);
                let _ = client.try_publish(TOPIC_STATUS, QoS::AtLeastOnce, true, "online");
                hub.publish_state();
                hub.ask_ready();
            }
            // A retained command would be replayed at every start: ignored.
            Ok(Event::Incoming(Packet::Publish(p))) if p.topic == TOPIC_COMMAND && !p.retain => {
                hub.command(&p.payload, true);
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

/// Publishes the entities, named in the current language.
pub fn describe(hub: &Hub) {
    if hub.online.load(Relaxed)
        && let Some(client) = hub.mqtt.get()
    {
        let config = discovery(hub.lang()).to_string();
        let _ = client.try_publish(TOPIC_DISCOVERY, QoS::AtLeastOnce, true, config);
    }
}

fn french(name: &str) -> String {
    match name {
        "Running" => "En marche",
        "Alert" => "Alerte",
        "Last alert" => "Dernière alerte",
        "Last IP address" => "Dernière adresse IP",
        "Threat level" => "Niveau de menace",
        "Last severity" => "Dernière gravité",
        "Alerts 24 h" => "Alertes sur 24 h",
        "Alerts 7 days" => "Alertes sur 7 jours",
        "Ignored devices" => "Appareils ignorés",
        "Devices to check" => "Appareils à vérifier",
        "Pause alerts for 1 h" => "Mettre en pause 1 h",
        "Clear alerts" => "Effacer les alertes",
        "Send test alert" => "Envoyer une alerte de test",
        "Stop ignoring devices" => "Réactiver tous les appareils",
        _ => {
            return name.replace("Alerts", "Alertes").replace("Decoy", "Leurre");
        }
    }
    .into()
}

fn discovery(lang: Lang) -> Value {
    let mut components = Map::new();
    let mut add = |id: &str, platform: &str, name: &str, icon: &str, extra: Value| {
        let mut c = json!({
            "platform": platform,
            "unique_id": format!("miellat_{id}"),
            "default_entity_id": format!("{platform}.miellat_{id}"),
            "name": if lang == Lang::Fr { french(name) } else { name.into() },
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
            "json_attributes_topic": TOPIC_STATE,
            "json_attributes_template": "{{ {'language': value_json.language} | tojson }}",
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
        "threat",
        "sensor",
        "Threat level",
        "mdi:shield-search",
        merge(
            state("{{ value_json.threat }}"),
            json!({"device_class": "enum", "options": ["calm", "suspicious", "attack"]}),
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
        "Ignored devices",
        "mdi:bell-off",
        merge(
            state("{{ value_json.ignored | count }}"),
            json!({
                "entity_category": "diagnostic",
                "json_attributes_topic": TOPIC_STATE,
                "json_attributes_template":
                    "{{ {'addresses': value_json.known, 'ignored': value_json.ignored} | tojson }}",
            }),
        ),
    );
    add(
        "to_check",
        "sensor",
        "Devices to check",
        "mdi:lan-check",
        merge(
            state("{{ value_json.to_check }}"),
            json!({"state_class": "measurement", "entity_category": "diagnostic"}),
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
                    "enabled_by_default": DEFAULT.contains(&service),
                }),
            ),
        );
    }
    // The name is the state in Home Assistant, the payload is the command.
    let switch = |on: &str, off: &str, template: &str| {
        merge(
            state(&format!("{{{{ 'ON' if {template} else 'OFF' }}}}")),
            json!({
                "command_topic": TOPIC_COMMAND, "payload_on": on, "payload_off": off,
                "state_on": "ON", "state_off": "OFF", "entity_category": "config",
            }),
        )
    };
    add(
        "pause",
        "switch",
        "Pause alerts for 1 h",
        "mdi:pause-circle",
        merge(
            switch(
                r#"{"action":"pause","minutes":60}"#,
                r#"{"action":"resume"}"#,
                "value_json.paused_until",
            ),
            json!({
                "json_attributes_topic": TOPIC_STATE,
                "json_attributes_template": "{{ {'until': value_json.paused_until} | tojson }}",
            }),
        ),
    );
    for service in Service::ALL {
        let key = service.key();
        let order = |on| json!({"action": "decoy", "service": key, "on": on}).to_string();
        add(
            &format!("decoy_{key}"),
            "switch",
            &format!("Decoy {}", key.to_uppercase()),
            "mdi:beehive-outline",
            merge(
                switch(
                    &order(true),
                    &order(false),
                    &format!("value_json.decoys.{key}"),
                ),
                json!({"enabled_by_default": DEFAULT.contains(&service)}),
            ),
        );
    }
    add(
        "clear",
        "button",
        "Clear alerts",
        "mdi:delete",
        json!({
            "command_topic": TOPIC_COMMAND, "payload_press": r#"{"action":"clear"}"#,
            "entity_category": "config", "enabled_by_default": false,
        }),
    );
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
        "Stop ignoring devices",
        "mdi:bell-ring",
        json!({
            "command_topic": TOPIC_COMMAND, "payload_press": r#"{"action":"forget"}"#,
            "entity_category": "config",
        }),
    );

    json!({
        "device": {
            "identifiers": ["miellat"],
            "name": "Miellat",
            "manufacturer": "Code and Sorcery",
            "model": "Miellat",
            "sw_version": env!("CARGO_PKG_VERSION"),
        },
        "origin": {"name": "miellat-honeypot", "sw_version": env!("CARGO_PKG_VERSION")},
        "components": components,
    })
}

#[cfg(test)]
#[path = "tests/mqtt.rs"]
mod tests;
