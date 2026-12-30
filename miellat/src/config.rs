//! Options written by the Home Assistant Supervisor.

use crate::event::{Lang, text};
use serde::de::Error;
use serde::{Deserialize, Deserializer};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    #[default]
    Nas,
    Camera,
    Printer,
}

fn chosen<'de, D: Deserializer<'de>>(options: D) -> Result<Option<Lang>, D::Error> {
    let value = serde_json::Value::deserialize(options)?;
    if value == "auto" {
        return Ok(None);
    }
    Lang::deserialize(value).map(Some).map_err(D::Error::custom)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct Options {
    /// None: the language of Home Assistant, told by the panel.
    #[serde(deserialize_with = "chosen")]
    pub language: Option<Lang>,
    pub profile: Profile,
    pub webhook_id: Option<String>,
    pub heartbeat_webhook_id: Option<String>,
    pub homeassistant_url: String,
    pub mqtt: bool,
    pub ignored_ips: Vec<String>,
    pub cooldown_seconds: u64,
    pub test_on_start: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            language: None,
            profile: Profile::Nas,
            webhook_id: None,
            heartbeat_webhook_id: None,
            homeassistant_url: "http://homeassistant:8123".into(),
            mqtt: true,
            ignored_ips: Vec::new(),
            cooldown_seconds: 300,
            test_on_start: false,
        }
    }
}

impl Options {
    pub fn parse(json: &str) -> Result<Self, String> {
        let mut options: Options = serde_json::from_str(json).map_err(text)?;
        for id in [&mut options.webhook_id, &mut options.heartbeat_webhook_id] {
            if id.as_deref().is_some_and(|v| v.trim().is_empty()) {
                *id = None;
            }
            if let Some(v) = id
                && !v
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            {
                return Err("webhook IDs may only contain letters, digits, - and _".into());
            }
        }
        if options.webhook_id.is_some() && options.webhook_id == options.heartbeat_webhook_id {
            return Err("webhook_id and heartbeat_webhook_id must be different".into());
        }
        Ok(options)
    }

    pub fn networks(&self) -> Result<Vec<Network>, String> {
        self.ignored_ips.iter().map(|s| Network::parse(s)).collect()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Network {
    ip: IpAddr,
    prefix: u32,
}

impl Network {
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = || format!("invalid address in ignored_ips: {text}");
        let (ip, prefix) = match text.trim().split_once('/') {
            Some((ip, prefix)) => (ip, Some(prefix.parse::<u32>().map_err(|_| bad())?)),
            None => (text.trim(), None),
        };
        let ip: IpAddr = ip.parse().map_err(|_| bad())?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(bad());
        }
        Ok(Network { ip, prefix })
    }

    pub fn contains(&self, other: IpAddr) -> bool {
        match (self.ip, other) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (a.to_bits() ^ b.to_bits())
                    .checked_shr(32 - self.prefix)
                    .unwrap_or(0)
                    == 0
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (a.to_bits() ^ b.to_bits())
                    .checked_shr(128 - self.prefix)
                    .unwrap_or(0)
                    == 0
            }
            _ => false,
        }
    }
}

#[cfg(test)]
#[path = "tests/config.rs"]
mod tests;
