//! The configuration file (`mtsm.toml`): every key, its default, and how it is checked.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The current format of the file.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub schema_version: u32,
    /// Where the database and the setup code live.
    pub data_dir: PathBuf,
    pub api: ApiConfig,
    pub matter: MatterConfig,
    pub mqtt: MqttConfig,
    pub thread: ThreadConfig,
    pub log: LogConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ApiConfig {
    /// The web UI, the HTTP API and the WebSockets.
    pub listen: SocketAddr,
    /// Serve the web UI.
    pub ui: bool,
    /// The WebSocket at `/ws` that Home Assistant's Matter integration talks to.
    pub matter_server: bool,
    /// No sign-in for the UI and the API (only on a network you trust).
    pub open_access: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct MatterConfig {
    /// The UDP port the controller uses; 0 for any free port.
    pub udp_port: u16,
    /// Network interfaces for mDNS (empty: every interface that is up).
    pub interfaces: Vec<String>,
    /// The label mtsm's fabric carries on every device (at most 32 characters).
    pub fabric_label: String,
    /// The vendor id commissioned under (0xFFF1, the test vendor, until the project has its own).
    pub vendor_id: u16,
    /// `warn`: commission devices that fail attestation and mark them; `strict`: refuse them.
    pub attestation: String,
    /// The two-letter country the devices' radios follow ("XX" when unknown).
    pub country: String,
    /// The longest time a mains-powered device may stay silent in a subscription, in seconds.
    pub max_report_interval_s: u16,
    /// Commission over Bluetooth when the machine has an adapter (Linux).
    pub bluetooth: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct MqttConfig {
    pub enabled: bool,
    /// `host:port`.
    pub broker: String,
    pub username: String,
    pub password: String,
    pub client_id: String,
    pub base_topic: String,
    /// Home Assistant MQTT discovery.
    pub discovery: bool,
    pub discovery_prefix: String,
    /// Keep the devices' state messages on the broker.
    pub retain_state: bool,
    /// The base topic of a network (its id, 16 hex digits) instead of `<base_topic>/<id>`.
    pub base_topics: BTreeMap<String, String>,
    /// Serve `bridge/request/device/remove` (anyone who may publish to the request topics can
    /// then remove devices).
    pub destructive_requests: bool,
    /// Serve `bridge/request/device/command` and `device/write`: any command or attribute write
    /// of any cluster.
    pub raw_requests: bool,
    /// Publish mtsm's log lines on each network's `bridge/logging`.
    pub logging: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ThreadConfig {
    /// A border router's REST API (OTBR-compatible) to take the Thread dataset from, such as
    /// `http://127.0.0.1:8081`; empty: only a dataset set by hand.
    pub border_router: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    /// `error`, `warn`, `info`, `debug` or `trace`, or a filter such as `mtsm=debug`.
    pub level: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            schema_version: SCHEMA_VERSION,
            data_dir: default_data_dir(),
            api: ApiConfig::default(),
            matter: MatterConfig::default(),
            mqtt: MqttConfig::default(),
            thread: ThreadConfig::default(),
            log: LogConfig::default(),
        }
    }
}

impl Default for ApiConfig {
    fn default() -> Self {
        ApiConfig {
            listen: SocketAddr::from(([0, 0, 0, 0], 5580)),
            ui: true,
            matter_server: true,
            open_access: false,
        }
    }
}

impl Default for MatterConfig {
    fn default() -> Self {
        MatterConfig {
            udp_port: 5541,
            interfaces: Vec::new(),
            fabric_label: "mtsm".into(),
            vendor_id: 0xfff1,
            attestation: "warn".into(),
            country: "XX".into(),
            max_report_interval_s: 60,
            bluetooth: true,
        }
    }
}

impl Default for MqttConfig {
    fn default() -> Self {
        MqttConfig {
            enabled: false,
            broker: "127.0.0.1:1883".into(),
            username: String::new(),
            password: String::new(),
            client_id: "mtsm".into(),
            base_topic: "mtsm".into(),
            discovery: true,
            discovery_prefix: "homeassistant".into(),
            retain_state: true,
            base_topics: BTreeMap::new(),
            destructive_requests: true,
            raw_requests: false,
            logging: false,
        }
    }
}

impl Default for LogConfig {
    fn default() -> Self {
        LogConfig { level: "info".into() }
    }
}

/// Where data lives when the configuration does not say.
pub fn default_data_dir() -> PathBuf {
    if cfg!(windows) {
        match std::env::var_os("LOCALAPPDATA") {
            Some(p) => PathBuf::from(p).join("mtsm"),
            None => PathBuf::from("mtsm-data"),
        }
    } else {
        PathBuf::from("/var/lib/mtsm")
    }
}

impl Config {
    /// Reads and checks the file.
    pub fn load(path: &Path) -> Result<Config, String> {
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let c: Config = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        c.check()?;
        Ok(c)
    }

    pub fn check(&self) -> Result<(), String> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "schema_version {} is not {SCHEMA_VERSION}",
                self.schema_version
            ));
        }
        if !matches!(self.matter.attestation.as_str(), "warn" | "strict") {
            return Err("matter.attestation must be \"warn\" or \"strict\"".into());
        }
        if self.matter.country.len() != 2 || !self.matter.country.is_ascii() {
            return Err("matter.country must be two letters".into());
        }
        if self.matter.fabric_label.chars().count() > 32 {
            return Err("matter.fabric_label is longer than 32 characters".into());
        }
        if !(10..=3600).contains(&self.matter.max_report_interval_s) {
            return Err("matter.max_report_interval_s must be 10 to 3600".into());
        }
        if self.mqtt.enabled && self.mqtt.broker.is_empty() {
            return Err("mqtt.broker is empty".into());
        }
        if self.mqtt.base_topic.is_empty() || self.mqtt.base_topic.contains(['#', '+']) {
            return Err("mqtt.base_topic must be a plain topic".into());
        }
        let p = &self.mqtt.discovery_prefix;
        if p.is_empty()
            || p.len() > 64
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("mqtt.discovery_prefix must be 1 to 64 letters, digits, '_' or '-'".into());
        }
        for (network, topic) in &self.mqtt.base_topics {
            if network.len() != 16 || !network.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "mqtt.base_topics: {network:?} is not a network id (16 hex digits)"
                ));
            }
            if topic.is_empty()
                || topic.contains(['#', '+', '\0'])
                || topic.starts_with('/')
                || topic.ends_with('/')
                || topic.contains("//")
            {
                return Err(format!("mqtt.base_topics: {topic:?} is not a plain topic"));
            }
        }
        Ok(())
    }

    /// Writes the file (atomically: a temporary file, on disk, renamed over it). It may hold the
    /// broker's password.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = toml::to_string(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("toml.tmp");
        crate::storage::keep_private(&tmp);
        std::fs::File::create(&tmp)
            .and_then(|mut f| {
                f.write_all(text.as_bytes())?;
                f.sync_all()
            })
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_round_trip() {
        let c = Config::default();
        c.check().unwrap();
        let text = toml::to_string(&c).unwrap();
        let back: Config = toml::from_str(&text).unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn unknown_keys_refused() {
        assert!(toml::from_str::<Config>("nonsense = 1").is_err());
        let partial: Config = toml::from_str("[mqtt]\nenabled = true\n").unwrap();
        assert!(partial.mqtt.enabled);
        assert_eq!(partial.api.listen.port(), 5580);
    }
}
