//! Home Assistant MQTT discovery records: one entity per function of an endpoint, and a bridge
//! device per network.
//!
//! Records are retained under `<prefix>/<component>/<unique id>/config`. Unique ids are
//! `mtsm_<network>_<node>_<object>` (`light_1`, `temperature_2`, `identify`), and stay when the
//! device is renamed or its topic changes; the device block names `mtsm_<network>_<node>` and
//! the network's bridge device (`mtsm_<network>_bridge`) as `via_device`. Names follow
//! `has_entity_name`: the one main entity of a device (its light, switch, cover…) has none of its
//! own, the others are named after what they show.

use serde_json::{Map, Value as Json, json};

use super::device::Device;
use crate::describe::{BinaryKind, CoverKind, Function, LightKind, OnOffKind, Pollutant, SensorKind};

/// Availability from `{"state": "online"}`. An empty message (a removed device's availability)
/// renders nothing, which Home Assistant ignores.
pub const AVAILABILITY_TEMPLATE: &str = "{{ value_json.state if value_json is defined else '' }}";

/// What the records of one network share.
#[derive(Clone, Copy, Debug)]
pub struct Ctx<'a> {
    /// The network id, 16 hex digits.
    pub network: &'a str,
    pub base: &'a str,
    pub prefix: &'a str,
}

impl Ctx<'_> {
    pub fn bridge_state(&self) -> String {
        format!("{}/bridge/state", self.base)
    }

    pub fn bridge_identifier(&self) -> String {
        format!("mtsm_{}_bridge", self.network)
    }

    /// The start of the unique ids of a node's entities (`mtsm_<network>_<node>_`).
    pub fn object_prefix(&self, node: u64) -> String {
        format!("mtsm_{}_{node}_", self.network)
    }

    fn topic(&self, component: &str, unique_id: &str) -> String {
        format!("{}/{component}/{unique_id}/config", self.prefix)
    }
}

pub fn origin() -> Json {
    json!({"name": "mtsm", "sw_version": crate::VERSION})
}

fn quote(s: &str) -> String {
    Json::String(s.to_owned()).to_string()
}

/// `{"key": "VALUE"}` as text.
fn literal(key: &str, value: &str) -> String {
    json!({ key: value }).to_string()
}

fn read(key: &str) -> String {
    format!("{{{{ value_json.{key} }}}}")
}

/// A number, or nothing while it is unknown (a cover position must be a number or nothing).
fn read_number(key: &str) -> String {
    format!("{{{{ value_json.{key} if value_json.{key} is number else '' }}}}")
}

/// One entity in planning: its component, object id, name and component-specific fields.
struct Entity {
    component: &'static str,
    object: String,
    /// A main entity (named after the device when it is the only one).
    main: bool,
    label: String,
    endpoint: Option<u16>,
    fields: Map<String, Json>,
}

fn fields(v: Json) -> Map<String, Json> {
    match v {
        Json::Object(m) => m,
        _ => Map::new(),
    }
}

/// The discovery records of a device: `(topic, payload)`.
pub fn device_records(ctx: &Ctx<'_>, d: &Device) -> Vec<(String, Json)> {
    let base = format!("{}/{}", ctx.base, d.topic);
    let mut entities: Vec<Entity> = Vec::new();
    let mut identify = None;
    let buttons = d.buttons().count();
    for e in &d.endpoints {
        let split = d.layout.split.contains(&e.id);
        let (state, command) = if split {
            (format!("{base}/{}", e.id), format!("{base}/{}/set", e.id))
        } else {
            (base.clone(), format!("{base}/set"))
        };
        let ep = e.id;
        for f in &e.functions {
            let entity = |component, object: String, main, label: &str, f: Json| Entity {
                component,
                object,
                main,
                label: label.to_owned(),
                endpoint: Some(ep),
                fields: fields(f),
            };
            match f {
                Function::Light(l) => {
                    let mut modes = Vec::new();
                    if l.xy {
                        modes.push("xy");
                    }
                    if l.hs {
                        modes.push("hs");
                    }
                    if l.color_temp.is_some() {
                        modes.push("color_temp");
                    }
                    if modes.is_empty() {
                        modes.push(if l.level { "brightness" } else { "onoff" });
                    }
                    let mut p = json!({
                        "schema": "json",
                        "state_topic": state,
                        "command_topic": command,
                        "brightness": l.level,
                        "brightness_scale": 254,
                        "supported_color_modes": modes,
                        "flash": false,
                        "effect": false,
                    });
                    if let Some((min, max)) = l.color_temp {
                        p["min_mireds"] = json!(min);
                        p["max_mireds"] = json!(max);
                    }
                    let _ = l.kind == LightKind::OnOff;
                    entities.push(entity("light", format!("light_{ep}"), true, "Light", p));
                }
                Function::OnOff(kind) => {
                    let (label, class) = match kind {
                        OnOffKind::Plug => ("Plug", "outlet"),
                        OnOffKind::Switch => ("Switch", "switch"),
                    };
                    let p = json!({
                        "state_topic": state,
                        "value_template": read("state"),
                        "command_topic": command,
                        "payload_on": literal("state", "ON"),
                        "payload_off": literal("state", "OFF"),
                        "state_on": "ON",
                        "state_off": "OFF",
                        "device_class": class,
                    });
                    entities.push(entity("switch", format!("switch_{ep}"), true, label, p));
                }
                Function::Cover(c) => {
                    let mut p = json!({
                        "command_topic": command,
                        "payload_open": literal("state", "OPEN"),
                        "payload_close": literal("state", "CLOSE"),
                        "payload_stop": literal("state", "STOP"),
                        "state_topic": state,
                        "value_template": "{% set m = value_json.motor_state %}{% if m in ['opening', 'closing', 'stopped'] %}{{ m }}{% else %}None{% endif %}",
                    });
                    if c.lift_position {
                        p["position_topic"] = json!(state);
                        p["position_template"] = json!(read_number("position"));
                        p["set_position_topic"] = json!(command);
                        p["set_position_template"] = json!("{\"position\": {{ position }}}");
                    }
                    if c.tilt_position {
                        p["tilt_status_topic"] = json!(state);
                        p["tilt_status_template"] = json!(read_number("tilt"));
                        p["tilt_command_topic"] = json!(command);
                        p["tilt_command_template"] = json!("{\"tilt\": {{ tilt_position }}}");
                    }
                    let class = match c.kind {
                        CoverKind::Shade => Some("shade"),
                        CoverKind::Curtain => Some("curtain"),
                        CoverKind::Awning => Some("awning"),
                        CoverKind::Shutter => Some("shutter"),
                        CoverKind::Blind => Some("blind"),
                        CoverKind::Unknown => None,
                    };
                    if let Some(class) = class {
                        p["device_class"] = json!(class);
                    }
                    entities.push(entity("cover", format!("cover_{ep}"), true, "Cover", p));
                }
                Function::Lock => {
                    let p = json!({
                        "command_topic": command,
                        "payload_lock": literal("state", "LOCK"),
                        "payload_unlock": literal("state", "UNLOCK"),
                        "state_topic": state,
                        "value_template": "{% set s = value_json.lock_state %}{% if s is none %}None{% elif s == 'unlatched' %}unlocked{% else %}{{ s }}{% endif %}",
                        "state_locked": "locked",
                        "state_unlocked": "unlocked",
                        "state_jammed": "not_fully_locked",
                    });
                    entities.push(entity("lock", format!("lock_{ep}"), true, "Lock", p));
                }
                Function::Thermostat(t) => {
                    // Matter's system modes as Home Assistant's HVAC modes.
                    let modes: Vec<&str> = t
                        .modes
                        .iter()
                        .map(|m| if *m == "auto" { "heat_cool" } else { *m })
                        .collect();
                    let mut table: Vec<String> = Vec::new();
                    for (matter, mode) in [
                        ("off", "off"),
                        ("auto", "heat_cool"),
                        ("heat", "heat"),
                        ("emergency_heat", "heat"),
                        ("cool", "cool"),
                        ("precooling", "cool"),
                        ("fan_only", "fan_only"),
                        ("dry", "dry"),
                    ] {
                        if modes.contains(&mode) {
                            table.push(format!("{}: {}", quote(matter), quote(mode)));
                        }
                    }
                    let mut p = json!({
                        "current_temperature_topic": state,
                        "current_temperature_template": read("local_temperature"),
                        "modes": modes,
                        "mode_state_topic": state,
                        "mode_state_template": format!("{{{{ {{{}}}.get(value_json.system_mode, 'None') }}}}", table.join(", ")),
                        "mode_command_topic": command,
                        "mode_command_template": "{\"system_mode\": \"{{ value }}\"}",
                        "action_topic": state,
                        "action_template": "{% set r = value_json.running_state %}{% if value_json.system_mode == 'off' %}off{% elif r == 'heat' %}heating{% elif r == 'cool' %}cooling{% elif r == 'fan_only' %}fan{% elif r == 'idle' %}idle{% else %}None{% endif %}",
                        "temperature_unit": "C",
                        "precision": 0.1,
                        "temp_step": 0.5,
                    });
                    let (lo, hi) = match (t.heat, t.cool) {
                        (true, true) => (
                            t.heat_range.0.min(t.cool_range.0),
                            t.heat_range.1.max(t.cool_range.1),
                        ),
                        (false, true) => t.cool_range,
                        _ => t.heat_range,
                    };
                    p["min_temp"] = json!(lo);
                    p["max_temp"] = json!(hi);
                    match (t.heat, t.cool) {
                        // Home Assistant keeps either one target or a range: the target of the
                        // mode outside auto, the heating and cooling setpoints in auto (an empty
                        // rendering leaves the other untouched).
                        (true, true) => {
                            let auto = t.modes.contains(&"auto");
                            p["temperature_state_topic"] = json!(state);
                            p["temperature_state_template"] = json!(
                                "{% set m = value_json.system_mode %}{% if m == 'auto' %}{% elif m in ['cool', 'precooling'] %}{{ value_json.occupied_cooling_setpoint }}{% else %}{{ value_json.occupied_heating_setpoint }}{% endif %}"
                            );
                            p["temperature_command_topic"] = json!(command);
                            p["temperature_command_template"] =
                                json!("{\"target_temperature\": {{ value }}}");
                            if auto {
                                for (end, key) in [
                                    ("low", "occupied_heating_setpoint"),
                                    ("high", "occupied_cooling_setpoint"),
                                ] {
                                    p[format!("temperature_{end}_state_topic")] = json!(state);
                                    p[format!("temperature_{end}_state_template")] = json!(format!(
                                        "{{% if value_json.system_mode == 'auto' %}}{{{{ value_json.{key} }}}}{{% endif %}}"
                                    ));
                                    p[format!("temperature_{end}_command_topic")] = json!(command);
                                    p[format!("temperature_{end}_command_template")] =
                                        json!(format!("{{{}: {{{{ value }}}}}}", quote(key)));
                                }
                            }
                        }
                        (heat, _) => {
                            let key = if heat {
                                "occupied_heating_setpoint"
                            } else {
                                "occupied_cooling_setpoint"
                            };
                            p["temperature_state_topic"] = json!(state);
                            p["temperature_state_template"] = json!(read(key));
                            p["temperature_command_topic"] = json!(command);
                            p["temperature_command_template"] =
                                json!(format!("{{{}: {{{{ value }}}}}}", quote(key)));
                        }
                    }
                    if let Some(f) = &t.fan {
                        let mut fan_modes = vec!["off"];
                        fan_modes.extend(f.modes.iter().copied());
                        let list = fan_modes.iter().map(|m| quote(m)).collect::<Vec<_>>().join(", ");
                        p["fan_modes"] = json!(fan_modes);
                        p["fan_mode_state_topic"] = json!(state);
                        p["fan_mode_state_template"] = json!(format!(
                            "{{% set m = value_json.fan_mode %}}{{% if m in [{list}] %}}{{{{ m }}}}{{% else %}}None{{% endif %}}"
                        ));
                        p["fan_mode_command_topic"] = json!(command);
                        p["fan_mode_command_template"] = json!("{\"fan_mode\": \"{{ value }}\"}");
                    }
                    entities.push(entity("climate", format!("climate_{ep}"), true, "Thermostat", p));
                }
                Function::Fan(f) => {
                    let list = f.modes.iter().map(|m| quote(m)).collect::<Vec<_>>().join(", ");
                    let p = json!({
                        // The fan compares its state with payload_on/off: ON and OFF, and the
                        // command template makes them a command.
                        "command_topic": command,
                        "command_template": "{\"fan_state\": \"{{ value }}\"}",
                        "payload_on": "ON",
                        "payload_off": "OFF",
                        "state_topic": state,
                        "state_value_template": "{% set m = value_json.fan_mode %}{% if m is none %}None{% elif m == 'off' %}OFF{% else %}ON{% endif %}",
                        "percentage_command_topic": command,
                        "percentage_command_template": "{\"percentage\": {{ value }}}",
                        "percentage_state_topic": state,
                        "percentage_value_template": read("percentage"),
                        "preset_modes": f.modes,
                        "preset_mode_command_topic": command,
                        "preset_mode_command_template": "{\"fan_mode\": \"{{ value }}\"}",
                        "preset_mode_state_topic": state,
                        "preset_mode_value_template": format!("{{% set m = value_json.fan_mode %}}{{% if m in [{list}] %}}{{{{ m }}}}{{% else %}}None{{% endif %}}"),
                    });
                    entities.push(entity("fan", format!("fan_{ep}"), true, "Fan", p));
                }
                Function::Sensor(s) => {
                    let key = s.kind.key();
                    let mut p = json!({"state_topic": state, "value_template": read(key)});
                    let options = s.kind.options();
                    if !options.is_empty() {
                        p["device_class"] = json!("enum");
                        p["options"] = json!(options);
                    } else {
                        p["unit_of_measurement"] = json!(s.unit);
                        if let Some(class) = sensor_class(s.kind, s.unit) {
                            p["device_class"] = json!(class);
                        }
                        p["state_class"] = json!(if matches!(
                            s.kind,
                            SensorKind::Energy | SensorKind::EnergyExported
                        ) {
                            "total_increasing"
                        } else {
                            "measurement"
                        });
                    }
                    if matches!(s.kind, SensorKind::Battery | SensorKind::BatteryVoltage) {
                        p["entity_category"] = json!("diagnostic");
                    }
                    entities.push(entity("sensor", format!("{key}_{ep}"), false, &s.kind.label(), p));
                }
                Function::Binary(b) => {
                    let key = b.kind.key();
                    // `contact` is true while closed; Home Assistant's door is on while open.
                    let (on, off) = if b.kind == BinaryKind::Contact {
                        ("false", "true")
                    } else {
                        ("true", "false")
                    };
                    let mut p = json!({
                        "state_topic": state,
                        "value_template": format!("{{{{ 'None' if value_json.{key} is none else (value_json.{key} | tojson) }}}}"),
                        "payload_on": on,
                        "payload_off": off,
                    });
                    let class = match b.kind {
                        BinaryKind::Contact => Some("door"),
                        BinaryKind::Occupancy => Some("occupancy"),
                        BinaryKind::WaterLeak | BinaryKind::Rain => Some("moisture"),
                        BinaryKind::Freeze => Some("cold"),
                        BinaryKind::Smoke => Some("smoke"),
                        BinaryKind::CarbonMonoxide => Some("carbon_monoxide"),
                        BinaryKind::BatteryLow => Some("battery"),
                        BinaryKind::State => None,
                    };
                    if let Some(class) = class {
                        p["device_class"] = json!(class);
                    }
                    if b.kind == BinaryKind::BatteryLow {
                        p["entity_category"] = json!("diagnostic");
                    }
                    entities.push(entity(
                        "binary_sensor",
                        format!("{key}_{ep}"),
                        false,
                        b.kind.label(),
                        p,
                    ));
                }
                Function::Button(b) => {
                    let p = json!({
                        "state_topic": format!("{base}/action"),
                        "event_types": b.events(),
                        "value_template": format!("{{% if value_json.endpoint == {ep} %}}{{{{ {{'event_type': value_json.event}} | tojson }}}}{{% endif %}}"),
                        "device_class": "button",
                    });
                    let label = if buttons > 1 { "Button" } else { "Action" };
                    entities.push(entity("event", format!("action_{ep}"), false, label, p));
                }
                Function::Identify => {
                    identify.get_or_insert(ep);
                }
            }
        }
    }
    if identify.is_some() {
        entities.push(Entity {
            component: "button",
            object: "identify".into(),
            main: false,
            label: "Identify".into(),
            endpoint: None,
            fields: fields(json!({
                "command_topic": format!("{base}/set"),
                "payload_press": json!({"identify": crate::describe::IDENTIFY_SECONDS}).to_string(),
                "device_class": "identify",
                "entity_category": "config",
            })),
        });
    }
    // Names: the only main entity is named after the device; a name several entities share
    // carries the endpoint; a bridged device's endpoint carries its name.
    let mains = entities.iter().filter(|e| e.main).count();
    let labels: Vec<String> = entities.iter().map(|e| e.label.clone()).collect();
    let device = device_block(ctx, d);
    let availability = json!([
        {"topic": ctx.bridge_state(), "value_template": AVAILABILITY_TEMPLATE},
        {"topic": format!("{base}/availability"), "value_template": AVAILABILITY_TEMPLATE},
    ]);
    entities
        .into_iter()
        .map(|e| {
            let bridged = e
                .endpoint
                .and_then(|ep| d.endpoints.iter().find(|x| x.id == ep))
                .and_then(|x| x.label.clone());
            let name = match (&bridged, e.main) {
                (Some(b), true) => json!(b),
                (Some(b), false) => json!(format!("{b} {}", e.label)),
                (None, true) if mains == 1 => Json::Null,
                (None, _) => {
                    let shared = labels.iter().filter(|l| **l == e.label).count() > 1;
                    match e.endpoint {
                        Some(ep) if shared => json!(format!("{} {ep}", e.label)),
                        _ => json!(e.label),
                    }
                }
            };
            let unique_id = format!("{}{}", ctx.object_prefix(d.node), e.object);
            let mut p = Map::new();
            p.insert("name".into(), name);
            p.insert("unique_id".into(), json!(unique_id));
            p.extend(e.fields);
            p.insert("availability".into(), availability.clone());
            p.insert("availability_mode".into(), json!("all"));
            p.insert("device".into(), device.clone());
            p.insert("origin".into(), origin());
            (ctx.topic(e.component, &unique_id), Json::Object(p))
        })
        .collect()
}

fn device_block(ctx: &Ctx<'_>, d: &Device) -> Json {
    let id = &d.identity;
    let mut b = json!({
        "identifiers": [format!("mtsm_{}_{}", ctx.network, d.node)],
        "name": d.name,
        "via_device": ctx.bridge_identifier(),
    });
    let mut put = |k: &str, v: &Option<String>| {
        if let Some(v) = v {
            b[k] = json!(v);
        }
    };
    put("manufacturer", &id.vendor_name);
    put("model", &id.product_name);
    put("sw_version", &id.software_version);
    put("hw_version", &id.hardware_version);
    put("serial_number", &id.serial_number);
    let model_id = id
        .part_number
        .clone()
        .or_else(|| id.product_id.map(|p| format!("{p:#06x}")));
    put("model_id", &model_id);
    b
}

/// Home Assistant's device class for a sensor, where Home Assistant accepts the unit for it.
fn sensor_class(kind: SensorKind, unit: &str) -> Option<&'static str> {
    Some(match (kind, unit) {
        (SensorKind::Temperature, _) => "temperature",
        (SensorKind::Humidity, _) => "humidity",
        (SensorKind::Illuminance, _) => "illuminance",
        (SensorKind::Pressure, _) => "pressure",
        (SensorKind::Flow, _) => "volume_flow_rate",
        (SensorKind::Power, _) => "power",
        (SensorKind::Energy | SensorKind::EnergyExported, _) => "energy",
        (SensorKind::Voltage | SensorKind::BatteryVoltage, _) => "voltage",
        (SensorKind::Current, _) => "current",
        (SensorKind::Battery, _) => "battery",
        (SensorKind::Concentration(Pollutant::Co2), "ppm") => "carbon_dioxide",
        (SensorKind::Concentration(Pollutant::Co), "ppm") => "carbon_monoxide",
        (SensorKind::Concentration(Pollutant::Pm25), "µg/m³") => "pm25",
        (SensorKind::Concentration(Pollutant::Pm10), "µg/m³") => "pm10",
        (SensorKind::Concentration(Pollutant::Pm1), "µg/m³") => "pm1",
        (SensorKind::Concentration(Pollutant::No2), "µg/m³") => "nitrogen_dioxide",
        (SensorKind::Concentration(Pollutant::Ozone), "µg/m³") => "ozone",
        (SensorKind::Concentration(Pollutant::Tvoc), "µg/m³") => "volatile_organic_compounds",
        (SensorKind::Concentration(Pollutant::Tvoc), "ppm" | "ppb") => "volatile_organic_compounds_parts",
        _ => return None,
    })
}

/// The records of a network's bridge device: its connection state, version and device counts.
pub fn bridge_records(ctx: &Ctx<'_>, network_name: &str) -> Vec<(String, Json)> {
    let device = json!({
        "identifiers": [ctx.bridge_identifier()],
        "name": if network_name.is_empty() { "mtsm".to_owned() } else { format!("mtsm {network_name}") },
        "manufacturer": "HomeSM",
        "model": "Matter network",
        "sw_version": crate::VERSION,
    });
    let info = format!("{}/bridge/info", ctx.base);
    let guarded = |v: &str| {
        format!("{{{{ value_json.{v} if value_json is defined and value_json.{v} is defined else 'None' }}}}")
    };
    let entities = [
        (
            "binary_sensor",
            "connection_state",
            "Connection state",
            json!({
                "state_topic": ctx.bridge_state(),
                "value_template": AVAILABILITY_TEMPLATE,
                "payload_on": "online",
                "payload_off": "offline",
                "device_class": "connectivity",
                "entity_category": "diagnostic",
            }),
        ),
        (
            "sensor",
            "version",
            "Version",
            json!({"state_topic": info, "value_template": guarded("version"), "entity_category": "diagnostic"}),
        ),
        (
            "sensor",
            "devices",
            "Devices",
            json!({"state_topic": info, "value_template": guarded("devices"), "state_class": "measurement",
                   "entity_category": "diagnostic"}),
        ),
        (
            "sensor",
            "devices_online",
            "Devices online",
            json!({"state_topic": info, "value_template": guarded("devices_online"), "state_class": "measurement",
                   "entity_category": "diagnostic"}),
        ),
    ];
    entities
        .into_iter()
        .map(|(component, role, name, f)| {
            let unique_id = format!("{}_{role}", ctx.bridge_identifier());
            let mut p = Map::new();
            p.insert("name".into(), json!(name));
            p.insert("unique_id".into(), json!(unique_id));
            p.extend(fields(f));
            if role != "connection_state" {
                p.insert(
                    "availability".into(),
                    json!([{"topic": ctx.bridge_state(), "value_template": AVAILABILITY_TEMPLATE}]),
                );
            }
            p.insert("device".into(), device.clone());
            p.insert("origin".into(), origin());
            (ctx.topic(component, &unique_id), Json::Object(p))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::describe::tests::test_node;

    const CTX: Ctx<'static> = Ctx {
        network: "0123456789ABCDEF",
        base: "mtsm/0123456789ABCDEF",
        prefix: "homeassistant",
    };

    fn records() -> Vec<(String, Json)> {
        let d = Device::new(&test_node(), "test_device".into(), "Test device".into(), true);
        device_records(&CTX, &d)
    }

    fn find<'a>(r: &'a [(String, Json)], topic: &str) -> &'a Json {
        &r.iter()
            .find(|(t, _)| t == topic)
            .unwrap_or_else(|| panic!("no {topic} in {r:?}"))
            .1
    }

    #[test]
    fn the_test_device() {
        let r = records();
        let topics: Vec<&str> = r.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(
            topics,
            [
                "homeassistant/light/mtsm_0123456789ABCDEF_5_light_1/config",
                "homeassistant/sensor/mtsm_0123456789ABCDEF_5_temperature_2/config",
                "homeassistant/cover/mtsm_0123456789ABCDEF_5_cover_3/config",
                "homeassistant/switch/mtsm_0123456789ABCDEF_5_switch_4/config",
                "homeassistant/button/mtsm_0123456789ABCDEF_5_identify/config",
            ]
        );
        let light = find(&r, topics[0]);
        assert_eq!(light["schema"], "json");
        assert_eq!(light["state_topic"], "mtsm/0123456789ABCDEF/test_device/1");
        assert_eq!(light["command_topic"], "mtsm/0123456789ABCDEF/test_device/1/set");
        assert_eq!(light["supported_color_modes"], json!(["brightness"]));
        assert_eq!(light["brightness_scale"], 254);
        assert_eq!(light["name"], "Light");
        assert_eq!(light["unique_id"], "mtsm_0123456789ABCDEF_5_light_1");
        assert_eq!(light["availability_mode"], "all");
        assert_eq!(
            light["availability"][0]["topic"],
            "mtsm/0123456789ABCDEF/bridge/state"
        );
        assert_eq!(
            light["availability"][1]["topic"],
            "mtsm/0123456789ABCDEF/test_device/availability"
        );
        let dev = &light["device"];
        assert_eq!(dev["identifiers"], json!(["mtsm_0123456789ABCDEF_5"]));
        assert_eq!(dev["name"], "Test device");
        assert_eq!(dev["manufacturer"], "matter.js test");
        assert_eq!(dev["model"], "mtsm test device");
        assert_eq!(dev["model_id"], "0x8000");
        assert_eq!(dev["serial_number"], "mtsm-3001");
        assert_eq!(dev["via_device"], "mtsm_0123456789ABCDEF_bridge");
        assert_eq!(light["origin"]["name"], "mtsm");
        let t = find(&r, topics[1]);
        assert_eq!(t["state_topic"], "mtsm/0123456789ABCDEF/test_device");
        assert_eq!(t["value_template"], "{{ value_json.temperature }}");
        assert_eq!(t["device_class"], "temperature");
        assert_eq!(t["unit_of_measurement"], "°C");
        assert_eq!(t["state_class"], "measurement");
        assert_eq!(t["name"], "Temperature");
        let c = find(&r, topics[2]);
        assert_eq!(c["command_topic"], "mtsm/0123456789ABCDEF/test_device/3/set");
        assert_eq!(c["payload_open"], "{\"state\":\"OPEN\"}");
        assert_eq!(c["set_position_template"], "{\"position\": {{ position }}}");
        assert_eq!(c["position_topic"], "mtsm/0123456789ABCDEF/test_device/3");
        assert_eq!(c["device_class"], "shade");
        let s = find(&r, topics[3]);
        assert_eq!(s["state_topic"], "mtsm/0123456789ABCDEF/test_device/4");
        assert_eq!(s["payload_on"], "{\"state\":\"ON\"}");
        assert_eq!(s["device_class"], "outlet");
        assert_eq!(s["name"], "Plug");
        let i = find(&r, topics[4]);
        assert_eq!(i["command_topic"], "mtsm/0123456789ABCDEF/test_device/set");
        assert_eq!(i["payload_press"], "{\"identify\":5}");
        // Every record is valid JSON for Home Assistant: no empty names, no nulls in fields.
        for (_, p) in &r {
            for (k, v) in p.as_object().unwrap() {
                assert!(k == "name" || !v.is_null(), "{k} is null");
            }
        }
    }

    #[test]
    fn the_only_main_entity_takes_the_device_name() {
        let mut n = test_node();
        n.attributes.retain(|k, _| k.0 != 3 && k.0 != 4);
        let d = Device::new(&n, "lamp".into(), "Lamp".into(), true);
        let r = device_records(&CTX, &d);
        assert_eq!(r[0].1["name"], Json::Null);
        // A one-light device keeps the device topic.
        assert_eq!(r[0].1["state_topic"], "mtsm/0123456789ABCDEF/lamp");
    }

    #[test]
    fn bridge() {
        let r = bridge_records(&CTX, "Matter");
        assert_eq!(r.len(), 4);
        assert_eq!(
            r[0].0,
            "homeassistant/binary_sensor/mtsm_0123456789ABCDEF_bridge_connection_state/config"
        );
        assert_eq!(r[0].1["device"]["name"], "mtsm Matter");
        assert_eq!(r[0].1["state_topic"], "mtsm/0123456789ABCDEF/bridge/state");
        assert!(r[0].1.get("availability").is_none());
        assert_eq!(
            r[2].1["value_template"],
            "{{ value_json.devices if value_json is defined and value_json.devices is defined else 'None' }}"
        );
    }

    #[test]
    fn thermostat_templates() {
        use crate::describe::{Endpoint, Thermostat};
        let mut d = Device::new(&test_node(), "t".into(), "T".into(), true);
        d.endpoints = vec![Endpoint {
            id: 1,
            device_types: vec![0x301],
            label: None,
            functions: vec![Function::Thermostat(Thermostat {
                heat: true,
                cool: false,
                modes: vec!["off", "heat"],
                heat_range: (7.0, 30.0),
                cool_range: (16.0, 32.0),
                fan: None,
            })],
        }];
        d.layout = super::super::topics::Layout::new(&d.endpoints);
        let r = device_records(&CTX, &d);
        let c = &r[0].1;
        assert_eq!(
            r[0].0,
            "homeassistant/climate/mtsm_0123456789ABCDEF_5_climate_1/config"
        );
        assert_eq!(c["modes"], json!(["off", "heat"]));
        assert_eq!(
            c["mode_state_template"],
            "{{ {\"off\": \"off\", \"heat\": \"heat\", \"emergency_heat\": \"heat\"}.get(value_json.system_mode, 'None') }}"
        );
        assert_eq!(
            c["temperature_command_template"],
            "{\"occupied_heating_setpoint\": {{ value }}}"
        );
        assert_eq!(c["min_temp"], json!(7.0));
        assert_eq!(c["name"], Json::Null);
    }

    /// A node with every function mtsm describes, for checking the records against a real
    /// Home Assistant (`tools/ha_mqtt_e2e.py --records`).
    pub(crate) fn every_function() -> mtsm_stack::node::Node {
        use mtsm_tlv::{Element, Value};
        let list =
            |items: &[u64]| Value::Array(items.iter().map(|i| Element::anon(Value::UInt(*i))).collect());
        let types = |t: u64| {
            Value::Array(vec![Element::anon(Value::structure([
                (0, Value::UInt(t)),
                (1, Value::UInt(1)),
            ]))])
        };
        let mut n = mtsm_stack::node::Node::new(77, 0);
        let mut set = |ep: u16, c: u32, a: u32, v: Value| {
            n.attributes.insert((ep, c, a), v);
        };
        set(0, 0x28, 1, Value::Str("Example maker".into()));
        set(0, 0x28, 3, Value::Str("Every function".into()));
        set(0, 0x1d, 0, types(0x16));
        set(0, 0x1d, 1, list(&[0x1d, 0x28, 0x2f]));
        set(0, 0x2f, 0xfffc, Value::UInt(2));
        set(0, 0x2f, 0x0c, Value::UInt(180));
        set(0, 0x2f, 0x0e, Value::UInt(0));
        // 1: an extended colour light.
        set(1, 0x1d, 0, types(0x10d));
        set(1, 0x1d, 1, list(&[0x03, 0x06, 0x08, 0x300]));
        set(1, 0x06, 0, Value::Bool(true));
        set(1, 0x08, 0, Value::UInt(200));
        set(1, 0x300, 0xfffc, Value::UInt(0x19));
        set(1, 0x300, 0x0000, Value::UInt(100));
        set(1, 0x300, 0x0001, Value::UInt(200));
        set(1, 0x300, 0x0003, Value::UInt(20000));
        set(1, 0x300, 0x0004, Value::UInt(21000));
        set(1, 0x300, 0x0007, Value::UInt(300));
        set(1, 0x300, 0x0008, Value::UInt(1));
        set(1, 0x300, 0x400b, Value::UInt(153));
        set(1, 0x300, 0x400c, Value::UInt(500));
        // 2: a heating and cooling thermostat with a fan.
        set(2, 0x1d, 0, types(0x301));
        set(2, 0x1d, 1, list(&[0x201, 0x202]));
        set(2, 0x201, 0xfffc, Value::UInt(0x23));
        set(2, 0x201, 0x0000, Value::Int(2150));
        set(2, 0x201, 0x0011, Value::Int(2600));
        set(2, 0x201, 0x0012, Value::Int(2000));
        set(2, 0x201, 0x001b, Value::UInt(4));
        set(2, 0x201, 0x001c, Value::UInt(4));
        set(2, 0x201, 0x0029, Value::UInt(1));
        set(2, 0x202, 0x0000, Value::UInt(5));
        set(2, 0x202, 0x0001, Value::UInt(2));
        set(2, 0x202, 0x0003, Value::UInt(40));
        // 3: a door lock.
        set(3, 0x1d, 0, types(0x0a));
        set(3, 0x1d, 1, list(&[0x101]));
        set(3, 0x101, 0, Value::UInt(1));
        // 4: a fan.
        set(4, 0x1d, 0, types(0x2b));
        set(4, 0x1d, 1, list(&[0x202]));
        set(4, 0x202, 0x0000, Value::UInt(2));
        set(4, 0x202, 0x0001, Value::UInt(2));
        set(4, 0x202, 0x0003, Value::UInt(50));
        // 5: a button.
        set(5, 0x1d, 0, types(0x0f));
        set(5, 0x1d, 1, list(&[0x3b]));
        set(5, 0x3b, 0xfffc, Value::UInt(0x1e));
        set(5, 0x3b, 0, Value::UInt(2));
        set(5, 0x3b, 2, Value::UInt(3));
        // 6: a contact sensor; 7: occupancy, illuminance, humidity.
        set(6, 0x1d, 0, types(0x15));
        set(6, 0x1d, 1, list(&[0x45]));
        set(6, 0x45, 0, Value::Bool(false));
        set(7, 0x1d, 0, types(0x107));
        set(7, 0x1d, 1, list(&[0x406, 0x400, 0x405]));
        set(7, 0x406, 0, Value::UInt(1));
        set(7, 0x400, 0, Value::UInt(25000));
        set(7, 0x405, 0, Value::UInt(4550));
        // 8: smoke and CO alarm.
        set(8, 0x1d, 0, types(0x76));
        set(8, 0x1d, 1, list(&[0x5c]));
        set(8, 0x5c, 0xfffc, Value::UInt(3));
        set(8, 0x5c, 1, Value::UInt(0));
        set(8, 0x5c, 2, Value::UInt(1));
        // 9: air quality with CO2, PM2.5 and TVOC.
        set(9, 0x1d, 0, types(0x2c));
        set(9, 0x1d, 1, list(&[0x5b, 0x40d, 0x42a, 0x42e]));
        set(9, 0x5b, 0, Value::UInt(2));
        for (c, v, unit) in [(0x40d, 612.0, 0), (0x42a, 8.5, 4), (0x42e, 120.0, 1)] {
            set(9, c, 0xfffc, Value::UInt(3));
            set(9, c, 0, Value::F32(v));
            set(9, c, 8, Value::UInt(unit));
            set(9, c, 0x0a, Value::UInt(1));
        }
        // 10: power and energy.
        set(10, 0x1d, 0, types(0x510));
        set(10, 0x1d, 1, list(&[0x90, 0x91]));
        set(10, 0x90, 0x0004, Value::Int(230_100));
        set(10, 0x90, 0x0005, Value::Int(450));
        set(10, 0x90, 0x0008, Value::Int(103_500));
        set(10, 0x91, 0x0001, Value::structure([(0, Value::Int(12_345_000))]));
        n
    }

    #[test]
    fn every_function_has_records() {
        let n = every_function();
        let d = Device::new(&n, "every_function".into(), "Every function".into(), true);
        let r = device_records(&CTX, &d);
        let components: std::collections::BTreeSet<&str> =
            r.iter().filter_map(|(t, _)| t.split('/').nth(1)).collect();
        for c in [
            "light",
            "climate",
            "lock",
            "fan",
            "event",
            "binary_sensor",
            "sensor",
            "button",
        ] {
            assert!(components.contains(c), "no {c} in {components:?}");
        }
        let climate = &r.iter().find(|(t, _)| t.contains("/climate/")).unwrap().1;
        assert_eq!(
            climate["modes"],
            json!(["off", "heat_cool", "heat", "cool", "fan_only"])
        );
        assert_eq!(
            climate["fan_modes"],
            json!(["off", "low", "medium", "high", "auto"])
        );
        let light = &r.iter().find(|(t, _)| t.contains("/light/")).unwrap().1;
        assert_eq!(light["supported_color_modes"], json!(["xy", "hs", "color_temp"]));
        assert_eq!(light["max_mireds"], json!(500));
        let fan = &r.iter().find(|(t, _)| t.contains("/fan/")).unwrap().1;
        assert_eq!(fan["command_template"], "{\"fan_state\": \"{{ value }}\"}");
        assert_eq!(fan["payload_on"], "ON");
        let co2 = &r.iter().find(|(t, _)| t.contains("_co2_9/")).unwrap().1;
        assert_eq!(co2["device_class"], "carbon_dioxide");
        let s = d.state(&n);
        assert_eq!(s.device["color_mode"], "xy");
        assert_eq!(s.device["system_mode"], "heat");
        assert_eq!(s.device["energy"], json!(12.345));
    }

    /// Prints the records and state messages of [`every_function`] as `topic<TAB>payload` lines.
    #[test]
    #[ignore]
    fn records_for_home_assistant() {
        let n = every_function();
        let d = Device::new(&n, "every_function".into(), "Every function".into(), true);
        let base = format!("{}/every_function", CTX.base);
        let mut lines = vec![
            (
                format!("{}/bridge/state", CTX.base),
                json!({"state": "online"}).to_string(),
            ),
            (
                format!("{base}/availability"),
                json!({"state": "online"}).to_string(),
            ),
        ];
        lines.extend(
            bridge_records(&CTX, "Records")
                .into_iter()
                .map(|(t, p)| (t, p.to_string())),
        );
        lines.extend(
            device_records(&CTX, &d)
                .into_iter()
                .map(|(t, p)| (t, p.to_string())),
        );
        let s = d.state(&n);
        for (ep, m) in s.endpoints {
            lines.push((format!("{base}/{ep}"), Json::Object(m).to_string()));
        }
        lines.push((base, Json::Object(s.device).to_string()));
        for (t, p) in lines {
            println!("RECORD	{t}	{p}");
        }
    }
}
