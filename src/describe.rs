//! What each endpoint of a node is and does: its functions (a light, a plug, a cover, a lock, a
//! thermostat, a fan, sensors, binary sensors, buttons, identify), the Matter cluster and
//! attribute behind each value, the command or attribute write behind each command, and the unit
//! conversions between Matter's wire units and the units people read.
//!
//! Everything here is a pure function of the attribute cache: [`describe`] reads a [`Node`] and
//! answers [`Endpoint`]s; [`Function::state`] turns cached values into named values
//! (`{"state": "ON", "brightness": 128}`); [`Function::commands`] turns named values back into
//! Matter [`Op`]s. MQTT and Home Assistant discovery use it; other interfaces may.
//!
//! Value names follow the ones MQTT users know from Zigbee2MQTT (`state`, `brightness`,
//! `color_temp`, `position`, `lock_state`, `temperature`, `occupancy`…). Units: temperatures in
//! °C, humidity and battery in %, illuminance in lx, pressure in hPa, flow in m³/h, power in W,
//! energy in kWh, voltage in V, current in A, colour temperature in mireds, brightness 0–254
//! (Matter's level), positions 0–100 with 100 open.

use serde_json::{Map, Value as Json, json};

use mtsm_stack::node::Node;
use mtsm_tlv::Value;

/// Cluster ids the descriptions use.
pub mod cluster {
    pub const IDENTIFY: u32 = 0x0003;
    pub const ON_OFF: u32 = 0x0006;
    pub const LEVEL_CONTROL: u32 = 0x0008;
    pub const POWER_SOURCE: u32 = 0x002f;
    pub const BRIDGED_DEVICE_BASIC_INFORMATION: u32 = 0x0039;
    pub const SWITCH: u32 = 0x003b;
    pub const BOOLEAN_STATE: u32 = 0x0045;
    pub const AIR_QUALITY: u32 = 0x005b;
    pub const SMOKE_CO_ALARM: u32 = 0x005c;
    pub const ELECTRICAL_POWER_MEASUREMENT: u32 = 0x0090;
    pub const ELECTRICAL_ENERGY_MEASUREMENT: u32 = 0x0091;
    pub const DOOR_LOCK: u32 = 0x0101;
    pub const WINDOW_COVERING: u32 = 0x0102;
    pub const THERMOSTAT: u32 = 0x0201;
    pub const FAN_CONTROL: u32 = 0x0202;
    pub const COLOR_CONTROL: u32 = 0x0300;
    pub const ILLUMINANCE_MEASUREMENT: u32 = 0x0400;
    pub const TEMPERATURE_MEASUREMENT: u32 = 0x0402;
    pub const PRESSURE_MEASUREMENT: u32 = 0x0403;
    pub const FLOW_MEASUREMENT: u32 = 0x0404;
    pub const RELATIVE_HUMIDITY_MEASUREMENT: u32 = 0x0405;
    pub const OCCUPANCY_SENSING: u32 = 0x0406;
    pub const CARBON_MONOXIDE_CONCENTRATION: u32 = 0x040c;
    pub const CARBON_DIOXIDE_CONCENTRATION: u32 = 0x040d;
    pub const NITROGEN_DIOXIDE_CONCENTRATION: u32 = 0x0413;
    pub const OZONE_CONCENTRATION: u32 = 0x0415;
    pub const PM25_CONCENTRATION: u32 = 0x042a;
    pub const FORMALDEHYDE_CONCENTRATION: u32 = 0x042b;
    pub const PM1_CONCENTRATION: u32 = 0x042c;
    pub const PM10_CONCENTRATION: u32 = 0x042d;
    pub const TVOC_CONCENTRATION: u32 = 0x042e;
    pub const RADON_CONCENTRATION: u32 = 0x042f;
}

/// Device type ids the descriptions look at.
pub mod device_type {
    pub const CONTACT_SENSOR: u32 = 0x0015;
    pub const WATER_FREEZE_DETECTOR: u32 = 0x0041;
    pub const WATER_LEAK_DETECTOR: u32 = 0x0043;
    pub const RAIN_SENSOR: u32 = 0x0044;
    pub const ON_OFF_LIGHT: u32 = 0x0100;
    pub const DIMMABLE_LIGHT: u32 = 0x0101;
    pub const ON_OFF_PLUG_IN_UNIT: u32 = 0x010a;
    pub const DIMMABLE_PLUG_IN_UNIT: u32 = 0x010b;
    pub const COLOR_TEMPERATURE_LIGHT: u32 = 0x010c;
    pub const EXTENDED_COLOR_LIGHT: u32 = 0x010d;
    pub const MOUNTED_ON_OFF_CONTROL: u32 = 0x010f;
    pub const MOUNTED_DIMMABLE_LOAD_CONTROL: u32 = 0x0110;
}

/// Seconds an `identify` command without a number of seconds makes a device identify itself.
pub const IDENTIFY_SECONDS: u16 = 5;
/// Mireds assumed when a colour light does not report its physical range.
pub const DEFAULT_MIREDS: (u16, u16) = (153, 500);

/// One endpoint of a node and what it does.
#[derive(Clone, Debug, PartialEq)]
pub struct Endpoint {
    pub id: u16,
    pub device_types: Vec<u32>,
    /// The name of a bridged device on this endpoint (its Bridged Device Basic Information).
    pub label: Option<String>,
    pub functions: Vec<Function>,
}

/// One thing an endpoint does.
#[derive(Clone, Debug, PartialEq)]
pub enum Function {
    /// On/Off with Level Control and Color Control where the endpoint has them.
    Light(Light),
    /// On/Off alone: a plug, an outlet, a relay.
    OnOff(OnOffKind),
    /// Window Covering.
    Cover(Cover),
    /// Door Lock.
    Lock,
    /// Thermostat, with a Fan Control on the same endpoint as its fan.
    Thermostat(Thermostat),
    /// Fan Control.
    Fan(Fan),
    /// A measured value.
    Sensor(Sensor),
    /// A value that is on or off.
    Binary(Binary),
    /// Generic Switch: button presses as events.
    Button(Button),
    /// Identify (a command only).
    Identify,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LightKind {
    OnOff,
    Dimmable,
    ColorTemperature,
    Color,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Light {
    pub kind: LightKind,
    /// Level Control: brightness 1–254.
    pub level: bool,
    pub min_level: u8,
    pub max_level: u8,
    /// Colour temperature and its physical range in mireds.
    pub color_temp: Option<(u16, u16)>,
    /// Hue and saturation.
    pub hs: bool,
    /// CIE x/y.
    pub xy: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnOffKind {
    Plug,
    Switch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoverKind {
    Shade,
    Curtain,
    Awning,
    Shutter,
    Blind,
    Unknown,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Cover {
    pub kind: CoverKind,
    pub lift: bool,
    pub tilt: bool,
    /// The device reports and goes to lift positions.
    pub lift_position: bool,
    pub tilt_position: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Thermostat {
    pub heat: bool,
    pub cool: bool,
    /// The system modes the device accepts, by [`SYSTEM_MODES`] name.
    pub modes: Vec<&'static str>,
    /// Setpoint limits in °C.
    pub heat_range: (f64, f64),
    pub cool_range: (f64, f64),
    /// A Fan Control on the same endpoint.
    pub fan: Option<Fan>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Fan {
    /// The fan modes the device accepts besides off, by [`FAN_MODES`] name.
    pub modes: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Sensor {
    pub kind: SensorKind,
    pub cluster: u32,
    pub attribute: u32,
    /// The unit of the value after conversion (empty for an enumeration).
    pub unit: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensorKind {
    Temperature,
    Humidity,
    Illuminance,
    Pressure,
    Flow,
    Power,
    Energy,
    EnergyExported,
    Voltage,
    Current,
    Battery,
    BatteryVoltage,
    /// A concentration (its own cluster), numeric.
    Concentration(Pollutant),
    /// A concentration level (low, medium, high, critical).
    ConcentrationLevel(Pollutant),
    /// Air Quality: good … extremely poor.
    AirQuality,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pollutant {
    Co,
    Co2,
    No2,
    Ozone,
    Pm25,
    Formaldehyde,
    Pm1,
    Pm10,
    Tvoc,
    Radon,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Binary {
    pub kind: BinaryKind,
    pub cluster: u32,
    pub attribute: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryKind {
    /// Boolean State of a contact sensor: true while closed.
    Contact,
    Occupancy,
    WaterLeak,
    Freeze,
    Rain,
    /// Boolean State of another device type.
    State,
    Smoke,
    CarbonMonoxide,
    BatteryLow,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Button {
    pub positions: u8,
    pub latching: bool,
    pub release: bool,
    pub long_press: bool,
    /// The most presses a multi-press counts (0: no multi-press).
    pub multi_press_max: u8,
}

/// Matter's System Mode values under their value names, as the `system_mode` value carries them.
pub const SYSTEM_MODES: [(u8, &str); 9] = [
    (0, "off"),
    (1, "auto"),
    (3, "cool"),
    (4, "heat"),
    (5, "emergency_heat"),
    (6, "precooling"),
    (7, "fan_only"),
    (8, "dry"),
    (9, "sleep"),
];
/// Matter's Fan Mode values.
pub const FAN_MODES: [(u8, &str); 7] = [
    (0, "off"),
    (1, "low"),
    (2, "medium"),
    (3, "high"),
    (4, "on"),
    (5, "auto"),
    (6, "smart"),
];
/// Lock State values.
pub const LOCK_STATES: [(u8, &str); 4] = [
    (0, "not_fully_locked"),
    (1, "locked"),
    (2, "unlocked"),
    (3, "unlatched"),
];
/// Air Quality values.
pub const AIR_QUALITY: [(u8, &str); 7] = [
    (0, "unknown"),
    (1, "good"),
    (2, "fair"),
    (3, "moderate"),
    (4, "poor"),
    (5, "very_poor"),
    (6, "extremely_poor"),
];
/// Concentration level values.
pub const LEVELS: [(u8, &str); 5] = [
    (0, "unknown"),
    (1, "low"),
    (2, "medium"),
    (3, "high"),
    (4, "critical"),
];
/// Generic Switch events under the names the `action` value carries.
pub const SWITCH_EVENTS: [(u32, &str); 7] = [
    (0, "switch_latched"),
    (1, "initial_press"),
    (2, "long_press"),
    (3, "short_release"),
    (4, "long_release"),
    (5, "multi_press_ongoing"),
    (6, "multi_press_complete"),
];

fn name_of(table: &[(u8, &'static str)], v: Option<u64>) -> Json {
    v.and_then(|v| table.iter().find(|(n, _)| u64::from(*n) == v))
        .map_or(Json::Null, |(_, s)| json!(s))
}

fn value_of(table: &[(u8, &'static str)], name: &str) -> Option<u8> {
    table
        .iter()
        .find(|(_, s)| s.eq_ignore_ascii_case(name))
        .map(|(n, _)| *n)
}

/// A Matter operation on one endpoint.
#[derive(Clone, Debug, PartialEq)]
pub struct Op {
    pub endpoint: u16,
    pub kind: OpKind,
}

#[derive(Clone, Debug, PartialEq)]
pub enum OpKind {
    /// A command by its number; the fields keyed by tag number as text.
    Invoke {
        cluster: u32,
        command: u32,
        fields: Json,
    },
    /// An attribute write; the value as `mtsm_model::json::attribute_value` takes it.
    Write {
        cluster: u32,
        attribute: u32,
        value: Json,
    },
}

impl Op {
    fn invoke(endpoint: u16, cluster: u32, command: u32, fields: Json) -> Op {
        Op {
            endpoint,
            kind: OpKind::Invoke {
                cluster,
                command,
                fields,
            },
        }
    }

    fn write(endpoint: u16, cluster: u32, attribute: u32, value: Json) -> Op {
        Op {
            endpoint,
            kind: OpKind::Write {
                cluster,
                attribute,
                value,
            },
        }
    }

    /// For logs: `1/0x0008 MoveToLevelWithOnOff`.
    pub fn describe(&self) -> String {
        match &self.kind {
            OpKind::Invoke { cluster, command, .. } => {
                let c = mtsm_model::cluster(*cluster);
                let name = c
                    .and_then(|c| c.command(*command))
                    .map_or_else(|| command.to_string(), |c| c.name.into());
                format!(
                    "{}/{} {name}",
                    self.endpoint,
                    c.map_or_else(|| format!("{cluster:#06x}"), |c| c.name.into())
                )
            }
            OpKind::Write {
                cluster, attribute, ..
            } => {
                let c = mtsm_model::cluster(*cluster);
                let name = c
                    .and_then(|c| c.attribute(*attribute))
                    .map_or_else(|| attribute.to_string(), |a| a.name.into());
                format!(
                    "{}/{} write {name}",
                    self.endpoint,
                    c.map_or_else(|| format!("{cluster:#06x}"), |c| c.name.into())
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Reading the cache

fn attr(node: &Node, ep: u16, cluster: u32, attribute: u32) -> Option<&Value> {
    node.attribute(ep, cluster, attribute).filter(|v| !v.is_null())
}

fn uint(node: &Node, ep: u16, cluster: u32, attribute: u32) -> Option<u64> {
    attr(node, ep, cluster, attribute).and_then(Value::as_u64)
}

fn int(node: &Node, ep: u16, cluster: u32, attribute: u32) -> Option<i64> {
    attr(node, ep, cluster, attribute).and_then(Value::as_i64)
}

fn has_attr(node: &Node, ep: u16, cluster: u32, attribute: u32) -> bool {
    node.attribute(ep, cluster, attribute).is_some()
}

/// A number rounded to `places` decimals, as JSON (null for none).
fn num(v: Option<f64>, places: i32) -> Json {
    match v {
        Some(x) if x.is_finite() => {
            let f = 10f64.powi(places);
            let r = (x * f).round() / f;
            if places == 0 && r.abs() < 9.0e15 {
                json!(r as i64)
            } else {
                json!(r)
            }
        }
        _ => Json::Null,
    }
}

/// Whether the endpoint has any of these device types.
fn any_type(types: &[u32], of: &[u32]) -> bool {
    types.iter().any(|t| of.contains(t))
}

/// The endpoints of a node and what each does, endpoint 0 (the root) first.
pub fn describe(node: &Node) -> Vec<Endpoint> {
    node.endpoints()
        .into_iter()
        .map(|ep| describe_endpoint(node, ep))
        .collect()
}

/// What one endpoint does.
pub fn describe_endpoint(node: &Node, ep: u16) -> Endpoint {
    let device_types: Vec<u32> = node
        .device_types(ep)
        .into_iter()
        .filter_map(|(t, _)| u32::try_from(t).ok())
        .collect();
    let servers = node.server_clusters(ep);
    let has = |c: u32| servers.contains(&c);
    let mut functions = Vec::new();
    let label = node
        .text(ep, cluster::BRIDGED_DEVICE_BASIC_INFORMATION, 5)
        .or_else(|| node.text(ep, cluster::BRIDGED_DEVICE_BASIC_INFORMATION, 3))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let root = ep == 0;

    if !root && has(cluster::ON_OFF) {
        functions.push(on_off_function(node, ep, &device_types, &servers));
    }
    if !root && has(cluster::WINDOW_COVERING) {
        let fm = node.feature_map(ep, cluster::WINDOW_COVERING);
        let kind = match uint(node, ep, cluster::WINDOW_COVERING, 0x0000) {
            Some(0..=3) | Some(9) => CoverKind::Shade,
            Some(4) => CoverKind::Curtain,
            Some(5) => CoverKind::Awning,
            Some(6) => CoverKind::Shutter,
            Some(7 | 8) => CoverKind::Blind,
            _ => CoverKind::Unknown,
        };
        functions.push(Function::Cover(Cover {
            kind,
            lift: fm & 0x01 != 0 || fm == 0,
            tilt: fm & 0x02 != 0,
            lift_position: fm & 0x04 != 0 || has_attr(node, ep, cluster::WINDOW_COVERING, 0x000E),
            tilt_position: fm & 0x10 != 0 || has_attr(node, ep, cluster::WINDOW_COVERING, 0x000F),
        }));
    }
    if !root && has(cluster::DOOR_LOCK) {
        functions.push(Function::Lock);
    }
    let fan = (!root && has(cluster::FAN_CONTROL)).then(|| fan(node, ep));
    if !root && has(cluster::THERMOSTAT) {
        functions.push(Function::Thermostat(thermostat(node, ep, fan.clone())));
    } else if let Some(f) = fan {
        functions.push(Function::Fan(f));
    }
    if !root {
        sensors(node, ep, &device_types, &servers, &mut functions);
    }
    // Batteries are often on the root endpoint.
    if has(cluster::POWER_SOURCE) && node.feature_map(ep, cluster::POWER_SOURCE) & 0x02 != 0 {
        let ps = cluster::POWER_SOURCE;
        if has_attr(node, ep, ps, 0x000C) {
            functions.push(Function::Sensor(Sensor {
                kind: SensorKind::Battery,
                cluster: ps,
                attribute: 0x000C,
                unit: "%",
            }));
        }
        if has_attr(node, ep, ps, 0x000B) {
            functions.push(Function::Sensor(Sensor {
                kind: SensorKind::BatteryVoltage,
                cluster: ps,
                attribute: 0x000B,
                unit: "V",
            }));
        }
        if has_attr(node, ep, ps, 0x000E) {
            functions.push(Function::Binary(Binary {
                kind: BinaryKind::BatteryLow,
                cluster: ps,
                attribute: 0x000E,
            }));
        }
    }
    if !root && has(cluster::SWITCH) {
        let fm = node.feature_map(ep, cluster::SWITCH);
        functions.push(Function::Button(Button {
            positions: uint(node, ep, cluster::SWITCH, 0x0000)
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(2),
            latching: fm & 0x01 != 0,
            release: fm & 0x04 != 0,
            long_press: fm & 0x08 != 0,
            multi_press_max: if fm & 0x10 != 0 {
                uint(node, ep, cluster::SWITCH, 0x0002)
                    .and_then(|v| u8::try_from(v).ok())
                    .unwrap_or(2)
            } else {
                0
            },
        }));
    }
    if !root && has(cluster::IDENTIFY) {
        functions.push(Function::Identify);
    }
    Endpoint {
        id: ep,
        device_types,
        label,
        functions,
    }
}

fn on_off_function(node: &Node, ep: u16, types: &[u32], servers: &[u32]) -> Function {
    use device_type as dt;
    let level = servers.contains(&cluster::LEVEL_CONTROL);
    let color = servers.contains(&cluster::COLOR_CONTROL);
    let light_type = any_type(
        types,
        &[
            dt::ON_OFF_LIGHT,
            dt::DIMMABLE_LIGHT,
            dt::COLOR_TEMPERATURE_LIGHT,
            dt::EXTENDED_COLOR_LIGHT,
        ],
    );
    let dimmable_load = any_type(
        types,
        &[dt::DIMMABLE_PLUG_IN_UNIT, dt::MOUNTED_DIMMABLE_LOAD_CONTROL],
    );
    let plug_type = any_type(types, &[dt::ON_OFF_PLUG_IN_UNIT, dt::MOUNTED_ON_OFF_CONTROL]);
    let lighting_level = level && node.feature_map(ep, cluster::LEVEL_CONTROL) & 0x02 != 0;
    let is_light = light_type || color || (level && dimmable_load) || (!plug_type && lighting_level);
    if !is_light {
        return Function::OnOff(if plug_type || dimmable_load {
            OnOffKind::Plug
        } else {
            OnOffKind::Switch
        });
    }
    let (mut hs, mut xy, mut ct) = (false, false, false);
    if color {
        let fm = node.feature_map(ep, cluster::COLOR_CONTROL);
        let caps = uint(node, ep, cluster::COLOR_CONTROL, 0x400A).unwrap_or(fm);
        let bits = if fm != 0 { fm } else { caps };
        hs = bits & 0x01 != 0;
        xy = bits & 0x08 != 0;
        ct = bits & 0x10 != 0;
    }
    let color_temp = ct.then(|| {
        let min = uint(node, ep, cluster::COLOR_CONTROL, 0x400B)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(0);
        let max = uint(node, ep, cluster::COLOR_CONTROL, 0x400C)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(0);
        if min >= 1 && max > min && max <= 0xfeff {
            (min, max)
        } else {
            DEFAULT_MIREDS
        }
    });
    let kind = if hs || xy {
        LightKind::Color
    } else if color_temp.is_some() {
        LightKind::ColorTemperature
    } else if level {
        LightKind::Dimmable
    } else {
        LightKind::OnOff
    };
    let lc = cluster::LEVEL_CONTROL;
    let min_level = uint(node, ep, lc, 0x0002)
        .and_then(|v| u8::try_from(v).ok())
        .filter(|v| *v >= 1)
        .unwrap_or(1);
    let max_level = uint(node, ep, lc, 0x0003)
        .and_then(|v| u8::try_from(v).ok())
        .filter(|v| *v > min_level)
        .unwrap_or(254);
    Function::Light(Light {
        kind,
        level,
        min_level,
        max_level,
        color_temp,
        hs,
        xy,
    })
}

fn fan(node: &Node, ep: u16) -> Fan {
    let sequence = uint(node, ep, cluster::FAN_CONTROL, 0x0001).unwrap_or(0);
    let modes = match sequence {
        1 => vec!["low", "high"],
        2 => vec!["low", "medium", "high", "auto"],
        3 => vec!["low", "high", "auto"],
        4 => vec!["high", "auto"],
        5 => vec!["high"],
        _ => vec!["low", "medium", "high"],
    };
    Fan { modes }
}

fn thermostat(node: &Node, ep: u16, fan: Option<Fan>) -> Thermostat {
    let t = cluster::THERMOSTAT;
    let fm = node.feature_map(ep, t);
    let sequence = uint(node, ep, t, 0x001B);
    let heat_feature = fm & 0x01 != 0;
    let cool_feature = fm & 0x02 != 0;
    let (heat, cool) = match sequence {
        Some(0 | 1) => (false, true),
        Some(2 | 3) => (true, false),
        Some(4 | 5) => (heat_feature || fm == 0, cool_feature || fm == 0),
        _ => (heat_feature || !cool_feature, cool_feature),
    };
    let mut modes = vec!["off"];
    if heat && cool && fm & 0x20 != 0 {
        modes.push("auto");
    }
    if heat {
        modes.push("heat");
    }
    if cool {
        modes.push("cool");
    }
    if fan.is_some() {
        modes.push("fan_only");
    }
    let limit = |a: u32, b: u32, default: f64| {
        int(node, ep, t, a)
            .or_else(|| int(node, ep, t, b))
            .map_or(default, |v| v as f64 / 100.0)
    };
    let mut heat_range = (limit(0x0015, 0x0003, 7.0), limit(0x0016, 0x0004, 30.0));
    let mut cool_range = (limit(0x0017, 0x0005, 16.0), limit(0x0018, 0x0006, 32.0));
    for r in [&mut heat_range, &mut cool_range] {
        if r.1 <= r.0 {
            *r = (r.0, r.0 + 1.0);
        }
    }
    Thermostat {
        heat,
        cool,
        modes,
        heat_range,
        cool_range,
        fan,
    }
}

fn pollutant_of(c: u32) -> Option<Pollutant> {
    use cluster as cl;
    Some(match c {
        cl::CARBON_MONOXIDE_CONCENTRATION => Pollutant::Co,
        cl::CARBON_DIOXIDE_CONCENTRATION => Pollutant::Co2,
        cl::NITROGEN_DIOXIDE_CONCENTRATION => Pollutant::No2,
        cl::OZONE_CONCENTRATION => Pollutant::Ozone,
        cl::PM25_CONCENTRATION => Pollutant::Pm25,
        cl::FORMALDEHYDE_CONCENTRATION => Pollutant::Formaldehyde,
        cl::PM1_CONCENTRATION => Pollutant::Pm1,
        cl::PM10_CONCENTRATION => Pollutant::Pm10,
        cl::TVOC_CONCENTRATION => Pollutant::Tvoc,
        cl::RADON_CONCENTRATION => Pollutant::Radon,
        _ => return None,
    })
}

/// The unit a concentration cluster reports in (its Measurement Unit, else the usual one).
fn concentration_unit(node: &Node, ep: u16, c: u32, p: Pollutant) -> &'static str {
    match uint(node, ep, c, 0x0008) {
        Some(0) => "ppm",
        Some(1) => "ppb",
        Some(2) => "ppt",
        Some(3) => "mg/m³",
        Some(4) => "µg/m³",
        Some(5) => "ng/m³",
        Some(6) => "p/m³",
        Some(7) => "Bq/m³",
        _ => match p {
            Pollutant::Co | Pollutant::Co2 => "ppm",
            Pollutant::Radon => "Bq/m³",
            Pollutant::Tvoc | Pollutant::Formaldehyde => "ppb",
            _ => "µg/m³",
        },
    }
}

fn sensors(node: &Node, ep: u16, types: &[u32], servers: &[u32], out: &mut Vec<Function>) {
    use cluster as cl;
    let mut sensor = |kind, c, a, unit| {
        if has_attr(node, ep, c, a) {
            out.push(Function::Sensor(Sensor {
                kind,
                cluster: c,
                attribute: a,
                unit,
            }));
        }
    };
    for &c in servers {
        match c {
            cl::TEMPERATURE_MEASUREMENT => sensor(SensorKind::Temperature, c, 0, "°C"),
            cl::RELATIVE_HUMIDITY_MEASUREMENT => sensor(SensorKind::Humidity, c, 0, "%"),
            cl::ILLUMINANCE_MEASUREMENT => sensor(SensorKind::Illuminance, c, 0, "lx"),
            cl::PRESSURE_MEASUREMENT => sensor(SensorKind::Pressure, c, 0, "hPa"),
            cl::FLOW_MEASUREMENT => sensor(SensorKind::Flow, c, 0, "m³/h"),
            cl::ELECTRICAL_POWER_MEASUREMENT => {
                sensor(SensorKind::Power, c, 0x0008, "W");
                if has_attr(node, ep, c, 0x0004) {
                    sensor(SensorKind::Voltage, c, 0x0004, "V");
                } else {
                    sensor(SensorKind::Voltage, c, 0x000B, "V");
                }
                if has_attr(node, ep, c, 0x0005) {
                    sensor(SensorKind::Current, c, 0x0005, "A");
                } else {
                    sensor(SensorKind::Current, c, 0x000C, "A");
                }
            }
            cl::ELECTRICAL_ENERGY_MEASUREMENT => {
                sensor(SensorKind::Energy, c, 0x0001, "kWh");
                sensor(SensorKind::EnergyExported, c, 0x0002, "kWh");
            }
            cl::AIR_QUALITY => sensor(SensorKind::AirQuality, c, 0, ""),
            _ => {}
        }
        if let Some(p) = pollutant_of(c) {
            let fm = node.feature_map(ep, c);
            if fm & 0x01 != 0 || (fm == 0 && has_attr(node, ep, c, 0)) {
                sensor(
                    SensorKind::Concentration(p),
                    c,
                    0,
                    concentration_unit(node, ep, c, p),
                );
            }
            if fm & 0x02 != 0 {
                sensor(SensorKind::ConcentrationLevel(p), c, 0x000A, "");
            }
        }
    }
    use device_type as dt;
    for &c in servers {
        let kind = match c {
            cl::OCCUPANCY_SENSING => Some((BinaryKind::Occupancy, 0)),
            cl::BOOLEAN_STATE => Some((
                if types.contains(&dt::CONTACT_SENSOR) {
                    BinaryKind::Contact
                } else if types.contains(&dt::WATER_LEAK_DETECTOR) {
                    BinaryKind::WaterLeak
                } else if types.contains(&dt::WATER_FREEZE_DETECTOR) {
                    BinaryKind::Freeze
                } else if types.contains(&dt::RAIN_SENSOR) {
                    BinaryKind::Rain
                } else {
                    BinaryKind::State
                },
                0,
            )),
            _ => None,
        };
        if let Some((kind, a)) = kind
            && has_attr(node, ep, c, a)
        {
            out.push(Function::Binary(Binary {
                kind,
                cluster: c,
                attribute: a,
            }));
        }
        if c == cl::SMOKE_CO_ALARM {
            let fm = node.feature_map(ep, c);
            if fm & 0x01 != 0 && has_attr(node, ep, c, 0x0001) {
                out.push(Function::Binary(Binary {
                    kind: BinaryKind::Smoke,
                    cluster: c,
                    attribute: 0x0001,
                }));
            }
            if fm & 0x02 != 0 && has_attr(node, ep, c, 0x0002) {
                out.push(Function::Binary(Binary {
                    kind: BinaryKind::CarbonMonoxide,
                    cluster: c,
                    attribute: 0x0002,
                }));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Names, values and conversions

impl Pollutant {
    pub fn key(self) -> &'static str {
        match self {
            Pollutant::Co => "co",
            Pollutant::Co2 => "co2",
            Pollutant::No2 => "no2",
            Pollutant::Ozone => "ozone",
            Pollutant::Pm25 => "pm25",
            Pollutant::Formaldehyde => "formaldehyde",
            Pollutant::Pm1 => "pm1",
            Pollutant::Pm10 => "pm10",
            Pollutant::Tvoc => "voc",
            Pollutant::Radon => "radon",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Pollutant::Co => "Carbon monoxide",
            Pollutant::Co2 => "Carbon dioxide",
            Pollutant::No2 => "Nitrogen dioxide",
            Pollutant::Ozone => "Ozone",
            Pollutant::Pm25 => "PM2.5",
            Pollutant::Formaldehyde => "Formaldehyde",
            Pollutant::Pm1 => "PM1",
            Pollutant::Pm10 => "PM10",
            Pollutant::Tvoc => "VOC",
            Pollutant::Radon => "Radon",
        }
    }
}

impl SensorKind {
    /// The value's name.
    pub fn key(self) -> &'static str {
        match self {
            SensorKind::Temperature => "temperature",
            SensorKind::Humidity => "humidity",
            SensorKind::Illuminance => "illuminance",
            SensorKind::Pressure => "pressure",
            SensorKind::Flow => "flow",
            SensorKind::Power => "power",
            SensorKind::Energy => "energy",
            SensorKind::EnergyExported => "energy_exported",
            SensorKind::Voltage => "voltage",
            SensorKind::Current => "current",
            SensorKind::Battery => "battery",
            SensorKind::BatteryVoltage => "battery_voltage",
            SensorKind::Concentration(p) => p.key(),
            SensorKind::ConcentrationLevel(p) => match p {
                Pollutant::Co => "co_level",
                Pollutant::Co2 => "co2_level",
                Pollutant::No2 => "no2_level",
                Pollutant::Ozone => "ozone_level",
                Pollutant::Pm25 => "pm25_level",
                Pollutant::Formaldehyde => "formaldehyde_level",
                Pollutant::Pm1 => "pm1_level",
                Pollutant::Pm10 => "pm10_level",
                Pollutant::Tvoc => "voc_level",
                Pollutant::Radon => "radon_level",
            },
            SensorKind::AirQuality => "air_quality",
        }
    }

    /// A name for people.
    pub fn label(self) -> String {
        match self {
            SensorKind::Temperature => "Temperature".into(),
            SensorKind::Humidity => "Humidity".into(),
            SensorKind::Illuminance => "Illuminance".into(),
            SensorKind::Pressure => "Pressure".into(),
            SensorKind::Flow => "Flow".into(),
            SensorKind::Power => "Power".into(),
            SensorKind::Energy => "Energy".into(),
            SensorKind::EnergyExported => "Energy exported".into(),
            SensorKind::Voltage => "Voltage".into(),
            SensorKind::Current => "Current".into(),
            SensorKind::Battery => "Battery".into(),
            SensorKind::BatteryVoltage => "Battery voltage".into(),
            SensorKind::Concentration(p) => p.label().into(),
            SensorKind::ConcentrationLevel(p) => format!("{} level", p.label()),
            SensorKind::AirQuality => "Air quality".into(),
        }
    }

    /// The names of an enumeration's values (empty for a number).
    pub fn options(self) -> Vec<&'static str> {
        match self {
            SensorKind::AirQuality => AIR_QUALITY.iter().map(|(_, n)| *n).collect(),
            SensorKind::ConcentrationLevel(_) => LEVELS.iter().map(|(_, n)| *n).collect(),
            _ => Vec::new(),
        }
    }

    /// The value from the raw attribute: Matter's unit converted to the sensor's.
    pub fn convert(self, v: &Value) -> Json {
        let f = v.as_f64();
        match self {
            // 0.01 °C, 0.01 %.
            SensorKind::Temperature | SensorKind::Humidity => num(f.map(|x| x / 100.0), 2),
            // 10000 × log10(lx) + 1; 0 is too dark to measure.
            SensorKind::Illuminance => num(
                v.as_u64().map(|x| {
                    if x == 0 {
                        0.0
                    } else {
                        10f64.powf((x as f64 - 1.0) / 10000.0)
                    }
                }),
                1,
            ),
            // 0.1 kPa is 1 hPa.
            SensorKind::Pressure => num(f, 1),
            // 0.1 m³/h.
            SensorKind::Flow => num(f.map(|x| x / 10.0), 1),
            // mW, mV, mA.
            SensorKind::Power | SensorKind::Voltage | SensorKind::Current | SensorKind::BatteryVoltage => {
                num(f.map(|x| x / 1000.0), 3)
            }
            // EnergyMeasurementStruct: field 0 is the energy in mWh.
            SensorKind::Energy | SensorKind::EnergyExported => {
                num(v.field(0).and_then(Value::as_f64).map(|x| x / 1_000_000.0), 3)
            }
            // Half percent.
            SensorKind::Battery => num(f.map(|x| x / 2.0), 0),
            SensorKind::Concentration(_) => num(f, 2),
            SensorKind::ConcentrationLevel(_) => name_of(&LEVELS, v.as_u64()),
            SensorKind::AirQuality => name_of(&AIR_QUALITY, v.as_u64()),
        }
    }
}

impl BinaryKind {
    pub fn key(self) -> &'static str {
        match self {
            BinaryKind::Contact => "contact",
            BinaryKind::Occupancy => "occupancy",
            BinaryKind::WaterLeak => "water_leak",
            BinaryKind::Freeze => "freeze",
            BinaryKind::Rain => "rain",
            BinaryKind::State => "state_value",
            BinaryKind::Smoke => "smoke",
            BinaryKind::CarbonMonoxide => "carbon_monoxide",
            BinaryKind::BatteryLow => "battery_low",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            BinaryKind::Contact => "Contact",
            BinaryKind::Occupancy => "Occupancy",
            BinaryKind::WaterLeak => "Water leak",
            BinaryKind::Freeze => "Freeze",
            BinaryKind::Rain => "Rain",
            BinaryKind::State => "State",
            BinaryKind::Smoke => "Smoke",
            BinaryKind::CarbonMonoxide => "Carbon monoxide",
            BinaryKind::BatteryLow => "Battery low",
        }
    }

    /// The value from the raw attribute.
    pub fn convert(self, v: &Value) -> Json {
        match self {
            BinaryKind::Occupancy => v.as_u64().map_or(Json::Null, |b| json!(b & 1 != 0)),
            // Alarm states and battery charge level: 0 is normal.
            BinaryKind::Smoke | BinaryKind::CarbonMonoxide | BinaryKind::BatteryLow => {
                v.as_u64().map_or(Json::Null, |s| json!(s != 0))
            }
            _ => v.as_bool().map_or(Json::Null, |b| json!(b)),
        }
    }
}

impl Button {
    /// The events the button sends.
    pub fn events(&self) -> Vec<&'static str> {
        if self.latching {
            return vec!["switch_latched"];
        }
        let mut e = vec!["initial_press"];
        if self.release {
            e.push("short_release");
        }
        if self.long_press {
            e.push("long_press");
            e.push("long_release");
        }
        if self.multi_press_max > 0 {
            e.push("multi_press_ongoing");
            e.push("multi_press_complete");
        }
        e
    }
}

/// The name of a Generic Switch event.
pub fn switch_event(event: u32) -> Option<&'static str> {
    SWITCH_EVENTS.iter().find(|(n, _)| *n == event).map(|(_, s)| *s)
}

/// A Generic Switch event as named values: `{"event", "position", "presses"}`.
pub fn switch_event_values(event: u32, data: Option<&Value>) -> Option<Map<String, Json>> {
    let name = switch_event(event)?;
    let mut m = Map::new();
    m.insert("event".into(), json!(name));
    match (event, data) {
        // SwitchLatched, InitialPress, LongPress: NewPosition; ShortRelease, LongRelease:
        // PreviousPosition.
        (0..=4, Some(d)) => {
            if let Some(p) = d.field(0).and_then(Value::as_u64) {
                m.insert("position".into(), json!(p));
            }
        }
        // MultiPressOngoing: NewPosition, CurrentNumberOfPressesCounted; MultiPressComplete:
        // PreviousPosition, TotalNumberOfPressesCounted.
        (5 | 6, Some(d)) => {
            if let Some(p) = d.field(0).and_then(Value::as_u64) {
                m.insert("position".into(), json!(p));
            }
            if let Some(n) = d.field(1).and_then(Value::as_u64) {
                m.insert("presses".into(), json!(n));
            }
        }
        _ => {}
    }
    Some(m)
}

impl Function {
    /// A short name of the kind of function: `light`, `plug`, `switch`, `cover`, `lock`,
    /// `thermostat`, `fan`, a sensor's or binary sensor's value name, `button`, `identify`.
    pub fn kind(&self) -> &'static str {
        match self {
            Function::Light(_) => "light",
            Function::OnOff(OnOffKind::Plug) => "plug",
            Function::OnOff(OnOffKind::Switch) => "switch",
            Function::Cover(_) => "cover",
            Function::Lock => "lock",
            Function::Thermostat(_) => "thermostat",
            Function::Fan(_) => "fan",
            Function::Sensor(s) => s.kind.key(),
            Function::Binary(b) => b.kind.key(),
            Function::Button(_) => "button",
            Function::Identify => "identify",
        }
    }

    /// The values the function publishes.
    pub fn state_keys(&self) -> Vec<&'static str> {
        match self {
            Function::Light(l) => {
                let mut k = vec!["state"];
                if l.level {
                    k.push("brightness");
                }
                if l.color_temp.is_some() || l.hs || l.xy {
                    k.push("color_mode");
                }
                if l.color_temp.is_some() {
                    k.push("color_temp");
                }
                if l.hs || l.xy {
                    k.push("color");
                }
                k
            }
            Function::OnOff(_) => vec!["state"],
            Function::Cover(c) => {
                let mut k = Vec::new();
                if c.lift_position {
                    k.push("position");
                }
                if c.tilt_position {
                    k.push("tilt");
                }
                k.push("motor_state");
                k
            }
            Function::Lock => vec!["lock_state"],
            Function::Thermostat(t) => {
                let mut k = vec!["local_temperature"];
                if t.heat {
                    k.push("occupied_heating_setpoint");
                }
                if t.cool {
                    k.push("occupied_cooling_setpoint");
                }
                k.extend(["system_mode", "running_state"]);
                if t.fan.is_some() {
                    k.extend(["fan_mode", "percentage"]);
                }
                k
            }
            Function::Fan(_) => vec!["fan_mode", "percentage"],
            Function::Sensor(s) => vec![s.kind.key()],
            Function::Binary(b) => vec![b.kind.key()],
            Function::Button(_) | Function::Identify => Vec::new(),
        }
    }

    /// The values the function takes as commands.
    pub fn command_keys(&self) -> Vec<&'static str> {
        match self {
            Function::Light(l) => {
                let mut k = vec!["state", "transition"];
                if l.level {
                    k.push("brightness");
                }
                if l.color_temp.is_some() {
                    k.push("color_temp");
                }
                if l.hs || l.xy {
                    k.push("color");
                }
                k
            }
            Function::OnOff(_) => vec!["state"],
            Function::Cover(c) => {
                let mut k = vec!["state"];
                if c.lift_position {
                    k.push("position");
                }
                if c.tilt_position {
                    k.push("tilt");
                }
                k
            }
            Function::Lock => vec!["state"],
            Function::Thermostat(t) => {
                let mut k = vec!["system_mode", "target_temperature"];
                if t.heat {
                    k.push("occupied_heating_setpoint");
                }
                if t.cool {
                    k.push("occupied_cooling_setpoint");
                }
                if t.fan.is_some() {
                    k.extend(["fan_mode", "percentage", "fan_state"]);
                }
                k
            }
            Function::Fan(_) => vec!["fan_mode", "percentage", "fan_state"],
            Function::Identify => vec!["identify"],
            Function::Sensor(_) | Function::Binary(_) | Function::Button(_) => Vec::new(),
        }
    }

    /// The attributes behind the function's values (for reading them on request).
    pub fn attributes(&self) -> Vec<(u32, u32)> {
        use cluster as cl;
        match self {
            Function::Light(l) => {
                let mut a = vec![(cl::ON_OFF, 0)];
                if l.level {
                    a.push((cl::LEVEL_CONTROL, 0));
                }
                if l.color_temp.is_some() || l.hs || l.xy {
                    a.push((cl::COLOR_CONTROL, 0x0008));
                }
                if l.color_temp.is_some() {
                    a.push((cl::COLOR_CONTROL, 0x0007));
                }
                if l.hs {
                    a.extend([(cl::COLOR_CONTROL, 0x0000), (cl::COLOR_CONTROL, 0x0001)]);
                }
                if l.xy {
                    a.extend([(cl::COLOR_CONTROL, 0x0003), (cl::COLOR_CONTROL, 0x0004)]);
                }
                a
            }
            Function::OnOff(_) => vec![(cl::ON_OFF, 0)],
            Function::Cover(_) => {
                vec![
                    (cl::WINDOW_COVERING, 0x000A),
                    (cl::WINDOW_COVERING, 0x000E),
                    (cl::WINDOW_COVERING, 0x000F),
                ]
            }
            Function::Lock => vec![(cl::DOOR_LOCK, 0)],
            Function::Thermostat(t) => {
                let mut a = vec![
                    (cl::THERMOSTAT, 0x0000),
                    (cl::THERMOSTAT, 0x0011),
                    (cl::THERMOSTAT, 0x0012),
                    (cl::THERMOSTAT, 0x001C),
                    (cl::THERMOSTAT, 0x0029),
                ];
                if t.fan.is_some() {
                    a.extend([(cl::FAN_CONTROL, 0x0000), (cl::FAN_CONTROL, 0x0003)]);
                }
                a
            }
            Function::Fan(_) => vec![(cl::FAN_CONTROL, 0x0000), (cl::FAN_CONTROL, 0x0003)],
            Function::Sensor(s) => vec![(s.cluster, s.attribute)],
            Function::Binary(b) => vec![(b.cluster, b.attribute)],
            Function::Button(_) | Function::Identify => Vec::new(),
        }
    }

    /// The function's values from the cache, added to `out` under their plain names (in this order); a value the
    /// device has not reported is `null`.
    pub fn state(&self, node: &Node, ep: u16, out: &mut Vec<(&'static str, Json)>) {
        use cluster as cl;
        match self {
            Function::Light(l) => {
                out.push(("state", on_off(node, ep)));
                if l.level {
                    out.push((
                        "brightness",
                        uint(node, ep, cl::LEVEL_CONTROL, 0).map_or(Json::Null, |v| json!(v)),
                    ));
                }
                light_color(l, node, ep, out);
            }
            Function::OnOff(_) => {
                out.push(("state", on_off(node, ep)));
            }
            Function::Cover(c) => {
                let open = |a| {
                    uint(node, ep, cl::WINDOW_COVERING, a).map_or(Json::Null, |v| {
                        json!(100 - (v.min(10000) as f64 / 100.0).round() as i64)
                    })
                };
                if c.lift_position {
                    out.push(("position", open(0x000E)));
                }
                if c.tilt_position {
                    out.push(("tilt", open(0x000F)));
                }
                // A cover at its target is stopped, whatever a sticky Operational Status says.
                let wc = cl::WINDOW_COVERING;
                let arrived = c.lift_position
                    && uint(node, ep, wc, 0x000E).is_some_and(|p| uint(node, ep, wc, 0x000B) == Some(p))
                    && (!c.tilt_position
                        || uint(node, ep, wc, 0x000F).is_none_or(|p| uint(node, ep, wc, 0x000C) == Some(p)));
                let motor = uint(node, ep, wc, 0x000A).map(|s| match s & 0x03 {
                    1 if !arrived => "opening",
                    2 if !arrived => "closing",
                    _ => "stopped",
                });
                out.push(("motor_state", motor.map_or(Json::Null, |m| json!(m))));
            }
            Function::Lock => {
                out.push((
                    "lock_state",
                    name_of(&LOCK_STATES, uint(node, ep, cl::DOOR_LOCK, 0)),
                ));
            }
            Function::Thermostat(t) => {
                let temp = |a| num(int(node, ep, cl::THERMOSTAT, a).map(|v| v as f64 / 100.0), 2);
                out.push(("local_temperature", temp(0x0000)));
                if t.heat {
                    out.push(("occupied_heating_setpoint", temp(0x0012)));
                }
                if t.cool {
                    out.push(("occupied_cooling_setpoint", temp(0x0011)));
                }
                out.push((
                    "system_mode",
                    name_of(&SYSTEM_MODES, uint(node, ep, cl::THERMOSTAT, 0x001C)),
                ));
                let running = uint(node, ep, cl::THERMOSTAT, 0x0029).map(|b| {
                    if b & 0x09 != 0 {
                        "heat"
                    } else if b & 0x12 != 0 {
                        "cool"
                    } else if b & 0x64 != 0 {
                        "fan_only"
                    } else {
                        "idle"
                    }
                });
                out.push(("running_state", running.map_or(Json::Null, |r| json!(r))));
                if t.fan.is_some() {
                    fan_state(node, ep, out);
                }
            }
            Function::Fan(_) => fan_state(node, ep, out),
            Function::Sensor(s) => {
                let v = attr(node, ep, s.cluster, s.attribute).map_or(Json::Null, |v| s.kind.convert(v));
                out.push((s.kind.key(), v));
            }
            Function::Binary(b) => {
                let v = attr(node, ep, b.cluster, b.attribute).map_or(Json::Null, |v| b.kind.convert(v));
                out.push((b.kind.key(), v));
            }
            Function::Button(_) | Function::Identify => {}
        }
    }

    /// The Matter operations for the function's command values in `msg` (plain names; values
    /// of other functions are ignored). `node` gives the current values some commands need
    /// (the system mode a target temperature applies to). Errors name the refused value.
    pub fn commands(&self, node: Option<&Node>, ep: u16, msg: &Map<String, Json>) -> Result<Vec<Op>, String> {
        use cluster as cl;
        let mut ops = Vec::new();
        match self {
            Function::Light(l) => light_commands(l, ep, msg, &mut ops)?,
            Function::OnOff(_) => {
                if let Some(v) = msg.get("state") {
                    ops.push(on_off_op(ep, v)?);
                }
            }
            Function::Cover(c) => {
                if let Some(v) = msg.get("state") {
                    let cmd = match text(v).to_ascii_uppercase().as_str() {
                        "OPEN" => 0x00,
                        "CLOSE" => 0x01,
                        "STOP" => 0x02,
                        _ => return Err(format!("state: {v} is not OPEN, CLOSE or STOP")),
                    };
                    ops.push(Op::invoke(ep, cl::WINDOW_COVERING, cmd, json!({})));
                }
                for (key, cmd, ok) in [
                    ("position", 0x05, c.lift_position),
                    ("tilt", 0x08, c.tilt_position),
                ] {
                    if let Some(v) = msg.get(key) {
                        if !ok {
                            return Err(format!("{key}: the cover has no {key} positions"));
                        }
                        let p = number(v)
                            .filter(|p| (0.0..=100.0).contains(p))
                            .ok_or(format!("{key}: {v} is not 0 to 100"))?;
                        let closed = ((100.0 - p) * 100.0).round() as u64;
                        ops.push(Op::invoke(ep, cl::WINDOW_COVERING, cmd, json!({"0": closed})));
                    }
                }
            }
            Function::Lock => {
                if let Some(v) = msg.get("state") {
                    let cmd = match text(v).to_ascii_uppercase().as_str() {
                        "LOCK" => 0x00,
                        "UNLOCK" => 0x01,
                        _ => return Err(format!("state: {v} is not LOCK or UNLOCK")),
                    };
                    ops.push(Op::invoke(ep, cl::DOOR_LOCK, cmd, json!({})));
                }
            }
            Function::Thermostat(t) => {
                if let Some(v) = msg.get("system_mode") {
                    let name = text(v).to_ascii_lowercase();
                    let name = match name.as_str() {
                        "heat_cool" => "auto",
                        other => other,
                    };
                    let mode = value_of(&SYSTEM_MODES, name)
                        .filter(|_| t.modes.contains(&name))
                        .ok_or(format!("system_mode: {v} is not one of {}", t.modes.join(", ")))?;
                    ops.push(Op::write(ep, cl::THERMOSTAT, 0x001C, json!(mode)));
                }
                let mut setpoint = |key: &str, attribute: u32, range: (f64, f64)| -> Result<(), String> {
                    if let Some(v) = msg.get(key) {
                        let c = number(v).ok_or(format!("{key}: {v} is not a temperature"))?;
                        if !(range.0..=range.1).contains(&c) {
                            return Err(format!("{key}: {c} is outside {} to {} °C", range.0, range.1));
                        }
                        ops.push(Op::write(
                            ep,
                            cl::THERMOSTAT,
                            attribute,
                            json!((c * 100.0).round() as i64),
                        ));
                    }
                    Ok(())
                };
                if t.heat {
                    setpoint("occupied_heating_setpoint", 0x0012, t.heat_range)?;
                }
                if t.cool {
                    setpoint("occupied_cooling_setpoint", 0x0011, t.cool_range)?;
                }
                if let Some(v) = msg.get("target_temperature") {
                    // The setpoint of the mode the thermostat is in (or is set to now).
                    let mode = msg
                        .get("system_mode")
                        .map(|m| text(m).to_ascii_lowercase())
                        .or_else(|| {
                            node.and_then(|n| uint(n, ep, cl::THERMOSTAT, 0x001C))
                                .and_then(|m| SYSTEM_MODES.iter().find(|(n, _)| u64::from(*n) == m))
                                .map(|(_, s)| (*s).to_owned())
                        })
                        .unwrap_or_default();
                    let cooling = t.cool && (!t.heat || matches!(mode.as_str(), "cool" | "precooling"));
                    let mut one = Map::new();
                    let key = if cooling {
                        "occupied_cooling_setpoint"
                    } else {
                        "occupied_heating_setpoint"
                    };
                    one.insert(key.into(), v.clone());
                    let mut more = Function::Thermostat(Thermostat {
                        fan: None,
                        ..t.clone()
                    })
                    .commands(node, ep, &one)?;
                    ops.append(&mut more);
                }
                if let Some(f) = &t.fan {
                    fan_commands(f, ep, msg, &mut ops)?;
                }
            }
            Function::Fan(f) => fan_commands(f, ep, msg, &mut ops)?,
            Function::Identify => {
                if let Some(v) = msg.get("identify") {
                    let seconds = match v {
                        Json::Number(_) => number(v)
                            .filter(|s| (0.0..=3600.0).contains(s))
                            .ok_or(format!("identify: {v} is not 0 to 3600 seconds"))?
                            as u64,
                        _ => u64::from(IDENTIFY_SECONDS),
                    };
                    ops.push(Op::invoke(ep, cl::IDENTIFY, 0x00, json!({"0": seconds})));
                }
            }
            Function::Sensor(_) | Function::Binary(_) | Function::Button(_) => {}
        }
        Ok(ops)
    }
}

fn on_off(node: &Node, ep: u16) -> Json {
    match attr(node, ep, cluster::ON_OFF, 0).and_then(Value::as_bool) {
        Some(true) => json!("ON"),
        Some(false) => json!("OFF"),
        None => Json::Null,
    }
}

fn fan_state(node: &Node, ep: u16, out: &mut Vec<(&'static str, Json)>) {
    out.push((
        "fan_mode",
        name_of(&FAN_MODES, uint(node, ep, cluster::FAN_CONTROL, 0x0000)),
    ));
    out.push((
        "percentage",
        uint(node, ep, cluster::FAN_CONTROL, 0x0003).map_or(Json::Null, |v| json!(v)),
    ));
}

fn light_color(l: &Light, node: &Node, ep: u16, out: &mut Vec<(&'static str, Json)>) {
    let cc = cluster::COLOR_CONTROL;
    if l.color_temp.is_none() && !l.hs && !l.xy {
        return;
    }
    let mode = uint(node, ep, cc, 0x4001)
        .map(|m| if m == 3 { 0 } else { m })
        .or_else(|| uint(node, ep, cc, 0x0008));
    let reported = match mode {
        Some(0) if l.hs => Some("hs"),
        Some(1) if l.xy => Some("xy"),
        Some(2) if l.color_temp.is_some() => Some("color_temp"),
        _ => None,
    };
    let hue = uint(node, ep, cc, 0x0000);
    let sat = uint(node, ep, cc, 0x0001);
    let x = uint(node, ep, cc, 0x0003);
    let y = uint(node, ep, cc, 0x0004);
    let mireds = uint(node, ep, cc, 0x0007);
    // A mode the light reports but does not offer: the first one it has values for.
    let mode = reported.or(if l.xy && x.is_some() && y.is_some() {
        Some("xy")
    } else if l.hs && hue.is_some() && sat.is_some() {
        Some("hs")
    } else if l.color_temp.is_some() && mireds.is_some() {
        Some("color_temp")
    } else {
        None
    });
    out.push(("color_mode", mode.map_or(Json::Null, |m| json!(m))));
    if l.color_temp.is_some() {
        out.push(("color_temp", mireds.map_or(Json::Null, |m| json!(m))));
    }
    if l.hs || l.xy {
        let mut c = Map::new();
        if l.xy
            && let (Some(x), Some(y)) = (x, y)
        {
            c.insert("x".into(), num(Some(x as f64 / 65536.0), 4));
            c.insert("y".into(), num(Some(y as f64 / 65536.0), 4));
        }
        if l.hs
            && let (Some(h), Some(s)) = (hue, sat)
        {
            let h = h as f64 * 360.0 / 254.0;
            let s = s as f64 * 100.0 / 254.0;
            c.insert("hue".into(), num(Some(h), 0));
            c.insert("saturation".into(), num(Some(s), 0));
            c.insert("h".into(), num(Some(h), 1));
            c.insert("s".into(), num(Some(s), 1));
        }
        out.push(("color", if c.is_empty() { Json::Null } else { Json::Object(c) }));
    }
}

/// A value as text: strings as they are, anything else as JSON.
fn text(v: &Json) -> String {
    match v {
        Json::String(s) => s.trim().to_owned(),
        other => other.to_string(),
    }
}

/// A number, also from text.
fn number(v: &Json) -> Option<f64> {
    match v {
        Json::Number(n) => n.as_f64(),
        Json::String(s) => s.trim().parse().ok(),
        _ => None,
    }
    .filter(|x: &f64| x.is_finite())
}

fn on_off_op(ep: u16, v: &Json) -> Result<Op, String> {
    let cmd = match text(v).to_ascii_uppercase().as_str() {
        "ON" | "TRUE" => 0x01,
        "OFF" | "FALSE" => 0x00,
        "TOGGLE" => 0x02,
        _ => return Err(format!("state: {v} is not ON, OFF or TOGGLE")),
    };
    Ok(Op::invoke(ep, cluster::ON_OFF, cmd, json!({})))
}

fn light_commands(l: &Light, ep: u16, msg: &Map<String, Json>, ops: &mut Vec<Op>) -> Result<(), String> {
    use cluster as cl;
    // Seconds to tenths.
    let transition = match msg.get("transition") {
        Some(v) => Some(
            number(v)
                .filter(|t| (0.0..=6553.4).contains(t))
                .map(|t| (t * 10.0).round() as u64)
                .ok_or(format!("transition: {v} is not 0 to 6553.4 seconds"))?,
        ),
        None => None,
    };
    let state = msg.get("state").map(|v| text(v).to_ascii_uppercase());
    let brightness = match msg.get("brightness") {
        Some(v) => Some(
            number(v)
                .filter(|b| (0.0..=254.0).contains(b))
                .ok_or(format!("brightness: {v} is not 0 to 254"))?,
        ),
        None => None,
    };
    if brightness.is_some() && !l.level {
        return Err("brightness: the light is not dimmable".into());
    }
    match (state.as_deref(), brightness) {
        (Some("OFF"), _) | (_, Some(0.0)) => ops.push(Op::invoke(ep, cl::ON_OFF, 0x00, json!({}))),
        (Some("TOGGLE"), None) => ops.push(Op::invoke(ep, cl::ON_OFF, 0x02, json!({}))),
        (Some("ON") | None, Some(b)) => {
            let level = (b.round() as u64).clamp(u64::from(l.min_level), u64::from(l.max_level));
            ops.push(Op::invoke(
                ep,
                cl::LEVEL_CONTROL,
                0x04,
                json!({"0": level, "1": transition, "2": 0, "3": 0}),
            ));
        }
        (Some("ON"), None) => ops.push(Op::invoke(ep, cl::ON_OFF, 0x01, json!({}))),
        (Some(other), _) => return Err(format!("state: {other} is not ON, OFF or TOGGLE")),
        (None, None) => {}
    }
    if matches!(state.as_deref(), Some("OFF")) {
        return Ok(());
    }
    let t = transition.unwrap_or(0);
    if let Some(v) = msg.get("color_temp") {
        let (min, max) = l
            .color_temp
            .ok_or("color_temp: the light has no colour temperature")?;
        let m = number(v).ok_or(format!("color_temp: {v} is not a number of mireds"))?;
        let m = (m.round() as u64).clamp(u64::from(min), u64::from(max));
        ops.push(Op::invoke(
            ep,
            cl::COLOR_CONTROL,
            0x0A,
            json!({"0": m, "1": t, "2": 0, "3": 0}),
        ));
    }
    if let Some(c) = msg.get("color") {
        let get = |k: &str| c.get(k).and_then(number);
        if let (Some(x), Some(y)) = (get("x"), get("y")) {
            if !l.xy {
                return Err("color: the light takes no x/y colour".into());
            }
            let scale = |v: f64| ((v.clamp(0.0, 1.0) * 65536.0).round() as u64).min(0xfeff);
            ops.push(Op::invoke(
                ep,
                cl::COLOR_CONTROL,
                0x07,
                json!({"0": scale(x), "1": scale(y), "2": t, "3": 0, "4": 0}),
            ));
        } else if let (Some(h), Some(s)) = (get("h").or(get("hue")), get("s").or(get("saturation"))) {
            if !l.hs {
                return Err("color: the light takes no hue and saturation".into());
            }
            let hue = ((h.rem_euclid(360.0)) * 254.0 / 360.0).round() as u64;
            let sat = ((s.clamp(0.0, 100.0)) * 254.0 / 100.0).round() as u64;
            ops.push(Op::invoke(
                ep,
                cl::COLOR_CONTROL,
                0x06,
                json!({"0": hue.min(254), "1": sat.min(254), "2": t, "3": 0, "4": 0}),
            ));
        } else {
            return Err(format!("color: {c} has neither x and y nor h and s"));
        }
    }
    Ok(())
}

fn fan_commands(f: &Fan, ep: u16, msg: &Map<String, Json>, ops: &mut Vec<Op>) -> Result<(), String> {
    use cluster as cl;
    if let Some(v) = msg.get("fan_state") {
        let mode = match text(v).to_ascii_uppercase().as_str() {
            "ON" => 4,
            "OFF" => 0,
            _ => return Err(format!("fan_state: {v} is not ON or OFF")),
        };
        ops.push(Op::write(ep, cl::FAN_CONTROL, 0x0000, json!(mode)));
    }
    if let Some(v) = msg.get("fan_mode") {
        let name = text(v).to_ascii_lowercase();
        let mode = value_of(&FAN_MODES, &name)
            .filter(|_| name == "off" || name == "on" || f.modes.contains(&name.as_str()))
            .ok_or(format!(
                "fan_mode: {v} is not off, on or one of {}",
                f.modes.join(", ")
            ))?;
        ops.push(Op::write(ep, cl::FAN_CONTROL, 0x0000, json!(mode)));
    }
    if let Some(v) = msg.get("percentage") {
        let p = number(v)
            .filter(|p| (0.0..=100.0).contains(p))
            .ok_or(format!("percentage: {v} is not 0 to 100"))?;
        ops.push(Op::write(ep, cl::FAN_CONTROL, 0x0002, json!(p.round() as u64)));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The device

/// Who made a node and what it is, from its Basic Information.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Identity {
    pub vendor_id: Option<u16>,
    pub vendor_name: Option<String>,
    pub product_id: Option<u16>,
    pub product_name: Option<String>,
    pub node_label: Option<String>,
    pub part_number: Option<String>,
    pub serial_number: Option<String>,
    pub software_version: Option<String>,
    pub hardware_version: Option<String>,
}

/// The node's Basic Information.
pub fn identity(node: &Node) -> Identity {
    use mtsm_stack::clusters::basic;
    let text = |a: u32| {
        node.text(0, basic::ID, a)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let vendor_id = node.vendor_id();
    Identity {
        vendor_id,
        vendor_name: text(basic::VENDOR_NAME)
            .or_else(|| vendor_id.and_then(mtsm_model::vendor_name).map(str::to_owned)),
        product_id: node.product_id(),
        product_name: text(basic::PRODUCT_NAME),
        node_label: text(basic::NODE_LABEL),
        part_number: text(0x000C),
        serial_number: text(basic::SERIAL_NUMBER),
        software_version: text(basic::SOFTWARE_VERSION_STRING),
        hardware_version: text(basic::HARDWARE_VERSION_STRING),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use mtsm_tlv::Element;

    fn list(items: &[u64]) -> Value {
        Value::Array(items.iter().map(|i| Element::anon(Value::UInt(*i))).collect())
    }

    fn types(items: &[u64]) -> Value {
        Value::Array(
            items
                .iter()
                .map(|t| Element::anon(Value::structure([(0, Value::UInt(*t)), (1, Value::UInt(1))])))
                .collect(),
        )
    }

    /// The matter.js test device: 1 dimmable light, 2 temperature sensor, 3 window covering
    /// (lift, position aware), 4 on/off plug; Identify on each.
    pub(crate) fn test_node() -> Node {
        let mut n = Node::new(5, 0);
        let mut set = |ep: u16, c: u32, a: u32, v: Value| {
            n.attributes.insert((ep, c, a), v);
        };
        set(0, 0x1d, 0, types(&[0x16]));
        set(0, 0x1d, 1, list(&[0x1d, 0x28]));
        set(0, 0x28, 1, Value::Str("matter.js test".into()));
        set(0, 0x28, 2, Value::UInt(0xfff1));
        set(0, 0x28, 3, Value::Str("mtsm test device".into()));
        set(0, 0x28, 4, Value::UInt(0x8000));
        set(0, 0x28, 5, Value::Str("Test device".into()));
        set(0, 0x28, 10, Value::Str("1.0".into()));
        set(0, 0x28, 15, Value::Str("mtsm-3001".into()));
        set(1, 0x1d, 0, types(&[0x101]));
        set(1, 0x1d, 1, list(&[0x03, 0x06, 0x08, 0x1d]));
        set(1, 0x06, 0, Value::Bool(true));
        set(1, 0x08, 0, Value::UInt(128));
        set(1, 0x08, 0xfffc, Value::UInt(3));
        set(1, 0x03, 0, Value::UInt(0));
        set(2, 0x1d, 0, types(&[0x302]));
        set(2, 0x1d, 1, list(&[0x03, 0x1d, 0x402]));
        set(2, 0x402, 0, Value::Int(2150));
        set(3, 0x1d, 0, types(&[0x202]));
        set(3, 0x1d, 1, list(&[0x03, 0x1d, 0x102]));
        set(3, 0x102, 0xfffc, Value::UInt(0x05));
        set(3, 0x102, 0, Value::UInt(0));
        set(3, 0x102, 0x0A, Value::UInt(0));
        set(3, 0x102, 0x0E, Value::UInt(2500));
        set(4, 0x1d, 0, types(&[0x10a]));
        set(4, 0x1d, 1, list(&[0x03, 0x06, 0x1d]));
        set(4, 0x06, 0, Value::Bool(false));
        n
    }

    #[test]
    fn the_test_device() {
        let d = describe(&test_node());
        assert_eq!(d.len(), 5);
        assert!(d[0].functions.is_empty());
        assert_eq!(d[1].functions[0].kind(), "light");
        let Function::Light(l) = &d[1].functions[0] else {
            panic!()
        };
        assert_eq!(l.kind, LightKind::Dimmable);
        assert!(l.level && !l.hs && !l.xy && l.color_temp.is_none());
        assert_eq!(d[1].functions[1], Function::Identify);
        assert_eq!(d[2].functions[0].kind(), "temperature");
        assert_eq!(d[3].functions[0].kind(), "cover");
        assert_eq!(d[4].functions[0].kind(), "plug");
        let mut v = Vec::new();
        for e in &d {
            for f in &e.functions {
                f.state(&test_node(), e.id, &mut v);
            }
        }
        let s: Map<String, Json> = v.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
        assert_eq!(s["brightness"], json!(128));
        assert_eq!(s["temperature"], json!(21.5));
        assert_eq!(s["position"], json!(75));
        assert_eq!(s["motor_state"], json!("stopped"));
        // Moving towards a target, and arrived with the status still set.
        let mut n = test_node();
        n.attributes.insert((3, 0x102, 0x0A), Value::UInt(5));
        n.attributes.insert((3, 0x102, 0x0B), Value::UInt(1000));
        let mut v = Vec::new();
        d[3].functions[0].state(&n, 3, &mut v);
        assert!(v.contains(&("motor_state", json!("opening"))));
        n.attributes.insert((3, 0x102, 0x0B), Value::UInt(2500));
        v.clear();
        d[3].functions[0].state(&n, 3, &mut v);
        assert!(v.contains(&("motor_state", json!("stopped"))));
    }

    #[test]
    fn conversions() {
        assert_eq!(SensorKind::Illuminance.convert(&Value::UInt(1)), json!(1.0));
        assert_eq!(
            SensorKind::Illuminance.convert(&Value::UInt(40001)),
            json!(10000.0)
        );
        assert_eq!(SensorKind::Illuminance.convert(&Value::UInt(0)), json!(0.0));
        assert_eq!(SensorKind::Humidity.convert(&Value::UInt(4550)), json!(45.5));
        assert_eq!(SensorKind::Pressure.convert(&Value::Int(1013)), json!(1013.0));
        assert_eq!(SensorKind::Power.convert(&Value::Int(12_345)), json!(12.345));
        let energy = Value::structure([(0, Value::Int(1_500_000))]);
        assert_eq!(SensorKind::Energy.convert(&energy), json!(1.5));
        assert_eq!(SensorKind::Battery.convert(&Value::UInt(200)), json!(100));
        assert_eq!(SensorKind::AirQuality.convert(&Value::UInt(4)), json!("poor"));
        assert_eq!(BinaryKind::Occupancy.convert(&Value::UInt(1)), json!(true));
        assert_eq!(BinaryKind::Smoke.convert(&Value::UInt(0)), json!(false));
    }

    #[test]
    fn light_commands_map_to_matter() {
        let l = Function::Light(Light {
            kind: LightKind::Color,
            level: true,
            min_level: 1,
            max_level: 254,
            color_temp: Some((153, 370)),
            hs: true,
            xy: true,
        });
        let m = |v: Json| v.as_object().cloned().unwrap();
        let ops = l
            .commands(None, 1, &m(json!({"state": "ON", "brightness": 300})))
            .unwrap_err();
        assert!(ops.contains("brightness"));
        let ops = l
            .commands(
                None,
                1,
                &m(json!({"state": "ON", "brightness": 128, "transition": 1.5})),
            )
            .unwrap();
        assert_eq!(
            ops,
            vec![Op::invoke(1, 8, 4, json!({"0": 128, "1": 15, "2": 0, "3": 0}))]
        );
        let ops = l.commands(None, 1, &m(json!({"state": "ON"}))).unwrap();
        assert_eq!(ops, vec![Op::invoke(1, 6, 1, json!({}))]);
        let ops = l
            .commands(None, 1, &m(json!({"state": "OFF", "color_temp": 300})))
            .unwrap();
        assert_eq!(ops, vec![Op::invoke(1, 6, 0, json!({}))]);
        let ops = l.commands(None, 1, &m(json!({"color_temp": 500}))).unwrap();
        assert_eq!(
            ops,
            vec![Op::invoke(
                1,
                0x300,
                0x0A,
                json!({"0": 370, "1": 0, "2": 0, "3": 0})
            )]
        );
        let ops = l
            .commands(None, 1, &m(json!({"color": {"h": 180.0, "s": 50.0}})))
            .unwrap();
        assert_eq!(
            ops,
            vec![Op::invoke(
                1,
                0x300,
                0x06,
                json!({"0": 127, "1": 127, "2": 0, "3": 0, "4": 0})
            )]
        );
        let ops = l
            .commands(None, 1, &m(json!({"color": {"x": 0.5, "y": 0.25}})))
            .unwrap();
        assert_eq!(
            ops,
            vec![Op::invoke(
                1,
                0x300,
                0x07,
                json!({"0": 32768, "1": 16384, "2": 0, "3": 0, "4": 0})
            )]
        );
        let ops = l.commands(None, 1, &m(json!({"brightness": 0}))).unwrap();
        assert_eq!(ops, vec![Op::invoke(1, 6, 0, json!({}))]);
    }

    #[test]
    fn cover_lock_thermostat_fan_commands() {
        let m = |v: Json| v.as_object().cloned().unwrap();
        let c = Function::Cover(Cover {
            kind: CoverKind::Shade,
            lift: true,
            tilt: false,
            lift_position: true,
            tilt_position: false,
        });
        assert_eq!(
            c.commands(None, 3, &m(json!({"position": 30}))).unwrap(),
            vec![Op::invoke(3, 0x102, 0x05, json!({"0": 7000}))]
        );
        assert_eq!(
            c.commands(None, 3, &m(json!({"state": "stop"}))).unwrap(),
            vec![Op::invoke(3, 0x102, 2, json!({}))]
        );
        assert!(c.commands(None, 3, &m(json!({"tilt": 30}))).is_err());
        assert_eq!(
            Function::Lock
                .commands(None, 2, &m(json!({"state": "LOCK"})))
                .unwrap(),
            vec![Op::invoke(2, 0x101, 0, json!({}))]
        );
        let t = Function::Thermostat(Thermostat {
            heat: true,
            cool: true,
            modes: vec!["off", "auto", "heat", "cool"],
            heat_range: (7.0, 30.0),
            cool_range: (16.0, 32.0),
            fan: None,
        });
        assert_eq!(
            t.commands(
                None,
                1,
                &m(json!({"system_mode": "heat_cool", "occupied_heating_setpoint": 21.5}))
            )
            .unwrap(),
            vec![
                Op::write(1, 0x201, 0x1c, json!(1)),
                Op::write(1, 0x201, 0x12, json!(2150))
            ]
        );
        assert_eq!(
            t.commands(
                None,
                1,
                &m(json!({"system_mode": "cool", "target_temperature": 24}))
            )
            .unwrap(),
            vec![
                Op::write(1, 0x201, 0x1c, json!(3)),
                Op::write(1, 0x201, 0x11, json!(2400))
            ]
        );
        assert!(
            t.commands(None, 1, &m(json!({"occupied_heating_setpoint": 40})))
                .is_err()
        );
        assert!(t.commands(None, 1, &m(json!({"system_mode": "dry"}))).is_err());
        let f = Function::Fan(Fan {
            modes: vec!["low", "high"],
        });
        assert_eq!(
            f.commands(None, 1, &m(json!({"fan_mode": "high", "percentage": 40})))
                .unwrap(),
            vec![
                Op::write(1, 0x202, 0, json!(3)),
                Op::write(1, 0x202, 2, json!(40))
            ]
        );
        assert!(f.commands(None, 1, &m(json!({"fan_mode": "medium"}))).is_err());
    }

    #[test]
    fn colour_light_and_sensors() {
        let mut n = Node::new(9, 0);
        let mut set = |ep: u16, c: u32, a: u32, v: Value| {
            n.attributes.insert((ep, c, a), v);
        };
        set(1, 0x1d, 0, types(&[0x10d]));
        set(
            1,
            0x1d,
            1,
            list(&[0x06, 0x08, 0x300, 0x405, 0x406, 0x45, 0x2f, 0x42a]),
        );
        set(1, 0x06, 0, Value::Bool(true));
        set(1, 0x08, 0, Value::UInt(10));
        set(1, 0x300, 0xfffc, Value::UInt(0x19));
        set(1, 0x300, 0x400B, Value::UInt(153));
        set(1, 0x300, 0x400C, Value::UInt(454));
        set(1, 0x300, 0x0008, Value::UInt(2));
        set(1, 0x300, 0x0007, Value::UInt(300));
        set(1, 0x405, 0, Value::UInt(5000));
        set(1, 0x406, 0, Value::UInt(0));
        set(1, 0x45, 0, Value::Bool(true));
        set(1, 0x2f, 0xfffc, Value::UInt(2));
        set(1, 0x2f, 0x0C, Value::UInt(150));
        set(1, 0x42a, 0xfffc, Value::UInt(1));
        set(1, 0x42a, 0, Value::F32(12.5));
        set(1, 0x42a, 8, Value::UInt(4));
        let e = describe_endpoint(&n, 1);
        let kinds: Vec<&str> = e.functions.iter().map(Function::kind).collect();
        assert_eq!(
            kinds,
            ["light", "humidity", "pm25", "occupancy", "state_value", "battery"]
        );
        let Function::Light(l) = &e.functions[0] else {
            panic!()
        };
        assert_eq!(l.kind, LightKind::Color);
        assert_eq!(l.color_temp, Some((153, 454)));
        let mut v = Vec::new();
        for f in &e.functions {
            f.state(&n, 1, &mut v);
        }
        let s: Map<String, Json> = v.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
        assert_eq!(s["color_mode"], json!("color_temp"));
        assert_eq!(s["color_temp"], json!(300));
        assert_eq!(s["humidity"], json!(50.0));
        assert_eq!(s["pm25"], json!(12.5));
        assert_eq!(s["occupancy"], json!(false));
        assert_eq!(s["battery"], json!(75));
        let Function::Sensor(pm) = &e.functions[2] else {
            panic!()
        };
        assert_eq!(pm.unit, "µg/m³");
    }
}
