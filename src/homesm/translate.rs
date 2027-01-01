//! Matter nodes in HomeSM's terms ([docs/homesm-module.md](../../docs/homesm-module.md), "The
//! mapping"): one device per node and one per device behind a bridge, a part per application
//! endpoint, the capabilities its clusters stand for with the limits the device reports, values in
//! the catalogue's units, and the Switch cluster's events as button events. Everything here is a
//! pure function of a node's attribute cache.

use std::collections::BTreeSet;

use homesm_base::{Color, Data};
use homesm_protocol::{Availability, Device, Identifier, Limits, Part, PartCapability, Versions};
use mtsm_stack::controller::NodeStatus;
use mtsm_stack::node::{AttrKey, Node, NodeEvent};
use mtsm_tlv::Value;

/// The identifier scheme of a Matter device (`module-protocol.schema.json`).
pub const SCHEME: &str = "matter_node";
/// Characters of a maker, model or model id (the protocol's limit).
pub const TEXT_MAX: usize = 100;
/// Characters of a part's label and of a suggested name.
pub const LABEL_MAX: usize = 60;
/// The longest a button press count goes in the catalogue.
pub const MAX_PRESSES: u64 = 10;
/// A home battery that is not charging is idle while its power stays within this many mW of
/// zero (10 W), so that a few watts either way do not flip its state.
pub const STORAGE_IDLE_MW: i64 = 10_000;

/// Cluster ids.
pub mod cl {
    pub const IDENTIFY: u32 = 0x0003;
    pub const ON_OFF: u32 = 0x0006;
    pub const LEVEL: u32 = 0x0008;
    pub const DESCRIPTOR: u32 = 0x001d;
    pub const BASIC: u32 = 0x0028;
    pub const POWER_SOURCE: u32 = 0x002f;
    pub const WIFI_DIAGNOSTICS: u32 = 0x0036;
    pub const BRIDGED_BASIC: u32 = 0x0039;
    pub const SWITCH: u32 = 0x003b;
    pub const ADMIN_COMMISSIONING: u32 = 0x003c;
    pub const OPERATIONAL_CREDENTIALS: u32 = 0x003e;
    pub const FIXED_LABEL: u32 = 0x0040;
    pub const USER_LABEL: u32 = 0x0041;
    pub const BOOLEAN_STATE: u32 = 0x0045;
    pub const ICD_MANAGEMENT: u32 = 0x0046;
    pub const AIR_QUALITY: u32 = 0x005b;
    pub const SMOKE_CO: u32 = 0x005c;
    pub const VALVE: u32 = 0x0081;
    pub const POWER_MEASUREMENT: u32 = 0x0090;
    pub const ENERGY_MEASUREMENT: u32 = 0x0091;
    pub const DOOR_LOCK: u32 = 0x0101;
    pub const WINDOW_COVERING: u32 = 0x0102;
    pub const THERMOSTAT: u32 = 0x0201;
    pub const FAN: u32 = 0x0202;
    pub const COLOR: u32 = 0x0300;
    pub const ILLUMINANCE: u32 = 0x0400;
    pub const TEMPERATURE: u32 = 0x0402;
    pub const PRESSURE: u32 = 0x0403;
    pub const HUMIDITY: u32 = 0x0405;
    pub const OCCUPANCY: u32 = 0x0406;
    pub const CO2: u32 = 0x040d;
    pub const PM25: u32 = 0x042a;
    pub const PM10: u32 = 0x042d;
    pub const TVOC: u32 = 0x042e;
}

/// Attribute ids, by cluster.
pub mod at {
    #[cfg(test)]
    pub const FEATURE_MAP: u32 = 0xfffc;
    pub mod basic {
        pub const VENDOR_NAME: u32 = 1;
        pub const VENDOR_ID: u32 = 2;
        pub const PRODUCT_NAME: u32 = 3;
        pub const PRODUCT_ID: u32 = 4;
        pub const NODE_LABEL: u32 = 5;
        pub const HARDWARE_VERSION_STRING: u32 = 8;
        pub const SOFTWARE_VERSION_STRING: u32 = 10;
        pub const PRODUCT_LABEL: u32 = 0x0e;
        pub const SERIAL_NUMBER: u32 = 0x0f;
        /// Bridged Device Basic Information only.
        pub const REACHABLE: u32 = 0x11;
        pub const UNIQUE_ID: u32 = 0x12;
    }
    pub mod level {
        pub const CURRENT: u32 = 0;
        pub const MIN: u32 = 2;
        pub const MAX: u32 = 3;
    }
    pub mod color {
        pub const HUE: u32 = 0;
        pub const SATURATION: u32 = 1;
        pub const X: u32 = 3;
        pub const Y: u32 = 4;
        pub const MIREDS: u32 = 7;
        pub const ENHANCED_HUE: u32 = 0x4000;
        pub const MIREDS_MIN: u32 = 0x400b;
        pub const MIREDS_MAX: u32 = 0x400c;
    }
    pub mod covering {
        pub const OPERATIONAL_STATUS: u32 = 0x0a;
        pub const TARGET_LIFT: u32 = 0x0b;
        pub const TARGET_TILT: u32 = 0x0c;
        pub const LIFT: u32 = 0x0e;
        pub const TILT: u32 = 0x0f;
    }
    pub mod thermostat {
        pub const LOCAL_TEMPERATURE: u32 = 0x00;
        pub const ABS_MIN_HEAT: u32 = 0x03;
        pub const ABS_MAX_HEAT: u32 = 0x04;
        pub const ABS_MIN_COOL: u32 = 0x05;
        pub const ABS_MAX_COOL: u32 = 0x06;
        pub const COOLING_SETPOINT: u32 = 0x11;
        pub const HEATING_SETPOINT: u32 = 0x12;
        pub const MIN_HEAT: u32 = 0x15;
        pub const MAX_HEAT: u32 = 0x16;
        pub const MIN_COOL: u32 = 0x17;
        pub const MAX_COOL: u32 = 0x18;
        pub const SYSTEM_MODE: u32 = 0x1c;
        pub const RUNNING_STATE: u32 = 0x29;
    }
    pub mod fan {
        pub const MODE: u32 = 0;
        pub const MODE_SEQUENCE: u32 = 1;
        pub const PERCENT_SETTING: u32 = 2;
        pub const PERCENT_CURRENT: u32 = 3;
    }
    pub mod valve {
        pub const CURRENT_STATE: u32 = 4;
        pub const TARGET_STATE: u32 = 5;
        pub const CURRENT_LEVEL: u32 = 6;
        pub const TARGET_LEVEL: u32 = 7;
    }
    pub mod power_source {
        pub const BAT_VOLTAGE: u32 = 0x0b;
        pub const BAT_PERCENT: u32 = 0x0c;
        pub const BAT_CHARGE_LEVEL: u32 = 0x0e;
        pub const BAT_CHARGE_STATE: u32 = 0x1a;
    }
    pub mod power {
        pub const VOLTAGE: u32 = 0x04;
        pub const ACTIVE_CURRENT: u32 = 0x05;
        pub const ACTIVE_POWER: u32 = 0x08;
        pub const RMS_VOLTAGE: u32 = 0x0b;
        pub const RMS_CURRENT: u32 = 0x0c;
    }
    pub const ENERGY_IMPORTED: u32 = 0x01;
    pub const ENERGY_EXPORTED: u32 = 0x02;
    pub const CONCENTRATION_UNIT: u32 = 0x08;
    pub const WIFI_RSSI: u32 = 0x04;
    pub const LABEL_LIST: u32 = 0;
    pub const SMOKE_STATE: u32 = 1;
    pub const CO_STATE: u32 = 2;
    pub const COMMISSIONING_WINDOW_STATUS: u32 = 0;
    pub const COMMISSIONED_FABRICS: u32 = 3;
}

/// FeatureMap bits.
pub mod ft {
    pub const LEVEL_LIGHTING: u64 = 0x02;
    pub const COLOR_HS: u64 = 0x01;
    pub const COLOR_ENHANCED_HUE: u64 = 0x02;
    pub const COLOR_XY: u64 = 0x08;
    pub const COLOR_CT: u64 = 0x10;
    pub const COVERING_LIFT: u64 = 0x01;
    pub const COVERING_TILT: u64 = 0x02;
    pub const COVERING_PA_LIFT: u64 = 0x04;
    pub const COVERING_PA_TILT: u64 = 0x10;
    pub const THERMOSTAT_HEAT: u64 = 0x01;
    pub const THERMOSTAT_COOL: u64 = 0x02;
    pub const THERMOSTAT_AUTO: u64 = 0x20;
    pub const POWER_SOURCE_BATTERY: u64 = 0x02;
    pub const SWITCH_MOMENTARY: u64 = 0x02;
    pub const SWITCH_RELEASE: u64 = 0x04;
    pub const SWITCH_LONG: u64 = 0x08;
    pub const SWITCH_MULTI: u64 = 0x10;
    pub const SMOKE: u64 = 0x01;
    pub const CO: u64 = 0x02;
    pub const VALVE_LEVEL: u64 = 0x02;
    pub const CONCENTRATION_NUMERIC: u64 = 0x01;
    pub const ICD_LONG_IDLE: u64 = 0x04;
}

/// Device type ids this module looks at beyond the kinds.
pub mod dt {
    pub const AGGREGATOR: u64 = 0x000e;
    pub const BRIDGED_NODE: u64 = 0x0013;
    pub const CONTACT_SENSOR: u64 = 0x0015;
    pub const WATER_LEAK: u64 = 0x0043;
    /// A home battery: its Power Source is the battery's store (`energy_storage`), never a
    /// device's `battery`.
    pub const BATTERY_STORAGE: u64 = 0x0018;
    /// Speakers, players and TVs: their Level Control is a volume, not a brightness.
    pub const MEDIA: [u64; 6] = [0x0022, 0x0023, 0x0024, 0x0028, 0x0029, 0x002a];
}

/// The kinds of `contracts/kinds.yaml` by the Matter device type that declares them.
const KINDS: &[(u64, &str)] = &[
    (0x000a, "lock"),
    (0x000f, "remote"),
    (0x0015, "contact_sensor"),
    (0x0017, "solar_inverter"),
    (0x0018, "home_battery"),
    (0x0022, "speaker"),
    (0x0023, "tv"),
    (0x0028, "media_player"),
    (0x002b, "fan"),
    (0x002c, "air_quality_sensor"),
    (0x002d, "air_purifier"),
    (0x0042, "valve"),
    (0x0043, "leak_sensor"),
    (0x0070, "fridge"),
    (0x0071, "fridge"),
    (0x0072, "air_conditioner"),
    (0x0073, "washer"),
    (0x0074, "vacuum"),
    (0x0075, "dishwasher"),
    (0x0076, "smoke_sensor"),
    (0x0078, "cooktop"),
    (0x0079, "oven"),
    (0x007a, "hood"),
    (0x007b, "oven"),
    (0x007c, "dryer"),
    (0x0100, "light"),
    (0x0101, "light"),
    (0x0103, "switch"),
    (0x0104, "switch"),
    (0x0106, "light_sensor"),
    (0x0107, "motion_sensor"),
    (0x010a, "plug"),
    (0x010b, "plug"),
    (0x010c, "light"),
    (0x010d, "light"),
    (0x0141, "doorbell"),
    (0x0142, "camera"),
    (0x0143, "doorbell"),
    (0x0144, "camera"),
    (0x0145, "camera"),
    (0x0148, "doorbell"),
    (0x0202, "blind"),
    (0x0301, "thermostat"),
    (0x0302, "climate_sensor"),
    (0x0305, "climate_sensor"),
    (0x0307, "climate_sensor"),
    (0x0309, "heat_pump"),
    (0x050c, "ev_charger"),
    (0x050f, "water_heater"),
    (0x0510, "power_meter"),
];

/// The declared kind of a Matter device type; `None` when the catalogue has none.
pub fn kind_of(device_type: u64) -> Option<&'static str> {
    KINDS
        .binary_search_by_key(&device_type, |(t, _)| *t)
        .ok()
        .map(|i| KINDS[i].1)
}

#[cfg(test)]
pub fn kinds_table() -> &'static [(u64, &'static str)] {
    KINDS
}

// ---------------------------------------------------------------------------------------------
// Ids

/// A network's id in HomeSM: the compressed fabric id as 16 hex digits.
pub fn network_id(network: u64) -> String {
    format!("{network:016X}")
}

/// A node's device id: its network and node id.
pub fn device_id(network: u64, node: u64) -> String {
    format!("{network:016X}-{node:016X}")
}

/// The device id of a bridged device: its bridge's id and its endpoint.
pub fn bridged_id(network: u64, node: u64, endpoint: u16) -> String {
    format!("{network:016X}-{node:016X}-{endpoint}")
}

/// A device id's network, node and, for a bridged device, endpoint.
pub fn parse_device(id: &str) -> Option<(u64, u64, Option<u16>)> {
    let mut it = id.split('-');
    let net = it.next().filter(|s| s.len() == 16)?;
    let node = it.next().filter(|s| s.len() == 16)?;
    let ep = match it.next() {
        Some(e) => Some(e.parse().ok()?),
        None => None,
    };
    if it.next().is_some() {
        return None;
    }
    Some((
        u64::from_str_radix(net, 16).ok()?,
        u64::from_str_radix(node, 16).ok()?,
        ep,
    ))
}

/// A network id from its 16 hex digits.
pub fn parse_network(id: &str) -> Option<u64> {
    if id.len() != 16 {
        return None;
    }
    u64::from_str_radix(id, 16).ok()
}

/// The part of an endpoint: `ep1`.
pub fn part_id(endpoint: u16) -> String {
    format!("ep{endpoint}")
}

/// The endpoint of a part: `ep1`, and `ep1_charged`, a part of its own beside it.
pub fn part_endpoint(part: &str) -> Option<u16> {
    let rest = part.strip_prefix("ep")?;
    rest.split_once('_').map_or(rest, |(ep, _)| ep).parse().ok()
}

/// A text cut to `max` characters.
pub fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

// ---------------------------------------------------------------------------------------------
// Conversions into the catalogue's units

fn round(v: f64, decimals: i32) -> f64 {
    let p = 10f64.powi(decimals);
    (v * p).round() / p
}

/// A Level Control level as per cent of the device's range: 0 % is its lowest level.
pub fn level_percent(level: u64, min: u8, max: u8) -> f64 {
    let (min, max) = (f64::from(min), f64::from(max.max(min.saturating_add(1))));
    (((level as f64).clamp(min, max) - min) * 100.0 / (max - min)).round()
}

/// Per cent of the device's range as a Level Control level.
pub fn percent_level(percent: f64, min: u8, max: u8) -> u8 {
    let (lo, hi) = (f64::from(min), f64::from(max.max(min)));
    (lo + percent.clamp(0.0, 100.0) * (hi - lo) / 100.0)
        .round()
        .clamp(lo, hi) as u8
}

/// Mireds as kelvin.
pub fn mireds_kelvin(mireds: u64) -> f64 {
    if mireds == 0 {
        10_000.0
    } else {
        (1_000_000.0 / mireds as f64).round().clamp(1000.0, 10_000.0)
    }
}

/// Kelvin as mireds.
pub fn kelvin_mireds(kelvin: f64) -> u16 {
    (1_000_000.0 / kelvin.clamp(1000.0, 10_000.0)).round() as u16
}

/// Illuminance Measurement's `10000 × log10(lux) + 1` as lux.
pub fn lux(measured: u64) -> f64 {
    if measured == 0 {
        0.0
    } else {
        10f64.powf((measured as f64 - 1.0) / 10_000.0).round()
    }
}

/// Window Covering's closed hundredths of a per cent (10000 = closed) as per cent open.
pub fn open_percent(closed_100ths: u64) -> f64 {
    (100.0 - (closed_100ths.min(10_000) as f64) / 100.0).round()
}

/// Per cent open as Window Covering's closed hundredths of a per cent.
pub fn closed_100ths(open: f64) -> u16 {
    ((100.0 - open.clamp(0.0, 100.0)) * 100.0).round() as u16
}

/// CIE xy of an sRGB colour (D65), for lights that take xy.
pub fn rgb_to_xy(r: u8, g: u8, b: u8) -> (f64, f64) {
    let lin = |c: u8| {
        let c = f64::from(c) / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    let (r, g, b) = (lin(r), lin(g), lin(b));
    let x = 0.4124 * r + 0.3576 * g + 0.1805 * b;
    let y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    let z = 0.0193 * r + 0.1192 * g + 0.9505 * b;
    let sum = x + y + z;
    if sum <= 0.0 {
        (0.3127, 0.3290)
    } else {
        (x / sum, y / sum)
    }
}

/// How a binding turns the cached attributes into a value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Conv {
    /// A boolean as it is.
    Bool,
    /// A boolean negated (Boolean State's contact: true means closed).
    Not,
    /// Bit 0 of a bitmap (Occupancy).
    Bit0,
    /// A Level Control level as per cent of the device's range.
    Level {
        min: u8,
        max: u8,
    },
    Mireds,
    /// Hundredths (°C, % humidity).
    Hundredths {
        decimals: i32,
    },
    /// The number as it is.
    Plain,
    /// Closed hundredths of a per cent as per cent open (Window Covering).
    Open100ths,
    Lux,
    /// Half per cent as per cent (BatPercentRemaining).
    HalfPercent,
    /// Thousandths: mW as W, mV as V, mA as A.
    Milli {
        decimals: i32,
    },
    /// An EnergyMeasurementStruct's mWh as Wh.
    EnergyMilli,
    /// An enum other than 0 (a battery's charge level, an alarm state).
    NonZero,
    /// A home battery's BatChargeState: charging, full, and while it is not charging
    /// discharging below −[`STORAGE_IDLE_MW`] of the endpoint's ActivePower and idle within
    /// ±[`STORAGE_IDLE_MW`]; above it, or with no power, nothing is sent.
    ChargeState,
    /// Window Covering's OperationalStatus: opening, closing or stopped.
    Moving,
    /// Door Lock's LockState.
    Lock,
    /// Thermostat's SystemMode.
    SystemMode,
    /// Thermostat's ThermostatRunningState.
    Running,
    /// Thermostat's heating or cooling setpoint, by its features and mode.
    Setpoint {
        heat: bool,
        cool: bool,
    },
    FanMode,
    AirQuality,
    /// Valve's CurrentState, with TargetState for opening and closing.
    ValveState,
    /// CurrentX and CurrentY as a colour's xy.
    Xy,
    /// CurrentHue (or EnhancedCurrentHue) and CurrentSaturation as hue and saturation.
    Hs {
        enhanced: bool,
    },
    /// A concentration (a float) times a factor to the catalogue's unit.
    Concentration {
        factor: f64,
        decimals: i32,
    },
}

/// One value of a part, read from one attribute (and those its conversion needs).
#[derive(Clone, Debug, PartialEq)]
pub struct Binding {
    /// The device among the node's ([`Mapped::devices`]).
    pub device: usize,
    pub part: String,
    pub capability: &'static str,
    pub value: &'static str,
    pub endpoint: u16,
    pub cluster: u32,
    pub attribute: u32,
    pub conv: Conv,
}

impl Binding {
    /// Whether a change of `key` changes this value.
    pub fn uses(&self, key: AttrKey) -> bool {
        if self.conv == Conv::ChargeState
            && key == (self.endpoint, cl::POWER_MEASUREMENT, at::power::ACTIVE_POWER)
        {
            return true;
        }
        if key.0 != self.endpoint || key.1 != self.cluster {
            return false;
        }
        key.2 == self.attribute
            || match self.conv {
                Conv::Xy => key.2 == at::color::Y,
                Conv::Hs { .. } => key.2 == at::color::SATURATION,
                Conv::Setpoint { .. } => {
                    matches!(
                        key.2,
                        at::thermostat::COOLING_SETPOINT | at::thermostat::SYSTEM_MODE
                    )
                }
                Conv::ValveState => key.2 == at::valve::TARGET_STATE,
                _ => false,
            }
    }

    /// The value now, from the cache: `None` while the device has not reported it, `Null` when
    /// it reports none.
    pub fn read(&self, node: &Node) -> Option<Data> {
        let get = |a: u32| node.attribute(self.endpoint, self.cluster, a);
        if let Conv::Setpoint { heat, cool } = self.conv {
            let mode = get(at::thermostat::SYSTEM_MODE).and_then(Value::as_u64);
            let cooling = cool && (!heat || matches!(mode, Some(3) | Some(6)));
            let a = if cooling {
                at::thermostat::COOLING_SETPOINT
            } else {
                at::thermostat::HEATING_SETPOINT
            };
            return get(a).map(|v| num(v.as_i64().map(|t| round(t as f64 / 100.0, 1))));
        }
        let v = get(self.attribute)?;
        if v.is_null() {
            return Some(Data::Null);
        }
        let u = v.as_u64();
        Some(match self.conv {
            Conv::Bool => v.as_bool().map_or(Data::Null, Data::Bool),
            Conv::Not => v.as_bool().map_or(Data::Null, |b| Data::Bool(!b)),
            Conv::Bit0 => u.map_or(Data::Null, |b| Data::Bool(b & 1 != 0)),
            Conv::Level { min, max } => num(u.map(|l| level_percent(l, min, max))),
            Conv::Mireds => num(u.map(mireds_kelvin)),
            Conv::Hundredths { decimals } => num(v.as_i64().map(|t| round(t as f64 / 100.0, decimals))),
            Conv::Plain => num(v.as_f64()),
            Conv::Open100ths => num(u.map(open_percent)),
            Conv::Lux => num(u.map(lux)),
            Conv::HalfPercent => num(u.map(|p| (p as f64 / 2.0).round().min(100.0))),
            Conv::Milli { decimals } => num(v.as_i64().map(|m| round(m as f64 / 1000.0, decimals))),
            Conv::EnergyMilli => num(v
                .field(0)
                .and_then(Value::as_i64)
                .map(|m| (m as f64 / 1000.0).round())),
            Conv::NonZero => u.map_or(Data::Null, |e| Data::Bool(e != 0)),
            Conv::ChargeState => {
                let power = node
                    .attribute(self.endpoint, cl::POWER_MEASUREMENT, at::power::ACTIVE_POWER)
                    .and_then(Value::as_i64);
                text(match (u, power) {
                    // IsCharging, IsAtFullCharge.
                    (Some(1), _) => Some("charging"),
                    (Some(2), _) => Some("full"),
                    // IsNotCharging: what the power tells, past a band around zero.
                    (Some(3), Some(p)) if p < -STORAGE_IDLE_MW => Some("discharging"),
                    (Some(3), Some(p)) if p <= STORAGE_IDLE_MW => Some("idle"),
                    // Charging power while it says it is not charging, or no power: nothing.
                    (Some(3), _) => return None,
                    _ => None,
                })
            }
            Conv::Moving => text(u.map(|s| match s & 0x03 {
                1 => "opening",
                2 => "closing",
                _ => "stopped",
            })),
            Conv::Lock => text(u.and_then(|s| match s {
                0 => Some("jammed"),
                1 => Some("locked"),
                2 | 3 => Some("unlocked"),
                _ => None,
            })),
            Conv::SystemMode => text(u.and_then(system_mode_name)),
            Conv::Running => text(u.map(|s| {
                if s & 0x09 != 0 {
                    "heating"
                } else if s & 0x12 != 0 {
                    "cooling"
                } else if s & 0x64 != 0 {
                    "fan"
                } else {
                    "idle"
                }
            })),
            Conv::FanMode => text(u.and_then(fan_mode_name)),
            Conv::AirQuality => {
                text(u.and_then(|q| AIR_QUALITY.get(usize::try_from(q).ok()?.checked_sub(1)?).copied()))
            }
            Conv::ValveState => {
                let target = get(at::valve::TARGET_STATE).and_then(Value::as_u64);
                text(u.and_then(|s| match (s, target) {
                    (0, _) => Some("closed"),
                    (1, _) => Some("open"),
                    (2, Some(0)) => Some("closing"),
                    (2, _) => Some("opening"),
                    _ => None,
                }))
            }
            Conv::Xy => {
                let y = get(at::color::Y).and_then(Value::as_u64);
                match (u, y) {
                    (Some(x), Some(y)) => Data::Color(Color {
                        xy: Some([round(x as f64 / 65536.0, 4), round(y as f64 / 65536.0, 4)]),
                        hs: None,
                        rgb: None,
                    }),
                    _ => Data::Null,
                }
            }
            Conv::Hs { enhanced } => {
                let s = get(at::color::SATURATION).and_then(Value::as_u64);
                match (u, s) {
                    (Some(h), Some(s)) => {
                        let hue = if enhanced {
                            h as f64 * 360.0 / 65536.0
                        } else {
                            h as f64 * 360.0 / 254.0
                        };
                        Data::Color(Color {
                            xy: None,
                            hs: Some([
                                round(hue.min(360.0), 1),
                                round((s as f64 * 100.0 / 254.0).min(100.0), 1),
                            ]),
                            rgb: None,
                        })
                    }
                    _ => Data::Null,
                }
            }
            Conv::Concentration { factor, decimals } => {
                num(v.as_f64().map(|c| round(c * factor, decimals).max(0.0)))
            }
            Conv::Setpoint { .. } => Data::Null,
        })
    }
}

fn num(v: Option<f64>) -> Data {
    match v {
        Some(n) if n.is_finite() => Data::Number(n),
        _ => Data::Null,
    }
}

fn text(v: Option<&str>) -> Data {
    v.map_or(Data::Null, |s| Data::Text(s.to_owned()))
}

const AIR_QUALITY: [&str; 6] = ["good", "fair", "moderate", "poor", "very_poor", "extremely_poor"];

/// Thermostat SystemMode values by the catalogue's names.
pub const SYSTEM_MODES: [(&str, u64); 6] = [
    ("off", 0),
    ("auto", 1),
    ("cool", 3),
    ("heat", 4),
    ("fan_only", 7),
    ("dry", 8),
];

fn system_mode_name(v: u64) -> Option<&'static str> {
    match v {
        5 => Some("heat"),
        6 => Some("cool"),
        _ => SYSTEM_MODES.iter().find(|(_, c)| *c == v).map(|(n, _)| *n),
    }
}

/// Fan Control FanMode values by name.
pub const FAN_MODES: [&str; 7] = ["off", "low", "medium", "high", "on", "auto", "smart"];

fn fan_mode_name(v: u64) -> Option<&'static str> {
    FAN_MODES.get(usize::try_from(v).ok()?).copied()
}

/// The fan modes a FanModeSequence offers.
pub fn fan_modes(sequence: u64) -> Vec<String> {
    let names: &[&str] = match sequence {
        0 => &["off", "low", "medium", "high"],
        1 => &["off", "low", "high"],
        2 => &["off", "low", "medium", "high", "auto"],
        3 => &["off", "low", "high", "auto"],
        4 => &["off", "high", "auto"],
        _ => &["off", "high"],
    };
    names.iter().map(|s| (*s).to_owned()).collect()
}

/// The thermostat modes a device has, by its features.
pub fn thermostat_modes(features: u64) -> Vec<String> {
    let mut m = vec!["off".to_owned()];
    if features & ft::THERMOSTAT_HEAT != 0 {
        m.push("heat".into());
    }
    if features & ft::THERMOSTAT_COOL != 0 {
        m.push("cool".into());
    }
    if features & ft::THERMOSTAT_AUTO != 0 {
        m.push("auto".into());
    }
    m
}

// ---------------------------------------------------------------------------------------------
// Devices

/// A button part: how its Switch cluster reports presses.
#[derive(Clone, Debug, PartialEq)]
pub struct Button {
    pub device: usize,
    pub part: String,
    pub endpoint: u16,
    /// MultiPressComplete tells presses (and is the only press event to use).
    pub multi: bool,
    /// ShortRelease ends a press (else InitialPress is the press).
    pub release: bool,
}

/// A device of a node as reported.
#[derive(Clone, Debug, PartialEq)]
pub struct Described {
    pub device: Device,
    /// A bridged device's Reachable attribute.
    pub reachable: Option<AttrKey>,
}

/// What a node is in HomeSM: its devices, the values of their parts and their buttons.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mapped {
    pub node_id: u64,
    pub network: u64,
    /// The node first, then the devices behind it when it is a bridge.
    pub devices: Vec<Described>,
    pub bindings: Vec<Binding>,
    pub buttons: Vec<Button>,
}

impl Mapped {
    pub fn device(&self, id: &str) -> Option<&Described> {
        self.devices.iter().find(|d| d.device.device == id)
    }

    /// The capabilities of a part of one of the node's devices.
    pub fn part(&self, device: &str, part: &str) -> Option<&Part> {
        self.device(device)?.device.parts.iter().find(|p| p.part == part)
    }

    /// The device and part a button event of `endpoint` belongs to.
    pub fn button(&self, endpoint: u16) -> Option<&Button> {
        self.buttons.iter().find(|b| b.endpoint == endpoint)
    }
}

/// A node's availability for HomeSM: unknown until the controller first tried it.
pub fn availability(status: &NodeStatus) -> Availability {
    if status.available {
        Availability::Online
    } else if status.failures == 0 {
        Availability::Unknown
    } else {
        Availability::Offline
    }
}

/// What a bridged device's availability is: its bridge's, and offline when the bridge says it
/// cannot reach it.
pub fn child_availability(node: &Node, bridge: Availability, reachable: Option<AttrKey>) -> Availability {
    let r = reachable
        .and_then(|k| node.attribute(k.0, k.1, k.2))
        .and_then(Value::as_bool);
    if bridge == Availability::Online && r == Some(false) {
        Availability::Offline
    } else {
        bridge
    }
}

fn string(node: &Node, ep: u16, cluster: u32, attr: u32) -> Option<String> {
    node.text(ep, cluster, attr)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| clip(s, TEXT_MAX))
}

fn device_types(node: &Node, ep: u16) -> Vec<u64> {
    node.device_types(ep).into_iter().map(|(t, _)| t).collect()
}

/// Whether a device type is a Utility one in the data model (Electrical Sensor, Power Source,
/// Electrical Energy Tariff and the like): it says what an endpoint also has, not what it is.
fn utility(device_type: u64) -> bool {
    u32::try_from(device_type)
        .ok()
        .and_then(mtsm_model::device_type)
        .is_some_and(|d| d.class == mtsm_model::DeviceClass::Utility)
}

/// The first of `kinds` (each with whether a Utility device type declares it) that a device
/// type of a device declares, else the first.
fn first_kind(kinds: impl IntoIterator<Item = (&'static str, bool)>) -> Option<(&'static str, bool)> {
    let mut first = None;
    for (kind, from_utility) in kinds {
        if !from_utility {
            return Some((kind, false));
        }
        first = first.or(Some((kind, true)));
    }
    first
}

/// The endpoint's kind, with whether a Utility device type declares it: the first a device type
/// of a device declares, else the first a Utility one declares (an Electrical Sensor beside a
/// Battery Storage is a home battery).
fn endpoint_kind_of(node: &Node, ep: u16) -> Option<(&'static str, bool)> {
    first_kind(
        device_types(node, ep)
            .into_iter()
            .filter_map(|t| Some((kind_of(t)?, utility(t)))),
    )
}

/// The endpoint's kind ([`endpoint_kind_of`]).
fn endpoint_kind(node: &Node, ep: u16) -> Option<&'static str> {
    endpoint_kind_of(node, ep).map(|(k, _)| k)
}

/// A device's kind from its endpoints: the first endpoint's whose kind a device type of a device
/// declares, else the first endpoint's.
fn device_kind(node: &Node, eps: &[u16]) -> Option<&'static str> {
    first_kind(eps.iter().filter_map(|e| endpoint_kind_of(node, *e))).map(|(k, _)| k)
}

/// A label the endpoint carries: a User Label or Fixed Label entry `name`.
fn endpoint_label(node: &Node, ep: u16) -> Option<String> {
    for cluster in [cl::USER_LABEL, cl::FIXED_LABEL] {
        if let Some(list) = node.attribute(ep, cluster, at::LABEL_LIST) {
            for e in list.members() {
                if e.value.opt_str(0).is_some_and(|l| l.eq_ignore_ascii_case("name"))
                    && let Some(v) = e.value.opt_str(1).map(str::trim).filter(|v| !v.is_empty())
                {
                    return Some(clip(v, LABEL_MAX));
                }
            }
        }
    }
    None
}

/// The endpoints listed in an endpoint's PartsList.
fn parts_of(node: &Node, ep: u16) -> Vec<u16> {
    node.attribute(ep, cl::DESCRIPTOR, 3)
        .map(|v| v.members().iter().filter_map(|e| e.value.as_u16()).collect())
        .unwrap_or_default()
}

struct Builder<'a> {
    node: &'a Node,
    bindings: Vec<Binding>,
    buttons: Vec<Button>,
    /// Parts of their own the last endpoint has beside its part (a home battery's charge and
    /// discharge as readings), taken after each endpoint.
    extra: Vec<Part>,
}

impl Builder<'_> {
    fn bind(
        &mut self,
        device: usize,
        part: &str,
        cap: &'static str,
        value: &'static str,
        key: AttrKey,
        conv: Conv,
    ) {
        self.bindings.push(Binding {
            device,
            part: part.to_owned(),
            capability: cap,
            value,
            endpoint: key.0,
            cluster: key.1,
            attribute: key.2,
            conv,
        });
    }

    fn has_attr(&self, ep: u16, cluster: u32, attr: u32) -> bool {
        self.node.attribute(ep, cluster, attr).is_some()
    }

    /// The capabilities of one endpoint, with their bindings.
    fn endpoint(&mut self, device: usize, ep: u16, part: &str) -> Vec<PartCapability> {
        let node = self.node;
        let servers: BTreeSet<u32> = node.server_clusters(ep).into_iter().collect();
        let has = |c: u32| servers.contains(&c);
        let types = device_types(node, ep);
        let media = types.iter().any(|t| dt::MEDIA.contains(t));
        let fm = |c: u32| node.feature_map(ep, c);
        let mut caps = Vec::new();

        if has(cl::ON_OFF) {
            caps.push(PartCapability::new("onoff"));
            self.bind(device, part, "onoff", "on", (ep, cl::ON_OFF, 0), Conv::Bool);
        }
        if has(cl::LEVEL) && has(cl::ON_OFF) && !media {
            let (min, max) = level_range(node, ep);
            caps.push(PartCapability::new("level").with_features(&["transition"]));
            self.bind(
                device,
                part,
                "level",
                "level",
                (ep, cl::LEVEL, at::level::CURRENT),
                Conv::Level { min, max },
            );
        }
        if has(cl::COLOR) {
            let f = fm(cl::COLOR);
            if f & ft::COLOR_CT != 0 {
                let mut cap = PartCapability::new("color_temperature");
                let lo = node
                    .attribute(ep, cl::COLOR, at::color::MIREDS_MIN)
                    .and_then(Value::as_u64);
                let hi = node
                    .attribute(ep, cl::COLOR, at::color::MIREDS_MAX)
                    .and_then(Value::as_u64);
                if let (Some(lo), Some(hi)) = (lo, hi)
                    && lo > 0
                    && hi >= lo
                {
                    cap = cap.with_limit(
                        "kelvin",
                        Limits::range(mireds_kelvin(hi), mireds_kelvin(lo)).step(1.0),
                    );
                }
                caps.push(cap);
                self.bind(
                    device,
                    part,
                    "color_temperature",
                    "kelvin",
                    (ep, cl::COLOR, at::color::MIREDS),
                    Conv::Mireds,
                );
            }
            if f & ft::COLOR_XY != 0 {
                caps.push(PartCapability::new("color"));
                self.bind(
                    device,
                    part,
                    "color",
                    "color",
                    (ep, cl::COLOR, at::color::X),
                    Conv::Xy,
                );
            } else if f & ft::COLOR_HS != 0 {
                let enhanced = f & ft::COLOR_ENHANCED_HUE != 0;
                let hue = if enhanced {
                    at::color::ENHANCED_HUE
                } else {
                    at::color::HUE
                };
                caps.push(PartCapability::new("color"));
                self.bind(
                    device,
                    part,
                    "color",
                    "color",
                    (ep, cl::COLOR, hue),
                    Conv::Hs { enhanced },
                );
            }
        }
        if has(cl::WINDOW_COVERING) {
            let f = fm(cl::WINDOW_COVERING);
            let lift = f & ft::COVERING_LIFT != 0 && f & ft::COVERING_PA_LIFT != 0;
            let tilt = f & ft::COVERING_TILT != 0 && f & ft::COVERING_PA_TILT != 0;
            let mut values = Vec::new();
            let mut features = Vec::new();
            if lift {
                values.push("position");
                features.push("position");
                self.bind(
                    device,
                    part,
                    "window_covering",
                    "position",
                    (ep, cl::WINDOW_COVERING, at::covering::LIFT),
                    Conv::Open100ths,
                );
            }
            if tilt {
                values.push("tilt");
                features.push("tilt");
                self.bind(
                    device,
                    part,
                    "window_covering",
                    "tilt",
                    (ep, cl::WINDOW_COVERING, at::covering::TILT),
                    Conv::Open100ths,
                );
            }
            values.push("moving");
            self.bind(
                device,
                part,
                "window_covering",
                "moving",
                (ep, cl::WINDOW_COVERING, at::covering::OPERATIONAL_STATUS),
                Conv::Moving,
            );
            caps.push(
                PartCapability::new("window_covering")
                    .with_values(&values)
                    .with_features(&features),
            );
        }
        if has(cl::DOOR_LOCK) {
            caps.push(PartCapability::new("lock"));
            self.bind(device, part, "lock", "state", (ep, cl::DOOR_LOCK, 0), Conv::Lock);
        }
        if has(cl::THERMOSTAT) {
            let f = fm(cl::THERMOSTAT);
            let (heat, cool) = (f & ft::THERMOSTAT_HEAT != 0, f & ft::THERMOSTAT_COOL != 0);
            let mut cap = PartCapability::new("thermostat")
                .with_limit("mode", Limits::new().options(thermostat_modes(f)));
            if let Some((lo, hi)) = setpoint_range(node, ep, heat) {
                cap = cap.with_limit("setpoint", Limits::range(lo, hi).step(0.5));
            }
            let main = if heat || !cool {
                at::thermostat::HEATING_SETPOINT
            } else {
                at::thermostat::COOLING_SETPOINT
            };
            self.bind(
                device,
                part,
                "thermostat",
                "setpoint",
                (ep, cl::THERMOSTAT, main),
                Conv::Setpoint { heat, cool },
            );
            self.bind(
                device,
                part,
                "thermostat",
                "mode",
                (ep, cl::THERMOSTAT, at::thermostat::SYSTEM_MODE),
                Conv::SystemMode,
            );
            if self.has_attr(ep, cl::THERMOSTAT, at::thermostat::RUNNING_STATE) {
                cap = cap.with_values(&["action"]);
                self.bind(
                    device,
                    part,
                    "thermostat",
                    "action",
                    (ep, cl::THERMOSTAT, at::thermostat::RUNNING_STATE),
                    Conv::Running,
                );
            }
            caps.push(cap);
            if !has(cl::TEMPERATURE) {
                caps.push(PartCapability::new("temperature_measurement"));
                self.bind(
                    device,
                    part,
                    "temperature_measurement",
                    "temperature",
                    (ep, cl::THERMOSTAT, at::thermostat::LOCAL_TEMPERATURE),
                    Conv::Hundredths { decimals: 2 },
                );
            }
        }
        if has(cl::FAN) {
            let seq = node
                .attribute(ep, cl::FAN, at::fan::MODE_SEQUENCE)
                .and_then(Value::as_u64)
                .unwrap_or(0);
            caps.push(
                PartCapability::new("fan")
                    .with_values(&["mode"])
                    .with_limit("mode", Limits::new().options(fan_modes(seq))),
            );
            self.bind(
                device,
                part,
                "fan",
                "speed",
                (ep, cl::FAN, at::fan::PERCENT_CURRENT),
                Conv::Plain,
            );
            self.bind(
                device,
                part,
                "fan",
                "mode",
                (ep, cl::FAN, at::fan::MODE),
                Conv::FanMode,
            );
        }
        let measures: [(u32, &'static str, &'static str, Conv); 5] = [
            (
                cl::TEMPERATURE,
                "temperature_measurement",
                "temperature",
                Conv::Hundredths { decimals: 2 },
            ),
            (
                cl::HUMIDITY,
                "humidity_measurement",
                "humidity",
                Conv::Hundredths { decimals: 1 },
            ),
            (
                cl::ILLUMINANCE,
                "illuminance_measurement",
                "illuminance",
                Conv::Lux,
            ),
            // 10 × kPa is hPa.
            (cl::PRESSURE, "pressure_measurement", "pressure", Conv::Plain),
            (cl::OCCUPANCY, "occupancy", "occupied", Conv::Bit0),
        ];
        for (c, cap, value, conv) in measures {
            if has(c) {
                caps.push(PartCapability::new(cap));
                self.bind(device, part, cap, value, (ep, c, 0), conv);
            }
        }
        if has(cl::BOOLEAN_STATE) {
            if types.contains(&dt::CONTACT_SENSOR) {
                caps.push(PartCapability::new("contact"));
                self.bind(
                    device,
                    part,
                    "contact",
                    "open",
                    (ep, cl::BOOLEAN_STATE, 0),
                    Conv::Not,
                );
            } else if types.contains(&dt::WATER_LEAK) {
                caps.push(PartCapability::new("water_leak"));
                self.bind(
                    device,
                    part,
                    "water_leak",
                    "leak",
                    (ep, cl::BOOLEAN_STATE, 0),
                    Conv::Bool,
                );
            }
        }
        if has(cl::SMOKE_CO) {
            let f = fm(cl::SMOKE_CO);
            if f & ft::SMOKE != 0 {
                caps.push(PartCapability::new("smoke"));
                self.bind(
                    device,
                    part,
                    "smoke",
                    "detected",
                    (ep, cl::SMOKE_CO, at::SMOKE_STATE),
                    Conv::NonZero,
                );
            }
            if f & ft::CO != 0 {
                caps.push(PartCapability::new("carbon_monoxide"));
                self.bind(
                    device,
                    part,
                    "carbon_monoxide",
                    "detected",
                    (ep, cl::SMOKE_CO, at::CO_STATE),
                    Conv::NonZero,
                );
            }
        }
        if has(cl::AIR_QUALITY) {
            caps.push(PartCapability::new("air_quality"));
            self.bind(
                device,
                part,
                "air_quality",
                "level",
                (ep, cl::AIR_QUALITY, 0),
                Conv::AirQuality,
            );
        }
        let concentrations: [(u32, &'static str, &'static str, bool, i32); 4] = [
            (cl::CO2, "co2_measurement", "co2", true, 0),
            (cl::PM25, "pm25_measurement", "pm25", false, 0),
            (cl::PM10, "pm10_measurement", "pm10", false, 0),
            (cl::TVOC, "tvoc_measurement", "tvoc", true, 3),
        ];
        for (c, cap, value, ppm, decimals) in concentrations {
            if has(c) && fm(c) & ft::CONCENTRATION_NUMERIC != 0 {
                let unit = node
                    .attribute(ep, c, at::CONCENTRATION_UNIT)
                    .and_then(Value::as_u64);
                let factor = match (ppm, unit) {
                    (true, None | Some(0)) | (false, None | Some(4)) => Some(1.0),
                    (true, Some(1)) => Some(0.001),
                    (true, Some(2)) => Some(0.000_001),
                    (false, Some(3)) => Some(1000.0),
                    (false, Some(5)) => Some(0.001),
                    _ => None,
                };
                if let Some(factor) = factor {
                    caps.push(PartCapability::new(cap));
                    self.bind(
                        device,
                        part,
                        cap,
                        value,
                        (ep, c, 0),
                        Conv::Concentration { factor, decimals },
                    );
                }
            }
        }
        if has(cl::POWER_MEASUREMENT) {
            let mut values = Vec::new();
            self.bind(
                device,
                part,
                "power_measurement",
                "power",
                (ep, cl::POWER_MEASUREMENT, at::power::ACTIVE_POWER),
                Conv::Milli { decimals: 1 },
            );
            for (attrs, value, decimals) in [
                ([at::power::VOLTAGE, at::power::RMS_VOLTAGE], "voltage", 1),
                ([at::power::ACTIVE_CURRENT, at::power::RMS_CURRENT], "current", 2),
            ] {
                if let Some(a) = attrs
                    .into_iter()
                    .find(|a| self.has_attr(ep, cl::POWER_MEASUREMENT, *a))
                {
                    values.push(value);
                    self.bind(
                        device,
                        part,
                        "power_measurement",
                        value,
                        (ep, cl::POWER_MEASUREMENT, a),
                        Conv::Milli { decimals },
                    );
                }
            }
            caps.push(PartCapability::new("power_measurement").with_values(&values));
        }
        let home_battery = types.contains(&dt::BATTERY_STORAGE);
        if has(cl::ENERGY_MEASUREMENT) && home_battery && !self.has_store(ep) {
            // A home battery that does not tell its level has no `energy_storage`: its charge and
            // discharge are readings of their own, since an `energy_meter` without a store is
            // counted as the home's use.
            for (attr, id, label) in [
                (at::ENERGY_IMPORTED, "charged", "Battery charged"),
                (at::ENERGY_EXPORTED, "discharged", "Battery discharged"),
            ] {
                if self.has_attr(ep, cl::ENERGY_MEASUREMENT, attr) {
                    let id = format!("{part}_{id}");
                    self.bind(
                        device,
                        &id,
                        "reading",
                        "energy_total",
                        (ep, cl::ENERGY_MEASUREMENT, attr),
                        Conv::EnergyMilli,
                    );
                    self.extra.push(
                        Part::new(
                            id,
                            vec![PartCapability::new("reading").with_values(&["energy_total"])],
                        )
                        .label(label),
                    );
                }
            }
        } else if has(cl::ENERGY_MEASUREMENT) {
            // Energy into the part and out of it, each where the device has it: an endpoint that
            // only exports (a solar inverter that counts its yield alone) reports no imported.
            let mut values = Vec::new();
            for (attr, value) in [
                (at::ENERGY_IMPORTED, "imported"),
                (at::ENERGY_EXPORTED, "exported"),
            ] {
                if self.has_attr(ep, cl::ENERGY_MEASUREMENT, attr) {
                    values.push(value);
                    self.bind(
                        device,
                        part,
                        "energy_meter",
                        value,
                        (ep, cl::ENERGY_MEASUREMENT, attr),
                        Conv::EnergyMilli,
                    );
                }
            }
            if !values.is_empty() {
                let optional: &[&str] = if values.contains(&"exported") {
                    &["exported"]
                } else {
                    &[]
                };
                caps.push(PartCapability::new("energy_meter").with_values(optional));
            }
        }
        if has(cl::VALVE) {
            let level = fm(cl::VALVE) & ft::VALVE_LEVEL != 0;
            self.bind(
                device,
                part,
                "valve",
                "state",
                (ep, cl::VALVE, at::valve::CURRENT_STATE),
                Conv::ValveState,
            );
            if level {
                self.bind(
                    device,
                    part,
                    "valve",
                    "level",
                    (ep, cl::VALVE, at::valve::CURRENT_LEVEL),
                    Conv::Plain,
                );
            }
            let values: &[&str] = if level { &["level"] } else { &[] };
            caps.push(PartCapability::new("valve").with_values(values));
        }
        if has(cl::POWER_SOURCE) {
            let cap = if home_battery {
                self.storage(device, ep, part)
            } else {
                self.battery(device, ep, part)
            };
            caps.extend(cap);
        }
        if has(cl::SWITCH) {
            let f = fm(cl::SWITCH);
            if f & ft::SWITCH_MOMENTARY != 0 {
                let mut features = Vec::new();
                if f & ft::SWITCH_MULTI != 0 {
                    features.push("multi_press");
                }
                if f & ft::SWITCH_LONG != 0 {
                    features.push("long_press");
                }
                caps.push(PartCapability::new("button").with_features(&features));
                self.buttons.push(Button {
                    device,
                    part: part.to_owned(),
                    endpoint: ep,
                    multi: f & ft::SWITCH_MULTI != 0,
                    release: f & ft::SWITCH_RELEASE != 0,
                });
            }
        }
        if has(cl::IDENTIFY) {
            caps.push(PartCapability::new("identify"));
        }
        caps
    }

    /// The battery of a Power Source cluster, with the values it has.
    fn battery(&mut self, device: usize, ep: u16, part: &str) -> Option<PartCapability> {
        if self.node.feature_map(ep, cl::POWER_SOURCE) & ft::POWER_SOURCE_BATTERY == 0 {
            return None;
        }
        let mut values = Vec::new();
        for (attr, value, conv) in [
            (at::power_source::BAT_PERCENT, "level", Conv::HalfPercent),
            (at::power_source::BAT_CHARGE_LEVEL, "low", Conv::NonZero),
            (
                at::power_source::BAT_VOLTAGE,
                "voltage",
                Conv::Milli { decimals: 2 },
            ),
        ] {
            if self.has_attr(ep, cl::POWER_SOURCE, attr) {
                values.push(value);
                self.bind(device, part, "battery", value, (ep, cl::POWER_SOURCE, attr), conv);
            }
        }
        (!values.is_empty()).then(|| PartCapability::new("battery").with_values(&values))
    }

    /// Whether a home battery's endpoint tells its store: a Power Source with a battery and its
    /// BatPercentRemaining.
    fn has_store(&self, ep: u16) -> bool {
        self.node.server_clusters(ep).contains(&cl::POWER_SOURCE)
            && self.node.feature_map(ep, cl::POWER_SOURCE) & ft::POWER_SOURCE_BATTERY != 0
            && self.has_attr(ep, cl::POWER_SOURCE, at::power_source::BAT_PERCENT)
    }

    /// A home battery's store (the Battery Storage device type's Power Source): its level and,
    /// where the device tells BatChargeState, its state. None without the level.
    fn storage(&mut self, device: usize, ep: u16, part: &str) -> Option<PartCapability> {
        if !self.has_store(ep) {
            return None;
        }
        self.bind(
            device,
            part,
            "energy_storage",
            "level",
            (ep, cl::POWER_SOURCE, at::power_source::BAT_PERCENT),
            Conv::HalfPercent,
        );
        if self.has_attr(ep, cl::POWER_SOURCE, at::power_source::BAT_CHARGE_STATE) {
            self.bind(
                device,
                part,
                "energy_storage",
                "state",
                (ep, cl::POWER_SOURCE, at::power_source::BAT_CHARGE_STATE),
                Conv::ChargeState,
            );
        }
        Some(PartCapability::new("energy_storage"))
    }
}

/// A Level Control's lowest and highest levels.
pub fn level_range(node: &Node, ep: u16) -> (u8, u8) {
    let lighting = node.feature_map(ep, cl::LEVEL) & ft::LEVEL_LIGHTING != 0;
    let min = node
        .attribute(ep, cl::LEVEL, at::level::MIN)
        .and_then(Value::as_u8)
        .unwrap_or(u8::from(lighting));
    let max = node
        .attribute(ep, cl::LEVEL, at::level::MAX)
        .and_then(Value::as_u8)
        .unwrap_or(254);
    (min, max.max(min.saturating_add(1)))
}

/// The setpoints a thermostat takes, in °C, held to the catalogue's 4 to 35.
fn setpoint_range(node: &Node, ep: u16, heat: bool) -> Option<(f64, f64)> {
    use at::thermostat as t;
    let get = |a: u32| node.attribute(ep, cl::THERMOSTAT, a).and_then(Value::as_i64);
    let (lo, hi) = if heat {
        (
            get(t::MIN_HEAT).or(get(t::ABS_MIN_HEAT)),
            get(t::MAX_HEAT).or(get(t::ABS_MAX_HEAT)),
        )
    } else {
        (
            get(t::MIN_COOL).or(get(t::ABS_MIN_COOL)),
            get(t::MAX_COOL).or(get(t::ABS_MAX_COOL)),
        )
    };
    let lo = lo.map_or(4.0, |v| (v as f64 / 100.0).clamp(4.0, 35.0));
    let hi = hi.map_or(35.0, |v| (v as f64 / 100.0).clamp(4.0, 35.0));
    (hi > lo).then_some((lo, hi))
}

/// The node's devices: the node itself and, for a bridge, every device behind it.
pub fn describe(node: &Node, network: u64, status: &NodeStatus, suggested_name: Option<&str>) -> Mapped {
    let mut b = Builder {
        node,
        bindings: Vec::new(),
        buttons: Vec::new(),
        extra: Vec::new(),
    };
    let own_availability = availability(status);
    let all: Vec<u16> = node.endpoints().into_iter().filter(|e| *e != 0).collect();
    let aggregators: BTreeSet<u16> = all
        .iter()
        .copied()
        .filter(|e| device_types(node, *e).contains(&dt::AGGREGATOR))
        .collect();
    let bridged: Vec<u16> = all
        .iter()
        .copied()
        .filter(|e| device_types(node, *e).contains(&dt::BRIDGED_NODE))
        .collect();
    let mut behind: BTreeSet<u16> = BTreeSet::new();
    let mut groups: Vec<(u16, Vec<u16>)> = Vec::new();
    for ep in &bridged {
        let mut eps = vec![*ep];
        eps.extend(
            parts_of(node, *ep)
                .into_iter()
                .filter(|e| all.contains(e) && !bridged.contains(e)),
        );
        eps.sort_unstable();
        eps.dedup();
        behind.extend(eps.iter().copied());
        groups.push((*ep, eps));
    }
    let own: Vec<u16> = all
        .iter()
        .copied()
        .filter(|e| !aggregators.contains(e) && !behind.contains(e))
        .collect();
    let node_device_id = device_id(network, node.node_id);

    // The node itself.
    let mut parts = Vec::new();
    let kind = device_kind(node, &own);
    for ep in &own {
        let part = part_id(*ep);
        let caps = b.endpoint(0, *ep, &part);
        if !caps.is_empty() {
            let k = endpoint_kind(node, *ep).filter(|k| Some(*k) != kind);
            parts.push(Part::new(part, caps).kind(k).label(endpoint_label(node, *ep)));
        }
        parts.append(&mut b.extra);
    }
    root_extras(&mut b, &mut parts);
    if parts.is_empty() {
        // A bridge or a device of nothing the catalogue has: it is still listed, so that it can be
        // seen and removed.
        let fallback = all
            .iter()
            .copied()
            .chain(std::iter::once(0))
            .find(|e| node.server_clusters(*e).contains(&cl::IDENTIFY));
        let cap = if fallback.is_some() { "identify" } else { "signal" };
        parts.push(Part::new(
            part_id(fallback.unwrap_or(0)),
            vec![PartCapability::new(cap)],
        ));
    }
    if let (Some(first), Some(label)) = (
        parts.first_mut(),
        string(node, 0, cl::BASIC, at::basic::NODE_LABEL),
    ) && first.label.is_none()
    {
        first.label = Some(clip(&label, LABEL_MAX));
    }
    let vid = node.vendor_id();
    let pid = node.product_id();
    let mut identifiers = vec![Identifier::new(SCHEME, node_device_id.clone())];
    if let Some(u) = string(node, 0, cl::BASIC, at::basic::UNIQUE_ID) {
        identifiers.push(Identifier::new("vendor", u));
    }
    if let Some(s) = string(node, 0, cl::BASIC, at::basic::SERIAL_NUMBER) {
        identifiers.push(Identifier::new("serial", s));
    }
    let device = Device::new(node_device_id.clone(), identifiers, own_availability, parts)
        .maker(maker(node, 0, cl::BASIC, vid))
        .model(
            string(node, 0, cl::BASIC, at::basic::PRODUCT_NAME)
                .or_else(|| string(node, 0, cl::BASIC, at::basic::PRODUCT_LABEL)),
        )
        .model_id(model_id(node, 0, cl::BASIC, vid, pid))
        .versions(versions(node, 0, cl::BASIC))
        .kind(kind.map(str::to_owned))
        .network(network_id(network))
        .suggested_name(suggested_name.map(|n| clip(n, LABEL_MAX)));
    let mut devices = vec![Described {
        device,
        reachable: None,
    }];

    // The devices behind a bridge.
    for (ep, eps) in groups {
        let index = devices.len();
        let id = bridged_id(network, node.node_id, ep);
        let kind = device_kind(node, &eps);
        let mut parts = Vec::new();
        for e in &eps {
            let part = part_id(*e);
            let caps = b.endpoint(index, *e, &part);
            if !caps.is_empty() {
                let k = endpoint_kind(node, *e).filter(|k| Some(*k) != kind);
                parts.push(Part::new(part, caps).kind(k).label(endpoint_label(node, *e)));
            }
            parts.append(&mut b.extra);
        }
        if parts.is_empty() {
            continue;
        }
        if let (Some(first), Some(label)) = (
            parts.first_mut(),
            string(node, ep, cl::BRIDGED_BASIC, at::basic::NODE_LABEL),
        ) && first.label.is_none()
        {
            first.label = Some(clip(&label, LABEL_MAX));
        }
        let reachable = Some((ep, cl::BRIDGED_BASIC, at::basic::REACHABLE));
        let mut identifiers = vec![Identifier::new(SCHEME, id.clone())];
        if let Some(u) = string(node, ep, cl::BRIDGED_BASIC, at::basic::UNIQUE_ID) {
            identifiers.push(Identifier::new("vendor", u));
        }
        if let Some(s) = string(node, ep, cl::BRIDGED_BASIC, at::basic::SERIAL_NUMBER) {
            identifiers.push(Identifier::new("serial", s));
        }
        let cvid = node
            .attribute(ep, cl::BRIDGED_BASIC, at::basic::VENDOR_ID)
            .and_then(Value::as_u16);
        let cpid = node
            .attribute(ep, cl::BRIDGED_BASIC, at::basic::PRODUCT_ID)
            .and_then(Value::as_u16);
        let device = Device::new(
            id,
            identifiers,
            child_availability(node, own_availability, reachable),
            parts,
        )
        .maker(maker(node, ep, cl::BRIDGED_BASIC, cvid))
        .model(
            string(node, ep, cl::BRIDGED_BASIC, at::basic::PRODUCT_NAME)
                .or_else(|| string(node, ep, cl::BRIDGED_BASIC, at::basic::PRODUCT_LABEL)),
        )
        .model_id(model_id(node, ep, cl::BRIDGED_BASIC, cvid, cpid))
        .versions(versions(node, ep, cl::BRIDGED_BASIC))
        .kind(kind.map(str::to_owned))
        .network(network_id(network))
        .via(node_device_id.clone());
        devices.push(Described { device, reachable });
    }
    Mapped {
        node_id: node.node_id,
        network,
        devices,
        bindings: b.bindings,
        buttons: b.buttons,
    }
}

/// What the root endpoint says of the whole node: its battery and its Wi-Fi signal, on the
/// node's first part.
fn root_extras(b: &mut Builder<'_>, parts: &mut [Part]) {
    let Some(first) = parts.first_mut() else { return };
    let node = b.node;
    let root = node.server_clusters(0);
    let part = first.part.clone();
    // A home battery's part has its store, never a battery of its own.
    if root.contains(&cl::POWER_SOURCE)
        && !first
            .capabilities
            .iter()
            .any(|c| c.capability == "battery" || c.capability == "energy_storage")
        && let Some(cap) = b.battery(0, 0, &part)
    {
        first.capabilities.push(cap);
    }
    if root.contains(&cl::WIFI_DIAGNOSTICS)
        && node.attribute(0, cl::WIFI_DIAGNOSTICS, at::WIFI_RSSI).is_some()
    {
        first
            .capabilities
            .push(PartCapability::new("signal").with_values(&["strength"]));
        b.bind(
            0,
            &part,
            "signal",
            "strength",
            (0, cl::WIFI_DIAGNOSTICS, at::WIFI_RSSI),
            Conv::Plain,
        );
    }
}

fn maker(node: &Node, ep: u16, cluster: u32, vid: Option<u16>) -> Option<String> {
    string(node, ep, cluster, at::basic::VENDOR_NAME)
        .or_else(|| vid.and_then(mtsm_model::vendor_name).map(str::to_owned))
}

fn model_id(node: &Node, ep: u16, cluster: u32, vid: Option<u16>, pid: Option<u16>) -> Option<String> {
    match (vid, pid) {
        (Some(v), Some(p)) => Some(format!("{v:04X}:{p:04X}")),
        _ => string(node, ep, cluster, at::basic::PRODUCT_LABEL),
    }
}

fn versions(node: &Node, ep: u16, cluster: u32) -> Option<Versions> {
    let hw = string(node, ep, cluster, at::basic::HARDWARE_VERSION_STRING);
    let sw = string(node, ep, cluster, at::basic::SOFTWARE_VERSION_STRING);
    (hw.is_some() || sw.is_some()).then(|| Versions::new().hardware(hw).software(sw))
}

/// A button event of the catalogue for a Switch cluster event: the event's id and its data.
pub fn button_event(button: &Button, ev: &NodeEvent) -> Option<(&'static str, Option<u64>)> {
    if ev.cluster != cl::SWITCH {
        return None;
    }
    match ev.event {
        // InitialPress
        0x01 if !button.multi && !button.release => Some(("pressed", None)),
        // LongPress, LongRelease
        0x02 => Some(("long_pressed", None)),
        0x04 => Some(("released", None)),
        // ShortRelease
        0x03 if !button.multi && button.release => Some(("pressed", None)),
        // MultiPressComplete: TotalNumberOfPressesCounted.
        0x06 if button.multi => {
            let n = ev.data.as_ref().and_then(|d| d.opt_u64(1)).unwrap_or(1);
            match n {
                0 => None,
                1 => Some(("pressed", None)),
                n => Some(("multi_pressed", Some(n.min(MAX_PRESSES)))),
            }
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests;
