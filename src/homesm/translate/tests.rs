use super::*;
use homesm_base::catalogue::Catalogue;
use mtsm_stack::controller::ConnState;
use mtsm_tlv::Element;

pub(crate) fn online() -> NodeStatus {
    NodeStatus {
        available: true,
        state: ConnState::Online,
        subscription_max_interval_s: Some(60),
        last_report_ago: None,
        failures: 0,
        last_error: None,
    }
}

fn types(list: &[u64]) -> Value {
    Value::array(
        list.iter()
            .map(|t| Value::structure([(0, Value::UInt(*t)), (1, Value::UInt(1))])),
    )
}

fn uints(list: &[u64]) -> Value {
    Value::array(list.iter().map(|v| Value::UInt(*v)))
}

/// A node builder: endpoints with device types and attributes; the descriptors follow.
pub(crate) struct N {
    pub node: Node,
}

impl N {
    pub fn new(id: u64) -> N {
        let mut node = Node::new(id, 0);
        node.network = 0x87e1_b004_e235_a130;
        node.attributes.insert((0, cl::DESCRIPTOR, 0), types(&[0x0016]));
        node.attributes
            .insert((0, cl::DESCRIPTOR, 1), uints(&[0x1d, 0x28, 0x3c, 0x3e]));
        node.attributes.insert((0, cl::DESCRIPTOR, 3), uints(&[]));
        N { node }
    }

    pub fn basic(mut self, attr: u32, v: Value) -> N {
        self.node.attributes.insert((0, cl::BASIC, attr), v);
        self
    }

    /// An endpoint with device types and the clusters of `attrs`.
    pub fn ep(mut self, ep: u16, dts: &[u64], attrs: &[(u32, u32, Value)]) -> N {
        let mut clusters: Vec<u64> = attrs.iter().map(|a| u64::from(a.0)).collect();
        clusters.push(u64::from(cl::DESCRIPTOR));
        clusters.sort_unstable();
        clusters.dedup();
        let a = &mut self.node.attributes;
        a.insert((ep, cl::DESCRIPTOR, 0), types(dts));
        a.insert((ep, cl::DESCRIPTOR, 1), uints(&clusters));
        for (c, at, v) in attrs {
            a.insert((ep, *c, *at), v.clone());
        }
        if let Some(Value::Array(parts)) = a.get_mut(&(0, cl::DESCRIPTOR, 3)) {
            parts.push(Element::anon(Value::UInt(u64::from(ep))));
        }
        self
    }

    pub fn set(mut self, ep: u16, c: u32, at: u32, v: Value) -> N {
        self.node.attributes.insert((ep, c, at), v);
        self
    }
}

pub(crate) fn fm(cluster: u32, bits: u64) -> (u32, u32, Value) {
    (cluster, at::FEATURE_MAP, Value::UInt(bits))
}

/// The matter.js test device: a dimmable light, a temperature sensor, a covering, a plug.
pub(crate) fn test_device() -> Node {
    N::new(5)
        .basic(at::basic::VENDOR_NAME, Value::from("matter.js test"))
        .basic(at::basic::VENDOR_ID, Value::UInt(0xfff1))
        .basic(at::basic::PRODUCT_NAME, Value::from("mtsm test device"))
        .basic(at::basic::PRODUCT_ID, Value::UInt(0x8000))
        .basic(at::basic::NODE_LABEL, Value::from("Test device"))
        .basic(at::basic::SOFTWARE_VERSION_STRING, Value::from("1.0"))
        .basic(at::basic::SERIAL_NUMBER, Value::from("mtsm-3002"))
        .ep(
            1,
            &[0x0101],
            &[
                (cl::IDENTIFY, 0, Value::UInt(0)),
                (cl::ON_OFF, 0, Value::Bool(false)),
                (cl::LEVEL, 0, Value::UInt(254)),
                (cl::LEVEL, at::level::MIN, Value::UInt(1)),
                (cl::LEVEL, at::level::MAX, Value::UInt(254)),
                fm(cl::LEVEL, 0x03),
            ],
        )
        .ep(
            2,
            &[0x0302],
            &[
                (cl::IDENTIFY, 0, Value::UInt(0)),
                (cl::TEMPERATURE, 0, Value::Int(2150)),
            ],
        )
        .ep(
            3,
            &[0x0202],
            &[
                (cl::IDENTIFY, 0, Value::UInt(0)),
                fm(cl::WINDOW_COVERING, 0x05),
                (cl::WINDOW_COVERING, at::covering::LIFT, Value::UInt(2500)),
                (
                    cl::WINDOW_COVERING,
                    at::covering::OPERATIONAL_STATUS,
                    Value::UInt(0),
                ),
            ],
        )
        .ep(
            4,
            &[0x010a],
            &[
                (cl::IDENTIFY, 0, Value::UInt(0)),
                (cl::ON_OFF, 0, Value::Bool(true)),
            ],
        )
        .node
}

fn caps(part: &Part) -> Vec<&str> {
    part.capabilities.iter().map(|c| c.capability.as_str()).collect()
}

fn reading(m: &Mapped, node: &Node, part: &str, cap: &str, value: &str) -> Option<Data> {
    m.bindings
        .iter()
        .find(|b| b.part == part && b.capability == cap && b.value == value)?
        .read(node)
}

#[test]
fn the_test_device_is_one_device_with_four_parts() {
    let node = test_device();
    let m = describe(&node, node.network, &online(), Some("Test lamp"));
    assert_eq!(m.devices.len(), 1);
    let d = &m.devices[0].device;
    assert_eq!(d.device, "87E1B004E235A130-0000000000000005");
    assert_eq!(d.identifiers[0].scheme, "matter_node");
    assert_eq!(d.identifiers[0].value, d.device);
    assert!(
        d.identifiers
            .iter()
            .any(|i| i.scheme == "serial" && i.value == "mtsm-3002")
    );
    assert_eq!(d.maker.as_deref(), Some("matter.js test"));
    assert_eq!(d.model.as_deref(), Some("mtsm test device"));
    assert_eq!(d.model_id.as_deref(), Some("FFF1:8000"));
    assert_eq!(d.kind.as_deref(), Some("light"));
    assert_eq!(d.network.as_deref(), Some("87E1B004E235A130"));
    assert_eq!(d.suggested_name.as_deref(), Some("Test lamp"));
    assert_eq!(d.availability, Availability::Online);
    assert_eq!(
        d.versions.as_ref().and_then(|v| v.software.as_deref()),
        Some("1.0")
    );
    let parts: Vec<&str> = d.parts.iter().map(|p| p.part.as_str()).collect();
    assert_eq!(parts, ["ep1", "ep2", "ep3", "ep4"]);
    assert_eq!(caps(&d.parts[0]), ["onoff", "level", "identify"]);
    assert_eq!(d.parts[0].label.as_deref(), Some("Test device"));
    assert_eq!(d.parts[0].kind, None);
    assert_eq!(caps(&d.parts[1]), ["temperature_measurement", "identify"]);
    assert_eq!(d.parts[1].kind.as_deref(), Some("climate_sensor"));
    assert_eq!(caps(&d.parts[2]), ["window_covering", "identify"]);
    assert_eq!(d.parts[2].kind.as_deref(), Some("blind"));
    assert_eq!(d.parts[2].capabilities[0].values, ["position", "moving"]);
    assert_eq!(d.parts[2].capabilities[0].features, ["position"]);
    assert_eq!(caps(&d.parts[3]), ["onoff", "identify"]);
    assert_eq!(d.parts[3].kind.as_deref(), Some("plug"));

    assert_eq!(reading(&m, &node, "ep1", "onoff", "on"), Some(Data::Bool(false)));
    assert_eq!(
        reading(&m, &node, "ep1", "level", "level"),
        Some(Data::Number(100.0))
    );
    assert_eq!(
        reading(&m, &node, "ep2", "temperature_measurement", "temperature"),
        Some(Data::Number(21.5))
    );
    assert_eq!(
        reading(&m, &node, "ep3", "window_covering", "position"),
        Some(Data::Number(75.0))
    );
    assert_eq!(
        reading(&m, &node, "ep3", "window_covering", "moving"),
        Some(Data::Text("stopped".into()))
    );
    assert_eq!(reading(&m, &node, "ep4", "onoff", "on"), Some(Data::Bool(true)));
    // Names are not kept: without one given, none is suggested.
    let again = describe(&node, node.network, &online(), None);
    assert_eq!(again.devices[0].device.suggested_name, None);
}

#[test]
fn availability_follows_the_controller() {
    let node = test_device();
    let mut s = online();
    s.available = false;
    assert_eq!(availability(&s), Availability::Unknown);
    s.failures = 2;
    assert_eq!(availability(&s), Availability::Offline);
    assert_eq!(
        describe(&node, node.network, &s, None).devices[0]
            .device
            .availability,
        Availability::Offline
    );
}

#[test]
fn values_are_in_the_catalogues_units() {
    assert_eq!(level_percent(1, 1, 254), 0.0);
    assert_eq!(level_percent(254, 1, 254), 100.0);
    assert_eq!(level_percent(128, 1, 254), 50.0);
    assert_eq!(percent_level(50.0, 1, 254), 128);
    assert_eq!(percent_level(0.0, 1, 254), 1);
    assert_eq!(percent_level(100.0, 1, 254), 254);
    assert_eq!(mireds_kelvin(250), 4000.0);
    assert_eq!(mireds_kelvin(153), 6536.0);
    assert_eq!(kelvin_mireds(2700.0), 370);
    assert_eq!(kelvin_mireds(500.0), 1000);
    assert_eq!(lux(0), 0.0);
    assert_eq!(lux(1), 1.0);
    assert_eq!(lux(10_001), 10.0);
    assert_eq!(lux(40_001), 10_000.0);
    assert_eq!(open_percent(0), 100.0);
    assert_eq!(open_percent(10_000), 0.0);
    assert_eq!(open_percent(2500), 75.0);
    assert_eq!(closed_100ths(40.0), 6000);
    let (x, y) = rgb_to_xy(255, 255, 255);
    assert!((x - 0.3127).abs() < 0.001 && (y - 0.329).abs() < 0.001);
    let (x, y) = rgb_to_xy(255, 0, 0);
    assert!((x - 0.64).abs() < 0.01 && (y - 0.33).abs() < 0.01);
}

/// A node with one endpoint of `dts` and `attrs`, described.
fn one(dts: &[u64], attrs: &[(u32, u32, Value)]) -> (Node, Mapped) {
    let node = N::new(7).ep(1, dts, attrs).node;
    let m = describe(&node, node.network, &online(), None);
    (node, m)
}

#[test]
fn sensors_read_in_their_units() {
    let (node, m) = one(
        &[0x0302, 0x0307, 0x0305],
        &[
            (cl::TEMPERATURE, 0, Value::Int(-1234)),
            (cl::HUMIDITY, 0, Value::UInt(4567)),
            (cl::PRESSURE, 0, Value::Int(1013)),
            (cl::ILLUMINANCE, 0, Value::UInt(20_001)),
            (cl::OCCUPANCY, 0, Value::UInt(1)),
            fm(cl::POWER_SOURCE, 0x02),
            (cl::POWER_SOURCE, at::power_source::BAT_PERCENT, Value::UInt(151)),
            (
                cl::POWER_SOURCE,
                at::power_source::BAT_CHARGE_LEVEL,
                Value::UInt(1),
            ),
            (cl::POWER_SOURCE, at::power_source::BAT_VOLTAGE, Value::UInt(2950)),
            fm(cl::CO2, 0x01),
            (cl::CO2, 0, Value::F32(612.0)),
            (cl::CO2, at::CONCENTRATION_UNIT, Value::UInt(0)),
            fm(cl::TVOC, 0x01),
            (cl::TVOC, 0, Value::F32(250.0)),
            (cl::TVOC, at::CONCENTRATION_UNIT, Value::UInt(1)),
            fm(cl::PM25, 0x01),
            (cl::PM25, 0, Value::F32(12.4)),
            (cl::AIR_QUALITY, 0, Value::UInt(3)),
            (cl::POWER_MEASUREMENT, at::power::ACTIVE_POWER, Value::Int(12_345)),
            (cl::POWER_MEASUREMENT, at::power::VOLTAGE, Value::Int(229_900)),
            (
                cl::ENERGY_MEASUREMENT,
                at::ENERGY_IMPORTED,
                Value::structure([(0, Value::Int(1_234_567))]),
            ),
        ],
    );
    let r = |cap: &str, value: &str| reading(&m, &node, "ep1", cap, value);
    assert_eq!(m.devices[0].device.kind.as_deref(), Some("climate_sensor"));
    assert_eq!(
        r("temperature_measurement", "temperature"),
        Some(Data::Number(-12.34))
    );
    assert_eq!(r("humidity_measurement", "humidity"), Some(Data::Number(45.7)));
    assert_eq!(r("pressure_measurement", "pressure"), Some(Data::Number(1013.0)));
    assert_eq!(
        r("illuminance_measurement", "illuminance"),
        Some(Data::Number(100.0))
    );
    assert_eq!(r("occupancy", "occupied"), Some(Data::Bool(true)));
    assert_eq!(r("battery", "level"), Some(Data::Number(76.0)));
    assert_eq!(r("battery", "low"), Some(Data::Bool(true)));
    assert_eq!(r("battery", "voltage"), Some(Data::Number(2.95)));
    assert_eq!(r("co2_measurement", "co2"), Some(Data::Number(612.0)));
    assert_eq!(r("tvoc_measurement", "tvoc"), Some(Data::Number(0.25)));
    assert_eq!(r("pm25_measurement", "pm25"), Some(Data::Number(12.0)));
    assert_eq!(r("air_quality", "level"), Some(Data::Text("moderate".into())));
    assert_eq!(r("power_measurement", "power"), Some(Data::Number(12.3)));
    assert_eq!(r("power_measurement", "voltage"), Some(Data::Number(229.9)));
    assert_eq!(r("energy_meter", "imported"), Some(Data::Number(1235.0)));
    let power = m.devices[0].device.parts[0]
        .capabilities
        .iter()
        .find(|c| c.capability == "power_measurement");
    assert_eq!(power.map(|c| c.values.clone()), Some(vec!["voltage".to_owned()]));
}

#[test]
fn contact_and_leak_follow_the_device_type() {
    let (node, m) = one(&[0x0015], &[(cl::BOOLEAN_STATE, 0, Value::Bool(true))]);
    assert_eq!(
        reading(&m, &node, "ep1", "contact", "open"),
        Some(Data::Bool(false))
    );
    assert_eq!(m.devices[0].device.kind.as_deref(), Some("contact_sensor"));
    let (node, m) = one(&[0x0043], &[(cl::BOOLEAN_STATE, 0, Value::Bool(true))]);
    assert_eq!(
        reading(&m, &node, "ep1", "water_leak", "leak"),
        Some(Data::Bool(true))
    );
    // A Boolean State of another device type means nothing the catalogue has.
    let (_, m) = one(&[0x0041], &[(cl::BOOLEAN_STATE, 0, Value::Bool(true))]);
    assert_eq!(m.devices[0].device.parts[0].capabilities[0].capability, "signal");
    assert_eq!(m.devices[0].device.kind, None);
}

#[test]
fn colour_lights_report_kelvin_and_colour_with_their_limits() {
    let (node, m) = one(
        &[0x010d],
        &[
            (cl::ON_OFF, 0, Value::Bool(true)),
            (cl::LEVEL, 0, Value::UInt(127)),
            fm(cl::LEVEL, 0x03),
            fm(cl::COLOR, 0x19),
            (cl::COLOR, at::color::X, Value::UInt(20_000)),
            (cl::COLOR, at::color::Y, Value::UInt(21_000)),
            (cl::COLOR, at::color::MIREDS, Value::UInt(370)),
            (cl::COLOR, at::color::MIREDS_MIN, Value::UInt(153)),
            (cl::COLOR, at::color::MIREDS_MAX, Value::UInt(500)),
        ],
    );
    let part = &m.devices[0].device.parts[0];
    let ct = part
        .capabilities
        .iter()
        .find(|c| c.capability == "color_temperature");
    let limits = ct.and_then(|c| c.limits.get("kelvin"));
    assert_eq!(limits.and_then(|l| l.min), Some(2000.0));
    assert_eq!(limits.and_then(|l| l.max), Some(6536.0));
    assert_eq!(
        reading(&m, &node, "ep1", "color_temperature", "kelvin"),
        Some(Data::Number(2703.0))
    );
    match reading(&m, &node, "ep1", "color", "color") {
        Some(Data::Color(c)) => assert_eq!(c.xy, Some([0.3052, 0.3204])),
        other => panic!("{other:?}"),
    }
    // A change of CurrentY changes the colour.
    let b = m.bindings.iter().find(|b| b.capability == "color").unwrap();
    assert!(b.uses((1, cl::COLOR, at::color::Y)));
    assert!(!b.uses((1, cl::COLOR, at::color::MIREDS)));

    let (node, m) = one(
        &[0x010d],
        &[
            (cl::ON_OFF, 0, Value::Bool(true)),
            fm(cl::COLOR, 0x01),
            (cl::COLOR, at::color::HUE, Value::UInt(127)),
            (cl::COLOR, at::color::SATURATION, Value::UInt(254)),
        ],
    );
    match reading(&m, &node, "ep1", "color", "color") {
        Some(Data::Color(c)) => assert_eq!(c.hs, Some([180.0, 100.0])),
        other => panic!("{other:?}"),
    }
}

#[test]
fn climate_devices_report_setpoints_modes_and_actions() {
    let (node, m) = one(
        &[0x0301],
        &[
            fm(cl::THERMOSTAT, 0x03),
            (
                cl::THERMOSTAT,
                at::thermostat::LOCAL_TEMPERATURE,
                Value::Int(2012),
            ),
            (cl::THERMOSTAT, at::thermostat::HEATING_SETPOINT, Value::Int(2050)),
            (cl::THERMOSTAT, at::thermostat::COOLING_SETPOINT, Value::Int(2400)),
            (cl::THERMOSTAT, at::thermostat::MIN_HEAT, Value::Int(700)),
            (cl::THERMOSTAT, at::thermostat::MAX_HEAT, Value::Int(3000)),
            (cl::THERMOSTAT, at::thermostat::SYSTEM_MODE, Value::UInt(4)),
            (cl::THERMOSTAT, at::thermostat::RUNNING_STATE, Value::UInt(0x01)),
        ],
    );
    assert_eq!(
        reading(&m, &node, "ep1", "thermostat", "setpoint"),
        Some(Data::Number(20.5))
    );
    assert_eq!(
        reading(&m, &node, "ep1", "thermostat", "mode"),
        Some(Data::Text("heat".into()))
    );
    assert_eq!(
        reading(&m, &node, "ep1", "thermostat", "action"),
        Some(Data::Text("heating".into()))
    );
    assert_eq!(
        reading(&m, &node, "ep1", "temperature_measurement", "temperature"),
        Some(Data::Number(20.12))
    );
    let t = &m.devices[0].device.parts[0].capabilities[0];
    assert_eq!(
        t.limits.get("setpoint").map(|l| (l.min, l.max)),
        Some((Some(7.0), Some(30.0)))
    );
    assert_eq!(
        t.limits.get("mode").and_then(|l| l.options.clone()),
        Some(vec!["off".to_owned(), "heat".to_owned(), "cool".to_owned()])
    );
    let setpoint = m.bindings.iter().find(|b| b.value == "setpoint").unwrap();
    assert!(setpoint.uses((1, cl::THERMOSTAT, at::thermostat::SYSTEM_MODE)));
    // In cooling mode the cooling setpoint is the one.
    let node2 = N::new(7)
        .ep(
            1,
            &[0x0301],
            &[
                fm(cl::THERMOSTAT, 0x03),
                (cl::THERMOSTAT, at::thermostat::HEATING_SETPOINT, Value::Int(2050)),
                (cl::THERMOSTAT, at::thermostat::COOLING_SETPOINT, Value::Int(2400)),
                (cl::THERMOSTAT, at::thermostat::SYSTEM_MODE, Value::UInt(3)),
            ],
        )
        .node;
    assert_eq!(setpoint.read(&node2), Some(Data::Number(24.0)));

    let (node, m) = one(
        &[0x002b],
        &[
            (cl::FAN, at::fan::MODE, Value::UInt(3)),
            (cl::FAN, at::fan::MODE_SEQUENCE, Value::UInt(2)),
            (cl::FAN, at::fan::PERCENT_CURRENT, Value::UInt(80)),
        ],
    );
    assert_eq!(
        reading(&m, &node, "ep1", "fan", "speed"),
        Some(Data::Number(80.0))
    );
    assert_eq!(
        reading(&m, &node, "ep1", "fan", "mode"),
        Some(Data::Text("high".into()))
    );
    let fan = &m.devices[0].device.parts[0].capabilities[0];
    assert_eq!(
        fan.limits
            .get("mode")
            .and_then(|l| l.options.as_ref())
            .map(Vec::len),
        Some(5)
    );
}

#[test]
fn locks_valves_and_alarms() {
    let (node, m) = one(&[0x000a], &[(cl::DOOR_LOCK, 0, Value::UInt(2))]);
    assert_eq!(
        reading(&m, &node, "ep1", "lock", "state"),
        Some(Data::Text("unlocked".into()))
    );
    assert_eq!(m.devices[0].device.kind.as_deref(), Some("lock"));
    let (node, m) = one(&[0x000a], &[(cl::DOOR_LOCK, 0, Value::Null)]);
    assert_eq!(reading(&m, &node, "ep1", "lock", "state"), Some(Data::Null));
    let (node, m) = one(
        &[0x0042],
        &[
            fm(cl::VALVE, 0x02),
            (cl::VALVE, at::valve::CURRENT_STATE, Value::UInt(2)),
            (cl::VALVE, at::valve::TARGET_STATE, Value::UInt(0)),
            (cl::VALVE, at::valve::CURRENT_LEVEL, Value::UInt(40)),
        ],
    );
    assert_eq!(
        reading(&m, &node, "ep1", "valve", "state"),
        Some(Data::Text("closing".into()))
    );
    assert_eq!(
        reading(&m, &node, "ep1", "valve", "level"),
        Some(Data::Number(40.0))
    );
    let (node, m) = one(
        &[0x0076],
        &[
            fm(cl::SMOKE_CO, 0x03),
            (cl::SMOKE_CO, at::SMOKE_STATE, Value::UInt(0)),
            (cl::SMOKE_CO, at::CO_STATE, Value::UInt(2)),
        ],
    );
    assert_eq!(
        reading(&m, &node, "ep1", "smoke", "detected"),
        Some(Data::Bool(false))
    );
    assert_eq!(
        reading(&m, &node, "ep1", "carbon_monoxide", "detected"),
        Some(Data::Bool(true))
    );
    let (node, m) = one(
        &[0x0202],
        &[
            fm(cl::WINDOW_COVERING, 0x17),
            (
                cl::WINDOW_COVERING,
                at::covering::OPERATIONAL_STATUS,
                Value::UInt(0x05),
            ),
            (cl::WINDOW_COVERING, at::covering::TILT, Value::UInt(10_000)),
        ],
    );
    assert_eq!(
        reading(&m, &node, "ep1", "window_covering", "moving"),
        Some(Data::Text("opening".into()))
    );
    assert_eq!(
        reading(&m, &node, "ep1", "window_covering", "tilt"),
        Some(Data::Number(0.0))
    );
    // No report yet: no reading.
    assert_eq!(reading(&m, &node, "ep1", "window_covering", "position"), None);
}

#[test]
fn a_bridge_has_its_devices_behind_it() {
    let node = N::new(9)
        .basic(at::basic::PRODUCT_NAME, Value::from("Bridge"))
        .ep(1, &[dt::AGGREGATOR], &[])
        .ep(
            2,
            &[0x0100, dt::BRIDGED_NODE],
            &[
                (cl::ON_OFF, 0, Value::Bool(true)),
                (cl::BRIDGED_BASIC, at::basic::NODE_LABEL, Value::from("Kitchen")),
                (cl::BRIDGED_BASIC, at::basic::PRODUCT_NAME, Value::from("Bulb")),
                (cl::BRIDGED_BASIC, at::basic::REACHABLE, Value::Bool(true)),
                (cl::BRIDGED_BASIC, at::basic::UNIQUE_ID, Value::from("u-2")),
            ],
        )
        .ep(
            3,
            &[0x0015, dt::BRIDGED_NODE],
            &[
                (cl::BOOLEAN_STATE, 0, Value::Bool(false)),
                (cl::BRIDGED_BASIC, at::basic::REACHABLE, Value::Bool(false)),
            ],
        )
        .set(1, cl::DESCRIPTOR, 3, uints(&[2, 3]))
        .node;
    let m = describe(&node, node.network, &online(), None);
    assert_eq!(m.devices.len(), 3);
    let bridge = &m.devices[0].device;
    assert_eq!(bridge.parts.len(), 1);
    assert_eq!(bridge.parts[0].capabilities[0].capability, "signal");
    let lamp = &m.devices[1].device;
    assert_eq!(lamp.device, "87E1B004E235A130-0000000000000009-2");
    assert_eq!(lamp.via.as_deref(), Some(bridge.device.as_str()));
    assert_eq!(lamp.kind.as_deref(), Some("light"));
    assert_eq!(lamp.model.as_deref(), Some("Bulb"));
    assert_eq!(lamp.parts[0].label.as_deref(), Some("Kitchen"));
    assert!(
        lamp.identifiers
            .iter()
            .any(|i| i.scheme == "vendor" && i.value == "u-2")
    );
    assert_eq!(lamp.availability, Availability::Online);
    let door = &m.devices[2].device;
    assert_eq!(door.availability, Availability::Offline);
    assert_eq!(door.kind.as_deref(), Some("contact_sensor"));
    assert_eq!(
        reading(&m, &node, "ep3", "contact", "open"),
        Some(Data::Bool(true))
    );
    assert_eq!(
        m.bindings.iter().find(|b| b.part == "ep3").map(|b| b.device),
        Some(2)
    );
    assert_eq!(parse_device(&lamp.device), Some((node.network, 9, Some(2))));
    assert_eq!(parse_device(&bridge.device), Some((node.network, 9, None)));
    assert_eq!(parse_device("x-y"), None);
}

#[test]
fn switch_events_are_button_events() {
    let ev = |event: u32, data: Option<Value>| NodeEvent {
        endpoint: 1,
        cluster: cl::SWITCH,
        event,
        number: 1,
        priority: 1,
        timestamp_ms: 0,
        epoch: false,
        data,
    };
    let multi = Button {
        device: 0,
        part: "ep1".into(),
        endpoint: 1,
        multi: true,
        release: true,
    };
    let count = |n: u64| Some(Value::structure([(0, Value::UInt(0)), (1, Value::UInt(n))]));
    assert_eq!(button_event(&multi, &ev(0x01, None)), None);
    assert_eq!(button_event(&multi, &ev(0x03, None)), None);
    assert_eq!(button_event(&multi, &ev(0x06, count(1))), Some(("pressed", None)));
    assert_eq!(
        button_event(&multi, &ev(0x06, count(2))),
        Some(("multi_pressed", Some(2)))
    );
    assert_eq!(
        button_event(&multi, &ev(0x06, count(14))),
        Some(("multi_pressed", Some(10)))
    );
    assert_eq!(
        button_event(&multi, &ev(0x02, None)),
        Some(("long_pressed", None))
    );
    assert_eq!(button_event(&multi, &ev(0x04, None)), Some(("released", None)));
    let release = Button {
        multi: false,
        ..multi.clone()
    };
    assert_eq!(button_event(&release, &ev(0x03, None)), Some(("pressed", None)));
    assert_eq!(button_event(&release, &ev(0x01, None)), None);
    let plain = Button {
        multi: false,
        release: false,
        ..multi
    };
    assert_eq!(button_event(&plain, &ev(0x01, None)), Some(("pressed", None)));

    let (_, m) = one(
        &[0x000f],
        &[fm(cl::SWITCH, 0x1e), (cl::SWITCH, 0, Value::UInt(2))],
    );
    let part = &m.devices[0].device.parts[0];
    assert_eq!(part.capabilities[0].features, ["multi_press", "long_press"]);
    assert_eq!(m.button(1).map(|b| b.multi), Some(true));
    assert_eq!(m.devices[0].device.kind.as_deref(), Some("remote"));
}

/// An EnergyMeasurementStruct of `mwh` milliwatt-hours.
fn energy(mwh: i64) -> Value {
    Value::structure([(0, Value::Int(mwh))])
}

/// A Battery Storage endpoint (0x0018) with the server clusters its device type has: Identify,
/// Power Source (features Battery and Rechargeable), Electrical Power Measurement, Electrical
/// Energy Measurement, Device Energy Management (0x0098) and Power Topology (0x009C); with
/// `half_percent` as BatPercentRemaining, `charge` as BatChargeState and `mw` as ActivePower.
fn battery_storage(half_percent: u64, charge: u64, mw: i64) -> Vec<(u32, u32, Value)> {
    vec![
        (cl::IDENTIFY, 0, Value::UInt(0)),
        fm(cl::POWER_SOURCE, 0x06),
        (
            cl::POWER_SOURCE,
            at::power_source::BAT_PERCENT,
            Value::UInt(half_percent),
        ),
        (
            cl::POWER_SOURCE,
            at::power_source::BAT_CHARGE_STATE,
            Value::UInt(charge),
        ),
        (cl::POWER_MEASUREMENT, at::power::ACTIVE_POWER, Value::Int(mw)),
        (cl::ENERGY_MEASUREMENT, at::ENERGY_IMPORTED, energy(4_200_000)),
        (cl::ENERGY_MEASUREMENT, at::ENERGY_EXPORTED, energy(3_100_000)),
        fm(0x0098, 0),
        fm(0x009c, 0),
    ]
}

fn without(attrs: Vec<(u32, u32, Value)>, cluster: u32, attr: u32) -> Vec<(u32, u32, Value)> {
    attrs
        .into_iter()
        .filter(|a| !(a.0 == cluster && a.1 == attr))
        .collect()
}

#[test]
fn energy_out_is_exported_beside_imported() {
    // An Electrical Sensor that counts both ways, as a grid meter does.
    let (node, m) = one(
        &[0x0510],
        &[
            (
                cl::POWER_MEASUREMENT,
                at::power::ACTIVE_POWER,
                Value::Int(-1_250_000),
            ),
            (cl::ENERGY_MEASUREMENT, at::ENERGY_IMPORTED, energy(1_500_000)),
            (cl::ENERGY_MEASUREMENT, at::ENERGY_EXPORTED, energy(250_400)),
        ],
    );
    let part = &m.devices[0].device.parts[0];
    let meter = part
        .capabilities
        .iter()
        .find(|c| c.capability == "energy_meter")
        .unwrap();
    assert_eq!(meter.values, ["exported"]);
    assert_eq!(
        reading(&m, &node, "ep1", "energy_meter", "imported"),
        Some(Data::Number(1500.0))
    );
    assert_eq!(
        reading(&m, &node, "ep1", "energy_meter", "exported"),
        Some(Data::Number(250.0))
    );
    // ActivePower passes signed: below zero while the part gives energy out.
    assert_eq!(
        reading(&m, &node, "ep1", "power_measurement", "power"),
        Some(Data::Number(-1250.0))
    );
    // An EVSE (0x050C): what went into the car is imported, what came from it (to the home or
    // the grid) exported, on the charger's part.
    let (node, m) = one(
        &[0x050c],
        &[
            (
                cl::POWER_MEASUREMENT,
                at::power::ACTIVE_POWER,
                Value::Int(-2_000_000),
            ),
            (cl::ENERGY_MEASUREMENT, at::ENERGY_IMPORTED, energy(9_000_000)),
            (cl::ENERGY_MEASUREMENT, at::ENERGY_EXPORTED, energy(1_000_000)),
        ],
    );
    assert_eq!(m.devices[0].device.kind.as_deref(), Some("ev_charger"));
    assert_eq!(
        reading(&m, &node, "ep1", "energy_meter", "exported"),
        Some(Data::Number(1000.0))
    );
    // A plug that only draws has imported alone.
    let (_, m) = one(
        &[0x010a],
        &[
            (cl::ON_OFF, 0, Value::Bool(true)),
            (cl::ENERGY_MEASUREMENT, at::ENERGY_IMPORTED, energy(1_000)),
        ],
    );
    let meter = m.devices[0].device.parts[0]
        .capabilities
        .iter()
        .find(|c| c.capability == "energy_meter")
        .unwrap();
    assert!(meter.values.is_empty());
    assert!(!m.bindings.iter().any(|b| b.value == "exported"));
}

#[test]
fn a_solar_power_device_is_a_solar_inverter() {
    // Solar Power (0x0017): Identify, Power Source (wired), Electrical Power and Energy
    // Measurement, Power Topology. This one counts only what it produced.
    let (node, m) = one(
        &[0x0017],
        &[
            (cl::IDENTIFY, 0, Value::UInt(0)),
            fm(cl::POWER_SOURCE, 0x01),
            (
                cl::POWER_MEASUREMENT,
                at::power::ACTIVE_POWER,
                Value::Int(-3_400_000),
            ),
            (cl::ENERGY_MEASUREMENT, at::ENERGY_EXPORTED, energy(12_345_678)),
            fm(0x009c, 0),
        ],
    );
    let d = &m.devices[0].device;
    assert_eq!(d.kind.as_deref(), Some("solar_inverter"));
    assert_eq!(
        caps(&d.parts[0]),
        ["power_measurement", "energy_meter", "identify"]
    );
    assert_eq!(d.parts[0].capabilities[1].values, ["exported"]);
    assert_eq!(
        reading(&m, &node, "ep1", "energy_meter", "exported"),
        Some(Data::Number(12_346.0))
    );
    // What it never counted is not reported, not made a 0.
    assert_eq!(reading(&m, &node, "ep1", "energy_meter", "imported"), None);
    assert_eq!(
        reading(&m, &node, "ep1", "power_measurement", "power"),
        Some(Data::Number(-3400.0))
    );
}

#[test]
fn a_battery_storage_device_is_a_home_battery_with_its_store() {
    let (node, m) = one(&[0x0018], &battery_storage(150, 1, 3_000_000));
    let d = &m.devices[0].device;
    assert_eq!(d.kind.as_deref(), Some("home_battery"));
    assert_eq!(
        caps(&d.parts[0]),
        ["power_measurement", "energy_meter", "energy_storage", "identify"]
    );
    let r = |cap: &str, value: &str| reading(&m, &node, "ep1", cap, value);
    assert_eq!(r("energy_storage", "level"), Some(Data::Number(75.0)));
    assert_eq!(r("energy_storage", "state"), Some(Data::Text("charging".into())));
    // What charged it is imported, what it discharged exported; its power is positive while it
    // charges.
    assert_eq!(r("energy_meter", "imported"), Some(Data::Number(4200.0)));
    assert_eq!(r("energy_meter", "exported"), Some(Data::Number(3100.0)));
    assert_eq!(r("power_measurement", "power"), Some(Data::Number(3000.0)));
    // BatChargeState, and while it is not charging the power past ±10 W: discharging below
    // −10 W, idle from −10 W to +10 W, and above +10 W nothing is sent.
    let text = |s: &str| Some(Data::Text(s.into()));
    for (charge, mw, state) in [
        (1, -1_200_000, text("charging")),
        (2, 0, text("full")),
        (3, -1_200_000, text("discharging")),
        (3, -10_001, text("discharging")),
        (3, -10_000, text("idle")),
        (3, -400, text("idle")),
        (3, 0, text("idle")),
        (3, 9_999, text("idle")),
        (3, 10_000, text("idle")),
        (3, 10_001, None),
        (3, 1_200_000, None),
        (0, -1_200_000, Some(Data::Null)),
    ] {
        let node = N::new(7).ep(1, &[0x0018], &battery_storage(150, charge, mw)).node;
        assert_eq!(
            reading(&m, &node, "ep1", "energy_storage", "state"),
            state,
            "{charge} at {mw} mW"
        );
    }
    // Not charging with no power known: nothing is sent.
    let node = N::new(7)
        .ep(1, &[0x0018], &battery_storage(150, 3, 0))
        .set(1, cl::POWER_MEASUREMENT, at::power::ACTIVE_POWER, Value::Null)
        .node;
    assert_eq!(reading(&m, &node, "ep1", "energy_storage", "state"), None);
    // A change of the power reads the state again.
    let state = m
        .bindings
        .iter()
        .find(|b| b.capability == "energy_storage" && b.value == "state")
        .unwrap();
    assert!(state.uses((1, cl::POWER_SOURCE, at::power_source::BAT_CHARGE_STATE)));
    assert!(state.uses((1, cl::POWER_MEASUREMENT, at::power::ACTIVE_POWER)));
    assert!(!state.uses((1, cl::POWER_MEASUREMENT, at::power::VOLTAGE)));
    assert!(!state.uses((2, cl::POWER_MEASUREMENT, at::power::ACTIVE_POWER)));
}

#[test]
fn a_home_battery_is_never_a_devices_battery() {
    // Without BatPercentRemaining there is no store, and no battery either.
    let attrs = without(
        battery_storage(150, 1, 0),
        cl::POWER_SOURCE,
        at::power_source::BAT_PERCENT,
    );
    let (node, m) = one(&[0x0018], &attrs);
    let d = &m.devices[0].device;
    let c = caps(&d.parts[0]);
    assert!(!c.contains(&"energy_storage") && !c.contains(&"battery"), "{c:?}");
    // Its charge and discharge are then readings of their own, never an energy_meter, since
    // energy into a part without a store is counted as the home's use.
    assert!(!c.contains(&"energy_meter"), "{c:?}");
    assert!(!m.bindings.iter().any(|b| b.capability == "energy_meter"));
    let parts: Vec<&str> = d.parts.iter().map(|p| p.part.as_str()).collect();
    assert_eq!(parts, ["ep1", "ep1_charged", "ep1_discharged"]);
    for (part, label, wh) in [
        ("ep1_charged", "Battery charged", 4200.0),
        ("ep1_discharged", "Battery discharged", 3100.0),
    ] {
        let p = d.parts.iter().find(|p| p.part == part).unwrap();
        assert_eq!(p.label.as_deref(), Some(label));
        assert_eq!(caps(p), ["reading"]);
        assert_eq!(p.capabilities[0].values, ["energy_total"]);
        assert_eq!(
            reading(&m, &node, part, "reading", "energy_total"),
            Some(Data::Number(wh))
        );
    }
    // Its power stays its power, and the readings' parts are of its endpoint.
    assert!(c.contains(&"power_measurement"));
    assert_eq!(part_endpoint("ep1_charged"), Some(1));
    assert_eq!(part_endpoint("ep12"), Some(12));
    assert_eq!(part_endpoint("ep_charged"), None);
    // Without BatChargeState its state is not reported.
    let attrs = without(
        battery_storage(150, 1, 0),
        cl::POWER_SOURCE,
        at::power_source::BAT_CHARGE_STATE,
    );
    let (_, m) = one(&[0x0018], &attrs);
    assert!(caps(&m.devices[0].device.parts[0]).contains(&"energy_storage"));
    assert!(!m.bindings.iter().any(|b| b.value == "state"));
    // A battery on the root endpoint's Power Source stays off the home battery's part.
    let node = N::new(7)
        .ep(1, &[0x0018], &battery_storage(150, 1, 0))
        .set(0, cl::DESCRIPTOR, 1, uints(&[0x1d, 0x28, 0x2f, 0x3c, 0x3e]))
        .set(0, cl::POWER_SOURCE, at::FEATURE_MAP, Value::UInt(0x02))
        .set(
            0,
            cl::POWER_SOURCE,
            at::power_source::BAT_PERCENT,
            Value::UInt(200),
        )
        .node;
    let m = describe(&node, node.network, &online(), None);
    assert!(!caps(&m.devices[0].device.parts[0]).contains(&"battery"));
}

#[test]
fn a_devices_kind_wins_over_a_utility_types() {
    let energy_attrs = [
        (cl::POWER_MEASUREMENT, at::power::ACTIVE_POWER, Value::Int(0)),
        (cl::ENERGY_MEASUREMENT, at::ENERGY_IMPORTED, energy(0)),
    ];
    // An Electrical Sensor (0x0510, a Utility device type) listed first beside the device type
    // of what the endpoint is.
    for (types, kind) in [
        (&[0x0510, 0x0018][..], "home_battery"),
        (&[0x0510, 0x0017][..], "solar_inverter"),
        (&[0x0510, 0x050c][..], "ev_charger"),
        (&[0x0018, 0x0510][..], "home_battery"),
        (&[0x0510][..], "power_meter"),
    ] {
        let (_, m) = one(types, &energy_attrs);
        let d = &m.devices[0].device;
        assert_eq!(d.kind.as_deref(), Some(kind), "{types:x?}");
        assert_eq!(d.parts[0].kind, None, "{types:x?}");
    }
    // Across endpoints too: an Electrical Sensor on an endpoint of its own before the battery
    // keeps its kind on its part.
    let node = N::new(7)
        .ep(1, &[0x0510], &energy_attrs)
        .ep(2, &[0x0018], &battery_storage(150, 1, 0))
        .node;
    let m = describe(&node, node.network, &online(), None);
    let d = &m.devices[0].device;
    assert_eq!(d.kind.as_deref(), Some("home_battery"));
    assert_eq!(d.parts[0].kind.as_deref(), Some("power_meter"));
    assert_eq!(d.parts[1].kind, None);
}

#[test]
fn a_heat_pump_is_a_heat_pump() {
    // Heat Pump (0x0309): Identify, Power Source, Electrical Power and Energy Measurement,
    // Device Energy Management, Power Topology; its energy is the electricity it draws.
    let (node, m) = one(
        &[0x0309],
        &[
            (cl::IDENTIFY, 0, Value::UInt(0)),
            fm(cl::POWER_SOURCE, 0x01),
            (
                cl::POWER_MEASUREMENT,
                at::power::ACTIVE_POWER,
                Value::Int(1_800_000),
            ),
            (cl::ENERGY_MEASUREMENT, at::ENERGY_IMPORTED, energy(987_654_321)),
            fm(0x0098, 0),
            fm(0x009c, 0),
        ],
    );
    let d = &m.devices[0].device;
    assert_eq!(d.kind.as_deref(), Some("heat_pump"));
    assert_eq!(
        caps(&d.parts[0]),
        ["power_measurement", "energy_meter", "identify"]
    );
    assert_eq!(
        reading(&m, &node, "ep1", "energy_meter", "imported"),
        Some(Data::Number(987_654.0))
    );
}

#[test]
fn kinds_are_the_catalogues() {
    let cat = Catalogue::load().unwrap();
    let table = kinds_table();
    assert!(
        table.windows(2).all(|w| w[0].0 < w[1].0),
        "the table is sorted for lookups"
    );
    for k in &cat.kinds {
        for t in &k.matter_device_types {
            assert_eq!(
                kind_of(u64::from(*t)),
                Some(k.id.as_str()),
                "device type {t:#06x}"
            );
        }
    }
    for (t, k) in table {
        let kind = cat.kind(k).unwrap_or_else(|| panic!("no kind {k}"));
        assert!(
            kind.matter_device_types.contains(&(*t as u32)),
            "{k} does not list {t:#06x}"
        );
    }
}

/// A node with one endpoint for each mapped cluster, so that every capability is built.
pub(crate) fn everything() -> Node {
    N::new(11)
        .ep(
            1,
            &[0x010d],
            &[
                (cl::IDENTIFY, 0, Value::UInt(0)),
                (cl::ON_OFF, 0, Value::Bool(true)),
                (cl::LEVEL, 0, Value::UInt(100)),
                fm(cl::LEVEL, 0x03),
                fm(cl::COLOR, 0x1b),
                (cl::COLOR, at::color::MIREDS_MIN, Value::UInt(153)),
                (cl::COLOR, at::color::MIREDS_MAX, Value::UInt(500)),
            ],
        )
        .ep(
            2,
            &[0x0202],
            &[
                fm(cl::WINDOW_COVERING, 0x17),
                (
                    cl::WINDOW_COVERING,
                    at::covering::OPERATIONAL_STATUS,
                    Value::UInt(0),
                ),
            ],
        )
        .ep(3, &[0x000a], &[(cl::DOOR_LOCK, 0, Value::UInt(1))])
        .ep(
            4,
            &[0x0301],
            &[
                fm(cl::THERMOSTAT, 0x23),
                (cl::THERMOSTAT, at::thermostat::RUNNING_STATE, Value::UInt(0)),
                (cl::THERMOSTAT, at::thermostat::SYSTEM_MODE, Value::UInt(4)),
            ],
        )
        .ep(
            5,
            &[0x002b],
            &[
                (cl::FAN, at::fan::MODE, Value::UInt(0)),
                (cl::FAN, at::fan::MODE_SEQUENCE, Value::UInt(2)),
            ],
        )
        .ep(
            6,
            &[0x0302, 0x0307, 0x0305, 0x0106, 0x0107],
            &[
                (cl::TEMPERATURE, 0, Value::Int(0)),
                (cl::HUMIDITY, 0, Value::UInt(0)),
                (cl::PRESSURE, 0, Value::Int(0)),
                (cl::ILLUMINANCE, 0, Value::UInt(0)),
                (cl::OCCUPANCY, 0, Value::UInt(0)),
                fm(cl::POWER_SOURCE, 0x02),
                (cl::POWER_SOURCE, at::power_source::BAT_PERCENT, Value::UInt(0)),
                (
                    cl::POWER_SOURCE,
                    at::power_source::BAT_CHARGE_LEVEL,
                    Value::UInt(0),
                ),
                (cl::POWER_SOURCE, at::power_source::BAT_VOLTAGE, Value::UInt(0)),
            ],
        )
        .ep(7, &[0x0015], &[(cl::BOOLEAN_STATE, 0, Value::Bool(true))])
        .ep(8, &[0x0043], &[(cl::BOOLEAN_STATE, 0, Value::Bool(true))])
        .ep(
            9,
            &[0x002c],
            &[
                (cl::AIR_QUALITY, 0, Value::UInt(1)),
                fm(cl::CO2, 1),
                (cl::CO2, 0, Value::F32(0.0)),
                fm(cl::PM25, 1),
                (cl::PM25, 0, Value::F32(0.0)),
                fm(cl::PM10, 1),
                (cl::PM10, 0, Value::F32(0.0)),
                fm(cl::TVOC, 1),
                (cl::TVOC, 0, Value::F32(0.0)),
            ],
        )
        .ep(
            10,
            &[0x0510],
            &[
                (cl::POWER_MEASUREMENT, at::power::ACTIVE_POWER, Value::Int(0)),
                (cl::POWER_MEASUREMENT, at::power::VOLTAGE, Value::Int(0)),
                (cl::POWER_MEASUREMENT, at::power::ACTIVE_CURRENT, Value::Int(0)),
                (
                    cl::ENERGY_MEASUREMENT,
                    at::ENERGY_IMPORTED,
                    Value::structure([(0, Value::Int(0))]),
                ),
                (
                    cl::ENERGY_MEASUREMENT,
                    at::ENERGY_EXPORTED,
                    Value::structure([(0, Value::Int(0))]),
                ),
            ],
        )
        .ep(11, &[0x0076], &[fm(cl::SMOKE_CO, 3)])
        .ep(
            12,
            &[0x0042],
            &[
                fm(cl::VALVE, 2),
                (cl::VALVE, at::valve::CURRENT_STATE, Value::UInt(0)),
            ],
        )
        .ep(13, &[0x000f], &[fm(cl::SWITCH, 0x1e)])
        .ep(14, &[0x0018], &battery_storage(150, 1, 0))
        .ep(
            15,
            &[0x0018],
            &without(
                battery_storage(150, 1, 0),
                cl::POWER_SOURCE,
                at::power_source::BAT_PERCENT,
            ),
        )
        .node
}

#[test]
fn every_capability_value_feature_and_limit_is_in_the_catalogue() {
    let cat = Catalogue::load().unwrap();
    let node = everything();
    let m = describe(&node, node.network, &online(), None);
    let mut seen = BTreeSet::new();
    for d in &m.devices {
        for p in &d.device.parts {
            assert!(
                p.part.len() <= 32
                    && p.part
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            );
            if let Some(k) = &p.kind {
                assert!(cat.kind(k).is_some(), "kind {k}");
            }
            for c in &p.capabilities {
                seen.insert(c.capability.clone());
                let def = cat
                    .capability(&c.capability)
                    .unwrap_or_else(|| panic!("no capability {}", c.capability));
                for v in &c.values {
                    let vd = def
                        .value(v)
                        .unwrap_or_else(|| panic!("{} has no value {v}", c.capability));
                    assert!(
                        vd.optional,
                        "{}.{v} is required: it needs no listing",
                        c.capability
                    );
                }
                for f in &c.features {
                    assert!(
                        def.features.iter().any(|x| &x.id == f),
                        "{} has no feature {f}",
                        c.capability
                    );
                }
                for l in c.limits.keys() {
                    assert!(
                        def.value(l).is_some(),
                        "{} has no value {l} to limit",
                        c.capability
                    );
                }
                for v in def.values.iter().filter(|v| !v.optional) {
                    assert!(
                        m.bindings
                            .iter()
                            .any(|b| b.part == p.part && b.capability == c.capability && b.value == v.id),
                        "{} on {} does not report {}",
                        c.capability,
                        p.part,
                        v.id
                    );
                }
            }
        }
    }
    for b in &m.bindings {
        let def = cat.capability(b.capability).unwrap();
        assert!(
            def.value(b.value).is_some(),
            "{} has no value {}",
            b.capability,
            b.value
        );
    }
    let expected = [
        "onoff",
        "level",
        "color_temperature",
        "color",
        "identify",
        "window_covering",
        "lock",
        "thermostat",
        "fan",
        "temperature_measurement",
        "humidity_measurement",
        "pressure_measurement",
        "illuminance_measurement",
        "occupancy",
        "battery",
        "contact",
        "water_leak",
        "air_quality",
        "co2_measurement",
        "pm25_measurement",
        "pm10_measurement",
        "tvoc_measurement",
        "power_measurement",
        "energy_meter",
        "energy_storage",
        "reading",
        "smoke",
        "carbon_monoxide",
        "valve",
        "button",
    ];
    for e in expected {
        assert!(seen.contains(e), "{e} is not built");
    }
    // Every value with a closed set of options names only options of the catalogue.
    for (cap, value, options) in [
        (
            "thermostat",
            "mode",
            SYSTEM_MODES.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        ),
        ("window_covering", "moving", vec!["opening", "closing", "stopped"]),
        ("lock", "state", vec!["locked", "unlocked", "jammed"]),
        ("air_quality", "level", AIR_QUALITY.to_vec()),
        ("valve", "state", vec!["open", "closed", "opening", "closing"]),
        ("thermostat", "action", vec!["idle", "heating", "cooling", "fan"]),
        (
            "energy_storage",
            "state",
            vec!["charging", "full", "discharging", "idle"],
        ),
    ] {
        let def = cat.capability(cap).and_then(|c| c.value(value)).unwrap();
        for o in options {
            assert!(
                def.options.iter().any(|x| x == o),
                "{cap}.{value} has no option {o}"
            );
        }
    }
}
