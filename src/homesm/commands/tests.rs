use super::*;
use crate::homesm::translate::tests::{N, everything, fm, online, test_device};
use crate::homesm::translate::{Mapped, describe};
use homesm_base::Color;
use homesm_base::catalogue::Catalogue;

fn mapped(node: &Node) -> Mapped {
    describe(node, node.network, &online(), None)
}

fn cmd(part: &str, cap: &str, command: &str, args: &[(&str, Data)]) -> CommandParams {
    let mut p = CommandParams::new("op_1", "d", part, cap, command);
    for (k, v) in args {
        p = p.arg(*k, v.clone());
    }
    p
}

fn planned(node: &Node, part: &str, p: &CommandParams) -> Result<Plan, RpcError> {
    let m = mapped(node);
    let ep = tr::part_endpoint(part).unwrap();
    let part = m.devices[0].device.parts.iter().find(|x| x.part == part).unwrap();
    plan(node, ep, part, p)
}

fn fields(p: &Plan) -> (u32, u32, Vec<(u8, u64)>) {
    match &p.send {
        Send::Invoke {
            cluster,
            command,
            fields,
        } => (
            *cluster,
            *command,
            fields
                .members()
                .iter()
                .filter_map(|e| Some((e.tag.context()?, e.value.as_u64()?)))
                .collect(),
        ),
        other => panic!("not an invoke: {other:?}"),
    }
}

#[test]
fn switching_and_dimming() {
    let node = test_device();
    let on = planned(&node, "ep1", &cmd("ep1", "onoff", "turn_on", &[])).unwrap();
    assert_eq!(fields(&on), (cl::ON_OFF, 1, vec![]));
    assert_eq!(on.endpoint, 1);
    assert_eq!(on.wants, "on");
    // The light is off: toggling expects it on.
    let toggle = planned(&node, "ep1", &cmd("ep1", "onoff", "toggle", &[])).unwrap();
    assert_eq!(
        toggle.expect.as_ref().map(|e| e.any[0].1.clone()),
        Some(Test::Bool(true))
    );

    let level = planned(
        &node,
        "ep1",
        &cmd("ep1", "level", "set_level", &[("level", Data::Number(50.0))]),
    )
    .unwrap();
    assert_eq!(
        fields(&level),
        (cl::LEVEL, 0x04, vec![(0, 128), (1, 0), (2, 0), (3, 0)])
    );
    let fade = cmd(
        "ep1",
        "level",
        "set_level",
        &[
            ("level", Data::Number(100.0)),
            ("transition", Data::Text("PT2.5S".into())),
        ],
    );
    assert_eq!(
        fields(&planned(&node, "ep1", &fade).unwrap()).2[..2],
        [(0, 254), (1, 25)]
    );

    let refused = |p: CommandParams| planned(&node, "ep1", &p).map(|_| ()).unwrap_err().code;
    assert_eq!(
        refused(cmd(
            "ep1",
            "level",
            "set_level",
            &[("level", Data::Number(101.0))]
        )),
        code::INVALID_ARGUMENTS
    );
    assert_eq!(
        refused(cmd("ep1", "level", "set_level", &[])),
        code::INVALID_ARGUMENTS
    );
    assert_eq!(
        refused(cmd(
            "ep1",
            "level",
            "set_level",
            &[("level", Data::Text("x".into()))]
        )),
        code::INVALID_ARGUMENTS
    );
    assert_eq!(
        refused(cmd("ep1", "onoff", "turn_on", &[("speed", Data::Number(1.0))])),
        code::INVALID_ARGUMENTS
    );
    let long = cmd(
        "ep1",
        "level",
        "set_level",
        &[
            ("level", Data::Number(1.0)),
            ("transition", Data::Text("PT11M".into())),
        ],
    );
    assert_eq!(refused(long), code::INVALID_ARGUMENTS);
    assert_eq!(
        refused(cmd("ep1", "onoff", "blink", &[])),
        code::UNSUPPORTED_COMMAND
    );
    assert_eq!(
        refused(cmd("ep1", "lock", "lock", &[])),
        code::UNSUPPORTED_COMMAND
    );
}

#[test]
fn a_covering_moves_to_a_position_open() {
    let node = test_device();
    let p = planned(
        &node,
        "ep3",
        &cmd(
            "ep3",
            "window_covering",
            "set_position",
            &[("position", Data::Number(40.0))],
        ),
    )
    .unwrap();
    assert_eq!(fields(&p), (cl::WINDOW_COVERING, 0x05, vec![(0, 6000)]));
    let open = planned(&node, "ep3", &cmd("ep3", "window_covering", "open", &[])).unwrap();
    assert_eq!(fields(&open).1, 0x00);
    assert!(open.expect.is_some());
    let stop = planned(&node, "ep3", &cmd("ep3", "window_covering", "stop", &[])).unwrap();
    assert_eq!(fields(&stop).1, 0x02);
    assert!(stop.expect.is_none());
    let tilt = planned(
        &node,
        "ep3",
        &cmd(
            "ep3",
            "window_covering",
            "set_tilt",
            &[("tilt", Data::Number(10.0))],
        ),
    );
    assert_eq!(tilt.unwrap_err().code, code::UNSUPPORTED_COMMAND);
}

#[test]
fn colours_go_the_way_the_light_takes_them() {
    let xy_light = N::new(3)
        .ep(
            1,
            &[0x010d],
            &[
                (cl::ON_OFF, 0, Value::Bool(true)),
                fm(cl::COLOR, 0x18),
                (cl::COLOR, at::color::MIREDS_MIN, Value::UInt(153)),
                (cl::COLOR, at::color::MIREDS_MAX, Value::UInt(370)),
            ],
        )
        .node;
    let xy = Color {
        xy: Some([0.3, 0.4]),
        hs: None,
        rgb: None,
    };
    let p = planned(
        &xy_light,
        "ep1",
        &cmd("ep1", "color", "set_color", &[("color", Data::Color(xy))]),
    )
    .unwrap();
    assert_eq!(
        fields(&p),
        (
            cl::COLOR,
            0x07,
            vec![(0, 19661), (1, 26214), (2, 0), (3, 0), (4, 0)]
        )
    );
    let red = Color::rgb(255, 0, 0);
    let p = planned(
        &xy_light,
        "ep1",
        &cmd(
            "ep1",
            "color",
            "set_color",
            &[("color", Data::Color(red.clone()))],
        ),
    )
    .unwrap();
    assert_eq!(fields(&p).1, 0x07);
    // Kelvin outside the lamp's range goes to its nearest end.
    let warm = planned(
        &xy_light,
        "ep1",
        &cmd(
            "ep1",
            "color_temperature",
            "set_color_temperature",
            &[("kelvin", Data::Number(2000.0))],
        ),
    )
    .unwrap();
    assert_eq!(
        fields(&warm),
        (cl::COLOR, 0x0a, vec![(0, 370), (1, 0), (2, 0), (3, 0)])
    );
    let bad = Color {
        xy: Some([0.3, 0.4]),
        hs: Some([1.0, 1.0]),
        rgb: None,
    };
    assert_eq!(
        planned(
            &xy_light,
            "ep1",
            &cmd("ep1", "color", "set_color", &[("color", Data::Color(bad))])
        )
        .unwrap_err()
        .code,
        code::INVALID_ARGUMENTS
    );

    let hs_light = N::new(3)
        .ep(
            1,
            &[0x010d],
            &[(cl::ON_OFF, 0, Value::Bool(true)), fm(cl::COLOR, 0x01)],
        )
        .node;
    let p = planned(
        &hs_light,
        "ep1",
        &cmd("ep1", "color", "set_color", &[("color", Data::Color(red))]),
    )
    .unwrap();
    assert_eq!(
        fields(&p),
        (cl::COLOR, 0x06, vec![(0, 0), (1, 254), (2, 0), (3, 0), (4, 0)])
    );
}

#[test]
fn climate_and_locks() {
    let node = everything();
    let lock = planned(&node, "ep3", &cmd("ep3", "lock", "unlock", &[])).unwrap();
    assert_eq!(fields(&lock).1, 0x01);
    assert!(
        mtsm_model::cluster(cl::DOOR_LOCK)
            .and_then(|c| c.command(0x01))
            .is_some_and(|c| c.timed)
    );

    let sp = planned(
        &node,
        "ep4",
        &cmd(
            "ep4",
            "thermostat",
            "set_setpoint",
            &[("setpoint", Data::Number(21.5))],
        ),
    )
    .unwrap();
    assert_eq!(
        sp.send,
        Send::Write {
            cluster: cl::THERMOSTAT,
            attribute: at::thermostat::HEATING_SETPOINT,
            value: Value::Int(2150)
        }
    );
    let cold = planned(
        &node,
        "ep4",
        &cmd(
            "ep4",
            "thermostat",
            "set_setpoint",
            &[("setpoint", Data::Number(2.0))],
        ),
    );
    assert_eq!(cold.unwrap_err().code, code::INVALID_ARGUMENTS);
    let auto = planned(
        &node,
        "ep4",
        &cmd(
            "ep4",
            "thermostat",
            "set_mode",
            &[("mode", Data::Text("auto".into()))],
        ),
    )
    .unwrap();
    assert_eq!(
        auto.send,
        Send::Write {
            cluster: cl::THERMOSTAT,
            attribute: at::thermostat::SYSTEM_MODE,
            value: Value::UInt(1)
        }
    );
    let dry = planned(
        &node,
        "ep4",
        &cmd(
            "ep4",
            "thermostat",
            "set_mode",
            &[("mode", Data::Text("dry".into()))],
        ),
    );
    assert_eq!(dry.unwrap_err().code, code::INVALID_ARGUMENTS);

    let speed = planned(
        &node,
        "ep5",
        &cmd("ep5", "fan", "set_speed", &[("speed", Data::Number(30.0))]),
    )
    .unwrap();
    assert_eq!(
        speed.send,
        Send::Write {
            cluster: cl::FAN,
            attribute: at::fan::PERCENT_SETTING,
            value: Value::UInt(30)
        }
    );
    let mode = planned(
        &node,
        "ep5",
        &cmd("ep5", "fan", "set_mode", &[("mode", Data::Text("auto".into()))]),
    )
    .unwrap();
    assert_eq!(
        mode.send,
        Send::Write {
            cluster: cl::FAN,
            attribute: at::fan::MODE,
            value: Value::UInt(5)
        }
    );
    let smart = planned(
        &node,
        "ep5",
        &cmd("ep5", "fan", "set_mode", &[("mode", Data::Text("smart".into()))]),
    );
    assert_eq!(smart.unwrap_err().code, code::INVALID_ARGUMENTS);

    let valve = planned(
        &node,
        "ep12",
        &cmd("ep12", "valve", "set_level", &[("level", Data::Number(25.0))]),
    )
    .unwrap();
    assert_eq!(fields(&valve), (cl::VALVE, 0x00, vec![(1, 25)]));
    let id = planned(
        &node,
        "ep1",
        &cmd(
            "ep1",
            "identify",
            "identify",
            &[("duration", Data::Text("PT30S".into()))],
        ),
    )
    .unwrap();
    assert_eq!(fields(&id), (cl::IDENTIFY, 0x00, vec![(0, 30)]));
}

#[test]
fn every_command_of_a_mapped_capability_is_planned_and_matches_the_model() {
    let cat = Catalogue::load().unwrap();
    let node = everything();
    let m = mapped(&node);
    let mut planned_any = 0;
    for p in &m.devices[0].device.parts {
        let ep = tr::part_endpoint(&p.part).unwrap();
        for c in &p.capabilities {
            let def = cat.capability(&c.capability).unwrap();
            for command in &def.commands {
                // Arguments in range for every command of the catalogue.
                let mut params = CommandParams::new(
                    "op",
                    "d",
                    p.part.clone(),
                    c.capability.clone(),
                    command.id.clone(),
                );
                for a in command.args.iter().filter(|a| a.required) {
                    let v = match (a.kind, a.id.as_str()) {
                        (_, "color") => Data::Color(Color::rgb(0, 0, 255)),
                        (_, "mode") => Data::Text(if c.capability == "fan" { "high" } else { "heat" }.into()),
                        (_, "kelvin") => Data::Number(3000.0),
                        (_, "setpoint") => Data::Number(20.0),
                        _ => Data::Number(50.0),
                    };
                    params = params.arg(a.id.clone(), v);
                }
                let plan = plan(&node, ep, p, &params)
                    .unwrap_or_else(|e| panic!("{}.{} on {}: {e}", c.capability, command.id, p.part));
                planned_any += 1;
                match &plan.send {
                    Send::Invoke {
                        cluster,
                        command: id,
                        fields,
                    } => {
                        let mc = mtsm_model::cluster(*cluster).unwrap();
                        let mcmd = mc
                            .command(*id)
                            .unwrap_or_else(|| panic!("{} has no command {id:#x}", mc.name));
                        for f in fields.members() {
                            let tag = f.tag.context().unwrap();
                            assert!(
                                mcmd.fields.iter().any(|x| x.tag == tag),
                                "{} has no field {tag}",
                                mcmd.name
                            );
                        }
                        for f in mcmd.fields.iter().filter(|f| !f.optional) {
                            assert!(fields.field(f.tag).is_some(), "{} needs {}", mcmd.name, f.name);
                        }
                    }
                    Send::Write {
                        cluster, attribute, ..
                    } => {
                        let a = mtsm_model::cluster(*cluster)
                            .and_then(|c| c.attribute(*attribute))
                            .unwrap();
                        assert!(a.writable, "{} is not writable", a.name);
                    }
                }
                if let Some(e) = &plan.expect {
                    for (a, _) in &e.any {
                        assert!(
                            mtsm_model::cluster(e.cluster)
                                .and_then(|c| c.attribute(*a))
                                .is_some()
                        );
                    }
                }
            }
        }
    }
    assert!(planned_any >= 21, "{planned_any} commands planned");
}

#[test]
fn the_names_of_the_commands_sent() {
    for (cluster, command, name, field_names) in [
        (
            cl::LEVEL,
            0x04,
            "MoveToLevelWithOnOff",
            &["Level", "TransitionTime", "OptionsMask", "OptionsOverride"][..],
        ),
        (
            cl::COLOR,
            0x0a,
            "MoveToColorTemperature",
            &[
                "ColorTemperatureMireds",
                "TransitionTime",
                "OptionsMask",
                "OptionsOverride",
            ],
        ),
        (
            cl::COLOR,
            0x07,
            "MoveToColor",
            &[
                "ColorX",
                "ColorY",
                "TransitionTime",
                "OptionsMask",
                "OptionsOverride",
            ],
        ),
        (
            cl::COLOR,
            0x06,
            "MoveToHueAndSaturation",
            &[
                "Hue",
                "Saturation",
                "TransitionTime",
                "OptionsMask",
                "OptionsOverride",
            ],
        ),
        (
            cl::COLOR,
            0x43,
            "EnhancedMoveToHueAndSaturation",
            &[
                "EnhancedHue",
                "Saturation",
                "TransitionTime",
                "OptionsMask",
                "OptionsOverride",
            ],
        ),
        (
            cl::WINDOW_COVERING,
            0x05,
            "GoToLiftPercentage",
            &["LiftPercent100thsValue"],
        ),
        (
            cl::WINDOW_COVERING,
            0x08,
            "GoToTiltPercentage",
            &["TiltPercent100thsValue"],
        ),
        (cl::IDENTIFY, 0x00, "Identify", &["IdentifyTime"]),
        (cl::VALVE, 0x00, "Open", &["OpenDuration", "TargetLevel"]),
        (cl::ADMIN_COMMISSIONING, 0x02, "RevokeCommissioning", &[]),
    ] {
        let c = mtsm_model::cluster(cluster)
            .and_then(|c| c.command(command))
            .unwrap();
        assert_eq!(c.name, name);
        let names: Vec<&str> = c.fields.iter().map(|f| f.name).collect();
        assert_eq!(names, field_names, "{name}");
    }
    for (cluster, attribute, name) in [
        (cl::COLOR, at::color::MIREDS_MIN, "ColorTempPhysicalMinMireds"),
        (cl::COLOR, at::color::MIREDS_MAX, "ColorTempPhysicalMaxMireds"),
        (cl::COLOR, at::color::ENHANCED_HUE, "EnhancedCurrentHue"),
        (
            cl::WINDOW_COVERING,
            at::covering::LIFT,
            "CurrentPositionLiftPercent100ths",
        ),
        (
            cl::WINDOW_COVERING,
            at::covering::TARGET_LIFT,
            "TargetPositionLiftPercent100ths",
        ),
        (cl::BRIDGED_BASIC, at::basic::REACHABLE, "Reachable"),
        (cl::BRIDGED_BASIC, at::basic::UNIQUE_ID, "UniqueID"),
        (cl::BASIC, at::basic::PRODUCT_LABEL, "ProductLabel"),
        (
            cl::POWER_SOURCE,
            at::power_source::BAT_PERCENT,
            "BatPercentRemaining",
        ),
        (cl::WIFI_DIAGNOSTICS, at::WIFI_RSSI, "RSSI"),
        (
            cl::ADMIN_COMMISSIONING,
            at::COMMISSIONING_WINDOW_STATUS,
            "WindowStatus",
        ),
        (
            cl::OPERATIONAL_CREDENTIALS,
            at::COMMISSIONED_FABRICS,
            "CommissionedFabrics",
        ),
        (cl::USER_LABEL, at::LABEL_LIST, "LabelList"),
        (
            cl::THERMOSTAT,
            at::thermostat::RUNNING_STATE,
            "ThermostatRunningState",
        ),
    ] {
        let a = mtsm_model::cluster(cluster)
            .and_then(|c| c.attribute(attribute))
            .unwrap();
        assert_eq!(a.name, name);
    }
}
