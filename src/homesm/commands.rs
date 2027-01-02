//! HomeSM's commands as Matter invokes and writes, checked before anything is sent, and their
//! outcome: `confirmed` when the device reports the state asked for (or acknowledges a command
//! that has no state), `sent` when it only acknowledged before the deadline, `failed` with its
//! refusal, `unknown` when nothing answered before the deadline.

use std::collections::BTreeMap;

use homesm_base::Data;
use homesm_modkit::Notifier;
use homesm_protocol::{CommandParams, OpState, Operation, Part, PartCapability, RpcError, code};
use mtsm_proto::im::{AttributePath, WriteItem};
use mtsm_stack::im::{DEFAULT_TIMED_MS, InvokeOutcome};
use mtsm_stack::node::Node;
use mtsm_stack::{Controller, ControllerEvent, Error as StackError};
use mtsm_tlv::Value;
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;

use super::translate::{self as tr, at, cl, ft};

/// The longest an identify lasts (the catalogue's PT5M), and how long it lasts when not given.
pub const IDENTIFY_MAX_S: u64 = 300;
pub const IDENTIFY_DEFAULT_S: u64 = 10;
/// The longest transition (the catalogue's PT10M), in milliseconds.
pub const TRANSITION_MAX_MS: i64 = 600_000;

/// What goes to the device.
#[derive(Clone, Debug, PartialEq)]
pub enum Send {
    Invoke {
        cluster: u32,
        command: u32,
        fields: Value,
    },
    Write {
        cluster: u32,
        attribute: u32,
        value: Value,
    },
}

/// How a reported attribute shows that the command took effect.
#[derive(Clone, Debug, PartialEq)]
pub enum Test {
    Bool(bool),
    /// A number within `tol` of `target`.
    Int {
        target: i64,
        tol: i64,
    },
    OneOf(&'static [i64]),
}

impl Test {
    fn met(&self, v: &Value) -> bool {
        match self {
            Test::Bool(b) => v.as_bool() == Some(*b),
            Test::Int { target, tol } => v.as_i64().is_some_and(|x| (x - target).abs() <= *tol),
            Test::OneOf(set) => v.as_i64().is_some_and(|x| set.contains(&x)),
        }
    }
}

/// Attributes of the command's endpoint, any of which confirms it.
#[derive(Clone, Debug, PartialEq)]
pub struct Expect {
    pub cluster: u32,
    pub any: Vec<(u32, Test)>,
}

impl Expect {
    fn one(cluster: u32, attribute: u32, test: Test) -> Option<Expect> {
        Some(Expect {
            cluster,
            any: vec![(attribute, test)],
        })
    }

    /// Whether the cache shows the state asked for.
    pub fn met(&self, node: &Node, endpoint: u16) -> bool {
        self.any.iter().any(|(a, t)| {
            node.attribute(endpoint, self.cluster, *a)
                .is_some_and(|v| t.met(v))
        })
    }

    fn watches(&self, endpoint: u16, key: (u16, u32, u32)) -> bool {
        key.0 == endpoint && key.1 == self.cluster && self.any.iter().any(|(a, _)| *a == key.2)
    }
}

/// A checked command, ready to send.
#[derive(Clone, Debug, PartialEq)]
pub struct Plan {
    pub endpoint: u16,
    pub send: Send,
    /// `None` for a command with no state to report (stop, identify).
    pub expect: Option<Expect>,
    /// What it asks for, in words: "on", "level 60 %".
    pub wants: String,
}

fn refuse(code: i32, message: impl Into<String>) -> RpcError {
    RpcError::new(code, message)
}

fn invalid(message: impl Into<String>) -> RpcError {
    refuse(code::INVALID_ARGUMENTS, message)
}

fn only(args: &BTreeMap<String, Data>, allowed: &[&str]) -> Result<(), RpcError> {
    match args.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(invalid(format!("unknown argument {k}")).with_data(json!({"argument": k}))),
        None => Ok(()),
    }
}

/// A required number within `min` to `max`.
fn number(args: &BTreeMap<String, Data>, name: &str, min: f64, max: f64) -> Result<f64, RpcError> {
    match args.get(name) {
        Some(Data::Number(n)) if n.is_finite() => {
            if *n < min || *n > max {
                Err(invalid(format!("{name} {n} is outside {min} to {max}"))
                    .with_data(json!({"argument": name, "min": min, "max": max})))
            } else {
                Ok(*n)
            }
        }
        None | Some(Data::Null) => {
            Err(invalid(format!("{name} is required")).with_data(json!({"argument": name})))
        }
        Some(_) => Err(invalid(format!("{name} must be a number")).with_data(json!({"argument": name}))),
    }
}

/// A required text.
fn word<'a>(args: &'a BTreeMap<String, Data>, name: &str) -> Result<&'a str, RpcError> {
    match args.get(name) {
        Some(Data::Text(t)) => Ok(t.as_str()),
        _ => Err(invalid(format!("{name} is required")).with_data(json!({"argument": name}))),
    }
}

/// An optional duration of at most `max_ms`, in milliseconds.
fn duration(args: &BTreeMap<String, Data>, name: &str, max_ms: i64) -> Result<Option<i64>, RpcError> {
    match args.get(name) {
        None | Some(Data::Null) => Ok(None),
        Some(Data::Text(t)) => match homesm_base::time::parse_duration(t) {
            Some(ms) if (0..=max_ms).contains(&ms) => Ok(Some(ms)),
            Some(_) => Err(invalid(format!(
                "{name} is at most {}",
                homesm_base::time::format_duration(max_ms)
            ))),
            None => Err(invalid(format!(
                "{name} must be an ISO 8601 duration such as PT2S"
            ))),
        },
        Some(_) => Err(invalid(format!("{name} must be a duration"))),
    }
}

/// A transition in Matter's tenths of a second (0 when not given).
fn transition(args: &BTreeMap<String, Data>) -> Result<u64, RpcError> {
    Ok(duration(args, "transition", TRANSITION_MAX_MS)?.map_or(0, |ms| ((ms + 50) / 100) as u64))
}

fn uint(v: impl Into<u64>) -> Value {
    Value::UInt(v.into())
}

fn invoke(cluster: u32, command: u32, fields: Vec<(u8, Value)>) -> Send {
    Send::Invoke {
        cluster,
        command,
        fields: Value::structure(fields),
    }
}

fn has_feature(cap: &PartCapability, feature: &str) -> bool {
    cap.features.iter().any(|f| f == feature)
}

/// The options a part's limit lists for a value, else `fallback`.
fn options(cap: &PartCapability, value: &str, fallback: &[&str]) -> Vec<String> {
    cap.limits
        .get(value)
        .and_then(|l| l.options.clone())
        .unwrap_or_else(|| fallback.iter().map(|s| (*s).to_owned()).collect())
}

fn plan_of(endpoint: u16, send: Send, expect: Option<Expect>, wants: impl Into<String>) -> Plan {
    Plan {
        endpoint,
        send,
        expect,
        wants: wants.into(),
    }
}

/// Checks a command for a part of a node and plans what goes to the device.
pub fn plan(node: &Node, endpoint: u16, part: &Part, p: &CommandParams) -> Result<Plan, RpcError> {
    let cap = part
        .capabilities
        .iter()
        .find(|c| c.capability == p.capability)
        .ok_or_else(|| {
            refuse(
                code::UNSUPPORTED_COMMAND,
                format!("{} has no {}", part.part, p.capability),
            )
        })?;
    let args = &p.args;
    let ep = endpoint;
    let none: &[&str] = &[];
    match (p.capability.as_str(), p.command.as_str()) {
        ("onoff", "turn_on") => {
            only(args, none)?;
            Ok(plan_of(
                ep,
                invoke(cl::ON_OFF, 0x01, vec![]),
                Expect::one(cl::ON_OFF, 0, Test::Bool(true)),
                "on",
            ))
        }
        ("onoff", "turn_off") => {
            only(args, none)?;
            Ok(plan_of(
                ep,
                invoke(cl::ON_OFF, 0x00, vec![]),
                Expect::one(cl::ON_OFF, 0, Test::Bool(false)),
                "off",
            ))
        }
        ("onoff", "toggle") => {
            only(args, none)?;
            let now = node.attribute(ep, cl::ON_OFF, 0).and_then(Value::as_bool);
            let expect = now.and_then(|b| Expect::one(cl::ON_OFF, 0, Test::Bool(!b)));
            let wants = match now {
                Some(true) => "off",
                Some(false) => "on",
                None => "the other state",
            };
            Ok(plan_of(ep, invoke(cl::ON_OFF, 0x02, vec![]), expect, wants))
        }
        ("level", "set_level") => {
            only(args, &["level", "transition"])?;
            let level = number(args, "level", 0.0, 100.0)?;
            let tt = transition(args)?;
            let (min, max) = tr::level_range(node, ep);
            let raw = tr::percent_level(level, min, max);
            let fields = vec![(0, uint(raw)), (1, uint(tt)), (2, uint(0u8)), (3, uint(0u8))];
            Ok(plan_of(
                ep,
                invoke(cl::LEVEL, 0x04, fields),
                Expect::one(
                    cl::LEVEL,
                    at::level::CURRENT,
                    Test::Int {
                        target: i64::from(raw),
                        tol: 1,
                    },
                ),
                format!("level {} %", level.round()),
            ))
        }
        ("color_temperature", "set_color_temperature") => {
            only(args, &["kelvin", "transition"])?;
            let (lo, hi) = cap.limits.get("kelvin").map_or((1000.0, 10_000.0), |l| {
                (l.min.unwrap_or(1000.0), l.max.unwrap_or(10_000.0))
            });
            let kelvin = number(args, "kelvin", 1000.0, 10_000.0)?.clamp(lo, hi);
            let tt = transition(args)?;
            let mireds = tr::kelvin_mireds(kelvin);
            let fields = vec![(0, uint(mireds)), (1, uint(tt)), (2, uint(0u8)), (3, uint(0u8))];
            Ok(plan_of(
                ep,
                invoke(cl::COLOR, 0x0a, fields),
                Expect::one(
                    cl::COLOR,
                    at::color::MIREDS,
                    Test::Int {
                        target: i64::from(mireds),
                        tol: 2,
                    },
                ),
                format!("{} K", kelvin.round()),
            ))
        }
        ("color", "set_color") => {
            only(args, &["color", "transition"])?;
            let color = match args.get("color") {
                Some(Data::Color(c)) if c.is_valid() => c.clone(),
                None | Some(Data::Null) => return Err(invalid("color is required")),
                Some(_) => return Err(invalid("color must be a colour: xy, hs or rgb")),
            };
            let tt = transition(args)?;
            let f = node.feature_map(ep, cl::COLOR);
            let xy = f & ft::COLOR_XY != 0 && (color.xy.is_some() || f & ft::COLOR_HS == 0);
            if xy {
                let (x, y) = match color.xy {
                    Some([x, y]) => (x, y),
                    None => {
                        let (r, g, b) = color.to_rgb().ok_or_else(|| invalid("color cannot be shown"))?;
                        tr::rgb_to_xy(r, g, b)
                    }
                };
                let raw = |v: f64| (v * 65536.0).round().clamp(0.0, 65279.0) as u64;
                let (cx, cy) = (raw(x), raw(y));
                let fields = vec![
                    (0, uint(cx)),
                    (1, uint(cy)),
                    (2, uint(tt)),
                    (3, uint(0u8)),
                    (4, uint(0u8)),
                ];
                return Ok(plan_of(
                    ep,
                    invoke(cl::COLOR, 0x07, fields),
                    Expect::one(
                        cl::COLOR,
                        at::color::X,
                        Test::Int {
                            target: cx as i64,
                            tol: 655,
                        },
                    ),
                    "the colour",
                ));
            }
            if f & ft::COLOR_HS == 0 {
                return Err(refuse(code::UNSUPPORTED_COMMAND, "this light shows no colours"));
            }
            let (h, s) = color.to_hs().ok_or_else(|| invalid("color cannot be shown"))?;
            let sat = (s / 100.0 * 254.0).round().clamp(0.0, 254.0) as u64;
            if f & ft::COLOR_ENHANCED_HUE != 0 {
                let hue = (h / 360.0 * 65535.0).round().clamp(0.0, 65535.0) as u64;
                let fields = vec![
                    (0, uint(hue)),
                    (1, uint(sat)),
                    (2, uint(tt)),
                    (3, uint(0u8)),
                    (4, uint(0u8)),
                ];
                Ok(plan_of(
                    ep,
                    invoke(cl::COLOR, 0x43, fields),
                    Expect::one(
                        cl::COLOR,
                        at::color::ENHANCED_HUE,
                        Test::Int {
                            target: hue as i64,
                            tol: 656,
                        },
                    ),
                    "the colour",
                ))
            } else {
                let hue = (h / 360.0 * 254.0).round().clamp(0.0, 254.0) as u64;
                let fields = vec![
                    (0, uint(hue)),
                    (1, uint(sat)),
                    (2, uint(tt)),
                    (3, uint(0u8)),
                    (4, uint(0u8)),
                ];
                Ok(plan_of(
                    ep,
                    invoke(cl::COLOR, 0x06, fields),
                    Expect::one(
                        cl::COLOR,
                        at::color::HUE,
                        Test::Int {
                            target: hue as i64,
                            tol: 3,
                        },
                    ),
                    "the colour",
                ))
            }
        }
        ("window_covering", "open" | "close" | "stop") => {
            only(args, none)?;
            let positioned = has_feature(cap, "position");
            let (command, target, wants) = match p.command.as_str() {
                "open" => (0x00, Some(0), "open"),
                "close" => (0x01, Some(10_000), "closed"),
                _ => (0x02, None, "stopped"),
            };
            let expect = target.filter(|_| positioned).and_then(|t| {
                Expect::one(
                    cl::WINDOW_COVERING,
                    at::covering::TARGET_LIFT,
                    Test::Int { target: t, tol: 100 },
                )
            });
            Ok(plan_of(
                ep,
                invoke(cl::WINDOW_COVERING, command, vec![]),
                expect,
                wants,
            ))
        }
        ("window_covering", "set_position") => {
            if !has_feature(cap, "position") {
                return Err(refuse(
                    code::UNSUPPORTED_COMMAND,
                    "this covering does not move to a position",
                ));
            }
            only(args, &["position"])?;
            let open = number(args, "position", 0.0, 100.0)?;
            let raw = tr::closed_100ths(open);
            Ok(plan_of(
                ep,
                invoke(cl::WINDOW_COVERING, 0x05, vec![(0, uint(raw))]),
                Expect::one(
                    cl::WINDOW_COVERING,
                    at::covering::TARGET_LIFT,
                    Test::Int {
                        target: i64::from(raw),
                        tol: 100,
                    },
                ),
                format!("{} % open", open.round()),
            ))
        }
        ("window_covering", "set_tilt") => {
            if !has_feature(cap, "tilt") {
                return Err(refuse(
                    code::UNSUPPORTED_COMMAND,
                    "this covering has no slats that tilt",
                ));
            }
            only(args, &["tilt"])?;
            let open = number(args, "tilt", 0.0, 100.0)?;
            let raw = tr::closed_100ths(open);
            Ok(plan_of(
                ep,
                invoke(cl::WINDOW_COVERING, 0x08, vec![(0, uint(raw))]),
                Expect::one(
                    cl::WINDOW_COVERING,
                    at::covering::TARGET_TILT,
                    Test::Int {
                        target: i64::from(raw),
                        tol: 100,
                    },
                ),
                format!("slats {} % open", open.round()),
            ))
        }
        ("lock", "lock") => {
            only(args, none)?;
            Ok(plan_of(
                ep,
                invoke(cl::DOOR_LOCK, 0x00, vec![]),
                Expect::one(cl::DOOR_LOCK, 0, Test::OneOf(&[1])),
                "locked",
            ))
        }
        ("lock", "unlock") => {
            only(args, none)?;
            Ok(plan_of(
                ep,
                invoke(cl::DOOR_LOCK, 0x01, vec![]),
                Expect::one(cl::DOOR_LOCK, 0, Test::OneOf(&[2, 3])),
                "unlocked",
            ))
        }
        ("thermostat", "set_setpoint") => {
            only(args, &["setpoint"])?;
            let (lo, hi) = cap
                .limits
                .get("setpoint")
                .map_or((4.0, 35.0), |l| (l.min.unwrap_or(4.0), l.max.unwrap_or(35.0)));
            let setpoint = number(args, "setpoint", lo, hi)?;
            let f = node.feature_map(ep, cl::THERMOSTAT);
            let (heat, cool) = (f & ft::THERMOSTAT_HEAT != 0, f & ft::THERMOSTAT_COOL != 0);
            let mode = node
                .attribute(ep, cl::THERMOSTAT, at::thermostat::SYSTEM_MODE)
                .and_then(Value::as_u64);
            let cooling = cool && (!heat || matches!(mode, Some(3) | Some(6)));
            let attribute = if cooling {
                at::thermostat::COOLING_SETPOINT
            } else {
                at::thermostat::HEATING_SETPOINT
            };
            let raw = (setpoint * 100.0).round() as i64;
            Ok(plan_of(
                ep,
                Send::Write {
                    cluster: cl::THERMOSTAT,
                    attribute,
                    value: Value::Int(raw),
                },
                Expect::one(cl::THERMOSTAT, attribute, Test::Int { target: raw, tol: 5 }),
                format!("{setpoint} °C"),
            ))
        }
        ("thermostat", "set_mode") => {
            only(args, &["mode"])?;
            let mode = word(args, "mode")?;
            let allowed = options(cap, "mode", &["off", "heat"]);
            let code = tr::SYSTEM_MODES
                .iter()
                .find(|(n, _)| *n == mode)
                .map(|(_, c)| *c)
                .filter(|_| allowed.iter().any(|a| a == mode))
                .ok_or_else(|| invalid(format!("mode must be one of {}", allowed.join(", "))))?;
            Ok(plan_of(
                ep,
                Send::Write {
                    cluster: cl::THERMOSTAT,
                    attribute: at::thermostat::SYSTEM_MODE,
                    value: uint(code),
                },
                Expect::one(
                    cl::THERMOSTAT,
                    at::thermostat::SYSTEM_MODE,
                    Test::Int {
                        target: code as i64,
                        tol: 0,
                    },
                ),
                format!("mode {mode}"),
            ))
        }
        ("fan", "set_speed") => {
            only(args, &["speed"])?;
            let speed = number(args, "speed", 0.0, 100.0)?.round() as u64;
            Ok(plan_of(
                ep,
                Send::Write {
                    cluster: cl::FAN,
                    attribute: at::fan::PERCENT_SETTING,
                    value: uint(speed),
                },
                Expect {
                    cluster: cl::FAN,
                    any: vec![
                        (
                            at::fan::PERCENT_SETTING,
                            Test::Int {
                                target: speed as i64,
                                tol: 0,
                            },
                        ),
                        (
                            at::fan::PERCENT_CURRENT,
                            Test::Int {
                                target: speed as i64,
                                tol: 1,
                            },
                        ),
                    ],
                }
                .into(),
                format!("speed {speed} %"),
            ))
        }
        ("fan", "set_mode") => {
            only(args, &["mode"])?;
            let mode = word(args, "mode")?;
            let allowed = options(cap, "mode", &["off", "high"]);
            let code = tr::FAN_MODES
                .iter()
                .position(|n| *n == mode)
                .filter(|_| allowed.iter().any(|a| a == mode))
                .ok_or_else(|| invalid(format!("mode must be one of {}", allowed.join(", "))))?;
            Ok(plan_of(
                ep,
                Send::Write {
                    cluster: cl::FAN,
                    attribute: at::fan::MODE,
                    value: uint(code as u64),
                },
                Expect::one(
                    cl::FAN,
                    at::fan::MODE,
                    Test::Int {
                        target: code as i64,
                        tol: 0,
                    },
                ),
                format!("mode {mode}"),
            ))
        }
        ("identify", "identify") => {
            only(args, &["duration"])?;
            let s = duration(args, "duration", (IDENTIFY_MAX_S * 1000) as i64)?
                .map_or(IDENTIFY_DEFAULT_S, |ms| ((ms + 999) / 1000) as u64);
            Ok(plan_of(
                ep,
                invoke(cl::IDENTIFY, 0x00, vec![(0, uint(s))]),
                None,
                "identify",
            ))
        }
        ("valve", "open" | "close") => {
            only(args, none)?;
            let (command, state, wants) = if p.command == "open" {
                (0x00, 1, "open")
            } else {
                (0x01, 0, "closed")
            };
            Ok(plan_of(
                ep,
                invoke(cl::VALVE, command, vec![]),
                Some(Expect {
                    cluster: cl::VALVE,
                    any: vec![
                        (
                            at::valve::CURRENT_STATE,
                            Test::Int {
                                target: state,
                                tol: 0,
                            },
                        ),
                        (
                            at::valve::TARGET_STATE,
                            Test::Int {
                                target: state,
                                tol: 0,
                            },
                        ),
                    ],
                }),
                wants,
            ))
        }
        ("valve", "set_level") => {
            if !cap.values.iter().any(|v| v == "level") {
                return Err(refuse(
                    code::UNSUPPORTED_COMMAND,
                    "this valve does not open part way",
                ));
            }
            only(args, &["level"])?;
            let level = number(args, "level", 0.0, 100.0)?.round() as u64;
            Ok(plan_of(
                ep,
                invoke(cl::VALVE, 0x00, vec![(1, uint(level))]),
                Some(Expect {
                    cluster: cl::VALVE,
                    any: vec![
                        (
                            at::valve::CURRENT_LEVEL,
                            Test::Int {
                                target: level as i64,
                                tol: 1,
                            },
                        ),
                        (
                            at::valve::TARGET_LEVEL,
                            Test::Int {
                                target: level as i64,
                                tol: 0,
                            },
                        ),
                    ],
                }),
                format!("{level} % open"),
            ))
        }
        (c, m) => Err(refuse(
            code::UNSUPPORTED_COMMAND,
            format!("{c} has no command {m}"),
        )),
    }
}

/// A stack error in plain words.
pub fn describe(e: &StackError) -> String {
    match e {
        StackError::Im(s) => format!("the device refused it: {s}"),
        StackError::SessionClosed => "the device cannot be reached now".into(),
        StackError::NoAck | StackError::Timeout(_) => "the device did not answer".into(),
        other => other.to_string(),
    }
}

async fn send(ctrl: &Controller, node_id: u64, plan: &Plan) -> Result<(), StackError> {
    match &plan.send {
        Send::Invoke {
            cluster,
            command,
            fields,
        } => {
            let timed = mtsm_model::cluster(*cluster)
                .and_then(|c| c.command(*command))
                .is_some_and(|c| c.timed);
            let out = ctrl
                .invoke(
                    node_id,
                    plan.endpoint,
                    *cluster,
                    *command,
                    fields.clone(),
                    timed.then_some(DEFAULT_TIMED_MS),
                    None,
                )
                .await?;
            match out {
                InvokeOutcome::Status(s) if !s.is_success() => Err(StackError::Im(s)),
                _ => Ok(()),
            }
        }
        Send::Write {
            cluster,
            attribute,
            value,
        } => {
            let timed = mtsm_model::cluster(*cluster)
                .and_then(|c| c.attribute(*attribute))
                .is_some_and(|a| a.timed_write);
            let item = WriteItem {
                path: AttributePath {
                    endpoint: Some(plan.endpoint),
                    cluster: Some(*cluster),
                    attribute: Some(*attribute),
                    ..AttributePath::default()
                },
                data_version: None,
                data: value.clone(),
            };
            let statuses = ctrl
                .write(node_id, vec![item], timed.then_some(DEFAULT_TIMED_MS))
                .await?;
            match statuses.iter().find(|(_, s)| !s.is_success()) {
                Some((_, s)) => Err(StackError::Im(*s)),
                None => Ok(()),
            }
        }
    }
}

/// Sends a planned command and reports its outcome by `deadline`.
pub async fn run(
    ctrl: Controller,
    notifier: Notifier,
    op: String,
    node_id: u64,
    plan: Plan,
    deadline: Instant,
) {
    // Listening before sending: a report that comes before the answer counts.
    let mut events = ctrl.events();
    let outcome = match tokio::time::timeout_at(deadline, send(&ctrl, node_id, &plan)).await {
        Err(_) => {
            Operation::new(&op, OpState::Unknown).evidence("the device did not answer before the deadline")
        }
        Ok(Err(e)) => Operation::new(&op, OpState::Failed).error(describe(&e)),
        Ok(Ok(())) => match &plan.expect {
            None => Operation::new(&op, OpState::Confirmed)
                .evidence("the device acknowledged it; it has no state to report"),
            Some(expect) => {
                if confirmed(&ctrl, node_id, plan.endpoint, expect, &mut events, deadline).await {
                    Operation::new(&op, OpState::Confirmed)
                        .evidence(format!("the device reported {}", plan.wants))
                } else {
                    Operation::new(&op, OpState::Sent).evidence(format!(
                        "the device acknowledged it; it did not report {} before the deadline",
                        plan.wants
                    ))
                }
            }
        },
    };
    notifier.operation(outcome);
}

/// Waits until the device reports the state asked for, or the deadline.
async fn confirmed(
    ctrl: &Controller,
    node_id: u64,
    endpoint: u16,
    expect: &Expect,
    events: &mut tokio::sync::broadcast::Receiver<ControllerEvent>,
    deadline: Instant,
) -> bool {
    let met = |ctrl: &Controller| {
        ctrl.with_node(node_id, |n, _| expect.met(n, endpoint))
            .unwrap_or(false)
    };
    if met(ctrl) {
        return true;
    }
    loop {
        match tokio::time::timeout_at(deadline, events.recv()).await {
            Err(_) => return false,
            Ok(Ok(ControllerEvent::Attribute { node_id: n, key, .. }))
                if n == node_id && expect.watches(endpoint, key) =>
            {
                if met(ctrl) {
                    return true;
                }
            }
            Ok(Ok(_)) => {}
            Ok(Err(RecvError::Lagged(_))) => {
                if met(ctrl) {
                    return true;
                }
            }
            Ok(Err(RecvError::Closed)) => return false,
        }
    }
}

#[cfg(test)]
mod tests;
