//! A device as MQTT shows it: its topic name, its description, where each value goes, and the
//! state messages and Matter operations that follow from them.

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};

use serde_json::{Map, Value as Json};

use mtsm_stack::node::Node;

use super::topics::{self, Layout};
use crate::describe::{self, Endpoint, Function, Identity, Op};

/// What MQTT knows of one node.
#[derive(Clone, Debug)]
pub struct Device {
    pub node: u64,
    /// The topic name (`<base>/<topic>`).
    pub topic: String,
    /// The name people see (the Home Assistant device name).
    pub name: String,
    pub identity: Identity,
    pub endpoints: Vec<Endpoint>,
    pub layout: Layout,
    pub available: bool,
    /// A hash of the last message published on the device topic (`None`) and on each endpoint
    /// topic, to publish only changes.
    pub published: BTreeMap<Option<u16>, u64>,
}

/// The state messages of a device: the device topic's, and each split endpoint's.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    pub device: Map<String, Json>,
    pub endpoints: BTreeMap<u16, Map<String, Json>>,
}

/// A hash of a message's text.
pub fn digest(text: &str) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

impl Device {
    pub fn new(node: &Node, topic: String, name: String, available: bool) -> Device {
        let endpoints = describe::describe(node);
        let layout = Layout::new(&endpoints);
        Device {
            node: node.node_id,
            topic,
            name,
            identity: describe::identity(node),
            endpoints,
            layout,
            available,
            published: BTreeMap::new(),
        }
    }

    /// Whether the discovery records of `other` would differ.
    pub fn same_shape(&self, other: &Device) -> bool {
        self.topic == other.topic
            && self.name == other.name
            && self.identity == other.identity
            && self.endpoints == other.endpoints
    }

    /// Whether the device does anything MQTT shows.
    pub fn supported(&self) -> bool {
        self.endpoints.iter().any(|e| !e.functions.is_empty())
    }

    /// The device's values from the cache.
    pub fn state(&self, node: &Node) -> State {
        let mut s = State::default();
        let mut values = Vec::new();
        for e in &self.endpoints {
            values.clear();
            for f in &e.functions {
                f.state(node, e.id, &mut values);
            }
            let split = self.layout.split.contains(&e.id);
            let mut plain = Map::new();
            for (k, v) in values.drain(..) {
                if split {
                    plain.insert(k.to_owned(), v.clone());
                }
                s.device.insert(self.layout.key(e.id, k).to_owned(), v);
            }
            if split {
                s.endpoints.insert(e.id, plain);
            }
        }
        s
    }

    /// The Matter operations for a `set` message: to the device topic (names as there) or to
    /// an endpoint's topic (plain names). The whole message is refused when a value is not
    /// accepted.
    pub fn ops(
        &self,
        node: Option<&Node>,
        endpoint: Option<u16>,
        msg: &Map<String, Json>,
    ) -> Result<Vec<Op>, String> {
        let mut per: BTreeMap<u16, Map<String, Json>> = BTreeMap::new();
        for (k, v) in msg {
            match endpoint {
                Some(ep) => {
                    let e = self
                        .endpoints
                        .iter()
                        .find(|e| e.id == ep)
                        .ok_or(format!("the device has no endpoint {ep}"))?;
                    if !topics::takes(e, k) {
                        return Err(format!("{k}: endpoint {ep} takes no such value"));
                    }
                    per.entry(ep).or_default().insert(k.clone(), v.clone());
                }
                None if topics::DEVICE_KEYS.contains(&k.as_str()) => {
                    let mut any = false;
                    for e in self.endpoints.iter().filter(|e| topics::takes(e, k)) {
                        per.entry(e.id).or_default().insert(k.clone(), v.clone());
                        any = true;
                    }
                    if !any {
                        return Err(format!("{k}: the device takes no such value"));
                    }
                }
                None => {
                    let (ep, plain) = self
                        .layout
                        .lookup
                        .get(k)
                        .copied()
                        .ok_or(format!("{k}: no such value"))?;
                    let e = self
                        .endpoints
                        .iter()
                        .find(|e| e.id == ep)
                        .ok_or(format!("{k}: no such value"))?;
                    if !topics::takes(e, plain) {
                        return Err(format!("{k}: the value cannot be set"));
                    }
                    per.entry(ep).or_default().insert(plain.to_owned(), v.clone());
                }
            }
        }
        let mut ops = Vec::new();
        for (ep, m) in &per {
            if let Some(e) = self.endpoints.iter().find(|e| e.id == *ep) {
                for f in &e.functions {
                    ops.extend(f.commands(node, *ep, m)?);
                }
            }
        }
        Ok(ops)
    }

    /// The attributes (`"E/C/A"`) a `get` reads: those behind the named values, or behind every
    /// value when none is named.
    pub fn reads(&self, endpoint: Option<u16>, keys: &[String]) -> Result<Vec<String>, String> {
        let mut paths = Vec::new();
        let mut add = |e: &Endpoint, f: &Function| {
            for (c, a) in f.attributes() {
                let p = format!("{}/{c}/{a}", e.id);
                if !paths.contains(&p) {
                    paths.push(p);
                }
            }
        };
        for e in self
            .endpoints
            .iter()
            .filter(|e| endpoint.is_none_or(|ep| ep == e.id))
        {
            for f in &e.functions {
                let wanted = keys.is_empty()
                    || keys.iter().any(|k| {
                        let plain = match endpoint {
                            Some(_) => Some(k.as_str()),
                            None => self
                                .layout
                                .lookup
                                .get(k)
                                .filter(|(ep, _)| *ep == e.id)
                                .map(|(_, p)| *p),
                        };
                        plain.is_some_and(|p| f.state_keys().contains(&p))
                    });
                if wanted {
                    add(e, f);
                }
            }
        }
        if paths.is_empty() && !keys.is_empty() {
            return Err(format!("{}: no such value", keys.join(", ")));
        }
        Ok(paths)
    }

    /// The button endpoints (Generic Switch).
    pub fn buttons(&self) -> impl Iterator<Item = (u16, &describe::Button)> {
        self.endpoints.iter().flat_map(|e| {
            e.functions.iter().filter_map(move |f| match f {
                Function::Button(b) => Some((e.id, b)),
                _ => None,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::describe::tests::test_node;
    use serde_json::json;

    fn device() -> Device {
        Device::new(&test_node(), "test_device".into(), "Test device".into(), true)
    }

    #[test]
    fn state_messages() {
        let d = device();
        let s = d.state(&test_node());
        assert_eq!(
            Json::Object(s.device.clone()),
            json!({"state_1": "ON", "brightness": 128, "temperature": 21.5, "position": 75,
                   "motor_state": "stopped", "state_4": "OFF"})
        );
        assert_eq!(
            Json::Object(s.endpoints[&1].clone()),
            json!({"state": "ON", "brightness": 128})
        );
        assert_eq!(Json::Object(s.endpoints[&4].clone()), json!({"state": "OFF"}));
        assert_eq!(
            Json::Object(s.endpoints[&3].clone()),
            json!({"position": 75, "motor_state": "stopped"})
        );
        assert!(d.supported());
    }

    #[test]
    fn set_messages() {
        let d = device();
        let m = |v: Json| v.as_object().cloned().unwrap();
        let ops = d
            .ops(None, None, &m(json!({"state_4": "ON", "brightness": 10})))
            .unwrap();
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].endpoint, 1);
        assert_eq!(ops[1].endpoint, 4);
        let ops = d.ops(None, Some(3), &m(json!({"state": "OPEN"}))).unwrap();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].endpoint, 3);
        // Every endpoint with Identify identifies.
        let ops = d.ops(None, None, &m(json!({"identify": 3}))).unwrap();
        assert_eq!(ops.iter().map(|o| o.endpoint).collect::<Vec<_>>(), [1, 2, 3, 4]);
        assert!(d.ops(None, None, &m(json!({"state": "ON"}))).is_err());
        assert!(d.ops(None, None, &m(json!({"temperature": 3}))).is_err());
        assert!(d.ops(None, Some(2), &m(json!({"state": "ON"}))).is_err());
        assert!(d.ops(None, Some(9), &m(json!({"state": "ON"}))).is_err());
    }

    #[test]
    fn get_reads() {
        let d = device();
        assert_eq!(d.reads(None, &["temperature".into()]).unwrap(), vec!["2/1026/0"]);
        assert_eq!(d.reads(Some(4), &["state".into()]).unwrap(), vec!["4/6/0"]);
        assert!(d.reads(None, &[]).unwrap().len() >= 5);
        assert!(d.reads(None, &["nothing".into()]).is_err());
    }
}
