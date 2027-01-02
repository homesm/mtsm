//! Topic names: device names, the keys of a device's state, and the command topics.

use std::collections::{BTreeMap, BTreeSet};

use crate::describe::Endpoint;

/// Characters of a device's topic name at most.
pub const MAX_NAME_CHARS: usize = 64;

/// A device's topic name from the name people gave it: lower case, letters and digits of any
/// script kept, every run of other characters one `_`, at most [`MAX_NAME_CHARS`] characters.
/// Empty when nothing is left.
pub fn slug(name: &str) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut gap = false;
    for c in name.chars() {
        if c.is_alphanumeric() {
            if gap && count > 0 {
                if count + 1 >= MAX_NAME_CHARS {
                    break;
                }
                out.push('_');
                count += 1;
            }
            gap = false;
            for l in c.to_lowercase() {
                out.push(l);
                count += 1;
            }
            if count >= MAX_NAME_CHARS {
                break;
            }
        } else {
            gap = true;
        }
    }
    out
}

/// The topic name of a node without a name.
pub fn default_name(node: u64) -> String {
    format!("node_{node}")
}

/// `node_<id>` names a node by its id; other names may not take that form.
pub fn node_alias(name: &str) -> Option<u64> {
    name.strip_prefix("node_")
        .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|d| d.parse().ok())
}

/// The topic names of a network's nodes from the names people gave them: the slug, else
/// `node_<id>`; a slug another node (with a lower id) has, `bridge`, or a `node_<n>` of another
/// node gets `_<id>` appended.
pub fn assign(nodes: &[(u64, Option<String>)]) -> BTreeMap<u64, String> {
    let mut sorted: Vec<&(u64, Option<String>)> = nodes.iter().collect();
    sorted.sort_by_key(|(id, _)| *id);
    let mut taken = BTreeSet::new();
    let mut out = BTreeMap::new();
    for (id, name) in sorted {
        let s = name.as_deref().map(slug).unwrap_or_default();
        let candidate = if s.is_empty() { default_name(*id) } else { s };
        let clash = taken.contains(&candidate)
            || candidate == "bridge"
            || node_alias(&candidate).is_some_and(|n| n != *id);
        let topic = if clash {
            format!("{candidate}_{id}")
        } else {
            candidate
        };
        taken.insert(topic.clone());
        out.insert(*id, topic);
    }
    out
}

/// Where each value of a device is in its state message.
///
/// Values are named by their plain names (`state`, `brightness`) on the device topic, unless
/// several endpoints have a value of the same name: then each of those carries `_<endpoint>`
/// (`state_1`, `state_4`), and such an endpoint also has its own topic `<device>/<endpoint>`
/// with its values under their plain names. `identify` is a command of the whole device.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Layout {
    /// `(endpoint, plain name)` → the name on the device topic.
    pub keys: BTreeMap<(u16, &'static str), String>,
    /// The name on the device topic → `(endpoint, plain name)`.
    pub lookup: BTreeMap<String, (u16, &'static str)>,
    /// Endpoints with their own topic.
    pub split: BTreeSet<u16>,
}

/// Values every endpoint may have that are not suffixed.
pub const DEVICE_KEYS: [&str; 1] = ["identify"];

impl Layout {
    pub fn new(endpoints: &[Endpoint]) -> Layout {
        let mut owners: BTreeMap<&'static str, BTreeSet<u16>> = BTreeMap::new();
        for e in endpoints {
            for f in &e.functions {
                for k in f.state_keys().into_iter().chain(f.command_keys()) {
                    if !DEVICE_KEYS.contains(&k) {
                        owners.entry(k).or_default().insert(e.id);
                    }
                }
            }
        }
        let mut l = Layout::default();
        for (k, eps) in owners {
            let several = eps.len() > 1;
            for ep in eps {
                let name = if several {
                    format!("{k}_{ep}")
                } else {
                    k.to_owned()
                };
                if several {
                    l.split.insert(ep);
                }
                l.lookup.insert(name.clone(), (ep, k));
                l.keys.insert((ep, k), name);
            }
        }
        l
    }

    /// The name of an endpoint's value on the device topic.
    pub fn key(&self, ep: u16, plain: &'static str) -> &str {
        self.keys.get(&(ep, plain)).map_or(plain, String::as_str)
    }
}

/// Whether a function on the endpoint takes this value as a command.
pub fn takes(e: &Endpoint, key: &str) -> bool {
    e.functions.iter().any(|f| f.command_keys().contains(&key))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    Set,
    Get,
}

/// A device command topic below the base topic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandTopic<'a> {
    pub device: &'a str,
    pub endpoint: Option<u16>,
    pub verb: Verb,
    pub property: Option<&'a str>,
}

/// `<device>/<verb>`, `<device>/<verb>/<property>`, `<device>/<endpoint>/<verb>` or
/// `<device>/<endpoint>/<verb>/<property>`; the verb `set` or `get`, the endpoint a number.
pub fn command_topic(tail: &str) -> Option<CommandTopic<'_>> {
    let parts: Vec<&str> = tail.split('/').collect();
    let verb = |v: &str| match v {
        "set" => Some(Verb::Set),
        "get" => Some(Verb::Get),
        _ => None,
    };
    let endpoint = |e: &str| e.parse::<u16>().ok().filter(|_| !e.starts_with('+'));
    let (device, endpoint, verb, property) = match parts.as_slice() {
        [d, v] => (*d, None, verb(v)?, None),
        [d, v, p] if verb(v).is_some() => (*d, None, verb(v)?, Some(*p)),
        [d, e, v] => (*d, Some(endpoint(e)?), verb(v)?, None),
        [d, e, v, p] => (*d, Some(endpoint(e)?), verb(v)?, Some(*p)),
        _ => return None,
    };
    if device.is_empty() || device == "bridge" || property.is_some_and(str::is_empty) {
        return None;
    }
    Some(CommandTopic {
        device,
        endpoint,
        verb,
        property,
    })
}

/// The host and port of `[mqtt] broker` (`host:port`, `[v6]:port`, `host`; an `mqtt://` prefix
/// is accepted).
pub fn broker(s: &str) -> Result<(String, u16), String> {
    let s = s.trim();
    let s = s
        .strip_prefix("mqtt://")
        .or_else(|| s.strip_prefix("tcp://"))
        .unwrap_or(s);
    let s = s.trim_end_matches('/');
    let bad = || format!("mqtt.broker {s:?} is not host:port");
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(bad)?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| bad())?,
            None if after.is_empty() => 1883,
            None => return Err(bad()),
        };
        return Ok((host.to_owned(), port));
    }
    match s.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            let port = port.parse().map_err(|_| bad())?;
            if host.is_empty() {
                return Err(bad());
            }
            Ok((host.to_owned(), port))
        }
        // A bare IPv6 address.
        Some(_) => Ok((s.to_owned(), 1883)),
        None if !s.is_empty() => Ok((s.to_owned(), 1883)),
        None => Err(bad()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::describe::{describe, tests::test_node};

    #[test]
    fn names() {
        assert_eq!(slug("Living room lamp"), "living_room_lamp");
        assert_eq!(slug("  Кухня / лампа #2 "), "кухня_лампа_2");
        assert_eq!(slug("+#/"), "");
        assert_eq!(slug(&"a".repeat(100)).chars().count(), MAX_NAME_CHARS);
        let a = assign(&[
            (7, Some("Lamp".into())),
            (5, Some("lamp".into())),
            (9, None),
            (10, Some("Bridge".into())),
            (11, Some("node 9".into())),
            (12, Some("node_12".into())),
        ]);
        assert_eq!(a[&5], "lamp");
        assert_eq!(a[&7], "lamp_7");
        assert_eq!(a[&9], "node_9");
        assert_eq!(a[&10], "bridge_10");
        assert_eq!(a[&11], "node_9_11");
        assert_eq!(a[&12], "node_12");
        assert_eq!(node_alias("node_12"), Some(12));
        assert_eq!(node_alias("node_x"), None);
    }

    #[test]
    fn layout_of_the_test_device() {
        let l = Layout::new(&describe(&test_node()));
        // The light (1) and the plug (4) both have `state`, and the cover (3) takes it.
        assert_eq!(l.key(1, "state"), "state_1");
        assert_eq!(l.key(4, "state"), "state_4");
        assert_eq!(l.key(3, "state"), "state_3");
        assert_eq!(l.key(1, "brightness"), "brightness");
        assert_eq!(l.key(2, "temperature"), "temperature");
        assert_eq!(l.key(3, "position"), "position");
        assert_eq!(l.split, BTreeSet::from([1, 3, 4]));
        assert_eq!(l.lookup["state_4"], (4, "state"));
    }

    #[test]
    fn command_topics() {
        let t = command_topic("lamp/set").unwrap();
        assert_eq!(
            (t.device, t.endpoint, t.verb, t.property),
            ("lamp", None, Verb::Set, None)
        );
        let t = command_topic("lamp/set/brightness").unwrap();
        assert_eq!(t.property, Some("brightness"));
        let t = command_topic("lamp/2/get").unwrap();
        assert_eq!((t.endpoint, t.verb), (Some(2), Verb::Get));
        let t = command_topic("lamp/2/set/state").unwrap();
        assert_eq!((t.endpoint, t.property), (Some(2), Some("state")));
        assert!(command_topic("lamp").is_none());
        assert!(command_topic("lamp/availability").is_none());
        assert!(command_topic("bridge/request/x").is_none());
        assert!(command_topic("lamp/x/set").is_none());
        assert!(command_topic("lamp/set/").is_none());
    }

    #[test]
    fn brokers() {
        assert_eq!(broker("127.0.0.1:1883").unwrap(), ("127.0.0.1".into(), 1883));
        assert_eq!(broker("mqtt://broker").unwrap(), ("broker".into(), 1883));
        assert_eq!(broker("[fd00::1]:1884").unwrap(), ("fd00::1".into(), 1884));
        assert_eq!(broker("fd00::1").unwrap(), ("fd00::1".into(), 1883));
        assert!(broker("host:x").is_err());
        assert!(broker(":1883").is_err());
        assert!(broker("").is_err());
    }
}
