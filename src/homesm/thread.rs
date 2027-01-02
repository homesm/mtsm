//! The Thread networks HomeSM's Thread module gives this module: their names and active
//! datasets, read from its credentials socket in the folder of this module's own endpoint
//! (`<runtime dir>/modules/thread-credentials.sock`, an HTTP/1.1 server with the read requests of
//! the OpenThread border router's REST API). A Thread device added over Bluetooth gets the
//! dataset of the network chosen here.
//!
//! The socket is tried each time it is needed and never remembered as missing: the Thread module
//! runs as a service of its own and may start before or after this one, or not at all. There is
//! no socket on Windows.

use std::path::{Path, PathBuf};
use std::time::Duration;

use mtsm_stack::Controller;
use serde_json::Value as Json;
use tracing::{debug, info};

use super::setup::{DATASET_MAX, valid_dataset};

/// The socket's name, in the folder of the module's own endpoint.
pub const SOCKET: &str = "thread-credentials.sock";
/// The Thread networks taken from one answer at most.
pub const MAX_NETWORKS: usize = 16;
/// The longest network id put into a request.
const ID_MAX: usize = 64;
/// The longest name kept of a network.
const NAME_MAX: usize = 60;
/// How long one request to the socket may take: the Thread module is on this hub.
pub const WAIT: Duration = Duration::from_secs(2);

/// A Thread network of the Thread module.
#[derive(Clone, Debug, PartialEq)]
pub struct ThreadNetwork {
    pub id: String,
    /// What the home calls it.
    pub name: String,
    /// The Thread network name its dataset carries.
    pub network_name: String,
    /// The extended PAN id, 16 hex digits.
    pub ext_pan_id: String,
    pub channel: Option<u64>,
    /// `leader`, `router`, `child`, `detached` or `disabled`.
    pub state: String,
    pub has_dataset: bool,
}

impl ThreadNetwork {
    /// Whether a device given its dataset finds it: it has one and the border router is on it.
    pub fn usable(&self) -> bool {
        self.has_dataset && matches!(self.state.as_str(), "leader" | "router" | "child")
    }

    /// The name people know it by.
    pub fn title(&self) -> &str {
        if self.name.is_empty() {
            &self.network_name
        } else {
            &self.name
        }
    }

    /// The line under its name in a choice.
    pub fn text(&self) -> String {
        let mut parts = Vec::new();
        if !self.network_name.is_empty() && self.network_name != self.name {
            parts.push(self.network_name.clone());
        }
        if let Some(c) = self.channel {
            parts.push(format!("channel {c}"));
        }
        parts.join(" · ")
    }
}

/// Where the Thread module's socket is, when this system can have one.
#[derive(Clone, Debug, Default)]
pub struct Source {
    socket: Option<PathBuf>,
}

impl Source {
    /// The socket beside the module's endpoint (`<runtime dir>/modules/matter.sock`).
    pub fn beside(endpoint: &str) -> Source {
        #[cfg(unix)]
        let socket = Path::new(endpoint).parent().map(|d| d.join(SOCKET));
        #[cfg(not(unix))]
        let socket = {
            let _ = endpoint;
            None
        };
        Source { socket }
    }

    /// The Thread module's networks; `None` when its socket does not answer (no Thread module,
    /// or it is not running).
    pub async fn networks(&self) -> Option<Vec<ThreadNetwork>> {
        let sock = self.socket.as_deref()?;
        match get(sock, "/networks", "application/json").await {
            Ok((200, body)) => match serde_json::from_str::<Json>(&body) {
                Ok(j) => Some(parse_networks(&j)),
                Err(e) => {
                    info!("the Thread module's networks are not JSON: {e}");
                    None
                }
            },
            Ok((status, _)) => {
                info!("the Thread module answered {status} for its networks");
                None
            }
            Err(e) => {
                debug!("no Thread module at {}: {e}", sock.display());
                None
            }
        }
    }

    /// A network's active dataset; `Ok(None)` when it has none (yet).
    pub async fn dataset(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        let sock = self
            .socket
            .as_deref()
            .ok_or("there is no Thread module on this system")?;
        if !safe_id(id) {
            return Err(format!("the Thread network id {id:?} cannot be asked for"));
        }
        let path = format!("/networks/{id}/node/dataset/active");
        let (status, body) = get(sock, &path, "text/plain").await?;
        match status {
            200 => crate::compat::hex_decode(body.trim())
                .filter(|d| d.len() <= DATASET_MAX && valid_dataset(d))
                .map(Some)
                .ok_or_else(|| "the Thread module's dataset is not a Thread dataset".to_owned()),
            204 | 404 => Ok(None),
            s => Err(format!("the Thread module answered {s}")),
        }
    }

    /// Before a device is added: the dataset of the Thread network new devices join, as the
    /// Thread module has it now ([`pick`]). Stored when it is new or changed, so a device added
    /// while the Thread module is not running still gets the last one.
    pub async fn update(&self, ctrl: &Controller) {
        let Some(nets) = self.networks().await else {
            return;
        };
        let stored = ctrl.thread_dataset();
        let Some(net) = pick(&nets, stored.as_deref()) else {
            if stored.is_none() && nets.iter().filter(|n| n.usable()).count() > 1 {
                info!(
                    "the Thread module has several Thread networks: new Thread devices get one once it is chosen"
                );
            }
            return;
        };
        match self.dataset(&net.id).await {
            Ok(Some(d)) if stored.as_deref() != Some(d.as_slice()) => {
                info!(
                    "new Thread devices join “{}”, as the Thread module has it",
                    net.title()
                );
                ctrl.set_thread_dataset(d);
            }
            Ok(_) => {}
            Err(e) => info!("the Thread network “{}”: {e}", net.title()),
        }
    }
}

async fn get(sock: &Path, path: &str, accept: &str) -> Result<(u16, String), String> {
    #[cfg(unix)]
    {
        crate::http_client::get_unix(sock, path, accept, WAIT).await
    }
    #[cfg(not(unix))]
    {
        let _ = (sock, path, accept);
        Err("there are no Unix sockets on this system".into())
    }
}

/// The Thread network new devices join: the one the stored dataset belongs to (by its extended
/// PAN id), so a changed dataset (a new channel or key) is taken; with none stored, the only one
/// a device can join. A dataset entered by hand for a network the Thread module does not have
/// stays as it is, and with several networks and none stored the person chooses.
pub fn pick<'a>(nets: &'a [ThreadNetwork], stored: Option<&[u8]>) -> Option<&'a ThreadNetwork> {
    match stored {
        Some(d) => {
            let pan = ext_pan_id(d)?;
            nets.iter()
                .find(|n| n.has_dataset && n.ext_pan_id.eq_ignore_ascii_case(&pan))
        }
        None => {
            let mut usable = nets.iter().filter(|n| n.usable());
            match (usable.next(), usable.next()) {
                (Some(only), None) => Some(only),
                _ => None,
            }
        }
    }
}

/// A dataset's extended PAN id (its TLV 2) in hex.
pub fn ext_pan_id(dataset: &[u8]) -> Option<String> {
    let mut i = 0usize;
    while i + 2 <= dataset.len() {
        let (t, len) = (dataset[i], usize::from(dataset[i + 1]));
        let value = dataset.get(i + 2..i + 2 + len)?;
        if t == 2 && len == 8 {
            return Some(value.iter().map(|b| format!("{b:02X}")).collect());
        }
        i += 2 + len;
    }
    None
}

/// An id that goes into a request path as it is.
fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= ID_MAX
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && id != "."
        && id != ".."
}

fn text(j: &Json, key: &str) -> String {
    j.get(key)
        .and_then(Json::as_str)
        .map(|s| super::translate::clip(s.trim(), NAME_MAX))
        .unwrap_or_default()
}

/// `GET /networks`: the networks with an id that can be asked for, at most [`MAX_NETWORKS`].
fn parse_networks(j: &Json) -> Vec<ThreadNetwork> {
    let Some(list) = j.as_array() else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|n| {
            let id = n.get("id").and_then(Json::as_str).filter(|id| safe_id(id))?;
            Some(ThreadNetwork {
                id: id.to_owned(),
                name: text(n, "name"),
                network_name: text(n, "networkName"),
                ext_pan_id: text(n, "extPanId"),
                channel: n.get("channel").and_then(Json::as_u64),
                state: text(n, "state"),
                has_dataset: n.get("hasDataset").and_then(Json::as_bool).unwrap_or(false),
            })
        })
        .take(MAX_NETWORKS)
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Channel 15, extended PAN id 0102030405060708, a network key.
    pub const DATASET: &str = "000300000f02080102030405060708051000112233445566778899aabbccddeeff";

    fn net(id: &str, pan: &str, state: &str, has_dataset: bool) -> ThreadNetwork {
        ThreadNetwork {
            id: id.into(),
            name: format!("Home {id}"),
            network_name: format!("OpenThread-{id}"),
            ext_pan_id: pan.into(),
            channel: Some(15),
            state: state.into(),
            has_dataset,
        }
    }

    #[test]
    fn the_extended_pan_id_is_read_from_a_dataset() {
        let d = crate::compat::hex_decode(DATASET).unwrap();
        assert_eq!(ext_pan_id(&d).as_deref(), Some("0102030405060708"));
        assert_eq!(ext_pan_id(&d[..4]), None);
        assert_eq!(ext_pan_id(&[2, 8, 1, 2]), None);
    }

    #[test]
    fn the_network_is_picked_by_the_stored_dataset_or_as_the_only_one() {
        let d = crate::compat::hex_decode(DATASET).unwrap();
        let a = net("a", "0102030405060708", "leader", true);
        let b = net("b", "1112131415161718", "router", true);
        let off = net("c", "2122232425262728", "disabled", true);
        let empty = net("d", "", "leader", false);
        // None stored: the only usable one.
        assert_eq!(pick(&[a.clone(), off.clone(), empty.clone()], None), Some(&a));
        assert_eq!(pick(&[a.clone(), b.clone()], None), None);
        assert_eq!(pick(&[off.clone(), empty.clone()], None), None);
        assert_eq!(pick(&[], None), None);
        // Stored: the network it is of, even when it is not the only one; lower case matches.
        assert_eq!(pick(&[b.clone(), a.clone()], Some(&d)), Some(&a));
        let lower = net("a", "0102030405060708", "detached", true);
        assert_eq!(pick(std::slice::from_ref(&lower), Some(&d)), Some(&lower));
        // Entered by hand for another border router: kept.
        assert_eq!(pick(std::slice::from_ref(&b), Some(&d)), None);
    }

    #[test]
    fn networks_are_read_as_the_thread_module_lists_them() {
        let j = serde_json::json!([
            {"id": "home", "name": "Home", "state": "leader", "networkName": "OpenThread-1234",
             "extPanId": "0102030405060708", "panId": 4660, "channel": 15, "hasDataset": true},
            {"id": "../x", "name": "Bad", "state": "leader", "hasDataset": true},
            {"name": "No id"},
            {"id": "spare", "state": "disabled", "hasDataset": false},
        ]);
        let nets = parse_networks(&j);
        assert_eq!(nets.len(), 2);
        assert_eq!(
            nets[0],
            ThreadNetwork {
                id: "home".into(),
                name: "Home".into(),
                network_name: "OpenThread-1234".into(),
                ext_pan_id: "0102030405060708".into(),
                channel: Some(15),
                state: "leader".into(),
                has_dataset: true,
            }
        );
        assert!(nets[0].usable());
        assert_eq!(nets[0].text(), "OpenThread-1234 · channel 15");
        assert!(!nets[1].usable());
        assert_eq!(nets[1].title(), "");
        assert!(parse_networks(&serde_json::json!({"id": "x"})).is_empty());
        let many: Vec<Json> = (0..40)
            .map(|i| serde_json::json!({"id": format!("n{i}")}))
            .collect();
        assert_eq!(parse_networks(&Json::Array(many)).len(), MAX_NETWORKS);
    }

    #[test]
    fn ids_that_could_leave_the_path_are_not_asked_for() {
        assert!(safe_id("home"));
        assert!(safe_id("t-1_a.b"));
        for bad in ["", ".", "..", "a/b", "a b", "a?b", "%2e"] {
            assert!(!safe_id(bad), "{bad}");
        }
        assert!(!safe_id(&"x".repeat(ID_MAX + 1)));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn the_socket_is_read_and_its_absence_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let modules = dir.path().join("modules");
        std::fs::create_dir_all(&modules).unwrap();
        let endpoint = modules.join("matter.sock");
        let source = Source::beside(&endpoint.to_string_lossy());
        // Not there yet: nothing, and asked again later.
        assert_eq!(source.networks().await, None);
        let _server = fake_thread_module(&modules.join(SOCKET));
        let nets = source.networks().await.unwrap();
        assert_eq!(nets.len(), 2);
        assert_eq!(nets[0].id, "home");
        let d = source.dataset("home").await.unwrap().unwrap();
        assert_eq!(ext_pan_id(&d).as_deref(), Some("0102030405060708"));
        assert_eq!(source.dataset("new").await, Ok(None));
        assert!(source.dataset("broken").await.is_err());
        assert!(source.dataset("../x").await.is_err());
    }

    /// A Thread module's credentials socket: `home` (with a dataset), `new` (none yet), `broken`
    /// (a dataset that is not one).
    #[cfg(unix)]
    pub fn fake_thread_module(at: &Path) -> tokio::task::JoinHandle<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::UnixListener::bind(at).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match s.read(&mut b).await {
                        Ok(1) => head.push(b[0]),
                        _ => break,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("").to_owned();
                let (status, body) = match path.as_str() {
                    "/networks" => ("200 OK", serde_json::json!([
                        {"id": "home", "name": "Home", "state": "leader", "networkName": "OpenThread-1234",
                         "extPanId": "0102030405060708", "panId": 4660, "channel": 15, "hasDataset": true},
                        {"id": "new", "name": "Garden", "state": "disabled", "networkName": "",
                         "extPanId": "", "channel": 11, "hasDataset": false},
                    ]).to_string()),
                    "/networks/home/node/dataset/active" => ("200 OK", DATASET.to_owned()),
                    "/networks/new/node/dataset/active" => ("204 No Content", String::new()),
                    "/networks/broken/node/dataset/active" => ("200 OK", "0e08".to_owned()),
                    _ => ("404 Not Found", String::new()),
                };
                let answer = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(answer.as_bytes()).await;
            }
        })
    }
}
