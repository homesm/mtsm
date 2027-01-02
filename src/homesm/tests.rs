//! The module role against a test core: this test speaks HomeSM's module protocol to the module
//! running in-process, as HomeSM's core does (hello, snapshots, subscribe, set-up conversations,
//! commands, backup, shutdown). With `MTSM_TEST_CODE` set to the setup code of a matter.js test
//! device on the network (`docs/homesm-module.md`, "Testing"), it also adds that device and
//! controls it.
#![cfg(unix)]

use std::collections::VecDeque;
use std::path::Path;
use std::time::Duration;

use homesm_protocol::{Incoming, rpc};
use serde_json::{Value as Json, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::time::Instant;

use super::{BRANDS, Options, serve};

/// A WebSocket client, just what the test needs: text frames, masked as a client's are.
struct Ws {
    s: UnixStream,
}

impl Ws {
    async fn connect(endpoint: &str) -> Ws {
        let until = Instant::now() + Duration::from_secs(20);
        let mut s = loop {
            match homesm_protocol::transport::connect(endpoint).await {
                Ok(s) => break s,
                Err(e) => {
                    assert!(
                        Instant::now() < until,
                        "the module did not listen on {endpoint}: {e}"
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        };
        s.write_all(
            b"GET / HTTP/1.1\r\nHost: module\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(s.read_u8().await.unwrap());
        }
        assert!(
            head.starts_with(b"HTTP/1.1 101"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        Ws { s }
    }

    async fn frame(&mut self, op: u8, payload: &[u8]) {
        let mask = [0x37u8, 0xfa, 0x21, 0x3d];
        let mut f = vec![0x80 | op];
        let n = payload.len();
        if n < 126 {
            f.push(0x80 | n as u8);
        } else if n < 65_536 {
            f.push(0x80 | 126);
            f.extend((n as u16).to_be_bytes());
        } else {
            f.push(0x80 | 127);
            f.extend((n as u64).to_be_bytes());
        }
        f.extend(mask);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.s.write_all(&f).await.unwrap();
    }

    async fn send(&mut self, text: &str) {
        self.frame(0x1, text.as_bytes()).await;
    }

    async fn recv(&mut self) -> Option<String> {
        let mut message = Vec::new();
        loop {
            let mut h = [0u8; 2];
            self.s.read_exact(&mut h).await.ok()?;
            let (fin, op, masked) = (h[0] & 0x80 != 0, h[0] & 0x0f, h[1] & 0x80 != 0);
            let mut len = u64::from(h[1] & 0x7f);
            if len == 126 {
                len = u64::from(self.s.read_u16().await.ok()?);
            } else if len == 127 {
                len = self.s.read_u64().await.ok()?;
            }
            let mut mask = [0u8; 4];
            if masked {
                self.s.read_exact(&mut mask).await.ok()?;
            }
            let mut payload = vec![0u8; len as usize];
            self.s.read_exact(&mut payload).await.ok()?;
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            match op {
                0x9 => self.frame(0xa, &payload).await,
                0x8 => return None,
                0x0..=0x2 => {
                    message.extend(payload);
                    if fin {
                        return String::from_utf8(message).ok();
                    }
                }
                _ => {}
            }
        }
    }
}

/// The test's side of the protocol: what HomeSM's core does.
struct Core {
    ws: Ws,
    next: u64,
    inbox: VecDeque<(String, Json)>,
}

impl Core {
    async fn connect(endpoint: &str) -> Core {
        Core {
            ws: Ws::connect(endpoint).await,
            next: 1,
            inbox: VecDeque::new(),
        }
    }

    async fn read(&mut self, until: Instant) -> Option<Incoming> {
        let text = tokio::time::timeout_at(until, self.ws.recv()).await.ok()??;
        Some(Incoming::parse(&text).expect("the module sent valid JSON-RPC"))
    }

    /// A request and its answer: the result, or the error.
    async fn call(&mut self, method: &str, params: Json) -> Result<Json, Json> {
        let id = self.next;
        self.next += 1;
        self.ws.send(&rpc::request(id, method, &params)).await;
        let until = Instant::now() + Duration::from_secs(70);
        loop {
            match self.read(until).await {
                Some(Incoming::Response { id: got, result }) if got == id => return Ok(result),
                Some(Incoming::Error { id: Some(got), error }) if got == id => {
                    return Err(serde_json::to_value(error).unwrap());
                }
                Some(Incoming::Notification { method, params }) => self.inbox.push_back((method, params)),
                Some(other) => panic!("unexpected message while waiting for {method}: {other:?}"),
                None => panic!("no answer to {method}"),
            }
        }
    }

    async fn ok(&mut self, method: &str, params: Json) -> Json {
        match self.call(method, params.clone()).await {
            Ok(r) => r,
            Err(e) => panic!("{method} {params} failed: {e}"),
        }
    }

    async fn code(&mut self, method: &str, params: Json) -> i64 {
        match self.call(method, params.clone()).await {
            Ok(r) => panic!("{method} {params} answered {r}"),
            Err(e) => e["code"].as_i64().unwrap(),
        }
    }

    /// The first notification `method` that `matches`, within `secs`.
    async fn wait(&mut self, method: &str, secs: u64, matches: impl Fn(&Json) -> bool) -> Json {
        if let Some(i) = self.inbox.iter().position(|(m, p)| m == method && matches(p)) {
            return self.inbox.remove(i).map(|(_, p)| p).unwrap_or_default();
        }
        let until = Instant::now() + Duration::from_secs(secs);
        loop {
            match self.read(until).await {
                Some(Incoming::Notification { method: m, params }) => {
                    if m == method && matches(&params) {
                        return params;
                    }
                    self.inbox.push_back((m, params));
                    while self.inbox.len() > 4096 {
                        self.inbox.pop_front();
                    }
                }
                Some(other) => panic!("unexpected message while waiting for {method}: {other:?}"),
                None => panic!("no {method} within {secs} s; inbox: {:?}", self.inbox),
            }
        }
    }

    /// The next step of a conversation that moves on by itself.
    async fn updated(&mut self, flow_id: &str, secs: u64, kinds: &[&str]) -> Json {
        let p = self
            .wait("setup.updated", secs, |p| {
                p["flow_id"] == flow_id && kinds.iter().any(|k| p["step"]["kind"] == *k)
            })
            .await;
        p["step"].clone()
    }

    async fn start(&mut self) {
        let hello = self
            .ok(
                "hello",
                json!({"core_version": "0.1.0", "protocols": [1], "catalogue": "2026.11.0"}),
            )
            .await;
        assert_eq!(hello["protocol"], 1);
        self.ok("inventory.snapshot", json!({})).await;
        self.ok("values.snapshot", json!({})).await;
        self.ok("subscribe", json!({})).await;
    }
}

struct Running {
    core: Core,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<i32>,
}

async fn module(dir: &Path) -> Running {
    let endpoint = homesm_protocol::transport::endpoint_for(&dir.join("run"), "matter");
    let data = dir.join("data");
    let args: Vec<String> = ["--endpoint", &endpoint, "--data", &data.to_string_lossy()]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let args = homesm_modkit::Args::parse(&args).unwrap();
    let (stop, stop_rx) = watch::channel(false);
    let task = tokio::spawn(serve(
        args,
        Options {
            udp_port: 0,
            bluetooth: false,
        },
        stop_rx,
    ));
    Running {
        core: Core::connect(&endpoint).await,
        stop,
        task,
    }
}

fn ids(list: &Json, field: &str) -> Vec<String> {
    list.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x[field].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test(flavor = "current_thread")]
async fn the_module_speaks_the_protocol() {
    let dir = tempfile::tempdir().unwrap();
    let Running { mut core, stop, task } = module(dir.path()).await;

    let hello = core
        .ok(
            "hello",
            json!({"core_version": "0.1.0", "protocols": [1], "catalogue": "2026.11.0"}),
        )
        .await;
    let m = &hello["module"];
    assert_eq!(m["id"], "matter");
    assert_eq!(m["name"], "Matter");
    assert_eq!(m["connects"], json!(["matter"]));
    assert_eq!(m["brands"], json!(BRANDS));
    assert_eq!(m["offers"], json!(["setup", "remove", "interview", "refresh"]));
    assert_eq!(
        ids(&m["setup"], "id"),
        [
            "add",
            "network",
            "network_settings",
            "wifi",
            "thread",
            "share",
            "remove_network",
            "reconnect"
        ]
    );
    assert_eq!(m["setup"][0]["purpose"], "add");
    assert_eq!(m["setup"][0]["connects"], "matter");
    assert_eq!(m["setup"][7]["purpose"], "reconnect");
    // No protocol in common: refused with 1006.
    assert_eq!(
        core.code(
            "hello",
            json!({"core_version": "0", "protocols": [9], "catalogue": "x"})
        )
        .await,
        1006
    );

    let inv = core.ok("inventory.snapshot", json!({})).await;
    assert_eq!(inv["devices"], json!([]));
    let cursor = inv["cursor"].clone();
    core.ok("values.snapshot", json!({})).await;
    core.ok("subscribe", json!({"from": cursor})).await;
    let health = core
        .wait("health.changed", 20, |h| {
            h["state"] == "ok" && h["networks"].as_array().is_some_and(|n| n.len() == 1)
        })
        .await;
    let net = &health["networks"][0];
    let first = net["id"].as_str().unwrap().to_owned();
    assert_eq!(first.len(), 16);
    assert_eq!(net["type"], "matter");
    assert_eq!(net["state"], "running");
    assert_eq!(net["backup"], true);
    assert_eq!(net["pairing"], Json::Null, "Matter adds devices by code");
    assert_eq!(net["devices"], 0);
    assert_eq!(
        net["setup"],
        json!(["network_settings", "wifi", "thread", "share"])
    );
    assert!(net["detail"].as_str().unwrap().contains("Bluetooth"));

    // A second network, for a home of its own.
    let step = core.ok("setup.start", json!({"flow": "network"})).await;
    assert_eq!(step["step"]["kind"], "form");
    let flow = step["flow_id"].as_str().unwrap().to_owned();
    let done = core
        .ok(
            "setup.step",
            json!({"flow_id": flow, "input": {"name": "Second home"}}),
        )
        .await;
    assert_eq!(done["step"]["kind"], "done", "{done}");
    let health = core
        .wait("health.changed", 10, |h| {
            h["networks"].as_array().is_some_and(|n| n.len() == 2)
        })
        .await;
    let second = health["networks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["title"] == "Second home")
        .unwrap()
        .clone();
    let second_id = second["id"].as_str().unwrap().to_owned();
    assert!(
        second["setup"]
            .as_array()
            .unwrap()
            .contains(&json!("remove_network"))
    );
    // Adding asks which network now.
    let step = core.ok("setup.start", json!({"flow": "add"})).await;
    assert_eq!(step["step"]["kind"], "choice");
    assert_eq!(ids(&step["step"]["choices"], "id").len(), 2);
    let flow = step["flow_id"].as_str().unwrap().to_owned();
    let form = core
        .ok("setup.step", json!({"flow_id": flow, "input": {"choice": first}}))
        .await;
    assert_eq!(form["step"]["kind"], "form");
    assert_eq!(form["step"]["form"]["required"], json!(["code"]));
    let again = core
        .ok("setup.step", json!({"flow_id": flow, "input": {"code": "12345"}}))
        .await;
    assert_eq!(again["step"]["kind"], "form");
    assert!(
        again["step"]["text"]
            .as_str()
            .unwrap()
            .contains("not a Matter setup code")
    );
    let stopped = core
        .ok("setup.step", json!({"flow_id": flow, "input": {"cancel": true}}))
        .await;
    assert_eq!(stopped["step"]["kind"], "done");
    // Removing the empty network.
    let step = core
        .ok(
            "setup.start",
            json!({"flow": "remove_network", "network": second_id}),
        )
        .await;
    assert_eq!(step["step"]["kind"], "choice");
    let flow = step["flow_id"].as_str().unwrap().to_owned();
    let done = core
        .ok(
            "setup.step",
            json!({"flow_id": flow, "input": {"choice": "remove"}}),
        )
        .await;
    assert_eq!(done["step"]["kind"], "done", "{done}");
    core.wait("health.changed", 10, |h| {
        h["networks"].as_array().is_some_and(|n| n.len() == 1)
    })
    .await;
    // The last one stays.
    let step = core
        .ok("setup.start", json!({"flow": "remove_network", "network": first}))
        .await;
    assert_eq!(step["step"]["kind"], "error");
    assert_eq!(
        core.code(
            "setup.start",
            json!({"flow": "network_settings", "network": "0000000000000001"})
        )
        .await,
        -32602
    );
    assert_eq!(core.code("setup.start", json!({"flow": "nothing"})).await, -32602);

    // Wi-Fi and Thread for devices added over Bluetooth.
    let step = core
        .ok("setup.start", json!({"flow": "wifi", "network": first}))
        .await;
    let flow = step["flow_id"].as_str().unwrap().to_owned();
    let done = core
        .ok(
            "setup.step",
            json!({"flow_id": flow, "input": {"ssid": "Home", "password": "secret-words"}}),
        )
        .await;
    assert_eq!(done["step"]["kind"], "done");
    let step = core
        .ok("setup.start", json!({"flow": "wifi", "network": first}))
        .await;
    assert_eq!(step["step"]["form"]["properties"]["ssid"]["default"], "Home");
    let step = core
        .ok("setup.start", json!({"flow": "thread", "network": first}))
        .await;
    let flow = step["flow_id"].as_str().unwrap().to_owned();
    let again = core
        .ok(
            "setup.step",
            json!({"flow_id": flow, "input": {"dataset": "0e08"}}),
        )
        .await;
    assert_eq!(again["step"]["kind"], "form");
    let dataset = "000300000f02080102030405060708051000112233445566778899aabbccddeeff";
    let done = core
        .ok(
            "setup.step",
            json!({"flow_id": flow, "input": {"dataset": dataset}}),
        )
        .await;
    assert_eq!(done["step"]["kind"], "done", "{done}");
    // The network's name.
    let step = core
        .ok(
            "setup.start",
            json!({"flow": "network_settings", "network": first}),
        )
        .await;
    let flow = step["flow_id"].as_str().unwrap().to_owned();
    let done = core
        .ok("setup.step", json!({"flow_id": flow, "input": {"name": "Home"}}))
        .await;
    assert_eq!(done["step"]["kind"], "done", "{done}");
    core.wait("health.changed", 10, |h| h["networks"][0]["title"] == "Home")
        .await;

    // Devices that are not there.
    let nobody = format!("{first}-0000000000000099");
    let reconnect = core.ok("setup.start", json!({"flow": "reconnect"})).await;
    assert_eq!(reconnect["step"]["kind"], "error");
    assert_eq!(
        core.code("setup.start", json!({"flow": "reconnect", "device": nobody}))
            .await,
        1001
    );
    let command = json!({"op": "op_x", "device": nobody, "part": "ep1", "capability": "onoff", "command": "turn_on",
                         "deadline_ms": 5000, "cause": {"by": "person"}});
    assert_eq!(core.code("command", command).await, 1001);
    assert_eq!(core.code("device.refresh", json!({"device": nobody})).await, 1001);
    assert_eq!(core.code("device.remove", json!({"device": nobody})).await, 1001);
    assert_eq!(
        core.code("operation.start", json!({"op": "op_p", "kind": "pairing_window"}))
            .await,
        1002
    );

    // A backup: a consistent copy of the database.
    let folder = dir.path().join("backup");
    let backup = core
        .ok("backup", json!({"folder": folder.to_string_lossy()}))
        .await;
    let file = &backup["files"][0];
    assert_eq!(file["path"], "mtsm.sqlite");
    assert_eq!(file["sha256"].as_str().unwrap().len(), 64);
    let bytes = std::fs::read(folder.join("mtsm.sqlite")).unwrap();
    assert_eq!(file["bytes"].as_u64(), Some(bytes.len() as u64));
    crate::check_backup(&bytes).unwrap();

    core.ok("shutdown", json!({"reason": "stop"})).await;
    let code = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code, 0);
    drop(stop);

    // The networks and credentials are kept: a new start has the same network.
    let Running { mut core, stop, task } = module(dir.path()).await;
    core.start().await;
    let health = core.wait("health.changed", 20, |h| h["state"] == "ok").await;
    assert_eq!(health["networks"][0]["id"], first.as_str());
    assert_eq!(health["networks"][0]["title"], "Home");
    // Standard input closing (the core gone) stops it as well.
    stop.send(true).unwrap();
    let code = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code, 0);
}

/// The Thread module's networks are offered in the `thread` conversation (its socket beside the
/// module's endpoint), and the dataset of the one chosen is stored for new devices.
#[tokio::test(flavor = "current_thread")]
async fn the_thread_network_comes_from_the_thread_module() {
    let dir = tempfile::tempdir().unwrap();
    let modules = dir.path().join("run").join("modules");
    std::fs::create_dir_all(&modules).unwrap();
    let _thread = super::thread::tests::fake_thread_module(&modules.join(super::thread::SOCKET));
    let Running { mut core, stop, task } = module(dir.path()).await;
    core.start().await;

    let step = core.ok("setup.start", json!({"flow": "thread"})).await;
    let flow = step["flow_id"].as_str().unwrap().to_owned();
    assert_eq!(step["step"]["kind"], "choice", "{step}");
    // The network without credentials is not offered.
    assert_eq!(ids(&step["step"]["choices"], "id"), ["net:home", "by_hand"]);
    assert_eq!(step["step"]["choices"][0]["title"], "Home");
    assert_eq!(step["step"]["choices"][0]["text"], "OpenThread-1234 · channel 15");
    assert!(
        step["step"]["text"]
            .as_str()
            .unwrap()
            .contains("None is chosen yet.")
    );
    let done = core
        .ok(
            "setup.step",
            json!({"flow_id": flow, "input": {"choice": "net:home"}}),
        )
        .await;
    assert_eq!(done["step"]["kind"], "done", "{done}");
    assert_eq!(done["step"]["text"], "New Thread devices join “Home”.");

    // Again: the chosen one is named, it can be forgotten, or a dataset entered by hand.
    let step = core.ok("setup.start", json!({"flow": "thread"})).await;
    let flow = step["flow_id"].as_str().unwrap().to_owned();
    assert!(
        step["step"]["text"].as_str().unwrap().contains("Now: “Home”."),
        "{step}"
    );
    assert_eq!(
        ids(&step["step"]["choices"], "id"),
        ["net:home", "by_hand", "forget"]
    );
    let form = core
        .ok(
            "setup.step",
            json!({"flow_id": flow, "input": {"choice": "by_hand"}}),
        )
        .await;
    assert_eq!(form["step"]["kind"], "form", "{form}");
    assert!(
        form["step"]["text"]
            .as_str()
            .unwrap()
            .contains("A dataset is set.")
    );
    let done = core
        .ok("setup.step", json!({"flow_id": flow, "input": {"dataset": ""}}))
        .await;
    assert_eq!(done["step"]["text"], "No Thread network is given to new devices.");
    let step = core.ok("setup.start", json!({"flow": "thread"})).await;
    assert_eq!(ids(&step["step"]["choices"], "id"), ["net:home", "by_hand"]);

    core.ok("shutdown", json!({"reason": "stop"})).await;
    let code = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code, 0);
    drop(stop);
}

/// How an operation ended.
async fn ended(core: &mut Core, op: &str) -> Json {
    core.wait("operation.updated", 10, |o| {
        o["op"] == op && o["state"] != "running"
    })
    .await
}

/// The core stops, starts and restarts a network: a stopped one keeps its devices, refuses what
/// needs them with 1006, and stays stopped when the module starts again.
#[tokio::test(flavor = "current_thread")]
async fn a_network_is_stopped_started_and_restarted() {
    use mtsm_stack::Storage as _;
    let dir = tempfile::tempdir().unwrap();
    let Running { mut core, stop, task } = module(dir.path()).await;
    core.start().await;
    let health = core.wait("health.changed", 20, |h| h["state"] == "ok").await;
    let net = health["networks"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(health["networks"][0]["control"], true);
    core.ok("shutdown", json!({})).await;
    tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .unwrap()
        .unwrap();
    drop(stop);

    // A device on it, as stored: the test device, which is not on the network.
    let (db, _) = crate::storage::Db::open(&dir.path().join("data")).unwrap();
    let mut node = super::translate::tests::test_device();
    node.network = super::translate::parse_network(&net).unwrap();
    db.save_node(node.node_id, node.encode());
    db.flush();
    drop(db);
    let device = super::translate::device_id(node.network, node.node_id);

    let Running { mut core, stop, task } = module(dir.path()).await;
    core.start().await;
    let inv = core.ok("inventory.snapshot", json!({})).await;
    assert_eq!(ids(&inv["devices"], "device"), std::slice::from_ref(&device));
    let control = |op: &str, kind: &str, network: Option<&str>| {
        let mut p = json!({"op": op, "kind": kind, "cause": {"by": "person"}});
        if let Some(n) = network {
            p["options"] = json!({"network": n});
        }
        p
    };

    // Stopped.
    core.ok("operation.start", control("op_1", "network_stop", Some(&net)))
        .await;
    let end = ended(&mut core, "op_1").await;
    assert_eq!(end["state"], "done", "{end}");
    assert!(end["evidence"].as_str().unwrap().contains("is stopped"), "{end}");
    let health = core
        .wait("health.changed", 10, |h| h["networks"][0]["state"] == "stopped")
        .await;
    assert_eq!(health["state"], "ok", "a stopped network leaves the module ok");
    assert_eq!(
        health["networks"][0]["setup"],
        json!(["network_settings", "wifi", "thread"])
    );
    // Again: as asked already; without the network's id, the only one.
    core.ok("operation.start", control("op_2", "network_stop", None))
        .await;
    let end = ended(&mut core, "op_2").await;
    assert_eq!(end["evidence"], "The Matter network was stopped already.");
    // What needs its devices waits for its start.
    let command = json!({"op": "op_c", "device": device, "part": "ep1", "capability": "onoff", "command": "turn_on",
                         "deadline_ms": 5000, "cause": {"by": "person"}});
    assert_eq!(core.code("command", command).await, 1006);
    assert_eq!(core.code("device.refresh", json!({"device": device})).await, 1006);
    assert_eq!(core.code("device.remove", json!({"device": device})).await, 1006);
    assert_eq!(
        core.code(
            "operation.start",
            json!({"op": "op_i", "kind": "interview", "device": device})
        )
        .await,
        1006
    );
    let step = core.ok("setup.start", json!({"flow": "add"})).await;
    assert_eq!(step["step"]["kind"], "error", "{step}");
    assert_eq!(step["step"]["title"], "The network is stopped");
    let step = core
        .ok("setup.start", json!({"flow": "share", "device": device}))
        .await;
    assert_eq!(step["step"]["title"], "The network is stopped", "{step}");
    // Networks it does not have.
    assert_eq!(
        core.code(
            "operation.start",
            control("op_3", "network_start", Some("0000000000000001"))
        )
        .await,
        1001
    );

    // It stays stopped when the module starts again.
    core.ok("shutdown", json!({})).await;
    tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .unwrap()
        .unwrap();
    drop(stop);
    let Running { mut core, stop, task } = module(dir.path()).await;
    core.start().await;
    core.wait("health.changed", 20, |h| h["networks"][0]["state"] == "stopped")
        .await;
    assert_eq!(core.code("device.refresh", json!({"device": device})).await, 1006);

    // Started, restarted, and a stopped one restarted is started.
    core.ok("operation.start", control("op_4", "network_start", Some(&net)))
        .await;
    let end = ended(&mut core, "op_4").await;
    assert_eq!(end["state"], "done", "{end}");
    let health = core
        .wait("health.changed", 10, |h| h["networks"][0]["state"] == "running")
        .await;
    assert!(
        health["networks"][0]["setup"]
            .as_array()
            .unwrap()
            .contains(&json!("share"))
    );
    assert!(
        core.ok("device.refresh", json!({"device": device}))
            .await
            .is_object()
    );
    core.ok("operation.start", control("op_5", "network_start", Some(&net)))
        .await;
    assert_eq!(
        ended(&mut core, "op_5").await["evidence"],
        "The Matter network runs already."
    );
    core.ok("operation.start", control("op_6", "network_restart", Some(&net)))
        .await;
    let end = ended(&mut core, "op_6").await;
    assert_eq!(
        end["evidence"],
        "The Matter network was restarted: its devices are being reached again."
    );
    core.ok("operation.start", control("op_7", "network_stop", Some(&net)))
        .await;
    ended(&mut core, "op_7").await;
    core.ok("operation.start", control("op_8", "network_restart", Some(&net)))
        .await;
    let end = ended(&mut core, "op_8").await;
    assert_eq!(end["state"], "done", "{end}");
    core.wait("health.changed", 10, |h| {
        h["networks"][0]["state"] == "running" && h["networks"][0]["control"] == true
    })
    .await;

    // With several networks, the network is named.
    let step = core.ok("setup.start", json!({"flow": "network"})).await;
    let flow = step["flow_id"].as_str().unwrap().to_owned();
    core.ok(
        "setup.step",
        json!({"flow_id": flow, "input": {"name": "Second home"}}),
    )
    .await;
    assert_eq!(
        core.code("operation.start", control("op_9", "network_stop", None))
            .await,
        1003
    );

    core.ok("shutdown", json!({})).await;
    let code = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code, 0);
    drop(stop);
}

/// Adds the matter.js test device whose setup code is in `MTSM_TEST_CODE`, controls it and
/// removes it again. Skipped without it.
#[tokio::test(flavor = "current_thread")]
async fn adds_and_controls_a_test_device() {
    let Ok(code) = std::env::var("MTSM_TEST_CODE") else {
        eprintln!("MTSM_TEST_CODE is not set: no test device to add");
        return;
    };
    if std::env::var("MTSM_TEST_LOG").is_ok() {
        homesm_modkit::init_logging("matter");
    }
    let keep = std::env::var("MTSM_TEST_KEEP").ok();
    let tmp = tempfile::tempdir().unwrap();
    let dir = keep
        .as_ref()
        .map_or_else(|| tmp.path().to_owned(), std::path::PathBuf::from);
    let Running { mut core, stop, task } = module(&dir).await;
    core.start().await;
    core.wait("health.changed", 20, |h| h["state"] == "ok").await;

    // Adding it by its code, with a name.
    let step = core.ok("setup.start", json!({"flow": "add"})).await;
    assert_eq!(step["step"]["kind"], "form", "{step}");
    let flow = step["flow_id"].as_str().unwrap().to_owned();
    let progress = core
        .ok(
            "setup.step",
            json!({"flow_id": flow, "input": {"code": code, "name": "Test lamp"}}),
        )
        .await;
    assert_eq!(progress["step"]["kind"], "progress", "{progress}");
    let started = Instant::now();
    let end = core.updated(&flow, 240, &["done", "error"]).await;
    assert_eq!(end["kind"], "done", "{end}");
    eprintln!(
        "added in {:.1} s: {}",
        started.elapsed().as_secs_f64(),
        end["text"]
    );
    let device = end["device"].as_str().unwrap().to_owned();
    let added = core
        .wait("inventory.changed", 10, |p| {
            p["added"]
                .as_array()
                .is_some_and(|a| a.iter().any(|d| d["device"] == device.as_str()))
        })
        .await;
    let d = added["added"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device"] == device.as_str())
        .unwrap()
        .clone();
    eprintln!("device: {d}");
    assert_eq!(d["suggested_name"], "Test lamp");
    assert_eq!(d["model"], "mtsm test device");
    assert_eq!(d["maker"], "matter.js test");
    assert_eq!(d["kind"], "light");
    assert_eq!(d["identifiers"][0]["scheme"], "matter_node");
    let caps = |part: &str| -> Vec<String> {
        let p = d["parts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["part"] == part)
            .unwrap();
        ids(&p["capabilities"], "capability")
    };
    assert!(
        caps("ep1").starts_with(&["onoff".to_owned(), "level".to_owned()]),
        "{:?}",
        caps("ep1")
    );
    assert!(caps("ep2").contains(&"temperature_measurement".to_owned()));
    assert!(caps("ep3").contains(&"window_covering".to_owned()));
    assert!(caps("ep4").contains(&"onoff".to_owned()));

    // Switching the light: confirmed by its report.
    let command = |op: &str, part: &str, cap: &str, command: &str, args: Json| {
        json!({"op": op, "device": device, "part": part, "capability": cap, "command": command, "args": args,
               "deadline_ms": 10000, "cause": {"by": "person"}})
    };
    for (op, cmd, args) in [
        ("op_on", "turn_on", json!({})),
        ("op_off", "turn_off", json!({})),
        ("op_on2", "turn_on", json!({})),
    ] {
        let accepted = core.ok("command", command(op, "ep1", "onoff", cmd, args)).await;
        assert_eq!(accepted["accepted"], true);
        let outcome = core
            .wait("operation.updated", 15, |o| {
                o["op"] == op && o["state"] != "running"
            })
            .await;
        assert_eq!(outcome["state"], "confirmed", "{outcome}");
        eprintln!("{cmd}: {}", outcome["evidence"]);
    }
    core.wait("values.changed", 10, |v| {
        v["readings"].as_array().is_some_and(|r| {
            r.iter()
                .any(|r| r["part"] == "ep1" && r["value"] == "on" && r["data"] == true)
        })
    })
    .await;
    let accepted = core
        .ok(
            "command",
            command("op_level", "ep1", "level", "set_level", json!({"level": 40})),
        )
        .await;
    assert_eq!(accepted["accepted"], true);
    let outcome = core
        .wait("operation.updated", 15, |o| o["op"] == "op_level")
        .await;
    assert_eq!(outcome["state"], "confirmed", "{outcome}");
    let accepted = core
        .ok(
            "command",
            command(
                "op_cover",
                "ep3",
                "window_covering",
                "set_position",
                json!({"position": 30}),
            ),
        )
        .await;
    assert_eq!(accepted["accepted"], true);
    let outcome = core
        .wait("operation.updated", 15, |o| o["op"] == "op_cover")
        .await;
    assert!(
        outcome["state"] == "confirmed" || outcome["state"] == "sent",
        "{outcome}"
    );
    eprintln!("set_position: {} ({})", outcome["state"], outcome["evidence"]);
    // Refused at once.
    assert_eq!(
        core.code(
            "command",
            command("op_bad", "ep1", "level", "set_level", json!({"level": 140}))
        )
        .await,
        1003
    );
    assert_eq!(
        core.code("command", command("op_no", "ep2", "onoff", "turn_on", json!({})))
            .await,
        1002
    );

    // The temperature sensor's readings.
    let temp = core
        .wait("values.changed", 30, |v| {
            v["readings"].as_array().is_some_and(|r| {
                r.iter()
                    .any(|r| r["capability"] == "temperature_measurement" && r["data"].is_number())
            })
        })
        .await;
    eprintln!("temperature: {temp}");
    let snapshot = core.ok("values.snapshot", json!({"devices": [device]})).await;
    assert!(
        snapshot["readings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["capability"] == "temperature_measurement")
    );
    assert!(
        core.ok("device.refresh", json!({"device": device}))
            .await
            .is_object()
    );

    // Its network stopped: offline, and commands wait for the start; started and restarted, it
    // answers again.
    let net = device.split('-').next().unwrap().to_owned();
    let control = |op: &str, kind: &str| json!({"op": op, "kind": kind, "options": {"network": net}, "cause": {"by": "person"}});
    let availability = |p: &Json, a: &str| {
        p["updated"].as_array().is_some_and(|u| {
            u.iter()
                .any(|d| d["device"] == device.as_str() && d["availability"] == a)
        })
    };
    core.ok("operation.start", control("op_stop", "network_stop"))
        .await;
    assert_eq!(ended(&mut core, "op_stop").await["state"], "done");
    core.wait("inventory.changed", 10, |p| availability(p, "offline"))
        .await;
    assert_eq!(
        core.code("command", command("op_s", "ep1", "onoff", "turn_off", json!({})))
            .await,
        1006
    );
    core.ok("operation.start", control("op_start", "network_start"))
        .await;
    assert_eq!(ended(&mut core, "op_start").await["state"], "done");
    let started = Instant::now();
    core.wait("inventory.changed", 60, |p| availability(p, "online"))
        .await;
    eprintln!(
        "online {:.1} s after the network started",
        started.elapsed().as_secs_f64()
    );
    core.ok("operation.start", control("op_restart", "network_restart"))
        .await;
    assert_eq!(ended(&mut core, "op_restart").await["state"], "done");
    tokio::time::sleep(Duration::from_secs(3)).await;
    core.ok(
        "command",
        command("op_after", "ep1", "onoff", "turn_off", json!({})),
    )
    .await;
    let outcome = core
        .wait("operation.updated", 15, |o| {
            o["op"] == "op_after" && o["state"] != "running"
        })
        .await;
    assert_eq!(outcome["state"], "confirmed", "{outcome}");

    if keep.is_some() {
        eprintln!("keeping the device in {}", dir.display());
        core.ok("shutdown", json!({})).await;
    } else {
        core.ok("device.remove", json!({"device": device})).await;
        core.wait("inventory.changed", 10, |p| {
            p["removed"]
                .as_array()
                .is_some_and(|r| r.contains(&json!(device)))
        })
        .await;
        core.ok("shutdown", json!({})).await;
    }
    let code = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code, 0);
    drop(stop);
}
