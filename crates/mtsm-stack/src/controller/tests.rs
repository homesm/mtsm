//! The controller without a real device: silent sockets stand for devices that do not answer,
//! and a second stack with the same session keys for one that does.

use std::net::UdpSocket;

use super::*;
use crate::exchange::{NewSecureSession, StackParts};
use crate::session::SessionKind;

/// Storage that keeps what it was told.
#[derive(Default)]
struct Kept {
    nodes: Mutex<HashMap<u64, Vec<u8>>>,
    fabrics: Mutex<Vec<u64>>,
    node_writes: std::sync::atomic::AtomicUsize,
    full: std::sync::atomic::AtomicBool,
}

impl Kept {
    /// The answer to a write: refused while the disk is full.
    fn answer(&self) -> Saved {
        let (tx, rx) = oneshot::channel();
        let full = self.full.load(std::sync::atomic::Ordering::Relaxed);
        let _ = tx.send(if full { Err("disk full".into()) } else { Ok(()) });
        rx
    }
}

impl Storage for Kept {
    fn save_fabric(&self, network_id: u64, _: &FabricRecord) -> Saved {
        self.fabrics.lock().unwrap().push(network_id);
        self.answer()
    }
    fn delete_fabric(&self, _: u64) {}
    fn save_node(&self, node_id: u64, record: Vec<u8>) -> Saved {
        self.node_writes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.nodes.lock().unwrap().insert(node_id, record);
        self.answer()
    }
    fn delete_node(&self, node_id: u64) {
        self.nodes.lock().unwrap().remove(&node_id);
    }
    fn save_setting(&self, _: &str, _: Option<Vec<u8>>) {}
}

/// An address nobody answers at, and the socket that keeps it.
fn silent() -> (UdpSocket, SocketAddr) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_nonblocking(true).unwrap();
    let a = s.local_addr().unwrap();
    (s, a)
}

/// A controller with one network and these nodes on it.
async fn controller(nodes: Vec<Node>) -> (Controller, Arc<Kept>) {
    let fabric = Fabric::create(DEFAULT_ADMIN_VENDOR_ID, "test", "Matter").unwrap();
    let kept = Arc::new(Kept::default());
    let restored = Restored {
        nodes: nodes
            .into_iter()
            .map(|mut n| {
                n.network = fabric.network_id();
                kept.nodes.lock().unwrap().insert(n.node_id, n.encode());
                n.encode()
            })
            .collect(),
        fabrics: vec![fabric.record],
        ..Restored::default()
    };
    let c = Controller::start(ControllerConfig::default(), kept.clone(), restored, None)
        .await
        .unwrap();
    (c, kept)
}

/// The two ends of one secure session between the controller's stack and `peer` at `at`.
fn session(c: &Controller, node_id: u64, at: SocketAddr, peer: Option<&Stack>) -> SessionKey {
    let end = |ours: bool, channel: SocketAddr| NewSecureSession {
        kind: SessionKind::Case,
        local_session_id: if ours { 1000 } else { 2000 },
        peer_session_id: if ours { 2000 } else { 1000 },
        i2r: [1; 16],
        r2i: [2; 16],
        attestation_challenge: [3; 16],
        local_node_id: if ours { CONTROLLER_NODE_ID } else { node_id },
        peer_node_id: if ours { node_id } else { CONTROLLER_NODE_ID },
        fabric_index: None,
        channel: Channel::Udp(channel),
        peer_params: SessionParams::default(),
        initiator: ours,
        resumption: None,
    };
    if let Some(p) = peer {
        let us = SocketAddr::from(([127, 0, 0, 1], c.stack().local_port().unwrap()));
        p.add_secure(end(false, us)).unwrap();
    }
    c.stack().add_secure(end(true, at)).unwrap()
}

#[tokio::test]
async fn a_dropped_handshake_frees_its_place() {
    let StackParts { stack, .. } = Stack::start(0).await.unwrap();
    let fabric = Fabric::create(DEFAULT_ADMIN_VENDOR_ID, "test", "Matter").unwrap();
    let (_s, at) = silent();
    for _ in 0..crate::exchange::MAX_UNSECURED_SESSIONS {
        let pase = crate::pase::establish(&stack, Channel::Udp(at), 20_202_021);
        assert!(
            tokio::time::timeout(Duration::from_millis(5), pase)
                .await
                .is_err()
        );
        let case = crate::case::establish(&stack, &fabric, Channel::Udp(at), 1, None);
        let r = tokio::time::timeout(Duration::from_millis(5), case).await;
        assert!(r.is_err(), "{:?}", r.map(|r| r.map(|_| ())));
    }
    assert!(
        stack
            .new_unsecured(Channel::Udp(at), SessionParams::default())
            .is_ok()
    );
}

#[tokio::test]
async fn a_dropped_commissioning_closes_its_session() {
    let (c, _) = controller(Vec::new()).await;
    let (_s, at) = silent();
    let pase = session(&c, 7, at, None);
    let fabric = c.fabrics()[0].clone();
    let run = c.commission_on(pase, false, None, fabric, 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), run)
            .await
            .is_err()
    );
    assert!(!c.stack().is_open(pase));
}

#[tokio::test(start_paused = true)]
async fn a_removal_goes_on_when_its_caller_is_gone() {
    let (_s, at) = silent();
    let mut node = Node::new(7, 0);
    node.note_address(at);
    node.fabric_index = Some(1);
    let (c, kept) = controller(vec![node]).await;
    let s = session(&c, 7, at, None);
    c.lock().get_mut(&7).unwrap().session = Some(s);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), c.remove_node(7))
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(kept.nodes.lock().unwrap().is_empty());
    assert!(c.lock().is_empty());
}

#[tokio::test]
async fn nodes_wait_for_a_free_handshake() {
    let (_s, at) = silent();
    let nodes = (1..=40)
        .map(|id| {
            let mut n = Node::new(id, 0);
            n.note_address(at);
            n
        })
        .collect();
    let (c, _) = controller(nodes).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for id in c.node_ids() {
        let st = c.node_status(id).unwrap();
        assert_eq!((st.failures, st.last_error), (0, None), "node {id}");
    }
    // A person can add a device meanwhile.
    assert!(
        c.stack()
            .new_unsecured(Channel::Udp(at), SessionParams::default())
            .is_ok()
    );
}

/// An announcement of node `id` at these addresses.
fn announced(c: &Controller, id: u64, addresses: Vec<SocketAddr>) -> mtsm_discovery::mdns::OperationalNode {
    mtsm_discovery::mdns::OperationalNode {
        compressed_fabric_id: c.primary_network(),
        node_id: id,
        host: "host.local".into(),
        port: 5540,
        addresses,
        sii: Some(3_600_000),
        sai: Some(3_600_000),
        sat: None,
        tcp: 0,
        icd: false,
        ttl: 120,
    }
}

/// How many datagrams arrived at a silent address.
fn arrived(s: &UdpSocket) -> usize {
    let mut buf = [0u8; 1600];
    std::iter::from_fn(|| s.recv_from(&mut buf).ok()).count()
}

#[tokio::test]
async fn an_announcement_alone_moves_no_session() {
    let peer = Stack::start(0).await.unwrap().stack;
    let at = SocketAddr::from(([127, 0, 0, 1], peer.local_port().unwrap()));
    let (c, _) = controller(Vec::new()).await;
    let mut node = Node::new(7, 0);
    node.network = c.primary_network();
    node.note_address(at);
    let mut entry = new_entry(node);
    let s = session(&c, 7, at, Some(&peer));
    entry.session = Some(s);
    entry.state = ConnState::Subscribing;
    c.lock().insert(7, entry);
    let (elsewhere, forged) = silent();
    c.on_announced(&announced(&c, 7, vec![forged]));
    assert_eq!(c.stack().session_info(s).unwrap().channel, Channel::Udp(at));
    // What is sent goes to the device; it answers, and the announced address is forgotten.
    let ex = c.stack().exchange(s).unwrap();
    ex.send(1, 1, &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    ex.send(1, 1, &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(arrived(&elsewhere), 0);
    // The address it last answered at stays the first one to try.
    assert_eq!(
        c.with_node(7, |n, _| n.addresses.clone()).unwrap(),
        vec![at, forged]
    );
}

#[tokio::test]
async fn a_session_follows_a_device_that_answers_at_its_new_address() {
    let peer = Stack::start(0).await.unwrap().stack;
    let new = SocketAddr::from(([127, 0, 0, 1], peer.local_port().unwrap()));
    let (c, _) = controller(Vec::new()).await;
    let (_gone, old) = silent();
    let mut node = Node::new(7, 0);
    node.network = c.primary_network();
    let mut entry = new_entry(node);
    let s = session(&c, 7, old, Some(&peer));
    entry.session = Some(s);
    entry.state = ConnState::Subscribing;
    c.lock().insert(7, entry);
    c.on_announced(&announced(&c, 7, vec![new]));
    assert_eq!(c.stack().session_info(s).unwrap().channel, Channel::Udp(old));
    let ex = c.stack().exchange(s).unwrap();
    ex.send(1, 1, &[]).unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(c.stack().session_info(s).unwrap().channel, Channel::Udp(new));
}

#[tokio::test(start_paused = true)]
async fn a_handshake_ends_whatever_waiting_times_are_announced() {
    let (c, _) = controller(Vec::new()).await;
    let (_s, at) = silent();
    let params = SessionParams {
        idle_interval_ms: Some(3_600_000),
        active_interval_ms: Some(3_600_000),
        ..SessionParams::default()
    };
    let fabric = c.fabrics()[0].clone();
    let began = tokio::time::Instant::now();
    let r = crate::case::establish(c.stack(), &fabric, Channel::Udp(at), 7, Some(params)).await;
    assert!(r.is_err());
    assert!(
        began.elapsed() <= Duration::from_secs(61),
        "{:?}",
        began.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn an_address_announced_while_connecting_is_tried() {
    let (_dead, old) = silent();
    let mut node = Node::new(7, 0);
    node.note_address(old);
    let (c, _) = controller(vec![node]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(c.node_status(7).unwrap().state, ConnState::Connecting);
    let (alive, new) = silent();
    c.on_announced(&announced(&c, 7, vec![new]));
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(arrived(&alive) > 0);
}

/// One chunk of a report: On/Off of endpoint 1 is `on` in version `version`; `more` follows.
fn chunk(on: bool, version: u32, more: bool) -> Vec<u8> {
    use mtsm_tlv::{Tag, Writer, ctx};
    let mut w = Writer::new();
    w.start_struct(Tag::Anonymous).uint(ctx(0), 99);
    w.start_array(ctx(1)).start_struct(Tag::Anonymous);
    w.start_struct(ctx(1)).uint(ctx(0), u64::from(version));
    w.start_list(ctx(1))
        .uint(ctx(2), 1)
        .uint(ctx(3), 6)
        .uint(ctx(4), 0)
        .end();
    w.bool(ctx(2), on).end().end().end();
    w.bool(ctx(3), more).uint(ctx(255), 12).end();
    w.into_bytes()
}

/// A node (7) whose On/Off is off in version 5, its session, and the device's end of it.
async fn on_off_device() -> (Controller, SessionKey, StackParts, SessionKey) {
    let device = Stack::start(0).await.unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], device.stack.local_port().unwrap()));
    let (c, _) = controller(Vec::new()).await;
    let mut node = Node::new(7, 0);
    node.network = c.primary_network();
    node.attributes.insert((1, 6, 0), Value::Bool(false));
    node.data_versions.insert((1, 6), 5);
    let s = session(&c, 7, at, Some(&device.stack));
    let mut entry = new_entry(node);
    entry.session = Some(s);
    entry.subscription = Some(im::Subscription {
        id: 99,
        max_interval_s: 60,
    });
    c.lock().insert(7, entry);
    (c, s, device, SessionKey::Secure(2000))
}

/// What a report that broke after its first chunk must leave: the change is announced, and the
/// next subscription asks for the whole cluster again.
fn broken_report_is_told(c: &Controller, events: &mut broadcast::Receiver<ControllerEvent>) {
    let versions = c.with_node(7, |n, _| n.data_versions.clone()).unwrap();
    assert!(versions.is_empty(), "{versions:?}");
    let told = std::iter::from_fn(|| events.try_recv().ok()).any(|e| {
        matches!(
            e,
            ControllerEvent::Attribute {
                value: Some(Value::Bool(true)),
                ..
            }
        )
    });
    assert!(told);
}

#[tokio::test]
async fn a_subscription_that_breaks_half_way_keeps_no_versions() {
    let (c, s, mut device, theirs) = on_off_device().await;
    let mut events = c.events();
    let answer = tokio::spawn(async move {
        let mut ex = device.incoming.recv().await.unwrap();
        ex.take_first().unwrap();
        ex.send(1, mtsm_proto::im::opcode::REPORT_DATA, &chunk(true, 6, true))
            .unwrap();
        ex.recv(Duration::from_secs(5)).await.unwrap();
        device.stack.close(theirs, true);
    });
    assert!(c.subscribe(7, s, false).await.is_err());
    answer.await.unwrap();
    broken_report_is_told(&c, &mut events);
}

#[tokio::test]
async fn a_report_that_breaks_half_way_keeps_no_versions() {
    let (c, _, device, theirs) = on_off_device().await;
    let mut events = c.events();
    let mut ex = device.stack.exchange(theirs).unwrap();
    ex.send(1, mtsm_proto::im::opcode::REPORT_DATA, &chunk(true, 6, true))
        .unwrap();
    ex.recv(Duration::from_secs(5)).await.unwrap();
    device.stack.close(theirs, true);
    tokio::time::sleep(Duration::from_millis(200)).await;
    broken_report_is_told(&c, &mut events);
}

#[tokio::test]
async fn a_report_tells_where_the_device_answers() {
    let (c, _, device, theirs) = on_off_device().await;
    let at = SocketAddr::from(([127, 0, 0, 1], device.stack.local_port().unwrap()));
    let (_s, old) = silent();
    c.lock().get_mut(&7).unwrap().node.note_address(old);
    let mut ex = device.stack.exchange(theirs).unwrap();
    ex.send(1, mtsm_proto::im::opcode::REPORT_DATA, &chunk(true, 6, false))
        .unwrap();
    ex.recv(Duration::from_secs(5)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (addresses, versions) = c
        .with_node(7, |n, _| (n.addresses.clone(), n.data_versions.clone()))
        .unwrap();
    assert_eq!(addresses, vec![at, old]);
    assert_eq!(versions, BTreeMap::from([((1, 6), 6)]));
}

#[tokio::test(start_paused = true)]
async fn values_are_written_hourly_and_events_within_minutes() {
    let (c, kept) = controller(Vec::new()).await;
    let mut node = Node::new(7, 0);
    node.network = c.primary_network();
    c.lock().insert(7, new_entry(node));
    let writes = || kept.node_writes.load(std::sync::atomic::Ordering::Relaxed);
    let value = |n: u64| Change::Attribute {
        key: (1, 0x90, 8),
        value: Some(Value::UInt(n)),
    };
    for n in 0..350 {
        c.publish(7, vec![value(n)], true);
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    assert_eq!(writes(), 0);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(writes(), 1);
    // The number of an event is kept sooner, so that a power cut does not bring the event back.
    let event = NodeEvent {
        endpoint: 1,
        cluster: 0x3b,
        event: 1,
        number: 5,
        priority: 1,
        timestamp_ms: 0,
        epoch: false,
        data: None,
    };
    c.publish(7, vec![value(1)], true);
    c.publish(7, vec![Change::Event(event)], true);
    tokio::time::sleep(Duration::from_secs(301)).await;
    assert_eq!(writes(), 2);
    tokio::time::sleep(Duration::from_secs(7200)).await;
    assert_eq!(writes(), 2);
}

#[test]
fn a_device_that_ends_every_subscription_gets_longer_pauses() {
    let mut l = Losses::default();
    let short = Duration::from_secs(1);
    let secs = |d: Option<Duration>| d.map(|d| d.as_secs());
    assert_eq!(secs(l.after(short, false)), None);
    let pauses: Vec<_> = (0..8).map(|_| secs(l.after(short, false)).unwrap()).collect();
    assert_eq!(pauses, [15, 30, 60, 120, 240, 480, 600, 600]);
    assert_eq!(secs(l.after(STEADY_AFTER, false)), None);
    assert_eq!(secs(l.after(short, false)), None);
    // An interview in between does not count.
    let mut l = Losses::default();
    assert_eq!(secs(l.after(short, true)), None);
    assert_eq!(secs(l.after(short, false)), None);
    assert_eq!(secs(l.after(short, false)), Some(15));
}

#[tokio::test(start_paused = true)]
async fn a_pause_ends_at_once_for_a_request_only() {
    let (c, _) = controller(Vec::new()).await;
    let mut node = Node::new(7, 0);
    node.network = c.primary_network();
    c.lock().insert(7, new_entry(node));
    let wake = c.lock()[&7].wake.clone();
    let paused = async || {
        let began = tokio::time::Instant::now();
        c.pause(7, Duration::from_secs(100), &wake).await;
        began.elapsed().as_secs()
    };
    // The loss's own wake-up does not count.
    wake.notify_one();
    assert!(paused().await >= 100);
    c.lock().get_mut(&7).unwrap().asked = true;
    assert_eq!(paused().await, 0);
}

/// Starts a controller with what storage held.
async fn restart(fabrics: Vec<FabricRecord>, node: Node) -> (Result<Controller>, Arc<Kept>) {
    let kept = Arc::new(Kept::default());
    let restored = Restored {
        fabrics,
        nodes: vec![node.encode()],
        ..Restored::default()
    };
    let c = Controller::start(ControllerConfig::default(), kept.clone(), restored, None).await;
    (c, kept)
}

#[tokio::test]
async fn devices_never_move_to_another_network() {
    let fabric = |name: &str| {
        Fabric::create(DEFAULT_ADMIN_VENDOR_ID, "test", name)
            .unwrap()
            .record
    };
    let mut node = Node::new(7, 0);
    node.network = 0x1234;
    // Its network is not there: no new one is made in its place.
    let (c, kept) = restart(Vec::new(), node.clone()).await;
    assert!(c.is_err());
    assert!(kept.fabrics.lock().unwrap().is_empty());
    // Another network does not take it.
    let (c, _) = restart(vec![fabric("Other")], node.clone()).await;
    assert_eq!(c.unwrap().network_of(7), Some(0x1234));
    // A network that cannot be opened stops the start.
    let mut broken = fabric("Broken");
    broken.root_cert = vec![1, 2, 3];
    let (c, _) = restart(vec![fabric("Other"), broken], node).await;
    assert!(c.is_err());
}

#[tokio::test(start_paused = true)]
async fn what_is_not_on_disk_is_not_added() {
    let (c, kept) = controller(Vec::new()).await;
    kept.full.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(c.create_network("Second", "").await.is_err());
    assert_eq!(c.networks().len(), 1);
    let (_s, at) = silent();
    let case = session(&c, 7, at, None);
    let mut node = Node::new(7, 0);
    node.network = c.primary_network();
    node.fabric_index = Some(1);
    let e = c.take_in(node, case).await.unwrap_err();
    assert!(e.to_string().contains("disk full"), "{e}");
    assert!(c.node_ids().is_empty());
    assert!(!c.stack().is_open(case));
    kept.full.store(false, std::sync::atomic::Ordering::Relaxed);
    assert!(c.create_network("Second", "").await.is_ok());
}

/// A false device: it refuses every handshake.
fn refusing() -> SocketAddr {
    use mtsm_proto::message::{Destination, MessageHeader, ProtocolHeader};
    use mtsm_proto::sc;
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let at = s.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1600];
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            let (asked, at) = MessageHeader::decode(&buf[..n]).unwrap();
            let (ph, _) = ProtocolHeader::decode(&buf[at..n]).unwrap();
            let mut header = MessageHeader::unicast(0, asked.counter);
            header.destination = Destination::Node(asked.source.unwrap());
            let mut answer =
                ProtocolHeader::new(sc::PROTOCOL_ID, sc::opcode::STATUS_REPORT, ph.exchange_id, false);
            answer.ack = Some(asked.counter);
            let mut out = Vec::new();
            header.encode_into(&mut out);
            answer.encode_into(&mut out);
            // FAILURE, secure channel, INVALID_PARAMETER.
            out.extend([1, 0, 0, 0, 0, 0, 2, 0]);
            s.send_to(&out, from).unwrap();
        }
    });
    at
}

#[tokio::test]
async fn a_device_that_refuses_does_not_end_the_search() {
    let (c, _) = controller(Vec::new()).await;
    let (real, at) = silent();
    let candidates = [vec![refusing()], vec![at]];
    let r = tokio::time::timeout(Duration::from_secs(1), c.pase_ip(&candidates, 20_202_021)).await;
    assert!(arrived(&real) > 0, "{r:?}");
}

#[tokio::test]
async fn an_imported_test_node_does_not_use_up_the_numbers() {
    let test_node = 0xffff_fffe_0000_0001;
    let mut node = Node::new(test_node, 0);
    let fabric = Fabric::create(DEFAULT_ADMIN_VENDOR_ID, "test", "Matter").unwrap();
    node.network = fabric.network_id();
    let mut known = Node::new(41, 0);
    known.network = fabric.network_id();
    let next = |n: u64| HashMap::from([(SETTING_NEXT_NODE_ID.to_owned(), n.to_le_bytes().to_vec())]);
    for (settings, expected) in [
        (HashMap::new(), 42),
        // A number stored too high is corrected.
        (next(test_node + 1), 42),
        (next(50), 50),
    ] {
        let restored = Restored {
            fabrics: vec![fabric.record.clone()],
            nodes: vec![known.encode(), node.encode()],
            settings,
        };
        let c = Controller::start(
            ControllerConfig::default(),
            Arc::new(Kept::default()),
            restored,
            None,
        )
        .await
        .unwrap();
        assert_eq!(c.allocate_node_id(), expected);
    }
}
