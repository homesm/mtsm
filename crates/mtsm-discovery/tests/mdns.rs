//! mDNS against a small responder on the same host: browse, resolve, follow-up questions,
//! announcements and goodbyes over real multicast sockets.

// Test helpers outside `#[test]` functions may stop loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use mtsm_discovery::dns::{Message, RData, Record, Srv, name_eq, rtype};
use mtsm_discovery::mdns::{CommissionableFilter, Mdns, MdnsConfig, operational_instance};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep, timeout};

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const CFID: u64 = 0x2906_C908_D115_D362;
const NODE: u64 = 0x0000_0000_0000_0042;
const PORT: u16 = 5540;

/// The interface the test runs on: the first running non-loopback IPv4 interface, else loopback.
fn test_interface() -> (String, Ipv4Addr, u32) {
    let all = if_addrs::get_if_addrs().unwrap();
    let v4 = |i: &&if_addrs::Interface| matches!(i.addr, if_addrs::IfAddr::V4(_));
    let pick = all
        .iter()
        .filter(v4)
        .find(|i| !i.is_loopback() && i.is_oper_up() && !i.is_p2p())
        .or_else(|| all.iter().filter(v4).find(|i| i.is_loopback()))
        .unwrap();
    let IpAddr::V4(ip) = pick.ip() else { unreachable!() };
    (pick.name.clone(), ip, pick.index.unwrap_or(0))
}

fn config(port: u16) -> MdnsConfig {
    let (name, _, _) = test_interface();
    MdnsConfig {
        interfaces: Some(vec![name]),
        port,
        ..MdnsConfig::default()
    }
}

fn rec(name: &str, ttl: u32, data: RData) -> Record {
    Record::new(name, ttl, data)
}

fn flush(r: Record) -> Record {
    Record {
        cache_flush: true,
        ..r
    }
}

fn txt(entries: &[&str]) -> RData {
    RData::Txt(entries.iter().map(|e| e.as_bytes().to_vec()).collect())
}

struct Zone {
    records: Vec<Record>,
}

fn device_zone(instance: &str, host: &str, discriminator: u16, ip: Ipv4Addr) -> Zone {
    let commissionable = format!("{instance}._matterc._udp.local");
    let operational = operational_instance(CFID, NODE);
    let srv = |target: &str| {
        RData::Srv(Srv {
            priority: 0,
            weight: 0,
            port: PORT,
            target: target.into(),
        })
    };
    Zone {
        records: vec![
            rec("_matterc._udp.local", 4500, RData::Ptr(commissionable.clone())),
            rec(
                &format!("_L{discriminator}._sub._matterc._udp.local"),
                4500,
                RData::Ptr(commissionable.clone()),
            ),
            flush(rec(&commissionable, 120, srv(host))),
            flush(rec(
                &commissionable,
                4500,
                txt(&[
                    &format!("D={discriminator}"),
                    "CM=1",
                    "VP=65521+32769",
                    "DN=Test Light",
                    "DT=256",
                    "SII=5000",
                ]),
            )),
            rec("_matter._tcp.local", 4500, RData::Ptr(operational.clone())),
            rec(
                &format!("_I{CFID:016X}._sub._matter._tcp.local"),
                4500,
                RData::Ptr(operational.clone()),
            ),
            flush(rec(&operational, 120, srv(host))),
            flush(rec(&operational, 4500, txt(&["SII=500", "SAI=300", "T=0"]))),
            flush(rec(host, 120, RData::A(ip))),
            flush(rec(host, 120, RData::Aaaa("fd00::1234".parse().unwrap()))),
            flush(rec(host, 120, RData::Aaaa("fe80::1".parse().unwrap()))),
        ],
    }
}

impl Zone {
    fn find(&self, name: &str, t: u16) -> Vec<Record> {
        self.records
            .iter()
            .filter(|r| name_eq(&r.name, name) && (t == rtype::ANY || r.rtype() == t))
            .cloned()
            .collect()
    }

    fn additionals_for(&self, answers: &[Record]) -> Vec<Record> {
        let mut out: Vec<Record> = Vec::new();
        let push = |r: Record, out: &mut Vec<Record>| {
            if !answers.contains(&r) && !out.contains(&r) {
                out.push(r);
            }
        };
        for a in answers {
            if let RData::Ptr(target) = &a.data {
                for r in self.find(target, rtype::ANY) {
                    push(r, &mut out);
                }
            }
        }
        let targets: Vec<String> = answers
            .iter()
            .chain(out.clone().iter())
            .filter_map(|r| match &r.data {
                RData::Srv(s) => Some(s.target.clone()),
                _ => None,
            })
            .collect();
        for t in targets {
            for r in self.find(&t, rtype::ANY) {
                push(r, &mut out);
            }
        }
        out
    }
}

struct Responder {
    socket: UdpSocket,
    group: SocketAddr,
}

impl Responder {
    fn new(port: u16) -> Responder {
        let (_, ip, _) = test_interface();
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        s.set_reuse_address(true).unwrap();
        #[cfg(unix)]
        s.set_reuse_port(true).unwrap();
        s.set_nonblocking(true).unwrap();
        s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())
            .unwrap();
        s.join_multicast_v4(&GROUP, &ip).unwrap();
        s.set_multicast_if_v4(&ip).unwrap();
        s.set_multicast_loop_v4(true).unwrap();
        Responder {
            socket: UdpSocket::from_std(s.into()).unwrap(),
            group: SocketAddr::from((GROUP, port)),
        }
    }

    /// An IPv6 responder on the interface `index`, if this host can do IPv6 multicast there.
    fn new_v6(port: u16, index: u32) -> std::io::Result<Responder> {
        let group = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
        let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_only_v6(true)?;
        s.set_reuse_address(true)?;
        #[cfg(unix)]
        s.set_reuse_port(true)?;
        s.set_nonblocking(true)?;
        s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
        s.join_multicast_v6(&group, index)?;
        s.set_multicast_if_v6(index)?;
        s.set_multicast_loop_v6(true)?;
        Ok(Responder {
            socket: UdpSocket::from_std(s.into())?,
            group: SocketAddr::V6(SocketAddrV6::new(group, port, 0, index)),
        })
    }

    async fn send(&self, m: &Message) {
        let bytes = m.encode().unwrap();
        self.socket.send_to(&bytes, self.group).await.unwrap();
    }

    async fn announce(&self, records: Vec<Record>) {
        self.send(&Message {
            answers: records,
            ..Message::response()
        })
        .await;
    }

    /// Answers queries from `zone`; with `additionals` the answers carry what a resolver needs
    /// next (SRV, TXT, addresses), as real responders do.
    async fn serve(self, zone: Zone, additionals: bool) {
        let mut buf = vec![0u8; 9000];
        loop {
            let Ok((n, _)) = self.socket.recv_from(&mut buf).await else {
                continue;
            };
            let Ok(q) = Message::decode(&buf[..n]) else {
                continue;
            };
            if q.is_response() {
                continue;
            }
            let mut answers = Vec::new();
            for question in &q.questions {
                for r in zone.find(&question.name, question.qtype) {
                    let known = q
                        .answers
                        .iter()
                        .any(|k| k.data == r.data && name_eq(&k.name, &r.name));
                    if !known && !answers.contains(&r) {
                        answers.push(r);
                    }
                }
            }
            if answers.is_empty() {
                continue;
            }
            let extra = if additionals {
                zone.additionals_for(&answers)
            } else {
                Vec::new()
            };
            self.send(&Message {
                answers,
                additionals: extra,
                ..Message::response()
            })
            .await;
        }
    }
}

async fn wait_for(mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        sleep(Duration::from_millis(20)).await;
    }
    done()
}

#[tokio::test]
async fn browse_resolve_and_goodbye() {
    let (_, ip, index) = test_interface();
    let mdns = Mdns::start(config(5353)).unwrap();
    assert!(!mdns.interfaces().is_empty());
    let responder = Responder::new(5353);
    let announcer = Responder::new(5353);
    let zone = device_zone("AABBCCDDEEFF0011", "test-host.local", 3840, ip);
    let server = tokio::spawn(responder.serve(zone, true));

    let started = Instant::now();
    let found = mdns
        .browse_commissionable(
            CommissionableFilter::LongDiscriminator(3840),
            Duration::from_secs(5),
        )
        .await;
    // Answered by the very first query, sent before the reactor has polled the fresh sockets
    // (no retransmission, which would come only after 1 s), then the settle time.
    assert!(
        started.elapsed() < Duration::from_millis(900),
        "the first query after start goes out and a specific browse returns once found: {:?}",
        started.elapsed()
    );
    assert_eq!(found.len(), 1, "{found:?}");
    let n = &found[0];
    assert_eq!(n.instance, "AABBCCDDEEFF0011");
    assert_eq!(n.host, "test-host.local");
    assert_eq!(n.port, PORT);
    assert_eq!((n.discriminator, n.commissioning_mode), (3840, 1));
    assert_eq!(
        (n.vendor_id, n.product_id, n.device_type),
        (Some(65521), Some(32769), Some(256))
    );
    assert_eq!(n.device_name.as_deref(), Some("Test Light"));
    assert_eq!(n.sii, Some(5000));
    let expected = vec![
        SocketAddr::V6(SocketAddrV6::new("fd00::1234".parse().unwrap(), PORT, 0, 0)),
        SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), PORT, 0, index)),
        SocketAddr::from((ip, PORT)),
    ];
    assert_eq!(n.addresses, expected);

    // Other filters match the same device.
    let by_short = mdns
        .browse_commissionable(
            CommissionableFilter::ShortDiscriminator(15),
            Duration::from_secs(5),
        )
        .await;
    assert_eq!(by_short.len(), 1);
    let by_name = mdns
        .browse_commissionable(
            CommissionableFilter::InstanceName("aabbccddeeff0011".into()),
            Duration::from_secs(5),
        )
        .await;
    assert_eq!(by_name.len(), 1);
    let by_vendor = mdns
        .browse_commissionable(CommissionableFilter::Vendor(65521), Duration::from_millis(1500))
        .await;
    assert_eq!(by_vendor.len(), 1);

    // Nobody has this discriminator: empty after the timeout.
    let started = Instant::now();
    let none = mdns
        .browse_commissionable(
            CommissionableFilter::LongDiscriminator(1234),
            Duration::from_millis(1500),
        )
        .await;
    assert!(none.is_empty());
    assert!(started.elapsed() >= Duration::from_millis(1500));

    let node = mdns
        .resolve_operational(CFID, NODE, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        (node.compressed_fabric_id, node.node_id, node.port),
        (CFID, NODE, PORT)
    );
    assert_eq!(node.addresses, expected);
    assert_eq!(
        (node.sii, node.sai, node.tcp, node.icd),
        (Some(500), Some(300), 0, false)
    );
    assert!(node.ttl > 100 && node.ttl <= 120);

    let fabric = mdns.browse_operational(CFID, Duration::from_millis(1500)).await;
    assert_eq!(fabric.len(), 1);
    assert_eq!(fabric[0].node_id, NODE);
    assert!(
        mdns.browse_operational(CFID + 1, Duration::from_millis(500))
            .await
            .is_empty()
    );
    assert!(mdns.cached_operational(CFID, NODE).is_some());
    assert!(
        mdns.resolve_operational(CFID, NODE + 1, Duration::from_millis(500))
            .await
            .is_none()
    );

    // The device leaves: goodbyes (TTL 0) remove it.
    let operational = operational_instance(CFID, NODE);
    let srv = RData::Srv(Srv {
        priority: 0,
        weight: 0,
        port: PORT,
        target: "test-host.local".into(),
    });
    announcer
        .announce(vec![flush(rec(&operational, 0, srv.clone()))])
        .await;
    assert!(
        wait_for(|| mdns.cached_operational(CFID, NODE).is_none()).await,
        "goodbye removes the node"
    );
    announcer
        .announce(vec![flush(rec("AABBCCDDEEFF0011._matterc._udp.local", 0, srv))])
        .await;
    sleep(Duration::from_millis(200)).await;
    server.abort();
    let gone = mdns
        .browse_commissionable(
            CommissionableFilter::LongDiscriminator(3840),
            Duration::from_millis(800),
        )
        .await;
    assert!(gone.is_empty(), "{gone:?}");
}

#[tokio::test]
async fn follow_up_questions_complete_bare_answers() {
    let (_, ip, _) = test_interface();
    let port = 15353;
    let mdns = Mdns::start(config(port)).unwrap();
    let responder = Responder::new(port);
    // This responder answers each question alone, without additional records.
    let zone = device_zone("1122334455667788", "bare-host.local", 2222, ip);
    let server = tokio::spawn(responder.serve(zone, false));
    let found = mdns
        .browse_commissionable(
            CommissionableFilter::LongDiscriminator(2222),
            Duration::from_secs(5),
        )
        .await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].addresses.len(), 3);
    let node = mdns
        .resolve_operational(CFID, NODE, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(node.addresses.len(), 3);
    let all = mdns
        .browse_commissionable(CommissionableFilter::Any, Duration::from_millis(1500))
        .await;
    assert_eq!(all.len(), 1);
    server.abort();
}

#[tokio::test]
async fn announcements_become_events() {
    let (_, ip, _) = test_interface();
    let port = 15354;
    let mdns = Mdns::start(config(port)).unwrap();
    let mut operational = mdns.operational_events();
    let mut commissionable = mdns.commissionable_events();
    let announcer = Responder::new(port);
    let zone = device_zone("99AABBCCDDEEFF00", "event-host.local", 1000, ip);
    announcer.announce(zone.records.clone()).await;

    let event = timeout(Duration::from_secs(3), operational.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((event.compressed_fabric_id, event.node_id), (CFID, NODE));
    assert_eq!(event.addresses.len(), 3);
    let c = timeout(Duration::from_secs(3), commissionable.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((c.instance.as_str(), c.discriminator), ("99AABBCCDDEEFF00", 1000));

    // The device moves to another address: the cache-flush announcement replaces the old ones.
    while operational.try_recv().is_ok() {}
    sleep(Duration::from_millis(1100)).await;
    let moved: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 77);
    announcer
        .announce(vec![
            flush(rec("event-host.local", 120, RData::A(moved))),
            flush(rec(
                "event-host.local",
                120,
                RData::Aaaa(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x99)),
            )),
        ])
        .await;
    let event = timeout(Duration::from_secs(3), operational.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        event.addresses,
        vec![
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x99),
                PORT,
                0,
                0
            )),
            SocketAddr::from((moved, PORT)),
        ]
    );
    assert_eq!(
        mdns.cached_operational(CFID, NODE).unwrap().addresses,
        event.addresses
    );
    // Records that are not Matter's stay out of the cache.
    let before = mdns.cached_records();
    announcer
        .announce(vec![
            rec(
                "_airplay._tcp.local",
                120,
                RData::Ptr("TV._airplay._tcp.local".into()),
            ),
            rec("tv.local", 120, RData::A(Ipv4Addr::new(192, 0, 2, 1))),
        ])
        .await;
    sleep(Duration::from_millis(200)).await;
    assert_eq!(mdns.cached_records(), before);
    mdns.rescan_interfaces();
    assert!(!mdns.interfaces().is_empty());

    // A goodbye is no announcement: no event, and the node is gone.
    while operational.try_recv().is_ok() {}
    let srv = RData::Srv(Srv {
        priority: 0,
        weight: 0,
        port: PORT,
        target: "event-host.local".into(),
    });
    announcer
        .announce(vec![flush(rec(&operational_instance(CFID, NODE), 0, srv))])
        .await;
    assert!(wait_for(|| mdns.cached_operational(CFID, NODE).is_none()).await);
    assert!(operational.try_recv().is_err());
}

/// IPv6 only, over the loopback interface (where the host allows multicast on it): the
/// link-local address of an answer gets the scope of the interface it arrived on.
#[tokio::test]
async fn ipv6_answers_carry_the_interface_scope() {
    let all = if_addrs::get_if_addrs().unwrap();
    let Some(lo) = all
        .iter()
        .find(|i| i.is_loopback() && matches!(i.addr, if_addrs::IfAddr::V6(_)))
    else {
        eprintln!("skipped: no IPv6 loopback");
        return;
    };
    let index = lo.index.unwrap_or(0);
    let port = 15356;
    let Ok(responder) = Responder::new_v6(port, index) else {
        eprintln!("skipped: no IPv6 multicast on {}", lo.name);
        return;
    };
    let config = MdnsConfig {
        interfaces: Some(vec![lo.name.clone()]),
        ipv4: false,
        port,
        ..MdnsConfig::default()
    };
    let mdns = Mdns::start(config).unwrap();
    // Probe once: some hosts refuse IPv6 multicast on loopback even after the join.
    if responder.socket.send_to(b"", responder.group).await.is_err() {
        eprintln!("skipped: IPv6 multicast cannot be sent on {}", lo.name);
        return;
    }
    let zone = device_zone(
        "A1A2A3A4A5A6A7A8",
        "v6-host.local",
        77,
        Ipv4Addr::new(192, 0, 2, 5),
    );
    let server = tokio::spawn(responder.serve(zone, true));
    let node = mdns.resolve_operational(CFID, NODE, Duration::from_secs(4)).await;
    server.abort();
    let node = node.expect("an answer over IPv6");
    assert_eq!(
        node.addresses,
        vec![
            SocketAddr::V6(SocketAddrV6::new("fd00::1234".parse().unwrap(), PORT, 0, 0)),
            SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), PORT, 0, index)),
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 5), PORT)),
        ]
    );
}
