//! The mDNS record cache: the Matter records heard, each until its TTL runs out.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use tokio::time::Instant;

use crate::dns::{RData, Record, name_eq, rtype};

use super::{MAX_CACHE_RECORDS, MAX_TTL};

/// A cache-flush record retires the other records of its set received longer ago than this
/// (RFC 6762 §10.2).
const FLUSH_GRACE: Duration = Duration::from_secs(1);

#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub name: String,
    pub data: RData,
    /// The interface index of a link-local AAAA record, 0 for every other record.
    pub scope: u32,
    /// Who sent it first.
    pub sender: IpAddr,
    pub ttl: u32,
    pub expires: Instant,
    pub received: Instant,
}

impl Entry {
    pub fn rtype(&self) -> u16 {
        self.data.rtype()
    }

    /// Seconds left before the record expires.
    pub fn remaining(&self, now: Instant) -> u32 {
        self.expires.saturating_duration_since(now).as_secs() as u32
    }
}

/// Bounded to [`MAX_CACHE_RECORDS`]; when full, the sender with the most records loses the one
/// closest to expiry, so that nobody on the network can push out what the others announced.
#[derive(Debug, Default)]
pub(crate) struct Cache {
    entries: Vec<Entry>,
}

fn same_data(a: &RData, b: &RData) -> bool {
    match (a, b) {
        (RData::Ptr(x), RData::Ptr(y)) => name_eq(x, y),
        (RData::Srv(x), RData::Srv(y)) => {
            x.port == y.port
                && x.priority == y.priority
                && x.weight == y.weight
                && name_eq(&x.target, &y.target)
        }
        _ => a == b,
    }
}

/// Whether a set of this type has a single owner, so that a cache-flush record retires the rest.
fn unique_type(t: u16) -> bool {
    matches!(t, rtype::SRV | rtype::TXT | rtype::A | rtype::AAAA)
}

impl Cache {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Adds or refreshes a record; a TTL of 0 (a goodbye) removes it.
    ///
    /// A goodbye and a cache flush act on the record set whatever interface its link-local
    /// addresses came from: which interface a global address arrived on is not recorded, and a
    /// host present on two interfaces announces on both, so the other set comes back.
    pub fn insert(&mut self, record: &Record, scope: u32, sender: IpAddr, now: Instant) {
        let t = record.rtype();
        if record.ttl == 0 {
            self.entries.retain(|e| {
                !(e.rtype() == t && name_eq(&e.name, &record.name) && same_data(&e.data, &record.data))
            });
            return;
        }
        if record.cache_flush && unique_type(t) {
            self.entries.retain(|e| {
                !(e.rtype() == t
                    && name_eq(&e.name, &record.name)
                    && (!same_data(&e.data, &record.data) || e.scope != scope)
                    && e.received + FLUSH_GRACE <= now)
            });
        }
        let ttl = record.ttl.min(MAX_TTL);
        let expires = now + Duration::from_secs(u64::from(ttl));
        if let Some(e) = self.entries.iter_mut().find(|e| {
            e.rtype() == t
                && e.scope == scope
                && name_eq(&e.name, &record.name)
                && same_data(&e.data, &record.data)
        }) {
            e.ttl = ttl;
            e.expires = expires;
            e.received = now;
            return;
        }
        if self.entries.len() >= MAX_CACHE_RECORDS
            && let Some(i) = self.to_drop()
        {
            self.entries.swap_remove(i);
        }
        self.entries.push(Entry {
            name: record.name.clone(),
            data: record.data.clone(),
            scope,
            sender,
            ttl,
            expires,
            received: now,
        });
    }

    /// The record that makes room for another one.
    fn to_drop(&self) -> Option<usize> {
        let mut held: HashMap<IpAddr, usize> = HashMap::new();
        for e in &self.entries {
            *held.entry(e.sender).or_default() += 1;
        }
        let order = |e: &Entry| (Reverse(held.get(&e.sender).copied()), e.expires);
        let (i, _) = self.entries.iter().enumerate().min_by_key(|(_, e)| order(e))?;
        Some(i)
    }

    /// Drops the expired records; returns whether there were any.
    pub fn purge(&mut self, now: Instant) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.expires > now);
        self.entries.len() != before
    }

    pub fn next_expiry(&self) -> Option<Instant> {
        self.entries.iter().map(|e| e.expires).min()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter()
    }

    /// The live records of one name and type.
    pub fn of<'a>(&'a self, name: &'a str, t: u16, now: Instant) -> impl Iterator<Item = &'a Entry> + 'a {
        self.entries
            .iter()
            .filter(move |e| e.rtype() == t && e.expires > now && name_eq(&e.name, name))
    }

    /// The most recently received live record of one name and type.
    pub fn newest<'a>(&'a self, name: &'a str, t: u16, now: Instant) -> Option<&'a Entry> {
        self.of(name, t, now).max_by_key(|e| e.received)
    }

    /// Whether some cached SRV record names `host` as its target.
    pub fn has_srv_target(&self, host: &str) -> bool {
        self.entries
            .iter()
            .any(|e| matches!(&e.data, RData::Srv(s) if name_eq(&s.target, host)))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::dns::Srv;

    fn sender(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, n))
    }

    fn a(ip: [u8; 4], ttl: u32, flush: bool) -> Record {
        Record {
            cache_flush: flush,
            ..Record::new("host.local", ttl, RData::A(Ipv4Addr::from(ip)))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ttl_goodbye_and_refresh() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        c.insert(&a([10, 0, 0, 1], 120, false), 0, sender(1), t0);
        c.insert(&a([10, 0, 0, 2], 60, false), 0, sender(1), t0);
        assert_eq!(c.len(), 2);
        assert_eq!(c.next_expiry(), Some(t0 + Duration::from_secs(60)));
        // refresh: no duplicate, new expiry
        c.insert(
            &a([10, 0, 0, 2], 120, false),
            0,
            sender(1),
            t0 + Duration::from_secs(30),
        );
        assert_eq!(c.len(), 2);
        assert_eq!(c.of("HOST.local", rtype::A, t0).count(), 2);
        // goodbye
        c.insert(
            &a([10, 0, 0, 1], 0, false),
            0,
            sender(1),
            t0 + Duration::from_secs(31),
        );
        assert_eq!(c.len(), 1);
        assert!(!c.purge(t0 + Duration::from_secs(149)));
        assert!(c.purge(t0 + Duration::from_secs(150)));
        assert_eq!(c.len(), 0);
        assert_eq!(c.next_expiry(), None);
        // TTL is capped
        c.insert(&a([10, 0, 0, 3], u32::MAX, false), 0, sender(1), t0);
        assert_eq!(c.iter().next().unwrap().ttl, MAX_TTL);
    }

    #[tokio::test(start_paused = true)]
    async fn cache_flush_retires_older_records() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        c.insert(&a([10, 0, 0, 1], 120, true), 0, sender(1), t0);
        c.insert(
            &a([10, 0, 0, 2], 120, true),
            0,
            sender(1),
            t0 + Duration::from_millis(100),
        );
        // Within the same second both stay (one answer with two addresses).
        assert_eq!(c.len(), 2);
        let later = t0 + Duration::from_secs(5);
        c.insert(&a([10, 0, 0, 3], 120, true), 0, sender(1), later);
        let left: Vec<_> = c.iter().map(|e| e.data.clone()).collect();
        assert_eq!(left, vec![RData::A(Ipv4Addr::new(10, 0, 0, 3))]);
        // Shared records (PTR) are never flushed.
        let ptr = |t: &str| Record {
            cache_flush: true,
            ..Record::new("_s._udp.local", 120, RData::Ptr(t.into()))
        };
        c.insert(&ptr("a._s._udp.local"), 0, sender(1), t0);
        c.insert(&ptr("b._s._udp.local"), 0, sender(1), later);
        assert_eq!(c.of("_s._udp.local", rtype::PTR, later).count(), 2);
        // A link-local AAAA on another interface is another record.
        let ll = Record::new(
            "host.local",
            120,
            RData::Aaaa("fe80::1".parse::<Ipv6Addr>().unwrap()),
        );
        c.insert(&ll, 2, sender(1), later);
        c.insert(&ll, 3, sender(1), later);
        assert_eq!(c.of("host.local", rtype::AAAA, later).count(), 2);
        // A cache-flush AAAA retires them (and older global ones) a second later.
        let global = Record {
            cache_flush: true,
            ..Record::new("host.local", 120, RData::Aaaa("fd00::5".parse().unwrap()))
        };
        let much_later = later + Duration::from_secs(2);
        c.insert(&global, 0, sender(1), much_later);
        let left: Vec<_> = c
            .of("host.local", rtype::AAAA, much_later)
            .map(|e| e.data.clone())
            .collect();
        assert_eq!(left, vec![RData::Aaaa("fd00::5".parse().unwrap())]);
        // A goodbye removes a link-local address learned on any interface.
        c.insert(&ll, 2, sender(1), much_later);
        c.insert(&Record { ttl: 0, ..ll.clone() }, 0, sender(1), much_later);
        assert_eq!(c.of("host.local", rtype::AAAA, much_later).count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn bounded() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        for i in 0..(MAX_CACHE_RECORDS as u32 + 10) {
            c.insert(&a(i.to_be_bytes(), 100 + i, false), 0, sender(1), t0);
        }
        assert_eq!(c.len(), MAX_CACHE_RECORDS);
        // The ones closest to expiry made room.
        assert!(c.iter().all(|e| e.ttl >= 110));
        let srv = Record::new(
            "x._matter._tcp.local",
            120,
            RData::Srv(Srv {
                priority: 0,
                weight: 0,
                port: 5540,
                target: "Host.local".into(),
            }),
        );
        c.insert(&srv, 0, sender(1), t0);
        assert!(c.has_srv_target("host.LOCAL"));
        assert_eq!(
            c.newest("X._matter._tcp.local", rtype::SRV, t0).unwrap().name,
            "x._matter._tcp.local"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn one_sender_cannot_push_out_the_others() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        let home = |i: u32| Record::new(format!("h{i}.local"), 120, RData::A(Ipv4Addr::from(i)));
        let (router, device, stranger) = (sender(1), sender(2), sender(3));
        for i in 0..200 {
            c.insert(&home(i), 0, router, t0);
        }
        c.insert(&home(1000), 0, device, t0);
        for i in 0..10_000u32 {
            c.insert(&a(i.to_be_bytes(), 4500, false), 0, stranger, t0);
        }
        assert_eq!(c.len(), MAX_CACHE_RECORDS);
        let kept = |i: u32| c.of(&format!("h{i}.local"), rtype::A, t0).count();
        assert_eq!(kept(1000), 1);
        assert_eq!((0..200).map(kept).sum::<usize>(), 200);
    }
}
