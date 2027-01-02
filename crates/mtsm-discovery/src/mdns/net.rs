//! The mDNS sockets and the interfaces they serve.
//!
//! One IPv4 socket bound to `0.0.0.0:5353` and one IPv6 socket bound to `[::]:5353` (address and
//! port reuse, so other responders on the host keep working) receive on every interface that
//! joined the groups. Sending picks the interface per datagram: `IP_MULTICAST_IF` for IPv4, the
//! scope of `ff02::fb` (and `IPV6_MULTICAST_IF`) for IPv6.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::UdpSocket;
use tracing::{debug, trace, warn};

use super::{MAX_INTERFACES, MDNS_V4, MDNS_V6, MdnsConfig};

/// An interface mDNS runs on, with the addresses that tell which interface a packet came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Iface {
    pub name: String,
    /// The OS interface index; 0 when unknown (then only IPv4 is used on it).
    pub index: u32,
    pub loopback: bool,
    /// Addresses and netmasks.
    pub v4: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// Addresses and prefix lengths.
    pub v6: Vec<(Ipv6Addr, u8)>,
}

/// Limit: addresses of one family remembered per interface.
const MAX_ADDRS_PER_IFACE: usize = 16;

/// The interfaces to use, as the configuration selects them.
pub(crate) fn list_interfaces(config: &MdnsConfig) -> io::Result<Vec<Iface>> {
    Ok(select(&if_addrs::get_if_addrs()?, config))
}

/// Groups the OS address list by interface and applies the configuration: the named interfaces,
/// or every running, non-loopback, non-point-to-point one (the loopback interfaces when there is
/// no other).
pub(crate) fn select(all: &[if_addrs::Interface], config: &MdnsConfig) -> Vec<Iface> {
    struct Seen {
        iface: Iface,
        up: bool,
        p2p: bool,
    }
    let mut grouped: Vec<Seen> = Vec::new();
    for a in all {
        let pos = match grouped.iter().position(|s| s.iface.name == a.name) {
            Some(p) => p,
            None => {
                if grouped.len() >= MAX_INTERFACES * 4 {
                    continue;
                }
                grouped.push(Seen {
                    iface: Iface {
                        name: a.name.clone(),
                        index: 0,
                        loopback: false,
                        v4: Vec::new(),
                        v6: Vec::new(),
                    },
                    up: false,
                    p2p: false,
                });
                grouped.len() - 1
            }
        };
        let s = &mut grouped[pos];
        if s.iface.index == 0 {
            s.iface.index = a.index.unwrap_or(0);
        }
        s.iface.loopback |= a.is_loopback();
        s.up |= a.is_oper_up();
        s.p2p |= a.is_p2p();
        match &a.addr {
            if_addrs::IfAddr::V4(v4) if config.ipv4 && s.iface.v4.len() < MAX_ADDRS_PER_IFACE => {
                s.iface.v4.push((v4.ip, v4.netmask));
            }
            if_addrs::IfAddr::V6(v6) if config.ipv6 && s.iface.v6.len() < MAX_ADDRS_PER_IFACE => {
                s.iface.v6.push((v6.ip, v6.prefixlen));
            }
            _ => {}
        }
    }
    let usable = |s: &Seen| !s.iface.v4.is_empty() || (!s.iface.v6.is_empty() && s.iface.index != 0);
    let mut chosen: Vec<Iface> = match &config.interfaces {
        Some(names) => grouped
            .into_iter()
            .filter(|s| names.contains(&s.iface.name) && usable(s))
            .map(|s| s.iface)
            .collect(),
        None => {
            let (loopback, other): (Vec<Seen>, Vec<Seen>) =
                grouped.into_iter().partition(|s| s.iface.loopback);
            let other: Vec<Iface> = other
                .into_iter()
                .filter(|s| s.up && !s.p2p && usable(s))
                .map(|s| s.iface)
                .collect();
            if other.is_empty() {
                loopback.into_iter().filter(usable).map(|s| s.iface).collect()
            } else {
                other
            }
        }
    };
    // Interfaces with a routable address first, so that the limit drops link-local-only ones
    // (container veths and the like) before a real LAN.
    chosen.sort_by_key(|i| !routable(i));
    chosen.truncate(MAX_INTERFACES);
    chosen
}

fn routable(i: &Iface) -> bool {
    !i.v4.is_empty() || i.v6.iter().any(|(a, _)| !a.is_unicast_link_local())
}

/// The index of the interface a packet from `src` arrived on: the scope of an IPv6 link-local
/// source, else the interface whose subnet holds the source, else the only interface; 0 when
/// that cannot be told.
pub(crate) fn scope_for(ifaces: &[Iface], src: SocketAddr) -> u32 {
    match src {
        SocketAddr::V6(a) if a.scope_id() != 0 => return a.scope_id(),
        SocketAddr::V6(a) => {
            let ip = a.ip();
            if let Some(v4) = ip.to_ipv4_mapped()
                && let Some(i) = ifaces
                    .iter()
                    .find(|i| i.v4.iter().any(|(addr, mask)| same_v4_net(*addr, *mask, v4)))
            {
                return i.index;
            }
            if let Some(i) = ifaces
                .iter()
                .find(|i| i.v6.iter().any(|(addr, len)| same_v6_net(*addr, *len, *ip)))
            {
                return i.index;
            }
        }
        SocketAddr::V4(a) => {
            let ip = *a.ip();
            if let Some(i) = ifaces
                .iter()
                .find(|i| i.v4.iter().any(|(addr, mask)| same_v4_net(*addr, *mask, ip)))
            {
                return i.index;
            }
        }
    }
    match ifaces {
        [only] => only.index,
        _ => 0,
    }
}

fn same_v4_net(addr: Ipv4Addr, mask: Ipv4Addr, ip: Ipv4Addr) -> bool {
    let m = u32::from(mask);
    m != 0 && u32::from(addr) & m == u32::from(ip) & m
}

fn same_v6_net(addr: Ipv6Addr, prefix: u8, ip: Ipv6Addr) -> bool {
    if prefix == 0 || prefix > 128 {
        return false;
    }
    let m = u128::MAX << (128 - u32::from(prefix));
    u128::from(addr) & m == u128::from(ip) & m
}

/// The two mDNS sockets.
pub(crate) struct Sockets {
    pub v4: Option<UdpSocket>,
    pub v6: Option<UdpSocket>,
    port: u16,
    /// Selecting the outgoing interface and sending are one step.
    send_lock: tokio::sync::Mutex<()>,
}

/// The longest one datagram waits for its socket to become writable.
const SEND_TIMEOUT: Duration = Duration::from_secs(1);

impl Sockets {
    pub fn open(config: &MdnsConfig) -> io::Result<Sockets> {
        let mut first_error = None;
        let v4 = if config.ipv4 {
            open_v4(config.port)
                .map_err(|e| warn!("mDNS: no IPv4 socket on port {}: {e}", config.port))
                .ok()
        } else {
            None
        };
        let v6 = if config.ipv6 {
            match open_v6(config.port) {
                Ok(s) => Some(s),
                Err(e) => {
                    warn!("mDNS: no IPv6 socket on port {}: {e}", config.port);
                    first_error = Some(e);
                    None
                }
            }
        } else {
            None
        };
        if v4.is_none() && v6.is_none() {
            return Err(first_error.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::AddrNotAvailable, "mDNS: no socket could be opened")
            }));
        }
        Ok(Sockets {
            v4,
            v6,
            port: config.port,
            send_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Joins the mDNS groups on `iface`; joining twice is harmless.
    pub fn join(&self, iface: &Iface) {
        if let (Some(s), Some((addr, _))) = (&self.v4, iface.v4.first())
            && let Err(e) = s.join_multicast_v4(MDNS_V4, *addr)
        {
            log_join(&iface.name, "224.0.0.251", &e);
        }
        if let Some(s) = &self.v6
            && !iface.v6.is_empty()
            && iface.index != 0
            && let Err(e) = s.join_multicast_v6(&MDNS_V6, iface.index)
        {
            log_join(&iface.name, "ff02::fb", &e);
        }
    }

    /// Leaves the groups on an interface that went away (it usually took the membership along).
    pub fn leave(&self, iface: &Iface) {
        if let (Some(s), Some((addr, _))) = (&self.v4, iface.v4.first()) {
            let _ = s.leave_multicast_v4(MDNS_V4, *addr);
        }
        if let Some(s) = &self.v6
            && iface.index != 0
        {
            let _ = s.leave_multicast_v6(&MDNS_V6, iface.index);
        }
    }

    /// Sends `packet` to the mDNS group on every interface. Each datagram waits until its socket
    /// is writable (a fresh socket is not, to Tokio, until the reactor has seen it), at most
    /// [`SEND_TIMEOUT`]; a datagram that fails or times out is logged and the others still go.
    pub async fn send(&self, ifaces: &[Iface], packet: &[u8]) {
        // Held across the sends: no other query may move the outgoing interface in between.
        let _guard = self.send_lock.lock().await;
        for iface in ifaces {
            if let (Some(s), Some((addr, _))) = (&self.v4, iface.v4.first()) {
                let to = SocketAddr::from((MDNS_V4, self.port));
                if let Err(e) = send_on(s, SockRef::from(s).set_multicast_if_v4(addr), packet, to).await {
                    debug!("mDNS: send on {} (IPv4) failed: {e}", iface.name);
                }
            }
            if let Some(s) = &self.v6
                && !iface.v6.is_empty()
                && iface.index != 0
            {
                let to = SocketAddr::V6(SocketAddrV6::new(MDNS_V6, self.port, 0, iface.index));
                if let Err(e) =
                    send_on(s, SockRef::from(s).set_multicast_if_v6(iface.index), packet, to).await
                {
                    debug!("mDNS: send on {} (IPv6) failed: {e}", iface.name);
                }
            }
        }
    }
}

/// Sends one datagram after the interface was selected (`selected`).
async fn send_on(s: &UdpSocket, selected: io::Result<()>, packet: &[u8], to: SocketAddr) -> io::Result<()> {
    selected?;
    match tokio::time::timeout(SEND_TIMEOUT, s.send_to(packet, to)).await {
        Ok(sent) => sent.map(|_| ()),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "socket not writable")),
    }
}

fn log_join(iface: &str, group: &str, e: &io::Error) {
    if e.kind() == io::ErrorKind::AddrInUse {
        trace!("mDNS: {group} already joined on {iface}");
    } else {
        debug!("mDNS: joining {group} on {iface} failed: {e}");
    }
}

fn reuse(s: &Socket) -> io::Result<()> {
    s.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    s.set_reuse_port(true)?;
    Ok(())
}

fn open_v4(port: u16) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    reuse(&s)?;
    s.set_nonblocking(true)?;
    s.set_multicast_loop_v4(true)?;
    s.set_multicast_ttl_v4(255)?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    UdpSocket::from_std(s.into())
}

fn open_v6(port: u16) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_only_v6(true)?;
    reuse(&s)?;
    s.set_nonblocking(true)?;
    s.set_multicast_loop_v6(true)?;
    s.set_multicast_hops_v6(255)?;
    s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
    UdpSocket::from_std(s.into())
}

/// Whether an address can be used to reach a device (not unspecified, not multicast).
pub(crate) fn usable_address(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast()
}

#[cfg(test)]
mod tests {
    use super::*;
    use if_addrs::{IfAddr, IfOperStatus, Ifv4Addr, Ifv6Addr, Interface};

    fn v4(name: &str, index: u32, ip: [u8; 4], up: bool) -> Interface {
        Interface {
            name: name.into(),
            addr: IfAddr::V4(Ifv4Addr {
                ip: Ipv4Addr::from(ip),
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                prefixlen: 24,
                broadcast: None,
            }),
            index: Some(index),
            oper_status: if up { IfOperStatus::Up } else { IfOperStatus::Down },
            is_p2p: false,
            #[cfg(windows)]
            adapter_name: String::new(),
        }
    }

    fn v6(name: &str, index: u32, ip: &str) -> Interface {
        Interface {
            name: name.into(),
            addr: IfAddr::V6(Ifv6Addr {
                ip: ip.parse().unwrap(),
                netmask: Ipv6Addr::UNSPECIFIED,
                prefixlen: 64,
                broadcast: None,
            }),
            index: Some(index),
            oper_status: IfOperStatus::Up,
            is_p2p: false,
            #[cfg(windows)]
            adapter_name: String::new(),
        }
    }

    fn config() -> MdnsConfig {
        MdnsConfig::default()
    }

    #[test]
    fn selects_running_non_loopback_interfaces() {
        let all = vec![
            v4("lo", 1, [127, 0, 0, 1], true),
            v6("lo", 1, "::1"),
            v4("eth0", 2, [192, 168, 1, 10], true),
            v6("eth0", 2, "fe80::1"),
            v6("eth0", 2, "fd00::10"),
            v4("wlan0", 3, [10, 0, 0, 2], false),
        ];
        let chosen = select(&all, &config());
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].name, "eth0");
        assert_eq!(chosen[0].index, 2);
        assert_eq!(
            chosen[0].v4,
            vec![(Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::new(255, 255, 255, 0))]
        );
        assert_eq!(chosen[0].v6.len(), 2);
        // Only loopback: use it.
        let chosen = select(&all[..2], &config());
        assert_eq!(chosen.len(), 1);
        assert!(chosen[0].loopback);
        // Named interfaces, loopback included.
        let named = MdnsConfig {
            interfaces: Some(vec!["lo".into(), "wlan0".into()]),
            ..config()
        };
        let chosen: Vec<_> = select(&all, &named).into_iter().map(|i| i.name).collect();
        assert_eq!(chosen, ["lo", "wlan0"]);
        // IPv6 only.
        let v6only = MdnsConfig {
            ipv4: false,
            ..config()
        };
        let chosen = select(&all, &v6only);
        assert_eq!(chosen.len(), 1);
        assert!(chosen[0].v4.is_empty());
    }

    #[test]
    fn tells_the_receiving_interface() {
        let all = vec![
            v4("eth0", 2, [192, 168, 1, 10], true),
            v6("eth0", 2, "fd00::10"),
            v4("eth1", 3, [10, 0, 0, 2], true),
        ];
        let ifaces = select(&all, &config());
        assert_eq!(ifaces.len(), 2);
        let src6: SocketAddr = SocketAddr::V6(SocketAddrV6::new("fe80::5".parse().unwrap(), 5353, 0, 7));
        assert_eq!(scope_for(&ifaces, src6), 7);
        assert_eq!(scope_for(&ifaces, "10.0.0.77:5353".parse().unwrap()), 3);
        assert_eq!(scope_for(&ifaces, "192.168.1.200:5353".parse().unwrap()), 2);
        assert_eq!(scope_for(&ifaces, "[fd00::99]:5353".parse().unwrap()), 2);
        assert_eq!(scope_for(&ifaces, "172.16.0.1:5353".parse().unwrap()), 0);
        assert_eq!(scope_for(&ifaces[..1], "172.16.0.1:5353".parse().unwrap()), 2);
    }
}
