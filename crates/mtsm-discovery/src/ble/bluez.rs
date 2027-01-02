//! The BlueZ central: D-Bus calls on `org.bluez` (Adapter1, Device1, GattCharacteristic1) and
//! its signals (ObjectManager.InterfacesAdded, Properties.PropertiesChanged). Nothing polls:
//! scanning listens to the signals that discovery produces, and indications arrive as
//! `PropertiesChanged` of C2's `Value`.

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::time::Duration;

use futures_core::Stream;
use tokio::time::{Instant, sleep_until, timeout};
use tracing::debug;
use zbus::message::Type as MessageType;
use zbus::{Connection, MatchRule, Message, MessageStream, OwnedObjectPath, OwnedVariant, Variant};

use super::{
    Advertisement, BleCommissionable, C1_UUID, C2_UUID, C3_UUID, MAX_ADDITIONAL_DATA, MAX_SCAN_RESULTS,
    SERVICE_UUID, ScanFilter, parse_service_data,
};
use crate::btp::{BtpChannel, GattLink};

const BLUEZ: &str = "org.bluez";
const ADAPTER: &str = "org.bluez.Adapter1";
const DEVICE: &str = "org.bluez.Device1";
const GATT_SERVICE: &str = "org.bluez.GattService1";
const GATT_CHARACTERISTIC: &str = "org.bluez.GattCharacteristic1";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const OBJECT_MANAGER: &str = "org.freedesktop.DBus.ObjectManager";

/// Limit: D-Bus signals queued per subscription of a connection. A full queue stops zbus from
/// reading the bus (method replies included) until the stream is read, so streams are read
/// whenever a reply is awaited for long.
const SIGNAL_QUEUE: usize = 64;
/// Limit: the same for the two subscriptions of a scan, which see every advertising device.
const SCAN_SIGNAL_QUEUE: usize = 256;
/// One D-Bus call waits at most this long.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Connecting and resolving the GATT services waits at most this long.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The smallest valid ATT_MTU; a smaller `MTU` property means BlueZ does not know it yet.
const MIN_ATT_MTU: u16 = 23;

type Properties = HashMap<String, OwnedVariant>;
type Objects = HashMap<OwnedObjectPath, HashMap<String, Properties>>;

fn dbus_error(e: zbus::Error) -> io::Error {
    io::Error::other(format!("BlueZ: {e}"))
}

fn error_name(e: &zbus::Error) -> Option<&str> {
    match e {
        zbus::Error::MethodError(name, _, _) => Some(name.as_str()),
        _ => None,
    }
}

async fn call<B>(
    conn: &Connection,
    path: &str,
    interface: &str,
    method: &str,
    body: &B,
) -> io::Result<Message>
where
    B: serde::Serialize + zbus::DynamicType,
{
    match timeout(
        CALL_TIMEOUT,
        conn.call_method(Some(BLUEZ), path, Some(interface), method, body),
    )
    .await
    {
        Ok(r) => r.map_err(dbus_error),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("BlueZ: {interface}.{method} timed out"),
        )),
    }
}

async fn managed_objects(conn: &Connection) -> io::Result<Objects> {
    let reply = call(conn, "/", OBJECT_MANAGER, "GetManagedObjects", &()).await?;
    reply.body().deserialize::<Objects>().map_err(dbus_error)
}

async fn signals(
    conn: &Connection,
    interface: &str,
    member: &str,
    namespace: &str,
    queue: usize,
) -> io::Result<MessageStream> {
    let rule = MatchRule::builder()
        .msg_type(MessageType::Signal)
        .sender(BLUEZ)
        .interface(interface)
        .member(member)
        .path_namespace(namespace)
        .build()
        .map_err(dbus_error)?;
    MessageStream::for_match_rule(rule, conn, NonZeroUsize::new(queue))
        .await
        .map_err(dbus_error)
}

async fn next(stream: &mut MessageStream) -> io::Result<Message> {
    match poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx)).await {
        Some(Ok(m)) => Ok(m),
        Some(Err(e)) => Err(dbus_error(e)),
        None => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "BlueZ: D-Bus connection closed",
        )),
    }
}

fn as_bool(v: &OwnedVariant) -> Option<bool> {
    v.downcast_ref::<bool>().ok()
}

fn as_string(v: &OwnedVariant) -> Option<String> {
    v.downcast_ref::<&str>().ok().map(str::to_string)
}

fn as_bytes(v: &OwnedVariant) -> Option<Vec<u8>> {
    v.try_clone()
        .ok()
        .and_then(|v| Variant::from(v).downcast::<Vec<u8>>().ok())
}

/// The Matter advertisement in a Device1 property set, if it has one.
fn matter_advertisement(props: &Properties) -> Option<Advertisement> {
    let data = props.get("ServiceData")?.try_clone().ok()?;
    let map = Variant::from(data)
        .downcast::<HashMap<String, OwnedVariant>>()
        .ok()?;
    let (_, bytes) = map
        .iter()
        .find(|(uuid, _)| uuid.eq_ignore_ascii_case(SERVICE_UUID))?;
    parse_service_data(&as_bytes(bytes)?)
}

/// `AA:BB:CC:DD:EE:FF` from `/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF`.
fn address_from_path(path: &str) -> String {
    path.rsplit('/')
        .next()
        .and_then(|l| l.strip_prefix("dev_"))
        .unwrap_or(path)
        .replace('_', ":")
}

/// The BlueZ central on one adapter.
pub struct Central {
    conn: Connection,
    adapter: String,
}

impl Central {
    /// The central on `hci0`, or on the first adapter when there is no `hci0`.
    pub async fn new() -> io::Result<Central> {
        Self::open(None).await
    }

    /// The central on the named adapter (`hci1`, …).
    pub async fn with_adapter(name: &str) -> io::Result<Central> {
        Self::open(Some(name)).await
    }

    async fn open(name: Option<&str>) -> io::Result<Central> {
        let conn = Connection::system().await.map_err(dbus_error)?;
        let objects = managed_objects(&conn).await?;
        let mut adapters: Vec<(&str, &Properties)> = objects
            .iter()
            .filter_map(|(path, ifaces)| ifaces.get(ADAPTER).map(|p| (path.as_str(), p)))
            .collect();
        adapters.sort_by(|a, b| a.0.cmp(b.0));
        let wanted = name.unwrap_or("hci0");
        let chosen = adapters
            .iter()
            .find(|(path, _)| path.rsplit('/').next() == Some(wanted))
            .or_else(|| if name.is_none() { adapters.first() } else { None });
        let Some((path, props)) = chosen else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "BlueZ: no Bluetooth adapter",
            ));
        };
        if props.get("Powered").and_then(as_bool) != Some(true) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("BlueZ: Bluetooth adapter {path} is powered off"),
            ));
        }
        debug!("BLE: using adapter {path}");
        Ok(Central {
            adapter: path.to_string(),
            conn,
        })
    }

    /// Scans for commissionable Matter devices for up to `duration`; with a discriminator filter
    /// the scan returns as soon as a matching device is seen.
    pub async fn scan(&self, filter: ScanFilter, duration: Duration) -> io::Result<Vec<BleCommissionable>> {
        let deadline = Instant::now() + duration;
        // The devices BlueZ knows already, read before the signal streams exist so that no
        // stream fills while this reply is awaited.
        let objects = managed_objects(&self.conn).await?;
        let mut changes = signals(
            &self.conn,
            PROPERTIES,
            "PropertiesChanged",
            &self.adapter,
            SCAN_SIGNAL_QUEUE,
        )
        .await?;
        let mut added = signals(
            &self.conn,
            OBJECT_MANAGER,
            "InterfacesAdded",
            "/",
            SCAN_SIGNAL_QUEUE,
        )
        .await?;
        let mut discovery_filter: HashMap<&str, Variant<'_>> = HashMap::new();
        discovery_filter.insert("UUIDs", Variant::from(vec![SERVICE_UUID]));
        discovery_filter.insert("Transport", Variant::from("le"));
        discovery_filter.insert("DuplicateData", Variant::from(false));
        call(
            &self.conn,
            &self.adapter,
            ADAPTER,
            "SetDiscoveryFilter",
            &(discovery_filter,),
        )
        .await?;
        let start = self.conn.call_method(
            Some(BLUEZ),
            self.adapter.as_str(),
            Some(ADAPTER),
            "StartDiscovery",
            &(),
        );
        match timeout(CALL_TIMEOUT, start).await {
            Ok(Ok(_)) => {}
            // This connection already runs a discovery.
            Ok(Err(e)) if error_name(&e) == Some("org.bluez.Error.InProgress") => {}
            Ok(Err(e)) => return Err(dbus_error(e)),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "BlueZ: StartDiscovery timed out",
                ));
            }
        }
        let result = self
            .collect(objects, &mut changes, &mut added, &filter, deadline)
            .await;
        if let Err(e) = call(&self.conn, &self.adapter, ADAPTER, "StopDiscovery", &()).await {
            debug!("BLE: StopDiscovery: {e}");
        }
        result
    }

    fn is_device(&self, path: &str) -> bool {
        path.strip_prefix(self.adapter.as_str())
            .and_then(|rest| rest.strip_prefix("/dev_"))
            .is_some_and(|rest| !rest.contains('/'))
    }

    async fn collect(
        &self,
        objects: Objects,
        changes: &mut MessageStream,
        added: &mut MessageStream,
        filter: &ScanFilter,
        deadline: Instant,
    ) -> io::Result<Vec<BleCommissionable>> {
        let mut found: Vec<BleCommissionable> = Vec::new();
        // Matter devices BlueZ knows of: path → (address, advertisement)
        let mut known: HashMap<String, (String, Advertisement)> = HashMap::new();
        let note =
            |found: &mut Vec<BleCommissionable>, path: &str, address: &str, ad: &Advertisement, rssi| {
                if !filter.matches(ad) {
                    return;
                }
                let device = BleCommissionable::new(address.to_string(), path.to_string(), ad, rssi);
                match found.iter().position(|d| d.path == path) {
                    Some(i) => found[i] = device,
                    None if found.len() < MAX_SCAN_RESULTS => found.push(device),
                    None => {}
                }
            };
        for (path, ifaces) in objects {
            let Some(props) = ifaces.get(DEVICE) else { continue };
            if !self.is_device(path.as_str()) {
                continue;
            }
            let Some(ad) = matter_advertisement(props) else {
                continue;
            };
            let address = props
                .get("Address")
                .and_then(as_string)
                .unwrap_or_else(|| address_from_path(path.as_str()));
            // An RSSI means BlueZ hears the device now (in another client's discovery); the
            // others count once our discovery reports them.
            if let Some(rssi) = props.get("RSSI").and_then(|v| v.downcast_ref::<i16>().ok()) {
                note(&mut found, path.as_str(), &address, &ad, Some(rssi));
            }
            if known.len() < MAX_SCAN_RESULTS * 4 {
                known.insert(path.as_str().to_string(), (address, ad));
            }
        }
        loop {
            if filter.is_specific() && !found.is_empty() {
                break;
            }
            tokio::select! {
                m = next(changes) => {
                    let m = m?;
                    let header = m.header();
                    let Some(path) = header.path().map(|p| p.as_str().to_string()) else { continue };
                    if !self.is_device(&path) {
                        continue;
                    }
                    let Ok((iface, changed, _)) = m.body().deserialize::<(String, Properties, Vec<String>)>() else {
                        continue;
                    };
                    if iface != DEVICE {
                        continue;
                    }
                    if let Some(ad) = matter_advertisement(&changed) {
                        let address = known.get(&path).map(|k| k.0.clone()).unwrap_or_else(|| address_from_path(&path));
                        if known.len() < MAX_SCAN_RESULTS * 4 || known.contains_key(&path) {
                            known.insert(path.clone(), (address, ad));
                        }
                    }
                    if let Some((address, ad)) = known.get(&path) {
                        let rssi = changed.get("RSSI").and_then(|v| v.downcast_ref::<i16>().ok());
                        note(&mut found, &path, address, ad, rssi);
                    }
                }
                m = next(added) => {
                    let m = m?;
                    let Ok((path, ifaces)) = m.body().deserialize::<(OwnedObjectPath, HashMap<String, Properties>)>() else {
                        continue;
                    };
                    let Some(props) = ifaces.get(DEVICE) else { continue };
                    if !self.is_device(path.as_str()) {
                        continue;
                    }
                    let Some(ad) = matter_advertisement(props) else { continue };
                    let address = props.get("Address").and_then(as_string).unwrap_or_else(|| address_from_path(path.as_str()));
                    let rssi = props.get("RSSI").and_then(|v| v.downcast_ref::<i16>().ok());
                    note(&mut found, path.as_str(), &address, &ad, rssi);
                    if known.len() < MAX_SCAN_RESULTS * 4 {
                        known.insert(path.as_str().to_string(), (address, ad));
                    }
                }
                _ = sleep_until(deadline) => break,
            }
        }
        Ok(found)
    }

    /// Connects to a device found by [`Central::scan`], opens its Matter GATT service and runs
    /// the BTP handshake.
    pub async fn connect(&self, device: &BleCommissionable) -> io::Result<BtpChannel> {
        let path = device.path.as_str();
        // Subscribe before connecting so that no property change is missed.
        let events = signals(&self.conn, PROPERTIES, "PropertiesChanged", path, SIGNAL_QUEUE).await?;
        let connected = timeout(
            CONNECT_TIMEOUT,
            self.conn
                .call_method(Some(BLUEZ), path, Some(DEVICE), "Connect", &()),
        )
        .await;
        let failure = match connected {
            Ok(Ok(_)) => None,
            Ok(Err(e))
                if matches!(
                    error_name(&e),
                    Some("org.bluez.Error.AlreadyConnected" | "org.bluez.Error.InProgress")
                ) =>
            {
                None
            }
            Ok(Err(e)) => Some(dbus_error(e)),
            Err(_) => Some(io::Error::new(
                io::ErrorKind::TimedOut,
                "BlueZ: connecting timed out",
            )),
        };
        let result = match failure {
            Some(e) => Err(e),
            None => self.open_btp(path, device.additional_data, events).await,
        };
        if result.is_err() {
            let _ = call(&self.conn, path, DEVICE, "Disconnect", &()).await;
        }
        result
    }

    async fn device_property(&self, path: &str, name: &str) -> io::Result<OwnedVariant> {
        let reply = call(&self.conn, path, PROPERTIES, "Get", &(DEVICE, name)).await?;
        reply.body().deserialize::<OwnedVariant>().map_err(dbus_error)
    }

    async fn open_btp(&self, path: &str, read_c3: bool, mut events: MessageStream) -> io::Result<BtpChannel> {
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let resolved = self
            .device_property(path, "ServicesResolved")
            .await
            .ok()
            .as_ref()
            .and_then(as_bool);
        if resolved != Some(true) {
            loop {
                tokio::select! {
                    m = next(&mut events) => {
                        let m = m?;
                        if m.header().path().map(|p| p.as_str()) != Some(path) {
                            continue;
                        }
                        let Ok((iface, changed, _)) = m.body().deserialize::<(String, Properties, Vec<String>)>() else {
                            continue;
                        };
                        if iface != DEVICE {
                            continue;
                        }
                        if changed.get("ServicesResolved").and_then(as_bool) == Some(true) {
                            break;
                        }
                        if changed.get("Connected").and_then(as_bool) == Some(false) {
                            return Err(io::Error::new(io::ErrorKind::ConnectionReset, "BlueZ: the device disconnected"));
                        }
                    }
                    _ = sleep_until(deadline) => {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "BlueZ: GATT services not resolved"));
                    }
                }
            }
        }
        let objects = managed_objects(&self.conn).await?;
        let uuid_of = |props: &Properties| props.get("UUID").and_then(as_string).unwrap_or_default();
        let device_prefix = format!("{path}/");
        let service = objects
            .iter()
            .find(|(p, i)| {
                p.as_str().starts_with(&device_prefix)
                    && i.get(GATT_SERVICE)
                        .is_some_and(|s| uuid_of(s).eq_ignore_ascii_case(SERVICE_UUID))
            })
            .map(|(p, _)| format!("{}/", p.as_str()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "BlueZ: the device has no Matter GATT service",
                )
            })?;
        let (mut c1, mut c2, mut c3, mut mtu) = (None, None, None, None);
        for (p, ifaces) in &objects {
            let Some(props) = ifaces.get(GATT_CHARACTERISTIC) else {
                continue;
            };
            if !p.as_str().starts_with(&service) {
                continue;
            }
            let uuid = uuid_of(props);
            let slot = if uuid.eq_ignore_ascii_case(C1_UUID) {
                &mut c1
            } else if uuid.eq_ignore_ascii_case(C2_UUID) {
                &mut c2
            } else if uuid.eq_ignore_ascii_case(C3_UUID) {
                &mut c3
            } else {
                continue;
            };
            *slot = Some(p.as_str().to_string());
            if let Some(m) = props.get("MTU").and_then(|v| v.downcast_ref::<u16>().ok()) {
                mtu = Some(mtu.map_or(m, |old: u16| old.min(m)));
            }
        }
        let (Some(c1), Some(c2)) = (c1, c2) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "BlueZ: the Matter service lacks C1 or C2",
            ));
        };
        // Without an MTU from BlueZ (before 5.62, or not exchanged yet) the request says 0 and
        // the peripheral, which knows the MTU, chooses.
        let mtu = mtu.filter(|m| *m >= MIN_ATT_MTU);
        let mut additional = None;
        if read_c3 && let Some(c3) = &c3 {
            let options: HashMap<&str, Variant<'_>> = HashMap::new();
            match call(&self.conn, c3, GATT_CHARACTERISTIC, "ReadValue", &(options,)).await {
                Ok(reply) => match reply.body().deserialize::<Vec<u8>>() {
                    Ok(mut data) => {
                        data.truncate(MAX_ADDITIONAL_DATA);
                        additional = Some(data);
                    }
                    Err(e) => debug!("BLE: C3: {e}"),
                },
                Err(e) => debug!("BLE: reading C3 failed: {e}"),
            }
        }
        debug!("BLE: {path}: C1 {c1}, C2 {c2}, ATT_MTU {mtu:?}");
        let link = BluezLink {
            conn: self.conn.clone(),
            device: path.to_string(),
            c1,
            c2,
            events,
        };
        BtpChannel::open(link, mtu, additional).await
    }
}

/// C1 and C2 of a connected device.
struct BluezLink {
    conn: Connection,
    device: String,
    c1: String,
    c2: String,
    /// PropertiesChanged of the device and everything below it.
    events: MessageStream,
}

impl GattLink for BluezLink {
    async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let mut options: HashMap<&str, Variant<'_>> = HashMap::new();
        options.insert("type", Variant::from("request"));
        call(
            &self.conn,
            &self.c1,
            GATT_CHARACTERISTIC,
            "WriteValue",
            &(data, options),
        )
        .await
        .map(|_| ())
    }

    async fn subscribe(&mut self) -> io::Result<()> {
        call(&self.conn, &self.c2, GATT_CHARACTERISTIC, "StartNotify", &())
            .await
            .map(|_| ())
    }

    async fn indication(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let m = next(&mut self.events).await?;
            let header = m.header();
            let Some(path) = header.path().map(|p| p.as_str()) else {
                continue;
            };
            let Ok((iface, changed, _)) = m.body().deserialize::<(String, Properties, Vec<String>)>() else {
                continue;
            };
            if path == self.c2 && iface == GATT_CHARACTERISTIC {
                if let Some(value) = changed.get("Value").and_then(as_bytes) {
                    return Ok(value);
                }
            } else if path == self.device
                && iface == DEVICE
                && changed.get("Connected").and_then(as_bool) == Some(false)
            {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "BlueZ: the device disconnected",
                ));
            }
        }
    }

    async fn close(&mut self) {
        if let Err(e) = call(&self.conn, &self.c2, GATT_CHARACTERISTIC, "StopNotify", &()).await {
            debug!("BLE: StopNotify: {e}");
        }
        if let Err(e) = call(&self.conn, &self.device, DEVICE, "Disconnect", &()).await {
            debug!("BLE: Disconnect: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_from_paths() {
        assert_eq!(
            address_from_path("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF"),
            "AA:BB:CC:DD:EE:FF"
        );
    }

    #[test]
    fn service_data_from_properties() {
        let mut service_data: HashMap<String, Variant<'_>> = HashMap::new();
        service_data.insert(
            SERVICE_UUID.to_uppercase(),
            Variant::from(vec![0x00u8, 0x00, 0x0F, 0xF1, 0xFF, 0x00, 0x80, 0x00]),
        );
        let mut props: Properties = HashMap::new();
        props.insert(
            "ServiceData".into(),
            OwnedVariant::try_from(Variant::from(service_data)).unwrap(),
        );
        let ad = matter_advertisement(&props).unwrap();
        assert_eq!(
            (ad.discriminator, ad.vendor_id, ad.product_id),
            (3840, 0xFFF1, 0x8000)
        );
        props.insert("Powered".into(), OwnedVariant::from(true));
        assert_eq!(props.get("Powered").and_then(as_bool), Some(true));
    }
}
