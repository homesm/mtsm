# mtsm design

mtsm is a Matter controller: it commissions devices into its own fabric, keeps one CASE session
and one wildcard subscription per device, caches every attribute, and offers the devices to
people (its web UI), to programs (HTTP API, WebSocket, MQTT, the Matter-server-compatible
WebSocket used by Home Assistant's Matter integration) and to HomeSM (the module role).

## Crates

| Crate | What it holds | Depends on |
|---|---|---|
| `mtsm-tlv` | Matter TLV: decoder into `Element`/`Value`, `Writer` | — |
| `mtsm-crypto` | randomness, SHA-256, HMAC, HKDF, PBKDF2, AES-CCM, P-256 ECDSA/ECDH, SPAKE2+, Matter operational certificates (TLV ⇄ X.509 DER), a certificate authority, CSR parsing, X.509 DER parsing, device attestation (DAC/PAI/PAA, certification declaration), fabric derivations (compressed fabric id, IPK, destination id) | `mtsm-tlv` |
| `mtsm-model` | the data model generated from connectedhomeip's ZAP XML: clusters, attributes, commands, events, enums, bitmaps, structs, device types, vendor names; TLV ⇄ JSON conversions | `mtsm-tlv` |
| `mtsm-proto` | wire formats without I/O: the message and protocol headers, secure-channel messages (PBKDF, PAKE, Sigma, status report), interaction-model messages (read, subscribe, report, write, invoke, timed, status) | `mtsm-tlv` |
| `mtsm-discovery` | setup payloads (QR code, manual code), DNS message codec, the async mDNS browser/resolver, BTP (Bluetooth transport protocol) and the BlueZ central (Linux) | `mtsm-tlv` |
| `mtsm-stack` | the controller: UDP transport, sessions, message counters, MRP, exchanges, PASE and CASE, the interaction-model client, commissioning, fabric storage, the node manager (connections, subscriptions, attribute cache, reconnects) | all of the above |
| `mtsm` (root) | the program: configuration, storage, HTTP API, WebSocket, Matter-server-compatible WebSocket, MQTT and Home Assistant discovery, web UI serving, HomeSM module role, backups, logs | all |

## Interfaces between crates

### mtsm-crypto

```text
rand::fill(&mut [u8]); rand::array::<N>() -> [u8; N]; rand::u16/u32/u64()
sha256(&[u8]) -> [u8; 32]; Sha256::new().update(..).finish()
hmac_sha256(key, data) -> [u8; 32]
hkdf_sha256(ikm, salt, info, out: &mut [u8])
pbkdf2_sha256(password, salt, iterations, out: &mut [u8])
aead::encrypt(key: &[u8;16], nonce: &[u8;13], aad, plaintext) -> Vec<u8>   // ciphertext || 16-byte tag
aead::decrypt(key, nonce, aad, ciphertext_and_tag) -> Result<Vec<u8>>
KeyPair::generate() / from_secret(&[u8;32]) / secret() -> [u8;32] / public() -> [u8;65]
KeyPair::sign(msg) -> [u8;64]        // ECDSA P-256 SHA-256, r || s
KeyPair::ecdh(peer_public: &[u8]) -> Result<[u8;32]>
verify(public: &[u8], msg, signature: &[u8;64]) -> Result<()>
spake2p::w0_w1(passcode, salt, iterations) -> ([u8;32], [u8;32])
spake2p::verifier(passcode, salt, iterations) -> [u8; 97]   // w0 || L
spake2p::Prover::new(context_hash: [u8;32], w0, w1) ; .pa() -> [u8;65] ;
    .finish(pb, cb) -> Result<Confirmed { ca: [u8;32], ke: [u8;16] }>
spake2p::Verifier (the device side; for tests and loopback)
cert::MatterCert { decode_tlv, encode_tlv, tbs_der, to_der, from_der, verify_signed_by(pub),
                   node_id(), fabric_id(), rcac_id(), icac_id(), cats(), public_key }
cert::Authority { new(rcac_id, fabric_id), from_parts(..), root_cert(), issue_noc(pub, node_id,
                   fabric_id, cats) -> MatterCert, keypair }
csr::public_key_of(der) -> Result<[u8;65]>   // checks the CSR's own signature
x509::Certificate::parse(der) -> Result<Certificate>   // subject/issuer, VID/PID, keys, SKID/AKID
attestation::verify(&AttestationInput, &PaaStore, now_unix) -> AttestationReport
attestation::verify_nocsr(elements, signature, challenge, dac_public, csr_nonce) -> Result<[u8;65]>
fabric::compressed_fabric_id(root_public: &[u8;65], fabric_id) -> u64
fabric::operational_ipk(epoch_key: &[u8;16], compressed_fabric_id: u64) -> [u8;16]
fabric::destination_id(ipk, initiator_random, root_public, fabric_id, node_id) -> [u8;32]
```

### mtsm-model

```text
cluster(id) -> Option<&'static Cluster>; cluster_by_name(name); clusters() -> &'static [Cluster]
Cluster { id, name, attributes, commands, events, features }
Attribute { id, name, ty: Type, nullable, writable, list, ... }
Command { id, name, fields, response: Option<u32>, timed, ... }
device_type(id) -> Option<&'static DeviceType>; vendor_name(id) -> Option<&'static str>
json::tlv_to_json(&Value) -> serde_json::Value            // Matter-server form: struct members
                                                          // keyed by tag number as text, bytes
                                                          // as base64, numbers as numbers
json::tlv_to_named(&Type, &Value) -> serde_json::Value    // field names, for mtsm's own API
json::json_to_tlv(&Type, &serde_json::Value) -> Result<Value> // by field name or tag number
json::command_fields(&Command, &serde_json::Value) -> Result<Value>
```

### mtsm-discovery

```text
setup_payload::parse(code: &str) -> Result<SetupPayload>  // "MT:…" or an 11/21-digit code
SetupPayload { vendor_id, product_id, flow, capabilities, discriminator, short, passcode }
    .to_qr() / .to_manual()
mdns::Mdns::start(MdnsConfig) -> io::Result<Mdns>   // shared, cheap to clone
Mdns::browse_commissionable(filter, timeout) -> Vec<CommissionableNode>
Mdns::resolve_operational(compressed_fabric_id, node_id, timeout) -> Option<OperationalNode>
Mdns::operational_events() -> broadcast::Receiver<OperationalNode>
ble::Central::new() -> io::Result<Central>     // Linux (BlueZ); elsewhere Unsupported
Central::scan(filter, timeout) -> Vec<BleCommissionable>
Central::connect(&BleCommissionable) -> io::Result<BtpChannel>; BtpChannel::send/recv/close
```

### mtsm-stack

```text
Controller::start(ControllerConfig, Storage) -> Controller
Controller::commission(code, NetworkCredentials) -> Result<NodeId>
Controller::nodes() / node(id) -> NodeSnapshot (attributes, availability)
Controller::read / write / invoke / open_commissioning_window / remove_node
Controller::events() -> broadcast::Receiver<ControllerEvent>  // attribute, event, node, availability
```

## How a node is kept

- **One CASE session and one subscription per node.** The subscription is a wildcard over every
  attribute and every urgent event, fabric-filtered, with the data versions mtsm already has, so
  after a restart only changed clusters are sent again. Its floor is 0 s; its ceiling is 60 s
  for mains-powered devices, 3 minutes for sleepy Thread devices, 10 minutes for battery devices
  and the idle duration for ICDs, plus 10 % (at least 10 s).
- **Each node has a task that sleeps.** It wakes at the subscription's liveness deadline (the
  maximum interval plus twice the time an answer may take), when its session closes, when an
  mDNS announcement arrives (an online node is then read once, at most every minute, to catch a
  restart within seconds), or when someone asks for an interview. Nothing is read on a timer.
- **Reconnecting:** at once after a subscription is lost, then after 15 s, doubling to
  10 minutes, with jitter; an mDNS announcement of the node starts the next attempt at once. A
  node is unavailable after two failed attempts. A device that ends its subscriptions within a
  minute, twice or more in a row, gets the same growing pauses and is unavailable meanwhile;
  someone's request for a new connection is not held up. At most 15 nodes are in a handshake at once; the
  others wait for their turn, and one place stays free for adding a device.
- **Addresses:** an mDNS announcement needs no proof, so it moves nothing by itself. A live
  session stays where the device last answered; every other retransmission tries the announced
  address, and the session moves when the device answers from there. Only the newest message of a
  session moves it. An attempt to connect tries at most four addresses, one after the other: the
  one mDNS puts first, the one the device last answered at, then the others, also those announced
  meanwhile. Each gets at most 60 s, and an announced waiting time counts as at most 5 s there; a
  device that sleeps longer than that is reached when it announces itself.
- **Work that is stopped leaves nothing behind.** A handshake frees its place and a commissioning
  closes its sessions and its Bluetooth link however they end, also when a person stops them or a
  time limit drops them. A removal, and the first reading of a device that has joined, go on to
  their end without their caller.
- **The cache** holds every attribute the node reported (TLV values) and the cluster data
  versions; changes go to listeners as they come. A report's versions count once its last part is
  there. When a report breaks off, the new values that came are told, a list or an endpoint that
  may be incomplete stays as before, and the clusters lose their versions, so that the next
  subscription (made at once) brings them whole. A read of single attributes sets no versions.
- **The cache in the database** is written 2 s after a structural change (descriptors, basic
  information), within 5 minutes of an event, within an hour of a value change, and when the
  program stops. A node keeps 2 MiB of attributes at most; what a device reports beyond is not
  kept, and the log says so.
- **Networks:** each network is a fabric with its own root; node ids are unique across all of
  them. The network id is the fabric's compressed fabric id.
- **What must survive a power cut is synced:** networks, new devices, settings and removals
  (SQLite `synchronous = FULL`); a node's later records are a cache and are not. A new network or
  device counts as added once its record is on disk. When the write fails, the network is not made
  and the device leaves the network again, and the person is told why.
- **A damaged database stops the start.** When a row cannot be read, a network cannot be opened or
  devices are stored without any network, the controller does not start and says why. It never
  makes a new network then, and never moves a device to another one: the lost key may still be in
  a backup.
- **A stopped network** (`Controller::stop_network`, the HomeSM module's `network_stop`): every
  session with its nodes ends with a CloseSession, so the devices drop the subscriptions, its
  nodes are unavailable, and their tasks wait without a timer until `start_network`; nothing
  connects to them meanwhile, and reads, writes, commands, interviews and commissioning into it
  are refused. The stopped networks are stored (the setting `stopped_networks`), so they stay
  stopped when the controller starts again. `restart_network` ends every session of a running
  network and connects again at once, or starts a stopped one.

## Limits

| Limit | Value | Where |
|---|---|---|
| UDP message | 1232 bytes | `mtsm_proto::message::MAX_UDP_MESSAGE` |
| Secure sessions, handshakes, exchanges | 256, 16, 512 | `mtsm_stack::exchange` |
| Nodes in a handshake at once | 15 | `mtsm_stack::controller::MAX_CONNECTING` |
| CASE per address, addresses per attempt, retransmission interval taken from an announcement | 60 s, 4, 5 s | `mtsm_stack::case`, `mtsm_stack::controller` |
| Messages queued per exchange, peer-opened exchanges waiting | 8, 64 | `mtsm_stack::exchange` |
| MRP | 5 transmissions, backoff 1.6, jitter 0.25, margin 1.1, standalone ack 200 ms | `mtsm_stack::exchange::mrp` |
| Duplicate detection window | 32 counters | `mtsm_stack::session::COUNTER_WINDOW` |
| Report chunks per interaction | 512 | `mtsm_stack::im::MAX_CHUNKS` |
| Data version filters per subscription | 40 | `mtsm_stack::node::MAX_VERSION_FILTERS` |
| Attributes kept per node | 2 MiB | `mtsm_stack::node::MAX_NODE_BYTES` |
| Nodes, networks | 1000, 16 | `mtsm_stack::controller` |
| Controller events buffered | 2048 (a slower listener resynchronises) | `mtsm_stack::controller::EVENTS_QUEUE` |
| Discovery for commissioning | 30 s (at most 300 s) | `mtsm_stack::controller::DISCOVERY_TIMEOUT` |
| PASE per address, interview | 30 s, 180 s | `mtsm_stack::controller` |
| Devices on the network one code is tried with, addresses of each | 4, 4 (one that refuses does not end the search) | `mtsm_stack::controller` |
| mDNS cache, interfaces, addresses per node | 512 records, 16, 16 | `mtsm_discovery::mdns` |
| DNS message | 9000 bytes, 256 records | `mtsm_discovery::dns` |
| BTP message, window | 4096 bytes, 6 | `mtsm_discovery::btp` |
| Certificates | 400 bytes TLV, 600 bytes DER, X.509 1024 bytes | `mtsm_crypto::cert`, `x509` |
| Database writes queued | 1024 | `src/storage.rs` |
| Log lines in memory | 1000 lines, 256 KiB | `src/logging.rs` |
| Matter server WebSocket | 512 messages queued per client (a slower client is disconnected), 4 MiB per message in, 32 commands running, 16 clients | `src/compat.rs` |
| HTTP body | 4 MiB | `src/api.rs` |
| Browser sessions, API tokens | 64, 32 | `src/auth.rs` |
