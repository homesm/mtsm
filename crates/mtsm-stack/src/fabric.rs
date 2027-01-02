//! mtsm's own fabric: its root certificate authority, the controller's operational identity, the
//! identity protection key, and the derived values CASE and mDNS use.

use mtsm_crypto::KeyPair;
use mtsm_crypto::cert::{Authority, MatterCert};

use crate::cr;
use crate::error::{Error, Result};

/// The controller's node id in its own fabric (the value Matter servers commonly use).
pub const CONTROLLER_NODE_ID: u64 = 112_233;
/// The vendor id mtsm commissions under: the CSA test vendor until the project has its own.
pub const DEFAULT_ADMIN_VENDOR_ID: u16 = 0xfff1;
/// Device node ids are given from here on.
pub const FIRST_DEVICE_NODE_ID: u64 = 1;

/// What is stored of a fabric (all of it secret: the root key signs every device's certificate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FabricRecord {
    pub fabric_id: u64,
    pub rcac_id: u64,
    pub vendor_id: u16,
    pub root_secret: [u8; 32],
    pub root_cert: Vec<u8>,
    pub controller_node_id: u64,
    pub controller_secret: [u8; 32],
    pub controller_noc: Vec<u8>,
    pub ipk_epoch: [u8; 16],
    /// The label the fabric carries on its devices (at most 32 characters).
    pub label: String,
    /// The network's name for people.
    pub name: String,
    pub created_ms: u64,
}

/// A fabric ready for use.
pub struct Fabric {
    pub record: FabricRecord,
    pub authority: Authority,
    pub controller_key: KeyPair,
    pub root_public: [u8; 65],
    pub compressed_fabric_id: u64,
    /// The operational identity protection key (derived from the epoch key).
    pub ipk: [u8; 16],
}

/// Certificates mtsm issues: valid from a year ago (devices with unset clocks accept them) and
/// without expiry.
fn validity() -> mtsm_crypto::cert::Validity {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    mtsm_crypto::cert::Validity::from_unix(now)
}

impl Fabric {
    /// A new fabric with a random fabric id, a new root and a controller certificate.
    pub fn create(vendor_id: u16, label: &str, name: &str) -> Result<Fabric> {
        let mut fabric_id = cr::random_u64() & 0x7fff_ffff_ffff_ffff;
        if fabric_id == 0 {
            fabric_id = 1;
        }
        let rcac_id = cr::random_u64() & 0x7fff_ffff_ffff_ffff | 1;
        let authority =
            Authority::new(rcac_id, Some(fabric_id), validity()).map_err(|e| Error::Crypto(e.to_string()))?;
        let controller_key = KeyPair::generate();
        let noc = authority
            .issue_noc(
                &controller_key.public(),
                CONTROLLER_NODE_ID,
                fabric_id,
                &[],
                validity(),
            )
            .map_err(|e| Error::Crypto(e.to_string()))?;
        let record = FabricRecord {
            fabric_id,
            rcac_id,
            vendor_id,
            root_secret: authority.keypair().secret(),
            root_cert: authority.root_cert_tlv(),
            controller_node_id: CONTROLLER_NODE_ID,
            controller_secret: controller_key.secret(),
            controller_noc: noc.encode_tlv(),
            ipk_epoch: cr::random(),
            label: label.chars().take(32).collect(),
            name: name.chars().take(60).collect(),
            created_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        };
        Fabric::open(record)
    }

    /// Opens a stored fabric.
    pub fn open(record: FabricRecord) -> Result<Fabric> {
        let authority = Authority::from_parts(&record.root_secret, &record.root_cert)
            .map_err(|e| Error::Crypto(e.to_string()))?;
        let root_public = authority.root_cert().public_key;
        if root_public != authority.keypair().public() {
            return Err(Error::Crypto(
                "the stored root key does not match the root certificate".into(),
            ));
        }
        let controller_key =
            KeyPair::from_secret(&record.controller_secret).map_err(|e| Error::Crypto(e.to_string()))?;
        let compressed_fabric_id = mtsm_crypto::fabric::compressed_fabric_id(&root_public, record.fabric_id);
        let ipk = mtsm_crypto::fabric::operational_ipk(&record.ipk_epoch, compressed_fabric_id);
        Ok(Fabric {
            record,
            authority,
            controller_key,
            root_public,
            compressed_fabric_id,
            ipk,
        })
    }

    pub fn fabric_id(&self) -> u64 {
        self.record.fabric_id
    }

    /// The network's id in mtsm: the compressed fabric id, which mDNS names carry too.
    pub fn network_id(&self) -> u64 {
        self.compressed_fabric_id
    }

    pub fn node_id(&self) -> u64 {
        self.record.controller_node_id
    }

    /// Signs a device's operational certificate for `public_key`.
    pub fn issue_noc(&self, public_key: &[u8; 65], node_id: u64) -> Result<Vec<u8>> {
        let noc = self
            .authority
            .issue_noc(public_key, node_id, self.record.fabric_id, &[], validity())
            .map_err(|e| Error::Crypto(e.to_string()))?;
        Ok(noc.encode_tlv())
    }

    /// The operational instance name of a node in mDNS.
    pub fn instance_name(&self, node_id: u64) -> String {
        format!("{:016X}-{:016X}", self.compressed_fabric_id, node_id)
    }

    /// Checks a peer's operational certificate (and intermediate) against this fabric's root;
    /// returns the peer's public key.
    pub fn verify_peer(&self, noc: &[u8], icac: Option<&[u8]>, node_id: u64) -> Result<[u8; 65]> {
        let noc = MatterCert::decode_tlv(noc).map_err(|e| Error::Crypto(format!("peer NOC: {e}")))?;
        let issuer_public = match icac {
            Some(i) => {
                let icac = MatterCert::decode_tlv(i).map_err(|e| Error::Crypto(format!("peer ICAC: {e}")))?;
                icac.verify_signed_by(&self.root_public)
                    .map_err(|e| Error::Crypto(format!("peer ICAC: {e}")))?;
                if icac.fabric_id().is_some_and(|f| f != self.record.fabric_id) {
                    return Err(Error::Crypto("peer ICAC is of another fabric".into()));
                }
                icac.public_key
            }
            None => self.root_public,
        };
        noc.verify_signed_by(&issuer_public)
            .map_err(|e| Error::Crypto(format!("peer NOC: {e}")))?;
        if noc.node_id() != Some(node_id) {
            return Err(Error::Crypto(format!(
                "peer NOC is for node {:?}, not {node_id:#x}",
                noc.node_id()
            )));
        }
        if noc.fabric_id() != Some(self.record.fabric_id) {
            return Err(Error::Crypto("peer NOC is of another fabric".into()));
        }
        Ok(noc.public_key)
    }
}

impl FabricRecord {
    /// The stored form (TLV).
    pub fn encode(&self) -> Vec<u8> {
        use mtsm_tlv::{Tag, Writer, ctx};
        let mut w = Writer::with_capacity(512);
        w.start_struct(Tag::Anonymous)
            .uint(ctx(0), 1)
            .uint(ctx(1), self.fabric_id)
            .uint(ctx(2), self.rcac_id)
            .uint(ctx(3), u64::from(self.vendor_id))
            .bytes(ctx(4), &self.root_secret)
            .bytes(ctx(5), &self.root_cert)
            .uint(ctx(6), self.controller_node_id)
            .bytes(ctx(7), &self.controller_secret)
            .bytes(ctx(8), &self.controller_noc)
            .bytes(ctx(9), &self.ipk_epoch)
            .str(ctx(10), &self.label)
            .str(ctx(11), &self.name)
            .uint(ctx(12), self.created_ms)
            .end();
        w.into_bytes()
    }

    pub fn decode(data: &[u8]) -> Result<FabricRecord> {
        let v = mtsm_tlv::decode(data)?.value;
        if v.opt_u64(0) != Some(1) {
            return Err(Error::Invalid("unknown fabric record format".into()));
        }
        let arr = |n: u8, name: &'static str| -> Result<Vec<u8>> { Ok(v.req_bytes(n, name)?.to_vec()) };
        Ok(FabricRecord {
            fabric_id: v.req_u64(1, "fabric_id")?,
            rcac_id: v.req_u64(2, "rcac_id")?,
            vendor_id: v.req_u16(3, "vendor_id")?,
            root_secret: arr(4, "root_secret")?
                .try_into()
                .map_err(|_| Error::Invalid("root key".into()))?,
            root_cert: arr(5, "root_cert")?,
            controller_node_id: v.req_u64(6, "controller_node_id")?,
            controller_secret: arr(7, "controller_secret")?
                .try_into()
                .map_err(|_| Error::Invalid("controller key".into()))?,
            controller_noc: arr(8, "controller_noc")?,
            ipk_epoch: arr(9, "ipk")?
                .try_into()
                .map_err(|_| Error::Invalid("IPK".into()))?,
            label: v.opt_str(10).unwrap_or("").to_owned(),
            name: v.opt_str(11).unwrap_or("").to_owned(),
            created_ms: v.opt_u64(12).unwrap_or(0),
        })
    }
}
