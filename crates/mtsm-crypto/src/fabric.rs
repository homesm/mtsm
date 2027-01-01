//! Fabric derivations (Matter Core spec 4.3.2.2, 4.14.2): the compressed fabric id that names a
//! fabric in operational discovery, the operational IPK, and the CASE destination id. Also the
//! group key derivations of spec 4.17.2 (operational group key, group session id).

use crate::{hkdf_sha256_array, hmac_sha256_parts};

/// HKDF info of the compressed fabric id.
const COMPRESSED_FABRIC_INFO: &[u8] = b"CompressedFabric";
/// HKDF info of operational group keys (the IPK is group key set 0).
const GROUP_KEY_INFO: &[u8] = b"GroupKey v1.0";
/// HKDF info of the group session id.
const GROUP_KEY_HASH_INFO: &[u8] = b"GroupKeyHash";

/// The compressed fabric id: HKDF(ikm = root public key without the 0x04 prefix, salt = fabric
/// id big-endian, info "CompressedFabric"), 8 bytes read big-endian.
pub fn compressed_fabric_id(root_public: &[u8; 65], fabric_id: u64) -> u64 {
    let id: [u8; 8] = hkdf_sha256_array(
        &root_public[1..],
        &fabric_id.to_be_bytes(),
        COMPRESSED_FABRIC_INFO,
    );
    u64::from_be_bytes(id)
}

/// An operational group key from an epoch key (the operational IPK from the IPK epoch key):
/// HKDF(ikm = epoch key, salt = compressed fabric id big-endian, info "GroupKey v1.0").
pub fn operational_ipk(epoch_key: &[u8; 16], compressed_fabric_id: u64) -> [u8; 16] {
    hkdf_sha256_array(epoch_key, &compressed_fabric_id.to_be_bytes(), GROUP_KEY_INFO)
}

/// The group session id of an operational group key: HKDF(ikm = key, no salt,
/// info "GroupKeyHash"), 2 bytes big-endian.
pub fn group_session_id(operational_key: &[u8; 16]) -> u16 {
    u16::from_be_bytes(hkdf_sha256_array(operational_key, &[], GROUP_KEY_HASH_INFO))
}

/// The CASE destination id: HMAC-SHA256(IPK, initiator random || root public key ||
/// fabric id little-endian || node id little-endian).
pub fn destination_id(
    ipk: &[u8; 16],
    initiator_random: &[u8; 32],
    root_public: &[u8; 65],
    fabric_id: u64,
    node_id: u64,
) -> [u8; 32] {
    hmac_sha256_parts(
        ipk,
        &[
            initiator_random,
            root_public,
            &fabric_id.to_le_bytes(),
            &node_id.to_le_bytes(),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{hex_array, to_hex};

    // Spec 4.3.2.2 example, also connectedhomeip TestCompressedFabricIdentifier.
    const ROOT: &str = "044a9f42b1ca4840d37292bbc7f6a7e11e22200c976fc900dbc98a7a383a641cb8254a2e56d4e295a847943b4e3897c4a773e930277b4d9fbede8a052686bfacfa";

    #[test]
    fn compressed_fabric_id_spec_vector() {
        assert_eq!(
            compressed_fabric_id(&hex_array(ROOT), 0x2906_C908_D115_D362),
            0x87E1_B004_E235_A130
        );
    }

    #[test]
    fn group_keys_chip_vectors() {
        // connectedhomeip TestChipCryptoPAL TestGroup_OperationalKeyDerivation / SessionIdDerivation.
        let k1 = operational_ipk(
            &hex_array("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"),
            0x2906_C908_D115_D362,
        );
        assert_eq!(to_hex(&k1), "1f19ed3cef8a211baf306faeeee7aac6");
        let k2 = operational_ipk(
            &hex_array("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"),
            0x2906_C908_D115_D362,
        );
        assert_eq!(to_hex(&k2), "aa979a48bd8cdf293a0709b9c1eb1930");
        // The spec example (epoch key 3 with the spec's compressed fabric id).
        let k3 = operational_ipk(
            &hex_array("235bf7e62823d358dca4ba50b1535f4b"),
            0x87E1_B004_E235_A130,
        );
        assert_eq!(to_hex(&k3), "a6f5306baf6d050af23ba4bd6b9dd960");
        assert_eq!(group_session_id(&k1), 0x6c80);
        assert_eq!(group_session_id(&k2), 0x0c48);
    }

    #[test]
    fn destination_id_vectors() {
        // matter.js FabricTest "generates the correct destination ID" (ProtocolMocks fabric).
        let d = destination_id(
            &hex_array("9bc61cd9c62a2df6d64dfcaa9dc472d4"),
            &hex_array("7e171231568dfa17206b3accf8faec2f4d21b580113196f47c7c4deb810a73dc"),
            &hex_array(ROOT),
            0x2906_C908_D115_D362,
            0xCD55_44AA_7B13_EF14,
        );
        assert_eq!(
            to_hex(&d),
            "dc35dd5fc9134cc5544538c9c3fc4297c1ec3370c839136a80e10796451d4c53"
        );
        // matter.js FabricTest "destination ID 3".
        let d = destination_id(
            &hex_array("6624ed691e9b53b1f286d98117918c3a"),
            &hex_array("0b2a71876d3d090d37cb5286168ab9be0d2e7e0ccbedc1f55331b8a8051ee02f"),
            &hex_array(
                "04d89eb7e3f3226d0918f4b85832457bb9981bca7aaef58c18fb5ec07525e472b2bd1617fb75ee41bd388f94ae6a6070efc896777516a5c54aff74ec0804cdde9d",
            ),
            1,
            0x55,
        );
        assert_eq!(
            to_hex(&d),
            "b1ce1a45fd930831203024286cd609ec4f9bbe71ed8e10c2c4cab0be49a87e8a"
        );
    }
}
