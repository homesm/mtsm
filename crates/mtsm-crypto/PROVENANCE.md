# mtsm-crypto: provenance of bundled data and test vectors

All third-party material below is Apache-2.0. `data/extract.py` regenerates every file from the
two checkouts named here:

    python3 -I data/extract.py <connectedhomeip checkout> <matter.js checkout>

| Source | Commit |
|---|---|
| connectedhomeip (project-chip/connectedhomeip) | `9fb3392c3076c700a2a0ad0f6306880fc06865e6` (2026-11-07) |
| matter.js (matter-js/matter.js) | `c02fc550cf3c4ef490783348bf9d4af2bfbce65b` (2026-11-08) |

## Bundled into the library

| File | Content | From |
|---|---|---|
| `data/paa-production.der` | 72 production PAA roots, concatenated DER (33 450 bytes) | connectedhomeip `credentials/production/paa-root-certs/*.der` (the DCL main-net mirror) |
| `data/paa-test.der` | 55 test PAA roots not already in the production set, concatenated DER (25 732 bytes) | connectedhomeip `credentials/development/paa-root-certs/*.der` (test-net mirror and `Chip-Test-PAA-*`) |

Only roots with a P-256 key signed with ecdsa-with-SHA256 are kept: the ML-DSA development roots
are left out, since mtsm-crypto does not verify ML-DSA chains. Duplicates (byte-identical DER) are
kept once, in the production set. `attestation::PaaStore` reads both blobs in place; roots fetched
later from the DCL are added with `PaaStore::add_der`.

The certification declaration signing keys in `attestation::CD_SIGNERS` (the Matter test key and
CSA "Certification Declaration Signing Key 001" to "005") and the CSA "Matter Certification and
Testing CA" key and identifier are the values connectedhomeip builds into
`src/credentials/attestation_verifier/DefaultDeviceAttestationVerifier.cpp` and matter.js into
`packages/protocol/src/certificate/CdSigners.ts`; a test checks them against the certificates in
`credentials/development/cd-certs`.

## Test data (`tests/data`, not compiled into the library)

| File | Content | From |
|---|---|---|
| `opcerts.txt` | 18 operational certificates as TLV and signed DER | connectedhomeip `src/credentials/tests/CHIPCert_test_vectors.cpp` |
| | 27 operational certificates of real ecosystems as TLV (some with their TBSCertificate DER), 3 DER certificates, a 3-CAT TBSCertificate | matter.js `packages/protocol/test/certificate/TestCertificates.ts` |
| `commissioner_dut.txt` | 159 device attestation cases (DAC, PAI, CD, DAC key, expected result) | connectedhomeip `credentials/development/commissioner_dut/*/test_case_vector.json` |
| `chip_attestation.txt` | test PAA/PAI/DAC certificates with their private keys; CSA CD signing certificates | connectedhomeip `credentials/test/attestation`, `credentials/development/cd-certs` |

Inline vectors in the unit tests name their source next to them: RFC 4231 (HMAC), RFC 5869
(HKDF), RFC 7914 (PBKDF2), RFC 6979 (ECDSA), FIPS 180-4 (SHA-1/SHA-256),
draft-bar-cfrg-spake2plus-01 as matter.js `Spake2pTest.ts` uses it, the matter.js PASE context
hash, connectedhomeip AES-CCM, ECDH and group key vectors (`src/crypto/tests`), the Matter
specification's compressed fabric id example, matter.js `FabricTest.ts` destination ids and
`CertificatesTest.ts` CSR and fallback VendorID/ProductID certificates.
