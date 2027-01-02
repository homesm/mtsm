#!/usr/bin/env python3
"""Regenerates mtsm-crypto's bundled data and test vectors (see ../PROVENANCE.md).

Usage: python3 -I extract.py <connectedhomeip checkout> <matter.js checkout>

Writes, relative to the crate:
  data/paa-production.der   production PAA roots (connectedhomeip credentials/production/paa-root-certs)
  data/paa-test.der         test PAA roots (credentials/development/paa-root-certs) not already in production
  tests/data/opcerts.txt    operational certificate vectors (CHIPCert_test_vectors.cpp, matter.js TestCertificates.ts)
  tests/data/commissioner_dut.txt   attestation vectors (credentials/development/commissioner_dut)
  tests/data/chip_attestation.txt   CHIP test DAC/PAI/PAA certificates and keys (credentials/test/attestation)
                                    and the CD signing certificates (credentials/development/cd-certs)

Only P-256/ecdsa-with-SHA256 roots are kept (mtsm-crypto does not verify ML-DSA chains).
Each .der blob is a plain concatenation of DER certificates.
"""
import base64
import json
import os
import re
import sys

ECDSA_SHA256 = bytes.fromhex("06082a8648ce3d040302")
PRIME256V1 = bytes.fromhex("06082a8648ce3d030107")

crate = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
chip, mjs = sys.argv[1], sys.argv[2]


def read(p):
    with open(p, "rb") as f:
        return f.read()


def der_len(b):
    """Total length of the DER element at the start of b."""
    if b[1] < 0x80:
        return 2 + b[1]
    n = b[1] & 0x7F
    return 2 + n + int.from_bytes(b[2 : 2 + n], "big")


def p256_cert(der):
    return der[0] == 0x30 and der_len(der) == len(der) and ECDSA_SHA256 in der and PRIME256V1 in der


def roots(directory):
    out = []
    for name in sorted(os.listdir(directory)):
        if name.endswith(".der"):
            der = read(os.path.join(directory, name))
            if p256_cert(der):
                out.append((name, der))
    return out


def write(path, data, mode="wb"):
    full = os.path.join(crate, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, mode) as f:
        f.write(data)


# PAA roots -------------------------------------------------------------------------------------
prod = roots(os.path.join(chip, "credentials/production/paa-root-certs"))
seen = set()
blob = b""
for _, der in prod:
    if der not in seen:
        seen.add(der)
        blob += der
write("data/paa-production.der", blob)
test = [d for _, d in roots(os.path.join(chip, "credentials/development/paa-root-certs")) if d not in seen]
tblob = b""
for der in test:
    if der not in seen:
        seen.add(der)
        tblob += der
write("data/paa-test.der", tblob)
print(f"production roots: {len(blob)} bytes, test roots: {len(tblob)} bytes")

# Operational certificates ----------------------------------------------------------------------
lines = []
src = open(os.path.join(chip, "src/credentials/tests/CHIPCert_test_vectors.cpp")).read()
arrays = {
    m.group(1): bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(2)))
    for m in re.finditer(r"ByteSpan (sTestCert_\w+)\(\(const uint8_t\[\]\)\{(.*?)\}\);", src, re.S)
}
for name, tlv in arrays.items():
    if name.endswith("_Chip") and not name.endswith("Err01_Chip"):
        base = name[len("sTestCert_") : -len("_Chip")]
        der = arrays.get(f"sTestCert_{base}_DER")
        if der is not None:
            lines.append(f"chip|{base}|{tlv.hex()}|-|{der.hex()}")

ts = open(os.path.join(mjs, "packages/protocol/test/certificate/TestCertificates.ts")).read()
sets = ts.split("export const CERTIFICATE_SETS = {", 1)[1].split("\n};", 1)[0]
for m in re.finditer(r'\n    (?:"([^"]+)"|(\w+)): \{(.*?)\n    \},', sets, re.S):
    set_name = (m.group(1) or m.group(2)).replace("|", "/")
    for k in re.finditer(r"(ROOT|ICAC|NOC): \{(.*?)\n        \}", m.group(3), re.S):
        hexes = dict(re.findall(r'(TLV|ASN1): Bytes\.fromHex\(\s*"([0-9a-fA-F]+)"', k.group(2)))
        lines.append(f"matterjs|{set_name}/{k.group(1)}|{hexes['TLV']}|{hexes.get('ASN1', '-')}|-")
ext = ts.split("export const EXTERNAL_TEST_CERTIFICATES = {", 1)[1]
for name, b64 in re.findall(r'(\w+)_ASN1: Bytes\.fromBase64\(\s*((?:"[^"]+"\s*\+?\s*)+)', ext):
    der = base64.b64decode("".join(re.findall(r'"([^"]+)"', b64)))
    lines.append(f"matterjs|external/{name}|-|-|{der.hex()}")
cat = re.search(r'TEST_NOC_CERT_CAT_ASN1 = Bytes\.fromHex\(\s*"([0-9a-fA-F]+)"', ts).group(1)
lines.append(f"matterjs|cat3/NOC_TBS|-|{cat}|-")
write("tests/data/opcerts.txt", ("\n".join(lines) + "\n").encode())
print(f"operational vectors: {len(lines)}")

# Commissioner DUT attestation vectors -----------------------------------------------------------
dut = os.path.join(chip, "credentials/development/commissioner_dut")
rows = []
for name in sorted(os.listdir(dut)):
    p = os.path.join(dut, name, "test_case_vector.json")
    if not os.path.exists(p):
        continue
    j = json.load(open(p))
    ok = 1 if j["is_success_case"] == "true" else 0
    rows.append(
        f"{name}|{ok}|{j['basic_info_pid']}|{j['dac_cert']}|{j['pai_cert']}|{j['certification_declaration']}|{j['dac_private_key']}"
    )
write("tests/data/commissioner_dut.txt", ("\n".join(rows) + "\n").encode())
print(f"commissioner DUT vectors: {len(rows)}")

# CHIP test attestation certificates -------------------------------------------------------------
att = os.path.join(chip, "credentials/test/attestation")


def ec_secret(sec1):
    # ECPrivateKey ::= SEQUENCE { version 1, privateKey OCTET STRING, ... }
    i = 2 if sec1[1] < 0x80 else 2 + (sec1[1] & 0x7F)
    assert sec1[i : i + 3] == b"\x02\x01\x01" and sec1[i + 3] == 0x04
    n = sec1[i + 4]
    return sec1[i + 5 : i + 5 + n]


rows = []
for base in [
    "Chip-Test-PAA-FFF1",
    "Chip-Test-PAA-NoVID",
    "Chip-Test-PAI-FFF1-8000",
    "Chip-Test-PAI-FFF1-noPID",
    "Chip-Test-PAI-FFF2-8001",
    "Chip-Test-DAC-FFF1-8000-0000",
    "Chip-Test-DAC-FFF1-8000-0001",
    "Chip-Test-DAC-FFF2-8001-0008",
]:
    cert = os.path.join(att, base + "-Cert.der")
    key = os.path.join(att, base + "-Key.der")
    if os.path.exists(cert) and os.path.exists(key):
        rows.append(f"{base}|{read(cert).hex()}|{ec_secret(read(key)).hex()}")
cd_certs = os.path.join(chip, "credentials/development/cd-certs")
for name in sorted(os.listdir(cd_certs)):
    if name.endswith(".der"):
        rows.append(f"{name[: -len('.der')]}|{read(os.path.join(cd_certs, name)).hex()}|-")
write("tests/data/chip_attestation.txt", ("\n".join(rows) + "\n").encode())
print(f"CHIP attestation certificates: {len(rows)}")
