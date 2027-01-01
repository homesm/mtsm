#!/usr/bin/env python3
"""Generates crates/mtsm-model/src/generated.rs from connectedhomeip's Apache-2.0 ZAP XML.

The input is the copy in third_party/chip-zap (see its PROVENANCE.md): the cluster, type and
device-type definitions of src/app/zap-templates/zcl/data-model/chip/*.xml and the vendor list
src/app/zap-templates/zcl/data-model/manufacturers.xml. Never the alliance's own data-model XML
(data_model/ in connectedhomeip), whose licence does not allow publishing it.

    python tools/gen_model.py                     regenerate generated.rs
    python tools/gen_model.py --check             fail when generated.rs is not up to date
    python tools/gen_model.py --import <chip>     first refresh third_party/chip-zap from a
                                                  connectedhomeip checkout, then regenerate

The output is deterministic: everything is sorted by id or emitted in a fixed traversal order,
so the same XML always gives the same file.
"""

import argparse
import re
import shutil
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "third_party" / "chip-zap"
OUT = ROOT / "crates" / "mtsm-model" / "src" / "generated.rs"

# Files of the chip/ directory that are not used: a manufacturer-specific test extension.
SKIP_FILES = {"clusters-extensions.xml"}

# Where the XML is known to fall short of the specification (checked against matter.js):
# - Messages' MessageStruct is fabric-scoped; the XML leaves isFabricScoped out on purpose (a
#   TODO about the SDK's own code generation).
# - OTA Software Update Requestor's AnnounceOTAProvider is a fabric-scoped command.
FABRIC_SCOPED_STRUCTS = {("MessageStruct", 0x0097)}
FABRIC_SCOPED_COMMANDS = {(0x002A, "AnnounceOTAProvider")}

WARNINGS = []


def warn(msg):
    WARNINGS.append(msg)


def die(msg):
    print("gen_model: " + msg, file=sys.stderr)
    sys.exit(1)


def num(text):
    """An integer in the XML: hex with 0x, otherwise decimal (leading zeros allowed)."""
    s = text.strip()
    neg = s.startswith("-")
    if neg:
        s = s[1:]
    v = int(s, 16) if s[:2].lower() == "0x" else int(s, 10)
    return -v if neg else v


def flag(e, name):
    return (e.get(name) or "").strip().lower() == "true"


def pascal(name):
    """Older XML names some attributes in snake case ("timed_write_boolean")."""
    if "_" in name or (name and name[0].islower()):
        return "".join(p[:1].upper() + p[1:] for p in re.split(r"[_\s]+", name) if p)
    return name


def norm(name):
    """A cluster name for matching: letters and digits, lower case ("Wake On LAN" = "Wake on LAN")."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def rust_str(s):
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ord(ch) < 0x20:
            out.append("\\u{%x}" % ord(ch))
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def upper_snake(name):
    s = re.sub(r"[^A-Za-z0-9]+", "_", name)
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", s)
    return s.strip("_").upper() or "X"


def hexid(v, width):
    return "0x%0*X" % (width, v)


# ---------------------------------------------------------------------------------------------
# Types

# XML semantic type -> (Semantic variant). Width and signedness come from chip-types.xml.
SEMANTIC = {
    "percent": "Percent",
    "percent100ths": "Percent100ths",
    "temperature": "Temperature",
    "epoch_s": "EpochS",
    "utc": "EpochS",
    "epoch_us": "EpochUs",
    "posix_ms": "PosixMs",
    "systime_us": "SystimeUs",
    "systime_ms": "SystimeMs",
    "elapsed_s": "ElapsedS",
    "tod": "TimeOfDay",
    "date": "Date",
    "node_id": "NodeId",
    "fabric_id": "FabricId",
    "fabric_idx": "FabricIndex",
    "vendor_id": "VendorId",
    "cluster_id": "ClusterId",
    "attrib_id": "AttributeId",
    "command_id": "CommandId",
    "event_id": "EventId",
    "field_id": "FieldId",
    "endpoint_no": "EndpointNo",
    "group_id": "GroupId",
    "devtype_id": "DeviceTypeId",
    "event_no": "EventNo",
    "data_ver": "DataVersion",
    "entry_idx": "EntryIndex",
    "trans_id": "TransactionId",
    "action_id": "ActionId",
    "amperage_ma": "AmperageMa",
    "voltage_mv": "VoltageMv",
    "power_mw": "PowerMw",
    "power_mva": "PowerMva",
    "power_mvar": "PowerMvar",
    "energy_mwh": "EnergyMwh",
    "energy_mvah": "EnergyMvah",
    "energy_mvarh": "EnergyMvarh",
    "money": "Money",
    "status": "Status",
    "priority": "Priority",
    "namespace": "Namespace",
    "tag": "Tag",
    "semtag": "SemanticTag",
}
# Sizes for semantic types chip-types.xml does not list.
EXTRA_SIZES = {"utc": (4, False)}
BYTES_TYPES = {"octet_string", "long_octet_string", "ipadr", "ipv4adr", "ipv6adr", "ipv6pre", "hwadr"}
STRING_TYPES = {"char_string", "long_char_string"}
GENERIC_ENUMS = {"enum8": "ENUM8", "enum16": "ENUM16"}
GENERIC_BITMAPS = {"bitmap8": "BITMAP8", "bitmap16": "BITMAP16", "bitmap32": "BITMAP32", "bitmap64": "BITMAP64"}


class Def:
    """An enum, bitmap or struct definition as written in the XML."""

    def __init__(self, kind, name, width, codes, body, fabric_scoped=False, src=""):
        self.kind = kind
        self.name = name
        self.width = width
        self.codes = codes
        self.body = body
        self.fabric_scoped = fabric_scoped
        self.src = src


class Model:
    def __init__(self):
        self.base = {}  # chip-types name -> (size, signed)
        self.defs = {}  # name -> [Def]
        self.clusters = []  # (code, element, file)
        self.globals = []  # global attribute elements
        self.device_types = []
        self.vendors = []
        # interned output
        self.enum_out = {}  # key -> static name
        self.bitmap_out = {}
        self.struct_out = {}
        self.struct_body = {}  # static name -> (name, fabric_scoped, fields static)
        self.enum_body = {}
        self.bitmap_body = {}
        self.fields_out = {}  # tuple(fields) -> static name
        self.fields_body = {}
        self.names_used = {}

    def static_name(self, prefix, base):
        stem = prefix + upper_snake(base)
        n = self.names_used.get(stem, 0) + 1
        self.names_used[stem] = n
        return stem if n == 1 else "%s_%d" % (stem, n)


def parse_field(e, index, kind):
    """A struct item, command arg or event field."""
    # ZAP reads `fieldId` for command arguments and struct items (an `id` there is ignored, and
    # Thermostat's AtomicRequest/AtomicResponse carry a wrong one), `id` for event fields; an
    # argument without either takes its position.
    fid = e.get("fieldId") if kind != "event" else e.get("id", e.get("fieldId"))
    tag = num(fid) if fid is not None else index
    name = pascal((e.get("name") or "").strip())
    ty = (e.get("type") or "").strip()
    lst = flag(e, "array")
    if ty.lower() == "array":
        lst = True
        ty = (e.get("entryType") or "").strip()
    length = e.get("length") or e.get("lenght")
    return {
        "tag": tag,
        "name": name,
        "type": ty,
        "list": lst,
        "nullable": flag(e, "isNullable"),
        "optional": flag(e, "optional"),
        "fabric_sensitive": flag(e, "isFabricSensitive"),
        "length": num(length) if (length and not lst) else 0,
        "kind": kind,
    }


def load(src):
    m = Model()
    chip = src / "chip"
    files = sorted(p for p in chip.glob("*.xml") if p.name not in SKIP_FILES)
    if not files:
        die("no XML in %s" % chip)
    for path in files:
        root = ET.parse(path).getroot()
        for t in root.iter("type"):
            if t.get("name") and t.get("size") is not None:
                m.base[t.get("name").lower()] = (int(t.get("size")), flag(t, "signed"))
        for kind in ("enum", "bitmap", "struct"):
            for e in root.findall(kind):
                name = e.get("name").strip()
                codes = [num(c.get("code")) for c in e.findall("cluster")]
                tyname = (e.get("type") or "").lower()
                if kind == "enum":
                    width = {"enum8": 8, "enum16": 16}.get(tyname)
                    if width is None:
                        die("%s: enum %s has type %r" % (path.name, name, tyname))
                    items = []
                    for it in e.findall("item"):
                        items.append((num(it.get("value")), it.get("name").strip()))
                    body = items
                elif kind == "bitmap":
                    width = {"bitmap8": 8, "bitmap16": 16, "bitmap32": 32, "bitmap64": 64}.get(tyname)
                    if width is None:
                        die("%s: bitmap %s has type %r" % (path.name, name, tyname))
                    body = [(num(f.get("mask")), f.get("name").strip()) for f in e.findall("field")]
                else:
                    width = 0
                    body = [parse_field(it, i, "struct") for i, it in enumerate(e.findall("item"))]
                fsc = flag(e, "isFabricScoped") or any((name, c) in FABRIC_SCOPED_STRUCTS for c in codes)
                d = Def(kind, name, width, codes, body, fsc, path.name)
                m.defs.setdefault(name, []).append(d)
        for cl in root.findall("cluster"):
            code = num(cl.find("code").text)
            m.clusters.append((code, cl, path.name))
        g = root.find("global")
        if g is not None:
            m.globals.extend(g.findall("attribute"))
        if path.name == "matter-devices.xml":
            m.device_types = root.findall("deviceType")
    vend = src / "manufacturers.xml"
    if vend.exists():
        seen = set()
        for mp in ET.parse(vend).getroot().findall("mapping"):
            code = num(mp.get("code"))
            name = (mp.get("translation") or "").strip()
            if code in seen or not name or name == "[Reserved]":
                continue
            seen.add(code)
            m.vendors.append((code, name))
        m.vendors.sort()
    else:
        warn("no manufacturers.xml: vendor_name() will be empty")
    return m


class Resolver:
    def __init__(self, m):
        self.m = m

    def find(self, name, ctx):
        cands = self.m.defs.get(name)
        if not cands:
            return None
        for code in ctx:
            for d in cands:
                if code in d.codes:
                    return d
        for d in cands:
            if not d.codes:
                return d
        warn("type %s used outside its clusters (ctx %s); taking %s" % (name, ctx, cands[0].src))
        return cands[0]

    def base(self, tname, length):
        t = tname.lower()
        if t == "boolean":
            return "Bool"
        if t == "single":
            return "F32"
        if t == "double":
            return "F64"
        if t in STRING_TYPES:
            return "Str { max: %d }" % min(length, 65535)
        if t in BYTES_TYPES:
            return "Bytes { max: %d }" % min(length, 65535)
        mt = re.fullmatch(r"int(8|16|24|32|40|48|56|64)([us])", t)
        if mt:
            return "%s(%s, S::None)" % ("UInt" if mt.group(2) == "u" else "Int", mt.group(1))
        if t in GENERIC_ENUMS:
            return "Enum(&%s)" % GENERIC_ENUMS[t]
        if t in GENERIC_BITMAPS:
            return "Bitmap(&%s)" % GENERIC_BITMAPS[t]
        if t in SEMANTIC:
            size, signed = self.m.base.get(t) or EXTRA_SIZES.get(t) or (None, None)
            if size is None:
                die("semantic type %s has no size" % t)
            return "%s(%d, S::%s)" % ("Int" if signed else "UInt", size * 8, SEMANTIC[t])
        return None

    def type_of(self, tname, length, ctx, stack, where):
        b = self.base(tname, length)
        if b is not None:
            return b, None
        d = self.find(tname, ctx)
        if d is None:
            die("%s: unknown type %r" % (where, tname))
        if d.kind == "enum":
            return "Enum(&%s)" % self.enum(d), d
        if d.kind == "bitmap":
            return "Bitmap(&%s)" % self.bitmap(d), d
        return "Struct(&%s)" % self.struct(d, ctx[0] if ctx else None, stack), d

    def enum(self, d):
        items = []
        seen = set()
        for v, n in sorted(d.body, key=lambda x: x[0]):
            if v in seen:
                warn("enum %s: value %d defined twice" % (d.name, v))
                continue
            seen.add(v)
            items.append((v, n))
        key = (d.name, d.width, tuple(items))
        if key not in self.m.enum_out:
            s = self.m.static_name("E_", d.name)
            self.m.enum_out[key] = s
            self.m.enum_body[s] = key
        return self.m.enum_out[key]

    def bitmap(self, d):
        bits = tuple(sorted(d.body, key=lambda x: (x[0], x[1])))
        key = (d.name, d.width, bits)
        if key not in self.m.bitmap_out:
            s = self.m.static_name("B_", d.name)
            self.m.bitmap_out[key] = s
            self.m.bitmap_body[s] = key
        return self.m.bitmap_out[key]

    def struct(self, d, ref, stack):
        if d.name in stack:
            die("struct %s contains itself" % d.name)
        ctx = ([ref] if ref is not None else []) + [c for c in d.codes if c != ref]
        fields = [self.field(f, ctx, stack + [d.name], "struct " + d.name) for f in d.body]
        if d.fabric_scoped and not any(f[0] == 254 for f in fields):
            fields.append((254, "FabricIndex", "UInt(8, S::FabricIndex)", ()))
        fl = self.fields(fields, "struct " + d.name)
        key = (d.name, d.fabric_scoped, fl)
        if key not in self.m.struct_out:
            s = self.m.static_name("S_", d.name)
            self.m.struct_out[key] = s
            self.m.struct_body[s] = key
        return self.m.struct_out[key]

    def field(self, f, ctx, stack, where):
        ty, _ = self.type_of(f["type"], f["length"], ctx, stack, "%s.%s" % (where, f["name"]))
        fl = []
        if f["list"]:
            fl.append("L")
        if f["nullable"]:
            fl.append("N")
        if f["optional"]:
            fl.append("O")
        if f["fabric_sensitive"]:
            fl.append("FS")
        return (f["tag"], f["name"], ty, tuple(fl))

    def fields(self, fields, where):
        fields = sorted(fields, key=lambda x: x[0])
        tags = [f[0] for f in fields]
        if len(set(tags)) != len(tags):
            die("%s: duplicate field ids %s" % (where, tags))
        for t in tags:
            if not 0 <= t <= 255:
                die("%s: field id %d out of range" % (where, t))
        key = tuple(fields)
        if not key:
            return None
        if key not in self.m.fields_out:
            s = "FL%d" % len(self.m.fields_out)
            self.m.fields_out[key] = s
            self.m.fields_body[s] = key
        return self.m.fields_out[key]


PRIV_READ = {"view": None, "operate": "RO", "manage": "RM", "administer": "RA"}
PRIV_WRITE = {"view": None, "operate": None, "manage": "WM", "administer": "WA"}
PRIV_INVOKE = {"view": None, "operate": None, "manage": "IM", "administer": "IA"}


def access(e, op):
    for a in e.findall("access"):
        if a.get("op") == op:
            return (a.get("privilege") or a.get("role") or "").lower(), flag(a, "fabricSensitive")
    return None, False


def attr_name(e):
    return pascal((e.get("name") or (e.text or "")).strip())


def build_attribute(r, a, ctx, where):
    name = attr_name(a)
    ty = (a.get("type") or "").strip()
    lst = ty.lower() == "array"
    if lst:
        ty = (a.get("entryType") or "").strip()
    length = a.get("length")
    tyr, d = r.type_of(ty, num(length) if (length and not lst) else 0, ctx, [], "%s.%s" % (where, name))
    fl = []
    if lst:
        fl.append("L")
    if flag(a, "isNullable"):
        fl.append("N")
    if flag(a, "optional"):
        fl.append("O")
    rp, rfs = access(a, "read")
    wp, _ = access(a, "write")
    if flag(a, "isFabricSensitive") or rfs:
        fl.append("FS")
    if flag(a, "writable"):
        fl.append("W")
    if flag(a, "mustUseTimedWrite"):
        fl.append("T")
    if d is not None and d.kind == "struct" and d.fabric_scoped:
        fl.append("FSC")
    q = a.find("quality")
    if q is not None and flag(q, "changeOmitted"):
        fl.append("C")
    if flag(a, "mustUseAtomicWrite"):
        fl.append("AW")
    if rp and PRIV_READ.get(rp):
        fl.append(PRIV_READ[rp])
    if wp and flag(a, "writable") and PRIV_WRITE.get(wp):
        fl.append(PRIV_WRITE[wp])
    return (num(a.get("code")), name, tyr, tuple(fl))


def flags_expr(fl):
    return " | ".join(fl) if fl else "0"


def build(m):
    r = Resolver(m)
    by_name = {}
    clusters = {}
    for code, cl, src in sorted(m.clusters, key=lambda x: x[0]):
        if code in clusters:
            die("cluster %s defined twice (%s)" % (hexid(code, 4), src))
        name = cl.find("name").text.strip()
        by_name[norm(name)] = code
        clusters[code] = (cl, src, name)

    out_clusters = []
    for code in sorted(clusters):
        cl, src, name = clusters[code]
        where = name
        ctx = [code]
        maturity = {"provisional": "Provisional", "internal": "Internal", "deprecated": "Deprecated"}.get(
            (cl.get("apiMaturity") or "").lower(), "Stable"
        )
        revision = 1
        for g in cl.findall("globalAttribute"):
            if num(g.get("code")) == 0xFFFD:
                revision = num(g.get("value"))
        feats = []
        fe = cl.find("features")
        if fe is not None:
            for f in fe.findall("feature"):
                feats.append((num(f.get("bit")), f.get("code").strip(), f.get("name").strip()))
        feats.sort()
        attrs = {}
        for a in cl.findall("attribute"):
            if a.get("code") is None:
                continue
            at = build_attribute(r, a, ctx, where)
            if at[0] in attrs:
                warn("%s: attribute %s defined twice" % (where, hexid(at[0], 4)))
                continue
            attrs[at[0]] = at
        # commands: requests (client -> server) and responses (server -> client)
        cmds = {}
        responses = {}
        raw_cmds = []
        for c in cl.findall("command"):
            direction = "RSP" if (c.get("source") or "").lower() == "server" else None
            raw_cmds.append((c, direction))
            if direction:
                responses[c.get("name").strip()] = num(c.get("code"))
        for c, direction in raw_cmds:
            cid = num(c.get("code"))
            cname = c.get("name").strip()
            args = [parse_field(x, i, "arg") for i, x in enumerate(c.findall("arg"))]
            fields = [r.field(f, ctx, [], "%s.%s" % (where, cname)) for f in args]
            fl_static = r.fields(fields, "%s.%s" % (where, cname))
            resp = None
            rn = (c.get("response") or "").strip()
            if rn and not direction:
                if rn in responses:
                    resp = responses[rn]
                elif rn not in ("DefaultSuccess", "Status"):
                    warn("%s.%s: response %s not found" % (where, cname, rn))
            fl = []
            if direction:
                fl.append(direction)
            if flag(c, "optional"):
                fl.append("O")
            if flag(c, "mustUseTimedInvoke"):
                fl.append("T")
            if flag(c, "isFabricScoped") or (code, cname) in FABRIC_SCOPED_COMMANDS:
                fl.append("FSC")
            ip, _ = access(c, "invoke")
            if ip and not direction and PRIV_INVOKE.get(ip):
                fl.append(PRIV_INVOKE[ip])
            key = (1 if direction else 0, cid)
            if key in cmds:
                warn("%s: command %s defined twice" % (where, cname))
                continue
            cmds[key] = (cid, cname, fl_static, resp, tuple(fl))
        events = {}
        for ev in cl.findall("event"):
            eid = num(ev.get("code"))
            ename = ev.get("name").strip()
            fs = [parse_field(x, i, "event") for i, x in enumerate(ev.findall("field"))]
            fields = [r.field(f, ctx, [], "%s.%s" % (where, ename)) for f in fs]
            fl = []
            if flag(ev, "isFabricSensitive"):
                fl.append("FS")
                if not any(f[0] == 254 for f in fields):
                    fields.append((254, "FabricIndex", "UInt(8, S::FabricIndex)", ()))
            if flag(ev, "optional"):
                fl.append("O")
            rp, _ = access(ev, "read")
            if rp and PRIV_READ.get(rp):
                fl.append(PRIV_READ[rp])
            prio = {"debug": "Priority::Debug", "info": "Priority::Info", "critical": "Priority::Critical"}.get(
                (ev.get("priority") or "info").lower()
            )
            if prio is None:
                die("%s.%s: priority %r" % (where, ename, ev.get("priority")))
            if eid in events:
                warn("%s: event %s defined twice" % (where, ename))
                continue
            events[eid] = (eid, ename, prio, r.fields(fields, "%s.%s" % (where, ename)), tuple(fl))
        out_clusters.append(
            {
                "code": code,
                "name": name,
                "revision": revision,
                "maturity": maturity,
                "features": feats,
                "attrs": [attrs[k] for k in sorted(attrs)],
                "cmds": [cmds[k] for k in sorted(cmds)],
                "events": [events[k] for k in sorted(events)],
            }
        )

    # global attributes (every cluster has them)
    glob = {}
    for a in m.globals:
        at = build_attribute(r, a, [], "global")
        glob[at[0]] = at
    if 0xFFFA not in glob:
        # EventList was dropped from the specification (Matter 1.3) and from the XML; devices
        # built on earlier releases still report it, so it stays resolvable.
        glob[0xFFFA] = (0xFFFA, "EventList", "UInt(32, S::EventId)", ("L",))
    for need in (0xFFF8, 0xFFF9, 0xFFFB, 0xFFFC, 0xFFFD):
        if need not in glob:
            die("global attribute %s missing" % hexid(need, 4))
    globals_out = [glob[k] for k in sorted(glob)]

    # device types
    dts = {}
    for dt in m.device_types:
        did = num(dt.find("deviceId").text)
        cls = dt.find("class")
        scope = dt.find("scope")
        if cls is None or did >= 0xFFFF0000 or (did >> 16) in (0xFFF1, 0xFFF2, 0xFFF3, 0xFFF4):
            continue  # ZAP's own groupings and test examples
        name = dt.find("typeName").text.strip()
        rev = dt.find("revision")
        server, client = [], []
        clusters_el = dt.find("clusters")
        for inc in clusters_el.findall("include") if clusters_el is not None else []:
            cname = norm(inc.get("cluster"))
            if cname not in by_name:
                warn("device type %s: unknown cluster %r" % (name, inc.get("cluster")))
                continue
            if flag(inc, "server"):
                server.append(by_name[cname])
            if flag(inc, "client"):
                client.append(by_name[cname])
        clsv = {"node": "Node", "utility": "Utility", "simple": "Simple"}.get(cls.text.strip().lower())
        scv = {"node": "Node", "endpoint": "Endpoint"}.get((scope.text if scope is not None else "endpoint").strip().lower())
        if clsv is None or scv is None:
            die("device type %s: class/scope %r/%r" % (name, cls.text, scope.text if scope is not None else None))
        if did in dts:
            die("device type %s defined twice" % hexid(did, 4))
        dts[did] = (did, name, num(rev.text) if rev is not None else 1, clsv, scv, sorted(set(server)), sorted(set(client)))
    return out_clusters, globals_out, [dts[k] for k in sorted(dts)]


# ---------------------------------------------------------------------------------------------
# Output


def emit(m, clusters, globals_out, dts):
    o = []
    w = o.append
    w("// @generated by tools/gen_model.py from third_party/chip-zap (see its PROVENANCE.md).")
    w("// Do not edit: change the generator or the XML and run `python tools/gen_model.py`.")
    w("")
    w("use super::flags::*;")
    w("use super::Semantic as S;")
    w("use super::Type::*;")
    w("use super::*;")
    w("")
    w("// ---- enums")
    for s in sorted(m.enum_body):
        name, width, items = m.enum_body[s]
        w("pub(crate) static %s: EnumDef = EnumDef {" % s)
        w("    name: %s," % rust_str(name))
        w("    width: %d," % width)
        w("    items: &[")
        for v, n in items:
            w("        (%s, %s)," % (hexid(v, 2), rust_str(n)))
        w("    ],")
        w("};")
    w("")
    w("// ---- bitmaps")
    for s in sorted(m.bitmap_body):
        name, width, bits = m.bitmap_body[s]
        w("pub(crate) static %s: BitmapDef = BitmapDef {" % s)
        w("    name: %s," % rust_str(name))
        w("    width: %d," % width)
        w("    bits: &[")
        for v, n in bits:
            w("        (%s, %s)," % (hexid(v, 2), rust_str(n)))
        w("    ],")
        w("};")
    w("")
    w("// ---- structs")
    for s in sorted(m.struct_body):
        name, fsc, fl = m.struct_body[s]
        w(
            "pub(crate) static %s: StructDef = StructDef { name: %s, fabric_scoped: %s, fields: %s };"
            % (s, rust_str(name), "true" if fsc else "false", ("&" + fl) if fl else "&[]")
        )
    w("")
    w("// ---- field lists (struct members, command fields, event fields)")
    for s in sorted(m.fields_body, key=lambda x: int(x[2:])):
        fields = m.fields_body[s]
        w("static %s: [Field; %d] = [" % (s, len(fields)))
        for tag, name, ty, fl in fields:
            w("    fld(%d, %s, %s, %s)," % (tag, rust_str(name), ty, flags_expr(fl)))
        w("];")
    w("")
    w("// ---- global attributes")
    w("pub(crate) static GLOBAL_ATTRIBUTES: [Attribute; %d] = [" % len(globals_out))
    for aid, name, ty, fl in globals_out:
        w("    attr(%s, %s, %s, %s)," % (hexid(aid, 4), rust_str(name), ty, flags_expr(fl)))
    w("];")
    w("")
    w("// ---- clusters")
    for c in clusters:
        sid = "%X" % c["code"]
        sid = sid.rjust(4, "0")
        if c["attrs"]:
            w("static A_%s: [Attribute; %d] = [" % (sid, len(c["attrs"])))
            for aid, name, ty, fl in c["attrs"]:
                w("    attr(%s, %s, %s, %s)," % (hexid(aid, 4), rust_str(name), ty, flags_expr(fl)))
            w("];")
        if c["cmds"]:
            w("static C_%s: [Command; %d] = [" % (sid, len(c["cmds"])))
            for cid, name, fl_static, resp, fl in c["cmds"]:
                w(
                    "    cmd(%s, %s, %s, %s, %s),"
                    % (
                        hexid(cid, 2),
                        rust_str(name),
                        ("&" + fl_static) if fl_static else "&[]",
                        ("Some(%s)" % hexid(resp, 2)) if resp is not None else "None",
                        flags_expr(fl),
                    )
                )
            w("];")
        if c["events"]:
            w("static EV_%s: [Event; %d] = [" % (sid, len(c["events"])))
            for eid, name, prio, fl_static, fl in c["events"]:
                w(
                    "    evt(%s, %s, %s, %s, %s),"
                    % (hexid(eid, 2), rust_str(name), prio, ("&" + fl_static) if fl_static else "&[]", flags_expr(fl))
                )
            w("];")
        if c["features"]:
            w("static FT_%s: [Feature; %d] = [" % (sid, len(c["features"])))
            for bit, code, name in c["features"]:
                w("    Feature { bit: %d, code: %s, name: %s }," % (bit, rust_str(code), rust_str(name)))
            w("];")
    w("")
    w("pub(crate) static CLUSTERS: [Cluster; %d] = [" % len(clusters))
    for c in clusters:
        sid = ("%X" % c["code"]).rjust(4, "0")
        w("    Cluster {")
        w("        id: %s," % hexid(c["code"], 4))
        w("        name: %s," % rust_str(c["name"]))
        w("        revision: %d," % c["revision"])
        w("        maturity: Maturity::%s," % c["maturity"])
        w("        attributes: %s," % (("&A_" + sid) if c["attrs"] else "&[]"))
        w("        commands: %s," % (("&C_" + sid) if c["cmds"] else "&[]"))
        w("        events: %s," % (("&EV_" + sid) if c["events"] else "&[]"))
        w("        features: %s," % (("&FT_" + sid) if c["features"] else "&[]"))
        w("    },")
    w("];")
    w("")
    w("// ---- device types")
    w("pub(crate) static DEVICE_TYPES: [DeviceType; %d] = [" % len(dts))
    for did, name, rev, cls, scope, server, client in dts:
        w("    DeviceType {")
        w("        id: %s," % hexid(did, 4))
        w("        name: %s," % rust_str(name))
        w("        revision: %d," % rev)
        w("        class: DeviceClass::%s," % cls)
        w("        scope: DeviceScope::%s," % scope)
        w("        server: &[%s]," % ", ".join(hexid(x, 4) for x in server))
        w("        client: &[%s]," % ", ".join(hexid(x, 4) for x in client))
        w("    },")
    w("];")
    w("")
    w("// ---- vendor names (manufacturers.xml)")
    w("pub(crate) static VENDORS: [(u16, &str); %d] = [" % len(m.vendors))
    for code, name in m.vendors:
        w("    (%s, %s)," % (hexid(code, 4), rust_str(name)))
    w("];")
    return "\n".join(o) + "\n"


def do_import(chip):
    chip = Path(chip).resolve()
    data = chip / "src" / "app" / "zap-templates" / "zcl" / "data-model"
    if not (data / "chip").is_dir():
        die("%s is not a connectedhomeip checkout" % chip)
    dst = SRC / "chip"
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    # Copied byte for byte as the repository stores them (LF line ends, whatever the checkout
    # turned them into).
    def copy(a, b):
        b.write_bytes(a.read_bytes().replace(b"\r\n", b"\n"))

    for p in sorted((data / "chip").glob("*.xml")):
        if p.name not in SKIP_FILES:
            copy(p, dst / p.name)
    copy(data / "manufacturers.xml", SRC / "manufacturers.xml")
    for f in ("LICENSE", "NOTICE"):
        copy(chip / f, SRC / f)
    print("gen_model: copied the XML from %s; update PROVENANCE.md (commit, date)" % chip)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="fail when generated.rs is not up to date")
    ap.add_argument("--import", dest="chip", metavar="CHECKOUT", help="refresh third_party/chip-zap first")
    ap.add_argument("--src", default=str(SRC), help="the chip-zap directory (default: %(default)s)")
    ap.add_argument("--out", default=str(OUT), help="the output file (default: %(default)s)")
    ap.add_argument("-v", "--verbose", action="store_true", help="print warnings")
    args = ap.parse_args()
    if args.chip:
        do_import(args.chip)
    m = load(Path(args.src))
    clusters, globals_out, dts = build(m)
    text = emit(m, clusters, globals_out, dts)
    out = Path(args.out)
    if args.verbose:
        for x in WARNINGS:
            print("warning: " + x, file=sys.stderr)
    stats = "%d clusters, %d attributes, %d commands, %d events, %d enums, %d bitmaps, %d structs, %d device types, %d vendors" % (
        len(clusters),
        sum(len(c["attrs"]) for c in clusters),
        sum(len(c["cmds"]) for c in clusters),
        sum(len(c["events"]) for c in clusters),
        len(m.enum_body),
        len(m.bitmap_body),
        len(m.struct_body),
        len(dts),
        len(m.vendors),
    )
    if args.check:
        old = out.read_text(encoding="utf-8") if out.exists() else ""
        if old != text:
            die("%s is not up to date: run python tools/gen_model.py" % out)
        print("gen_model: up to date (%s)" % stats)
        return
    out.write_bytes(text.encode("utf-8"))
    print("gen_model: wrote %s (%d bytes): %s; %d warnings" % (out, len(text.encode("utf-8")), stats, len(WARNINGS)))


if __name__ == "__main__":
    main()
