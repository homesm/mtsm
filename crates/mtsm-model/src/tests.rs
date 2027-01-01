use serde_json::json;

use super::json::*;
use super::*;
use mtsm_tlv::{Element, Tag, Value, ctx, decode, encode};

fn c(id: u32) -> &'static Cluster {
    cluster(id).unwrap()
}

fn cs(fields: Vec<(u8, Value)>) -> Value {
    Value::structure(fields)
}

// ---------------------------------------------------------------------------------------------
// The tables

/// The tables stay small: compact rows, shared field lists and definitions.
#[test]
fn footprint() {
    use std::collections::HashSet;
    use std::mem::size_of;
    assert_eq!(size_of::<Type>(), 16);
    assert!(size_of::<Field>() <= 40);
    assert!(size_of::<Attribute>() <= 48);
    assert!(size_of::<Command>() <= 56);
    let mut lists: HashSet<*const Field> = HashSet::new();
    let mut structs: HashSet<*const StructDef> = HashSet::new();
    let mut enums: HashSet<*const EnumDef> = HashSet::new();
    let mut bitmaps: HashSet<*const BitmapDef> = HashSet::new();
    let mut bytes = 0usize;
    let mut fields = |fl: &'static [Field], bytes: &mut usize, stack: &mut Vec<&'static [Field]>| {
        if !fl.is_empty() && lists.insert(fl.as_ptr()) {
            *bytes += size_of_val(fl) + fl.iter().map(|f| f.name.len()).sum::<usize>();
            stack.push(fl);
        }
    };
    let mut pending: Vec<&'static [Field]> = Vec::new();
    let mut tys: Vec<Type> = Vec::new();
    for cl in clusters() {
        bytes += size_of::<Cluster>() + cl.name.len();
        bytes += size_of_val(cl.attributes) + cl.attributes.iter().map(|a| a.name.len()).sum::<usize>();
        bytes += size_of_val(cl.commands) + cl.commands.iter().map(|c| c.name.len()).sum::<usize>();
        bytes += size_of_val(cl.events) + cl.events.iter().map(|e| e.name.len()).sum::<usize>();
        bytes += size_of_val(cl.features);
        tys.extend(cl.attributes.iter().map(|a| a.ty));
        for c in cl.commands {
            fields(c.fields, &mut bytes, &mut pending);
        }
        for e in cl.events {
            fields(e.fields, &mut bytes, &mut pending);
        }
    }
    while !pending.is_empty() || !tys.is_empty() {
        if let Some(fl) = pending.pop() {
            tys.extend(fl.iter().map(|f| f.ty));
        }
        while let Some(t) = tys.pop() {
            match t {
                Type::Struct(d) if structs.insert(d) => {
                    bytes += size_of::<StructDef>() + d.name.len();
                    fields(d.fields, &mut bytes, &mut pending);
                }
                Type::Enum(d) if enums.insert(d) => {
                    bytes += size_of_val(d.items) + d.items.iter().map(|(_, n)| n.len()).sum::<usize>();
                }
                Type::Bitmap(d) if bitmaps.insert(d) => {
                    bytes += size_of_val(d.bits) + d.bits.iter().map(|(_, n)| n.len()).sum::<usize>();
                }
                _ => {}
            }
        }
    }
    bytes +=
        size_of_val(&generated::VENDORS) + generated::VENDORS.iter().map(|(_, n)| n.len()).sum::<usize>();
    bytes += device_types()
        .iter()
        .map(|d| size_of::<DeviceType>() + 4 * (d.server.len() + d.client.len()))
        .sum::<usize>();
    assert!(bytes < 512 * 1024, "{bytes} bytes of tables");
}

#[test]
fn counts() {
    let attrs: usize = clusters().iter().map(|c| c.attributes.len()).sum();
    let cmds: usize = clusters().iter().map(|c| c.commands.len()).sum();
    let events: usize = clusters().iter().map(|c| c.events.len()).sum();
    assert!(clusters().len() >= 140, "{} clusters", clusters().len());
    assert!(attrs >= 1200, "{attrs} attributes");
    assert!(cmds >= 500, "{cmds} commands");
    assert!(events >= 140, "{events} events");
    assert!(
        device_types().len() >= 100,
        "{} device types",
        device_types().len()
    );
    assert!(generated::VENDORS.len() >= 800);
}

#[test]
fn sorted_and_unique() {
    assert!(clusters().windows(2).all(|w| w[0].id < w[1].id));
    assert!(device_types().windows(2).all(|w| w[0].id < w[1].id));
    assert!(generated::VENDORS.windows(2).all(|w| w[0].0 < w[1].0));
    assert!(global_attributes().windows(2).all(|w| w[0].id < w[1].id));
    for (i, a) in clusters().iter().enumerate() {
        // names are unique even when compared loosely
        for b in &clusters()[i + 1..] {
            assert!(!loose_eq(a.name, b.name), "{} / {}", a.name, b.name);
        }
        assert!(a.attributes.windows(2).all(|w| w[0].id < w[1].id), "{}", a.name);
        assert!(
            a.commands
                .windows(2)
                .all(|w| (w[0].direction, w[0].id) < (w[1].direction, w[1].id)),
            "{}",
            a.name
        );
        assert!(a.events.windows(2).all(|w| w[0].id < w[1].id), "{}", a.name);
        assert!(a.features.windows(2).all(|w| w[0].bit < w[1].bit), "{}", a.name);
        for cmd in a.commands {
            assert!(
                cmd.fields.windows(2).all(|w| w[0].tag < w[1].tag),
                "{}.{}",
                a.name,
                cmd.name
            );
            if let Some(r) = cmd.response {
                let r = a.response_command(r).unwrap();
                assert_eq!(r.direction, Direction::Response);
            }
        }
        for ev in a.events {
            assert!(
                ev.fields.windows(2).all(|w| w[0].tag < w[1].tag),
                "{}.{}",
                a.name,
                ev.name
            );
        }
        for at in a.attributes {
            check_type(at.ty);
        }
    }
}

fn check_type(ty: Type) {
    match ty {
        Type::Enum(d) => assert!(d.items.windows(2).all(|w| w[0].0 < w[1].0), "{}", d.name),
        Type::Struct(d) => {
            assert!(d.fields.windows(2).all(|w| w[0].tag < w[1].tag), "{}", d.name);
            if d.fabric_scoped {
                assert_eq!(d.field(254).unwrap().name, "FabricIndex", "{}", d.name);
            }
            for f in d.fields {
                check_type(f.ty);
            }
        }
        Type::UInt(bits, _) | Type::Int(bits, _) => {
            assert!(matches!(bits, 8 | 16 | 24 | 32 | 40 | 48 | 56 | 64))
        }
        _ => {}
    }
}

#[test]
fn on_off() {
    let oo = c(0x0006);
    assert_eq!(oo.name, "On/Off");
    assert!(oo.revision >= 6);
    assert_eq!(cluster_by_name("OnOff").unwrap().id, 6);
    assert_eq!(cluster_by_name("on/off").unwrap().id, 6);
    assert_eq!(cluster_by_name("LevelControl").unwrap().id, 8);
    assert_eq!(cluster_by_name("WiFiNetworkDiagnostics").unwrap().id, 0x0036);
    assert!(cluster_by_name("NoSuchCluster").is_none());
    let a = oo.attribute(0).unwrap();
    assert_eq!(
        (a.name, a.ty, a.list, a.writable, a.nullable),
        ("OnOff", Type::Bool, false, false, false)
    );
    assert!(a.reportable);
    assert_eq!(a.read, Privilege::View);
    let s = oo.attribute_by_name("startUpOnOff").unwrap();
    assert_eq!(s.id, 0x4003);
    assert!(s.nullable && s.writable && s.optional);
    assert_eq!(s.write, Privilege::Manage);
    assert_eq!(enum_name(&s.ty, 2), Some("Toggle"));
    assert_eq!(oo.attribute(0x4001).unwrap().write, Privilege::Operate);
    for (id, name) in [(0, "Off"), (1, "On"), (2, "Toggle"), (0x40, "OffWithEffect")] {
        let cmd = oo.command(id).unwrap();
        assert_eq!(cmd.name, name);
        assert_eq!(cmd.direction, Direction::Request);
        assert_eq!(cmd.response, None);
        assert!(!cmd.timed);
        assert_eq!(oo.command_by_name(name).unwrap().id, id);
    }
    let owe = oo.command(0x40).unwrap();
    assert_eq!(owe.fields.len(), 2);
    assert_eq!(owe.fields[0].name, "EffectIdentifier");
    assert_eq!(owe.fields[0].ty.enum_def().unwrap().name, "EffectIdentifierEnum");
    assert_eq!(owe.fields[1].ty, Type::Enum(&ENUM8));
    assert_eq!(oo.feature("LT").unwrap().bit, 0);
    assert_eq!(oo.feature("deadfrontbehavior").unwrap().code, "DF");
    let feats: Vec<&str> = oo.features_in(0b101).map(|f| f.code).collect();
    assert_eq!(feats, ["LT", "OFFONLY"]);
    assert!(oo.responses().next().is_none());
    assert_eq!(oo.requests().count(), oo.commands.len());
}

#[test]
fn level_control() {
    let lc = c(0x0008);
    let mtl = lc.command_by_name("movetolevel").unwrap();
    assert_eq!(mtl.id, 0);
    let names: Vec<&str> = mtl.fields.iter().map(|f| f.name).collect();
    assert_eq!(
        names,
        ["Level", "TransitionTime", "OptionsMask", "OptionsOverride"]
    );
    assert_eq!(mtl.fields[0].ty, Type::UInt(8, Semantic::None));
    assert!(mtl.fields[1].nullable);
    let opts = mtl.fields[2].ty.bitmap_def().unwrap();
    assert_eq!(opts.mask_of("ExecuteIfOff"), Some(1));
    assert_eq!(
        bitmap_names(&mtl.fields[2].ty, 3).collect::<Vec<_>>(),
        ["ExecuteIfOff", "CoupleColorTempToLevel"]
    );
    assert_eq!(lc.command_by_name("MoveToLevelWithOnOff").unwrap().id, 4);
    assert_eq!(lc.attribute_by_name("CurrentLevel").unwrap().id, 0);
    assert!(lc.attribute(0).unwrap().nullable);
}

#[test]
fn color_control() {
    let cc = c(0x0300);
    assert_eq!(cc.name, "Color Control");
    assert_eq!(cc.attribute(0x0000).unwrap().name, "CurrentHue");
    assert_eq!(cc.attribute(0x0007).unwrap().name, "ColorTemperatureMireds");
    let mt = cc.command(0x0A).unwrap();
    assert_eq!(mt.name, "MoveToColorTemperature");
    assert_eq!(mt.fields[0].name, "ColorTemperatureMireds");
    assert_eq!(cc.command(0x07).unwrap().name, "MoveToColor");
    assert_eq!(cc.feature("XY").unwrap().bit, 3);
}

#[test]
fn descriptor() {
    let d = c(0x001D);
    let dtl = d.attribute(0).unwrap();
    assert_eq!(dtl.name, "DeviceTypeList");
    assert!(dtl.list);
    let s = dtl.ty.struct_def().unwrap();
    assert_eq!(s.name, "DeviceTypeStruct");
    assert!(!s.fabric_scoped);
    assert_eq!(s.field(0).unwrap().ty, Type::UInt(32, Semantic::DeviceTypeId));
    assert_eq!(s.field_by_name("revision").unwrap().tag, 1);
    let sl = d.attribute(1).unwrap();
    assert!(sl.list);
    assert_eq!(sl.ty.semantic(), Semantic::ClusterId);
    assert_eq!(d.attribute(3).unwrap().ty, Type::UInt(16, Semantic::EndpointNo));
}

#[test]
fn operational_credentials() {
    let oc = c(0x003E);
    let nocs = oc.attribute(0).unwrap();
    assert_eq!(nocs.name, "NOCs");
    assert!(nocs.list && nocs.fabric_scoped);
    assert!(!nocs.reportable);
    assert_eq!(nocs.read, Privilege::Administer);
    let s = nocs.ty.struct_def().unwrap();
    assert!(s.fabric_scoped);
    assert_eq!(s.field(254).unwrap().ty, Type::UInt(8, Semantic::FabricIndex));
    assert!(oc.attribute(1).unwrap().fabric_scoped);
    assert!(!oc.attribute(2).unwrap().fabric_scoped);
    let add = oc.command(0x06).unwrap();
    assert_eq!(add.name, "AddNOC");
    assert_eq!(add.response, Some(0x08));
    assert_eq!(add.invoke, Privilege::Administer);
    let resp = oc.response_of(add).unwrap();
    assert_eq!(resp.name, "NOCResponse");
    assert_eq!(resp.direction, Direction::Response);
    assert_eq!(oc.command_by_name("nocresponse").unwrap().id, 8);
    assert!(oc.command(0x08).is_none(), "NOCResponse is not a request");
    assert!(oc.command(0x07).unwrap().fabric_scoped, "UpdateNOC");
    assert!(!add.fabric_scoped);
    assert_eq!(oc.command_by_name("RemoveFabric").unwrap().id, 0x0A);
}

#[test]
fn commissioning_clusters() {
    let gc = c(0x0030);
    let afs = gc.command_by_name("ArmFailSafe").unwrap();
    assert_eq!(afs.id, 0);
    let r = gc.response_of(afs).unwrap();
    assert_eq!((r.id, r.name), (1, "ArmFailSafeResponse"));
    assert!(gc.command_by_name("CommissioningComplete").unwrap().fabric_scoped);

    let ac = c(0x003C);
    let ocw = ac.command(0).unwrap();
    assert_eq!(ocw.name, "OpenCommissioningWindow");
    assert!(ocw.timed);
    assert_eq!(ocw.invoke, Privilege::Administer);
    assert!(ac.command(2).unwrap().timed, "RevokeCommissioning");
}

#[test]
fn door_lock() {
    let dl = c(0x0101);
    for name in [
        "LockDoor",
        "UnlockDoor",
        "UnlockWithTimeout",
        "SetUser",
        "ClearUser",
        "SetCredential",
    ] {
        assert!(dl.command_by_name(name).unwrap().timed, "{name}");
    }
    assert!(!dl.command_by_name("GetUser").unwrap().timed);
    // a request and a response share id 0x0C
    let req = dl.command(0x0C).unwrap();
    let rsp = dl.response_command(0x0C).unwrap();
    assert_eq!(req.name, "GetWeekDaySchedule");
    assert_eq!(rsp.name, "GetWeekDayScheduleResponse");
    assert_eq!(dl.response_of(req).unwrap().id, 0x0C);
    assert_eq!(dl.command(0).unwrap().fields[0].name, "PINCode");
    assert!(dl.event_by_name("LockOperation").is_some());
}

#[test]
fn events() {
    let bi = c(0x0028);
    let ev = bi.event(0).unwrap();
    assert_eq!(ev.name, "StartUp");
    assert_eq!(ev.priority, Priority::Critical);
    assert_eq!(bi.event_by_name("shutdown").unwrap().id, 1);
    let acl = c(0x001F).event(0).unwrap();
    assert_eq!(acl.name, "AccessControlEntryChanged");
    assert!(acl.fabric_sensitive);
    assert_eq!(acl.read, Privilege::Administer);
    assert_eq!(acl.fields.last().unwrap().tag, 254);
}

#[test]
fn global_attributes_everywhere() {
    for cl in clusters() {
        for (id, name) in [
            (0xFFFD, "ClusterRevision"),
            (0xFFFC, "FeatureMap"),
            (0xFFFB, "AttributeList"),
            (0xFFFA, "EventList"),
            (0xFFF9, "AcceptedCommandList"),
            (0xFFF8, "GeneratedCommandList"),
        ] {
            let a = cl.attribute(id).unwrap_or_else(|| panic!("{} {id:#x}", cl.name));
            assert_eq!(a.name, name);
            assert_eq!(cl.attribute_by_name(name).unwrap().id, id);
        }
        assert_eq!(
            cl.all_attributes().count(),
            cl.attributes.len() + global_attributes().len()
        );
    }
    let al = c(6).attribute(0xFFFB).unwrap();
    assert!(al.list);
    assert_eq!(al.ty, Type::UInt(32, Semantic::AttributeId));
    assert_eq!(c(6).attribute(0xFFFC).unwrap().ty, Type::Bitmap(&BITMAP32));
}

#[test]
fn device_types_and_vendors() {
    let light = device_type(0x0100).unwrap();
    assert_eq!(light.name, "On/Off Light");
    assert_eq!(light.class, DeviceClass::Simple);
    assert_eq!(light.scope, DeviceScope::Endpoint);
    for need in [0x0003, 0x0004, 0x0006, 0x001D] {
        assert!(light.server.contains(&need), "{need:#x}");
    }
    let root = device_type(0x0016).unwrap();
    assert_eq!(root.name, "Root Node");
    assert_eq!((root.class, root.scope), (DeviceClass::Node, DeviceScope::Node));
    for need in [0x001F, 0x0028, 0x0030, 0x003C, 0x003E, 0x003F] {
        assert!(root.server.contains(&need), "{need:#x}");
    }
    assert_eq!(device_type_by_name("on/off light").unwrap().id, 0x0100);
    assert_eq!(device_type(0x000E).unwrap().name, "Aggregator");
    assert!(device_type(0xFFF1_0001).is_none());
    assert_eq!(vendor_name(0x1349), Some("Apple Inc."));
    assert_eq!(vendor_name(0x6006), Some("Google LLC"));
    assert!(vendor_name(0xFFF1).unwrap().contains("Test vendor"));
    assert_eq!(vendor_name(0xFFF5), None);
}

#[test]
fn wire_names() {
    for (xml, wire) in [
        ("FabricIndex", "fabricIndex"),
        ("TransitionTime", "transitionTime"),
        ("NewPosition", "newPosition"),
        ("TotalNumberOfPressesCounted", "totalNumberOfPressesCounted"),
        ("PINCode", "PINCode"),
        ("NOCValue", "NOCValue"),
        ("IPKValue", "IPKValue"),
        ("VendorID", "vendorID"),
        ("NOC", "noc"),
        ("ICAC", "icac"),
        ("ID", "id"),
        ("X1", "x1"),
        ("level", "level"),
        ("", ""),
    ] {
        assert_eq!(wire_name(xml), wire);
    }
    assert!(matches!(wire_name("PINCode"), std::borrow::Cow::Borrowed(_)));
}

// ---------------------------------------------------------------------------------------------
// JSON

fn device_type_list() -> Value {
    Value::array([cs(vec![(0, Value::UInt(22)), (1, Value::UInt(1))])])
}

#[test]
fn matter_server_form() {
    assert_eq!(tlv_to_json(&device_type_list()), json!([{"0": 22, "1": 1}]));
    let v = cs(vec![
        (0, Value::Bytes(vec![1, 2, 3, 4])),
        (1, Value::Str("hi".into())),
        (2, Value::Null),
        (3, Value::Bool(true)),
        (4, Value::Int(-5)),
        (5, Value::UInt(u64::MAX)),
        (6, Value::F32(0.1)),
        (7, Value::F64(f64::NAN)),
        (8, Value::F32(f32::INFINITY)),
        (254, Value::array([Value::UInt(1)])),
    ]);
    assert_eq!(
        tlv_to_json(&v),
        json!({"0": "AQIDBA==", "1": "hi", "2": null, "3": true, "4": -5, "5": u64::MAX, "6": 0.1,
               "7": null, "8": null, "254": [1]})
    );
    // a list: anonymous members make an array, tagged ones an object
    let anon = Value::List(vec![Element::anon(Value::UInt(1)), Element::anon(Value::UInt(2))]);
    assert_eq!(tlv_to_json(&anon), json!([1, 2]));
    let tagged = Value::List(vec![Element::new(ctx(3), Value::UInt(1))]);
    assert_eq!(tlv_to_json(&tagged), json!({"3": 1}));
    assert_eq!(tlv_to_json(&Value::Bytes(vec![0xff])), json!("/w=="));
}

#[test]
fn named_form() {
    let dtl = c(0x001D).attribute(0).unwrap();
    assert_eq!(
        tlv_to_named(dtl, &device_type_list()),
        json!([{"deviceType": 22, "revision": 1}])
    );
    let noc = cs(vec![
        (1, Value::Bytes(vec![1, 2])),
        (2, Value::Null),
        (254, Value::UInt(1)),
        (9, Value::UInt(7)),
    ]);
    let nocs = c(0x003E).attribute(0).unwrap();
    assert_eq!(
        tlv_to_named(nocs, &Value::array([noc])),
        json!([{"noc": "AQI=", "icac": null, "fabricIndex": 1, "9": 7}])
    );
    // a value that does not match the model still converts
    assert_eq!(tlv_to_named(dtl, &Value::Null), json!(null));
    assert_eq!(tlv_to_named(dtl, &Value::UInt(3)), json!(3));
    assert_eq!(tlv_to_named(&Type::Bool, &Value::Bool(true)), json!(true));
    // command responses and events by field name
    let rsp = c(0x003E).response_command(0x08).unwrap();
    let v = cs(vec![(0, Value::UInt(0)), (1, Value::UInt(2))]);
    assert_eq!(
        command_to_named(rsp, &v),
        json!({"statusCode": 0, "fabricIndex": 2})
    );
    let ev = c(0x0028).event(0).unwrap();
    assert_eq!(
        event_to_named(ev, &cs(vec![(0, Value::UInt(5))])),
        json!({"softwareVersion": 5})
    );
}

#[test]
fn json_round_trips() {
    let dtl = c(0x001D).attribute(0).unwrap();
    let tlv = device_type_list();
    // from the named form, from the tag form, from mixed and odd letter case
    for j in [
        json!([{"deviceType": 22, "revision": 1}]),
        json!([{"0": 22, "1": 1}]),
        json!([{"DeviceType": 22, "1": 1}]),
        json!([{"DEVICETYPE": "22", "revision": 1.0}]),
    ] {
        assert_eq!(json_to_tlv(dtl, &j).unwrap(), tlv, "{j}");
    }
    assert_eq!(json_to_tlv(dtl, &tlv_to_named(dtl, &tlv)).unwrap(), tlv);
    assert_eq!(json_to_tlv(dtl, &tlv_to_json(&tlv)).unwrap(), tlv);
    // through the wire format
    let bytes = encode(&json_to_tlv(dtl, &json!([{"deviceType": 0x100, "revision": 3}])).unwrap());
    let back = decode(&bytes).unwrap();
    assert_eq!(
        tlv_to_named(dtl, &back.value),
        json!([{"deviceType": 256, "revision": 3}])
    );

    // fabric-scoped entries: FabricIndex may be left out; bytes as base64 or hex
    let nocs = c(0x003E).attribute(0).unwrap();
    let v = json_to_tlv(nocs, &json!([{"noc": "AQI=", "ICAC": null}])).unwrap();
    assert_eq!(
        v,
        Value::array([cs(vec![(1, Value::Bytes(vec![1, 2])), (2, Value::Null)])])
    );
    let v = json_to_tlv(nocs, &json!([{"1": "hex:0102", "2": "AQI", "fabricIndex": 3}])).unwrap();
    assert_eq!(
        v,
        Value::array([cs(vec![
            (1, Value::Bytes(vec![1, 2])),
            (2, Value::Bytes(vec![1, 2])),
            (254, Value::UInt(3))
        ])])
    );
}

#[test]
fn scalars() {
    let on_off = c(6);
    let start = on_off.attribute(0x4003).unwrap();
    assert_eq!(attribute_value(start, &json!(2)).unwrap(), Value::UInt(2));
    assert_eq!(attribute_value(start, &json!("toggle")).unwrap(), Value::UInt(2));
    assert_eq!(attribute_value(start, &json!(null)).unwrap(), Value::Null);
    let e = attribute_value(start, &json!("Sideways")).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::UnknownName { .. }));
    assert_eq!(
        attribute_value(start, &json!(256)).unwrap_err().kind(),
        &ErrorKind::OutOfRange { ty: start.ty }
    );
    let on_time = on_off.attribute(0x4001).unwrap();
    assert_eq!(
        attribute_value(on_time, &json!(65535)).unwrap(),
        Value::UInt(65535)
    );
    assert!(attribute_value(on_time, &json!(65536)).is_err());
    assert!(attribute_value(on_time, &json!(-1)).is_err());
    assert!(attribute_value(on_time, &json!(1.5)).is_err());
    assert!(attribute_value(on_time, &json!(null)).is_err(), "not nullable");
    assert_eq!(attribute_value(on_time, &json!("0x10")).unwrap(), Value::UInt(16));
    assert_eq!(
        json_to_tlv(&Type::Int(8, Semantic::None), &json!(-128)).unwrap(),
        Value::Int(-128)
    );
    assert!(json_to_tlv(&Type::Int(8, Semantic::None), &json!(-129)).is_err());
    assert!(json_to_tlv(&Type::Int(8, Semantic::None), &json!(128)).is_err());
    let i64t = Type::Int(64, Semantic::None);
    assert_eq!(
        json_to_tlv(&i64t, &json!(i64::MIN)).unwrap(),
        Value::Int(i64::MIN)
    );
    let u64t = Type::UInt(64, Semantic::NodeId);
    assert_eq!(
        json_to_tlv(&u64t, &json!("18446744073709551615")).unwrap(),
        Value::UInt(u64::MAX)
    );
    assert!(json_to_tlv(&u64t, &json!("18446744073709551616")).is_err());
    assert_eq!(json_to_tlv(&Type::F32, &json!(1.5)).unwrap(), Value::F32(1.5));
    assert_eq!(json_to_tlv(&Type::F64, &json!(2)).unwrap(), Value::F64(2.0));
    assert_eq!(
        json_to_tlv(&Type::Str { max: 0 }, &json!("x")).unwrap(),
        Value::Str("x".into())
    );
    assert!(json_to_tlv(&Type::Str { max: 0 }, &json!(1)).is_err());
    assert!(json_to_tlv(&Type::Bool, &json!(1)).is_err());
    let bytes = Type::Bytes { max: 0 };
    assert_eq!(
        json_to_tlv(&bytes, &json!("AQIDBA==")).unwrap(),
        Value::Bytes(vec![1, 2, 3, 4])
    );
    assert_eq!(
        json_to_tlv(&bytes, &json!("hex:01 02")).unwrap(),
        Value::Bytes(vec![1, 2])
    );
    assert_eq!(
        json_to_tlv(&bytes, &json!("*")).unwrap_err().kind(),
        &ErrorKind::BadBytes
    );
    assert_eq!(
        json_to_tlv(&bytes, &json!("hex:123")).unwrap_err().kind(),
        &ErrorKind::BadBytes
    );
    // bitmaps: a number or bit names
    let opts = c(8).command(0).unwrap().fields[2].ty;
    assert_eq!(json_to_tlv(&opts, &json!(3)).unwrap(), Value::UInt(3));
    assert_eq!(
        json_to_tlv(&opts, &json!(["executeIfOff", "CoupleColorTempToLevel"])).unwrap(),
        Value::UInt(3)
    );
    assert!(json_to_tlv(&opts, &json!(256)).is_err());
    assert!(json_to_tlv(&opts, &json!(["Nope"])).is_err());
    assert_eq!(
        json_to_tlv(&Type::Bitmap(&BITMAP32), &json!(0xFFFF_FFFFu32)).unwrap(),
        Value::UInt(0xFFFF_FFFF)
    );
}

#[test]
fn commands() {
    let lc = c(8);
    let mtl = lc.command_by_name("MoveToLevelWithOnOff").unwrap();
    let v = command_fields(
        mtl,
        &json!({"level": 128, "transitionTime": null, "optionsMask": 0, "OptionsOverride": 0}),
    )
    .unwrap();
    assert_eq!(
        v,
        cs(vec![
            (0, Value::UInt(128)),
            (1, Value::Null),
            (2, Value::UInt(0)),
            (3, Value::UInt(0))
        ])
    );
    let e = command_fields(mtl, &json!({"level": 128})).unwrap_err();
    assert_eq!(e.kind(), &ErrorKind::MissingField);
    assert_eq!(e.to_string(), "transitionTime: required field missing");

    // no fields: null, an empty object
    let off = c(6).command(0).unwrap();
    assert_eq!(command_fields(off, &json!(null)).unwrap(), Value::Struct(vec![]));
    assert_eq!(command_fields(off, &json!({})).unwrap(), Value::Struct(vec![]));
    assert!(command_fields(off, &json!([])).is_err());

    // names in any letter case; optional fields given as null are left out
    let dl = c(0x0101);
    let lock = dl.command_by_name("lockdoor").unwrap();
    for key in ["PINCode", "pinCode", "pincode", "0"] {
        let mut args = serde_json::Map::new();
        args.insert(key.to_owned(), json!("MTIzNA=="));
        let v = command_fields(lock, &serde_json::Value::Object(args)).unwrap();
        assert_eq!(v, cs(vec![(0, Value::Bytes(b"1234".to_vec()))]), "{key}");
    }
    assert_eq!(
        command_fields(lock, &json!({"PINCode": null})).unwrap(),
        Value::Struct(vec![])
    );
    assert_eq!(command_fields(lock, &json!({})).unwrap(), Value::Struct(vec![]));
    // a field from a newer data model: null is nothing, a value an error
    assert_eq!(
        command_fields(lock, &json!({"futureField": null})).unwrap(),
        Value::Struct(vec![])
    );
    let e = command_fields(lock, &json!({"futureField": 1})).unwrap_err();
    assert_eq!(
        (e.kind(), e.to_string().as_str()),
        (&ErrorKind::UnknownField, "futureField: no such field")
    );

    let oc = c(0x003E);
    let add = oc.command_by_name("AddNOC").unwrap();
    let v = command_fields(
        add,
        &json!({"nocValue": "AQ==", "IPKValue": "hex:00112233445566778899aabbccddeeff",
                "caseAdminSubject": 112233, "adminVendorId": 0xFFF1, "ICACValue": null}),
    )
    .unwrap();
    let bytes = encode(&v);
    let back = decode(&bytes).unwrap().value;
    assert_eq!(back.req_bytes(0, "noc").unwrap(), [1]);
    assert_eq!(back.req_bytes(2, "ipk").unwrap().len(), 16);
    assert_eq!(back.req_u64(3, "subject").unwrap(), 112233);
    assert_eq!(back.req_u16(4, "vendor").unwrap(), 0xFFF1);
    assert!(back.field(1).is_none());
    assert_eq!(
        command_to_named(add, &back),
        json!({"NOCValue": "AQ==", "IPKValue": "ABEiM0RVZneImaq7zN3u/w==", "caseAdminSubject": 112233,
               "adminVendorId": 0xFFF1})
    );

    let afs = c(0x30).command(0).unwrap();
    assert_eq!(
        command_fields(afs, &json!({"expiryLengthSeconds": 60, "breadcrumb": 1})).unwrap(),
        cs(vec![(0, Value::UInt(60)), (1, Value::UInt(1))])
    );
}

#[test]
fn error_paths() {
    let acl = c(0x001F).attribute(0).unwrap();
    let ok = json!([{"privilege": 5, "authMode": "CASE", "subjects": [112233], "targets": null}]);
    let v = attribute_value(acl, &ok).unwrap();
    assert_eq!(
        v,
        Value::array([cs(vec![
            (1, Value::UInt(5)),
            (2, Value::UInt(2)),
            (3, Value::array([Value::UInt(112233)])),
            (4, Value::Null),
        ])])
    );
    let bad = json!([{"privilege": 5, "authMode": 2, "subjects": null,
                      "targets": [{"cluster": 6, "endpoint": 1, "deviceType": null},
                                  {"cluster": "six", "endpoint": null, "deviceType": null}]}]);
    let e = attribute_value(acl, &bad).unwrap_err();
    assert_eq!(e.path(), "[0].targets[1].cluster");
    assert!(
        e.to_string()
            .starts_with("[0].targets[1].cluster: expected an integer (cluster_id)"),
        "{e}"
    );

    let e = attribute_value(
        acl,
        &json!([{"privilege": 5, "authMode": 2, "subjects": null, "targets": null,
                                          "bogus": 1}]),
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.path().as_str()),
        (&ErrorKind::UnknownField, "[0].bogus")
    );

    let e = attribute_value(
        acl,
        &json!([{"privilege": 5, "1": 5, "authMode": 2, "subjects": null, "targets": null}]),
    )
    .unwrap_err();
    assert_eq!(e.kind(), &ErrorKind::DuplicateField);

    let e = attribute_value(
        acl,
        &json!([{"privilege": 5, "authMode": 2, "subjects": [null], "targets": null}]),
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.path().as_str()),
        (&ErrorKind::NullNotAllowed, "[0].subjects[0]")
    );

    let e = attribute_value(acl, &json!({"privilege": 5})).unwrap_err();
    assert_eq!(e.to_string(), "expected a list, found an object");

    let e = attribute_value(c(6).attribute(0x4001).unwrap(), &json!(70000)).unwrap_err();
    assert_eq!(e.to_string(), "out of range for uint16 (0 to 65535)");

    // a required field that is not nullable must not be null
    let e = command_fields(
        c(8).command(0).unwrap(),
        &json!({"level": null, "transitionTime": 0,
                                                             "optionsMask": 0, "optionsOverride": 0}),
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.path().as_str()),
        (&ErrorKind::NullNotAllowed, "level")
    );
}

#[test]
fn tlv_encodes_struct_members_in_tag_order() {
    let mtl = c(8).command(0).unwrap();
    let v = command_fields(mtl, &json!({"3": 0, "2": 1, "1": 10, "0": 7})).unwrap();
    let tags: Vec<Tag> = v.members().iter().map(|e| e.tag).collect();
    assert_eq!(tags, [ctx(0), ctx(1), ctx(2), ctx(3)]);
}
