# chip-zap: provenance

The ZAP XML data model of the connectedhomeip project (the Matter SDK), from which
`tools/gen_model.py` generates `crates/mtsm-model/src/generated.rs`.

## Source

- Repository: https://github.com/project-chip/connectedhomeip
- Commit: `9fb3392c3076c700a2a0ad0f6306880fc06865e6` (committed 2026-11-07 09:49:10 UTC)
- Licence: Apache License 2.0 (each file's header; `LICENSE` here is the repository's
  `LICENSE`). The repository's `NOTICE` is included as it asks to be.

## Files

| Here | In connectedhomeip |
|---|---|
| `chip/*.xml` (156 files) | `src/app/zap-templates/zcl/data-model/chip/*.xml`, every file except `clusters-extensions.xml` (a manufacturer-specific test command the generator does not use) |
| `manufacturers.xml` | `src/app/zap-templates/zcl/data-model/manufacturers.xml` |
| `LICENSE` | `LICENSE` |
| `NOTICE` | `NOTICE` |

Every file is byte-identical to the blob at the commit above (checked with `git hash-object`
against `git rev-parse <commit>:<path>`); only the line ends of a Windows checkout were turned
back into the repository's LF.

Nothing comes from connectedhomeip's top-level `data_model/` directory (the alliance's own
data-model XML): its licence does not allow publishing it.

## What is generated from them

`python tools/gen_model.py` reads these files only and writes
`crates/mtsm-model/src/generated.rs`:

- from the cluster files: every cluster (id, name, ClusterRevision, maturity), its features
  (FeatureMap bits), attributes (type, list, nullable, optional, writable, timed write,
  fabric-scoped, fabric-sensitive, reportable, atomic write, read/write privilege), commands
  (both directions, fields, response command, timed invoke, fabric-scoped, invoke privilege)
  and events (priority, fields, fabric-sensitive, read privilege);
- from the type definitions in the cluster files and `global-enums.xml`, `global-bitmaps.xml`,
  `global-structs.xml`, `semantic-tag-namespace-enums.xml`, `measurement-and-sensing.xml`: the
  enums, bitmaps and structs those use; `chip-types.xml` gives the widths of the base and
  semantic types;
- from `global-attributes.xml`: the global attributes of every cluster;
- from `matter-devices.xml`: the device types (id, name, revision, class, scope, required
  server and client clusters);
- from `manufacturers.xml`: the vendor names (`[Reserved]` entries left out).

The generator adds what the XML leaves implicit: the FabricIndex field (254) of fabric-scoped
structs and fabric-sensitive events, and the EventList global attribute (0xFFFA), which the
specification dropped in Matter 1.3 but devices of earlier releases still report. It also
corrects two known omissions of this XML, listed at the top of the generator (Messages'
MessageStruct is fabric-scoped; OTA Software Update Requestor's AnnounceOTAProvider is a
fabric-scoped command).

## Updating

```sh
python tools/gen_model.py --import <a connectedhomeip checkout>   # copies the files, regenerates
```

then update the commit and date above, and run the crate's tests.
