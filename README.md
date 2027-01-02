# mtsm

The Matter system manager of HomeSM: a Matter controller in Rust. It commissions Matter devices on
Wi-Fi, Ethernet and Thread (through a Thread border router) into networks of its own, keeps one
secure session and one subscription per device, and offers the devices to people and programs:

- **its own web UI**: add devices with their setup code, control and watch them, share them with
  Apple Home, Google Home, Alexa or SmartThings, manage networks, credentials, settings, backups
  and logs;
- **an HTTP API** and an events WebSocket ([docs/api.md](docs/api.md));
- **the Matter server WebSocket** that Home Assistant's Matter integration connects to
  (`ws://<host>:5580/ws`, [docs/matter-server.md](docs/matter-server.md));
- **MQTT** with Home Assistant MQTT discovery;
- **HomeSM's Matter module**: `mtsm module …`, speaking only HomeSM's module protocol
  ([docs/homesm-module.md](docs/homesm-module.md)).

One mtsm runs several Matter networks (fabrics), each with its own root of trust and devices.
Every Matter cluster of the specification is known to it (the data model is generated from the
connectedhomeip project's ZAP XML), so any device can be read, written and commanded; the common
device types also get ready controls.

Priorities, in order: stability, the least memory, the least processor time.

**Used in [HomeSM](https://home-sm.com/)**, a home automation system, as its Matter part.
mtsm also runs on its own, without HomeSM.

| Estimated RAM use | |
|---|---|
| In HomeSM, no devices yet | **about 6 MB** |
| On its own, no devices yet | **about 8 MB** |

Resident memory: in HomeSM measured on an SMHUB Essential (RISC-V, 512 MB) on 30 December 2026;
on its own, with the web interface, on Linux on a PC on 2 January 2027. A first device added about 0.4 MB.

## Running it

```bash
mtsm serve --config /etc/mtsm/mtsm.toml
```

On Windows, double-click `mtsm.exe`: it keeps its data in `%LOCALAPPDATA%\mtsm` and opens the UI
at `http://127.0.0.1:5580`. The first visit asks for the setup code mtsm writes into its data
folder (`setup-code`) and its log, and for a password. Everything about installing and
configuring it is in [docs/running.md](docs/running.md).

## Building

Everything builds in the builder image (Rust 1.99.1, musl and Windows targets, zig, Node), made once:

```bash
sh homesm-kit/packaging/build-image.sh
```

```bash
sh tools/cargo.sh cargo test --workspace
```

```bash
sh tools/cargo.sh sh tools/check.sh
```

```bash
sh tools/cargo.sh sh tools/dist.sh
```

`tools/dist.sh` builds the web UI and the packages people install (Windows, Linux x86-64,
ARM 64-bit and RISC-V) into `out/dist/`.

`sh homesm-kit/packaging/module.sh out/module` builds the module for every machine, and a target
after the folder for that one. GitHub does so after every merge and releases it under the next
number, `0.1.0-dev.1`. "Run workflow" of `release` makes a beta of a dev build, `0.1.0-beta.1`, and
with "stable" releases `0.1.0`: of the newest beta that waits for it, or else of the newest dev
build; neither is made unless somebody asks for it. Nobody types a number: `version` in `Cargo.toml`
is the one the work is on its way to, and is raised after a stable release. HomeSM takes betas and
stable versions, and until there is one the newest dev build.

[`homesm-kit/`](homesm-kit/README.md) is a copy of what the build needs of HomeSM. It is never edited
here: HomeSM's `node tools/module-kit.mjs <this checkout>` writes it anew.

The repository's layout and design are in
[docs/README.md](docs/README.md).

## Licence

Apache-2.0: [LICENSE](LICENSE). Other libraries and projects included in it are under their
own licences; those of the data in `third_party/` are in its folders.
