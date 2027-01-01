# CLAUDE.md

mtsm: HomeSM's Matter system manager. A Matter controller (commissioner) for devices on
Wi-Fi, Ethernet and Thread (through any border router), written in Rust. It runs standalone
(its own web UI, HTTP API, WebSocket, MQTT with Home Assistant discovery, and a WebSocket API
compatible with the Matter server Home Assistant's Matter integration talks to) and as HomeSM's
Matter module (`mtsm module`, feature `homesm-module`). It is the Matter counterpart of zeesm
(Zigbee) and zwsm (Z-Wave). Read `docs/README.md` and `docs/design.md` before changing anything.

## Priorities, in order

Set by the product owner. The higher one wins a conflict.

1. Stability
2. Smallest RAM use
3. Smallest CPU use

The acceptance criterion is a fully working solution: a person commissions Matter devices,
controls and watches them in mtsm's own UI, from Home Assistant, over MQTT, and through HomeSM.

## Build and check

- Everything builds in the builder image (`homesm-build:4`, Rust 1.99.1, musl and Windows
  targets, zig, Node), which `sh homesm-kit/packaging/build-image.sh` makes once:
  `sh tools/cargo.sh <command>`, e.g. `sh tools/cargo.sh cargo test
  --workspace`. The target directory is the Docker volume `mtsm-target` (`MTSM_TARGET` picks
  another, so that builds running side by side do not wait for each other).
- `sh tools/check.sh` must pass before a change is done: format, clippy with warnings as errors,
  tests, the UI build.
- `homesm-kit/` is a copy of what is needed of HomeSM (crates, builder image, module build): never
  edit it here; HomeSM's `node tools/module-kit.mjs <this checkout>` writes it anew.
- On GitHub `.github/workflows/check.yml` runs `tools/check.sh`, and `release.yml` releases the
  module after each merge.

## Rules

- **Rust:** no `unwrap`, `expect`, `panic!` or `unsafe` outside tests (the workspace lints
  enforce it). Every queue, buffer, cache, message and connection count has a limit, and the
  limit is written down next to it. Nothing polls: changes are pushed (subscriptions, mDNS
  announcements), timers are exact.
- **Dependencies:** a new direct crate or npm package needs a row in `docs/dependencies.md`
  with its reason.
- **Data model:** the cluster tables are generated from the Apache-2.0 ZAP XML of the
  connectedhomeip project (`third_party/chip-zap`, see its `PROVENANCE.md`) by
  `tools/gen_model.py`; never from the alliance's own data-model XML (`data_model/` in
  connectedhomeip), whose licence does not allow publishing it.
- **matter.js** (Apache-2.0) is the reference for behaviour; the code here is our own.
- **Describe mtsm by what it does.** No comparisons with other products in outward text.
- **Modules** (the HomeSM role) never store names, rooms or rights; they speak only the module
  protocol.
- **Git:** commit locally on `main`; nothing is pushed until the owner creates a remote.
