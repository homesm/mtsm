# mtsm documentation

| Page | What it holds |
|---|---|
| [design.md](design.md) | the crates, what each holds, how they fit, and the limits |
| [running.md](running.md) | installing and running mtsm on Windows, Linux and an SMHUB; the configuration file; ports |
| [api.md](api.md) | the HTTP API and the events WebSocket |
| [matter-server.md](matter-server.md) | the Matter server WebSocket for Home Assistant's Matter integration |
| [mqtt.md](mqtt.md) | MQTT topics and Home Assistant MQTT discovery |
| [homesm-module.md](homesm-module.md) | the `module` role: mtsm as HomeSM's Matter module |
| [dependencies.md](dependencies.md) | every dependency and why |

## The repository

| Path | What it holds |
|---|---|
| `crates/mtsm-tlv` | Matter TLV |
| `crates/mtsm-crypto` | cryptography, certificates, device attestation, the bundled PAA roots |
| `crates/mtsm-model` | the data model generated from `third_party/chip-zap` by `tools/gen_model.py` |
| `crates/mtsm-proto` | message, secure channel and interaction model wire formats |
| `crates/mtsm-discovery` | setup codes, DNS and mDNS, BTP and Bluetooth (BlueZ) |
| `crates/mtsm-stack` | the controller |
| `src/` | the program: configuration, storage, API, UI serving, the Matter server WebSocket, MQTT, the HomeSM module role |
| `ui/` | the web UI (Preact), embedded into the program at build time |
| `tools/` | `cargo.sh` (builds in Docker), `check.sh`, `dist.sh`, `gen_model.py`, end-to-end tests |
| `third_party/` | the connectedhomeip ZAP XML the data model comes from, with its licence and provenance |

## Tests against real software

The controller is tested against matter.js devices (a composed device with a dimmable light, a
temperature sensor, a window covering and a plug), commissioned over the network: commissioning
with device attestation, control, reports, restarts of mtsm and of the device, sharing with a
second network (multi-admin), removal. `tools/ha_matter_e2e.py` runs a real Home Assistant
against mtsm's Matter server WebSocket. Bluetooth commissioning is built on BlueZ and has not been
run against hardware yet.
