# Dependencies

Every direct dependency, with its reason. The policy is HomeSM's: a mature, widely used crate
with a permissive licence (Apache-2.0, MIT, BSD, ISC, Zlib, Unicode), no build-time network
access, default features off where they pull in more than is used, and the same version as
HomeSM's workspace where both use a crate (the module build links one copy). Nothing is fetched
at run time.

## Runtime

| Crate | Used by | Why |
|---|---|---|
| `tokio` (rt, net, time, sync, io-util, macros, signal, fs) | all | the async runtime: one thread for the program, UDP and TCP sockets, exact timers |
| `socket2` | stack, discovery | dual-stack UDP sockets, multicast membership and interface selection for mDNS |
| `if-addrs` (link-local) | discovery | the list of network interfaces and their addresses, on Linux and Windows |
| `zbus` (tokio), `futures-core`, `serde` | discovery, Linux only | BlueZ over the D-Bus system bus: scanning for and connecting to devices in commissioning mode over Bluetooth (pure Rust, no libdbus) |
| `p256` (arithmetic, ecdsa, ecdh) | crypto | P-256: ECDSA signatures, ECDH, and the point arithmetic SPAKE2+ needs |
| `sha2`, `hmac`, `hkdf`, `pbkdf2` | crypto | SHA-256, HMAC, HKDF and PBKDF2, the Matter key derivations |
| `aes`, `ccm` | crypto | AES-128-CCM, the message encryption of every secure session |
| `getrandom` | crypto, discovery | the operating system's random numbers |
| `serde`, `serde_json` | program, model | JSON for the API, the Matter server WebSocket and the data model's conversions |
| `base64` | program, model | octet strings in the Matter server's JSON form |
| `tracing`, `tracing-subscriber` (fmt, env-filter) | all | logs, to standard error and to the in-memory ring the UI shows |
| `axum` (http1, json, ws, query), `futures-util` | program | the HTTP API, the web UI, the events WebSocket and the Matter server WebSocket |
| `rusqlite` (bundled) | program | the database: networks' fabrics, nodes, settings; bundled SQLite so every target builds alike |
| `toml` (parse, serde, display) | program | the configuration file |
| `argon2` | program | the administrator password (Argon2id, 8 MiB, as HomeSM) |
| `qrcode` | program | the QR code of a device's sharing code, drawn as SVG (as HomeSM) |
| `rumqttc` (optional, feature `mqtt`) | program | MQTT and Home Assistant MQTT discovery |
| `homesm-modkit`, `homesm-protocol`, `homesm-base` (optional, feature `homesm-module`) | program | HomeSM's module protocol and module kit, for the `module` role |

## The web UI (`ui/`)

| Package | Why |
|---|---|
| `preact` | the UI's components, 4 KB |
| `@preact/signals` | its state, updated live from the events WebSocket |
| `typescript`, `@types/node` (build only) | type checking |
| `vite` (build only) | bundling into `ui/dist`, which the program embeds |

## Tests and tools

| Crate | Why |
|---|---|
| `tempfile` | temporary data folders in tests |
| `tokio` (test-util, rt-multi-thread) | paused clocks and multi-threaded runtimes in tests |

`tools/gen_model.py` (Python 3, standard library only) generates `crates/mtsm-model/src/generated.rs`
from the ZAP XML in `third_party/chip-zap`.
