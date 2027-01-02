# mtsm's HTTP API

The standalone program (`mtsm serve`) serves on one port (`[api] listen`, default
`0.0.0.0:5580`):

| Path | What |
|---|---|
| `/` | the web UI |
| `/api/v1/…` | this API (JSON) |
| `/api/v1/ws` | the events WebSocket |
| `/ws`, `/ws/<network id>` | the Matter server WebSocket for Home Assistant's Matter integration, for the primary network and for any other ([matter-server.md](matter-server.md)) |

The HomeSM module role (`mtsm module`) opens none of these: it speaks only HomeSM's module
protocol ([homesm-module.md](homesm-module.md)).

## Signing in

- The first visit sets the administrator password with the **setup code** mtsm writes into its
  data folder (`setup-code`) and its log on the first start: `POST /api/v1/session/setup`
  `{"code", "password"}` (8 characters at least).
- `POST /api/v1/session` `{"password"}` signs in: the answer sets the `mtsm_session` cookie
  (HttpOnly, SameSite=Strict, 8 hours of idle time) and carries `csrf`.
- Every request of a session other than `GET` carries `X-CSRF-Token: <csrf>`.
  `GET /api/v1/session` tells `{signed_in, csrf, open_access, password_set}`.
- Programs use an API token: `Authorization: Bearer <token>`, made in the UI
  (`POST /api/v1/tokens {"name"}`, shown once).
- With `[api] open_access = true` nothing asks to sign in.
- Requests from another origin are refused.

Errors are `{"error": "<text>", "code": <n>}` with an HTTP status; a device's refusal adds
`status` (the interaction model status) and `status_name`. `code` is the Matter server's error
code: 1 commissioning failed, 3 node not reachable, 5 no such node, 7 the device or the stack
refused, 8 invalid arguments, 9 unknown command.

## Endpoints

| Method and path | Body | Answer |
|---|---|---|
| `GET /info` | | the primary network's server info (as the Matter server's), `networks`, version, uptime, UDP port, node count, whether a password is set, credentials state |
| `GET /networks` | | `[Network]` |
| `POST /networks` | `{"name", "label"?}` | creates a network: a fabric with its own root of trust |
| `GET /networks/{id}` | | `Network` |
| `PATCH /networks/{id}` | `{"name"?, "label"?}` | renames it; a new label is written to every device of it |
| `DELETE /networks/{id}` | | removes an empty network (never the last) |
| `GET /health` | | `{state, nodes, online, uptime_s, memory}` |
| `GET /nodes` | | `[NodeSummary]` |
| `GET /nodes/{id}` | | `NodeSummary` |
| `PATCH /nodes/{id}` | `{"name"}` (null clears) | `NodeSummary` |
| `DELETE /nodes/{id}` | | the node leaves mtsm's fabric and is forgotten |
| `GET /nodes/{id}/attributes` | | `{endpoint: {cluster: {id, name, attributes: {id: {id, name, value, writable}}}}}`, values decoded with field names |
| `GET /nodes/{id}/matter` | | the node in the Matter server form (`MatterNodeData`) |
| `POST /nodes/{id}/command` | `{endpoint, cluster, command, payload, timed_ms?, timeout_ms?}`: `command` by name (`"MoveToLevel"`) or number, `payload` fields by name or tag | `{"response": <fields by name> | null}` |
| `POST /nodes/{id}/read` | `{"paths": ["1/6/0", "*/29/*"], "fabric_filtered": false}` | `{"E/C/A": value}` (Matter server form) |
| `POST /nodes/{id}/write` | `{"path": "1/8/17", "value": 128, "timed_ms"?}` | `[{Path, Status, StatusName}]` |
| `POST /nodes/{id}/interview` | | reads everything again; `NodeSummary` |
| `POST /nodes/{id}/ping` | | `{answered, ms}` |
| `POST /nodes/{id}/share` | `{"timeout_s"?}` (180 to 900, default 300) | opens a commissioning window for another ecosystem: `{manual_code, qr_code, passcode, discriminator, timeout_s}` |
| `GET /nodes/{id}/fabrics` | | `[{fabric_index, vendor_id, vendor_name, fabric_id, node_id, label, ours}]`, the 64-bit ids as 16 hexadecimal digits |
| `DELETE /nodes/{id}/fabrics/{index}` | | removes another administrator from the device |
| `POST /commission` | `{code}` (QR `MT:…` or manual code) or `{passcode}`; `network` (the network's id; the primary when left out), `network_only`, `address`, `wifi_ssid`+`wifi_password` or `thread_dataset` (hex) for this one device, `name`, `op` (a number the caller chooses: the progress events carry it) | `NodeSummary` of the new node; progress arrives on the events WebSocket |
| `GET /discover` | | devices in commissioning mode on the network |
| `GET /credentials` | | `{wifi_ssid, thread_dataset_set, thread_border_router}` |
| `PUT /credentials` | `{wifi_ssid, wifi_password}` and/or `{thread_dataset}` | as `GET` |
| `DELETE /credentials?wifi=true&thread=true` | | as `GET` |
| `POST /thread/fetch` | | takes the active dataset from the configured Thread border router |
| `GET /model/clusters` | | `[{id, name, revision}]` |
| `GET /model/clusters/{id}` | | the cluster's attributes, commands (with fields and response), events, features; a field or attribute of an enum has `kind: "enum"` and its `values`, of a bitmap `kind: "bitmap"` and its `bits`, of a structure `kind: "struct"` and its `fields` |
| `GET /logs?after=&limit=` | | `[{seq, at_ms, level, target, message}]` |
| `GET /settings` | | the configuration (the MQTT password masked) |
| `PUT /settings` | a partial configuration | `{saved, restart_required}` |
| `POST /restart` | | restarts in-process |
| `GET /backup` | | the database (every network's keys, nodes, settings) as a file |
| `POST /backup` | the file (at most 256 MiB) | restores it and restarts |
| `POST /qr` | `{"text"}` | the QR code as SVG |
| `GET /tokens`, `POST /tokens`, `DELETE /tokens/{name}` | | API tokens |
| `POST /password` | `{"password"}` | changes the password |

`Network`: `id` (the compressed fabric id, 16 hexadecimal digits), `fabric_id` (hex), `name`,
`label` (what its devices show as mtsm's fabric), `vendor_id`, `controller_node_id`, `nodes`,
`online`, `primary` (the first network: commissioning uses it when none is named, and `/ws` serves
it), `created_at`.

`NodeSummary`: `node_id, network, name, custom_name, node_label, available, state` (`connecting`,
`subscribing`, `online`, `waiting`), `vendor_id, vendor_name, product_id, product_name,
serial_number, unique_id, software_version, hardware_version, is_bridge, parts, endpoints
[{id, device_types [{id, revision, name}], clusters [{id, name}]}], addresses, commissioned_at,
last_interview, attestation_notes, subscription_max_interval_s, last_report_s, failures,
last_error, attributes_cached`.

## The events WebSocket (`/api/v1/ws`)

The server sends JSON text messages; the first is `{"type": "hello", networks, version}`.

| `type` | Fields |
|---|---|
| `node_added`, `node_updated` | `node`: `NodeSummary` |
| `node_removed` | `node_id` |
| `availability` | `node_id, available, node` |
| `attribute` | `node_id, path, endpoint, cluster, attribute, value` (decoded with field names) |
| `event` | `node_id, endpoint_id, cluster_id, event_id, name, event_number, priority, timestamp, timestamp_type, data` |
| `endpoint_added`, `endpoint_removed` | `node_id, endpoint` |
| `commissioning` | `op, step`: `connecting`, `reading_device`, `arming_fail_safe`, `regulatory`, `attestation`, `certificates`, `network`, `finding_on_network`, `operational`, `completing`, `done` |
| `credentials` | the Wi-Fi or Thread credentials changed |
| `networks` | `networks`: a network was created, renamed or removed, or its device count changed |
| `resync` | the client fell behind: read `GET /nodes` again |
| `log` | `line` (after the client sent `{"follow_logs": true}`) |
