# MQTT and Home Assistant MQTT discovery

`[mqtt] enabled = true` connects mtsm to an MQTT broker (MQTT 3.1.1 over TCP). The layout follows
zeesm's, HomeSM's Zigbee manager: one base topic per network, Zigbee2MQTT-style device topics,
request and response topics, and Home Assistant MQTT discovery with a bridge device per network.
It is an alternative to Home Assistant's Matter integration ([matter-server.md](matter-server.md)),
for systems that speak MQTT.

## Settings

| Key | Default | What |
|---|---|---|
| `enabled` | false | connect to the broker |
| `broker` | `127.0.0.1:1883` | `host:port` |
| `username`, `password` | empty | the broker's sign-in |
| `client_id` | `mtsm` | each network connects as `<client_id>-<network id>` |
| `base_topic` | `mtsm` | a network's topics are under `<base_topic>/<network id>` |
| `base_topics` | empty | a base topic of its own for a network: `{ "<network id>" = "home/matter" }` |
| `discovery`, `discovery_prefix` | true, `homeassistant` | Home Assistant MQTT discovery |
| `retain_state` | true | keep the devices' state messages on the broker |
| `destructive_requests` | true | allow `device/remove` |
| `raw_requests` | false | allow `device/command` and `device/write` (any cluster, any command) |
| `logging` | false | log lines on `bridge/logging` |

## Topics

`B` is a network's base topic; a device `D` is the name people gave it as a slug
(`kitchen_lamp`), else `node_<id>`. `node_<id>` and the node id also address it in requests and
commands. A renamed device's old retained topics are cleared and everything is published under
the new name; Home Assistant keeps its entities (their ids do not change).

| Topic | Retained | What |
|---|---|---|
| `B/bridge/state` | yes | `{"state":"online"}`; `{"state":"offline"}` is the connection's last will |
| `B/bridge/info` | yes | version, the network, device counts, supported requests, settings |
| `B/bridge/devices` | yes | every device: node id, topic name, name, maker, model, endpoints with their device types and functions |
| `B/bridge/event` | no | `device_joined`, `device_leave`, `device_interview`, `command_refused` |
| `B/bridge/logging` | no | log lines, with `logging` on |
| `B/bridge/request/<op>` → `B/bridge/response/<op>` | no | requests: the answer is `{data, status: "ok"/"error", error?, transaction?}` |
| `B/bridge/ledger` | yes | the retained topics this network keeps on the broker, so that a later start removes those it no longer needs |
| `B/D` | with `retain_state` | the device's values (`state`, `brightness`, `color_temp`, `temperature`, `position`, …); a value several endpoints have carries `_<endpoint>` |
| `B/D/<endpoint>` | with `retain_state` | one endpoint's values under their plain names |
| `B/D/availability` | yes | `{"state":"online"}` or `{"state":"offline"}` |
| `B/D/action` | no | button presses (Generic Switch events) |
| `B/D/set`, `B/D/set/<value>`, `B/D/<endpoint>/set[/<value>]` | | commands, as JSON (`{"state":"ON","brightness":128}`) or one value |
| `B/D/get`, `B/D/get/<value>`, `B/D/<endpoint>/get[/<value>]` | | reads the values from the device and publishes `B/D` |

Requests: `health_check`, `info`, `device/commission` (`{"code": "MT:…", "name"?}`),
`device/share` (opens a commissioning window, answers the codes), `device/rename`,
`device/interview`, `device/read`, `device/remove` (with `destructive_requests`),
`device/command` and `device/write` (with `raw_requests`). `permit_join` is refused: Matter devices
are added with their setup code.

## Home Assistant discovery

Records are retained under `<discovery_prefix>/<component>/mtsm_<network>_<node>_<object>/config`:
`light` (on/off, brightness, colour temperature, colour), `switch` (plugs), `cover`, `lock`,
`climate`, `fan`, `sensor` (temperature, humidity, illuminance, pressure, power, energy, voltage,
current, battery, CO₂, PM2.5, PM10, TVOC, air quality), `binary_sensor` (contact, occupancy, leak,
smoke, CO, battery low), `event` (buttons), `button` (identify), and a bridge device per network
that every device names as `via_device`. Each record's availability is the bridge's and the
device's. When Home Assistant announces itself (`<discovery_prefix>/status` = `online`) the
records and states are published again 2 to 7 s later.

## The connection

It reconnects after 1 s, doubling to 60 s, with jitter. While it is down nothing is queued; the
next connection publishes everything once. Commands that arrive are turned into Matter invokes
and writes; a state message follows each change the device reports (changes within 100 ms of
each other make one message).

## Tested

`tools/ha_mqtt_e2e.py` runs Mosquitto, a matter.js test device, mtsm and a real Home Assistant
2026.10.2: the entities appear on one device, Home Assistant's services reach the device, renames,
removals, networks made and removed at run time, a broker outage and Home Assistant's restart all
leave the broker and Home Assistant consistent.

Not offered yet: TLS to the broker, MQTT 5, one Home Assistant device per bridged device of a
Matter bridge, device triggers, update entities.
