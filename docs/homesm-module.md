# The HomeSM module role

`mtsm module` runs mtsm as HomeSM's Matter module: the controller with its networks (fabrics),
nodes, subscriptions and attribute cache, speaking only HomeSM's module protocol to HomeSM's
core. No HTTP API, web UI, WebSocket, Matter-server WebSocket or MQTT runs in this role, and the
module keeps no names, rooms or rights: the core owns them. The role is built with the feature
`homesm-module` (HomeSM's `homesm-modkit`, `homesm-protocol` and `homesm-base`, the copies in
[`homesm-kit/`](../homesm-kit/README.md)); its code is `src/homesm/`.

## Starting

```text
mtsm module --endpoint <socket> --data <folder> [--memory-mib <n>] [--core-uid <uid>]
            [--udp-port <n>] [--no-bluetooth]
```

| Argument | What |
|---|---|
| `--endpoint` | the Unix socket (a named pipe on Windows) the module listens on; the core connects to it. It is bound at once, before the controller starts, so that the core finds it within its 10 s |
| `--data` | the module's data folder: `mtsm.sqlite` holds every network's fabric and keys, the nodes with their attribute caches, the next node id, and the Wi-Fi and Thread credentials for new devices |
| `--memory-mib` | the memory cap the host gives; held with `RLIMIT_DATA` where the system has it |
| `--core-uid` | the core's user, allowed to connect besides the module's own |
| `--udp-port` | the controller's UDP port, 5541 when left out; another free port when it is taken |
| `--no-bluetooth` | do not look for a Bluetooth adapter |

The module stops, saving every node and the database first, when the core sends `shutdown`, when
the pipe the core holds open on its standard input closes (the core has gone), or on SIGTERM or
Ctrl-C. Standard input is watched only when it is a pipe or a socket, so a module started by hand
from a terminal keeps running. It logs one line per event on standard error, where the core's
host keeps the last lines (`HOMESM_LOG=debug|trace|warn` changes the level).

What runs: mDNS (to find devices in commissioning mode and operational nodes), the Matter UDP
socket, Bluetooth commissioning where the machine has an adapter (BlueZ, looked for in the
background for at most 10 s), and the controller. Nothing else listens.

## `hello`

| Field | Value |
|---|---|
| `id`, `name` | `matter`, `Matter` |
| `offers` | `setup`, `remove`, `interview`, `refresh` |
| `connects` | `matter` |
| `brands` | Eve, Nanoleaf, Aqara, IKEA, Philips Hue, TP-Link Tapo, Meross, SwitchBot, Govee, WiZ, Yeelight, Netatmo, Ecobee, Nuki, Yale, Shelly, Onvis, Leviton, Sonoff, Tuya (the same list as the core's module table) |
| `setup` | the conversations [below](#set-up-conversations) |

A Matter device is added by its setup code, never through a pairing window: the module does not
offer `pairing`, and `operation.start` with `pairing_window` is refused with 1002.

## `health`

The state is `ok`, or `degraded` while mDNS cannot run (devices are then reached at their known
addresses only); `failing` with the reason when the database or the controller cannot start,
when every request is answered with 1006. One network per mtsm network (at most 32):

| Field | Holds |
|---|---|
| `id` | the network's compressed fabric id, 16 hex digits (`87E1B004E235A130`) |
| `type`, `title` | `matter`, the network's name (at most 60 characters) |
| `state` | `running`, or `stopped` while HomeSM has it stopped ([below](#stopping-and-starting-a-network)) |
| `devices` | the devices the module reports on it (a bridge and the devices behind it count each) |
| `pairing` | false: devices are added by code |
| `backup` | true: its keys and devices are in the module's backup |
| `control` | true: HomeSM stops, starts and restarts it ([below](#stopping-and-starting-a-network)) |
| `setup` | `network_settings`, `wifi`, `thread`, `share` (not while it is stopped), and `remove_network` while it has no devices and is not the last network |
| `radios` | one, `ip`: this hub's network connection, with whether Bluetooth adds devices |
| `detail` | stopped: "The network is stopped: its devices are not reached until it is started."; otherwise, without Bluetooth: "only devices already on the network can be added" |

`health.changed` follows a network created, renamed, removed, stopped or started, a device added
or removed, and Bluetooth found.

Each network is a fabric of its own with its own root of trust: a home of its own on the hub
(HomeSM's homes) gets its own network, and node ids are unique across all of them.

## Devices

One device per node and, for a bridge (an Aggregator endpoint, device type 0x000E, with Bridged
Node endpoints, 0x0013), one device per bridged endpoint with the endpoints its PartsList names.

| Field | Holds |
|---|---|
| `device` | `<network>-<node>` in hex (`87E1B004E235A130-0000000000000005`); a bridged device `<network>-<node>-<endpoint>`. Stable across restarts and moves |
| `identifiers` | `matter_node` with the device id; `vendor` with Basic Information's (or Bridged Device Basic Information's) UniqueID; `serial` with its SerialNumber |
| `maker` | VendorName, else the vendor table's name for VendorID |
| `model` | ProductName, else ProductLabel |
| `model_id` | `VVVV:PPPP`, the vendor and product ids in hex; else ProductLabel |
| `versions` | `software`: SoftwareVersionString; `hardware`: HardwareVersionString |
| `kind` | the kind `contracts/kinds.yaml` gives the device type of its first endpoint that has one; a device type of a device wins over a Utility one (Electrical Sensor, Power Source), on an endpoint and across endpoints, so an Electrical Sensor beside a Battery Storage is a home battery; left out otherwise (never guessed from capabilities) |
| `via` | a bridged device's bridge |
| `network` | the network's id |
| `suggested_name` | only the name a person typed in the add conversation, on the first report |
| `availability` | `online` while the node's subscription runs, `unknown` before the controller first tried it, `offline` after two failed attempts and while its network is stopped; a bridged device is `offline` too while its bridge says it is not Reachable |
| `parts` | one per application endpoint with a capability, `ep<N>`, and `ep<N>_charged` and `ep<N>_discharged` beside a home battery that does not tell its level; its `kind` where the endpoint's device type declares another kind than the device's; its `label` from a User Label or Fixed Label entry `name`, and the device's own NodeLabel on its first part |

A node whose endpoints have nothing the catalogue has (a bridge's own node, a device type not yet
mapped) is still listed so that it can be seen and removed: with one part carrying `identify`
when it serves Identify, otherwise `signal` without values. Clusters that are not in the table
below are not shown.

### The mapping

| Matter cluster | Capability | Values, in the catalogue's units | Limits, features |
|---|---|---|---|
| On/Off 0x0006 | `onoff` | on ← OnOff | |
| Level Control 0x0008 (with On/Off, not on a media device) | `level` | level % ← CurrentLevel, 0 % the device's MinLevel (1 for lights), 100 % its MaxLevel (254) | feature `transition` |
| Color Control 0x0300, feature CT | `color_temperature` | kelvin ← 1,000,000 / ColorTemperatureMireds | kelvin from ColorTempPhysicalMax/MinMireds |
| Color Control, feature XY | `color` | `{xy}` ← CurrentX/65536, CurrentY/65536 | |
| Color Control, feature HS only | `color` | `{hs}` ← CurrentHue × 360/254 (EnhancedCurrentHue × 360/65536), CurrentSaturation × 100/254 | |
| Window Covering 0x0102 | `window_covering` | position % open ← 100 − CurrentPositionLiftPercent100ths/100; tilt likewise; moving ← OperationalStatus (opening, closing, stopped) | features `position` (Lift + PositionAwareLift), `tilt` (Tilt + PositionAwareTilt) |
| Door Lock 0x0101 | `lock` | state ← LockState: 1 locked, 2 or 3 unlocked, 0 (not fully locked) jammed | |
| Thermostat 0x0201 | `thermostat` | setpoint °C ← OccupiedHeatingSetpoint/100 (OccupiedCoolingSetpoint in cooling modes or on a cooling-only device); mode ← SystemMode (off, auto, cool, heat; emergency heat as heat, precooling as cool, fan_only, dry); action ← ThermostatRunningState (heating, cooling, fan, idle) | setpoint from Min/MaxHeat (Cool) SetpointLimit or the Abs ones, within 4 to 35 °C, step 0.5; mode options off + heat/cool/auto by features |
| Thermostat without Temperature Measurement | `temperature_measurement` | temperature ← LocalTemperature/100 | |
| Fan Control 0x0202 | `fan` | speed % ← PercentCurrent; mode ← FanMode (off, low, medium, high, on, auto, smart) | mode options from FanModeSequence |
| Temperature Measurement 0x0402 | `temperature_measurement` | temperature °C ← MeasuredValue/100 | |
| Relative Humidity Measurement 0x0405 | `humidity_measurement` | humidity % ← MeasuredValue/100 | |
| Illuminance Measurement 0x0400 | `illuminance_measurement` | illuminance lx ← 10^((MeasuredValue − 1)/10000), 0 for 0 | |
| Pressure Measurement 0x0403 | `pressure_measurement` | pressure hPa ← MeasuredValue (tenths of a kPa) | |
| Occupancy Sensing 0x0406 | `occupancy` | occupied ← bit 0 of Occupancy | |
| Boolean State 0x0045 on a Contact Sensor (0x0015) | `contact` | open ← not StateValue | |
| Boolean State on a Water Leak Detector (0x0043) | `water_leak` | leak ← StateValue | |
| Smoke CO Alarm 0x005C | `smoke`, `carbon_monoxide` (by features) | detected ← SmokeState / COState other than normal | |
| Air Quality 0x005B | `air_quality` | level ← AirQuality (good … extremely_poor; unknown is no value) | |
| Carbon Dioxide 0x040D, TVOC 0x042E Concentration Measurement | `co2_measurement`, `tvoc_measurement` | ppm ← MeasuredValue in its MeasurementUnit (ppm, ppb, ppt) | needs feature NumericMeasurement |
| PM2.5 0x042A, PM10 0x042D Concentration Measurement | `pm25_measurement`, `pm10_measurement` | µg/m³ ← MeasuredValue (mg/m³, µg/m³, ng/m³) | needs feature NumericMeasurement |
| Electrical Power Measurement 0x0090 | `power_measurement` | power W ← ActivePower/1000, as the device signs it (below zero while energy goes out); voltage V ← Voltage (or RMSVoltage)/1000; current A ← ActiveCurrent (or RMSCurrent)/1000 | optional values as the device has them |
| Electrical Energy Measurement 0x0091 | `energy_meter` | imported Wh ← CumulativeEnergyImported.energy/1000; exported Wh ← CumulativeEnergyExported.energy/1000 | each where the device has it; an endpoint that only exports reports no imported. On a Battery Storage endpoint without its store (no `energy_storage` below), they are readings instead (`reading` `energy_total`, parts `ep<N>_charged` "Battery charged" and `ep<N>_discharged` "Battery discharged"), since energy into a part without a store counts as the home's use |
| Valve Configuration and Control 0x0081 | `valve` | state ← CurrentState (open, closed; transitioning as opening or closing by TargetState); level % ← CurrentLevel | `level` with feature Level |
| Power Source 0x002F, feature Battery | `battery` | level % ← BatPercentRemaining/2; low ← BatChargeLevel not OK; voltage V ← BatVoltage/1000 | the values the device has; on the root endpoint it goes on the device's first part, unless that part is a home battery's |
| Power Source 0x002F, feature Battery, on a Battery Storage endpoint (0x0018) | `energy_storage` | level % ← BatPercentRemaining/2; state ← BatChargeState: charging (IsCharging), full (IsAtFullCharge), and with IsNotCharging discharging while the endpoint's ActivePower is below −10 W, idle from −10 W to +10 W, and nothing sent above +10 W or with no power; no value for Unknown | needs BatPercentRemaining; state only with BatChargeState; never `battery` |
| Switch 0x003B, feature MomentarySwitch | `button` | events [below](#button-events) | `multi_press` (MultiPress), `long_press` (LongPress) |
| Identify 0x0003 | `identify` | | |
| Wi-Fi Network Diagnostics 0x0036 on the root endpoint | `signal` | strength dBm ← RSSI, at most every 5 minutes | on the first part |

### Values

A reading is sent for every mapped attribute when a device is first reported, when its node
becomes reachable again (its subscription confirms the cache) and after its structure changed;
after that, whenever the device reports a change. The kit batches them and keeps them for
`values.snapshot`. A device that cannot be reached is `offline`, and the kit reports its values
`unavailable`. An attribute the device reports as null is sent as no value.

### Button events

| Switch event | With MultiPress | With MomentarySwitchRelease | Otherwise |
|---|---|---|---|
| InitialPress | — | — | `pressed` |
| ShortRelease | — | `pressed` | — |
| MultiPressComplete | `pressed` (1 press), `multi_pressed` with `count` (2 to 10) | | |
| LongPress | `long_pressed` | `long_pressed` | `long_pressed` |
| LongRelease | `released` | `released` | `released` |

An event that reaches the module more than 30 s after it happened (a device that was away) is
not passed on.

## Commands

`command` is checked at once: a capability the part does not have, or a command it does not
have, is refused with 1002; an unknown argument, a missing one or one out of range (the
catalogue's, or the part's limit) with 1003; a deadline of 0 with 1005. Then it is accepted and
sent, and `operation.updated` ends it before the deadline:

| State | When |
|---|---|
| `confirmed` | the device reported the state asked for (also when it was in that state already), or acknowledged a command that has no state (stop, identify) |
| `sent` | the device acknowledged, but did not report the state before the deadline |
| `failed` | the device refused it (its status, such as `UNSUPPORTED_COMMAND (0x81)`), or it cannot be reached |
| `unknown` | nothing answered before the deadline |

| Capability: command | Sent | Confirmed by |
|---|---|---|
| `onoff`: turn_on, turn_off, toggle | On, Off, Toggle | OnOff |
| `level`: set_level (level, transition) | MoveToLevelWithOnOff: level in the device's range, TransitionTime in tenths of a second (0 without one), options 0 | CurrentLevel within 1 |
| `color_temperature`: set_color_temperature (kelvin, transition) | MoveToColorTemperature (mireds, held to the lamp's range) | ColorTemperatureMireds within 2 |
| `color`: set_color (color, transition) | MoveToColor (xy; an hs or rgb colour converted) on an XY light, else MoveToHueAndSaturation, or EnhancedMoveToHueAndSaturation with Enhanced Hue | CurrentX, CurrentHue or EnhancedCurrentHue |
| `window_covering`: open, close, stop, set_position, set_tilt | UpOrOpen, DownOrClose, StopMotion, GoToLiftPercentage, GoToTiltPercentage | TargetPositionLift (Tilt) Percent100ths; stop by the acknowledgement |
| `lock`: lock, unlock | LockDoor, UnlockDoor (timed) | LockState |
| `thermostat`: set_setpoint, set_mode | writes OccupiedHeatingSetpoint (or OccupiedCoolingSetpoint, as read), SystemMode | the attribute written |
| `fan`: set_speed, set_mode | writes PercentSetting, FanMode | PercentSetting or PercentCurrent; FanMode |
| `identify`: identify (duration, at most PT5M) | Identify, 10 s without a duration | the acknowledgement |
| `valve`: open, close, set_level | Open, Close, Open with TargetLevel | CurrentState or TargetState; CurrentLevel or TargetLevel |

Timed invokes and writes follow the data model's flags (Door Lock's commands, attributes that
need a timed write).

## Other requests

| Request | What the module does |
|---|---|
| `operation.start` `interview` | reads everything the device has again (a full resubscription): `running`, then `done` or `failed` |
| `operation.start` `network_stop`, `network_start`, `network_restart` | [Stopping and starting a network](#stopping-and-starting-a-network) |
| `operation.cancel` | answers `{}`: an interview ends by itself, a stop, start or restart has ended already |
| `device.remove` | the node is told to leave the network's fabric (RemoveFabric, when it answers) and is forgotten; the device goes with `inventory.changed`. A device behind a bridge is refused with 1002: it is removed in the bridge's own app, or with the bridge |
| `device.refresh` | answers `{}` and reads the clusters of the device's values (9 paths per read), then sends every value; 1002 for a device that sleeps (an ICD with long idle times), 1001 for one it does not know. A device that does not answer sends nothing |
| `backup` | writes every node, then a consistent copy of the database (`VACUUM INTO`) as `mtsm.sqlite` in the folder, listed with its size and SHA-256. It holds everything: restoring is putting the folder back |
| `shutdown` | writes every node and the database, and exits |

`command`, `device.remove`, `device.refresh` and `interview` for a device whose network is
stopped are 1006.

## Set-up conversations

| Id | Title | `purpose` | What it does |
|---|---|---|---|
| `add` | Add a Matter device | `add` | which network (the one HomeSM names, the only one, or a choice); a form with the setup code (the QR code's `MT:…` text or the 11- or 21-digit manual code; a device in Apple Home, Google Home, Alexa or SmartThings is shared from there, which gives a new code) and an optional name; then progress through the commissioning steps (looking for the device on the network or over Bluetooth, attestation, certificate, network, connecting, reading it); `done` with `device`, which also says when the device did not prove that it is a certified one and why, or `error` with the reason, whose answer goes back to the form. Stopping it once the device has joined leaves the device added, and `done` says so |
| `network` | Add a Matter network | `network` | a name and the label other apps show; creates a network with its own fabric |
| `network_settings` | Name and label of the network | | renames it; a new label is written to every device that answers |
| `wifi` | Wi-Fi for new devices | | the Wi-Fi name and password a Wi-Fi device added over Bluetooth gets; an empty name forgets them |
| `thread` | Thread network for new devices | | which Thread network a Thread device added over Bluetooth joins: with HomeSM's Thread module running, a choice of its networks that are up with credentials (by the home's name, with the Thread network name and channel), "Enter a dataset by hand" and, with one stored, "Forget it"; without it, or by hand, the active operational dataset (hex), checked for its channel, extended PAN id and network key; empty forgets it |
| `share` | Share a device with another app | | which device; opens a commissioning window for 5 minutes and shows its manual code as text and as a QR code ("Scan it with the other app"); ends when another app added it (CommissionedFabrics grew), when the window closed, or on stop (RevokeCommissioning) |
| `remove_network` | Remove the network | | only an empty network that is not the last: asks, then deletes its keys |
| `reconnect` | Bring a device back | `reconnect` | for `setup.start`'s `device`: done at once when it answers; else wakes the node's connection (mDNS asked again, CASE, a full subscription) and waits up to 2 minutes for it; `done` with `device`, or the choice "Search again" / "Stop". 1001 for a device the module does not know |

The Wi-Fi credentials and the Thread dataset are the module's, the same for every network (the
conversations are listed on each network). Every conversation ends on `{"cancel": true}`, after
30 minutes without an answer, and answers with its last step for a minute after it ended. `add`,
`share` and `reconnect` for a stopped network end with the error step "The network is stopped"
("Its devices are not reached while it is stopped. Start it on its page first.").

### The Thread credentials from HomeSM's Thread module

HomeSM's Thread module serves its networks' credentials on a socket beside its endpoint,
`<runtime dir>/modules/thread-credentials.sock` (mode 0600), with the read requests of the
OpenThread border router's REST API over HTTP/1.1. The module finds it in the folder of its own
`--endpoint` and asks it only when it needs it, so the Thread module may start before or after
this one (on an SMHUB it is a service of its own) or not run at all; a socket that is not there
is asked again the next time. There is none on Windows.

- `GET /networks`: the networks, `id`, `name`, `state` (`leader`, `router`, `child`, `detached`,
  `disabled`), `networkName`, `extPanId`, `channel`, `hasDataset`. One a device can join has a
  dataset and a border router that is `leader`, `router` or `child`.
- `GET /networks/<id>/node/dataset/active` with `Accept: text/plain`: the active dataset in hex
  (204: none yet), checked like one entered by hand. Only ids of letters, digits, `-`, `_` and
  `.` are asked for.

Before each commissioning (in the commissioning's own task, so the first step answers at once)
the module takes the Thread network new devices join: the one whose extended PAN id the stored
dataset has, so a changed dataset (a new channel or key) is taken; with none stored, the only
network a device can join. Its dataset is stored when it is new or changed, so a device added
while the Thread module is down still gets the last one. A dataset entered by hand for a network
the Thread module does not have is kept, and with several networks and none chosen the person
chooses in `thread`. The module opens no listener for it.

## Stopping and starting a network

Every network reports `control: true`: HomeSM stops, starts and restarts it with
`operation.start` of the kind `network_stop`, `network_start` or `network_restart` and the
network's id as `options.network`. With one network the request may leave `options.network`
out; with several, a request without it is 1003. A network the module does not have is 1001.

A Matter network holds no radio of its own (its devices are on the home's Wi-Fi, Ethernet, or
Thread through a border router), so stopping one ends what mtsm does in it:

| Asked | What the controller does | Ends `done` |
|---|---|---|
| `network_stop` | ends the session with each of its devices with a CloseSession, so the device drops mtsm's subscription; its devices are unavailable, and none is connected to until the network is started | "The Matter network is stopped and stays stopped until it is started; its devices are not reached meanwhile." |
| `network_start` | connects to each of its devices and subscribes again, at once | "The Matter network is running: its devices are being reached again." |
| `network_restart` | ends every session with its devices (each told) and connects and subscribes again at once; a stopped network is started | "The Matter network was restarted: its devices are being reached again." |

Nothing waits on a radio, so the operation ends `done` as it is accepted, after `health.changed`
with the network's new state. Each device's `availability` follows its connection: `offline` at
the stop, `online` once its subscription runs again (within about a second for a device that
answers). A network already as asked ends `done` at once ("The Matter network was stopped
already.", "The Matter network runs already."). A stop or a restart is refused with 1004 while a
device is being added to the network.

**A stopped network stays stopped.** The controller stores the stopped networks (the setting
`stopped_networks` in `mtsm.sqlite`, which the module's backup holds) and keeps them stopped
when the module or the machine starts again, until HomeSM starts or restarts them. A stopped
network keeps its fabric, keys, devices and their last values; starting it brings them back as
they were. It does not make the module `degraded`. While it is stopped:

- its devices are `offline` and their values `unavailable`;
- `command`, `device.refresh`, `device.remove` and `interview` for its devices are 1006: a device
  is removed while its network runs, so that it is told to leave the fabric;
- `add`, `share` and `reconnect` for it end with an error step, and its `setup` list leaves out
  `share`;
- its devices keep working, and other apps they are shared with still control them.

## Limits

| Limit | Value |
|---|---|
| Set-up conversations open at once | 8 (a new one ends the oldest) |
| Answers queued for one conversation | 2 (more: 1004) |
| A conversation without an answer | 30 minutes |
| One reconnect wait | 2 minutes |
| A shared device's commissioning window | 5 minutes |
| Looking for a device to add | 60 s |
| Messages from tasks to the module's loop | 64 |
| Paths in one read of `device.refresh` | 9 |
| A device's Wi-Fi signal | one reading per 5 minutes |
| A stale button event | 30 s |
| Waiting for the Bluetooth adapter at start | 10 s |
| Time to stop | 8 s |
| A command's deadline | 100 ms to 600 s; the kit holds 64 commands in progress |
| Networks in `health` | 32 (the controller has 16) |
| Texts | maker, model, model id 100 characters; part labels and suggested names 60; a network's title 60; a fabric label 32 |
| Thread dataset | 254 bytes; Wi-Fi name 32 bytes, password 64 characters |
| The Thread module's networks | 16 taken from one answer; one request to its socket 2 s; ids 64 characters, names 60 |

The controller's own limits (1,000 nodes, 16 networks, its queues) are in
[design.md](design.md).

## Memory

Measured in the builder image (x86_64, glibc, `--profile module --features homesm-module`, a
6.5 MB program), under the host's cap of 64 MiB (`--memory-mib 64`, `RLIMIT_DATA`), 30 s after
the start:

| | VmRSS | of it anonymous | file pages (the program) |
|---|---|---|---|
| no device | 7.7 MiB | 1.2 MiB | 6.5 MiB |
| the matter.js test device (4 endpoints) subscribed | 8.1 MiB | 1.3 MiB | 6.8 MiB |

Two threads run (the runtime and the database writer), three with standard input watched.

## How HomeSM's core hosts it

HomeSM's module table (`crates/homesm-core/src/host.rs`, `KNOWN`) has the entry (HomeSM
`f9ae048`, hosted as zeesm and zwsm are):

```rust
Known {
    id: "matter",
    name: "Matter",
    role: None,
    memory_mib: 64,
    connects: &["matter"],
    brands: &["Eve", "Nanoleaf", "Aqara", "IKEA", "Philips Hue", "TP-Link Tapo", "Meross", "SwitchBot",
              "Govee", "WiZ", "Yeelight", "Netatmo", "Ecobee", "Nuki", "Yale", "Shelly", "Onvis",
              "Leviton", "Sonoff", "Tuya"],
    needs: None,
},
```

and its program is the core's setting `mtsm`: `--mtsm <file>`, `HOMESM_MTSM`, else `mtsm`
(`mtsm.exe`) next to HomeSM's program. `homesm-kit/packaging/module.sh <folder>` builds it, and HomeSM's
packages take it from a release of mtsm. "Add a device" offers Matter, whose page
starts the module's `add` conversation. The host starts it as `<mtsm> module --endpoint <runtime>/modules/matter.sock --data
<data>/modules/matter --memory-mib 64`, with standard input a pipe it closes to stop the module.
The module's `hello` says the same `connects` and `brands`. The packaging puts the module build
of mtsm (`--profile module --features homesm-module`) beside HomeSM as `mtsm`.

## Testing

- `src/homesm/translate/tests.rs`, `src/homesm/commands/tests.rs`: the conversions, every
  capability, value, feature, limit and kind checked against HomeSM's catalogue, every command
  checked against the data model, bridges, button events; energy into and out of a part, and
  the Solar Power, Battery Storage and Heat Pump device types with the server clusters the data
  model gives them.
- `src/homesm/tests.rs`: the module in-process on a Unix socket, with the test as HomeSM's core
  over a WebSocket: hello, snapshots, subscribe, health, the network, Wi-Fi, Thread and settings
  conversations, refusals, a backup, shutdown and the stop when standard input closes, and a
  second start that keeps the networks; the Thread conversation against a fake Thread module's
  socket (its networks offered, the chosen one's dataset stored, forgetting it); a network
  stopped, started and restarted (a stored device refused with 1006 while it is stopped, the
  conversations that need it, still stopped after the module starts again, 1001, 1003).
- `src/homesm/thread.rs`: reading the Thread module's networks and datasets, an id that could
  leave the path, the network chosen for new devices.
- `tools/homesm_thread_e2e.sh`: HomeSM with HomeSM's Thread module (thsm, on OpenThread's
  simulated radio, in thsm's simulator image) and this module: a Thread network is formed, this
  module's `thread` conversation offers it by name and channel, choosing it stores its dataset,
  forgetting it clears it, and adding a device takes it again (the script's head says what it
  needs). 17 checks passed with thsm 9864f9d.
- `tools/homesm_e2e.mjs`: HomeSM's core with this module and a matter.js test device, through
  HomeSM's own API: the module turned on, its network listed, the device added with its code,
  its parts, commands confirmed by its readings, and the network stopped (the device offline, a
  command refused), started (online again) and restarted (a command confirmed). Passed with
  HomeSM 71a8702.
- With a matter.js test device on the network, the same test adds it, controls it, reads it, and
  stops, starts and restarts its network (offline and 1006 while stopped; online again at once
  after the start; a command confirmed after the restart; the device's log shows the session
  closed and the subscription deleted at the stop):

```sh
docker run -d --name mtsm-dev-homesm --network mtsm-net -e DEVICE_ID=smh -e PORT=5560 \
  -e DISCRIMINATOR=3002 -e PASSCODE=20202021 -v <testdevice folder>:/app -w /app homesm-build:4 \
  sh -c 'rm -rf /root/.matter; node testdevice.mjs'          # prints PAIRING qr=… manual=…
MTSM_DOCKER_ARGS="--network mtsm-net -e MTSM_TEST_CODE=<manual code>" \
  sh tools/cargo.sh cargo test --features homesm-module --bin mtsm adds_and_controls -- --nocapture
```

## Gaps

- **Bluetooth commissioning** is used when the machine has BlueZ; it was not tried here (the
  builder image has no adapter). The Wi-Fi credentials and the Thread dataset are one each for
  the module; a device on Bluetooth gets the ones its Network Commissioning features name.
- **The Thread credentials** were tried with HomeSM's Thread module on OpenThread's simulated
  radio (offered, chosen, forgotten, taken by a commissioning), not yet with a Thread device
  added over Bluetooth.
- **Not offered:** firmware updates, `replace`, diagnostics; a device behind a bridge cannot be
  removed alone.
- **Not mapped yet:** media players, speakers and TVs (`media_playback`, `volume`, `tv_remote`),
  robot vacuums, Mode Select (`choice`), cameras, resource monitoring (`supply_level`), Thread
  signal, the energy-management clusters.
- **Confirmation** rests on the reports within the command's deadline: a covering's open, close
  and position on its target position (what the device took on), not the end of its travel; a
  colour on CurrentX or the hue alone.
- **Event times** are when the module received them (the kit stamps events); the device's own
  time only drops stale ones.
- **The first snapshot** after a start may come before the controller reported its nodes (a
  fraction of a second); they then arrive as `inventory.changed`.
- Bridges, buttons, thermostats, locks, fans, valves and colours are tested against the data
  model and the catalogue only; the end-to-end test covers the light, the temperature sensor, the
  covering and the plug.
