# Running mtsm

mtsm is one program. `mtsm serve` runs it standalone (web UI, HTTP API, the Matter server
WebSocket, MQTT); `mtsm module` is HomeSM's Matter module, started by HomeSM's core
([homesm-module.md](homesm-module.md)).

## Where it runs

Matter devices are found with mDNS (multicast on the local network) and spoken to over UDP on
IPv6 (and IPv4). mtsm must therefore be on the same network as the devices, or on a network that
carries multicast to them (a VLAN, an L2 VPN). Across a routed VPN it reaches devices at their
last known addresses only, and only devices with a routable address (not link-local only); a
building of its own is better served by an mtsm (or an SMHUB) there.

A new Wi-Fi or Thread device that is not on the network yet is commissioned over Bluetooth: on
Linux mtsm uses BlueZ (the `bluetooth` service and an adapter). Without Bluetooth, mtsm adds
devices that are already on the network: shared from another app (Apple Home, Google Home,
Alexa, SmartThings give a code) or in commissioning mode on Ethernet or Wi-Fi.

## Windows

Unpack `mtsm-<version>-windows-x86_64.zip` and double-click `mtsm.exe`. It writes
`%LOCALAPPDATA%\mtsm\mtsm.toml` on its first start (the UI on this PC only, at
`http://127.0.0.1:5580`), keeps its database there, and opens the browser. Allow it on private
networks when Windows asks: devices answer on UDP. The setup code for the first password is in
`%LOCALAPPDATA%\mtsm\setup-code` and in the window's log. Bluetooth commissioning is not
available on Windows.

## Linux

Unpack `mtsm-<version>-linux-<arch>.tar.gz` (x86-64, aarch64, riscv64: static binaries):

```bash
sudo install -m 0755 mtsm /usr/local/bin/mtsm
```

```bash
sudo mkdir -p /etc/mtsm /var/lib/mtsm && sudo cp mtsm.toml /etc/mtsm/
```

```bash
sudo cp mtsm.service /etc/systemd/system/ && sudo systemctl enable --now mtsm
```

The service runs as root by default, because Bluetooth (BlueZ over D-Bus) and the mDNS port 5353
need it on most systems; with `User=` set, give the user access to the D-Bus Bluetooth API and
leave `bluetooth = false` otherwise.

In Docker, use the host's network (`--network host`): multicast does not cross Docker's NAT.

## SMHUB

On an SMHUB mtsm normally runs as HomeSM's Matter module, installed with HomeSM. Standalone, the
riscv64 binary runs as on any Linux.

## The configuration file

`mtsm serve --config <file>`; without `--config`, `/etc/mtsm/mtsm.toml` if it exists, else
`mtsm.toml` in the current folder, else the defaults. Unknown keys are refused.
`mtsm check-config --config <file>` checks a file.

| Key | Default | What |
|---|---|---|
| `schema_version` | 1 | the file's format |
| `data_dir` | `/var/lib/mtsm` (Windows `%LOCALAPPDATA%\mtsm`) | the database and the setup code |
| `[api] listen` | `0.0.0.0:5580` | the UI, the API and both WebSockets |
| `[api] ui` | true | serve the web UI |
| `[api] matter_server` | true | the Matter server WebSocket at `/ws` for Home Assistant |
| `[api] open_access` | false | no sign-in at all (only on a network you trust) |
| `[matter] udp_port` | 5541 | the controller's UDP port (0: any) |
| `[matter] interfaces` | all | network interfaces for mDNS, by name |
| `[matter] fabric_label` | `mtsm` | the label new networks carry on their devices |
| `[matter] vendor_id` | 0xFFF1 | the vendor id commissioned under |
| `[matter] attestation` | `warn` | `warn`: commission devices whose certificates do not verify and mark them; `strict`: refuse them |
| `[matter] country` | `XX` | the country the devices' radios follow |
| `[matter] max_report_interval_s` | 60 | the longest silence of a mains-powered device's subscription (battery, sleepy and ICD devices get longer ones) |
| `[matter] bluetooth` | true | commission over Bluetooth when BlueZ answers |
| `[mqtt] …` | off | see [mqtt.md](mqtt.md) |
| `[thread] border_router` | empty | a Thread border router's REST API (`http://127.0.0.1:8081`) to take the dataset from |
| `[log] level` | `info` | `error`, `warn`, `info`, `debug`, `trace`, or a filter (`mtsm_stack=debug`); `RUST_LOG` wins |

The UI's Settings page changes the same keys; a change that needs a restart says so, and
"Restart" restarts mtsm in its own process.

## Ports

| Port | What |
|---|---|
| TCP 5580 | the web UI, the API, the events WebSocket, the Matter server WebSocket |
| UDP 5541 | Matter (the controller's sessions with devices) |
| UDP 5353 | mDNS, shared with other programs |

## The data folder

| File | Holds |
|---|---|
| `mtsm.sqlite` | every network's fabric (its root key: keep it private), the nodes and their cached attributes, settings, names, sign-in data |
| `setup-code` | the code for the first password; removed once it is used |
| `mtsm.toml` | (Windows) the configuration |

On Linux and macOS only mtsm's own user can read the database, a backup it writes and a
configuration file it saves (mode 0600); the packaged service keeps its data folder closed to
others too. The settings page writes the configuration file, so the service may write
`/etc/mtsm`.

A backup (Settings › Backup, or `GET /api/v1/backup`) is a copy of `mtsm.sqlite`; restoring it
puts the networks and devices back without commissioning them again.
