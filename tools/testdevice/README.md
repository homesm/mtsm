# A Matter test device

A software Matter device made with matter.js (Apache-2.0), for trying mtsm without hardware and
for mtsm's end-to-end tests. One node with four endpoints: a dimmable light (1), a temperature
sensor that changes every 10 s (2), a window covering with lift (3) and an on/off plug (4).

```bash
cd tools/testdevice && npm install && npm start
```

It prints `PAIRING qr=MT:… manual=…`: give either code to mtsm (the UI's "Add a device", or
`POST /api/v1/commission {"code": "…"}`), on the same PC or another one on the same network.
Changes it receives are printed (`LIGHT onOff=true`, `LIGHT level=128`).

| Variable | Default | What |
|---|---|---|
| `PORT` | 5540 | its UDP port |
| `PASSCODE` | 20202021 | its setup passcode |
| `DISCRIMINATOR` | 3840 | its discriminator |
| `DEVICE_ID` | `mtsm-testdev` | where matter.js keeps its storage (`~/.matter/<id>`); `--storage-clear` forgets its commissioning |

It is a development device: its certificates are the CSA's test ones. mtsm commissions it and
notes "a development device" on its page.
