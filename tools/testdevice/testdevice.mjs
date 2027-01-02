// A composed Matter test device built with matter.js, for mtsm's interoperability tests.
// Endpoints: 1 dimmable light, 2 temperature sensor (changes every 10 s), 3 window covering
// (lift), 4 on/off plug. Environment: PORT (5540), PASSCODE (20202021), DISCRIMINATOR (3840),
// DEVICE_ID (storage id).
import { ServerNode, VendorId } from "@matter/main";
import { DimmableLightDevice } from "@matter/main/devices/dimmable-light";
import { TemperatureSensorDevice } from "@matter/main/devices/temperature-sensor";
import { WindowCoveringDevice } from "@matter/main/devices/window-covering";
import { OnOffPlugInUnitDevice } from "@matter/main/devices/on-off-plug-in-unit";
import { WindowCoveringServer } from "@matter/main/behaviors/window-covering";

const port = Number(process.env.PORT ?? 5540);
const passcode = Number(process.env.PASSCODE ?? 20202021);
const discriminator = Number(process.env.DISCRIMINATOR ?? 3840);
const id = process.env.DEVICE_ID ?? "mtsm-testdev";

const LiftCovering = WindowCoveringServer.with("Lift", "PositionAwareLift");

const node = await ServerNode.create({
    id,
    network: { port },
    commissioning: { passcode, discriminator },
    productDescription: {},
    basicInformation: {
        vendorName: "matter.js test",
        productName: "mtsm test device",
        vendorId: VendorId(0xfff1),
        productId: 0x8000,
        nodeLabel: "Test device",
        serialNumber: `mtsm-${discriminator}`,
        hardwareVersion: 1,
        softwareVersion: 1,
    },
});

const light = await node.add(DimmableLightDevice, { id: "light" });
const temp = await node.add(TemperatureSensorDevice, {
    id: "temperature",
    temperatureMeasurement: { measuredValue: 2150, minMeasuredValue: -4000, maxMeasuredValue: 8500 },
});
await node.add(WindowCoveringDevice.with(LiftCovering), { id: "shade" });
await node.add(OnOffPlugInUnitDevice, { id: "plug" });

light.events.onOff.onOff$Changed.on(v => console.log(`LIGHT onOff=${v}`));
light.events.levelControl.currentLevel$Changed.on(v => console.log(`LIGHT level=${v}`));

let t = 2150;
setInterval(async () => {
    t = t >= 2600 ? 2000 : t + 25;
    await temp.set({ temperatureMeasurement: { measuredValue: t } });
}, 10_000);

await node.start();
const { qrPairingCode, manualPairingCode } = node.state.commissioning.pairingCodes;
console.log(`PAIRING qr=${qrPairingCode} manual=${manualPairingCode} port=${port}`);
