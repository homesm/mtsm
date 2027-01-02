// Two nodes for the mock server (npm run dev:mock): a colour light, and a bridge with one
// device of each kind the UI shows quick controls or readings for. Attribute values are as
// GET /nodes/{id}/attributes gives them (decoded, struct fields by name).

export const CLUSTERS = {
  3: 'Identify',
  4: 'Groups',
  6: 'On/Off',
  8: 'Level Control',
  0x1d: 'Descriptor',
  0x1f: 'Access Control',
  0x28: 'Basic Information',
  0x2f: 'Power Source',
  0x30: 'General Commissioning',
  0x31: 'Network Commissioning',
  0x39: 'Bridged Device Basic Information',
  0x3e: 'Operational Credentials',
  0x45: 'Boolean State',
  0x5b: 'Air Quality',
  0x90: 'Electrical Power Measurement',
  0x91: 'Electrical Energy Measurement',
  0x101: 'Door Lock',
  0x102: 'Window Covering',
  0x201: 'Thermostat',
  0x202: 'Fan Control',
  0x300: 'Color Control',
  0x400: 'Illuminance Measurement',
  0x402: 'Temperature Measurement',
  0x405: 'Relative Humidity Measurement',
  0x406: 'Occupancy Sensing',
  0x40d: 'Carbon Dioxide Concentration Measurement',
  0x42a: 'PM2.5 Concentration Measurement',
};

export const DEVICE_TYPES = {
  0x0011: 'Power Source',
  0x0013: 'Bridged Node',
  0x0016: 'Root Node',
  0x000e: 'Aggregator',
  0x0015: 'Contact Sensor',
  0x000a: 'Door Lock',
  0x002b: 'Fan',
  0x002c: 'Air Quality Sensor',
  0x0106: 'Light Sensor',
  0x0107: 'Occupancy Sensor',
  0x010a: 'On/Off Plug-in Unit',
  0x010d: 'Extended Color Light',
  0x0202: 'Window Covering',
  0x0301: 'Thermostat',
  0x0302: 'Temperature Sensor',
  0x0307: 'Humidity Sensor',
  0x0510: 'Electrical Sensor',
};

// [name, value, writable]
const root = (vendor, product, serial, extra = {}) => ({
  types: [[0x0016, 3]],
  clusters: {
    0x1d: { 0: ['DeviceTypeList', null], 1: ['ServerList', null], 3: ['PartsList', null] },
    0x28: {
      0: ['DataModelRevision', 18],
      1: ['VendorName', vendor],
      2: ['VendorID', 0xfff1],
      3: ['ProductName', product],
      4: ['ProductID', 0x8001],
      5: ['NodeLabel', '', true],
      6: ['Location', 'XX', true],
      7: ['HardwareVersion', 1],
      8: ['HardwareVersionString', 'A1'],
      9: ['SoftwareVersion', 10402],
      10: ['SoftwareVersionString', '1.4.2'],
      15: ['SerialNumber', serial],
      18: ['UniqueID', `${serial}-uid`],
      0xfffd: ['ClusterRevision', 4],
    },
    0x30: { 0: ['Breadcrumb', 1, true], 1: ['BasicCommissioningInfo', { failSafeExpiryLengthSeconds: 60, maxCumulativeFailsafeSeconds: 900 }] },
    0x3e: {
      0: [
        'NOCs',
        [
          { noc: 'FTABAQEkAgE3AyQTAhgmBIAigScmBYAlTTo3BiQVASQRARgkBwEkCAEwCUEE', icac: null, fabricIndex: 1 },
          { noc: 'FTABAQEkAgE3AyQTAhgmBIAigScmBYAlTTo3BiQVASQRAhgkBwEkCAEwCUEE', icac: null, fabricIndex: 2 },
        ],
      ],
      1: [
        'Fabrics',
        [
          { rootPublicKey: 'BKz8...', vendorID: 0xfff1, fabricID: 1, nodeID: 1, label: 'mtsm', fabricIndex: 1 },
          { rootPublicKey: 'BGx2...', vendorID: 0x1234, fabricID: 77, nodeID: 4321, label: 'Home', fabricIndex: 2 },
        ],
      ],
      2: ['SupportedFabrics', 5],
      3: ['CommissionedFabrics', 2],
      5: ['CurrentFabricIndex', 1],
    },
    ...extra,
  },
});

const ep = (types, label, clusters) => ({ types, label, clusters });

export function fixture() {
  return [
    {
      node_id: 1,
      network: 'C3A71B2C4D5E6F70',
      custom_name: 'Living room lamp',
      vendor_name: 'Example Lights',
      product_name: 'Colour Bulb E27',
      addresses: ['fd12:3456:789a:1::2a', '192.168.1.42'],
      attestation_notes: ["a development device: its certificates are the CSA's test ones"],
      endpoints: {
        0: root('Example Lights', 'Colour Bulb E27', 'EL-2024-000173'),
        1: ep([[0x010d, 4]], null, {
          3: { 0: ['IdentifyTime', 0, true], 1: ['IdentifyType', 2], 0xfff9: ['AcceptedCommandList', [0, 64]] },
          4: { 0: ['NameSupport', 128] },
          6: {
            0: ['OnOff', true],
            0x4000: ['GlobalSceneControl', true],
            0x4001: ['OnTime', 0, true],
            0x4002: ['OffWaitTime', 0, true],
            0x4003: ['StartUpOnOff', null, true],
            0xfff9: ['AcceptedCommandList', [0, 1, 2, 64, 65, 66]],
            0xfffb: ['AttributeList', [0, 16384, 16385, 16386, 16387, 65528, 65529, 65531, 65532, 65533]],
            0xfffc: ['FeatureMap', 1],
            0xfffd: ['ClusterRevision', 6],
          },
          8: {
            0: ['CurrentLevel', 180],
            2: ['MinLevel', 1],
            3: ['MaxLevel', 254],
            15: ['Options', 0, true],
            17: ['OnLevel', null, true],
            0xfff9: ['AcceptedCommandList', [0, 1, 2, 3, 4, 5, 6, 7]],
            0xfffc: ['FeatureMap', 3],
            0xfffd: ['ClusterRevision', 6],
          },
          0x300: {
            0: ['CurrentHue', 30],
            1: ['CurrentSaturation', 200],
            7: ['ColorTemperatureMireds', 370],
            8: ['ColorMode', 2],
            15: ['Options', 0, true],
            0x400b: ['ColorTempPhysicalMinMireds', 153],
            0x400c: ['ColorTempPhysicalMaxMireds', 500],
            0xfff9: ['AcceptedCommandList', [0, 1, 2, 3, 6, 7, 10, 71, 75, 76]],
            0xfffc: ['FeatureMap', 0x1f],
            0xfffd: ['ClusterRevision', 7],
          },
        }),
      },
    },
    {
      node_id: 2,
      network: '5A1B2C3D4E5F6071',
      custom_name: null,
      vendor_name: 'Example Bridges',
      product_name: 'Example Bridge',
      addresses: ['192.168.1.50'],
      attestation_notes: ['the device attestation certificate is not signed by a known PAA (test certificate)'],
      endpoints: {
        0: root('Example Bridges', 'Example Bridge', 'EB-0042'),
        1: ep([[0x000e, 2]], null, { 3: { 0: ['IdentifyTime', 0, true] } }),
        2: ep(
          [
            [0x0302, 2],
            [0x0307, 2],
            [0x0013, 3],
            [0x0011, 1],
          ],
          'Hall climate',
          {
            0x402: { 0: ['MeasuredValue', 2150], 1: ['MinMeasuredValue', -4000], 2: ['MaxMeasuredValue', 8500] },
            0x405: { 0: ['MeasuredValue', 4630] },
            0x2f: { 0: ['Status', 1], 0x0b: ['BatVoltage', 2950], 0x0c: ['BatPercentRemaining', 172], 0x0e: ['BatChargeLevel', 0] },
          },
        ),
        3: ep(
          [
            [0x0015, 2],
            [0x0013, 3],
          ],
          'Front door',
          { 0x45: { 0: ['StateValue', true] }, 0x2f: { 0x0c: ['BatPercentRemaining', 26] } },
        ),
        4: ep(
          [
            [0x0202, 3],
            [0x0013, 3],
          ],
          'Bedroom blind',
          {
            0x102: {
              0: ['Type', 0],
              7: ['ConfigStatus', 3],
              0x0a: ['OperationalStatus', 0],
              0x0b: ['TargetPositionLiftPercent100ths', 4000],
              0x0e: ['CurrentPositionLiftPercent100ths', 4000],
              0x17: ['Mode', 0, true],
              0xfffc: ['FeatureMap', 5],
            },
          },
        ),
        5: ep(
          [
            [0x000a, 3],
            [0x0013, 3],
          ],
          'Back door',
          { 0x101: { 0: ['LockState', 1], 1: ['LockType', 0], 2: ['ActuatorEnabled', true], 0x21: ['Language', 'en', true], 0x23: ['AutoRelockTime', 60, true] } },
        ),
        6: ep(
          [
            [0x0301, 4],
            [0x0013, 3],
          ],
          'Living room heating',
          {
            0x201: {
              0: ['LocalTemperature', 2080],
              0x11: ['OccupiedCoolingSetpoint', 2400, true],
              0x12: ['OccupiedHeatingSetpoint', 2100, true],
              0x1b: ['ControlSequenceOfOperation', 4, true],
              0x1c: ['SystemMode', 4, true],
              0xfffc: ['FeatureMap', 0x23],
            },
          },
        ),
        7: ep(
          [
            [0x002b, 4],
            [0x0013, 3],
          ],
          'Ceiling fan',
          { 0x202: { 0: ['FanMode', 2, true], 1: ['FanModeSequence', 2, true], 2: ['PercentSetting', 50, true], 3: ['PercentCurrent', 50] } },
        ),
        8: ep(
          [
            [0x010a, 3],
            [0x0510, 1],
            [0x0013, 3],
          ],
          'Coffee machine',
          {
            6: { 0: ['OnOff', false] },
            0x90: { 0: ['PowerMode', 2], 4: ['Voltage', 230100], 5: ['ActiveCurrent', 0], 8: ['ActivePower', 1200] },
            0x91: { 1: ['CumulativeEnergyImported', { energy: 1234567000, startTimestamp: 760000000, endTimestamp: 790000000 }] },
          },
        ),
        9: ep(
          [
            [0x002c, 1],
            [0x0013, 3],
          ],
          'Office air',
          {
            0x5b: { 0: ['AirQuality', 2] },
            0x40d: { 0: ['MeasuredValue', 612.5], 8: ['MeasurementUnit', 0], 9: ['MeasurementMedium', 0] },
            0x42a: { 0: ['MeasuredValue', 8.2], 8: ['MeasurementUnit', 4] },
          },
        ),
        10: ep(
          [
            [0x0107, 4],
            [0x0106, 3],
            [0x0013, 3],
          ],
          'Hallway motion',
          { 0x406: { 0: ['Occupancy', 1], 1: ['OccupancySensorType', 0] }, 0x400: { 0: ['MeasuredValue', 25000] } },
        ),
      },
    },
  ];
}

/** Commands of the clusters the mock knows (GET /model/clusters/{id}). */
const f = (tag, name, type, o = {}) => ({ tag, name, type, list: false, nullable: false, optional: false, ...o });
export const MODEL = {
  3: {
    features: [],
    commands: [
      { id: 0, name: 'Identify', timed: false, fields: [f(0, 'identifyTime', 'uint16')], response: null },
      { id: 64, name: 'TriggerEffect', timed: false, fields: [f(0, 'effectIdentifier', 'EffectIdentifierEnum'), f(1, 'effectVariant', 'EffectVariantEnum')], response: null },
    ],
  },
  6: {
    features: [
      { bit: 0, code: 'LT', name: 'Lighting' },
      { bit: 1, code: 'DF', name: 'DeadFrontBehavior' },
      { bit: 2, code: 'OFFONLY', name: 'OffOnly' },
    ],
    commands: [
      { id: 0, name: 'Off', timed: false, fields: [], response: null },
      { id: 1, name: 'On', timed: false, fields: [], response: null },
      { id: 2, name: 'Toggle', timed: false, fields: [], response: null },
      { id: 64, name: 'OffWithEffect', timed: false, fields: [f(0, 'effectIdentifier', 'EffectIdentifierEnum'), f(1, 'effectVariant', 'uint8')], response: null },
      { id: 65, name: 'OnWithRecallGlobalScene', timed: false, fields: [], response: null },
      {
        id: 66,
        name: 'OnWithTimedOff',
        timed: false,
        fields: [f(0, 'onOffControl', 'OnOffControlBitmap'), f(1, 'onTime', 'uint16'), f(2, 'offWaitTime', 'uint16')],
        response: null,
      },
    ],
  },
  8: {
    features: [
      { bit: 0, code: 'OO', name: 'OnOff' },
      { bit: 1, code: 'LT', name: 'Lighting' },
      { bit: 2, code: 'FQ', name: 'Frequency' },
    ],
    commands: [
      {
        id: 0,
        name: 'MoveToLevel',
        timed: false,
        fields: [f(0, 'level', 'uint8'), f(1, 'transitionTime', 'uint16', { nullable: true }), f(2, 'optionsMask', 'OptionsBitmap'), f(3, 'optionsOverride', 'OptionsBitmap')],
        response: null,
      },
      { id: 1, name: 'Move', timed: false, fields: [f(0, 'moveMode', 'MoveModeEnum'), f(1, 'rate', 'uint8', { nullable: true }), f(2, 'optionsMask', 'OptionsBitmap'), f(3, 'optionsOverride', 'OptionsBitmap')], response: null },
      {
        id: 4,
        name: 'MoveToLevelWithOnOff',
        timed: false,
        fields: [f(0, 'level', 'uint8'), f(1, 'transitionTime', 'uint16', { nullable: true }), f(2, 'optionsMask', 'OptionsBitmap'), f(3, 'optionsOverride', 'OptionsBitmap')],
        response: null,
      },
      { id: 7, name: 'StopWithOnOff', timed: false, fields: [f(0, 'optionsMask', 'OptionsBitmap'), f(1, 'optionsOverride', 'OptionsBitmap')], response: null },
    ],
  },
  0x300: {
    features: [
      { bit: 0, code: 'HS', name: 'HueAndSaturation' },
      { bit: 1, code: 'EHUE', name: 'EnhancedHue' },
      { bit: 2, code: 'CL', name: 'ColorLoop' },
      { bit: 3, code: 'XY', name: 'XY' },
      { bit: 4, code: 'CT', name: 'ColorTemperature' },
    ],
    commands: [
      {
        id: 6,
        name: 'MoveToHueAndSaturation',
        timed: false,
        fields: [f(0, 'hue', 'uint8'), f(1, 'saturation', 'uint8'), f(2, 'transitionTime', 'uint16'), f(3, 'optionsMask', 'OptionsBitmap'), f(4, 'optionsOverride', 'OptionsBitmap')],
        response: null,
      },
      {
        id: 10,
        name: 'MoveToColorTemperature',
        timed: false,
        fields: [f(0, 'colorTemperatureMireds', 'uint16'), f(1, 'transitionTime', 'uint16'), f(2, 'optionsMask', 'OptionsBitmap'), f(3, 'optionsOverride', 'OptionsBitmap')],
        response: null,
      },
    ],
  },
  0x101: {
    features: [{ bit: 0, code: 'PIN', name: 'PINCredential' }],
    commands: [
      { id: 0, name: 'LockDoor', timed: true, fields: [f(0, 'PINCode', 'octets', { optional: true })], response: null },
      { id: 1, name: 'UnlockDoor', timed: true, fields: [f(0, 'PINCode', 'octets', { optional: true })], response: null },
      { id: 0x24, name: 'GetUser', timed: false, fields: [f(0, 'userIndex', 'uint16')], response: 'GetUserResponse' },
    ],
  },
  0x102: {
    features: [
      { bit: 0, code: 'LF', name: 'Lift' },
      { bit: 2, code: 'PA_LF', name: 'PositionAwareLift' },
    ],
    commands: [
      { id: 0, name: 'UpOrOpen', timed: false, fields: [], response: null },
      { id: 1, name: 'DownOrClose', timed: false, fields: [], response: null },
      { id: 2, name: 'StopMotion', timed: false, fields: [], response: null },
      { id: 5, name: 'GoToLiftPercentage', timed: false, fields: [f(0, 'liftPercent100thsValue', 'percent100ths')], response: null },
    ],
  },
  0x201: {
    features: [
      { bit: 0, code: 'HEAT', name: 'Heating' },
      { bit: 1, code: 'COOL', name: 'Cooling' },
      { bit: 5, code: 'AUTO', name: 'AutoMode' },
    ],
    commands: [
      { id: 0, name: 'SetpointRaiseLower', timed: false, fields: [f(0, 'mode', 'SetpointRaiseLowerModeEnum'), f(1, 'amount', 'int8')], response: null },
      {
        id: 1,
        name: 'SetWeeklySchedule',
        timed: false,
        fields: [f(0, 'numberOfTransitionsForSequence', 'uint8'), f(1, 'dayOfWeekForSequence', 'ScheduleDayOfWeekBitmap'), f(2, 'modeForSequence', 'ScheduleModeBitmap'), f(3, 'transitions', 'WeeklyScheduleTransitionStruct', { list: true })],
        response: null,
      },
    ],
  },
};
