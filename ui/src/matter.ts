// What a node's endpoints are and offer, from its summary and its cached attributes: the kind
// of device (for the icon), the quick controls and the sensor readings the device list and the
// device page show. Attribute values are as GET /nodes/{id}/attributes decodes them.
import type { AttributeTree, Endpoint, NodeSummary } from './api';
import type { IconName } from './components/icons';
import { num, t } from './i18n';

export const CL = {
  identify: 0x0003,
  onOff: 0x0006,
  level: 0x0008,
  descriptor: 0x001d,
  basic: 0x0028,
  powerSource: 0x002f,
  bridgedBasic: 0x0039,
  booleanState: 0x0045,
  airQuality: 0x005b,
  smokeCo: 0x005c,
  power: 0x0090,
  energy: 0x0091,
  doorLock: 0x0101,
  cover: 0x0102,
  thermostat: 0x0201,
  fan: 0x0202,
  color: 0x0300,
  illuminance: 0x0400,
  temperature: 0x0402,
  pressure: 0x0403,
  flow: 0x0404,
  humidity: 0x0405,
  occupancy: 0x0406,
} as const;

/** Concentration measurement clusters: attribute 0 MeasuredValue (float), 8 MeasurementUnit. */
const CONCENTRATIONS: Record<number, string> = {
  0x040c: 'CO',
  0x040d: 'CO₂',
  0x0413: 'NO₂',
  0x0415: 'O₃',
  0x042a: 'PM2.5',
  0x042b: 'HCHO',
  0x042c: 'PM1',
  0x042d: 'PM10',
  0x042e: 'TVOC',
  0x042f: 'Rn',
};
const UNITS = ['ppm', 'ppb', 'ppt', 'mg/m³', 'µg/m³', 'ng/m³', '/m³', 'Bq/m³'];

export type Kind = 'light' | 'plug' | 'switch' | 'sensor' | 'cover' | 'lock' | 'thermostat' | 'fan' | 'bridge' | 'device';

const TYPE_KIND: Record<number, Kind> = {
  0x0100: 'light',
  0x0101: 'light',
  0x010c: 'light',
  0x010d: 'light',
  0x010a: 'plug',
  0x010b: 'plug',
  0x010f: 'plug',
  0x0110: 'plug',
  0x0103: 'switch',
  0x0104: 'switch',
  0x0105: 'switch',
  0x0840: 'switch',
  0x000f: 'switch',
  0x0106: 'sensor',
  0x0107: 'sensor',
  0x0302: 'sensor',
  0x0305: 'sensor',
  0x0306: 'sensor',
  0x0307: 'sensor',
  0x0015: 'sensor',
  0x0076: 'sensor',
  0x002c: 'sensor',
  0x0041: 'sensor',
  0x0043: 'sensor',
  0x0044: 'sensor',
  0x0045: 'sensor',
  0x0510: 'sensor',
  0x0202: 'cover',
  0x000a: 'lock',
  0x0301: 'thermostat',
  0x0072: 'thermostat',
  0x0309: 'thermostat',
  0x002b: 'fan',
  0x002d: 'fan',
  0x000e: 'bridge',
};
/** Device types that say how a node is built rather than what it does. */
const UTILITY = new Set([0x0011, 0x0012, 0x0013, 0x0014, 0x0016, 0x0019, 0x0130, 0x050d]);
const CONTACT_SENSOR = 0x0015;
const FREEZE = 0x0041;
const LEAK = 0x0043;
const RAIN = 0x0044;

export const kindIcon: Record<Kind, IconName> = {
  light: 'bulb',
  plug: 'plug',
  switch: 'switch',
  sensor: 'sensor',
  cover: 'blinds',
  lock: 'lock',
  thermostat: 'thermostat',
  fan: 'fan',
  bridge: 'bridge',
  device: 'chip',
};

/** The cached value of an attribute, or undefined when the device did not report it. */
export function attr(tree: AttributeTree | null | undefined, ep: number, cluster: number, id: number): unknown {
  return tree?.[ep]?.[cluster]?.attributes[id]?.value;
}

const numOr = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);

function hasCluster(ep: Endpoint, id: number): boolean {
  return ep.clusters.some((c) => c.id === id);
}

function endpointKind(ep: Endpoint): Kind | null {
  for (const d of ep.device_types) {
    if (UTILITY.has(d.id)) continue;
    const k = TYPE_KIND[d.id];
    if (k && k !== 'bridge') return k;
  }
  // Without a known device type, what it offers says what it is.
  if (hasCluster(ep, CL.color) || hasCluster(ep, CL.level)) return 'light';
  if (hasCluster(ep, CL.cover)) return 'cover';
  if (hasCluster(ep, CL.doorLock)) return 'lock';
  if (hasCluster(ep, CL.thermostat)) return 'thermostat';
  if (hasCluster(ep, CL.fan)) return 'fan';
  if (hasCluster(ep, CL.onOff)) return 'plug';
  return null;
}

export function nodeKind(n: NodeSummary): Kind {
  if (n.is_bridge) return 'bridge';
  for (const ep of n.endpoints) {
    if (ep.id === 0) continue;
    const k = endpointKind(ep);
    if (k) return k;
  }
  return 'device';
}

export interface Reading {
  key: string;
  icon: IconName;
  label: string;
  text: string;
  /** Something a person should look at: a leak, smoke, a low battery. */
  alert?: boolean;
  /** The label is shown with the value (the value alone does not say what it is). */
  labelled?: boolean;
}

export interface EndpointView {
  ep: number;
  label: string | null;
  kind: Kind;
  onOff?: { on: boolean | null };
  level?: { value: number | null; min: number; max: number };
  colorTemp?: { mireds: number | null; min: number; max: number };
  hueSat?: { hue: number | null; sat: number | null };
  /** Lift position closed in 1/100 %; positionAware: the device reports it. */
  cover?: { closed: number | null; positionAware: boolean };
  lock?: { state: number | null };
  thermostat?: {
    local: number | null;
    heat: number | null;
    cool: number | null;
    mode: number | null;
    canHeat: boolean;
    canCool: boolean;
    canAuto: boolean;
  };
  fan?: { mode: number | null; sequence: number | null; percent: number | null; current: number | null };
  readings: Reading[];
}

function bridgedLabel(tree: AttributeTree | null, ep: number): string | null {
  const label = attr(tree, ep, CL.bridgedBasic, 5);
  if (typeof label === 'string' && label.trim()) return label.trim();
  const product = attr(tree, ep, CL.bridgedBasic, 3);
  return typeof product === 'string' && product.trim() ? product.trim() : null;
}

function typeName(ep: Endpoint): string | null {
  const d = ep.device_types.find((x) => !UTILITY.has(x.id) && x.name) ?? ep.device_types.find((x) => x.name);
  return d?.name ?? null;
}

const temp = (centi: number) => `${num(centi / 100, 1)} °C`;

export function battery(tree: AttributeTree | null, ep: number): Reading | null {
  const pct = numOr(attr(tree, ep, CL.powerSource, 0x000c));
  if (pct !== null) {
    const p = Math.round(pct / 2);
    return { key: 'battery', icon: 'battery', label: t('reading.battery'), text: `${num(p)} %`, alert: p <= 15 };
  }
  const level = numOr(attr(tree, ep, CL.powerSource, 0x000e));
  if (level !== null) {
    return {
      key: 'battery',
      icon: 'battery',
      label: t('reading.battery'),
      text: level === 0 ? t('battery.ok') : level === 1 ? t('battery.warning') : t('battery.critical'),
      alert: level > 0,
    };
  }
  return null;
}

function readings(tree: AttributeTree | null, ep: Endpoint, withBattery: boolean): Reading[] {
  const out: Reading[] = [];
  const e = ep.id;
  const a = (c: number, id: number) => attr(tree, e, c, id);
  const types = new Set(ep.device_types.map((d) => d.id));
  const put = (key: string, icon: IconName, label: string, text: string | null, alert = false, labelled = false) => {
    if (text !== null) out.push({ key, icon, label, text, alert, labelled });
  };
  const measured = (c: number, f: (v: number) => string) => {
    if (!hasCluster(ep, c)) return null;
    const v = numOr(a(c, 0));
    return v === null ? (a(c, 0) === null ? '—' : null) : f(v);
  };

  put('temperature', 'thermometer', t('reading.temperature'), measured(CL.temperature, temp));
  put('humidity', 'droplet', t('reading.humidity'), measured(CL.humidity, (v) => `${num(v / 100, 0)} %`));
  put(
    'illuminance',
    'sun',
    t('reading.illuminance'),
    measured(CL.illuminance, (v) => {
      const lx = v === 0 ? 0 : Math.pow(10, (v - 1) / 10000);
      return `${num(lx, lx < 10 ? 1 : 0)} lx`;
    }),
  );
  put('pressure', 'gauge', t('reading.pressure'), measured(CL.pressure, (v) => `${num(v)} hPa`));
  put('flow', 'gauge', t('reading.flow'), measured(CL.flow, (v) => `${num(v / 10, 1)} m³/h`));
  if (hasCluster(ep, CL.occupancy)) {
    const v = numOr(a(CL.occupancy, 0));
    if (v !== null) put('occupancy', 'person', t('reading.occupancy'), v & 1 ? t('occupancy.occupied') : t('occupancy.clear'));
  }
  if (hasCluster(ep, CL.booleanState)) {
    const v = a(CL.booleanState, 0);
    if (typeof v === 'boolean') {
      if (types.has(CONTACT_SENSOR)) put('contact', 'door', t('reading.contact'), v ? t('contact.closed') : t('contact.open'));
      else if (types.has(LEAK)) put('leak', 'droplet', t('reading.leak'), v ? t('leak.yes') : t('leak.no'), v);
      else if (types.has(FREEZE)) put('freeze', 'thermometer', t('reading.freeze'), v ? t('freeze.yes') : t('freeze.no'), v);
      else if (types.has(RAIN)) put('rain', 'droplet', t('reading.rain'), v ? t('rain.yes') : t('rain.no'));
      else put('state', 'dot', t('reading.state'), v ? t('state.active') : t('state.inactive'));
    }
  }
  if (hasCluster(ep, CL.smokeCo)) {
    const levels = [t('alarm.normal'), t('alarm.warning'), t('alarm.critical')];
    const smoke = numOr(a(CL.smokeCo, 1));
    const co = numOr(a(CL.smokeCo, 2));
    if (smoke !== null) put('smoke', 'smoke', t('reading.smoke'), levels[smoke] ?? String(smoke), smoke > 0, true);
    if (co !== null) put('co', 'smoke', 'CO', levels[co] ?? String(co), co > 0, true);
  }
  if (hasCluster(ep, CL.airQuality)) {
    const v = numOr(a(CL.airQuality, 0));
    const names = [t('air.unknown'), t('air.good'), t('air.fair'), t('air.moderate'), t('air.poor'), t('air.very_poor'), t('air.extremely_poor')];
    if (v !== null) put('air', 'leaf', t('reading.air'), names[v] ?? String(v), v >= 4, true);
  }
  for (const [id, name] of Object.entries(CONCENTRATIONS)) {
    const c = Number(id);
    if (!hasCluster(ep, c)) continue;
    const v = numOr(a(c, 0));
    if (v === null) continue;
    const unit = UNITS[numOr(a(c, 8)) ?? -1] ?? '';
    put(`conc-${c}`, 'leaf', name, `${num(v, v < 10 ? 1 : 0)} ${unit}`.trim(), false, true);
  }
  if (hasCluster(ep, CL.power)) {
    const mw = numOr(a(CL.power, 8));
    if (mw !== null) put('power', 'bolt', t('reading.power'), `${num(mw / 1000, Math.abs(mw) < 100_000 ? 1 : 0)} W`);
  }
  if (hasCluster(ep, CL.energy)) {
    const v = a(CL.energy, 1);
    const mwh = v && typeof v === 'object' ? Number((v as Record<string, unknown>).energy) : NaN;
    if (Number.isFinite(mwh)) put('energy', 'bolt', t('reading.energy'), `${num(mwh / 1e6, mwh < 1e8 ? 2 : 1)} kWh`);
  }
  if (withBattery && hasCluster(ep, CL.powerSource)) {
    const b = battery(tree, e);
    if (b) out.push(b);
  }
  return out;
}

export function describeEndpoint(n: NodeSummary, ep: Endpoint, tree: AttributeTree | null): EndpointView {
  const e = ep.id;
  const a = (c: number, id: number) => attr(tree, e, c, id);
  const feature = (c: number) => numOr(a(c, 0xfffc)) ?? 0;
  const v: EndpointView = {
    ep: e,
    label: (n.is_bridge ? bridgedLabel(tree, e) : null) ?? typeName(ep),
    kind: endpointKind(ep) ?? 'device',
    readings: readings(tree, ep, n.is_bridge),
  };
  if (hasCluster(ep, CL.onOff)) {
    const on = a(CL.onOff, 0);
    v.onOff = { on: typeof on === 'boolean' ? on : null };
  }
  if (hasCluster(ep, CL.level) && v.onOff && v.kind !== 'cover') {
    v.level = { value: numOr(a(CL.level, 0)), min: Math.max(1, numOr(a(CL.level, 2)) ?? 1), max: numOr(a(CL.level, 3)) ?? 254 };
  }
  if (hasCluster(ep, CL.color)) {
    const f = feature(CL.color);
    const mireds = a(CL.color, 7);
    if (f & 0x10 || mireds !== undefined) {
      v.colorTemp = { mireds: numOr(mireds), min: numOr(a(CL.color, 0x400b)) ?? 153, max: numOr(a(CL.color, 0x400c)) ?? 500 };
      if (v.colorTemp.max <= v.colorTemp.min) v.colorTemp.max = v.colorTemp.min + 1;
    }
    if (f & 0x01) v.hueSat = { hue: numOr(a(CL.color, 0)), sat: numOr(a(CL.color, 1)) };
  }
  if (hasCluster(ep, CL.cover)) {
    const pos = a(CL.cover, 0x000e);
    v.cover = { closed: numOr(pos), positionAware: pos !== undefined };
    v.kind = 'cover';
  }
  if (hasCluster(ep, CL.doorLock)) v.lock = { state: numOr(a(CL.doorLock, 0)) };
  if (hasCluster(ep, CL.thermostat)) {
    const f = feature(CL.thermostat);
    const heat = numOr(a(CL.thermostat, 0x0012));
    const cool = numOr(a(CL.thermostat, 0x0011));
    v.thermostat = {
      local: numOr(a(CL.thermostat, 0)),
      heat,
      cool,
      mode: numOr(a(CL.thermostat, 0x001c)),
      canHeat: f ? !!(f & 1) : heat !== null,
      canCool: f ? !!(f & 2) : cool !== null,
      canAuto: !!(f & 0x20),
    };
  }
  if (hasCluster(ep, CL.fan)) {
    v.fan = {
      mode: numOr(a(CL.fan, 0)),
      sequence: numOr(a(CL.fan, 1)),
      percent: numOr(a(CL.fan, 2)),
      current: numOr(a(CL.fan, 3)),
    };
  }
  return v;
}

export function hasContent(v: EndpointView): boolean {
  return !!(v.onOff || v.cover || v.lock || v.thermostat || v.fan || v.readings.length);
}

/** The endpoints a person uses (not the root, not the bridge's aggregator), described. */
export function endpointViews(n: NodeSummary, tree: AttributeTree | null): EndpointView[] {
  return n.endpoints
    .filter((ep) => ep.id !== 0)
    .map((ep) => describeEndpoint(n, ep, tree))
    .filter(hasContent);
}

/** The battery of a node that is one device (a bridge's batteries are its devices'). */
export function nodeBattery(n: NodeSummary, tree: AttributeTree | null): Reading | null {
  if (n.is_bridge) return null;
  for (const ep of n.endpoints) {
    if (!hasCluster(ep, CL.powerSource)) continue;
    const b = battery(tree, ep.id);
    if (b) return b;
  }
  return null;
}

/** The first endpoint with the Identify cluster. */
export function identifyEndpoint(n: NodeSummary): number | null {
  return n.endpoints.find((ep) => hasCluster(ep, CL.identify))?.id ?? null;
}

// Colour: Matter hue and saturation are 0–254.
export function hsToHex(hue: number, sat: number): string {
  const h = (hue / 254) * 360;
  const s = sat / 254;
  const f = (k: number) => {
    const x = (k + h / 60) % 6;
    return Math.round(255 * (1 - s * Math.max(0, Math.min(x, 4 - x, 1))));
  };
  return `#${[f(5), f(3), f(1)].map((c) => c.toString(16).padStart(2, '0')).join('')}`;
}

export function hexToHs(hex: string): { hue: number; sat: number } {
  const m = /^#?([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex);
  if (!m) return { hue: 0, sat: 0 };
  const [r, g, b] = [m[1], m[2], m[3]].map((x) => parseInt(x ?? '0', 16) / 255) as [number, number, number];
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const d = max - min;
  let h = 0;
  if (d) {
    if (max === r) h = ((g - b) / d) % 6;
    else if (max === g) h = (b - r) / d + 2;
    else h = (r - g) / d + 4;
  }
  h = (h * 60 + 360) % 360;
  const s = max ? d / max : 0;
  return { hue: Math.round((h / 360) * 254), sat: Math.round(s * 254) };
}

/** The attestation notes that say a check failed: not the neutral note that a device is a
 * development device with the CSA's test certificates. */
export function attestationProblems(notes: string[]): string[] {
  return notes.filter((n) => !n.trim().toLowerCase().startsWith('a development device'));
}
