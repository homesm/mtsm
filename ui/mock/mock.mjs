// A stand-in for mtsm's HTTP API and events WebSocket (docs/api.md), for `npm run dev:mock`:
// the UI can be tried without mtsm and without devices. State lives in memory; commands change
// the fixture's attributes and report them on the socket like a device would.
// MOCK_OPEN=1 starts with open access; MOCK_PASSWORD_SET=1 skips the setup step (password
// "password"). The setup code is printed when the server starts.
import { createHash, randomBytes } from 'node:crypto';
import { CLUSTERS, DEVICE_TYPES, MODEL, fixture } from './fixture.mjs';

const SETUP_CODE = 'ABCDEFGH';
const STEPS = ['connecting', 'reading_device', 'arming_fail_safe', 'regulatory', 'attestation', 'certificates', 'network', 'finding_on_network', 'operational', 'completing', 'done'];
const started = Date.now();
/** The open event sockets. */
const clients = new Set();

const state = {
  open: process.env.MOCK_OPEN === '1',
  password: process.env.MOCK_PASSWORD_SET === '1' ? 'password' : null,
  sessions: new Map(), // token -> csrf
  tokens: [{ name: 'backup script', created_ms: Date.now() - 86400_000 * 12 }],
  creds: { wifi_ssid: 'HomeNet', thread_dataset_set: false },
  down: false,
  networks: [
    { id: 'C3A71B2C4D5E6F70', fabric_id: '605A1B2C3D4E5F60', name: 'Home', label: 'mtsm', vendor_id: 0xfff1, controller_node_id: 112233, primary: true, created_at: '2026-10-01T08:00:00.000Z' },
    { id: '5A1B2C3D4E5F6071', fabric_id: '0000000000000002', name: 'Workshop', label: 'mtsm workshop', vendor_id: 0xfff1, controller_node_id: 112233, primary: false, created_at: '2026-10-20T18:30:00.000Z' },
  ],
  nodes: new Map(),
  logSeq: 0,
  logs: [],
  settings: {
    schema_version: 1,
    data_dir: '/var/lib/mtsm',
    api: { listen: '0.0.0.0:5580', ui: true, matter_server: true, open_access: false },
    matter: { udp_port: 5541, interfaces: [], fabric_label: 'mtsm', vendor_id: 0xfff1, attestation: 'warn', country: 'XX', max_report_interval_s: 60, bluetooth: true },
    mqtt: { enabled: false, broker: '127.0.0.1:1883', username: '', password: 'secret', client_id: 'mtsm', base_topic: 'mtsm', discovery: true, discovery_prefix: 'homeassistant', retain_state: true },
    thread: { border_router: '' },
    log: { level: 'info' },
  },
};

// ---------------------------------------------------------------------------------------------
// Nodes

function build(def) {
  const tree = {};
  for (const [e, ep] of Object.entries(def.endpoints)) {
    const clusters = {};
    for (const [c, attrs] of Object.entries(ep.clusters)) {
      const a = {};
      for (const [id, [name, value, writable]] of Object.entries(attrs)) a[id] = { id: Number(id), name, value, writable: !!writable };
      clusters[c] = { id: Number(c), name: CLUSTERS[c] ?? null, attributes: a };
    }
    if (ep.label) clusters[0x39] = { id: 0x39, name: CLUSTERS[0x39], attributes: { 5: { id: 5, name: 'NodeLabel', value: ep.label, writable: true }, 17: { id: 17, name: 'Reachable', value: true, writable: false } } };
    clusters[0x1d] ??= { id: 0x1d, name: 'Descriptor', attributes: {} };
    clusters[0x1d].attributes[0] = { id: 0, name: 'DeviceTypeList', value: ep.types.map(([deviceType, revision]) => ({ deviceType, revision })), writable: false };
    clusters[0x1d].attributes[1] = { id: 1, name: 'ServerList', value: Object.keys(clusters).map(Number), writable: false };
    tree[e] = clusters;
  }
  tree[0][0x1d].attributes[3] = { id: 3, name: 'PartsList', value: Object.keys(def.endpoints).map(Number).filter((x) => x), writable: false };
  return { def, tree, available: true, commissioned: Date.now() - 86400_000 * 30, interviewed: Date.now() - 3600_000, lastReport: Date.now() };
}

function summary(n) {
  const { def, tree } = n;
  const basic = (id) => tree[0]?.[0x28]?.attributes[id]?.value ?? null;
  const endpoints = Object.keys(tree)
    .map(Number)
    .sort((a, b) => a - b)
    .map((e) => ({
      id: e,
      device_types: (tree[e][0x1d]?.attributes[0]?.value ?? []).map((d) => ({ id: d.deviceType, revision: d.revision, name: DEVICE_TYPES[d.deviceType] ?? null })),
      clusters: Object.keys(tree[e])
        .map(Number)
        .sort((a, b) => a - b)
        .map((c) => ({ id: c, name: CLUSTERS[c] ?? null })),
    }));
  const label = basic(5) || null;
  const isBridge = endpoints.some((e) => e.device_types.some((d) => d.id === 0x000e));
  let count = 0;
  for (const e of Object.values(tree)) for (const c of Object.values(e)) count += Object.keys(c.attributes).length;
  return {
    node_id: def.node_id,
    network: def.network ?? state.networks[0].id,
    name: def.custom_name ?? label ?? basic(3),
    custom_name: def.custom_name,
    node_label: label,
    available: n.available,
    state: n.available ? 'online' : 'waiting',
    vendor_id: basic(2),
    vendor_name: basic(1),
    product_id: basic(4),
    product_name: basic(3),
    serial_number: basic(15),
    unique_id: basic(18),
    software_version: basic(10),
    hardware_version: basic(8),
    is_bridge: isBridge,
    parts: (tree[0][0x1d]?.attributes[3]?.value ?? []).length,
    endpoints,
    addresses: def.addresses,
    commissioned_at: new Date(n.commissioned).toISOString(),
    last_interview: new Date(n.interviewed).toISOString(),
    attestation_notes: def.attestation_notes,
    subscription_max_interval_s: n.available ? 60 : null,
    last_report_s: Math.round((Date.now() - n.lastReport) / 1000),
    failures: n.available ? 0 : 3,
    last_error: n.available ? null : 'the node is not reachable: no answer',
    attributes_cached: count,
  };
}

for (const d of fixture()) state.nodes.set(String(d.node_id), build(d));

function setAttr(n, e, c, a, value) {
  const cl = (n.tree[e][c] ??= { id: c, name: CLUSTERS[c] ?? null, attributes: {} });
  const old = cl.attributes[a];
  cl.attributes[a] = { id: a, name: old?.name ?? null, value, writable: old?.writable ?? false };
  n.lastReport = Date.now();
  broadcast({ type: 'attribute', node_id: n.def.node_id, path: `${e}/${c}/${a}`, endpoint: e, cluster: c, attribute: a, value });
}

const get = (n, e, c, a) => n.tree[e]?.[c]?.attributes[a]?.value;
let eventNo = 1000;
function nodeEvent(n, e, c, id, name, data, priority = 1) {
  broadcast({ type: 'event', node_id: n.def.node_id, endpoint_id: e, cluster_id: c, event_id: id, name, event_number: eventNo++, priority, timestamp: Date.now(), timestamp_type: 1, data });
}

const movers = new Map();
function moveCover(n, e, target) {
  clearInterval(movers.get(n.def.node_id + '/' + e));
  setAttr(n, e, 0x102, 0x0b, target);
  const timer = setInterval(() => {
    const cur = get(n, e, 0x102, 0x0e) ?? 0;
    const next = cur < target ? Math.min(target, cur + 1000) : Math.max(target, cur - 1000);
    setAttr(n, e, 0x102, 0x0e, next);
    if (next === target) clearInterval(timer);
  }, 400);
  movers.set(n.def.node_id + '/' + e, timer);
}

function command(n, e, c, name, p) {
  const model = MODEL[c];
  const def = model?.commands.find((x) => x.name === name || String(x.id) === String(name));
  if (!def) throw { http: 404, code: 9, error: `unknown command ${name}` };
  switch (`${c}/${def.name}`) {
    case '6/On':
      setAttr(n, e, 6, 0, true);
      break;
    case '6/Off':
      setAttr(n, e, 6, 0, false);
      break;
    case '6/Toggle':
      setAttr(n, e, 6, 0, !get(n, e, 6, 0));
      break;
    case '8/MoveToLevel':
    case '8/MoveToLevelWithOnOff':
      setAttr(n, e, 8, 0, p.level);
      if (def.name.endsWith('OnOff') && n.tree[e][6]) setAttr(n, e, 6, 0, p.level > 1);
      break;
    case '768/MoveToColorTemperature':
      setAttr(n, e, 0x300, 7, p.colorTemperatureMireds);
      setAttr(n, e, 0x300, 8, 2);
      break;
    case '768/MoveToHueAndSaturation':
      setAttr(n, e, 0x300, 0, p.hue);
      setAttr(n, e, 0x300, 1, p.saturation);
      setAttr(n, e, 0x300, 8, 0);
      break;
    case '258/UpOrOpen':
      moveCover(n, e, 0);
      break;
    case '258/DownOrClose':
      moveCover(n, e, 10000);
      break;
    case '258/StopMotion':
      clearInterval(movers.get(n.def.node_id + '/' + e));
      break;
    case '258/GoToLiftPercentage':
      moveCover(n, e, p.liftPercent100thsValue);
      break;
    case '257/LockDoor':
    case '257/UnlockDoor': {
      const lock = def.name === 'LockDoor';
      setTimeout(() => {
        setAttr(n, e, 0x101, 0, lock ? 1 : 2);
        nodeEvent(n, e, 0x101, 2, 'LockOperation', { lockOperationType: lock ? 0 : 1, operationSource: 7, userIndex: null, fabricIndex: 1, sourceNode: 112233, credentials: null });
      }, 600);
      break;
    }
    case '513/SetpointRaiseLower': {
      const attr = p.mode === 1 ? 0x11 : 0x12;
      setAttr(n, e, 0x201, attr, (get(n, e, 0x201, attr) ?? 2000) + p.amount * 10);
      break;
    }
    case '3/Identify':
      setAttr(n, e, 3, 0, p.identifyTime ?? 0);
      setTimeout(() => setAttr(n, e, 3, 0, 0), (p.identifyTime ?? 0) * 1000);
      break;
    case '257/GetUser':
      return { userIndex: p.userIndex, userName: null, userUniqueID: null, userStatus: null, userType: null, credentialRule: null, credentials: null, creatorFabricIndex: null, lastModifiedFabricIndex: null, nextUserIndex: null };
  }
  return null;
}

// ---------------------------------------------------------------------------------------------
// Logs

const TARGETS = ['mtsm::api', 'mtsm_stack::controller', 'mtsm_stack::session', 'mtsm_discovery::mdns', 'mtsm::mqtt'];
const MESSAGES = [
  ['info', 'subscription to node 1 established (max interval 60 s)'],
  ['debug', 'report from node 2: 3 attributes'],
  ['info', 'mDNS: node 1 at fd12:3456:789a:1::2a port 5540'],
  ['warn', 'node 2: attestation: the device attestation certificate is not signed by a known PAA'],
  ['debug', 'CASE session 0x1a2b resumed with node 1'],
  ['trace', 'MRP: retransmission 1 of message 0x00012345'],
  ['error', 'mqtt: cannot connect to 127.0.0.1:1883: connection refused'],
];
function log(level, message, target = TARGETS[Math.floor(Math.random() * TARGETS.length)]) {
  const line = { seq: ++state.logSeq, at_ms: Date.now(), level, target, message };
  state.logs.push(line);
  if (state.logs.length > 2000) state.logs.shift();
  for (const c of clients) if (c.logs) c.send({ type: 'log', line });
}
for (let i = 0; i < 60; i++) {
  const [l, m] = MESSAGES[i % MESSAGES.length];
  log(l, m);
}

// ---------------------------------------------------------------------------------------------
// WebSocket (RFC 6455, text frames only: all this socket needs)


function frame(text) {
  const payload = Buffer.from(text);
  const n = payload.length;
  let head;
  if (n < 126) head = Buffer.from([0x81, n]);
  else if (n < 65536) {
    head = Buffer.alloc(4);
    head[0] = 0x81;
    head[1] = 126;
    head.writeUInt16BE(n, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x81;
    head[1] = 127;
    head.writeBigUInt64BE(BigInt(n), 2);
  }
  return Buffer.concat([head, payload]);
}

function upgrade(req, socket) {
  if (!state.open && !sessionOf(req)) {
    socket.end('HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n');
    return;
  }
  const key = req.headers['sec-websocket-key'];
  const accept = createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  const client = {
    logs: false,
    send: (m) => socket.writable && socket.write(frame(raw(m))),
    close: () => socket.destroy(),
  };
  clients.add(client);
  let buf = Buffer.alloc(0);
  socket.on('data', (d) => {
    buf = Buffer.concat([buf, d]);
    while (buf.length >= 2) {
      const op = buf[0] & 0x0f;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        len = buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        len = Number(buf.readBigUInt64BE(2));
        off = 10;
      }
      const masked = buf[1] & 0x80;
      const mask = masked ? buf.subarray(off, off + 4) : null;
      if (masked) off += 4;
      if (buf.length < off + len) break;
      const data = Buffer.from(buf.subarray(off, off + len));
      if (mask) for (let i = 0; i < data.length; i++) data[i] ^= mask[i % 4];
      buf = buf.subarray(off + len);
      if (op === 8) {
        socket.end(Buffer.from([0x88, 0]));
        return;
      }
      if (op === 9) socket.write(Buffer.concat([Buffer.from([0x8a, data.length]), data]));
      if (op === 1) {
        try {
          const m = JSON.parse(data.toString());
          if (typeof m.follow_logs === 'boolean') client.logs = m.follow_logs;
        } catch {
          // ignored, as mtsm does
        }
      }
    }
  });
  const drop = () => clients.delete(client);
  socket.on('close', drop);
  socket.on('error', drop);
  client.send({ type: 'hello', networks: networksJson(), version: '0.1.0-mock' });
}

function broadcast(m) {
  for (const c of clients) c.send(m);
}

// Live changes, as devices would report them.
setInterval(() => {
  const n = state.nodes.get('2');
  if (!n) return;
  setAttr(n, 2, 0x402, 0, (get(n, 2, 0x402, 0) ?? 2150) + Math.round((Math.random() - 0.5) * 30));
}, 4000);
setInterval(() => {
  const n = state.nodes.get('2');
  if (!n) return;
  const on = get(n, 8, 6, 0);
  setAttr(n, 8, 0x90, 8, on ? 1_150_000 + Math.round(Math.random() * 80_000) : 1200 + Math.round(Math.random() * 200));
  if (on) setAttr(n, 8, 0x91, 1, { ...get(n, 8, 0x91, 1), energy: get(n, 8, 0x91, 1).energy + 1000 });
}, 3000);
setInterval(() => {
  const n = state.nodes.get('2');
  if (!n) return;
  const v = get(n, 10, 0x406, 0) ? 0 : 1;
  setAttr(n, 10, 0x406, 0, v);
  nodeEvent(n, 3, 0x45, 0, 'StateChange', { stateValue: Math.random() > 0.5 });
}, 12000);
setInterval(() => {
  const [l, m] = MESSAGES[Math.floor(Math.random() * MESSAGES.length)];
  log(l, m);
}, 1500);

// ---------------------------------------------------------------------------------------------
// HTTP

function networksJson() {
  return state.networks.map((n) => {
    const mine = [...state.nodes.values()].filter((x) => (x.def.network ?? state.networks[0].id) === n.id);
    return { ...n, nodes: mine.length, online: mine.filter((x) => x.available).length };
  });
}

function networksChanged() {
  broadcast({ type: 'networks', networks: networksJson() });
}

function info() {
  return {
    // Larger than a JavaScript number: written into the JSON text as a bare number below.
    fabric_id: '__FABRIC_ID__',
    compressed_fabric_id: '__COMPRESSED__',
    schema_version: 11,
    min_supported_schema_version: 9,
    sdk_version: 'mtsm/0.1.0-mock',
    wifi_credentials_set: !!state.creds.wifi_ssid,
    thread_credentials_set: state.creds.thread_dataset_set,
    bluetooth_enabled: false,
    controller_node_id: 112233,
    fabric_label: state.networks[0].label,
  };
}

/** JSON text as mtsm writes it, 64-bit numbers included. */
function raw(v) {
  return JSON.stringify(v).replace('"__FABRIC_ID__"', '6942617835012345678').replace('"__COMPRESSED__"', '14098914178357530480').replace('"__BIG__"', '12345678901234567890');
}

function sessionOf(req) {
  const m = /(?:^|;\s*)mtsm_session=([^;]+)/.exec(req.headers.cookie ?? '');
  return m && state.sessions.has(m[1]) ? { token: m[1], csrf: state.sessions.get(m[1]) } : null;
}

function signIn(res) {
  const token = randomBytes(16).toString('hex');
  const csrf = randomBytes(16).toString('hex');
  state.sessions.set(token, csrf);
  res.setHeader('Set-Cookie', `mtsm_session=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800`);
  return { signed_in: true, csrf };
}

class Fail {
  constructor(http, error, code = 0, extra = {}) {
    Object.assign(this, { http, error, code, extra });
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function node(id) {
  const n = state.nodes.get(String(id));
  if (!n) throw new Fail(404, `node ${id} does not exist`, 5);
  return n;
}

async function restartSoon() {
  await sleep(200);
  state.down = true;
  state.sessions.clear();
  for (const c of clients) c.close();
  clients.clear();
  log('info', 'restarting');
  await sleep(3000);
  state.down = false;
}

async function route(method, path, query, body, req, res) {
  // Public
  if (path === '/health') return { state: 'ok', nodes: state.nodes.size, online: [...state.nodes.values()].filter((n) => n.available).length, uptime_s: Math.round((Date.now() - started) / 1000), memory: { rss_bytes: 7_340_032, virtual_bytes: 41_943_040 } };
  if (path === '/session') {
    if (method === 'GET') {
      const s = sessionOf(req);
      return { signed_in: state.open || !!s, csrf: s?.csrf ?? null, open_access: state.open, password_set: !!state.password };
    }
    if (method === 'POST') {
      if (!state.password) throw new Fail(401, 'no password is set');
      if (body.password !== state.password) throw new Fail(401, 'wrong password');
      return signIn(res);
    }
    if (method === 'DELETE') {
      const s = sessionOf(req);
      if (s) state.sessions.delete(s.token);
      res.setHeader('Set-Cookie', 'mtsm_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0');
      return { signed_in: false };
    }
  }
  if (path === '/session/setup') {
    if (state.password) throw new Fail(400, 'the password is set already');
    if ((body.code ?? '').trim() !== SETUP_CODE) throw new Fail(400, 'the setup code is wrong');
    if ([...(body.password ?? '')].length < 8) throw new Fail(400, 'the password needs at least 8 characters');
    state.password = body.password;
    return signIn(res);
  }
  if (path === '/info' && method === 'GET') return { ...info(), networks: networksJson(), version: '0.1.0-mock', uptime_s: Math.round((Date.now() - started) / 1000), udp_port: 5541, nodes: state.nodes.size, open_access: state.open, password_set: !!state.password, matter_server_ws: state.settings.api.matter_server };

  // Signed in from here on
  const s = sessionOf(req);
  if (!state.open && !s) throw new Fail(401, 'sign in first');
  if (!state.open && method !== 'GET' && req.headers['x-csrf-token'] !== s.csrf) throw new Fail(403, 'missing or wrong X-CSRF-Token');

  let m;
  if (path === '/nodes' && method === 'GET') return [...state.nodes.values()].map(summary);
  if ((m = /^\/nodes\/([^/]+)$/.exec(path))) {
    const n = node(m[1]);
    if (method === 'GET') return summary(n);
    if (method === 'PATCH') {
      n.def.custom_name = body.name?.trim().slice(0, 60) || null;
      return summary(n);
    }
    if (method === 'DELETE') {
      state.nodes.delete(m[1]);
      broadcast({ type: 'node_removed', node_id: n.def.node_id });
      networksChanged();
      return { removed: true };
    }
  }
  if ((m = /^\/nodes\/([^/]+)\/(\w+)(?:\/(\d+))?$/.exec(path))) {
    const n = node(m[1]);
    switch (`${method} ${m[2]}`) {
      case 'GET attributes':
        await sleep(150);
        return n.tree;
      case 'POST command': {
        if (!n.available) throw new Fail(503, 'the node is not reachable: no answer', 3);
        await sleep(120);
        return { response: command(n, body.endpoint, body.cluster, body.command, body.payload ?? {}) };
      }
      case 'POST write': {
        const [e, c, a] = body.path.split('/').map(Number);
        await sleep(120);
        const cur = n.tree[e]?.[c]?.attributes[a];
        if (!cur?.writable) return [{ Path: { EndpointId: e, ClusterId: c, AttributeId: a }, Status: 0x88 }];
        setAttr(n, e, c, a, body.value);
        return [{ Path: { EndpointId: e, ClusterId: c, AttributeId: a }, Status: 0 }];
      }
      case 'POST interview':
        await sleep(1500);
        n.interviewed = Date.now();
        broadcast({ type: 'node_updated', node: summary(n) });
        return summary(n);
      case 'POST ping':
        await sleep(40);
        return { answered: n.available, ms: n.available ? 23 : 5000 };
      case 'POST share':
        await sleep(700);
        return { manual_code: '34970112332', qr_code: 'MT:Y.K9042C00KA0648G00', passcode: 20202021, discriminator: 3840, timeout_s: body.timeout_s ?? 300 };
      case 'GET fabrics':
        await sleep(300);
        return (get(n, 0, 0x3e, 1) ?? []).map((f, i) => ({ fabric_index: f.fabricIndex, vendor_id: f.vendorID, vendor_name: f.vendorID === 0xfff1 ? 'Test vendor' : null, fabric_id: i ? '__BIG__' : f.fabricID, node_id: f.nodeID, label: f.label, ours: f.fabricIndex === 1 }));
      case 'DELETE fabrics': {
        const index = Number(m[3]);
        if (index === 1) throw new Fail(400, 'this is mtsm’s own fabric', 8);
        setAttr(n, 0, 0x3e, 1, (get(n, 0, 0x3e, 1) ?? []).filter((f) => f.fabricIndex !== index));
        return { response: { statusCode: 0, fabricIndex: index, debugText: null } };
      }
    }
  }
  if (path === '/networks') {
    if (method === 'GET') return networksJson();
    if (method === 'POST') {
      if (!body.name?.trim()) throw new Fail(400, 'a network needs a name', 8);
      const id = randomBytes(8).toString('hex').toUpperCase();
      state.networks.push({ id, fabric_id: randomBytes(8).toString('hex').toUpperCase(), name: body.name.trim(), label: (body.label ?? '').trim() || 'mtsm', vendor_id: 0xfff1, controller_node_id: 112233, primary: false, created_at: new Date().toISOString() });
      networksChanged();
      return networksJson().find((n) => n.id === id);
    }
  }
  if ((m = /^\/networks\/([0-9A-Fa-f]{16})$/.exec(path))) {
    const net = state.networks.find((n) => n.id === m[1].toUpperCase());
    if (!net) throw new Fail(404, 'no such network', 5);
    if (method === 'PATCH') {
      if (body.name?.trim()) net.name = body.name.trim();
      if (typeof body.label === 'string') net.label = body.label.trim();
      networksChanged();
      return networksJson().find((n) => n.id === net.id);
    }
    if (method === 'DELETE') {
      if (state.networks.length <= 1) throw new Fail(400, 'the last network cannot be removed', 8);
      if ([...state.nodes.values()].some((x) => x.def.network === net.id)) throw new Fail(400, 'the network still has devices', 8);
      state.networks = state.networks.filter((n) => n !== net);
      if (!state.networks.some((n) => n.primary)) state.networks[0].primary = true;
      networksChanged();
      return { removed: true };
    }
  }
  if (path === '/commission' && method === 'POST') {
    for (const step of STEPS) {
      await sleep(step === 'network' || step === 'finding_on_network' ? 1500 : 600);
      if (body.name === 'fail' && step === 'attestation') throw new Fail(502, 'commissioning failed at attestation: the device answered with an error', 1);
      broadcast({ type: 'commissioning', op: 1, step });
    }
    const id = Math.max(...[...state.nodes.keys()].map(Number), 0) + 1;
    const n = build({
      node_id: id,
      network: body.network ?? state.networks.find((n) => n.primary).id,
      custom_name: body.name?.trim() || null,
      vendor_name: 'Example Plugs',
      product_name: 'Smart Plug Mini',
      addresses: ['192.168.1.77'],
      attestation_notes: [],
      endpoints: {
        0: fixture()[0].endpoints[0],
        1: { types: [[0x010a, 3]], label: null, clusters: { 6: { 0: ['OnOff', false] }, 3: { 0: ['IdentifyTime', 0, true] } } },
      },
    });
    n.tree[0][0x28].attributes[3].value = 'Smart Plug Mini';
    n.tree[0][0x28].attributes[1].value = 'Example Plugs';
    state.nodes.set(String(id), n);
    broadcast({ type: 'node_added', node: summary(n) });
    networksChanged();
    return summary(n);
  }
  if (path === '/discover') {
    await sleep(1500);
    return [
      { instance_name: 'A1B2C3D4E5F60708', host_name: 'esp-3c71bf.local', port: 5540, long_discriminator: 3840, vendor_id: 0xfff1, product_id: 0x8000, commissioning_mode: 1, device_type: 0x010a, device_name: 'Smart Plug', pairing_instruction: null, pairing_hint: 33, addresses: ['192.168.1.88'] },
      { instance_name: '0F0E0D0C0B0A0908', host_name: null, port: 5540, long_discriminator: 1234, vendor_id: 0x1234, product_id: 0x0002, commissioning_mode: 2, device_type: null, device_name: null, pairing_instruction: null, pairing_hint: null, addresses: ['fd00::12'] },
    ];
  }
  if (path === '/credentials') {
    if (method === 'PUT') {
      if (body.wifi_ssid !== undefined) state.creds.wifi_ssid = body.wifi_ssid;
      if (body.thread_dataset !== undefined) state.creds.thread_dataset_set = true;
      broadcast({ type: 'credentials' });
    }
    if (method === 'DELETE') {
      if (query.get('wifi') === 'true') state.creds.wifi_ssid = null;
      if (query.get('thread') === 'true') state.creds.thread_dataset_set = false;
      broadcast({ type: 'credentials' });
    }
    return { ...state.creds, thread_border_router: state.settings.thread.border_router };
  }
  if (path === '/thread/fetch') {
    await sleep(500);
    if (!state.settings.thread.border_router) throw new Fail(502, 'the Thread border router gave no active dataset');
    state.creds.thread_dataset_set = true;
    return { ...state.creds, thread_border_router: state.settings.thread.border_router };
  }
  if ((m = /^\/model\/clusters\/(\w+)$/.exec(path))) {
    const id = Number(m[1]);
    const c = MODEL[id] ?? { features: [], commands: [] };
    return { id, name: CLUSTERS[id] ?? `Cluster ${id}`, revision: 1, attributes: [], events: [], ...c };
  }
  if (path === '/logs') {
    const after = Number(query.get('after') ?? 0);
    const limit = Number(query.get('limit') ?? 500);
    return state.logs.filter((l) => l.seq > after).slice(-limit);
  }
  if (path === '/settings') {
    if (method === 'GET') return { ...state.settings, mqtt: { ...state.settings.mqtt, password: state.settings.mqtt.password ? '********' : '' } };
    if (method === 'PUT') {
      const before = JSON.stringify([state.settings.api, state.settings.matter, state.settings.mqtt]);
      for (const [k, v] of Object.entries(body)) {
        if (k === 'mqtt' && v.password === '********') delete v.password;
        state.settings[k] = { ...state.settings[k], ...v };
      }
      return { saved: true, restart_required: before !== JSON.stringify([state.settings.api, state.settings.matter, state.settings.mqtt]) };
    }
  }
  if (path === '/restart' && method === 'POST') {
    void restartSoon();
    return { restarting: true };
  }
  if (path === '/backup') {
    if (method === 'GET') {
      res.setHeader('Content-Type', 'application/vnd.sqlite3');
      res.setHeader('Content-Disposition', 'attachment; filename="mtsm-backup-mock.sqlite"');
      const b = Buffer.alloc(4096);
      b.write('SQLite format 3\0');
      return b;
    }
    if (method === 'POST') {
      if (!(body instanceof Buffer) || body.subarray(0, 16).toString() !== 'SQLite format 3\0') throw new Fail(400, 'this is not an mtsm backup (not a database)', 8);
      void restartSoon();
      return { restored: true, restarting: true };
    }
  }
  if (path === '/qr' && method === 'POST') {
    // Not a real QR code: a pattern that looks like one, from the text.
    const h = createHash('sha256').update(body.text ?? '').digest();
    const size = 25;
    let rects = '';
    for (let y = 0; y < size; y++)
      for (let x = 0; x < size; x++) {
        const finder = (x < 7 && y < 7) || (x >= size - 7 && y < 7) || (x < 7 && y >= size - 7);
        const on = finder ? (x % 6 === 0 || y % 6 === 0 || (x % 6 >= 2 && x % 6 <= 4 && y % 6 >= 2 && y % 6 <= 4) || x === size - 1 || y === size - 1) && !(x === 7 || y === 7) : (h[(x * 7 + y * 13) % 32] >> ((x + y) % 8)) & 1;
        if (on) rects += `<rect x="${x + 2}" y="${y + 2}" width="1" height="1"/>`;
      }
    res.setHeader('Content-Type', 'image/svg+xml');
    return Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size + 4} ${size + 4}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><g fill="#000">${rects}</g></svg>`);
  }
  if (path === '/tokens') {
    if (method === 'GET') return state.tokens;
    if (method === 'POST') {
      if (!body.name?.trim()) throw new Fail(400, 'a token needs a name', 8);
      state.tokens.push({ name: body.name.trim(), created_ms: Date.now() });
      return { name: body.name.trim(), token: randomBytes(32).toString('hex') };
    }
  }
  if ((m = /^\/tokens\/(.+)$/.exec(path)) && method === 'DELETE') {
    state.tokens = state.tokens.filter((t) => t.name !== decodeURIComponent(m[1]));
    return { deleted: true };
  }
  if (path === '/password' && method === 'POST') {
    if ([...(body.password ?? '')].length < 8) throw new Fail(400, 'the password needs at least 8 characters', 8);
    state.password = body.password;
    state.sessions.clear();
    return { changed: true };
  }
  throw new Fail(404, `no such path: ${method} ${path}`);
}

export function mtsmMock() {
  return {
    name: 'mtsm-mock',
    configureServer(server) {
      console.log(`\n  mtsm mock: setup code ${SETUP_CODE}${state.password ? ', password "password"' : ''}${state.open ? ', open access' : ''}\n`);
      server.middlewares.use(async (req, res, next) => {
        const url = new URL(req.url ?? '/', 'http://mock');
        if (!url.pathname.startsWith('/api/v1/')) return next();
        const path = url.pathname.slice('/api/v1'.length);
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const bytes = Buffer.concat(chunks);
        let body = {};
        if ((req.headers['content-type'] ?? '').includes('json') && bytes.length) {
          try {
            body = JSON.parse(bytes.toString());
          } catch {
            body = {};
          }
        } else if (bytes.length) body = bytes;
        try {
          if (state.down) throw new Fail(503, 'restarting');
          const out = await route(req.method ?? 'GET', path, url.searchParams, body, req, res);
          res.statusCode = 200;
          if (out instanceof Buffer) res.end(out);
          else {
            res.setHeader('Content-Type', 'application/json');
            res.end(raw(out));
          }
        } catch (e) {
          if (state.down && !(e instanceof Fail)) {
            res.statusCode = 503;
            return res.end();
          }
          const f = e instanceof Fail ? e : new Fail(e.http ?? 500, e.error ?? String(e), e.code ?? 0);
          res.statusCode = f.http;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ error: f.error, code: f.code, ...f.extra }));
        }
      });
      server.httpServer?.on('upgrade', (req, socket) => {
        if (req.url !== '/api/v1/ws') return;
        if (state.down) return socket.destroy();
        upgrade(req, socket);
      });
    },
  };
}
