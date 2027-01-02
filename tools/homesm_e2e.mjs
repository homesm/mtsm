// HomeSM with mtsm as its Matter module, end to end, through HomeSM's own API.
//
// Needs a running HomeSM core whose host finds mtsm (HOMESM_MTSM, or mtsm beside HomeSM) on a
// fresh data folder, and a matter.js test device (tools/testdevice) in commissioning mode on the
// same network. Node 22 or newer.
//
//   node tools/homesm_e2e.mjs --core http://127.0.0.1:18090 --code MT:… [--device-log <container>]
//
// It sets the home up, turns the Matter module on, checks its network in "Networks", adds the
// device with its setup code through the module's set-up conversation, checks the device and its
// parts, sends a command and waits for the reading that confirms it, then stops the network (the
// device offline, a command refused), starts it (the device online) and restarts it (a command
// confirmed).

import { execFileSync } from 'node:child_process';

const args = Object.fromEntries(
  process.argv.slice(2).reduce((acc, a, i, all) => (a.startsWith('--') ? [...acc, [a.slice(2), all[i + 1]]] : acc), []),
);
const base = args.core ?? 'http://127.0.0.1:18090';
const api = `${base}/api/v1`;
const code = args.code;
if (!code) {
  console.error('give --code <the test device\'s setup code>');
  process.exit(2);
}

let cookie = '';
async function call(method, path, body) {
  const headers = { 'X-Requested-With': 'homesm' };
  if (cookie) headers.Cookie = cookie;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(`${api}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const set = r.headers.get('set-cookie');
  if (set) cookie = set.split(';')[0];
  const text = await r.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }
  return { status: r.status, json };
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function check(what, ok, detail) {
  if (!ok) {
    console.error(`FAIL: ${what}${detail ? `: ${detail}` : ''}`);
    process.exit(1);
  }
  console.log(`ok: ${what}`);
}
async function until(what, fn, seconds) {
  const end = Date.now() + seconds * 1000;
  let last;
  while (Date.now() < end) {
    last = await fn();
    if (last) return last;
    await sleep(500);
  }
  check(what, false, `not within ${seconds} s`);
}

// The first run.
let r = await until('the core answers', async () => (await call('GET', '/health').catch(() => ({ status: 0 }))).status === 200, 60);
r = await call('POST', '/system/setup', {
  home_name: 'Matter test home',
  person: { name: 'Olivia', user: 'owner', password: 'a long enough password' },
  time_zone: 'Europe/London',
});
check('the home is set up', r.status === 200, JSON.stringify(r.json));

// The Matter module.
r = await call('GET', '/modules');
const listed = r.json.find((m) => m.id === 'matter');
check('HomeSM lists the Matter module', !!listed, JSON.stringify(r.json.map((m) => m.id)));
check('it connects Matter devices', JSON.stringify(listed.connects) === '["matter"]', JSON.stringify(listed.connects));
if (!listed.enabled) {
  r = await call('PATCH', '/modules/matter', { enabled: true });
  check('the Matter module is turned on', r.status === 200, JSON.stringify(r.json));
}
const mod = await until(
  'the Matter module runs and reports its network',
  async () => {
    const m = (await call('GET', '/modules/matter')).json;
    return m.state === 'running' && (m.networks ?? []).some((n) => n.type === 'matter') ? m : null;
  },
  60,
);
const net = mod.networks.find((n) => n.type === 'matter');
console.log(`   network ${net.id} "${net.title}" ${net.state}, ${net.devices ?? 0} devices; flows: ${mod.setup_flows.map((f) => f.id).join(', ')}`);
check('the network runs', net.state === 'running', JSON.stringify(net));
check('the module offers adding a device', mod.setup_flows.some((f) => f.id === 'add'), JSON.stringify(mod.setup_flows));

// Adding the device with its code.
r = await call('POST', '/modules/matter/setup', { flow: 'add', network: net.id });
check('the add conversation starts', r.status === 200 && r.json.flow_id, JSON.stringify(r.json));
const flow = r.json.flow_id;
let step = r.json.step;
console.log(`   step: ${step.kind} "${step.title}"`);
check('it asks for the code in a form', step.kind === 'form', JSON.stringify(step));
const field = Object.keys(step.form?.properties ?? {}).find((k) => /code/i.test(k)) ?? 'code';
r = await call('POST', `/setup/${flow}/step`, { input: { [field]: code } });
check('the code is accepted', r.status === 200, JSON.stringify(r.json));
step = r.json.step ?? r.json;
console.log(`   step: ${step.kind} "${step.title}"`);
check('the conversation goes on (progress or done)', ['progress', 'done'].includes(step.kind), JSON.stringify(step));

const device = await until(
  'the device appears in HomeSM',
  async () => (await call('GET', '/devices')).json.find((d) => d.module === 'matter'),
  180,
);
console.log(`   device ${device.id}: ${device.name} (${device.maker ?? '?'} ${device.model ?? ''}), kind ${device.kind ?? '-'}, network ${device.network}`);
console.log(`   parts: ${device.parts.map((p) => `${p.id}[${p.capabilities.map((c) => c.capability).join(',')}]`).join(' ')}`);
check('the device is on the Matter network', device.network === net.id, device.network);
const light = device.parts.find((p) => p.capabilities.some((c) => c.capability === 'onoff') && p.capabilities.some((c) => c.capability === 'level'));
check('the light part has onoff and level', !!light);
check('the temperature sensor part is there', device.parts.some((p) => p.capabilities.some((c) => c.capability === 'temperature_measurement')));

// Commands, confirmed by the device's reports: on, then off (a light that starts off logs
// nothing for an off), then a level.
r = await call('POST', `/devices/${device.id}/command`, { part: light.id, capability: 'onoff', command: 'turn_on' });
check('turn_on is accepted', r.status === 202 || r.status === 200, JSON.stringify(r.json));
await until(
  'the light reads on',
  async () => {
    const vals = (await call('GET', `/devices/${device.id}/values`)).json;
    return vals.some((v) => v.part === light.id && v.capability === 'onoff' && v.data === true);
  },
  30,
);
r = await call('POST', `/devices/${device.id}/command`, { part: light.id, capability: 'onoff', command: 'turn_off' });
check('turn_off is accepted', r.status === 202 || r.status === 200, JSON.stringify(r.json));
await until(
  'the light reads off',
  async () => {
    const vals = (await call('GET', `/devices/${device.id}/values`)).json;
    return vals.some((v) => v.part === light.id && v.capability === 'onoff' && v.data === false);
  },
  30,
);
r = await call('POST', `/devices/${device.id}/command`, { part: light.id, capability: 'level', command: 'set_level', args: { level: 40 } });
check('set_level is accepted', r.status === 202 || r.status === 200, JSON.stringify(r.json));
await until(
  'the light reads about 40 %',
  async () => {
    const vals = (await call('GET', `/devices/${device.id}/values`)).json;
    return vals.some((v) => v.part === light.id && v.capability === 'level' && Math.abs(Number(v.data) - 40) <= 1);
  },
  30,
);
if (args['device-log']) {
  const log = execFileSync('docker', ['logs', '--tail', '2000', args['device-log']], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  check('the device saw the commands', log.includes('LIGHT onOff=false') && log.includes('LIGHT level='));
}
r = await call('GET', '/modules/matter');
const after = r.json.networks.find((n) => n.id === net.id);
check('the network counts the device', (after.devices ?? 0) >= 1, JSON.stringify(after));

// Stopping, starting and restarting the network, as its page's buttons do.
check('the network can be stopped and started', after.control === true, JSON.stringify(after));
async function control(verb, state) {
  const r = await call('POST', `/modules/matter/networks/${net.id}/${verb}`);
  check(`${verb} is accepted`, r.status === 202, JSON.stringify(r.json));
  const op = await until(
    `the ${verb} ends`,
    async () => {
      const o = (await call('GET', `/operations/${r.json.id}`)).json;
      return o && ['done', 'failed'].includes(o.state) ? o : null;
    },
    20,
  );
  check(`the ${verb} is done`, op.state === 'done', JSON.stringify(op));
  console.log(`   ${verb}: ${op.evidence ?? ''}`);
  await until(
    `the network is ${state}`,
    async () => (await call('GET', '/modules/matter')).json.networks.find((n) => n.id === net.id)?.state === state,
    10,
  );
}
const availability = async () => (await call('GET', `/devices/${device.id}`)).json.availability;
await control('stop', 'stopped');
await until('the device is offline', async () => (await availability()) === 'offline', 10);
r = await call('POST', `/devices/${device.id}/command`, { part: light.id, capability: 'onoff', command: 'turn_on' });
check('a command waits for the network', r.status >= 400, `${r.status} ${JSON.stringify(r.json)}`);
await control('start', 'running');
await until('the device is online again', async () => (await availability()) === 'online', 30);
await control('restart', 'running');
await sleep(3000);
r = await call('POST', `/devices/${device.id}/command`, { part: light.id, capability: 'onoff', command: 'turn_on' });
check('turn_on after the restart is accepted', r.status === 202 || r.status === 200, JSON.stringify(r.json));
await until(
  'the light reads on after the restart',
  async () => {
    const vals = (await call('GET', `/devices/${device.id}/values`)).json;
    return vals.some((v) => v.part === light.id && v.capability === 'onoff' && v.data === true);
  },
  30,
);
console.log('PASS');
