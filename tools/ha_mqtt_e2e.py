"""Home Assistant's MQTT integration against mtsm's MQTT discovery.

Starts a real Home Assistant (HA_IMAGE) on the Docker network mtsm-net, onboards it with a
throwaway owner, adds the MQTT integration pointed at the broker mtsm publishes to, then checks
through Home Assistant's REST API that:

- discovery: the entities of mtsm's test device appear (a JSON light with brightness, a
  temperature sensor, a cover with its position, a plug switch, an identify button) on one
  Home Assistant device with the maker and model mtsm reads from the device, and the
  network's bridge device shows its connection state and device count;
- commands: Home Assistant's light, cover and switch services reach the device (its log
  prints `LIGHT onOff=…` and `LIGHT level=…`) and the confirmed state comes back;
- reporting: a temperature the device reports reaches Home Assistant;
- birth: Home Assistant's `homeassistant/status` = `online` makes mtsm publish again;
- logs: Home Assistant logged no MQTT or template error about mtsm's records.

Usage: python tools/ha_mqtt_e2e.py [--broker mtsm-mqtt-broker] [--device mtsm-dev-mqtt]
       [--mtsm mtsm-mqtt] [--keep]
mtsm must already run on mtsm-net with [mqtt] enabled and the matter.js test device (endpoints:
1 dimmable light, 2 temperature sensor, 3 window covering, 4 on/off plug) commissioned.
"""

import argparse
import json
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HA_IMAGE = 'ghcr.io/home-assistant/home-assistant:2026.10.2'
HA_NAME = 'mtsm-ha-mqtt'
HA_PORT = 18124
BASE = f'http://127.0.0.1:{HA_PORT}'
CLIENT = BASE + '/'
began = time.monotonic()


def say(text):
    print(f'{time.monotonic() - began:6.1f}s {text}', flush=True)


def docker(*args, check=True):
    r = subprocess.run(['docker', *args], capture_output=True, text=True, encoding='utf-8', errors='replace')
    if check and r.returncode != 0:
        raise RuntimeError(f'docker {" ".join(args[:3])}: {r.stderr.strip()}')
    return r.stdout.strip() + r.stderr.strip()


class Http:
    def __init__(self, token=None):
        self.token = token

    def call(self, method, path, body=None, form=None, expect=(200, 201, 202)):
        headers = {}
        data = None
        if self.token:
            headers['Authorization'] = f'Bearer {self.token}'
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
        elif body is not None:
            data = json.dumps(body).encode()
            headers['Content-Type'] = 'application/json'
        req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                status, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        if status not in expect:
            raise RuntimeError(f'{method} {path}: HTTP {status} {raw[:300]!r}')
        text = raw.decode()
        try:
            return json.loads(text) if text else None
        except json.JSONDecodeError:
            return text


def until(what, check, seconds, every=1.0):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            last = check()
        except (urllib.error.URLError, ConnectionError, RuntimeError, OSError, KeyError, TypeError, ValueError) as e:
            last = e
        else:
            if last:
                return last
        time.sleep(every)
    raise AssertionError(f'{what} within {seconds} s; last: {str(last)[:400]}')


def onboard(http):
    until('Home Assistant to answer', lambda: http.call('GET', '/api/onboarding', expect=(200,)), 300, 2)
    password = secrets.token_urlsafe(24)
    code = http.call('POST', '/api/onboarding/users', {
        'client_id': CLIENT, 'name': 'mtsm test', 'username': 'mtsm-test', 'password': password,
        'language': 'en'})['auth_code']
    tokens = http.call('POST', '/auth/token', form={'grant_type': 'authorization_code', 'code': code,
                                                    'client_id': CLIENT})
    http.token = tokens['access_token']
    http.call('POST', '/api/onboarding/core_config', {})
    http.call('POST', '/api/onboarding/analytics', {})
    http.call('POST', '/api/onboarding/integration', {'client_id': CLIENT, 'redirect_uri': CLIENT + '?auth_callback=1'})


def fill(schema, given):
    """A config-flow form's answer: the given values, each section filled the same way, and the
    form's own defaults for the rest."""
    answer = {}
    for field in schema:
        name = field['name']
        if field.get('type') == 'expandable':
            answer[name] = fill(field['schema'], given.get(name, {}))
        elif name in given:
            answer[name] = given[name]
        elif 'default' in field:
            answer[name] = field['default']
        elif field.get('type') == 'boolean' or 'boolean' in (field.get('selector') or {}):
            answer[name] = False
        elif field.get('required') and 'select' in (field.get('selector') or {}):
            options = [o['value'] if isinstance(o, dict) else o for o in field['selector']['select']['options']]
            answer[name] = 'off' if 'off' in options else options[0]
    return answer


def add_mqtt(http, broker):
    flow = http.call('POST', '/api/config/config_entries/flow', {'handler': 'mqtt', 'show_advanced_options': False})
    for _ in range(5):
        if flow.get('type') == 'create_entry':
            return flow
        if flow.get('type') == 'menu':
            option = next(o for o in flow['menu_options'] if 'broker' in o or o == 'user')
            flow = http.call('POST', f'/api/config/config_entries/flow/{flow["flow_id"]}', {'next_step_id': option})
            continue
        if flow.get('type') != 'form':
            raise AssertionError(f'unexpected MQTT flow step: {json.dumps(flow)[:400]}')
        if flow.get('errors'):
            raise AssertionError(f'the MQTT flow refused the broker: {flow["errors"]}')
        answer = fill(flow['data_schema'], {'broker': broker, 'port': 1883})
        flow = http.call('POST', f'/api/config/config_entries/flow/{flow["flow_id"]}', answer)
    raise AssertionError(f'the MQTT flow did not finish: {json.dumps(flow)[:400]}')


def states(http):
    return {s['entity_id']: s for s in http.call('GET', '/api/states')}


def mqtt_entity(http, domain, device_class=None):
    """An MQTT entity of mtsm's test device (not of the bridge device)."""
    ids = http.call('POST', '/api/template', {'template': (
        "{{ integration_entities('mqtt') | select('match', '" + domain + "\\.') | list | tojson }}")})
    if isinstance(ids, str):
        ids = json.loads(ids)
    all_states = states(http)
    for entity_id in ids:
        s = all_states.get(entity_id)
        if not s or 'mtsm_matter' in entity_id:
            continue
        if device_class and s['attributes'].get('device_class') != device_class:
            continue
        return s
    return None


def state_of(http, entity_id):
    return http.call('GET', f'/api/states/{entity_id}')


def template(http, text):
    return http.call('POST', '/api/template', {'template': text})


def light_lines(device):
    """The device's `LIGHT …` log lines: what reached its light (its other lines are many)."""
    return [line.strip() for line in docker('logs', device, check=False).splitlines() if line.startswith('LIGHT ')]


def log_problems():
    log = docker('logs', HA_NAME, check=False)
    return [line for line in log.splitlines()
            if ('ERROR' in line or 'WARNING' in line)
            and ('mqtt' in line.lower() or 'template' in line.lower() or 'mtsm' in line.lower())]


def retained(broker):
    """The retained messages on the broker: {topic: payload}."""
    out = subprocess.run(['docker', 'exec', broker, 'mosquitto_sub', '-t', '#', '-v', '--retained-only', '-W', '2'],
                         capture_output=True, text=True, encoding='utf-8', errors='replace').stdout
    return dict(line.split(' ', 1) for line in out.splitlines() if ' ' in line)


def records(http, a):
    """Publishes the records and states of a device with every function mtsm describes (thermostat,
    lock, fan, buttons, binary sensors, air quality, energy…) and checks Home Assistant takes them:
    each record becomes an entity with a state, and its log has no MQTT or template problem."""
    lines = [line.split('\t', 2)[1:] for line in open(a.records, encoding='utf-8') if line.startswith('RECORD\t')]
    say(f'publishing {len(lines)} records and states of a device with every function')
    for topic, payload in lines:
        docker('exec', a.broker, 'mosquitto_pub', '-r', '-t', topic, '-m', payload.rstrip('\n'))
    configs = [json.loads(p) for t, p in lines if t.endswith('/config') and '_bridge_' not in t]
    wanted = {c['unique_id'] for c in configs}

    def present():
        found = {e: s for e, s in states(http).items() if 'every_function' in e}
        return found if len(found) >= len(wanted) else None

    found = until(f'{len(wanted)} entities of the every-function device', present, 60, 2)
    shown = {e: s['state'] for e, s in found.items()}
    for entity_id, state in sorted(shown.items()):
        say(f'  {entity_id} = {state}')
    unknown = [e for e, st in shown.items() if st in ('unknown', 'unavailable') and not e.startswith(('event.', 'button.'))]
    if unknown:
        raise AssertionError(f'entities without a state: {unknown}')
    climate = next(s for e, s in found.items() if e.startswith('climate.'))
    c = climate['attributes']
    say(f'  climate: modes {c.get("hvac_modes")}, action {c.get("hvac_action")}, current {c.get("current_temperature")}, '
        f'target {c.get("temperature")}, range {c.get("target_temp_low")}-{c.get("target_temp_high")}, '
        f'fan {c.get("fan_mode")} of {c.get("fan_modes")}')
    fan = next(s for e, s in found.items() if e.startswith('fan.'))['attributes']
    say(f'  fan: {fan.get("percentage")} %, preset {fan.get("preset_mode")} of {fan.get("preset_modes")}')
    problems = log_problems()
    if problems:
        raise AssertionError('Home Assistant logged problems with the records:\n' + '\n'.join(problems[:20]))
    say('  Home Assistant took every record without a warning; removing them')
    for topic, _ in lines:
        docker('exec', a.broker, 'mosquitto_pub', '-r', '-t', topic, '-n')


def remove(http, a, light_id):
    """Removes the device with `bridge/request/device/remove`; its entities and retained topics go."""
    topics = retained(a.broker)
    base = next(t[:-len('/bridge/state')] for t in topics if t.startswith('mtsm/') and t.endswith('/bridge/state'))
    device = json.loads(topics[base + '/bridge/devices'])[0]
    name, node = device['friendly_name'], device['node_id']
    say(f'removing {name} (node {node}) with {base}/bridge/request/device/remove')
    docker('exec', a.broker, 'mosquitto_pub', '-t', f'{base}/bridge/request/device/remove',
           '-m', json.dumps({'id': name, 'transaction': 'remove-1'}))
    until('the light to leave Home Assistant',
          lambda: 'entity_id' not in (http.call('GET', f'/api/states/{light_id}', expect=(200, 404)) or {}), 30)
    left = [t for t in retained(a.broker) if f'/{name}' in t or f'_{node}_' in t]
    if left:
        raise AssertionError(f'retained topics of the removed device remain: {left}')
    devices = json.loads(retained(a.broker)[base + '/bridge/devices'])
    if devices:
        raise AssertionError(f'bridge/devices still lists {devices}')
    say('  its entities left Home Assistant; no retained topic of the device remains; bridge/devices is empty')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--broker', default='mtsm-mqtt-broker')
    ap.add_argument('--device', default='mtsm-dev-mqtt')
    ap.add_argument('--mtsm', default='mtsm-mqtt', help='the mtsm container (for its log)')
    ap.add_argument('--keep', action='store_true')
    ap.add_argument('--records', help='a file of `RECORD<TAB>topic<TAB>payload` lines (the output of '
                                      '`cargo test --bin mtsm records_for_home_assistant -- --ignored --nocapture`) '
                                      'to publish and check Home Assistant accepts')
    ap.add_argument('--remove', action='store_true',
                    help='at the end, remove the device over MQTT (it must be commissioned again afterwards)')
    a = ap.parse_args()
    docker('rm', '-f', HA_NAME, check=False)
    docker('run', '-d', '--name', HA_NAME, '--label', 'mtsm.ephemeral=1', '--network', 'mtsm-net',
           '-p', f'127.0.0.1:{HA_PORT}:8123', '-e', 'TZ=UTC', HA_IMAGE)
    ok = False
    try:
        http = Http()
        say('onboarding Home Assistant')
        onboard(http)
        say(f'adding the MQTT integration with the broker {a.broker}:1883')
        entry = add_mqtt(http, a.broker)
        say(f'  entry: {entry.get("title")!r}')

        light = until('a light entity', lambda: mqtt_entity(http, 'light'), 120)
        say(f'  light: {light["entity_id"]} = {light["state"]} brightness {light["attributes"].get("brightness")}'
            f' modes {light["attributes"].get("supported_color_modes")}')
        temp = until('a temperature sensor', lambda: mqtt_entity(http, 'sensor', 'temperature'), 60)
        say(f'  temperature: {temp["entity_id"]} = {temp["state"]} {temp["attributes"].get("unit_of_measurement")}')
        cover = until('a cover entity', lambda: mqtt_entity(http, 'cover'), 60)
        say(f'  cover: {cover["entity_id"]} = {cover["state"]} position {cover["attributes"].get("current_position")}')
        switch = until('a switch entity (the plug)', lambda: mqtt_entity(http, 'switch'), 60)
        say(f'  switch: {switch["entity_id"]} = {switch["state"]} class {switch["attributes"].get("device_class")}')
        identify = until('an identify button', lambda: mqtt_entity(http, 'button', 'identify'), 60)
        say(f'  button: {identify["entity_id"]}')
        device = template(http, "{% set d = device_id('" + light['entity_id'] + "') %}"
                                "{{ [device_attr(d, 'name'), device_attr(d, 'manufacturer'), device_attr(d, 'model'),"
                                " device_attr(d, 'serial_number'), device_attr(device_attr(d, 'via_device_id'), 'name')]"
                                " | tojson }}")
        if isinstance(device, str):
            device = json.loads(device)
        say(f'  device: {device}')
        if device[1] != 'matter.js test' or device[2] != 'mtsm test device':
            raise AssertionError(f'the device block is wrong: {device}')
        if not device[4] or not device[4].startswith('mtsm'):
            raise AssertionError(f'the device is not via the bridge device: {device}')
        bridge = until('the bridge connection state on', lambda: next(
            (s for i, s in states(http).items() if i.startswith('binary_sensor.') and 'connection_state' in i
             and s['state'] == 'on'), None), 60)
        say(f'  bridge: {bridge["entity_id"]} = {bridge["state"]}')
        count = until('the bridge device count', lambda: next(
            (s for i, s in states(http).items() if i.startswith('sensor.') and i.endswith('_devices')
             and s['state'] not in ('unknown', 'unavailable')), None), 60)
        say(f'  devices: {count["entity_id"]} = {count["state"]}')

        # A level the light is not at now, so the device reports a change.
        level = 40 + int(time.time()) % 150
        say(f'turning the light on, off, then on at brightness {level} from Home Assistant')
        http.call('POST', '/api/services/light/turn_on', {'entity_id': light['entity_id']})
        until('the light to be on in HA', lambda: state_of(http, light['entity_id'])['state'] == 'on', 30)
        before = len(light_lines(a.device))
        http.call('POST', '/api/services/light/turn_off', {'entity_id': light['entity_id']})
        until('the light to be off in HA', lambda: state_of(http, light['entity_id'])['state'] == 'off', 30)
        http.call('POST', '/api/services/light/turn_on', {'entity_id': light['entity_id'], 'brightness': level})
        until(f'the light to be on at brightness {level} in HA',
              lambda: (lambda s: s['state'] == 'on' and abs((s['attributes'].get('brightness') or 0) - level) <= 2)(
                  state_of(http, light['entity_id'])), 30)
        # The device's own log: what reached it (its debug lines are many, so only `LIGHT` ones).
        lines = light_lines(a.device)[before:]
        # Home Assistant scales its 0-255 brightness to the record's brightness_scale (254).
        matter_level = round(level * 254 / 255)
        if not {'LIGHT onOff=false', 'LIGHT onOff=true', f'LIGHT level={matter_level}'} <= set(lines):
            raise AssertionError(f'the device did not log the light changes: {lines}')
        say(f'  the device logged {", ".join(lines)}')

        say('moving the cover to 70 % open and switching the plug off and on')
        http.call('POST', '/api/services/cover/set_cover_position', {'entity_id': cover['entity_id'], 'position': 70})
        until('the cover at 70 %', lambda: state_of(http, cover['entity_id'])['attributes'].get('current_position') == 70, 60)
        say(f'  cover: {state_of(http, cover["entity_id"])["state"]} at 70 %')
        http.call('POST', '/api/services/switch/turn_off', {'entity_id': switch['entity_id']})
        until('the plug off in HA', lambda: state_of(http, switch['entity_id'])['state'] == 'off', 30)
        http.call('POST', '/api/services/switch/turn_on', {'entity_id': switch['entity_id']})
        until('the plug on in HA', lambda: state_of(http, switch['entity_id'])['state'] == 'on', 30)
        say('  plug off, then on')
        http.call('POST', '/api/services/button/press', {'entity_id': identify['entity_id']})

        first = float(state_of(http, temp['entity_id'])['state'])
        say(f'waiting for a new temperature report (now {first} °C; the device changes it every 10 s)')
        changed = until('a changed temperature in HA', lambda: (lambda v: v if v != first else None)(
            float(state_of(http, temp['entity_id'])['state'])), 60)
        say(f'  temperature now {changed} °C')

        say('announcing Home Assistant (homeassistant/status online) as it does when it starts')
        docker('exec', a.broker, 'mosquitto_pub', '-t', 'homeassistant/status', '-m', 'online')
        until('mtsm to publish again', lambda: 'Home Assistant started' in docker('logs', '--tail', '30', a.mtsm,
                                                                                  check=False), 20)
        say('  mtsm published discovery and state again')
        time.sleep(3)
        until('the light still there and on', lambda: state_of(http, light['entity_id'])['state'] == 'on', 20)

        listing = template(http, "{% for e in integration_entities('mqtt') | sort %}{{ e }}={{ states(e) }}"
                                 "{% if not loop.last %}, {% endif %}{% endfor %}")
        say(f'  Home Assistant\'s MQTT entities: {listing}')
        problems = log_problems()
        if problems:
            raise AssertionError('Home Assistant logged problems:\n' + '\n'.join(problems[:20]))
        say('  no MQTT or template warnings in Home Assistant\'s log')
        if a.records:
            records(http, a)
        if a.remove:
            remove(http, a, light['entity_id'])
        ok = True
        say('PASS')
    finally:
        if not ok:
            say(docker('logs', '--tail', '60', HA_NAME, check=False))
        if not a.keep:
            docker('rm', '-f', HA_NAME, check=False)
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
