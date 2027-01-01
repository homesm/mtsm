"""Home Assistant's own Matter integration against mtsm's Matter server WebSocket.

Starts a real Home Assistant (HA_IMAGE) on the Docker network mtsm-net, onboards it with a
throwaway owner, adds the Matter integration pointed at mtsm (`ws://<MTSM_HOST>:5580/ws`), then
checks through Home Assistant's REST API that the entities of mtsm's test device appear and that
Home Assistant's services reach the device.

Usage: python tools/ha_matter_e2e.py [--mtsm-host mtsm-run1] [--device mtsm-testdev] [--keep]
mtsm must already run on mtsm-net with the matter.js test device (tools/testdev) commissioned.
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
HA_NAME = 'mtsm-ha-matter'
HA_PORT = 18123
BASE = f'http://127.0.0.1:{HA_PORT}'
CLIENT = BASE + '/'


def say(text):
    print(text, flush=True)


def docker(*args, check=True):
    r = subprocess.run(['docker', *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f'docker {" ".join(args)}: {r.stderr.strip()}')
    return r.stdout.strip()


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
        except (urllib.error.URLError, ConnectionError, RuntimeError, OSError) as e:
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


def add_matter(http, url):
    flow = http.call('POST', '/api/config/config_entries/flow', {'handler': 'matter', 'show_advanced_options': False})
    for _ in range(4):
        if flow.get('type') == 'create_entry':
            return flow
        if flow.get('type') != 'form':
            raise AssertionError(f'unexpected Matter flow step: {json.dumps(flow)[:500]}')
        if flow.get('errors'):
            raise AssertionError(f'the Matter flow refused the server: {flow["errors"]}')
        flow = http.call('POST', f'/api/config/config_entries/flow/{flow["flow_id"]}', {'url': url})
    raise AssertionError(f'the Matter flow did not finish: {json.dumps(flow)[:500]}')


def states(http):
    return http.call('GET', '/api/states')


def entity(http, domain, contains=''):
    for s in states(http):
        if s['entity_id'].startswith(domain + '.') and contains in s['entity_id']:
            return s
    return None


def device_log(device):
    return docker('logs', '--tail', '200', device, check=False) + docker('logs', '--tail', '200', device, check=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--mtsm-host', default='mtsm-run1')
    ap.add_argument('--device', default='mtsm-testdev')
    ap.add_argument('--keep', action='store_true')
    a = ap.parse_args()
    docker('rm', '-f', HA_NAME, check=False)
    docker('run', '-d', '--name', HA_NAME, '--label', 'mtsm.ephemeral=1', '--network', 'mtsm-net',
           '-p', f'127.0.0.1:{HA_PORT}:8123', '-e', 'TZ=UTC', HA_IMAGE)
    ok = False
    try:
        http = Http()
        say('onboarding Home Assistant')
        onboard(http)
        url = f'ws://{a.mtsm_host}:5580/ws'
        say(f'adding the Matter integration at {url}')
        entry = add_matter(http, url)
        say(f'  entry: {entry.get("title")!r}')

        light = until('a light entity', lambda: entity(http, 'light'), 120)
        say(f'  light: {light["entity_id"]} = {light["state"]} {light["attributes"].get("brightness")}')
        temp = until('a temperature sensor', lambda: next(
            (s for s in states(http) if s['entity_id'].startswith('sensor.')
             and s['attributes'].get('device_class') == 'temperature'), None), 60)
        say(f'  temperature: {temp["entity_id"]} = {temp["state"]} {temp["attributes"].get("unit_of_measurement")}')
        cover = until('a cover entity', lambda: entity(http, 'cover'), 60)
        say(f'  cover: {cover["entity_id"]} = {cover["state"]} position {cover["attributes"].get("current_position")}')
        switch = until('a switch entity (the plug)', lambda: entity(http, 'switch'), 60)
        say(f'  switch: {switch["entity_id"]} = {switch["state"]}')

        say('turning the light off, then on at brightness 50 from Home Assistant')
        http.call('POST', '/api/services/light/turn_off', {'entity_id': light['entity_id']})
        until('the light to be off in HA', lambda: entity(http, 'light')['state'] == 'off', 30)
        http.call('POST', '/api/services/light/turn_on', {'entity_id': light['entity_id'], 'brightness': 50})
        until('the light to be on at brightness 50 in HA',
              lambda: (lambda s: s['state'] == 'on' and abs((s['attributes'].get('brightness') or 0) - 50) <= 2)(
                  entity(http, 'light')), 30)
        log = docker('logs', '--tail', '50', a.device, check=False)
        if 'LIGHT onOff=false' not in log or 'LIGHT level=' not in log:
            raise AssertionError('the device did not log the light changes')
        say('  the device logged the changes')

        say('moving the cover to 30 % open and switching the plug on')
        http.call('POST', '/api/services/cover/set_cover_position', {'entity_id': cover['entity_id'], 'position': 30})
        until('the cover target 30 %', lambda: entity(http, 'cover')['attributes'].get('current_position') == 30, 60)
        http.call('POST', '/api/services/switch/turn_on', {'entity_id': switch['entity_id']})
        until('the plug on in HA', lambda: entity(http, 'switch')['state'] == 'on', 30)

        first = float(temp['state'])
        say('waiting for a new temperature report (the device changes it every 10 s)')
        until('a changed temperature in HA', lambda: next(
            (float(s['state']) != first for s in states(http) if s['entity_id'] == temp['entity_id']), False), 60)
        devices = http.call('POST', '/api/template', {
            'template': '{{ integration_entities("matter") | list | length }}'})
        say(f'  Home Assistant has {devices} Matter entities')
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
