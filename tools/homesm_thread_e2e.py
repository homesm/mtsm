"""HomeSM with thsm (Thread, on OpenThread's simulated RCP) and mtsm (Matter) as its modules: the
Matter module's Thread conversation offers thsm's network through thsm's credentials socket, the
chosen one is stored, and a commissioning takes it when none is stored.
Runs in thsm's simulator image (thsm-otsim:1) through tools/homesm_thread_e2e.sh."""

import json
import os
import subprocess
import time
import urllib.request

BASE = "http://127.0.0.1:18090/api/v1"
DATA = "/work/homesm"
HOMESM = "/homesm/homesm"
THSM = "/t/x86_64-unknown-linux-musl/debug/thsm"
MTSM = "/m/x86_64-unknown-linux-musl/debug/mtsm"
results = []
cookie = ""


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def check(name, ok, detail=""):
    results.append((name, ok))
    log(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail else ""))
    return ok


def call(method, path, body=None):
    global cookie
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("X-Requested-With", "homesm")
    if cookie:
        req.add_header("Cookie", cookie)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            c = r.headers.get("Set-Cookie")
            if c:
                cookie = c.split(";")[0]
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw
    except Exception as e:  # noqa: BLE001
        return 0, str(e)


def until(what, fn, seconds):
    end = time.time() + seconds
    last = None
    while time.time() < end:
        last = fn()
        if last:
            return last
        time.sleep(0.5)
    log(f"timed out waiting for {what} (last: {str(last)[:300]})")
    return None


def step_of(a):
    return a.get("step", a) if isinstance(a, dict) else {}


def start(module, flow):
    st, r = call("POST", f"/modules/{module}/setup", {"flow": flow})
    return st, (r.get("flow_id") if isinstance(r, dict) else None), step_of(r)


def answer(flow, inp):
    st, a = call("POST", f"/setup/{flow}/step", {"input": inp})
    return st, step_of(a)


def settle(flow, step, seconds):
    end = time.time() + seconds
    while step.get("kind") == "progress" and time.time() < end:
        time.sleep(1)
        st, nxt = answer(flow, {})
        if st == 200 and nxt.get("kind"):
            step = nxt
    return step


def running(module):
    m = call("GET", f"/modules/{module}")[1] or {}
    return m if m.get("state") in ("running", "degraded") else None


def enable(module):
    st, m = call("GET", f"/modules/{module}")
    if isinstance(m, dict) and not m.get("enabled"):
        st, r = call("PATCH", f"/modules/{module}", {"enabled": True})
        check(f"the {module} module is turned on", st == 200, str(r)[:200])
    return until(f"the {module} module runs", lambda: running(module), 60)


def main():
    os.makedirs(DATA, exist_ok=True)
    subprocess.Popen([HOMESM, "core", "--data", DATA, "--listen", "127.0.0.1:18090", "--thsm", THSM, "--mtsm", MTSM],
                     stdout=open("/work/homesm.log", "w"), stderr=subprocess.STDOUT,
                     env={**os.environ, "HOMESM_LOG": "info"})
    if not check("HomeSM's core answers", bool(until("the core", lambda: call("GET", "/health")[0] == 200, 60))):
        return
    st, r = call("POST", "/system/setup", {"home_name": "Thread and Matter test home",
                                            "person": {"name": "Tester", "user": "owner", "password": "a long enough password"},
                                            "time_zone": "Europe/London"})
    check("the home is set up", st == 200, str(r)[:200])

    if not check("the Thread module runs", bool(enable("thread"))):
        return
    st, flow, step = start("thread", "network")
    st, step = answer(flow, {"name": "Home Thread", "radio": "spawn:///ot/ot-rcp?args=1"})
    step = settle(flow, step, 60)
    st, step = answer(flow, {"choice": "form"})
    st, step = answer(flow, {"network_name": "homesm-sim", "channel": 15})
    step = settle(flow, step, 60)
    if not check("the Thread network runs", step.get("kind") == "done", str(step)[:300]):
        return
    until("the Thread network leads", lambda: next((n for n in (call("GET", "/modules/thread")[1] or {}).get("networks", [])
                                                     if n.get("state") == "running"), None), 30)

    if not check("the Matter module runs", bool(enable("matter")), str(call("GET", "/modules/matter")[1])[:300]):
        return

    # The Thread conversation offers thsm's network.
    def offered():
        st, flow, step = start("matter", "thread")
        ids = [c.get("id") for c in step.get("choices", [])]
        return (flow, step, ids) if any(i.startswith("net:") for i in ids) else None
    got = until("the Thread network offered", offered, 30)
    if not check("the Matter module offers the Thread module's network", bool(got)):
        return
    flow, step, ids = got
    choice = next(c for c in step["choices"] if c["id"].startswith("net:"))
    log(f"   choices {ids}; {choice}; text {step.get('text')!r}")
    check("by its name, with channel 15", choice.get("title") == "Home Thread" and "channel 15" in (choice.get("text") or ""), str(choice))
    check("nothing is chosen yet", "None is chosen yet." in (step.get("text") or ""), step.get("text"))
    st, step = answer(flow, {"choice": choice["id"]})
    check("choosing it stores its dataset", step.get("kind") == "done" and "Home Thread" in (step.get("text") or ""), str(step)[:300])

    st, flow, step = start("matter", "thread")
    check("it is named as the one chosen", "Now: “Home Thread”." in (step.get("text") or ""), step.get("text"))
    ids = [c.get("id") for c in step.get("choices", [])]
    check("it can be forgotten", "forget" in ids, str(ids))
    st, step = answer(flow, {"choice": "forget"})
    check("forgotten", step.get("kind") == "done", str(step)[:200])

    # A commissioning takes the only Thread network when none is stored.
    st, flow, step = start("matter", "add")
    check("the add conversation asks for the code", step.get("kind") == "form", str(step)[:200])
    st, step = answer(flow, {"code": "3497-011-2332"})
    check("adding starts", step.get("kind") == "progress", str(step)[:200])
    time.sleep(3)
    st, f2, s2 = start("matter", "thread")
    check("the commissioning took the Thread network", "Now: “Home Thread”." in (s2.get("text") or ""), s2.get("text"))
    answer(flow, {"cancel": True})
    answer(f2, {"cancel": True})

    with open("/work/homesm.log", encoding="utf-8", errors="replace") as f:
        lines = [l for l in f if "Thread" in l and ("matter" in l.lower() or "mtsm" in l.lower())]
    for l in lines[-8:]:
        log("   log: " + l.rstrip()[:240])


if __name__ == "__main__":
    try:
        main()
    finally:
        failed = [n for n, ok in results if not ok]
        log(f"{len(results) - len(failed)} passed, {len(failed)} failed")
        raise SystemExit(1 if failed or not results else 0)
