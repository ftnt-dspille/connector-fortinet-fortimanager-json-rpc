"""
Which async FortiManager jobs fail when the connector is called with track_task False?

The connector logs out as soon as an untracked execute returns. Some jobs are run by a
FortiManager worker on the CALLER'S SESSION after the RPC returns (dvmcmd for Retrieve
Config, the installer), and once that session is gone the worker's internal calls are
refused "-11 No permission for the resource": Retrieve ends "Probe failed" or
retrieveconffail, Install ends "get install scripts error". The RPC itself returns 0.

Each arm goes through operations["json_rpc_execute"] exactly as a playbook would, then
reads the task's real outcome from a SEPARATE session. Workspace mode OFF (the case
HOLD_LOCK_UNTIL_TASK_URLS does not cover, because no lock is taken).

    reload   /dvm/cmd/reload/dev-list   flags create_task+nonblocking | create_task only
    install  /securityconsole/install/device
    track    False | True

Usage:
    ADDRESS=<fmg> PORT=443 FMG_USER=<admin> PASSWORD=<pw> \
        python session_task_probe.py --adom <adom> --device <managed-fgt> [--repeat 3]
"""
import argparse
import importlib
import json
import os
import sys
import time
import warnings

warnings.filterwarnings("ignore")
tests_directory = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, tests_directory)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(tests_directory))
import conftest  # noqa: E402,F401

from pyFMG.fortimgr import FortiManager  # noqa: E402

operations = importlib.import_module("fortinet-fortimanager-json-rpc.operations").operations


# USERNAME is overwritten by the test harness/shell (a wrong login counts toward FMG's IP
# lockout), so this probe takes its own FMG_USER.
def session():
    host = os.environ["ADDRESS"].split("://")[-1].rstrip("/") + ":" + os.environ["PORT"]
    fmg = FortiManager(host, os.environ["FMG_USER"], os.environ["PASSWORD"],
                       verify_ssl=False, disable_request_warnings=True, timeout=120)
    fmg.login()
    return fmg


def config():
    return {"address": os.environ["ADDRESS"], "port": os.environ["PORT"], "auth_method": "Username/Password",
            "username": os.environ["FMG_USER"], "password": os.environ["PASSWORD"], "verify_ssl": False,
            "verbose_json": False, "debug_connection": False}


def task_outcome(task_id, wait=300):
    fmg = session()
    try:
        deadline = time.time() + wait
        while time.time() < deadline:
            _, t = fmg.get(f"/task/task/{task_id}")
            if (t or {}).get("state") not in ("pending", "running", 0, 1, None):
                break
            time.sleep(5)
        _, lines = fmg.get(f"/task/task/{task_id}/line")
        details = [h.get("detail") for line in (lines or []) for h in (line.get("history") or [])]
        return (t or {}).get("state"), (t or {}).get("num_err"), details[-2:]
    finally:
        fmg.logout()


def arm(label, url, data, track, repeat):
    rows = []
    for i in range(repeat):
        try:
            r = operations["json_rpc_execute"](config(), {"url": url, "data": json.dumps(data),
                                                          "track_task": track, "task_timeout": 300})
        except Exception as e:  # the guard under test raises ConnectorError
            rows.append(("refused", str(e)[:160]))
            continue
        er = (r or {}).get("execute_response") or {}
        tid = er.get("taskid") or er.get("task")
        rows.append(task_outcome(tid) if tid else ("no task", json.dumps(r)[:160]))
        time.sleep(3)
    ok = sum(1 for r in rows if r[0] in ("done", 4))
    print(f"{label:<44} track={str(track):<5} ok {ok}/{repeat}")
    for r in rows:
        print("    ", r)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--adom", required=True)
    p.add_argument("--device", required=True)
    p.add_argument("--vdom", default="root")
    p.add_argument("--repeat", type=int, default=3)
    p.add_argument("--arms", default="reload_nb,reload_block,install")
    p.add_argument("--pkg", help="install_pkg arm: a policy package scoped to --device")
    p.add_argument("--tracks", default="False,True")
    a = p.parse_args()
    member = [{"name": a.device, "vdom": a.vdom}]
    arms = {
        "reload_nb": ("/dvm/cmd/reload/dev-list nonblocking",
                      "/dvm/cmd/reload/dev-list",
                      {"adom": a.adom, "flags": ["create_task", "nonblocking"], "reload-dev-member-list": member}),
        "reload_block": ("/dvm/cmd/reload/dev-list blocking",
                         "/dvm/cmd/reload/dev-list",
                         {"adom": a.adom, "flags": ["create_task"], "reload-dev-member-list": member}),
        "install": ("/securityconsole/install/device",
                    "/securityconsole/install/device",
                    {"adom": a.adom, "scope": member, "flags": ["none"]}),
        # --pkg must already match the device (e.g. imported from it), so the install is a no-op.
        "install_pkg": ("/securityconsole/install/package",
                        "/securityconsole/install/package",
                        {"adom": a.adom, "pkg": a.pkg, "scope": member, "flags": ["none"]}),
    }
    for key in a.arms.split(","):
        label, url, data = arms[key]
        for track in (t.strip() == "True" for t in a.tracks.split(",")):
            arm(label, url, data, track, a.repeat)


if __name__ == "__main__":
    main()
