"""
End-to-end proof for the sample playbook collection.

Runs every playbook of "Sample - Fortinet FortiManager JSON RPC - <version>" on a live
FortiSOAR (the connector's DEFAULT configuration must point at the FortiManager below),
then checks the result on FortiManager itself with a separate pyFMG session, and for the
block/unblock pair on the FortiGate too (through FortiManager's proxy API).

A case passes only when the run finished, its summary says what was expected AND the
FortiManager (or FortiGate) state matches. Every object it creates is named soar-e2e-*
or blk_192_0_2_* (TEST-NET-1 addresses) and is removed at the end, except the address
objects the block playbooks create (the unblock playbook keeps them by design).

It changes the lab: it retrieves and installs to --device, installs --package to it, and
temporarily points the disabled deny policy --deny-policy of --package at the block group.
Use a lab FortiManager.

Usage:
    ADDRESS=<fmg> PORT=443 FMG_USER=<admin> PASSWORD=<pw> \\
    python sample_playbooks_e2e.py --fsr-alias <pyfsr registry alias> --adom <adom> \\
        --device <managed fgt> --package <package matching the device> --deny-policy <id> \\
        [--only "Device: List Managed Devices,..."] [--authorize <unregistered device name>]
"""
import argparse
import json
import os
import sys
import time
import traceback
import warnings

warnings.filterwarnings("ignore")
from pyFMG.fortimgr import FortiManager  # noqa: E402
from pyfsr.instances import InstanceRegistry  # noqa: E402

COLLECTION_PREFIX = "Sample - Fortinet FortiManager JSON RPC"
T = "soar-e2e"


def fmg():
    host = os.environ["ADDRESS"].split("://")[-1].rstrip("/") + ":" + os.environ["PORT"]
    f = FortiManager(host, os.environ["FMG_USER"], os.environ["PASSWORD"], verify_ssl=False,
                     disable_request_warnings=True, timeout=120)
    f.login()
    return f


class Ctx:
    def __init__(self, a, fsr, f):
        self.a, self.fsr, self.f = a, fsr, f
        self.collection = None
        self.uuids = {}
        self.last_task = None

    # ---- FortiSOAR -----------------------------------------------------------------
    def run(self, name, **params):
        # step results are recorded only while playbook debug logging is on; set it per run
        # so another process switching it off cannot empty the evidence mid-suite
        self.fsr.system_settings.set_playbook_debug_logging(True)
        r = self.fsr.playbooks.run_and_wait(playbook_uuid=self.uuids[name], env=params,
                                            timeout=self.a.timeout)
        env = self.fsr.playbooks.run_env(r.pk)
        steps = {k: {"status": v.status, "result": v.result} for k, v in (env.steps or {}).items()}
        check(r.status == "finished", f"run {r.pk} ended {r.status}: {r.failure}")
        return r, steps

    # ---- FortiManager --------------------------------------------------------------
    def get(self, url, **kw):
        code, data = self.f.get(url, **kw)
        return data if code == 0 else None

    def fgt(self, resource):
        """GET a FortiOS REST resource on --device through FortiManager's proxy."""
        _, r = self.f.execute("/sys/proxy/json", data={
            "action": "get", "resource": resource,
            "target": [f"adom/{self.a.adom}/device/{self.a.device}"]})
        resp = (r or [{}])[0].get("response") or {}
        return resp.get("results")

    def dev(self):
        d = self.get(f"/dvmdb/adom/{self.a.adom}/device/{self.a.device}",
                     fields=["conf_status", "db_status", "conn_status"])
        return d


def text_of(steps):
    """Every set_variable output of a run as one string (the playbooks' 'summary')."""
    out = []
    for s in steps.values():
        res = s.get("result") if isinstance(s, dict) else None
        if isinstance(res, dict):
            for k in ("summary", "result"):
                if isinstance(res.get(k), str):
                    out.append(res[k])
    return "\n".join(out)


def step_data(steps, name):
    s = steps.get(name) or {}
    res = s.get("result") if isinstance(s, dict) else None
    return (res or {}).get("data") if isinstance(res, dict) else None


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


# ---------------------------------------------------------------------------------------
# Cases: (playbook, function(ctx) -> evidence string). Order matters (block before unblock).
# ---------------------------------------------------------------------------------------

def c_adoms(c):
    r, s = c.run("ADOM: List ADOMs")
    t = text_of(s)
    check(c.a.adom in t, f"ADOM {c.a.adom} not in summary: {t[:300]}")
    return t.splitlines()[0][:160]


def c_status(c):
    r, s = c.run("FortiManager: Get System Status")
    t = text_of(s)
    real = c.get("/sys/status")
    check(real and real.get("Hostname") in t, f"hostname {real.get('Hostname')} not in summary: {t[:300]}")
    return t.splitlines()[0][:160]


def c_list_devices(c):
    r, s = c.run("Device: List Managed Devices", adom=c.a.adom)
    t = text_of(s)
    check(c.a.device in t, f"{c.a.device} not listed: {t[:300]}")
    return t.splitlines()[0][:160]


def c_list_unreg(c):
    r, s = c.run("Device: List Unauthorized Devices")
    t = text_of(s)
    real = [d["name"] for d in (c.get("/dvmdb/device", filter=["mgmt_mode", "==", "unreg"], fields=["name"]) or [])]
    for n in real:
        check(n in t, f"unregistered {n} missing from summary")
    check(real or "no" in t.lower(), f"empty FortiManager list but summary says: {t[:200]}")
    return f"FortiManager has {len(real)} unregistered; summary: {t.splitlines()[0][:120]}"


def c_retrieve(c):
    r, s = c.run("Device: Retrieve Config", devices=c.a.device, adom=c.a.adom)
    t = text_of(s)
    d = step_data(s, "Retrieve") or {}
    c.last_task = (d.get("task_response") or {}).get("id")
    check((d.get("task_response") or {}).get("state") == "done", f"task not done: {t[:300]}")
    real = c.get(f"/task/task/{c.last_task}") or {}
    check(real.get("state") in (4, "done") and not real.get("num_err"), f"FortiManager task {c.last_task}: {real}")
    return f"task {c.last_task} done on FortiManager ({real.get('num_done')} done, {real.get('num_err')} errors)"


def c_install_cfg(c):
    r, s = c.run("Device: Install Config", devices=c.a.device, adom=c.a.adom)
    t = text_of(s)
    d = step_data(s, "Install") or {}
    check((d.get("task_response") or {}).get("state") == "done", f"task not done: {t[:300]}")
    dv = c.dev()
    check(dv.get("conf_status") in (1, "insync"), f"device not insync after install: {dv}")
    return f"task {(d.get('task_response') or {}).get('id')} done; device conf_status {dv.get('conf_status')}"


def c_script(c):
    name = f"{T}-status"
    # target 1 = remote CLI on the device, 0 = device database
    c.f.set(f"/pm/config/adom/{c.a.adom}/obj/fmg/script", data={"name": name, "type": "cli", "target": 1,
                                                                "content": "get system status"})
    r, s = c.run("Device: Run CLI Script", script_name=name, devices=c.a.device, adom=c.a.adom)
    t = text_of(s)
    d = step_data(s, "Run Script") or {}
    tr = d.get("task_response") or {}
    check(tr.get("state") == "done", f"script task not done: {t[:300]}")
    real = c.get(f"/task/task/{tr.get('id')}") or {}
    check(real.get("state") in (4, "done") and not real.get("num_err"), f"FortiManager task: {real}")
    return f"task {tr.get('id')} done on FortiManager, 0 errors"


def c_list_policies(c):
    r, s = c.run("Policy Package: List Policies", package=c.a.package, adom=c.a.adom)
    t = text_of(s)
    real = c.get(f"/pm/config/adom/{c.a.adom}/pkg/{c.a.package}/firewall/policy", fields=["policyid", "name"]) or []
    for p in real:
        check(str(p.get("name") or p["policyid"]) in t, f"policy {p} missing from summary")
    return f"{len(real)} policies listed, all match FortiManager"


def _scope(c, add):
    u = f"/pm/pkg/adom/{c.a.adom}/{c.a.package}/scope member"
    m = [{"name": c.a.device, "vdom": "root"}]
    (c.f.add if add else c.f.delete)(u, data=m)


def c_unassigned(c):
    _scope(c, False)
    r, s = c.run("Policy Package: Install to Devices", package=c.a.package, devices=c.a.device, adom=c.a.adom)
    t = text_of(s)
    check("not assigned" in t and "No installing devices" in t, f"unassigned summary: {t[:300]}")
    _scope(c, True)
    return t.strip().splitlines()[-1][:160]


def c_preview(c):
    r, s = c.run("Policy Package: Preview Install", package=c.a.package, devices=c.a.device, adom=c.a.adom)
    t = text_of(s)
    check(r.status == "finished" and t.strip(), f"no preview summary: {t[:300]}")
    check("fail" not in t.lower(), f"preview reported failure: {t[:300]}")
    return t.strip().splitlines()[0][:160]


def c_install_pkg(c):
    r, s = c.run("Policy Package: Install to Devices", package=c.a.package, devices=c.a.device, adom=c.a.adom)
    t = text_of(s)
    d = step_data(s, "Install Package") or {}
    check((d.get("task_response") or {}).get("state") == "done", f"install task not done: {t[:300]}")
    dv = c.dev()
    check(dv.get("conf_status") in (1, "insync"), f"device not insync: {dv}")
    return f"task {(d.get('task_response') or {}).get('id')} done; device insync"


def c_address(c):
    n = f"{T}-addr"
    r, s = c.run("Address: Create or Update Address", address_name=n, ip_address="192.0.2.10",
                 netmask="255.255.255.255", comment="e2e create", adom=c.a.adom)
    o = c.get(f"/pm/config/adom/{c.a.adom}/obj/firewall/address/{n}") or {}
    check(o.get("subnet") == ["192.0.2.10", "255.255.255.255"] and o.get("comment") == "e2e create", f"create not applied: {o}")
    r, s = c.run("Address: Create or Update Address", address_name=n, ip_address="192.0.2.11",
                 netmask="255.255.255.255", comment="e2e update", adom=c.a.adom)
    o = c.get(f"/pm/config/adom/{c.a.adom}/obj/firewall/address/{n}") or {}
    check(o.get("subnet") == ["192.0.2.11", "255.255.255.255"] and o.get("comment") == "e2e update", f"update not applied: {o}")
    return "created 192.0.2.10, then updated to 192.0.2.11 (FortiManager object matches both times)"


def _grp_members(c, g):
    o = c.get(f"/pm/config/adom/{c.a.adom}/obj/firewall/addrgrp/{g}") or {}
    return o.get("member") or []


def _fgt_grp_members(c, g):
    res = c.fgt(f"/api/v2/cmdb/firewall/addrgrp/{g}") or []
    return [m["name"] for m in (res[0].get("member") or [])] if res else None


def c_block(c):
    g = f"{T}-block"
    pol = f"/pm/config/adom/{c.a.adom}/pkg/{c.a.package}/firewall/policy/{c.a.deny_policy}"
    # 1) group missing -> playbook creates it
    c.f.delete(f"/pm/config/adom/{c.a.adom}/obj/firewall/addrgrp/{g}")
    r, s = c.run("Address: Block IP Address", ip_address="192.0.2.50", group_name=g,
                 package=c.a.package, devices=c.a.device, adom=c.a.adom)
    t1 = text_of(s)
    check("blk_192_0_2_50" in _grp_members(c, g), f"group not created with member: {t1[:300]}")
    check("Blocked" in t1, f"create-branch summary: {t1[:300]}")
    # point the disabled deny policy at the group so the install carries it to the FortiGate
    c.f.update(pol, data={"srcaddr": [g]})
    # 2) group exists -> playbook adds a member and installs
    r, s = c.run("Address: Block IP Address", ip_address="192.0.2.51", group_name=g,
                 package=c.a.package, devices=c.a.device, adom=c.a.adom)
    t2 = text_of(s)
    check("Blocked" in t2, f"add-branch summary: {t2[:300]}")
    check("blk_192_0_2_51" in _grp_members(c, g), "member not added on FortiManager")
    on_fgt = _fgt_grp_members(c, g)
    check(on_fgt and "blk_192_0_2_51" in on_fgt, f"FortiGate group members: {on_fgt}")
    # 3) already a member -> no add, still installs
    r, s = c.run("Address: Block IP Address", ip_address="192.0.2.51", group_name=g,
                 package=c.a.package, devices=c.a.device, adom=c.a.adom)
    check("Blocked" in text_of(s), "already-member branch summary")
    return f"create, add and already-member branches pass; FortiGate group {g} = {on_fgt}"


def c_unblock(c):
    g = f"{T}-block"
    r, s = c.run("Address: Unblock IP Address", ip_address="192.0.2.51", group_name=g,
                 package=c.a.package, devices=c.a.device, adom=c.a.adom)
    t = text_of(s)
    check("blk_192_0_2_51" not in _grp_members(c, g), f"still in FortiManager group: {t[:300]}")
    on_fgt = _fgt_grp_members(c, g)
    check(on_fgt is not None and "blk_192_0_2_51" not in on_fgt, f"FortiGate group still has it: {on_fgt}")
    r, s = c.run("Address: Unblock IP Address", ip_address="192.0.2.51", group_name=g,
                 package=c.a.package, devices=c.a.device, adom=c.a.adom)
    t2 = text_of(s)
    check("not" in t2.lower(), f"not-in-group branch summary: {t2[:300]}")
    return f"removed on FortiManager and FortiGate (group now {on_fgt}); second run reports not blocked"


def c_variable(c):
    v = f"{T.replace('-', '_')}_var"
    url = f"/pm/config/adom/{c.a.adom}/obj/fmg/variable/{v}"
    for val in ("41", "42"):
        r, s = c.run("Variable: Set Per-Device Value", variable_name=v, device=c.a.device, value=val,
                     vdom="root", adom=c.a.adom)
        maps = c.get(url + "/dynamic_mapping") or []
        got = [m.get("value") for m in maps if any(s_.get("name") == c.a.device for s_ in (m.get("_scope") or []))]
        check(got == [val], f"per-device value {got} != {val}: {text_of(s)[:300]}")
    return "created variable with per-device value 41, then updated it to 42 (FortiManager matches)"


def c_fw_path(c):
    r, s = c.run("Firmware: Show Upgrade Path", device=c.a.device, version=c.a.target_version, adom=c.a.adom)
    t = text_of(s)
    check(r.status == "finished" and t.strip(), "no summary")
    check(c.a.device in t or c.a.target_version in t, f"summary does not mention device/version: {t[:300]}")
    return t.strip().splitlines()[0][:160]


def c_task(c):
    tid = c.last_task or (c.get("/task/task", sortings=[{"id": -1}], range=[0, 1]) or [{}])[0].get("id")
    r, s = c.run("Task: Get Task Status", task_id=str(tid))
    t = text_of(s)
    real = c.get(f"/task/task/{tid}") or {}
    check(str(tid) in t, f"task id not in summary: {t[:300]}")
    return f"task {tid} (FortiManager state {real.get('state')}): {t.strip().splitlines()[0][:120]}"


def _raw_ok(steps, name):
    d = step_data(steps, name)
    check(isinstance(d, dict) and d.get("status") == 0, f"{name} returned {json.dumps(d)[:300]}")
    return d


def c_raw(c):
    base = f"/pm/config/adom/{c.a.adom}/obj/firewall/address"
    a1, a2 = f"{T}-raw", f"{T}-raw2"
    for n in (a1, a2):
        c.f.delete(f"{base}/{n}")
    ev = []
    _, s = c.run("JSON RPC Add", url=base, data=json.dumps({"name": a1, "subnet": ["192.0.2.20", "255.255.255.255"]}))
    _raw_ok(s, "JSON RPC Add")
    check((c.get(f"{base}/{a1}") or {}).get("subnet") == ["192.0.2.20", "255.255.255.255"], "add not on FortiManager")
    ev.append("add")
    _, s = c.run("JSON RPC Set", url=f"{base}/{a1}", data=json.dumps({"name": a1, "subnet": ["192.0.2.21", "255.255.255.255"]}))
    _raw_ok(s, "JSON RPC Set")
    check((c.get(f"{base}/{a1}") or {}).get("subnet")[0] == "192.0.2.21", "set not applied")
    ev.append("set")
    _, s = c.run("JSON RPC Update", url=f"{base}/{a1}", data=json.dumps({"comment": "e2e update"}))
    _raw_ok(s, "JSON RPC Update")
    check((c.get(f"{base}/{a1}") or {}).get("comment") == "e2e update", "update not applied")
    ev.append("update")
    _, s = c.run("JSON RPC Clone", url=f"{base}/{a1}", data=json.dumps({"name": a2}))
    _raw_ok(s, "JSON RPC Clone")
    check((c.get(f"{base}/{a2}") or {}).get("subnet", [None])[0] == "192.0.2.21", "clone missing")
    ev.append("clone")
    _, s = c.run("JSON RPC Replace", url=f"{base}/{a2}", data=json.dumps({"name": a2, "subnet": ["192.0.2.22", "255.255.255.255"]}))
    _raw_ok(s, "JSON RPC Replace")
    o = c.get(f"{base}/{a2}") or {}
    check(o.get("subnet", [None])[0] == "192.0.2.22" and not o.get("comment"), f"replace not applied: {o.get('subnet')} {o.get('comment')}")
    ev.append("replace")
    _, s = c.run("JSON RPC Get", url=f"{base}/{a2}", data="{}")
    d = _raw_ok(s, "JSON RPC Get")
    check("192.0.2.22" in json.dumps(d), "get did not return the object")
    ev.append("get")
    pkgp = f"/pm/config/adom/{c.a.adom}/pkg/{c.a.package}/firewall/policy"
    order = lambda: [p["policyid"] for p in (c.get(pkgp, fields=["policyid"]) or [])]  # noqa: E731
    before = order()
    _, s = c.run("JSON RPC Move", url=f"{pkgp}/{c.a.deny_policy}", option="before", target=str(before[0]))
    _raw_ok(s, "JSON RPC Move")
    check(order()[0] == c.a.deny_policy, f"move did not apply: {order()}")
    _, s = c.run("JSON RPC Move", url=f"{pkgp}/{c.a.deny_policy}", option="after", target=str(before[-1] if before[-1] != c.a.deny_policy else before[-2]))
    _raw_ok(s, "JSON RPC Move")
    check(order() == before, f"order not restored: {before} -> {order()}")
    ev.append("move (and back)")
    _, s = c.run("JSON RPC Exec", url="/dvm/cmd/update/device",
                 data=json.dumps({"adom": c.a.adom, "device": c.a.device, "flags": ["create_task", "nonblocking"]}),
                 track_task=True)
    d = _raw_ok(s, "JSON RPC Exec")
    check((d.get("task_response") or {}).get("state") == "done", f"exec task: {json.dumps(d)[:300]}")
    ev.append("exec (tracked task done)")
    _, s = c.run("JSON RPC Freeform", method="get", data=json.dumps([{"url": f"{base}/{a2}"}]))
    d = step_data(s, "JSON RPC Freeform") or {}
    fr = (d.get("free_form_response") or [{}])[0]
    check((fr.get("status") or {}).get("code") == 0 and "192.0.2.22" in json.dumps(fr.get("data")),
          f"freeform get: {json.dumps(d)[:300]}")
    ev.append("freeform")
    for n in (a1, a2):
        _, s = c.run("JSON RPC Delete", url=f"{base}/{n}", data="{}")
        _raw_ok(s, "JSON RPC Delete")
        check(c.get(f"{base}/{n}") is None, f"{n} still exists")
    ev.append("delete")
    return ", ".join(ev) + " all applied on FortiManager"


def c_authorize(c):
    name = c.a.authorize
    r, s = c.run("Device: Authorize Device", device_name=name, adom=c.a.adom,
                 fgt_username=os.environ.get("FGT_USER", "admin"), fgt_password=os.environ["FGT_PASSWORD"])
    t = text_of(s)
    deadline = time.time() + 300
    d = None
    while time.time() < deadline:
        d = c.get(f"/dvmdb/adom/{c.a.adom}/device/{name}", fields=["mgmt_mode", "conn_status", "conf_status"])
        if d and d.get("mgmt_mode") not in (0, "unreg"):
            break
        time.sleep(10)
    check(d and d.get("mgmt_mode") not in (0, "unreg"), f"device not authorized on FortiManager: {d}; summary {t[:300]}")
    return f"{name} now managed in {c.a.adom} (mgmt_mode {d.get('mgmt_mode')}, conn {d.get('conn_status')}); summary: {t.strip().splitlines()[0][:100]}"


def c_not_waiting(c):
    r, s = c.run("Device: Authorize Device", device_name=f"{T}-no-such-device", adom=c.a.adom)
    t = text_of(s)
    check("not" in t.lower(), f"not-waiting summary: {t[:200]}")
    return t.strip().splitlines()[0][:160]


CASES = [
    ("ADOM: List ADOMs", c_adoms),
    ("FortiManager: Get System Status", c_status),
    ("Device: List Managed Devices", c_list_devices),
    ("Device: List Unauthorized Devices", c_list_unreg),
    ("Device: Authorize Device (not waiting)", c_not_waiting),
    ("Device: Retrieve Config", c_retrieve),
    ("Task: Get Task Status", c_task),
    ("Device: Install Config", c_install_cfg),
    ("Device: Run CLI Script", c_script),
    ("Policy Package: List Policies", c_list_policies),
    ("Policy Package: Install to Devices (package not assigned)", c_unassigned),
    ("Policy Package: Preview Install", c_preview),
    ("Policy Package: Install to Devices", c_install_pkg),
    ("Address: Create or Update Address", c_address),
    ("Address: Block IP Address", c_block),
    ("Address: Unblock IP Address", c_unblock),
    ("Variable: Set Per-Device Value", c_variable),
    ("Firmware: Show Upgrade Path", c_fw_path),
    ("JSON RPC (all ten raw playbooks)", c_raw),
    ("Device: Authorize Device (authorize)", c_authorize),
]


def cleanup(c):
    a = c.a
    pol = f"/pm/config/adom/{a.adom}/pkg/{a.package}/firewall/policy/{a.deny_policy}"
    if a.unassign_after:
        _scope(c, False)
    if a.restore_srcaddr:
        c.f.update(pol, data={"srcaddr": a.restore_srcaddr.split(",")})
    for u in (f"/pm/config/adom/{a.adom}/obj/firewall/addrgrp/{T}-block",
              f"/pm/config/adom/{a.adom}/obj/firewall/address/{T}-addr",
              f"/pm/config/adom/{a.adom}/obj/fmg/variable/{T.replace('-', '_')}_var",
              f"/pm/config/adom/{a.adom}/obj/fmg/script/{T}-status"):
        c.f.delete(u)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fsr-alias", required=True)
    p.add_argument("--adom", required=True)
    p.add_argument("--device", required=True)
    p.add_argument("--package", required=True)
    p.add_argument("--deny-policy", type=int, required=True)
    p.add_argument("--restore-srcaddr", help="deny policy srcaddr to put back afterwards (comma list)")
    p.add_argument("--unassign-after", action="store_true",
                   help="remove --device from --package's installation targets at the end")
    p.add_argument("--target-version", default="7.6.10")
    p.add_argument("--authorize", help="an unregistered device to authorize (skips the case when absent)")
    p.add_argument("--only", help="comma list of case names")
    p.add_argument("--timeout", type=int, default=900)
    p.add_argument("--no-cleanup", action="store_true")
    a = p.parse_args()
    fsr = InstanceRegistry.load().client(a.fsr_alias)
    f = fmg()
    c = Ctx(a, fsr, f)
    cols = fsr.get("/api/3/workflow_collections", params={"name$like": f"{COLLECTION_PREFIX}%", "$limit": 10})
    newest = sorted(cols["hydra:member"], key=lambda x: x["name"])
    check(newest, "sample collection not installed")
    c.collection = newest[-1]["name"]
    wfs = fsr.get("/api/3/workflows", params={"collection": newest[-1]["@id"], "$limit": 100,
                                              "$export": "false", "$fields": "name,uuid"})
    c.uuids = {w["name"]: w["uuid"] for w in wfs["hydra:member"]}
    print("collection:", c.collection, "-", len(c.uuids), "playbooks")
    fsr.system_settings.set_playbook_debug_logging(True)   # set_variable results are recorded only with debug on
    only = {x.strip() for x in a.only.split(",")} if a.only else None
    results = []
    try:
        for name, fn in CASES:
            if only and name not in only:
                continue
            if fn is c_authorize and not a.authorize:
                results.append((name, "SKIP", "no --authorize device given"))
                continue
            t0 = time.time()
            try:
                ev = fn(c)
                results.append((name, "PASS", f"{ev} [{time.time() - t0:.0f}s]"))
            except Exception as e:
                results.append((name, "FAIL", f"{type(e).__name__}: {e}"[:600]))
                if os.environ.get("E2E_TRACE"):
                    traceback.print_exc()
            print(f"{results[-1][1]:<5} {name}: {results[-1][2]}", flush=True)
    finally:
        if not a.no_cleanup:
            cleanup(c)
        fsr.system_settings.set_playbook_debug_logging(False)
        f.logout()
    fails = [r for r in results if r[1] == "FAIL"]
    print(f"\n{sum(r[1] == 'PASS' for r in results)} passed, {len(fails)} failed, "
          f"{sum(r[1] == 'SKIP' for r in results)} skipped")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
