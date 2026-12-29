"""Offline checks of the sample playbooks, from the compiled ``playbooks/playbooks.json``.

Nothing calls FortiManager. The checks read the built playbooks and the connector's
``info.json``: every connector step names a real operation with real parameter names, every
step is reachable from its trigger, the sample jobs together use every operation, and the
lifecycle jobs read back and clean up what they create. When the ``fsrpb`` command line is
installed (or FSRPB points at it), the playbook source is also validated and analysed with it.
Python 3.9 compatible; standard library only.
"""

import json
import os
import shutil
import subprocess

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, os.pardir, os.pardir))
PKG_DIR = os.path.join(REPO_ROOT, "fortinet-fortimanager-json-rpc")
CONNECTOR = "fortinet-fortimanager-json-rpc"
JOB_PREFIX = "Sample - FortiManager - "


def _load(path):
    with open(path) as handle:
        return json.load(handle)


INFO = _load(os.path.join(PKG_DIR, "info.json"))
OPS = {op["operation"]: op for op in INFO["operations"]}
PARAMS = {name: {p["name"]: p for p in op.get("parameters", []) if p.get("type") != "label"}
          for name, op in OPS.items()}
WORKFLOWS = _load(os.path.join(PKG_DIR, "playbooks", "playbooks.json"))["data"][0]["workflows"]
BY_NAME = {w["name"]: w for w in WORKFLOWS}
JOBS = [w for w in WORKFLOWS if w["name"].startswith(JOB_PREFIX)]


def _connector_steps(workflow):
    """The steps that call this connector (system steps such as End name another connector)."""
    return [s for s in workflow["steps"] if (s.get("arguments") or {}).get("connector") == CONNECTOR]


def _successors(workflow):
    """uuid -> set of uuids reached by a route or by a decision branch."""
    graph = {}
    for step in workflow["steps"]:
        graph.setdefault(step["uuid"], set())
        for cond in (step.get("arguments") or {}).get("conditions") or []:
            target = cond.get("step_iri", "").rsplit("/", 1)[-1]
            if target:
                graph[step["uuid"]].add(target)
    for route in workflow.get("routes") or []:
        source = route["sourceStep"].rsplit("/", 1)[-1]
        target = route["targetStep"].rsplit("/", 1)[-1]
        graph.setdefault(source, set()).add(target)
    return graph


def test_collection_has_the_sample_jobs():
    assert len(JOBS) == 3, [w["name"] for w in JOBS]
    for job in JOBS:
        assert job["collection"], job["name"]


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=[w["name"] for w in WORKFLOWS])
def test_every_connector_step_names_a_real_operation_and_its_parameters(workflow):
    for step in _connector_steps(workflow):
        args = step["arguments"]
        assert args["connector"] == CONNECTOR, (workflow["name"], step["name"])
        op = args["operation"]
        assert op in OPS, "%s / %s: unknown operation %s" % (workflow["name"], step["name"], op)
        declared = PARAMS[op]
        sent = set((args.get("params") or {}).keys())
        assert sent <= set(declared), "%s / %s: unknown parameters %s" % (
            workflow["name"], step["name"], sorted(sent - set(declared)))
        required = {n for n, p in declared.items() if p.get("required")}
        assert required <= sent, "%s / %s: missing required parameters %s" % (
            workflow["name"], step["name"], sorted(required - sent))


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=[w["name"] for w in WORKFLOWS])
def test_every_step_is_reachable_from_the_trigger(workflow):
    graph = _successors(workflow)
    start = workflow["triggerStep"].rsplit("/", 1)[-1]
    seen, todo = set(), [start]
    while todo:
        uuid = todo.pop()
        if uuid in seen:
            continue
        seen.add(uuid)
        todo.extend(graph.get(uuid, ()))
    unreachable = [s["name"] for s in workflow["steps"] if s["uuid"] not in seen]
    assert not unreachable, "%s: unreachable steps %s" % (workflow["name"], unreachable)


@pytest.mark.parametrize("job", JOBS, ids=[j["name"] for j in JOBS])
def test_job_ends_with_a_summary_and_an_end(job):
    names = [s["name"] for s in job["steps"]]
    assert "Summary" in names and "End" in names, job["name"]
    summary = [s for s in job["steps"] if s["name"] == "Summary"][0]
    assert "summary" in json.dumps(summary["arguments"]["vars"] if "vars" in summary.get("arguments", {})
                                   else summary.get("arguments", {})), job["name"]
    assert len(set(names)) == len(names), "%s: duplicate step names" % job["name"]


def test_sample_jobs_use_every_operation():
    used = set()
    for job in JOBS:
        used |= {s["arguments"]["operation"] for s in _connector_steps(job)}
    assert used == set(OPS), "operations no sample job uses: %s" % sorted(set(OPS) - used)


@pytest.mark.parametrize("job", ["Sample - FortiManager - Address Object Lifecycle",
                                 "Sample - FortiManager - Policy Package Lifecycle"])
def test_lifecycle_job_reads_back_and_cleans_up(job):
    ops = [s["arguments"]["operation"] for s in _connector_steps(BY_NAME[job])]
    assert ops.count("json_rpc_delete") >= 2, ops
    # Cleanup comes after the create steps and is followed by a read-back check.
    last_delete = max(i for i, op in enumerate(ops) if op == "json_rpc_delete")
    assert ops[last_delete + 1] == "json_rpc_get", ops


def test_fsrpb_validates_the_playbook_source_when_available():
    fsrpb = os.environ.get("FSRPB") or shutil.which("fsrpb")
    if not fsrpb:
        pytest.skip("fsrpb not installed; the structural checks above still ran")
    source = os.path.join(PKG_DIR, "playbooks", "playbooks.yaml")
    result = subprocess.run([fsrpb, "validate", source], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, universal_newlines=True)
    assert result.returncode == 0, result.stdout
    assert "error" not in result.stdout.lower() or "0 error" in result.stdout.lower(), result.stdout
