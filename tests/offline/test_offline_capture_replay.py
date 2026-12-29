"""Offline replay of the recorded FortiManager captures, one test per planned case.

The captures live in ``tests/mockpack``: every case of ``recording.json`` was run against a
real FortiManager and its exchanges saved as stubs. These tests call each connector
operation with the same parameters as the case, but the HTTP layer answers from the stubs,
in the order they were recorded. A request whose JSON-RPC method differs from the recorded
one fails the test, so the connector must send the same sequence of requests as the capture.
Object names inside the stubs were replaced by the recorder (placeholders), so only the
method and order are compared, never the names.

Nothing here touches a network. Python 3.9 compatible; needs only pytest and requests.
"""

import glob
import importlib
import json
import os
import sys
from urllib.parse import urlsplit

import pytest

# The connector needs pyFMG and requests (its requirements.txt). Without them the replay cannot run.
pytest.importorskip("pyFMG", reason="install tests/requirements.txt to run the capture replay")
pytest.importorskip("requests", reason="install tests/requirements.txt to run the capture replay")

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, os.pardir, os.pardir))
PKG = "fortinet-fortimanager-json-rpc"
MOCKPACK = os.path.join(REPO_ROOT, "tests", "mockpack")
MAPPINGS = os.path.join(MOCKPACK, "mappings")
PLAN_PATH = os.path.join(MOCKPACK, "recording.json")
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

operations = importlib.import_module(PKG + ".operations").operations
with open(PLAN_PATH) as handle:
    PLAN = json.load(handle)
DUMMY_ENV = {"FMG_ADDRESS": "fmg.example.com", "FMG_PORT": "443", "FMG_USERNAME": "api-user",
             "FMG_PASSWORD": "not-a-real-password", "MP_DEVICE": "device-1", "MP_DEMO_PKG": "package-1",
             "MP_POL1": "101", "MP_POL2": "102"}


def _resolve(value):
    """Replace every $env:NAME in a value with its dummy value (the recorder did the same with real ones)."""
    if isinstance(value, str) and "$env:" in value:
        for name, dummy in DUMMY_ENV.items():
            value = value.replace("$env:" + name, dummy)
        return value
    if isinstance(value, dict):
        return {k: _resolve(v) for k, v in value.items()}
    return value


def _config(case):
    config = _resolve(PLAN["connector_config"])
    config.update(_resolve(case.get("config") or {}))
    return config


def _steps(operation, case_name):
    """Recorded exchanges of one case, in request order."""
    found = []
    for path in glob.glob(os.path.join(MAPPINGS, "%s--%s--*.json" % (operation, case_name))):
        with open(path) as handle:
            stub = json.load(handle)
        meta = stub["metadata"]["mockpack"]
        exchange = meta.get("exchange") or {}
        body = json.loads(exchange.get("request_body") or "{}")
        if stub["request"]["urlPath"].startswith("/__local"):
            continue  # a local refusal: the connector stopped before any vendor exchange
        found.append({"step": meta["step"], "path": stub["request"]["urlPath"],
                      "method": body.get("method"), "status": stub["response"]["status"],
                      "json": stub["response"].get("jsonBody")})
    return sorted(found, key=lambda s: s["step"])


class _FakeResponse(object):
    def __init__(self, status, payload):
        self.status_code = status
        self.ok = 200 <= status < 300
        self._payload = payload
        self.text = "" if payload is None else json.dumps(payload)
        self.content = self.text.encode("utf-8")
        self.headers = {"Content-Type": "application/json"}

    def json(self):
        if self._payload is None:
            # What requests raises for an empty body: the same decode error the connector saw live.
            raise ValueError("Expecting value: line 1 column 1 (char 0)")
        return self._payload


class _Replay(object):
    def __init__(self, steps):
        self.steps = steps
        self.position = 0

    def post(self, url, *args, **kwargs):
        if "data" in kwargs and kwargs["data"] is not None:
            raw = kwargs["data"]
            sent = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8"))
        else:
            sent = kwargs.get("json") or {}
        if self.position >= len(self.steps):
            raise AssertionError("connector sent request %d (%s) but the capture has %d exchanges"
                                 % (self.position + 1, sent.get("method"), len(self.steps)))
        expected = self.steps[self.position]
        if sent.get("method") != expected["method"] or urlsplit(url).path != expected["path"]:
            raise AssertionError("exchange %d: connector sent %s %s, capture has %s %s"
                                 % (self.position + 1, sent.get("method"), urlsplit(url).path,
                                    expected["method"], expected["path"]))
        self.position += 1
        return _FakeResponse(expected["status"], expected["json"])

    def set_gui_cookie(self, session):
        # The GUI login reads its CSRF token from the session cookies after the auth exchange.
        session.cookies.set("HTTP_CSRF_TOKEN", "replay-csrf-token")


def _cases():
    return [c for c in PLAN["cases"]]


@pytest.fixture
def replay(monkeypatch):
    import requests

    state = {}

    def install(steps):
        state["fake"] = _Replay(steps)
        def session_post(self, url, *a, **k):
            response = state["fake"].post(url, *a, **k)
            if urlsplit(url).path.endswith("flatui_auth") and response.ok:
                state["fake"].set_gui_cookie(self)
            return response

        monkeypatch.setattr(requests.Session, "post", session_post)
        monkeypatch.setattr(requests, "post", lambda url, *a, **k: state["fake"].post(url, *a, **k))
        return state["fake"]

    return install


# Refusals that the connector reports as errors (fixed on the fix branch): FortiManager answers the
# device list of an ADOM that does not exist with "Invalid url", which used to read as "no devices".
REFUSED_BY_CONNECTOR = {("get_fortimanager_device_stats", "err-no-such-adom"): "could not list devices"}

CASES = _cases()


@pytest.mark.parametrize("case", CASES, ids=["%s/%s" % (c["operation"], c["case"]) for c in CASES])
def test_capture_replays_through_the_operation(case, replay):
    steps = _steps(case["operation"], case["case"])
    if case["kind"] != "error":
        assert steps, "no captured exchanges for %s/%s" % (case["operation"], case["case"])
    fake = replay(steps)
    call = operations[case["operation"]]
    params = _resolve(json.loads(json.dumps(case["params"])))
    key = (case["operation"], case["case"])
    if case["kind"] == "error" or key in REFUSED_BY_CONNECTOR:
        with pytest.raises(Exception) as raised:
            call(_config(case), params)
        assert type(raised.value).__name__ == "ConnectorError", raised.value
        if key in REFUSED_BY_CONNECTOR:
            assert REFUSED_BY_CONNECTOR[key] in str(raised.value), raised.value
        if key == ("get_device_vulnerabilities", "err-empty-psirt"):
            assert "empty response" in str(raised.value), raised.value
    else:
        result = call(_config(case), params)
        assert isinstance(result, (dict, list))
        if isinstance(result, dict) and result.get("status") is not None:
            # ok-* captures succeed (FortiManager code 0, or 200 for a batch); err-* captures are refusals.
            succeeded = result["status"] in (0, 200)
            assert succeeded == case["case"].startswith("ok-"), (case["case"], result["status"])
    # Every recorded exchange must have been asked for; a local refusal has none and asks for none.
    assert fake.position == len(steps), "consumed %d of %d recorded exchanges" % (fake.position, len(steps))
