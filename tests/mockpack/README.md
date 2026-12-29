# Recorded FortiManager captures (mockpack)

This folder holds real answers from a FortiManager 7.6 lab appliance, one stub per HTTP exchange,
for every operation of the connector. `recording.json` is the plan: 58 cases, each one a call to an
operation with fixed parameters. The stubs in `mappings/` were written by `mockpack record`, and
every value that could identify the appliance, its owner or its objects was replaced by the
recorder.

## Coverage

| Operation | Success captures | Refusal captures (error class) |
|---|---|---|
| `json_rpc_add` | yes (package, address, address, policy, policy, group) | duplicate object (-2); policy with utm logging on a deny policy (-9998) |
| `json_rpc_update` | yes | missing object (-3) |
| `json_rpc_set` | yes | missing ADOM (-3) |
| `json_rpc_replace` | yes | missing object (-3) |
| `json_rpc_clone` | yes (object; package via the clone method) | no name given (local check, no call) |
| `json_rpc_move` | yes (policy before policy) | position not before/after (local check, no call) |
| `json_rpc_get` | yes (status, ADOM list, devices, packages, tasks, objects, policies) | missing object (-3), missing ADOM (-3), login with an unknown user |
| `json_rpc_execute` | yes (device proxy read) | package clone through execute: "No such command" (-5) |
| `json_rpc_delete` | yes (group, policies, packages, objects) | missing object (-3) |
| `json_rpc_freeform` | yes (get, execute proxy read, add) | missing object in a batch (-3) |
| `get_package_policies` | yes (a read-only package, the temporary package) | missing package |
| `get_fortimanager_device_stats` | yes (summary with uptime, with policies) | missing ADOM (answers 200 with no devices, see Known limits) |
| `json_rpc_gui` | yes (ADOM list through the GUI endpoint) | no URL (local check, no call) |
| `get_device_vulnerabilities` | **no**: the lab's PSIRT feed answers 200 with an empty body | bad ADOM OID; empty PSIRT body (raised as a decode error) |

13 of 14 operations have a success capture and all 14 have at least one error capture
(`mockpack coverage tests/mockpack --connector-dir fortinet-fortimanager-json-rpc`).

## How the captures were made

- Run from an operator machine, with the appliance's credentials in the environment
  (`FMG_ADDRESS`, `FMG_PORT`, `FMG_USERNAME`, `FMG_PASSWORD`). Nothing secret is in this folder.
- Every case that creates something also removes it. Object names use the prefix `mockpack-tmp-`
  and the case order cleans up before the end. After the run, a read-back found no `mockpack-tmp-*`
  objects on the appliance.
- Policy IDs are not fixed: the add cases capture the ID the appliance assigned and later cases
  refer to it with `$env:` names.
- Write cases are marked `read_only_post`. The recorder's write guard checks only the request URL,
  and FortiManager JSON-RPC sends every object in the body (all calls are POST to `/jsonrpc`), so
  the guard cannot tell a write from a read here. The cases only touch the `mockpack-tmp-*` objects.
- Checks: `mockpack check tests/mockpack`, `mockpack replay tests/mockpack`.

## Known limits

- `get_device_vulnerabilities` has no success capture: the lab's PSIRT feed answers an empty body.
  The error capture shows that answer. A success capture needs a FortiManager with PSIRT data.
- An ADOM that does not exist is not reported as an error by `get_fortimanager_device_stats`
  (the device list is "Invalid url", and the connector returns no devices). Pinned as current
  behaviour in `tests/offline/test_offline_capture_replay.py`.
- Package clone is the `clone` method on the package. Through `json_rpc_execute` FortiManager
  answers "No such command".

## Status

- **Replayed offline (every run, no appliance needed):** all 58 cases, through the connector's operations
  (`tests/offline`), and the recorder's `check` and `replay`.
- **Live, once:** the three sample jobs ran on a FortiSOAR 8 lab box against this FortiManager, with a
  temporary configuration and a temporary copy of the jobs. Every step ran as designed, and the refusal
  branches were taken where expected. The temporary configuration, the copy and the objects the jobs made
  were removed afterwards, and a read-back found nothing left on the FortiManager.
- **Not verified live:** the job summaries (the box keeps no step outputs with its default log setting, so
  the summary text was checked against the captured outputs instead); the success path of the vulnerability
  feed (no PSIRT data here); the per-operation permissions (inferred, see the connector doc).
