# FortiSOAR Fortinet FortiManager JSON RPC connector

The Fortinet FortiManager JSON RPC Connector is an advanced connector with freeform actions to use the JSON-RPC API directly. This connector puts the onus on the user to understand the FortiManager API. To use the connector that simplify actions please see the original Fortinet FortiManager Connector.

- Name `fortinet-fortimanager-json-rpc`, version 1.2.7
- Publisher: Fortinet CSE
- Category: Centralized Security Management
- `cs_approved`: false

## Configuration

| Field | Title | Type | Required |
|---|---|---|---|
| `address` | Hostname | text | yes |
| `auth_method` | Authentication Method | select | yes |
| `port` | Port | integer | no |
| `verify_ssl` | Verify SSL | checkbox | no |
| `debug_connection` | Debug Connection | checkbox | no |
| `verbose_json` | Verbose JSON | checkbox | no |
| `minimal_locking` | Minimal Locking (Beta) | checkbox | no |

## Operations (14)

| Operation | Title | What it does |
|---|---|---|
| `json_rpc_add` | JSON RPC Add | A Generic FMG Add action that lets you specify any valid URL and data object |
| `json_rpc_update` | JSON RPC Update | A Generic FMG Update action that lets you specify any valid URL and data object |
| `json_rpc_set` | JSON RPC Set | A Generic FMG Set action that lets you specify any valid URL and data object |
| `json_rpc_move` | JSON RPC Move | Moves an object before or after another one in the same table, e.g. to reorder firewall policies in a policy package. |
| `json_rpc_clone` | JSON RPC Clone | Copies an existing object under a new name (and any other fields you override). |
| `json_rpc_replace` | JSON RPC Replace | Replaces an object entirely. Any field you do not send is reset to its default; use JSON RPC Update to change only some fields. |
| `json_rpc_get` | JSON RPC Get | A Generic FMG Get action that lets you specify any valid URL and data object |
| `json_rpc_execute` | JSON RPC Exec | A Generic FMG Execute action that lets you specify any valid URL and data object |
| `json_rpc_delete` | JSON RPC Delete | A Generic FMG Delete action that lets you specify any valid URL and data object |
| `json_rpc_freeform` | JSON RPC Freeform | A Generic FMG freeform action that lets you specify a list of dictionaries of URLs and data objects |
| `get_package_policies` | Get Package Policies | This Action will get a specific package policies and will unpack all of the address members. |
| `get_fortimanager_device_stats` | Get FortiManager Device Stats | Gather comprehensive FortiManager device statistics including device details, firewall policies, policy statistics, and optional resource usage (CPU/Memory) |
| `json_rpc_gui` | JSON RPC GUI | Execute GUI-based JSON RPC actions using the FortiManager flatui_proxy endpoint. Requires Username/Password authentication. |
| `get_device_vulnerabilities` | Get Device Vulnerabilities | Retrieve PSIRT vulnerability information for devices in an ADOM with optional filtering |

## Sample jobs

The `Sample - Fortinet FortiManager JSON RPC - 1.2.11` collection (in `fortinet-fortimanager-json-rpc/playbooks/`)
has three job playbooks that chain the operations into one FortiManager job each. They create only their own
`sample-fmg-*` objects (or the names you give), read each change back, show the refusal paths, and clean up.
Nothing is installed to a device.

| Playbook | Operations used | Refusal paths shown |
|---|---|---|
| Sample - FortiManager - Address Object Lifecycle | get, add, update, set, clone, replace, delete | missing IP, existing name, duplicate add |
| Sample - FortiManager - Policy Package Lifecycle | add, move, clone, execute, get_package_policies, delete | package already exists, utm logging on a deny policy, package clone through execute |
| Sample - FortiManager - Device Health Check | get_fortimanager_device_stats, execute, freeform, get_package_policies, json_rpc_gui, get_device_vulnerabilities | no managed device (the proxy read is skipped), vulnerability feed with no data |

Together they use all 14 operations. The offline tests and the captures are described in
[`tests/README.md`](tests/README.md) and [`tests/mockpack/README.md`](tests/mockpack/README.md).

## Installation

Package the `fortinet-fortimanager-json-rpc` directory as a `.tgz` whose single top-level
directory is named `fortinet-fortimanager-json-rpc` (matching `info.json`), and import it through
**Content Hub > Manage > Import**. Because `cs_approved` is `false`, enable the appliance's custom-connector gate first.

## More in this repo

- [`docs/DEVICE_QUERY_API_INDEX.md`](docs/DEVICE_QUERY_API_INDEX.md)
- [`docs/FortinetFortimanagerJsonRpcConnectorDoc.md`](docs/FortinetFortimanagerJsonRpcConnectorDoc.md)
- [`docs/HOW_THE_CONNECTOR_WORKS.md`](docs/HOW_THE_CONNECTOR_WORKS.md)
- [`docs/workspace_mode_process.md`](docs/workspace_mode_process.md)
- [`fortinet-fortimanager-json-rpc/release_notes.md`](fortinet-fortimanager-json-rpc/release_notes.md)
- [`tests/README.md`](tests/README.md)
- [`tests/mockpack/README.md`](tests/mockpack/README.md): recorded FortiManager captures and their coverage
- `fortinet-fortimanager-json-rpc/playbooks/`: sample playbooks shipped with the connector
