#### What's Fixed in 1.2.12

- **Get Device Vulnerabilities**: when FortiManager has no vulnerability data and answers with an empty body, the action now says so, instead of failing with "Expecting value: line 1 column 1".
- **Get FortiManager Device Stats**: an unknown ADOM is now an error with FortiManager's reason. Before, it returned success with zero devices.

#### What's New in 1.2.12

- Three sample playbooks that use all 14 actions end to end and clean up after themselves: address object lifecycle, policy package lifecycle, and device health check.

#### What's Fixed in 1.2.11

- **Add, Set, Update and Delete** accept a list written as JSON text, the same way as a real list. Before, the text form failed with "argument after ** must be a mapping, not list".
- The help link opens the connector's documentation page.
- The sample playbooks are pinned to this version. Their steps did not change.

#### What's Improved in 1.2.10

- **Operation output schemas**: every operation now declares its output_schema in info.json, so FortiSOAR and the playbook editor show the fields each action returns (status, the FortiManager response, task tracking, special-case results, policies, and vulnerabilities).

#### What's Fixed

Following fixes have been made to the sample playbooks of the Fortinet FortiManager JSON RPC Connector in version 1.2.9. All 27 playbooks were run end to end against FortiManager 7.6, and each result was checked on FortiManager itself (and, for block and unblock, on the FortiGate):

- **Device: Authorize Device** failed on every real authorization ("fgfmstarterror"): it sent the FortiGate login under the wrong field name and with no password. It now asks for the FortiGate admin username and password and sends them the way FortiManager expects. The device name label no longer says "serial number"; FortiManager lists a waiting device by its name.
- **Address: Block IP Address** could not add an address to an address group that already existed (FortiManager error -10). Only the first block into a new group worked.
- **Address: Unblock IP Address** reported success without removing the address from the group. It now removes it, and the change reaches the FortiGate on the next install.
- **Variable: Set Per-Device Value** failed when the value was a number (for example a VLAN ID): FortiManager rejects numeric values. The value is now always sent as text.
- Install, preview, retrieve, script and authorize playbooks now show FortiManager's own reason when a task does not finish, instead of only its state. When a policy package is not assigned to the devices, the result says so and what to change.

The sample collection is renamed **Sample - Fortinet FortiManager JSON RPC - 1.2.9**.

#### What's Improved in 1.2.8

- New sample playbook collection with 27 playbooks, grouped by what an operator wants to do rather than by API call: devices (list, list unauthorized, authorize, retrieve and install config, run CLI script), policy packages (list policies, preview install, install), addresses (create or update, block and unblock an IP), per-device variables, firmware upgrade path, task status, ADOMs and system status, plus the 10 raw JSON RPC samples.
- Operator-facing playbooks ask for device names, packages and addresses instead of API URLs and payloads, and every playbook that starts a FortiManager job waits for it, so a failed install is shown as failed.
