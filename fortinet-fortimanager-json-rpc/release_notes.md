#### What's Improved

Following enhancements have been made to the Fortinet FortiManager JSON RPC Connector in version 1.2.8:

- New sample playbook collection **Sample - Fortinet FortiManager JSON RPC - 1.2.8** with 27 playbooks, grouped by what an operator wants to do rather than by API call:
  - **Device**: list managed devices, list unauthorized devices, authorize a device, refresh device status, retrieve device config, reload device list.
  - **Policy Package**: list policies, preview install, install a package to devices, install with tracking.
  - **Address**: block IP address, unblock IP address, list address groups.
  - **Variable**: create, set and clean up a per-device variable.
  - **Firmware**: show the upgrade path to a target FortiOS version (preview only, nothing is upgraded).
  - **Task**: get task status.
  - **ADOM** and **Status**: list ADOMs, get system status.
- The 10 raw **JSON RPC** samples (Add, Set, Update, Move, Clone, Replace, Get, Exec, Delete and Freeform) are kept. Their inputs map directly to the connector's parameters, and **JSON RPC Exec** defaults to Track Task on.
- Operator-facing playbooks hide the API: each start step asks for concepts such as a device name, package or address, and each result reads as a short summary instead of raw JSON.
- Every playbook that starts a FortiManager job waits for its task and reports the task outcome, so a failed install is shown as failed rather than as success.
- Tested live against FortiManager 7.6: list managed devices, list unauthorized devices, authorize device (device-not-waiting path), list policies, preview install, show upgrade path, get task status and get system status. The other playbooks compile and are checked offline but have not yet been run against a live FortiManager; report problems as GitHub issues.
