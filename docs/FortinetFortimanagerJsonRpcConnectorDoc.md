## About the connector
The Fortinet FortiManager JSON RPC Connector is an advanced connector with freeform actions to use the JSON-RPC API directly. This connector puts the onus on the user to understand the FortiManager API. To use the connector that simplify actions please see the original Fortinet FortiManager Connector
<p>This document provides information about the Fortinet FortiManager JSON RPC Connector, which facilitates automated interactions, with a Fortinet FortiManager JSON RPC server using FortiSOAR&trade; playbooks. Add the Fortinet FortiManager JSON RPC Connector as a step in FortiSOAR&trade; playbooks and perform automated operations with Fortinet FortiManager JSON RPC.</p>

What the connector does around each call (workspace locking, installs, shared API keys, special cases) is explained in [How the connector works](HOW_THE_CONNECTOR_WORKS.md).

### Version information

Connector Version: 1.1.0

Authored By: Fortinet CSE

Contributors: Dylan Spille

Certified: No

## Release Notes for version 1.1.0
Following enhancements have been made to the Fortinet FortiManager JSON RPC Connector in version 1.1.0:

<ul>
<li>Fixed task tracking issue by implementing an early exit when no task ID is found during execute operations.</li>
</ul>

## Installing the connector
<p>Use the <strong>Content Hub</strong> to install the connector. For the detailed procedure to install a connector, click <a href="https://docs.fortinet.com/document/fortisoar/0.0.0/installing-a-connector/1/installing-a-connector" target="_top">here</a>.</p><p>You can also use the <code>yum</code> command as a root user to install the connector:</p>
<pre>yum install cyops-connector-fortinet-fortimanager-json-rpc</pre>

## Prerequisites to configuring the connector
- You must have the credentials of Fortinet FortiManager JSON RPC server to which you will connect and perform automated operations.
- The FortiSOAR&trade; server should have outbound connectivity to port 443 on the Fortinet FortiManager JSON RPC server.

## Minimum Permissions Required

The connector logs in with a FortiManager administrator (Username/Password, or an API key). The permissions below are
set on that administrator's profile. They are **inferred** from the object each operation changes; a read-only
administrator was not yet tried against the operations in a lab, so treat them as the starting point to check.

| Operation | Minimum permission (inferred) | Read or write |
|---|---|---|
| JSON RPC Get | Read on the ADOM's Policy & Objects and Device Manager | Read |
| JSON RPC Freeform (get only) | Read on the same categories | Read |
| JSON RPC Freeform (add, update, set, replace, clone, delete, move) | Read-Write on Policy & Objects in the ADOM | Write |
| JSON RPC Add, Update, Set, Replace, Clone, Move, Delete | Read-Write on Policy & Objects in the ADOM | Write |
| JSON RPC Exec (proxy read of a device) | Read on Device Manager | Read |
| JSON RPC Exec (anything else) | Depends on the URL; a package clone through Exec is refused by FortiManager | Varies |
| Get Package Policies | Read on Policy & Objects | Read |
| Get FortiManager Device Stats | Read on Device Manager | Read |
| JSON RPC GUI (get) | Read; GUI login needs the Username/Password method | Read |
| Get Device Vulnerabilities | Read on Device Manager; the PSIRT feed must be reachable from FortiManager (FortiGuard) | Read |

Workspace mode: when it is enabled, a write also needs the ADOM locked by the same administrator, which the connector
does for you. Installing policy packages or running scripts on devices is not needed for any operation here, and none
of the sample playbooks does either.

## Configuring the connector
For the procedure to configure a connector, click [here](https://docs.fortinet.com/document/fortisoar/0.0.0/configuring-a-connector/1/configuring-a-connector)

### Configuration parameters
<p>In FortiSOAR&trade;, on the Connectors page, click the <strong>Fortinet FortiManager JSON RPC</strong> connector row (if you are in the <strong>Grid</strong> view on the Connectors page) and in the <strong>Configurations</strong> tab enter the required configuration details:</p>
<table border=1><thead><tr><th>Parameter</th><th>Description</th></tr></thead><tbody><tr><td>Hostname</td><td>IP address or Hostname of the Fortinet FortiManager endpoint server to which you will connect and perform the automated operations.
</td>
</tr><tr><td>Authentication Method</td><td>
<br><strong>If you choose 'Username/Password'</strong><ul><li>Username: Username with JSON-RPC enabled to access the Fortinet FortiManager server to which you will connect and perform the automated operations.</li><li>Password: Password to access the Fortinet FortiManager server to which you will connect and perform the automated operations.</li></ul><strong>If you choose 'API Key'</strong><ul><li>API Key: API key to access the Fortinet FortiManager server to which you will connect and perform the automated operations.</li></ul></td>
</tr><tr><td>Port</td><td>Port number used to access the Fortinet FortiManager server to which you will connect and perform the automated operations. By default, this is set to 443.
</td>
</tr><tr><td>Verify SSL</td><td>Specifies whether the SSL certificate for the server is to be verified or not. <br/>By default, this option is set to True.</td></tr>
<tr><td>Debug Connection</td><td>Only used with the json_rpc connections, and enables the debug. This can sometimes cause an I/O operation error since debugging involves printing responses, which writes to the integration.log file. 
</td>
</tr><tr><td>Verbose JSON</td><td>Setting this to true adds a verbose flag to the request, so that the integers are translated to the string representation by FortiManager.
</td>
</tr></tbody></table>

## Actions supported by the connector
The following automated operations can be included in playbooks and you can also use the annotations to access operations from FortiSOAR&trade; release 4.10.0 and onwards:
<table border=1><thead><tr><th>Function</th><th>Description</th><th>Annotation and Category</th></tr></thead><tbody><tr><td>JSON RPC Add</td><td>A Generic FMG Add action that lets you specify any valid URL and data object</td><td>json_rpc_add <br/>Investigation</td></tr>
<tr><td>JSON RPC Update</td><td>A Generic FMG Update action that changes only an existing object (it never creates one; use Set to create or replace)</td><td>json_rpc_update <br/>Investigation</td></tr>
<tr><td>JSON RPC Set</td><td>A Generic FMG Set action that lets you specify any valid URL and data object</td><td>json_rpc_set <br/>Investigation</td></tr>
<tr><td>JSON RPC Move</td><td>Moves an object before or after another one in the same table, for example to reorder firewall policies</td><td>json_rpc_move <br/>Investigation</td></tr>
<tr><td>JSON RPC Clone</td><td>Copies an existing object under a new name</td><td>json_rpc_clone <br/>Investigation</td></tr>
<tr><td>JSON RPC Replace</td><td>Replaces an object entirely; fields not sent are reset to their defaults</td><td>json_rpc_replace <br/>Investigation</td></tr>
<tr><td>JSON RPC Get</td><td>A Generic FMG Get action that lets you specify any valid URL and data object</td><td>json_rpc_get <br/>Investigation</td></tr>
<tr><td>JSON RPC Exec</td><td>A Generic FMG Execute action that lets you specify any valid URL and data object</td><td>json_rpc_execute <br/>Investigation</td></tr>
<tr><td>JSON RPC Delete</td><td>A Generic FMG Delete action that lets you specify any valid URL and data object</td><td>json_rpc_delete <br/>Investigation</td></tr>
<tr><td>JSON RPC Freeform</td><td>A Generic FMG freeform action that lets you specify a list of dictionaries of URLs and data objects</td><td>json_rpc_freeform <br/>Investigation</td></tr>
</tbody></table>

### operation: JSON RPC Add
#### Input parameters
<table border=1><thead><tr><th>Parameter</th><th>Description</th></tr></thead><tbody><tr><td>URL</td><td>The url you wish to hit
</td></tr><tr><td>Data</td><td>Pass a json object for the data you want to send. 
</td></tr></tbody></table>

#### Output

 The output contains a non-dictionary value.
### operation: JSON RPC Update
#### Input parameters
<table border=1><thead><tr><th>Parameter</th><th>Description</th></tr></thead><tbody><tr><td>URL</td><td>The URL of the existing object to update.
</td></tr><tr><td>Data</td><td>JSON object with the fields to change. Fields not sent are kept. An object that does not exist returns an error and is not created.
</td></tr></tbody></table>

#### Output
The output contains a non-dictionary value.

### operation: JSON RPC Set
#### Input parameters
<table border=1><thead><tr><th>Parameter</th><th>Description</th></tr></thead><tbody><tr><td>URL</td><td>The url you wish to hit
</td></tr><tr><td>Data</td><td>Pass a json object for the data you want to send. 
</td></tr></tbody></table>

#### Output

 The output contains a non-dictionary value.
### operation: JSON RPC Move
#### Input parameters
<table border=1><thead><tr><th>Parameter</th><th>Description</th></tr></thead><tbody><tr><td>URL</td><td>URL of the object to move, for example <code>/pm/config/adom/root/pkg/default/firewall/policy/12</code>.
</td></tr><tr><td>Position</td><td><code>before</code> or <code>after</code> the target.
</td></tr><tr><td>Target</td><td>Key of the object to move next to; for a firewall policy, its policy ID.
</td></tr></tbody></table>

#### Output
The output contains a non-dictionary value.

### operation: JSON RPC Clone
#### Input parameters
<table border=1><thead><tr><th>Parameter</th><th>Description</th></tr></thead><tbody><tr><td>URL</td><td>URL of the object to copy.
</td></tr><tr><td>Data</td><td>Fields of the copy that differ from the original, at least the new name: <code>{"data": {"name": "new-name"}}</code>.
</td></tr></tbody></table>

#### Output
The output contains a non-dictionary value.

### operation: JSON RPC Replace
#### Input parameters
<table border=1><thead><tr><th>Parameter</th><th>Description</th></tr></thead><tbody><tr><td>URL</td><td>URL of the object to replace.
</td></tr><tr><td>Data</td><td>The complete object, wrapped in <code>data</code>. Fields you leave out are reset to their defaults; use JSON RPC Update to change only some fields.
</td></tr></tbody></table>

#### Output
The output contains a non-dictionary value.

### operation: JSON RPC Get
#### Input parameters
<table border=1><thead><tr><th>Parameter</th><th>Description</th></tr></thead><tbody><tr><td>URL</td><td>The url you wish to hit
</td></tr><tr><td>Data</td><td>Pass a json object for the data you want to send. 
</td></tr></tbody></table>

#### Output

 The output contains a non-dictionary value.
### operation: JSON RPC Exec
#### Input parameters
<table border=1><thead><tr><th>Parameter</th><th>Description</th></tr></thead><tbody><tr><td>URL</td><td>The url you wish to hit
</td></tr><tr><td>Data</td><td>Pass a json object for the data you want to send.
</td></tr><tr><td>Track Task</td><td>Checking this box will attempt to track a task if found, and wait to return the output until that task is complete
<br><strong>If you choose 'true'</strong><ul><li>Task Timeout: The time in seconds to wait for the task to complete before returning an error</li><li>Zero Percent Timeout: Timeout of task that has not progressed past 0%</li><li>Task Stale Timeout: Timeout of task that has started but has not progressed</li><li>Delete Task On Timeout: If a task fails to complete it should be deleted before starting a new task on the device</li></ul></td></tr></tbody></table>

#### Output

 The output contains a non-dictionary value.
### operation: JSON RPC Delete
#### Input parameters
<table border=1><thead><tr><th>Parameter</th><th>Description</th></tr></thead><tbody><tr><td>URL</td><td>The url you wish to hit
</td></tr><tr><td>Data</td><td>Pass a json object for the data you want to send. 
</td></tr></tbody></table>

#### Output

 The output contains a non-dictionary value.
### operation: JSON RPC Freeform
#### Input parameters
<table border=1><thead><tr><th>Parameter</th><th>Description</th></tr></thead><tbody><tr><td>Method</td><td>The method you want to send with the json rpc request
</td></tr><tr><td>Data</td><td>Pass a json object for the data you want to send. 
</td></tr></tbody></table>

#### Output

 The output contains a non-dictionary value.
## Included playbooks
The `Sample - Fortinet FortiManager JSON RPC - 1.2.12` playbook collection comes bundled with the Fortinet FortiManager JSON RPC connector. These playbooks contain steps using which you can perform all supported actions. You can see bundled playbooks in the **Automation** > **Playbooks** section in FortiSOAR&trade; after importing the Fortinet FortiManager JSON RPC connector.

- Device: List Managed Devices, Device: Authorize Device, Device: Install Config, and the other use-case playbooks (device, policy package, address, variable, firmware, task and ADOM)
- Sample - FortiManager - Address Object Lifecycle: create, read back, update, set, clone, replace, then delete its own objects
- Sample - FortiManager - Policy Package Lifecycle: package with policies, move, package clone, then delete its own objects
- Sample - FortiManager - Device Health Check: a read-only ADOM and device health check
- JSON RPC Add, Delete, Exec, Freeform, Get, Move, Replace, Set, Update, Clone (one raw API playbook per operation)

**Note**: If you are planning to use any of the sample playbooks in your environment, ensure that you clone those playbooks and move them to a different collection since the sample playbook collection gets deleted during connector upgrade and delete.
