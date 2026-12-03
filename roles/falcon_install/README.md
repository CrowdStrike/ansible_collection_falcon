# crowdstrike.falcon.falcon_install

Installs the CrowdStrike Falcon Sensor. It provides the flexibility to install the sensor using the CrowdStrike API, a local file, or a remote URL.

> [!IMPORTANT]
> On Linux and macOS systems, running this role alone is insufficient for a fully operational Falcon sensor deployment. To complete the setup, you must also run the [falcon_configure](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/roles/falcon_configure/) role after installing the sensor with this role.

## Requirements

- Ansible 2.13 or higher
- FalconPy 1.3.0 or higher on Ansible control node

> As of version 4.0.0, this role takes full advantage of the FalconPy SDK for interacting with the CrowdStrike API.

## Role Variables

The following variables are currently supported:

### Installation Method

- `falcon_install_method` - The installation method for installing the sensor (string, default: ***api***)
  - choices:
    - **api** - Install the sensor using the CrowdStrike API
    - **file** - Install the sensor using a local file
    - **url** - Install the sensor using a remote URL

### Common Installation Variables

- `falcon_allow_downgrade` - Whether or not to allow downgrading the sensor version (bool, default: ***false***)
- `falcon_gpg_key_check` - Whether or not to verify the Falcon sensor Linux based package (bool, default: ***true***)
  - :warning: When `falcon_install_method` is set to **api**, this value will be fetched by the API unless specified.
- `falcon_install_tmp_dir` - Temporary Linux and macOS installation directory for the Falcon sensor (string, default: ***""***)
  - When empty, the role creates a new private directory (owned by root, mode `0700`) and removes it after the install.
  - When set, the role uses this directory. If the directory exists, the role keeps it and removes only the files that it copied there. If it does not exist, the role creates it and removes it after the install.
- `falcon_retries` - Number of attempts to download the sensor (int, default: ***3***)
- `falcon_delay` - Number of seconds before trying another download attempt (int, default: ***3***)

### API Installation Variables

- `falcon_client_id` - CrowdStrike OAUTH Client ID (string, default: ***null***)
- `falcon_client_secret` - CrowdStrike OAUTH Client Secret (string, default: ***null***)
- `falcon_cloud` - CrowdStrike API cloud region (string, default: ***us-1***)
  - All regions are automatically discovered, except for us-gov-1
  - choices:
    - **us-1**
    - **us-2**
    - **us-3**
    - **eu-1**
    - **us-gov-1**
    - **us-gov-2**
- `falcon_api_enable_no_log` - Whether to enable or disable the logging of sensitive data being exposed in API calls (bool, default: ***true***)
- `falcon_api_sensor_download_path` - Local directory path to download the sensor to (string, default: ***/tmp/falcon-sensor***)
- `falcon_api_sensor_download_mode` - The file permissions to set on the downloaded sensor (string, default: ***null***)
- `falcon_api_sensor_download_owner` - The owner to set on the downloaded sensor (string, default: ***null***)
- `falcon_api_sensor_download_group` - The group to set on the downloaded sensor (string, default: ***null***)
- `falcon_api_sensor_download_filename` - The name to save the sensor file as (string, default: ***null***)
- `falcon_api_sensor_download_cleanup` - Whether or not to delete the downloaded sensor after transfer to remote host (bool, default: ***true***)
- `falcon_sensor_version` - Sensor version to install (string, default: ***null***)
- `falcon_sensor_version_decrement` - Sensor N-x version to install (int, default: ***0*** [latest])
- `falcon_sensor_update_policy_name` - Sensor update policy used to control sensor version (string, default: ***null***)

### Maintenance Token Variables

- `falcon_maintenance_token` - Maintenance token for sensor operations when uninstall and maintenance protection is enabled (string, default: ***null***)
  > Required for sensor versions 7.20+ when protection is armed during upgrades/downgrades. Can be retrieved using the maintenance_token lookup plugin or provided manually.

### File Installation Variables

- `falcon_localfile_path` - Absolute path to local falcon sensor package (string, default: ***null***)
- `falcon_localfile_cleanup` - Allow removing the local file after install (bool, default: ***false***)

### URL Installation Variables

- `falcon_download_url` - URL for downloading the sensor (string, default: ***null***)
- `falcon_download_url_username` - username for downloading the sensor (string, default: ***null***)
- `falcon_download_url_password` - password for downloading the sensor (string, default: ***null***)

### Windows Specific Variables

- `falcon_cid` - Specify CrowdStrike Customer ID with Checksum (string, default: ***null***)
- `falcon_windows_install_retries` - Number of times to retry sensor install on windows (int, default: ***10***)
- `falcon_windows_install_delay` - Number of seconds to wait to retry sensor install on windows in the event of a failure (int, default: ***120***)
- `falcon_windows_tmp_dir` - Temporary Windows installation directory for the Falcon sensor (string, default: ***%SYSTEMROOT%\\Temp\\falcon-sensor***)
  - If the directory exists, the role keeps it and removes only the installer that it downloaded there.
- `falcon_windows_install_args` - Additional Windows install arguments (string, default: ***/norestart***)
  - Supports `GROUPING_TAGS=tag1,tag2` for setting tags at install time
  - For post-installation tag management, use `falcon_tags` in the [falcon_configure](../falcon_configure/) role
- `falcon_windows_uninstall_args` - Additional Windows uninstall arguments (string, default: ***/norestart***)
- `falcon_windows_become` - Whether to become a privileged user on Windows (bool, default: ***true***)
- `falcon_windows_become_method` - The way to become a privileged user on Windows (string, default: ***runas***)
- `falcon_windows_become_user` - The privileged user to install the sensor on Windows (string, default: ***SYSTEM***)

See [defaults/main.yml](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/roles/falcon_install/defaults/main.yml) for more details on these variables.

## Falcon API Permissions

API clients are granted one or more API scopes. Scopes allow access to specific CrowdStrike APIs and describe the actions that an API client can perform.

Ensure the following API scopes are enabled (***if applicable***) for this role:

- When `falcon_install_method` is set to **api** (default)
  - **Sensor Download** [read]
  - **Sensor update policies** [read]
- When `falcon_sensor_update_policy_name` is used
  - **Sensor update policies** [read]

## Dependencies

- Privilege escalation (sudo/runas) is required for this role to function properly.
  > See [Privilege Escalation Requirements](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/README.md#privilege-escalation-requirements) for more information.

## Maintenance Token Best Practices

When working with protected Falcon sensors (versions 7.20+ for Linux), CrowdStrike recommends the following approaches:

### **Recommended: Sensor Update Policy Management**

The preferred method is to temporarily move hosts to a maintenance policy that has uninstall and maintenance protection disabled:

1. Create a sensor update policy for maintenance with:
   - Uninstall and maintenance protection **disabled**
   - Sensor version updates **off**
2. Move hosts to the maintenance policy before sensor operations
3. Perform sensor upgrade/downgrade/reinstall
4. Move hosts back to their original policies

### **Alternative: Bulk Maintenance Token**

When policy management isn't feasible, use bulk maintenance tokens:

> [!IMPORTANT]
> Bulk tokens work across multiple hosts and are more efficient than host-specific tokens. Ensure bulk maintenance tokens are enabled in your CrowdStrike environment.

Using the lookup plugin via API:

```yaml
---
- hosts: all
  vars:
    falcon_client_id: <FALCON_CLIENT_ID>
    falcon_client_secret: <FALCON_CLIENT_SECRET>
  roles:
  - role: crowdstrike.falcon.falcon_install
    vars:
      falcon_maintenance_token: "{{ lookup('crowdstrike.falcon.maintenance_token',
                                          bulk=true,
                                          client_id=falcon_client_id,
                                          client_secret=falcon_client_secret) }}"
```

Alternatively you can provide a pre-obtained token:

```yaml
---
- hosts: all
  roles:
  - role: crowdstrike.falcon.falcon_install
    vars:
      falcon_maintenance_token: "your-maintenance-token-here"
```

## Example Playbooks

This example installs the latest Falcon Sensor:

```yaml
---
- hosts: all
  roles:
  - role: crowdstrike.falcon.falcon_install
    vars:
      falcon_client_id: <FALCON_CLIENT_ID>
      falcon_client_secret: <FALCON_CLIENT_SECRET>
```

----------

This example installs the Falcon Sensor at version N-2:

```yaml
---
- hosts: all
  roles:
  - role: crowdstrike.falcon.falcon_install
    vars:
      falcon_client_id: <FALCON_CLIENT_ID>
      falcon_client_secret: <FALCON_CLIENT_SECRET>
      falcon_sensor_version_decrement: 2
```

----------

This example installs the Falcon Sensor at version 6.40.13707:

```yaml
---
- hosts: all
  roles:
  - role: crowdstrike.falcon.falcon_install
    vars:
      falcon_client_id: <FALCON_CLIENT_ID>
      falcon_client_secret: <FALCON_CLIENT_SECRET>
      falcon_sensor_version: '6.40.13707'
```

----------

This example installs the Falcon Sensor using a sensor update policy called "ACME Policy":

```yaml
---
- hosts: all
  roles:
  - role: crowdstrike.falcon.falcon_install
    vars:
      falcon_client_id: <FALCON_CLIENT_ID>
      falcon_client_secret: <FALCON_CLIENT_SECRET>
      falcon_sensor_update_policy_name: "ACME Policy"
```

----------

This example installs the Falcon Sensor from a local file, then removes it.

```yaml
---
- hosts: all
  roles:
  - role: crowdstrike.falcon.falcon_install
    vars:
      falcon_install_method: file
      falcon_localfile_path: /tmp/falcon.deb
      falcon_localfile_cleanup: yes
```

----------

This example installs and configures the Falcon Sensor on Windows:

```yaml
---
- hosts: all
  roles:
  - role: crowdstrike.falcon.falcon_install
    vars:
      falcon_client_id: <FALCON_CLIENT_ID>
      falcon_client_secret: <FALCON_CLIENT_SECRET>
      falcon_cid: <FALCON_CID>
      falcon_windows_install_args: "/norestart ProvWaitTime=600"
      falcon_windows_become: true
      falcon_windows_become_method: runas
      falcon_windows_become_user: SYSTEM
```

----------

## License

[License](https://github.com/crowdstrike/ansible_collection_falcon/blob/main/LICENSE)

## Author Information

CrowdStrike Solution Architects
