![Ansible Collection Version](https://img.shields.io/ansible/collection/v/crowdstrike/falcon?style=flat)

# CrowdStrike Falcon Collection

The CrowdStrike Falcon Ansible Collection serves as a comprehensive toolkit for streamlining your interactions with the CrowdStrike Falcon platform.

## Description

This collection streamlines the management of CrowdStrike Falcon deployments by offering pre-defined roles, modules, inventory plugins, and lookup plugins. It enables automated installation, configuration, and removal of the Falcon sensor across multiple platforms including macOS, Linux, and Windows. The collection also provides robust API integration capabilities through the CrowdStrike FalconPy SDK.

## Requirements

### Ansible version compatibility

Tested with the Ansible Core >= 2.16.0 versions, and the current development version of Ansible. Ansible Core versions before 2.16.0 are not supported.

### Python version compatibility

This collection is reliant on the [CrowdStrike FalconPy SDK](https://www.falconpy.io/) for its Python interface. A minimum Python version of `3.12` and FalconPy `1.6.6` or higher are required for this collection to function properly.

## Included content

### Roles

Offering pre-defined roles tailored for various platforms—including macOS, Linux, and Windows—this collection simplifies the installation, configuration, and removal processes for CrowdStrike's Falcon sensor.

#### Privilege Escalation Requirements

When using this collection, it's essential to understand how privilege escalation works. While our roles use privilege escalation internally, you must ensure that it is configured on the target hosts.

> [!IMPORTANT]
> Do not set `become: true` for the roles. Instead, make sure that the target hosts have privilege escalation (sudo/runas) configured and available. This will allow our roles to use privilege escalation internally.

*Please read each role's README to familiarize yourself with the role variables and other requirements.*

| Role Name | Documentation
| --------- | :-----------:
| crowdstrike.falcon.falcon_install | [README](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/roles/falcon_install/README.md)
| crowdstrike.falcon.falcon_configure | [README](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/roles/falcon_configure/README.md)
| crowdstrike.falcon.falcon_uninstall | [README](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/roles/falcon_uninstall/README.md)

<!--start collection content-->
### Modules

Name | Description
--- | ---
[crowdstrike.falcon.falconctl](https://crowdstrike.github.io/ansible_collection_falcon/falconctl_module.html)|Configure CrowdStrike Falcon Sensor (Linux)
[crowdstrike.falcon.falconctl_info](https://crowdstrike.github.io/ansible_collection_falcon/falconctl_info_module.html)|Get Values Associated with Falcon Sensor (Linux)
[crowdstrike.falcon.fctl_child_cid_info](https://crowdstrike.github.io/ansible_collection_falcon/fctl_child_cid_info_module.html)|Retrieve details about Flight Control child CIDs
[crowdstrike.falcon.alert](https://crowdstrike.github.io/ansible_collection_falcon/alert_module.html)|Manage Falcon alerts
[crowdstrike.falcon.alert_info](https://crowdstrike.github.io/ansible_collection_falcon/alert_info_module.html)|Get information about Falcon alerts
[crowdstrike.falcon.auth](https://crowdstrike.github.io/ansible_collection_falcon/auth_module.html)|Manage Authentication with Falcon API
[crowdstrike.falcon.case](https://crowdstrike.github.io/ansible_collection_falcon/case_module.html)|Create and update Falcon cases
[crowdstrike.falcon.case_info](https://crowdstrike.github.io/ansible_collection_falcon/case_info_module.html)|Get information about Falcon cases
[crowdstrike.falcon.certificate_exclusion](https://crowdstrike.github.io/ansible_collection_falcon/certificate_exclusion_module.html)|Manage Falcon certificate based exclusions
[crowdstrike.falcon.certificate_exclusion_info](https://crowdstrike.github.io/ansible_collection_falcon/certificate_exclusion_info_module.html)|Get information about Falcon certificate based exclusions
[crowdstrike.falcon.cid_info](https://crowdstrike.github.io/ansible_collection_falcon/cid_info_module.html)|Get CID with checksum
[crowdstrike.falcon.correlation_rule](https://crowdstrike.github.io/ansible_collection_falcon/correlation_rule_module.html)|Manage NG-SIEM correlation rules
[crowdstrike.falcon.correlation_rule_info](https://crowdstrike.github.io/ansible_collection_falcon/correlation_rule_info_module.html)|Get information about NG-SIEM correlation rules
[crowdstrike.falcon.custom_ioc](https://crowdstrike.github.io/ansible_collection_falcon/custom_ioc_module.html)|Manage Falcon custom IOCs
[crowdstrike.falcon.custom_ioc_info](https://crowdstrike.github.io/ansible_collection_falcon/custom_ioc_info_module.html)|Get information about Falcon custom IOCs
[crowdstrike.falcon.host_contain](https://crowdstrike.github.io/ansible_collection_falcon/host_contain_module.html)|Network contain hosts in Falcon
[crowdstrike.falcon.host_hide](https://crowdstrike.github.io/ansible_collection_falcon/host_hide_module.html)|Hide/Unhide hosts from the Falcon console. Preference should be given to using `Host Retention Policies` under `Host Management` in the Falcon console which provides more flexibility and customization for automatically hiding and deleting hosts instead.
[crowdstrike.falcon.host_info](https://crowdstrike.github.io/ansible_collection_falcon/host_info_module.html)|Get information about Falcon hosts
[crowdstrike.falcon.host_group](https://crowdstrike.github.io/ansible_collection_falcon/host_group_module.html)|Manage Falcon host groups
[crowdstrike.falcon.host_group_info](https://crowdstrike.github.io/ansible_collection_falcon/host_group_info_module.html)|Get information about Falcon host groups
[crowdstrike.falcon.hunting_rule_download](https://crowdstrike.github.io/ansible_collection_falcon/hunting_rule_download_module.html)|Download CrowdStrike Falcon Hunting rule archives
[crowdstrike.falcon.install_token_settings](https://crowdstrike.github.io/ansible_collection_falcon/install_token_settings_module.html)|Manage the installation token settings
[crowdstrike.falcon.install_token_settings_info](https://crowdstrike.github.io/ansible_collection_falcon/install_token_settings_info_module.html)|Get the installation token settings
[crowdstrike.falcon.intel_rule_download](https://crowdstrike.github.io/ansible_collection_falcon/intel_rule_download_module.html)|Download CrowdStrike Falcon Intel rule files
[crowdstrike.falcon.intel_rule_info](https://crowdstrike.github.io/ansible_collection_falcon/intel_rule_info_module.html)|Get information about CrowdStrike Falcon Intel rules
[crowdstrike.falcon.ioa_exclusion](https://crowdstrike.github.io/ansible_collection_falcon/ioa_exclusion_module.html)|Manage Falcon IOA exclusions
[crowdstrike.falcon.ioa_exclusion_info](https://crowdstrike.github.io/ansible_collection_falcon/ioa_exclusion_info_module.html)|Get information about Falcon IOA exclusions
[crowdstrike.falcon.ioa_rule_group](https://crowdstrike.github.io/ansible_collection_falcon/ioa_rule_group_module.html)|Manage Falcon custom IOA rule groups and their rules
[crowdstrike.falcon.ioa_rule_group_info](https://crowdstrike.github.io/ansible_collection_falcon/ioa_rule_group_info_module.html)|Get information about Falcon custom IOA rule groups
[crowdstrike.falcon.kernel_support_info](https://crowdstrike.github.io/ansible_collection_falcon/kernel_support_info_module.html)|Get information about kernels supported by the Falcon Sensor for Linux
[crowdstrike.falcon.ml_exclusion](https://crowdstrike.github.io/ansible_collection_falcon/ml_exclusion_module.html)|Manage Falcon machine learning exclusions
[crowdstrike.falcon.ml_exclusion_info](https://crowdstrike.github.io/ansible_collection_falcon/ml_exclusion_info_module.html)|Get information about Falcon machine learning exclusions
[crowdstrike.falcon.network_containment_allowlist_rule](https://crowdstrike.github.io/ansible_collection_falcon/network_containment_allowlist_rule_module.html)|Manage Falcon network containment allowlist rules
[crowdstrike.falcon.network_containment_allowlist_rule_info](https://crowdstrike.github.io/ansible_collection_falcon/network_containment_allowlist_rule_info_module.html)|Get information about Falcon network containment allowlist rules
[crowdstrike.falcon.ngsiem_data_connection](https://crowdstrike.github.io/ansible_collection_falcon/ngsiem_data_connection_module.html)|Manage NG-SIEM data connections
[crowdstrike.falcon.ngsiem_data_connection_info](https://crowdstrike.github.io/ansible_collection_falcon/ngsiem_data_connection_info_module.html)|Get information about NG-SIEM data connections
[crowdstrike.falcon.ngsiem_data_connector_info](https://crowdstrike.github.io/ansible_collection_falcon/ngsiem_data_connector_info_module.html)|Get information about available NG-SIEM data connectors
[crowdstrike.falcon.ngsiem_parser](https://crowdstrike.github.io/ansible_collection_falcon/ngsiem_parser_module.html)|Manage NG-SIEM parsers
[crowdstrike.falcon.ngsiem_parser_info](https://crowdstrike.github.io/ansible_collection_falcon/ngsiem_parser_info_module.html)|Get information about NG-SIEM parsers
[crowdstrike.falcon.ngsiem_search](https://crowdstrike.github.io/ansible_collection_falcon/ngsiem_search_module.html)|Execute CQL searches against Next-Gen SIEM repositories for incident response and threat hunting
[crowdstrike.falcon.prevention_policy](https://crowdstrike.github.io/ansible_collection_falcon/prevention_policy_module.html)|Manage Falcon prevention policies
[crowdstrike.falcon.prevention_policy_info](https://crowdstrike.github.io/ansible_collection_falcon/prevention_policy_info_module.html)|Get information about Falcon prevention policies
[crowdstrike.falcon.prevention_policy_precedence](https://crowdstrike.github.io/ansible_collection_falcon/prevention_policy_precedence_module.html)|Set the precedence of Falcon prevention policies
[crowdstrike.falcon.response_policy](https://crowdstrike.github.io/ansible_collection_falcon/response_policy_module.html)|Manage Falcon Real Time Response policies
[crowdstrike.falcon.response_policy_info](https://crowdstrike.github.io/ansible_collection_falcon/response_policy_info_module.html)|Get information about Falcon Real Time Response policies
[crowdstrike.falcon.response_policy_precedence](https://crowdstrike.github.io/ansible_collection_falcon/response_policy_precedence_module.html)|Set the precedence of Falcon Real Time Response policies
[crowdstrike.falcon.sensor_download](https://crowdstrike.github.io/ansible_collection_falcon/sensor_download_module.html)|Download Falcon Sensor Installer
[crowdstrike.falcon.sensor_download_info](https://crowdstrike.github.io/ansible_collection_falcon/sensor_download_info_module.html)|Get information about Falcon Sensor Installers
[crowdstrike.falcon.sensor_update_builds_info](https://crowdstrike.github.io/ansible_collection_falcon/sensor_update_builds_info_module.html)|Get a list of available sensor build versions
[crowdstrike.falcon.sensor_update_policy](https://crowdstrike.github.io/ansible_collection_falcon/sensor_update_policy_module.html)|Manage Falcon sensor update policies
[crowdstrike.falcon.sensor_update_policy_info](https://crowdstrike.github.io/ansible_collection_falcon/sensor_update_policy_info_module.html)|Get information about Falcon Update Sensor Policies
[crowdstrike.falcon.sensor_update_policy_precedence](https://crowdstrike.github.io/ansible_collection_falcon/sensor_update_policy_precedence_module.html)|Set the precedence of Falcon sensor update policies
[crowdstrike.falcon.sensor_visibility_exclusion](https://crowdstrike.github.io/ansible_collection_falcon/sensor_visibility_exclusion_module.html)|Manage Falcon sensor visibility exclusions
[crowdstrike.falcon.sensor_visibility_exclusion_info](https://crowdstrike.github.io/ansible_collection_falcon/sensor_visibility_exclusion_info_module.html)|Get information about Falcon sensor visibility exclusions
[crowdstrike.falcon.user](https://crowdstrike.github.io/ansible_collection_falcon/user_module.html)|Manage Falcon users
[crowdstrike.falcon.user_info](https://crowdstrike.github.io/ansible_collection_falcon/user_info_module.html)|Get information about Falcon users
[crowdstrike.falcon.user_role_info](https://crowdstrike.github.io/ansible_collection_falcon/user_role_info_module.html)|Get information about Falcon user roles

### Connection plugins

Name | Description
--- | ---
[crowdstrike.falcon.rtr](https://crowdstrike.github.io/ansible_collection_falcon/rtr_connection.html)|Run tasks on hosts through Falcon Real Time Response

### Inventory plugins

Name | Description
--- | ---
[crowdstrike.falcon.falcon_discover](https://crowdstrike.github.io/ansible_collection_falcon/falcon_discover_inventory.html)|Falcon Discover inventory source
[crowdstrike.falcon.falcon_hosts](https://crowdstrike.github.io/ansible_collection_falcon/falcon_hosts_inventory.html)|Falcon Hosts inventory source

### Lookup plugins

Name | Description
--- | ---
[crowdstrike.falcon.fctl_child_cids](https://crowdstrike.github.io/ansible_collection_falcon/fctl_child_cids_lookup.html)|Fetch Flight Control child CIDs
[crowdstrike.falcon.host_ids](https://crowdstrike.github.io/ansible_collection_falcon/host_ids_lookup.html)|Fetch host IDs in Falcon
[crowdstrike.falcon.maintenance_token](https://crowdstrike.github.io/ansible_collection_falcon/maintenance_token_lookup.html)|Fetch maintenance token
<!--end collection content-->

<!--start eda content-->
### Event sources

Ansible EDA (Event Driven Ansible) is a new way to connect to sources of events and act on those events using rulebooks. For more information, see the [EDA documentation](https://ansible.readthedocs.io/projects/rulebook/en/latest/introduction.html).

Name | Description
--- | ---
[crowdstrike.falcon.eventstream](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/docs/crowdstrike.falcon.eventstream.md) | Receive events from CrowdStrike Falcon Event Stream.

<!--end eda content-->

## Installation

### Installing the Collection from Ansible Galaxy

Before using this collection, you need to install it with the Ansible Galaxy command-line tool:

```terminal
ansible-galaxy collection install crowdstrike.falcon
```

You can also include the collection in a `requirements.yml` file and install it through `ansible-galaxy`, use the following format:

```yaml
---
collections:
  - crowdstrike.falcon
```

Then run:

```terminal
ansible-galaxy collection install -r requirements.yml
```

#### Additional notes

- **Upgrading the Collection**: Note that if you've installed the collection from Ansible Galaxy, it won't automatically update when you upgrade the `ansible` package. To manually upgrade to the latest version, use:

    ```terminal
    ansible-galaxy collection install crowdstrike.falcon --upgrade
    ```

- **Installing a Specific Version**: If you need to install a particular version of the collection (for example, to downgrade due to an issue), you can specify the version as follows:

    ```terminal
    ansible-galaxy collection install crowdstrike.falcon:==0.1.0
    ```

- See [using Ansible collections](https://docs.ansible.com/ansible/devel/user_guide/collections_using.html) for more details.

### Required Python dependencies

The Python module dependencies are not automatically handled by `ansible-galaxy`. To install these dependencies, you have the following options:

1. Install the CrowdStrike FalconPy package directly (version 1.6.6 or higher):

    ```terminal
    pip install 'crowdstrike-falconpy>=1.6.6' aiohttp
    ```

2. Alternatively, if you clone the repository, you can utilize the `requirements.txt` file to install all required packages:

    ```terminal
    pip install -r requirements.txt
    ```

## Authentication

To use this Ansible collection effectively, you'll need to authenticate with the CrowdStrike Falcon API. We've prepared a detailed guide
outlining the various authentication mechanisms supported. Check out the [Authentication Guide](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/docs/authentication.md) for step-by-step instructions.

## Use Cases

### Using the Built-In Roles

Install and configure the CrowdStrike Falcon Sensor at version N-2:

```yaml
- hosts: all
  vars:
    falcon_client_id: <FALCON_CLIENT_ID>
    falcon_client_secret: <FALCON_CLIENT_SECRET>
  roles:
  - role: crowdstrike.falcon.falcon_install
    vars:
      falcon_sensor_version_decrement: 2

  - role: crowdstrike.falcon.falcon_configure
    vars:
      # falcon_cid is autodetected using falcon_client_id|secret vars
      falcon_tags: 'falcon,example,tags'
```

Install the latest sensor and prepare golden image:

```yaml
- hosts: target-host
  vars:
    falcon_client_id: <FALCON_CLIENT_ID>
    falcon_client_secret: <FALCON_CLIENT_SECRET>
  roles:
  - role: crowdstrike.falcon.falcon_install

  - role: crowdstrike.falcon.falcon_configure
    vars:
      falcon_remove_aid: yes
```

### Using Modules and Plugins

```yaml
---
  - name: Get a list of the 2 latest Windows Sensor Installers
    crowdstrike.falcon.sensor_download_info:
      client_id: <FALCON_CLIENT_ID>
      client_secret: <FALCON_CLIENT_SECRET>
      cloud: us-2
      limit: 2
      filter: "platform_name:'windows'"
      sort: "version|desc"
    delegate_to: localhost

  - name: Get information about all Windows hosts (using host_ids lookup)
    crowdstrike.falcon.host_info:
      hosts: "{{ lookup('crowdstrike.falcon.host_ids', windows_host_filter) }}"
    vars:
      windows_host_filter: 'platform_name:"Windows"'
```

### Using Dynamic Inventories

Get detailed information for all Linux hosts in reduced functionality mode:

```yaml
# sample file: linux_rfm.falcon_hosts.yml
plugin: crowdstrike.falcon.falcon_hosts
filter: "platform_name:'Linux' + reduced_functionality_mode:'yes'"
```

Discover systems in your environment that don't have Falcon installed in the past day:

```yaml
# sample file: sketchy_hosts.falcon_discover.yml
plugin: crowdstrike.falcon.falcon_discover
filter: "entity_type:'unmanaged'+first_seen_timestamp:>'now-1d'"
```

### React to Security Events with the EDA Event Source

This example requires Ansible EDA to be installed. See the [Ansible Rulebook documentation](https://ansible.readthedocs.io/projects/rulebook/en/latest/getting_started.html) for more information.

```shell
ansible-rulebook -i inventory -r crowdstrike.falcon.event_stream_example -E FALCON_CLIENT_ID,FALCON_CLIENT_SECRET
```

## Testing

[![Ansible Lint](https://github.com/CrowdStrike/ansible_collection_falcon/actions/workflows/ansible-lint.yml/badge.svg)](https://github.com/CrowdStrike/ansible_collection_falcon/actions/workflows/ansible-lint.yml)
[![Ansible Test](https://github.com/CrowdStrike/ansible_collection_falcon/actions/workflows/ansible-test.yml/badge.svg)](https://github.com/CrowdStrike/ansible_collection_falcon/actions/workflows/ansible-test.yml)
[![YAML Lint](https://github.com/CrowdStrike/ansible_collection_falcon/actions/workflows/yamllint.yml/badge.svg)](https://github.com/CrowdStrike/ansible_collection_falcon/actions/workflows/yamllint.yml)
[![Python Lint](https://github.com/CrowdStrike/ansible_collection_falcon/actions/workflows/linting.yml/badge.svg)](https://github.com/CrowdStrike/ansible_collection_falcon/actions/workflows/linting.yml)
[![Molecule](https://github.com/CrowdStrike/ansible_collection_falcon/actions/workflows/molecule.yml/badge.svg)](https://github.com/CrowdStrike/ansible_collection_falcon/actions/workflows/molecule.yml)

CI runs on every pull request and does not use Falcon API credentials:

- `ansible-test sanity` and `ansible-test units` on several ansible-core versions, from the oldest supported (2.16) to `devel`
- A Python 2.7 compile check for the modules that run on managed nodes (`falconctl`, `falconctl_info`)
- Molecule scenarios for the Linux side of the `falcon_install`, `falcon_configure` and `falcon_uninstall` roles, on Ubuntu 24.04 and Rocky Linux 9
- `ansible-lint`, `yamllint`, and Python linting

[tests/README.md](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/tests/README.md) tells you how to write and run the unit tests and the live integration tests for the modules, lookups and inventory plugins, and what tests a pull request must include.

The molecule scenarios are in `extensions/molecule`. Each one starts a systemd container, builds a dummy `falcon-sensor` package that holds a stub `falconctl`, and runs a role against it, so no sensor or credentials are needed. To run a scenario locally you need Docker, and the checkout must be in an `ansible_collections/crowdstrike/falcon` directory. Set `ANSIBLE_COLLECTIONS_PATH` to the directory that holds `ansible_collections`:

```shell
uv run --with ansible-core ansible-galaxy collection install -r tests/requirements.yml -p "$ANSIBLE_COLLECTIONS_PATH"
FALCON_TEST_DISTRO=rocky9 uv run --with ansible-core --with molecule --with docker molecule test -s configure
```

Tests that need a Falcon tenant run locally with your own API credentials. The live tests for the API modules, lookups and inventory plugins are in `tests/integration/targets`. They make throwaway `ansible-int-*` objects and delete them at the end, and they never act on a real host. See [tests/README.md](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/tests/README.md#integration-tests) for how to run them.

## Contributing

If you want to develop new content or improve on this collection, please open an issue or create a pull request.
All contributions are welcome!

As of release > 3.2.18, we will now be following Ansible's development patterns for implementing Ansible's changelog fragments. This will require a changelog fragment to any PR that is not documentation or trivial. Most changelog entries will
likely be `bugfixes` or `minor_changes`. Please refer to the documentation for [Ansible's changelog fragments](https://docs.ansible.com/ansible/devel/community/development_process.html#creating-changelog-fragments) to learn more.

## Support

As Red Hat Ansible Certified Content, this collection is entitled to support through the Ansible Automation Platform (AAP) using the **Create issue** button on the top right corner. If a support case cannot be opened with Red Hat and the collection has been obtained either from Galaxy or GitHub, there may be community help available on the [Ansible Forum](https://forum.ansible.com/).

CrowdStrike Ansible Collection is a community-driven, open source project aimed at simplifying the integration and utilization of CrowdStrike's Falcon platform with Ansible automation. While not an official CrowdStrike product, the CrowdStrike Ansible Collection is maintained by CrowdStrike and supported in collaboration with the open source developer community.

For additional information, please refer to the [SUPPORT.md](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/SUPPORT.md) file.

## Release Notes

See the [CHANGELOG.rst](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/CHANGELOG.rst) for a history of notable changes to this collection.

## Related information

- [Ansible Collection Overview](https://github.com/ansible-collections/overview)
- [Ansible User Guide](https://docs.ansible.com/ansible/latest/user_guide/index.html)
- [Ansible Using Collections](https://docs.ansible.com/ansible/latest/user_guide/collections_using.html)
- [Ansible Community Code of Conduct](https://docs.ansible.com/ansible/latest/community/code_of_conduct.html)
- [Ansible Rulebook Introduction](https://ansible.readthedocs.io/projects/rulebook/en/latest/getting_started.html)
- [Event Driven Ansible Introduction](https://www.ansible.com/blog/getting-started-with-event-driven-ansible)
- [CrowdStrike FalconPy SDK](https://www.falconpy.io/)

## License Information

See the [LICENSE](https://github.com/CrowdStrike/ansible_collection_falcon/blob/main/LICENSE) for more information.
