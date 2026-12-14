#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2025, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: host_group

short_description: Manage Falcon host groups

version_added: "4.10.0"

description:
  - Create, update, delete, and manage Falcon host groups.
  - Supports static, dynamic, and staticByID group types.
  - Can manage host group membership by adding or removing hosts, or by setting the exact
    list of hosts.
  - Provides idempotent operations that only make changes when necessary.

options:
  state:
    description:
      - The desired state of the host group.
      - C(present) ensures the host group exists with the specified configuration.
      - C(absent) ensures the host group does not exist.
    type: str
    choices: ["present", "absent"]
    default: present
  name:
    description:
      - The name of the host group.
      - Required when I(state=present) and creating a new group.
      - Can be used for I(state=absent) to delete by name (supports true idempotency).
      - Cannot be used to rename existing groups (use I(group_id) to identify the group).
      - The name match is not case-sensitive, because the API does not allow two groups
        whose names differ only in case. If the case of an existing group name is
        different, I(state=present) changes the name to the case given here.
    type: str
    required: false
  group_id:
    description:
      - The ID of an existing host group.
      - The ID is compared without regard to case.
      - Can be used with I(state=absent) for deletion by ID.
      - If provided with I(state=present), the module will update the existing group.
      - "B(Note): Either I(name) or I(group_id) is required for I(state=absent)."
      - The alias I(host_group) is the name of this option before version 4.16.0.
    type: str
    required: false
    aliases:
      - host_group
    version_added: "4.16.0"
  description:
    description:
      - A description for the host group.
      - Only used when I(state=present).
    type: str
    required: false
  group_type:
    description:
      - The type of host group to create or validate.
      - C(static) groups contain manually assigned hosts.
      - C(dynamic) groups automatically include hosts based on assignment rules.
      - C(staticByID) groups contain hosts assigned by their device IDs.
      - Cannot be changed after group creation.
    type: str
    choices: ["static", "dynamic", "staticByID"]
    default: static
  assignment_rule:
    description:
      - FQL (Falcon Query Language) filter for dynamic group membership.
      - Required when I(group_type=dynamic).
      - Ignored for static and staticByID groups.
      - "Examples: C(platform_name:'Linux'), C(tags:'production'+os_version:'*Server*')."
    type: str
    required: false
  hosts:
    description:
      - List of host IDs (AIDs) of the host group.
      - The IDs are compared without regard to case. An ID that is in the list more than once
        counts once.
      - Without I(host_action), the module adds the hosts that are not in the group yet. With
        I(purge_hosts=true), it also removes the hosts of the group that are not in the list.
      - With I(host_action), the module adds or removes the hosts in the list.
      - The module reads the current hosts of the group first, and adds or removes only the
        hosts that need a change, so a second run reports no change.
      - The API does not add a host ID that does not exist, and it does not report an error.
        Then the module reports a change on each run.
      - When not set, the module does not change the hosts of the group.
      - Ignored with I(state=absent).
    type: list
    elements: str
    required: false
  purge_hosts:
    description:
      - If I(purge_hosts=true) and I(hosts) is set, the module removes the hosts of the group
        that are not in I(hosts).
      - If I(hosts) is not set, the module does not change the hosts, even if I(purge_hosts=true).
      - With I(hosts=[]) and I(purge_hosts=true), the module removes all the hosts of the group.
      - Mutually exclusive with I(host_action).
    type: bool
    default: false
    version_added: "4.16.0"
  host_action:
    description:
      - The action to perform with the hosts specified in I(hosts).
      - C(add) adds hosts to the group. Without this option, I(hosts) also adds the hosts.
      - C(remove) removes hosts from the group.
      - Requires I(hosts) to be specified, with at least one host.
      - Mutually exclusive with I(purge_hosts).
    type: str
    choices: ["add", "remove"]
    required: false

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

seealso:
  - module: crowdstrike.falcon.host_group_info
    description: Get information about Falcon host groups.
  - module: crowdstrike.falcon.prevention_policy
    description: Manage Falcon prevention policies.
  - module: crowdstrike.falcon.response_policy
    description: Manage Falcon Real Time Response policies.
  - module: crowdstrike.falcon.sensor_update_policy
    description: Manage Falcon sensor update policies.
  - name: Host Group API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/host-group

notes:
  - B(Idempotency:) This module is idempotent and will only make changes when the
    current state differs from the desired state.
  - B(Group Types:) The group type cannot be changed after creation. To change
    a group's type, delete the existing group and create a new one.
  - B(Dynamic Groups:) Assignment rules for dynamic groups are evaluated by
    CrowdStrike's backend and may take some time to reflect membership changes.
  - B(Host Management:) Host changes are made after the group is created or updated.
    Use I(hosts) with static and staticByID groups. The assignment rule of a dynamic group
    selects its hosts.

requirements:
  - Host Groups [B(READ), B(WRITE)] API scope

author:
  - Carlos Matos (@carlosmmatos)
"""

EXAMPLES = r"""
# PRIMARY WORKFLOW: Name-based Operations

- name: Create a static host group using names (recommended)
  crowdstrike.falcon.host_group:
    name: "Web Servers"
    description: "All web server hosts in the environment"
    group_type: static

- name: Create a dynamic host group with assignment rules
  crowdstrike.falcon.host_group:
    name: "Linux Production Hosts"
    description: "All Linux hosts with production tags"
    group_type: dynamic
    assignment_rule: "platform_name:'Linux'+tags:'production'"

- name: Create a staticByID host group for device ID management
  crowdstrike.falcon.host_group:
    name: "Critical Infrastructure"
    description: "Manually assigned critical infrastructure hosts"
    group_type: staticByID

- name: Update an existing group using name (detects changes automatically)
  crowdstrike.falcon.host_group:
    name: "Web Servers"
    description: "Updated description for all web server hosts"

- name: Update dynamic group assignment rule using name
  crowdstrike.falcon.host_group:
    name: "Linux Production Hosts"
    assignment_rule: "platform_name:'Linux'+(tags:'production'+tags:'web')"

- name: Delete a host group using name (true idempotency - recommended)
  crowdstrike.falcon.host_group:
    name: "Web Servers"
    state: absent

# TRUE IDEMPOTENCY PATTERN: Same Task Definition for Entire Lifecycle

- name: Manage host group lifecycle with identical task definition
  crowdstrike.falcon.host_group:
    name: "Application Servers"
    description: "All application server hosts"
    group_type: static
    state: "{{ desired_state }}"  # 'present' for create/update, 'absent' for delete

- name: Complete dynamic group lifecycle example
  crowdstrike.falcon.host_group:
    name: "Windows Domain Controllers"
    description: "All Windows domain controller hosts"
    group_type: dynamic
    assignment_rule: "platform_name:'Windows'+tags:'domain-controller'"
    state: "{{ lifecycle_state | default('present') }}"

# HOST MANAGEMENT: Adding and Removing Hosts from Groups

- name: Create group first, then manage hosts using returned ID
  crowdstrike.falcon.host_group:
    name: "Database Servers"
    description: "All database server hosts"
    group_type: static
  register: db_group_result

- name: Add hosts to the database group
  crowdstrike.falcon.host_group:
    group_id: "{{ db_group_result.host_group.id }}"
    hosts:
      - "15dbb9d8f06b45fe9f61eb46e829d986"
      - "2ae94761f78e4a6d9e2f8b5c4d1a7b3e"

- name: Set the exact hosts of the group and remove the others
  crowdstrike.falcon.host_group:
    group_id: "{{ db_group_result.host_group.id }}"
    hosts:
      - "15dbb9d8f06b45fe9f61eb46e829d986"
    purge_hosts: true

- name: Remove specific hosts from the group
  crowdstrike.falcon.host_group:
    group_id: "{{ db_group_result.host_group.id }}"
    hosts:
      - "15dbb9d8f06b45fe9f61eb46e829d986"
    host_action: remove

# DYNAMIC HOST MANAGEMENT: Using host_ids Lookup Plugin

- name: Create group and populate with Windows hosts dynamically
  crowdstrike.falcon.host_group:
    name: "Windows Production Servers"
    description: "All Windows hosts in production environment"
    group_type: static
    hosts: "{{ lookup('crowdstrike.falcon.host_ids', 'platform_name:\"Windows\"+tags:\"production\"') }}"

# ID-BASED OPERATIONS: When Working with Existing Groups

- name: Update existing group using ID (when you have the group ID)
  crowdstrike.falcon.host_group:
    group_id: "a1b2c3d4e5f6789012345678901234ab"
    description: "Updated description using group ID"

- name: Delete a host group using ID (legacy approach)
  crowdstrike.falcon.host_group:
    group_id: "a1b2c3d4e5f6789012345678901234ab"
    state: absent

# ADVANCED PATTERNS: Complex Assignment Rules and Error Handling

- name: Create dynamic group with complex FQL assignment rule
  crowdstrike.falcon.host_group:
    name: "High-Risk Linux Servers"
    description: "Linux servers requiring enhanced monitoring"
    group_type: dynamic
    assignment_rule: "platform_name:'Linux'+(tags:'production'+tags:'database'+!tags:'patched')"

- name: Conditional group management with error handling
  crowdstrike.falcon.host_group:
    name: "{{ group_name }}"
    description: "{{ group_description | default('Managed by Ansible') }}"
    group_type: "{{ group_type | default('static') }}"
    assignment_rule: "{{ assignment_rule | default(omit) }}"
    state: present
  register: group_result
  failed_when: false  # Handle errors gracefully

- name: Verify group creation succeeded before proceeding
  ansible.builtin.assert:
    that:
      - group_result is succeeded
      - group_result.host_group.name == group_name
    fail_msg: "Failed to create or update host group {{ group_name }}"
"""

RETURN = r"""
host_group:
  description:
    - Information about the host group that was created, updated, or managed.
  type: dict
  returned: when state=present
  contains:
    id:
      description: The unique identifier of the host group.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    name:
      description: The name of the host group.
      type: str
      returned: success
      sample: "Web Servers"
    description:
      description: The description of the host group.
      type: str
      returned: success
      sample: "All web server hosts"
    group_type:
      description: The type of host group (static, dynamic, or staticByID).
      type: str
      returned: success
      sample: "static"
    assignment_rule:
      description: The assignment rule for dynamic groups.
      type: str
      returned: when group_type=dynamic
      sample: "platform_name:'Linux'+tags:'production'"
    created_by:
      description: The user who created the host group.
      type: str
      returned: success
      sample: "user@example.com"
    created_timestamp:
      description: The timestamp when the host group was created.
      type: str
      returned: success
      sample: "2024-01-15T10:30:00.000000Z"
    modified_by:
      description: The user who last modified the host group.
      type: str
      returned: success
      sample: "admin@example.com"
    modified_timestamp:
      description: The timestamp when the host group was last modified.
      type: str
      returned: success
      sample: "2024-02-01T14:22:30.000000Z"
action_results:
  description:
    - Results of host management actions (add/remove hosts).
  type: dict
  returned: when hosts changes the hosts of the group
  contains:
    successful_hosts:
      description:
        - List of host IDs that the module sent to add or remove, with no error from the API.
        - In check mode, the host IDs that the module would add or remove.
      type: list
      returned: success
      elements: str
      sample: ["d78cd791785442a98ec75249d8c385dd"]
    failed_hosts:
      description:
        - The errors that the API returned with a successful host action.
        - When a host action fails, the module fails.
      type: list
      returned: success
      elements: dict
      contains:
        code:
          description: The error code returned by the API.
          type: int
          returned: success
          sample: 404
        message:
          description: The error message returned by the API.
          type: str
          returned: success
          sample: "Host not found"
"""

import traceback

from ansible.module_utils.basic import AnsibleModule, missing_required_lib
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
    escape_fql_value,
    find_by_exact_name,
    get_one_by_id,
    handle_return_errors,
    normalize_id_params,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.diff_utils import (
    diff_view,
    set_diff,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.host_group_utils import (
    group_member_ids,
    membership_changes,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import HostGroup

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

HOST_GROUP_ARGS = {
    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
    "name": {"type": "str", "required": False},
    "group_id": {"type": "str", "required": False, "aliases": ["host_group"]},
    "description": {"type": "str", "required": False},
    "group_type": {
        "type": "str",
        "choices": ["static", "dynamic", "staticByID"],
        "default": "static",
    },
    "assignment_rule": {"type": "str", "required": False},
    "hosts": {"type": "list", "elements": "str", "required": False},
    "purge_hosts": {"type": "bool", "default": False},
    "host_action": {"type": "str", "choices": ["add", "remove"], "required": False},
}

# The diff keys and the host group fields that they show.
DIFF_FIELDS = {
    "name": "name",
    "description": "description",
    "group_type": "group_type",
    "assignment_rule": "assignment_rule",
}

# The name filter can match more than one group, so the search asks for
# several and keeps the one with the requested name.
NAME_SEARCH_LIMIT = 100


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(HOST_GROUP_ARGS)

    return args


def validate_params(module):
    """Validate module parameters."""
    state = module.params["state"]
    name = module.params.get("name")
    group_id = module.params.get("group_id")
    group_type = module.params["group_type"]
    assignment_rule = module.params.get("assignment_rule")
    hosts = module.params.get("hosts")
    host_action = module.params.get("host_action")

    # Validate required parameters for different states
    if state == "present":
        if not group_id and not name:
            module.fail_json(
                msg="Either 'name' (for new groups) or 'group_id' (for existing groups) is required when state=present"
            )
    elif state == "absent":
        if not group_id and not name:
            module.fail_json(
                msg="Either 'group_id' or 'name' is required when state=absent"
            )

    # Validate dynamic group requirements
    if group_type == "dynamic" and state == "present" and not assignment_rule:
        module.fail_json(
            msg="Parameter 'assignment_rule' is required when group_type=dynamic"
        )

    # Validate host action parameters
    if host_action and not hosts:
        module.fail_json(
            msg="Parameter 'hosts' is required when 'host_action' is specified"
        )

    if hosts is not None and not all(hosts):
        module.fail_json(msg="Parameter 'hosts' must not contain an empty ID")

    # Only purge_hosts=true conflicts: false is the default.
    if host_action and module.params["purge_hosts"]:
        module.fail_json(msg="Parameters are mutually exclusive: purge_hosts, host_action")


def get_existing_group(falcon, module, result, host_group_id):
    """Get an existing host group by ID, or None when it does not exist."""
    return get_one_by_id(module, result, falcon.get_host_groups, "host group", ids=[host_group_id])


def find_group_by_name(falcon, module, result, name):
    """Find a host group by name.

    The API name filter only matches the lowercase form of a name, so the
    search uses the lowercase name. The API does not allow two groups whose
    names differ only in case, so the match is not case-sensitive.
    """
    return find_by_exact_name(
        module,
        result,
        falcon.query_combined_host_groups,
        f"name:'{escape_fql_value(name.lower())}'",
        name,
        label="host group",
        page_size=NAME_SEARCH_LIMIT,
        casefold=True,
    )


def create_host_group(falcon, module):
    """Create a new host group."""
    params = {
        "name": module.params["name"],
        "group_type": module.params["group_type"],
    }

    if module.params.get("description"):
        params["description"] = module.params["description"]

    if module.params.get("assignment_rule"):
        params["assignment_rule"] = module.params["assignment_rule"]

    return falcon.create_host_groups(**params)


def update_host_group(falcon, module, group_id):
    """Update an existing host group."""
    params = {
        "id": group_id,
    }

    # Only include parameters that should be updated
    if module.params.get("name"):
        params["name"] = module.params["name"]

    if module.params.get("description") is not None:
        params["description"] = module.params["description"]

    if module.params.get("assignment_rule") is not None:
        params["assignment_rule"] = module.params["assignment_rule"]

    return falcon.update_host_groups(**params)


def delete_host_group(falcon, host_group_id):
    """Delete a host group."""
    return falcon.delete_host_groups(ids=[host_group_id])


def host_changes(falcon, module, result, current_group):
    """Return the current host IDs and the sorted host IDs to add and to remove.

    A group that does not exist yet has no hosts, so there is no read.
    """
    if module.params["hosts"] is None:
        return set(), ([], [])
    current = group_member_ids(module, result, falcon, current_group["id"]) if current_group else set()
    changes = membership_changes(
        module.params["hosts"],
        current,
        action=module.params["host_action"],
        purge=module.params["purge_hosts"],
    )
    return current, changes


def change_hosts(falcon, module, result, group_id, changes):
    """Remove, then add hosts of a group, with one call for each action.

    changes is the tuple of the sorted host IDs to add and to remove.
    Returns the action_results value. The module fails when a call fails.
    """
    to_add, to_remove = changes
    successful_hosts = []
    failed_hosts = []
    for action, host_ids in (("remove", to_remove), ("add", to_add)):
        if not host_ids:
            continue
        quoted_ids = '","'.join(host_ids)
        # Set before the call: a call that fails or raises can still change the group.
        result["changed"] = True
        api_result = falcon.perform_group_action(
            action_name=f"{action}-hosts", ids=[group_id], filter=f'device_id:["{quoted_ids}"]'
        )
        if api_result["status_code"] != 200:
            result["action_results"] = {"successful_hosts": successful_hosts, "failed_hosts": failed_hosts}
            handle_return_errors(module, result, api_result, f"trying to {action} hosts")
        successful_hosts.extend(host_ids)
        for error in (api_result.get("body") or {}).get("errors") or []:
            failed_hosts.append(
                {
                    "code": error.get("code", 0),
                    "message": error.get("message", "Unknown error"),
                }
            )
    return {"successful_hosts": successful_hosts, "failed_hosts": failed_hosts}


def hosts_view(module, view, hosts):
    """Add the hosts key to a diff view when hosts is set."""
    if module.params["hosts"] is not None:
        view = dict(view, hosts=sorted(hosts))
    return view


def group_needs_update(current_group, module):
    """Check if the current group needs to be updated based on module parameters."""
    needs_update = False

    # Check name (only if provided and different)
    if module.params.get("name") and current_group.get("name") != module.params["name"]:
        needs_update = True

    # Check description (only if provided and different)
    if (
        module.params.get("description") is not None
        and current_group.get("description") != module.params["description"]
    ):
        needs_update = True

    # Check assignment_rule for dynamic groups (only if provided and different)
    if (
        module.params.get("assignment_rule") is not None
        and current_group.get("assignment_rule") != module.params["assignment_rule"]
    ):
        needs_update = True

    return needs_update


def planned_view(module, current_group):
    """Return the diff view of the group after the planned create or update."""
    params = module.params
    if current_group is None:
        # create_host_group() sends only the values that are set and not empty.
        overrides = {
            "name": params["name"],
            "group_type": params["group_type"],
            "description": params.get("description") or None,
            "assignment_rule": params.get("assignment_rule") or None,
        }
    else:
        overrides = {
            "name": params.get("name") or None,
            "description": params.get("description"),
            "assignment_rule": params.get("assignment_rule"),
        }
    return diff_view(current_group, DIFF_FIELDS, overrides)


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
    )

    if not HAS_FALCONPY:
        module.fail_json(
            msg=missing_required_lib("falconpy"), exception=FALCONPY_IMPORT_ERROR
        )

    check_falconpy_version(module)
    normalize_id_params(module, "group_id", "hosts")
    validate_params(module)

    state = module.params["state"]
    group_id = module.params.get("group_id")
    name = module.params.get("name")

    result = dict(
        changed=False,
    )

    falcon = authenticate(module, HostGroup)

    try:
        if state == "present":
            current_group = None

            # Find existing group
            if group_id:
                current_group = get_existing_group(falcon, module, result, group_id)
                if not current_group:
                    module.fail_json(msg=f"Host group with ID '{group_id}' not found")
            elif name:
                current_group = find_group_by_name(falcon, module, result, name)

            current_hosts, changes = host_changes(falcon, module, result, current_group)
            hosts_change = bool(changes[0] or changes[1])
            after_hosts = (current_hosts - set(changes[1])) | set(changes[0])

            if current_group:
                # Update existing group if needed
                needs_update = group_needs_update(current_group, module)
                if needs_update or hosts_change:
                    set_diff(
                        module,
                        result,
                        hosts_view(module, diff_view(current_group, DIFF_FIELDS), current_hosts),
                        hosts_view(module, planned_view(module, current_group), after_hosts),
                    )
                if module.check_mode:
                    result["changed"] = needs_update or hosts_change
                    result["host_group"] = current_group
                elif needs_update:
                    update_result = update_host_group(
                        falcon, module, current_group["id"]
                    )
                    if update_result["status_code"] != 200:
                        handle_return_errors(module, result, update_result)
                    result["changed"] = True

                    # Get updated group info
                    updated_group = get_existing_group(falcon, module, result, current_group["id"])
                    result["host_group"] = (
                        updated_group if updated_group else current_group
                    )
                else:
                    result["host_group"] = current_group

                # Add and remove only the hosts that need a change
                if hosts_change:
                    if module.check_mode:
                        result["action_results"] = {
                            "successful_hosts": changes[1] + changes[0],
                            "failed_hosts": [],
                        }
                    else:
                        result["action_results"] = change_hosts(
                            falcon, module, result, current_group["id"], changes
                        )

            elif module.check_mode:
                result["changed"] = True
                set_diff(module, result, {}, hosts_view(module, planned_view(module, None), after_hosts))
                if hosts_change:
                    result["action_results"] = {"successful_hosts": changes[0], "failed_hosts": []}

            else:
                # Create new group
                set_diff(module, result, {}, hosts_view(module, planned_view(module, None), after_hosts))
                create_result = create_host_group(falcon, module)
                if create_result["status_code"] != 201:
                    handle_return_errors(module, result, create_result)

                if create_result["body"]["resources"]:
                    new_group_id = create_result["body"]["resources"][0]["id"]
                    result["host_group"] = create_result["body"]["resources"][0]
                    result["changed"] = True

                    # A new group has no hosts, so add all of them
                    if hosts_change:
                        result["action_results"] = change_hosts(
                            falcon, module, result, new_group_id, changes
                        )

        elif state == "absent":
            current_group = None

            # Find existing group by ID or name
            if group_id:
                current_group = get_existing_group(falcon, module, result, group_id)
                if not current_group:
                    module.fail_json(msg=f"Host group with ID '{group_id}' not found")
            elif name:
                current_group = find_group_by_name(falcon, module, result, name)

            if current_group:
                set_diff(module, result, diff_view(current_group, DIFF_FIELDS), {})
                if module.check_mode:
                    result["changed"] = True
                    module.exit_json(**result)

                # Delete the group
                delete_result = delete_host_group(falcon, current_group["id"])
                if delete_result["status_code"] != 200:
                    handle_return_errors(module, result, delete_result)
                result["changed"] = True

    except Exception as e:
        module.fail_json(
            msg=f"An error occurred while managing the host group: {str(e)}", **result
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
