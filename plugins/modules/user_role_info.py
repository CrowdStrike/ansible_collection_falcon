#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: user_role_info

short_description: Get information about Falcon user roles

version_added: "4.17.0"

description:
  - Returns details of the Falcon user roles that can be granted in the CID of the API credentials.
  - Gets user roles by ID, or returns every user role.
  - The result has both the default roles of Falcon and the custom roles of that CID.

options:
  ids:
    description:
      - The IDs of the user roles to get.
      - An empty list returns no user roles.
      - The IDs are case-sensitive, for example C(falconhost_read_only).
        The module strips each ID and puts the 32-character hexadecimal IDs of custom roles in lower case.
      - The module fails when an ID does not exist. Then it gets no user roles.
      - The user roles are returned in the order of the IDs.
    type: list
    elements: str

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.read_only

seealso:
  - name: User Management API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/user-management

requirements:
  - User Management [B(READ)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Get all user roles
  crowdstrike.falcon.user_role_info:

- name: Get user roles by ID
  crowdstrike.falcon.user_role_info:
    ids:
      - falconhost_read_only
      - help_desk

- name: Get the custom user roles
  crowdstrike.falcon.user_role_info:
  register: role_info

- name: Show the custom user roles
  ansible.builtin.debug:
    msg: "{{ role_info.user_roles | selectattr('type', '==', 'custom') | list }}"

- name: Get all user roles to find a role ID by its display name
  crowdstrike.falcon.user_role_info:
  register: role_info

- name: Show the ID of a user role
  ansible.builtin.debug:
    msg: >-
      {{ role_info.user_roles | selectattr('display_name', '==', 'Falcon Analyst - Read Only')
      | map(attribute='id') | first }}
"""

RETURN = r"""
user_roles:
  description:
    - The user roles of the CID of the API credentials, or the user roles of the IDs in the order of I(ids).
    - Without I(ids), the order is the order of the API, which is not fixed.
    - An empty list when I(ids) is an empty list.
  type: list
  elements: dict
  returned: success
  contains:
    id:
      description:
        - The ID of the user role.
        - A readable name for a default role, and 32 hexadecimal characters for a custom role.
      type: str
      returned: success
      sample: "help_desk"
    display_name:
      description: The name of the user role in the Falcon console.
      type: str
      returned: success
      sample: "Help Desk Analyst"
    description:
      description: The description of the user role.
      type: str
      returned: success
      sample: "View detections, host management, installation tokens, prevention policies, file exclusions, sensor update policies, and dashboards."
    type:
      description: C(default) for a role of Falcon, C(custom) for a role made in the CID.
      type: str
      returned: success
      sample: "default"
    is_global:
      description: C(true) for the default roles of Falcon, C(false) for custom roles.
      type: bool
      returned: success
      sample: true
    cid:
      description: The CID of a custom role.
      type: str
      returned: when the role is a custom role
      sample: "0123456789abcdef0123456789abcdef"
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    call_with_retries,
    check_falconpy_version,
    check_status,
    normalize_ids,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import UserManagement

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The most IDs that one get call takes.
MAX_IDS = 5000

USER_ROLE_INFO_ARGS = {
    "ids": {"type": "list", "elements": "str", "required": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(USER_ROLE_INFO_ARGS)

    return args


def validate_params(module):
    """Validate and normalize the options before any API call."""
    ids = module.params["ids"]
    if ids is not None and any(not (role_id or "").strip() for role_id in ids):
        module.fail_json(msg="Parameter 'ids' must not contain an empty ID")
    module.params["ids"] = normalize_ids(ids)


def get_roles(module, result, falcon, ids):
    """Get the user roles of the IDs, in chunks of MAX_IDS."""
    roles = []
    for start in range(0, len(ids), MAX_IDS):
        api_result = call_with_retries(falcon.get_roles_mssp, ids=ids[start:start + MAX_IDS])
        check_status(module, result, api_result, "getting user roles", ok_statuses=(200,))
        roles.extend(api_result["body"].get("resources") or [])

    return roles


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    validate_params(module)

    result = {"changed": False, "user_roles": []}

    ids = module.params["ids"]
    # An empty list from a playbook means "no IDs", not "all roles".
    # Exit before authenticate(), so that it makes no token request.
    if ids is not None and not ids:
        module.exit_json(**result)

    falcon = authenticate(module, UserManagement)

    try:
        api_result = call_with_retries(falcon.query_roles)
        check_status(module, result, api_result, "querying user roles", ok_statuses=(200,))
        known = api_result["body"].get("resources") or []

        if ids is None:
            wanted = known
        else:
            # The get call fails with a 500 for any unknown ID, so check the IDs first.
            known_set = set(known)
            missing = [role_id for role_id in ids if role_id not in known_set]
            if missing:
                module.fail_json(msg=f"User role not found: {', '.join(missing)}", **result)
            wanted = ids

        roles = get_roles(module, result, falcon, wanted) if wanted else []

        if ids is not None:
            position = {role_id: index for index, role_id in enumerate(ids)}
            roles.sort(key=lambda role: position.get(role.get("id"), len(ids)))

        result["user_roles"] = roles

    except Exception as e:
        module.fail_json(
            msg=f"An error occurred while getting user roles: {e}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
