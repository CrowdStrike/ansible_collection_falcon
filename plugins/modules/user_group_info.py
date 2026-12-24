#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: user_group_info

short_description: Get information about Flight Control user groups

version_added: "4.17.0"

description:
  - Returns details of Falcon Flight Control user groups, with the UUIDs of their members.
  - Gets user groups by ID, or by exact name.
  - With no option, returns every user group of the CID.

options:
  user_group_ids:
    description:
      - The IDs of the user groups to get.
      - The IDs are compared without regard to case. Each ID is sent once.
      - An empty list returns no user groups.
      - The module fails when an ID does not exist. The API then returns no group of the request.
      - Mutually exclusive with I(name) and I(sort).
    type: list
    elements: str
  name:
    description:
      - The name of the user group to get.
      - The name must match exactly, with the same case. The API has no wildcard search.
      - Leading and trailing spaces are stripped before the search.
      - Returns one user group, or no user group when no group has this name.
      - Must not be empty.
      - Mutually exclusive with I(user_group_ids).
    type: str
  sort:
    description:
      - The property and direction to sort the results by.
      - When not set, the API sorts by C(name.asc).
      - Mutually exclusive with I(user_group_ids).
    type: str
    choices:
      - name.asc
      - name.desc
      - last_modified_timestamp.asc
      - last_modified_timestamp.desc

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.read_only

seealso:
  - module: crowdstrike.falcon.user_group
    description: Create, update and delete Flight Control user groups.
  - module: crowdstrike.falcon.user_info
    description: Get information about Falcon users.
  - name: Flight Control API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/flight-control

requirements:
  - Flight Control [B(READ)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Get all user groups
  crowdstrike.falcon.user_group_info:

- name: Get user groups by ID
  crowdstrike.falcon.user_group_info:
    user_group_ids:
      - "0123456789abcdef0123456789abcdef"

- name: Get a user group by name
  crowdstrike.falcon.user_group_info:
    name: ansible-example-group

- name: Get all user groups, last changed first
  crowdstrike.falcon.user_group_info:
    sort: last_modified_timestamp.desc
"""

RETURN = r"""
user_groups:
  description:
    - The user groups that match the IDs or the name.
    - For I(user_group_ids), in the order of the request. For a search, in the order of the search.
    - An empty list when nothing matches.
  type: list
  elements: dict
  returned: success
  contains:
    user_group_id:
      description: The ID of the user group.
      type: str
      returned: success
      sample: "0123456789abcdef0123456789abcdef"
    cid:
      description: The CID of the user group.
      type: str
      returned: success
      sample: "1234567890abcdef1234567890abcdef"
    name:
      description: The name of the user group.
      type: str
      returned: success
      sample: "ansible-example-group"
    description:
      description: The description of the user group. An empty string when it has none.
      type: str
      returned: success
      sample: "An example user group"
    user_uuids:
      description: The UUIDs of the users in the group, sorted. An empty list when it has none.
      type: list
      elements: str
      returned: success
      sample:
        - "00000000-0000-4000-8000-000000000001"
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.user_group_utils import (
    normalize_uuids,
    query_group_ids,
    read_groups,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import FlightControl

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

SORT_CHOICES = [
    f"{prop}.{direction}"
    for prop in ("name", "last_modified_timestamp")
    for direction in ("asc", "desc")
]

USER_GROUP_INFO_ARGS = {
    "user_group_ids": {"type": "list", "elements": "str", "required": False},
    "name": {"type": "str", "required": False},
    "sort": {"type": "str", "choices": SORT_CHOICES, "required": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(USER_GROUP_INFO_ARGS)

    return args


def validate_params(module):
    """Validate module parameters before any API call."""
    ids = module.params["user_group_ids"]
    if ids is not None and any(not group_id.strip() for group_id in ids):
        module.fail_json(msg="Parameter 'user_group_ids' must not contain an empty ID")

    # The API returns every group for an empty name.
    if module.params["name"] is not None:
        module.params["name"] = module.params["name"].strip()
        if not module.params["name"]:
            module.fail_json(msg="Parameter 'name' must not be empty")


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        mutually_exclusive=[
            ("user_group_ids", "name"),
            ("user_group_ids", "sort"),
        ],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    validate_params(module)

    result = dict(changed=False, user_groups=[])

    ids = module.params["user_group_ids"]
    # An empty list from a playbook means "no groups", not "all groups".
    # Exit before authenticate(), so that it makes no token request.
    if ids is not None and not ids:
        module.exit_json(**result)

    falcon = authenticate(module, FlightControl)

    try:
        if ids is None:
            ids = query_group_ids(
                module, result, falcon, name=module.params["name"], sort=module.params["sort"]
            )
        result["user_groups"] = read_groups(module, result, falcon, normalize_uuids(ids))

    except Exception as e:
        module.fail_json(
            msg=f"An error occurred while getting user groups: {e}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
