#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: ioa_rule_group_info

short_description: Get information about Falcon custom IOA rule groups

version_added: "4.17.0"

description:
  - Returns details of Falcon custom IOA rule groups, with their rules.
  - Gets rule groups by ID, by name, or searches for them with an FQL filter.
  - With no option, returns every rule group.

options:
  ids:
    description:
      - The IDs of the rule groups to get.
      - The IDs are compared without regard to case. Each ID is sent once.
      - An empty list returns no rule groups.
      - The module fails when an ID does not exist or the rule group is deleted.
        Then the failed result has the rule groups that were found in RV(ioa_rule_groups).
      - Mutually exclusive with I(name), I(platform), I(filter), I(sort), I(limit) and I(offset).
    type: list
    elements: str
  name:
    description:
      - The exact name of the rule groups to get. The name is case-sensitive.
      - More than one rule group can have the same name.
      - Can be combined with I(platform) and I(filter).
      - Mutually exclusive with I(ids), I(limit) and I(offset).
    type: str
  platform:
    description:
      - The platform of the rule groups to get.
      - Can be combined with I(name) and I(filter).
      - Mutually exclusive with I(ids).
    type: str
    choices:
      - Windows
      - Mac
      - Linux
  filter:
    description:
      - The FQL filter to search for rule groups.
      - The fields are C(id), C(enabled), C(platform), C(name), C(description), C(created_on),
        C(modified_on), C(created_by), C(modified_by) and C(committed_on).
      - C(name:'x') matches the exact name, and is case-sensitive.
      - C(name:~'word') matches a word of the name, without regard to case.
      - The values of C(platform) are lower case, for example C(platform:'linux').
      - C(enabled:true) and C(enabled:false) match enabled and disabled rule groups.
      - Join conditions with C(+) (AND). This API has no OR (C(,)).
      - Mutually exclusive with I(ids).
    type: str
  sort:
    description:
      - The property and direction to sort the results by.
      - C(name) sorts without regard to case.
      - Mutually exclusive with I(ids).
    type: str
    choices:
      - name.asc
      - name.desc
      - enabled.asc
      - enabled.desc
      - created_on.asc
      - created_on.desc
      - modified_on.asc
      - modified_on.desc
      - created_by.asc
      - created_by.desc
      - modified_by.asc
      - modified_by.desc
  limit:
    description:
      - The maximum number of rule groups to return in one page.
      - Must be between 1 and 500.
      - When neither I(limit) nor I(offset) is set, the module returns all the
        rule groups that match. When one of them is set, the module returns only that
        page, with C(100) as the default limit and C(0) as the default offset.
      - Mutually exclusive with I(ids) and I(name).
    type: int
  offset:
    description:
      - The number of rule groups to skip before the first one returned.
      - Mutually exclusive with I(ids) and I(name).
    type: int

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.read_only

seealso:
  - module: crowdstrike.falcon.ioa_rule_group
    description: Manage Falcon custom IOA rule groups and their rules.
  - module: crowdstrike.falcon.prevention_policy_info
    description: Get information about Falcon prevention policies.
  - module: crowdstrike.falcon.ioa_exclusion_info
    description: Get information about Falcon IOA exclusions.
  - name: Custom IOA API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/custom-ioa

requirements:
  - Custom IOA rules [B(READ)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Get rule groups by ID
  crowdstrike.falcon.ioa_rule_group_info:
    ids:
      - "12345678901234567890abcdef123456"
      - "abcdef12345678901234567890abcdef"

- name: Get the rule groups with a name
  crowdstrike.falcon.ioa_rule_group_info:
    name: "Block suspicious tools"

- name: Get the enabled Linux rule groups
  crowdstrike.falcon.ioa_rule_group_info:
    platform: Linux
    filter: "enabled:true"

- name: Get the first 10 rule groups, sorted by name
  crowdstrike.falcon.ioa_rule_group_info:
    sort: name.asc
    limit: 10
"""

RETURN = r"""
ioa_rule_groups:
  description:
    - The rule groups that match the IDs, the name, the platform or the filter.
    - An empty list when nothing matches.
  type: list
  elements: dict
  returned: success
  contains:
    id:
      description: The ID of the rule group.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    name:
      description: The name of the rule group.
      type: str
      returned: success
      sample: "ansible-int-linux-group"
    description:
      description: The description of the rule group.
      type: str
      returned: success
      sample: "Rules for Linux hosts"
    comment:
      description: The comment of the last change to the rule group.
      type: str
      returned: success
      sample: "Created by Ansible"
    platform:
      description: The platform of the rule group, in lower case.
      type: str
      returned: success
      sample: "linux"
    enabled:
      description: Whether the rule group is enabled.
      type: bool
      returned: success
      sample: false
    deleted:
      description: Whether the rule group is deleted.
      type: bool
      returned: success
      sample: false
    version:
      description: The version of the rule group.
      type: int
      returned: success
      sample: 1
    customer_id:
      description: The CID of the rule group.
      type: str
      returned: success
      sample: "abcdef12345678901234567890abcdef"
    created_by:
      description: The user who created the rule group.
      type: str
      returned: success
      sample: "user@example.com"
    created_on:
      description: The time when the rule group was created.
      type: str
      returned: success
      sample: "2026-01-15T10:30:00.000000Z"
    modified_by:
      description: The user who last changed the rule group.
      type: str
      returned: success
      sample: "user@example.com"
    modified_on:
      description: The time when the rule group was last changed.
      type: str
      returned: success
      sample: "2026-02-01T14:22:30.000000Z"
    committed_on:
      description:
        - The time when the rule group was last committed.
        - C(0001-01-01T00:00:00Z) when it was never committed.
      type: str
      returned: success
      sample: "0001-01-01T00:00:00Z"
    rule_ids:
      description: The IDs of the rules of the rule group.
      type: list
      elements: str
      returned: success
      sample: ["1", "2"]
    rules:
      description:
        - The rules of the rule group.
        - An empty list when the rule group has no rules.
      type: list
      elements: dict
      returned: success
      contains:
        instance_id:
          description: The ID of the rule in the rule group.
          type: str
          returned: success
          sample: "1"
        name:
          description: The name of the rule.
          type: str
          returned: success
          sample: "ansible-int-rule"
        description:
          description: The description of the rule.
          type: str
          returned: success
          sample: "Detect a test command"
        comment:
          description: The comment of the last change to the rule.
          type: str
          returned: success
          sample: "Created by Ansible"
        enabled:
          description: Whether the rule is enabled.
          type: bool
          returned: success
          sample: false
        deleted:
          description: Whether the rule is deleted.
          type: bool
          returned: success
          sample: false
        rulegroup_id:
          description: The ID of the rule group of the rule.
          type: str
          returned: success
          sample: "12345678901234567890abcdef123456"
        ruletype_id:
          description: The ID of the rule type.
          type: str
          returned: success
          sample: "12"
        ruletype_name:
          description: The name of the rule type.
          type: str
          returned: success
          sample: "Process Creation"
        disposition_id:
          description: The ID of the action of the rule.
          type: int
          returned: success
          sample: 20
        action_label:
          description: The name of the action of the rule.
          type: str
          returned: success
          sample: "Detect"
        pattern_id:
          description: The ID of the detection pattern of the rule.
          type: str
          returned: success
          sample: "41005"
        pattern_severity:
          description: The severity of the rule.
          type: str
          returned: success
          sample: "medium"
        instance_version:
          description: The version of the rule.
          type: int
          returned: success
          sample: 1
        version_ids:
          description: The IDs of the versions of the rule.
          type: list
          elements: str
          returned: success
          sample: ["1"]
        magic_cookie:
          description: A value of the API for the rule.
          type: int
          returned: success
          sample: 1
        customer_id:
          description: The CID of the rule.
          type: str
          returned: success
          sample: "abcdef12345678901234567890abcdef"
        created_by:
          description: The user who created the rule.
          type: str
          returned: success
          sample: "user@example.com"
        created_on:
          description: The time when the rule was created.
          type: str
          returned: success
          sample: "2026-01-15T10:30:00.000000Z"
        modified_by:
          description: The user who last changed the rule.
          type: str
          returned: success
          sample: "user@example.com"
        modified_on:
          description: The time when the rule was last changed.
          type: str
          returned: success
          sample: "2026-02-01T14:22:30.000000Z"
        committed_on:
          description: The time when the rule was last committed.
          type: str
          returned: success
          sample: "0001-01-01T00:00:00Z"
        field_values:
          description:
            - The fields of the rule type and their values.
            - Each field also has a C(values) list, read with C(item['values']). For an C(excludable) field,
              each item has C(label) C(include) or C(exclude) and C(value), a regular expression. For a C(set)
              field, each item has C(label) and C(value), a value of the set (for example C(TCP)).
          type: list
          elements: dict
          returned: success
          contains:
            name:
              description: The name of the field.
              type: str
              returned: success
              sample: "ImageFilename"
            label:
              description: The label of the field.
              type: str
              returned: success
              sample: "Image Filename"
            type:
              description: The type of the field.
              type: str
              returned: success
              sample: "excludable"
            value:
              description: The value of the field.
              type: str
              returned: success
              sample: ""
            final_value:
              description: The regular expression that the rule uses for the field.
              type: str
              returned: success
              sample: "(?i).*ansible-int-test.*"
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
    escape_fql_value,
    name_and_filter,
    search_info,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.ioa_rule_group_utils import (
    MAX_LIMIT,
    PLATFORMS,
    get_by_ids,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import CustomIOA

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

SORT_FIELDS = ["name", "enabled", "created_on", "modified_on", "created_by", "modified_by"]
SORT_CHOICES = [f"{field}.{order}" for field in SORT_FIELDS for order in ("asc", "desc")]

IOA_RULE_GROUP_INFO_ARGS = {
    "ids": {"type": "list", "elements": "str", "required": False},
    "name": {"type": "str", "required": False},
    "platform": {"type": "str", "choices": list(PLATFORMS), "required": False},
    "filter": {"type": "str", "required": False},
    "sort": {"type": "str", "choices": SORT_CHOICES, "required": False},
    "limit": {"type": "int", "required": False},
    "offset": {"type": "int", "required": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(IOA_RULE_GROUP_INFO_ARGS)

    return args


def validate_params(module):
    """Validate the options before any API call."""
    ids = module.params["ids"]
    if ids is not None and any(not object_id.strip() for object_id in ids):
        module.fail_json(msg="Parameter 'ids' must not contain an empty ID")

    if module.params["name"] is not None and not module.params["name"].strip():
        module.fail_json(msg="Parameter 'name' must not be empty")

    limit = module.params["limit"]
    if limit is not None and (limit < 1 or limit > MAX_LIMIT):
        module.fail_json(msg=f"Parameter 'limit' must be between 1 and {MAX_LIMIT}")

    offset = module.params["offset"]
    if offset is not None and offset < 0:
        module.fail_json(msg="Parameter 'offset' must be 0 or greater")


def search(module, result, falcon):
    """Put the rule groups that match the name, platform, filter and sort options in result."""
    platform = module.params["platform"]
    platform_fql = None
    if platform is not None:
        platform_fql = f"platform:'{PLATFORMS[platform]}'"

    name = module.params["name"]
    name_fql = None
    user_filter = module.params["filter"]
    if name is not None:
        name = name.strip()
        # name:'x' is an exact, case-sensitive match.
        name_fql = f"name:'{escape_fql_value(name)}'"
        if platform_fql:
            # search_info puts the user filter in parentheses after this.
            name_fql = f"{name_fql}+{platform_fql}"
    else:
        user_filter = name_and_filter(platform_fql, user_filter)

    args = {}
    if user_filter:
        args["filter"] = user_filter
    if module.params["sort"]:
        args["sort"] = module.params["sort"]

    items, dummy = search_info(
        module, result, falcon.query_rule_groups_full, args, MAX_LIMIT,
        action="searching for IOA rule groups",
        name=name, name_fql=name_fql, casefold=False,
    )
    result["ioa_rule_groups"] = items


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        mutually_exclusive=[
            ("ids", "name"),
            ("ids", "platform"),
            ("ids", "filter"),
            ("ids", "sort"),
            ("ids", "limit"),
            ("ids", "offset"),
            ("name", "limit"),
            ("name", "offset"),
        ],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    validate_params(module)

    result = {"changed": False, "ioa_rule_groups": []}

    ids = module.params["ids"]
    # An empty list from a playbook means "no IDs", not "all rule groups".
    # Exit before authenticate(), so that it makes no token request.
    if ids is not None and not ids:
        module.exit_json(**result)

    falcon = authenticate(module, CustomIOA)

    try:
        if ids is not None:
            get_by_ids(module, result, falcon, ids)
        else:
            search(module, result, falcon)

    except Exception as e:  # pylint: disable=broad-exception-caught
        # result has the rule groups that were found before the error.
        module.fail_json(
            msg=f"An error occurred while getting IOA rule groups: {e}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
