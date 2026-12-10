#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: sensor_visibility_exclusion_info

short_description: Get information about Falcon sensor visibility exclusions

version_added: "4.16.0"

description:
  - Returns details of Falcon sensor visibility exclusions.
  - Gets sensor visibility exclusions by ID, by value, or searches for them with an FQL filter.
  - With no option, returns every sensor visibility exclusion.

options:
  ids:
    description:
      - The IDs of the sensor visibility exclusions to get.
      - An empty list returns no sensor visibility exclusions.
      - The module fails when an ID does not exist.
        Then the failed result has the exclusions that were found in RV(sensor_visibility_exclusions), and the API errors.
      - The IDs are compared without regard to case.
      - Mutually exclusive with I(value), I(filter) and I(sort).
    type: list
    elements: str
  value:
    description:
      - The exact value (file path pattern) of the sensor visibility exclusions to get.
      - The match is case-sensitive.
      - The value can have backslashes and quotes, for example a Windows path.
        The module escapes them.
      - Can be combined with I(filter).
      - Mutually exclusive with I(ids).
    type: str
  filter:
    description:
      - The FQL filter to search for sensor visibility exclusions.
      - C(value:'/opt/example/bin/*') matches the value exactly and is case-sensitive.
      - C(value:*'*text*') matches values that contain the text, case-sensitive.
        A text with a backslash matches nothing. Use I(value) for a Windows path.
      - C(value:*'/opt/*') matches values that start with the text, case-sensitive.
      - C(applied_globally:true) matches the exclusions that apply to all hosts,
        and C(applied_globally:false) the exclusions that apply to host groups.
      - C(created_on:>'2024-01-01T00:00:00Z') matches the creation time,
        and C(last_modified:>'2024-01-01T00:00:00Z') the last change.
      - Join conditions with C(+) (AND), for example C(value:*'*/opt/*'+applied_globally:false).
      - Mutually exclusive with I(ids).
    type: str
  sort:
    description:
      - The property and direction to sort the results by.
      - C(value) sorts in byte order, so upper case letters come before lower case letters.
      - C(created_on) and C(last_modified) sort by time.
      - Mutually exclusive with I(ids).
    type: str
    choices:
      - value.asc
      - value.desc
      - created_on.asc
      - created_on.desc
      - last_modified.asc
      - last_modified.desc

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes

attributes:
  check_mode:
    support: full
    details:
      - This action does not modify state.
  diff_mode:
    support: N/A
    details:
      - This action does not modify state.
  platform:
    platforms: all

seealso:
  - module: crowdstrike.falcon.sensor_visibility_exclusion
    description: Manage Falcon sensor visibility exclusions.
  - module: crowdstrike.falcon.host_group_info
    description: Get information about the host groups that exclusions apply to.
  - name: Sensor Visibility Exclusions API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/sensor-visibility-exclusions

requirements:
  - Sensor Visibility Exclusions [B(READ)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Get all sensor visibility exclusions
  crowdstrike.falcon.sensor_visibility_exclusion_info:

- name: Get sensor visibility exclusions by ID
  crowdstrike.falcon.sensor_visibility_exclusion_info:
    ids:
      - "12345678901234567890abcdef123456"

- name: Get the sensor visibility exclusions with a value
  crowdstrike.falcon.sensor_visibility_exclusion_info:
    value: "/opt/example/bin/*"

- name: Get the host group exclusions, sorted by value
  crowdstrike.falcon.sensor_visibility_exclusion_info:
    filter: "applied_globally:false"
    sort: value.asc

- name: Get the exclusions whose value contains a path
  crowdstrike.falcon.sensor_visibility_exclusion_info:
    filter: "value:*'*/opt/example/*'"
"""

RETURN = r"""
sensor_visibility_exclusions:
  description:
    - The sensor visibility exclusions that match the IDs, the value or the filter.
    - An empty list when nothing matches.
  type: list
  elements: dict
  returned: success
  contains:
    id:
      description: The ID of the exclusion.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    value:
      description: The file path pattern of the exclusion.
      type: str
      returned: success
      sample: "/opt/example/bin/*"
    regexp_value:
      description: The regular expression that the API made from I(value).
      type: str
      returned: success
      sample: '\/opt\/example\/bin\/[^/\\]*'
    value_hash:
      description: The hash of the value.
      type: str
      returned: success
      sample: "abcdef1234567890abcdef1234567890"
    applied_globally:
      description: Whether the exclusion applies to all hosts.
      type: bool
      returned: success
      sample: false
    groups:
      description:
        - The host groups that the exclusion applies to.
        - An empty list when the exclusion applies to all hosts.
      type: list
      elements: dict
      returned: success
      contains:
        id:
          description: The ID of the host group.
          type: str
          returned: success
          sample: "abcdef1234567890abcdef1234567890"
        name:
          description: The name of the host group.
          type: str
          returned: success
          sample: "Example host group"
        description:
          description: The description of the host group.
          type: str
          returned: success
          sample: "Example host group description"
        group_type:
          description: The type of the host group.
          type: str
          returned: success
          sample: "static"
        assignment_rule:
          description:
            - The assignment rule of the host group.
            - The API does not return this key for some groups.
          type: str
          returned: when the API returns it
          sample: "device_id:[''],hostname:['']"
        created_by:
          description: The user who created the host group.
          type: str
          returned: success
          sample: "user@example.com"
        created_timestamp:
          description: The time when the host group was created.
          type: str
          returned: success
          sample: "2026-01-01T00:00:00.000000000Z"
        modified_by:
          description: The user who last changed the host group.
          type: str
          returned: success
          sample: "user@example.com"
        modified_timestamp:
          description: The time when the host group was last changed.
          type: str
          returned: success
          sample: "2026-01-01T00:00:00.000000000Z"
    is_descendant_process:
      description:
        - Whether the exclusion also applies to the processes that the matching processes start.
        - The API returns this key only when it is set.
      type: bool
      returned: when the API returns it
      sample: true
    created_by:
      description: The user who created the exclusion.
      type: str
      returned: success
      sample: "user@example.com"
    created_on:
      description: The time when the exclusion was created.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000000Z"
    modified_by:
      description: The user who last changed the exclusion.
      type: str
      returned: success
      sample: "user@example.com"
    last_modified:
      description: The time when the exclusion was last changed.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000000Z"
"""

import traceback

from ansible.module_utils.basic import AnsibleModule, missing_required_lib
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
    get_paginated_results_info,
    handle_return_errors,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.exclusion_utils import (
    deleted_after_search,
    escape_fql_value,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import SensorVisibilityExclusions

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The search returns nothing, with no error, above 500. Also used as the
# number of IDs in each get call.
MAX_LIMIT = 500

SORT_CHOICES = [
    "value.asc",
    "value.desc",
    "created_on.asc",
    "created_on.desc",
    "last_modified.asc",
    "last_modified.desc",
]

SENSOR_VISIBILITY_EXCLUSION_INFO_ARGS = {
    "ids": {"type": "list", "elements": "str", "required": False},
    "value": {"type": "str", "required": False},
    "filter": {"type": "str", "required": False},
    "sort": {"type": "str", "choices": SORT_CHOICES, "required": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(SENSOR_VISIBILITY_EXCLUSION_INFO_ARGS)

    return args


def validate_params(module):
    """Validate module parameters before any API call."""
    ids = module.params["ids"]
    if ids is not None and any(not object_id.strip() for object_id in ids):
        module.fail_json(msg="Parameter 'ids' must not contain an empty ID")

    if module.params["value"] is not None and not module.params["value"]:
        module.fail_json(msg="Parameter 'value' must not be empty")


def build_filter(module):
    """Build the FQL filter from the value and filter options."""
    value = module.params["value"]
    user_filter = module.params["filter"]

    if value is None:
        return user_filter

    value_filter = f"value:'{escape_fql_value(value)}'"
    if user_filter:
        # The parentheses keep a "," (OR) in the user filter under the "+" (AND).
        return f"{value_filter}+({user_filter})"

    return value_filter


def fail_unexpected_status(module, query_result, result):
    """Fail on a non-200 status, also when the API gives no errors."""
    status_code = query_result["status_code"]
    if status_code != 200:
        handle_return_errors(module, result, query_result)
        # handle_return_errors does not fail when errors is empty or null.
        module.fail_json(
            msg=f"Unexpected status {status_code} while getting sensor visibility exclusions",
            **result,
        )


def get_by_ids(falcon, module, ids, result):
    """Get sensor visibility exclusions by ID into result, and fail when an ID does not exist."""
    errors = []
    missing = []

    for start in range(0, len(ids), MAX_LIMIT):
        query_result = falcon.get_exclusions(ids=ids[start:start + MAX_LIMIT])
        body = query_result["body"]
        # A missing ID gives 404, and the exclusions that exist are in resources.
        result["sensor_visibility_exclusions"].extend(body.get("resources") or [])

        chunk_errors = body.get("errors") or []
        chunk_missing = [
            err.get("id") for err in chunk_errors if err.get("code") == 404 and err.get("id")
        ]
        if chunk_missing:
            errors.extend(chunk_errors)
            missing.extend(chunk_missing)
            continue

        fail_unexpected_status(module, query_result, result)

    if missing:
        result["errors"] = errors
        module.fail_json(
            msg=f"Sensor visibility exclusion not found: {', '.join(missing)}",
            **result,
        )


def search(falcon, module, result):
    """Search for sensor visibility exclusions, read every page, then get the objects into result."""
    args = {}
    fql = build_filter(module)
    if fql:
        args["filter"] = fql
    if module.params["sort"]:
        args["sort"] = module.params["sort"]

    def query(**kwargs):
        query_result = falcon.query_exclusions(**kwargs)
        # The helper fails only when errors is not empty.
        fail_unexpected_status(module, query_result, dict(changed=False, sensor_visibility_exclusions=[]))
        return query_result

    id_result = get_paginated_results_info(module, args, MAX_LIMIT, query, "ids")
    ids = id_result["ids"]

    # The get call keeps the order of the IDs, so the sort of the search stays.
    for start in range(0, len(ids), MAX_LIMIT):
        query_result = falcon.get_exclusions(ids=ids[start:start + MAX_LIMIT])
        body = query_result["body"]
        # An exclusion deleted after the search gives 404 with its ID, and
        # the others in resources. Keep the others.
        if not deleted_after_search(query_result):
            fail_unexpected_status(module, query_result, result)
        result["sensor_visibility_exclusions"].extend(body.get("resources") or [])

    value = module.params["value"]
    if value is not None:
        # The value filter is exact already; keep only exact values as a guard.
        result["sensor_visibility_exclusions"] = [
            item for item in result["sensor_visibility_exclusions"] if item.get("value") == value
        ]


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        mutually_exclusive=[
            ("ids", "value"),
            ("ids", "filter"),
            ("ids", "sort"),
        ],
    )

    if not HAS_FALCONPY:
        module.fail_json(
            msg=missing_required_lib("falconpy"), exception=FALCONPY_IMPORT_ERROR
        )

    check_falconpy_version(module)
    validate_params(module)

    result = dict(
        changed=False,
        sensor_visibility_exclusions=[],
    )

    ids = module.params["ids"]
    # An empty list from a playbook means "no IDs", not "all exclusions".
    # Exit before authenticate(), so that it makes no token request.
    if ids is not None and not ids:
        module.exit_json(**result)

    falcon = authenticate(module, SensorVisibilityExclusions)

    try:
        if ids is not None:
            # The API IDs are lower case, and repeated IDs come back repeated,
            # so send each ID once, stripped, in lower case and in order.
            get_by_ids(falcon, module, list(dict.fromkeys(i.strip().lower() for i in ids)), result)
        else:
            search(falcon, module, result)

    except Exception as e:
        # result has the exclusions that were found before the error.
        module.fail_json(
            msg=f"An error occurred while getting sensor visibility exclusions: {str(e)}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
