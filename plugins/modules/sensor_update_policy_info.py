#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2023, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: sensor_update_policy_info

short_description: Get information about Falcon Update Sensor Policies

version_added: "4.0.0"

description:
  - Returns a set of Sensor Update Policies which match the filter criteria.
  - Gets sensor update policies by ID, by name, or searches for them with an FQL filter.
  - See the L(FalconPy documentation,https://falconpy.io/Service-Collections/Sensor-Update-Policy.html#queryCombinedSensorUpdatePoliciesV2)
    for more information about the available filters and sort options.

options:
  policy_ids:
    description:
      - The IDs of the sensor update policies to get.
      - An empty list returns no policies.
      - The module fails when an ID does not exist.
        Then the failed result has the policies that were found in RV(policies), and the API errors.
      - The IDs are compared without regard to case.
      - Mutually exclusive with I(name), I(filter) and I(sort).
    type: list
    elements: str
    version_added: "4.16.0"
  name:
    description:
      - The exact name of the sensor update policies to get, compared without regard to case.
      - A name is unique only for each platform, so more than one policy can match.
        Add I(filter) with C(platform_name:'Windows') to get the policy of one platform.
      - Can be combined with I(filter).
      - Mutually exclusive with I(policy_ids).
    type: str
    version_added: "4.16.0"
  filter:
    description:
      - The filter expression that should be used to limit the results using FQL (Falcon Query Language) syntax.
      - See the L(FalconPy documentation,https://www.falconpy.io/Service-Collections/Sensor-Update-Policy.html#available-filters-2)
        for more information about the available filters.
    type: str

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - crowdstrike.falcon.info
  - crowdstrike.falcon.info.sort
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.read_only

seealso:
  - module: crowdstrike.falcon.sensor_update_policy
    description: Manage Falcon sensor update policies.
  - module: crowdstrike.falcon.sensor_update_policy_precedence
    description: Set the precedence of Falcon sensor update policies.
  - name: Sensor Update Policy API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/sensor-update-policy

requirements:
  - Sensor update policies [B(READ)] API scope

author:
  - Frank Falor (@ffalor)
  - Carlos Matos (@carlosmmatos)
"""

EXAMPLES = r"""
- name: Get all Sensor Policies
  crowdstrike.falcon.sensor_update_policy_info:

- name: Get Sensor Policies by ID
  crowdstrike.falcon.sensor_update_policy_info:
    policy_ids:
      - "12345678901234567890abcdef123456"

- name: Get the Sensor Policy with a name for one platform
  crowdstrike.falcon.sensor_update_policy_info:
    name: platform_default
    filter: "platform_name:'Windows'"

- name: Get enabled windows Sensor Policies
  crowdstrike.falcon.sensor_update_policy_info:
    filter: "platform_name:'Windows'+enabled:'true'"

- name: Get Sensor Policies and sort ascending by platform_name
  crowdstrike.falcon.sensor_update_policy_info:
    sort: "platform_name.asc"
"""

RETURN = r"""
policies:
    description:
      - Array of Sensor Update Policies matching the filter criteria.
    type: list
    returned: success
    elements: dict
    contains:
      id:
        description: The unique identifier of the policy.
        type: str
        returned: success
        sample: "d78cd791785442a98ec75249d8c385dd"
      cid:
        description: The unique identifier of the customer.
        type: str
        returned: success
        sample: "d78cd791785442a98ec75249d8c385dd"
      name:
        description: The name of the policy.
        type: str
        returned: success
        sample: "Windows 10 Sensor Policy"
      description:
        description: The description of the policy.
        type: str
        returned: success
        sample: "Windows 10 Sensor Policy"
      enabled:
        description: Whether the policy is enabled.
        type: bool
        returned: success
        sample: true
      platform_name:
        description: The name of the platform.
        type: str
        returned: success
        sample: "Windows"
      groups:
        description: The groups associated with the policy.
        type: list
        elements: dict
        returned: success
        sample: []
        contains:
          id:
            description: The unique identifier of the group.
            type: str
            returned: success
            sample: "d78cd791785442a98ec75249d8c385dd"
          group_type:
            description: The type of the group.
            type: str
            returned: success
            sample: "static"
          name:
            description: The name of the group.
            type: str
            returned: success
            sample: "Windows 10 Sensor Policy"
          description:
            description: The description of the group.
            type: str
            returned: success
            sample: "Windows 10 Sensor Policy"
          assignment_rule:
            description: The assignment rule of the group.
            type: str
            returned: success
            sample: "hostname:['demo-win10-1']"
          created_by:
            description: The user who created the group.
            type: str
            returned: success
            sample: "user@example.com"
          created_timestamp:
            description: The timestamp when the group was created.
            type: str
            returned: success
            sample: "2021-03-01T00:00:00Z"
          modified_by:
            description: The user who last modified the group.
            type: str
            returned: success
            sample: "user@example.com"
          modified_timestamp:
            description: The timestamp when the group was last modified.
            type: str
            returned: success
            sample: "2021-03-01T00:00:00Z"
      created_by:
        description: The user who created the policy.
        type: str
        returned: success
        sample: "user@example.com"
      created_timestamp:
        description: The timestamp when the policy was created.
        type: str
        returned: success
        sample: "2021-03-01T00:00:00Z"
      modified_by:
        description: The user who last modified the policy.
        type: str
        returned: success
        sample: "user"
      modified_timestamp:
        description: The timestamp when the policy was last modified.
        type: str
        returned: success
        sample: "2021-03-01T00:00:00Z"
      settings:
        description: The settings of the policy.
        type: dict
        returned: success
        sample: {
          "build": "n-1|tagged"
        }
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
    get_paginated_results_info,
    handle_return_errors,
    name_and_filter,
    same_name,
    sanitize_sensor_version,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import SensorUpdatePolicy

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

POLICY_ARGS = {
    "filter": {"type": "str", "required": False},
    "sort": {"type": "str", "required": False},
}

INFO_ARGS = dict(
    POLICY_ARGS,
    policy_ids={"type": "list", "elements": "str", "required": False},
    name={"type": "str", "required": False},
)

MAX_LIMIT = 5000


def _sanitize_policy_versions(policies):
    """Sanitize sensor_version fields in policy response data."""
    if not policies:
        return policies

    for policy in policies:
        settings = policy.get("settings", {})

        if "sensor_version" in settings:
            settings["sensor_version"] = sanitize_sensor_version(
                settings["sensor_version"]
            )

        for variant in settings.get("variants") or []:
            if "sensor_version" in variant:
                variant["sensor_version"] = sanitize_sensor_version(
                    variant["sensor_version"]
                )

    return policies


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(INFO_ARGS)

    return args


def validate_params(module):
    """Validate module parameters before any API call."""
    if module.params["name"] is not None and not module.params["name"].strip():
        module.fail_json(msg="Parameter 'name' must not be empty")

    policy_ids = module.params["policy_ids"]
    if policy_ids is not None and any(not pid.strip() for pid in policy_ids):
        module.fail_json(msg="Parameter 'policy_ids' must not contain an empty ID")


def get_by_ids(falcon, module, policy_ids):
    """Get sensor update policies by ID and fail when an ID does not exist."""
    result = dict(changed=False, policies=[])

    query_result = falcon.get_policies_v2(ids=policy_ids)
    body = query_result["body"]
    # A missing ID gives 404, and the policies that exist are in resources.
    result["policies"] = _sanitize_policy_versions(body.get("resources") or [])

    errors = body.get("errors") or []
    missing = [err.get("id") for err in errors if err.get("code") == 404 and err.get("id")]
    if missing:
        result["errors"] = errors
        module.fail_json(
            msg=f"Sensor update policy not found: {', '.join(missing)}",
            **result,
        )

    if query_result["status_code"] != 200:
        handle_return_errors(module, result, query_result, "getting sensor update policies")

    return result


def search(falcon, module):
    """Search for sensor update policies and read every page."""
    args = {key: module.params[key] for key in POLICY_ARGS}
    name = module.params["name"]
    if name is not None:
        name = name.strip()
        # name:~'x' finds the policies with the full name and ignores case.
        # name:'x' matches only some words, and name.raw:'x' is
        # case-sensitive.
        args["filter"] = name_and_filter(f"name:~'{escape_fql_value(name)}'", args["filter"])

    result = get_paginated_results_info(
        module,
        args,
        MAX_LIMIT,
        falcon.query_combined_policies_v2,
        list_name="policies"
    )

    if name is not None:
        # name:~ also finds other names with the same words, so keep only
        # the exact names. The API does not allow two policies of one
        # platform whose names differ only in case.
        result["policies"] = [
            policy for policy in result["policies"]
            if same_name(policy.get("name"), name, casefold=True)
        ]

    result["policies"] = _sanitize_policy_versions(result.get("policies", []))
    return result


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        mutually_exclusive=[
            ("policy_ids", "name"),
            ("policy_ids", "filter"),
            ("policy_ids", "sort"),
        ],
    )

    if not HAS_FALCONPY:
        module.fail_json(
            msg=missing_required_lib("falconpy"), exception=FALCONPY_IMPORT_ERROR
        )

    check_falconpy_version(module)
    validate_params(module)

    policy_ids = module.params["policy_ids"]
    # An empty list from a playbook means "no IDs", not "all policies".
    if policy_ids is not None and not policy_ids:
        module.exit_json(changed=False, policies=[])

    falcon = authenticate(module, SensorUpdatePolicy)

    if policy_ids is not None:
        # The API IDs are lower case, and repeated IDs come back repeated,
        # so send each ID once, in lower case and in order.
        result = get_by_ids(
            falcon, module, list(dict.fromkeys(pid.strip().lower() for pid in policy_ids))
        )
    else:
        result = search(falcon, module)

    module.exit_json(**result)


if __name__ == "__main__":
    main()
