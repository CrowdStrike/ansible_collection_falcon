#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: sensor_visibility_exclusion

short_description: Manage Falcon sensor visibility exclusions

version_added: "4.16.0"

description:
  - Create, update and delete Falcon sensor visibility exclusions.
  - The same task creates the exclusion when it is missing, updates it when
    it is different, and deletes it with I(state=absent).
  - The module finds an existing exclusion by I(sensor_visibility_exclusion_id), or else by I(value).
  - The module sends an update only when a value is different.

options:
  state:
    description:
      - The desired state of the sensor visibility exclusion.
      - With I(state=absent), the module uses only I(value) or I(sensor_visibility_exclusion_id), and
        I(comment). It does not check the other options.
      - With I(state=absent), an exclusion that is deleted by another process after the module
        reads it is not a change.
    type: str
    choices: ["present", "absent"]
    default: present
  value:
    description:
      - The file path pattern of the exclusion, for example C(/opt/example/bin/*).
      - When I(sensor_visibility_exclusion_id) is not set, the module finds the exclusion by this value.
        The match is exact and case-sensitive.
        The value is unique on the tenant, and another case is another exclusion.
      - When I(sensor_visibility_exclusion_id) is set, this is the new value of the exclusion.
      - Required to create an exclusion.
      - At least one of I(value) and I(sensor_visibility_exclusion_id) is required.
    type: str
  sensor_visibility_exclusion_id:
    description:
      - The ID of an existing sensor visibility exclusion.
      - The ID is compared without regard to case.
      - With I(state=present), the module fails when the ID does not exist.
        With I(state=absent), a missing ID is not a change.
    type: str
  host_groups:
    description:
      - The IDs of the host groups that the exclusion applies to.
      - The IDs are compared without regard to case. An ID that is in the list more than once
        counts once.
      - The module adds these host groups to the current host groups, unless
        I(purge_host_groups=true).
      - Must name at least one host group. Use I(apply_globally) to apply the exclusion to all hosts.
        The value C(all) is refused for the same reason.
      - To create an exclusion, set I(host_groups) or I(apply_globally=true).
      - The API fails when a host group does not exist.
      - Mutually exclusive with I(apply_globally=true).
      - When not set, the module does not change the host groups.
      - Deleting a host group also deletes the exclusions that apply only to it.
    type: list
    elements: str
  purge_host_groups:
    description:
      - If I(purge_host_groups=true) and I(host_groups) is set, the exclusion applies to
        exactly the host groups in I(host_groups).
      - If I(host_groups) is not set, the module does not change the host groups, even if
        I(purge_host_groups=true).
      - To change a global exclusion to host groups, set I(apply_globally=false),
        I(host_groups) and I(purge_host_groups=true).
    type: bool
    default: false
  apply_globally:
    description:
      - If C(true), the exclusion applies to all hosts.
      - If C(false), the exclusion applies to the host groups in I(host_groups).
        A global exclusion then needs I(host_groups) and I(purge_host_groups=true).
      - When not set, the module does not change it.
    type: bool
  is_descendant_process:
    description:
      - Whether the exclusion also applies to the processes that the matching processes start.
      - The API returns this key only when it is true, so C(false) and not set read the same.
      - When not set, the module does not change it.
    type: bool
  comment:
    description:
      - A comment for the audit log of the change.
      - The module sends it on a create, an update and a delete.
        An update is sent only when another value is different.
      - The API does not return the comment, so the module does not compare it.
    type: str

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

seealso:
  - module: crowdstrike.falcon.sensor_visibility_exclusion_info
    description: Get information about Falcon sensor visibility exclusions.
  - module: crowdstrike.falcon.host_group_info
    description: Get information about the host groups that exclusions apply to.
  - module: crowdstrike.falcon.ml_exclusion
    description: Manage Falcon machine learning exclusions.
  - name: Sensor Visibility Exclusions API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/sensor-visibility-exclusions

requirements:
  - Sensor Visibility Exclusions [B(READ), B(WRITE)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Create a sensor visibility exclusion on host groups
  crowdstrike.falcon.sensor_visibility_exclusion:
    value: "/opt/example/bin/*"
    host_groups:
      - "abcdef1234567890abcdef1234567890"
    comment: "Managed by Ansible"

- name: Also exclude the processes that the matching processes start
  crowdstrike.falcon.sensor_visibility_exclusion:
    value: "/opt/example/bin/*"
    is_descendant_process: true

- name: Add a host group to the exclusion
  crowdstrike.falcon.sensor_visibility_exclusion:
    value: "/opt/example/bin/*"
    host_groups:
      - "1234567890abcdef1234567890abcdef"

- name: Set the host groups of the exclusion exactly
  crowdstrike.falcon.sensor_visibility_exclusion:
    value: "/opt/example/bin/*"
    host_groups:
      - "abcdef1234567890abcdef1234567890"
    purge_host_groups: true

- name: Apply the exclusion to all hosts
  crowdstrike.falcon.sensor_visibility_exclusion:
    value: "/opt/example/bin/*"
    apply_globally: true

- name: Delete the exclusion by value
  crowdstrike.falcon.sensor_visibility_exclusion:
    value: "/opt/example/bin/*"
    state: absent

- name: Delete an exclusion by ID
  crowdstrike.falcon.sensor_visibility_exclusion:
    sensor_visibility_exclusion_id: "12345678901234567890abcdef123456"
    state: absent

- name: Change the value of an exclusion by ID
  crowdstrike.falcon.sensor_visibility_exclusion:
    sensor_visibility_exclusion_id: "12345678901234567890abcdef123456"
    value: "/opt/example/sbin/*"
"""

RETURN = r"""
sensor_visibility_exclusion:
  description:
    - The sensor visibility exclusion after the change, from the API response.
    - In check mode, the current exclusion, or the wanted values when it does not exist.
  type: dict
  returned: when state=present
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
        - The API returns this key only when it is true.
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
    handle_return_errors,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.exclusion_utils import (
    GLOBAL_GROUP,
    current_host_groups,
    deleted_after_search,
    escape_fql_value,
    gone_before_delete,
    groups_body,
    resolve_groups,
    validate_host_groups,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import SensorVisibilityExclusions

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The search returns nothing, with no error, above 500.
SEARCH_LIMIT = 500

CREATE_GROUPS_MSG = "Creating a sensor visibility exclusion needs 'host_groups' or 'apply_globally: true'"

SV_EXCLUSION_ARGS = {
    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
    "value": {"type": "str", "required": False},
    "sensor_visibility_exclusion_id": {"type": "str", "required": False},
    "host_groups": {"type": "list", "elements": "str", "required": False},
    "purge_host_groups": {"type": "bool", "default": False},
    "apply_globally": {"type": "bool", "required": False},
    "is_descendant_process": {"type": "bool", "required": False},
    "comment": {"type": "str", "required": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(SV_EXCLUSION_ARGS)

    return args


def validate_params(module):
    """Validate the arguments that need no API call."""
    params = module.params

    if params["value"] is not None and not params["value"].strip():
        module.fail_json(msg="Parameter 'value' must not be empty")

    object_id = params["sensor_visibility_exclusion_id"]
    if object_id is not None and not object_id.strip():
        module.fail_json(msg="Parameter 'sensor_visibility_exclusion_id' must not be empty")

    # A delete does not use the other options, so do not refuse their values.
    if params["state"] == "absent":
        return

    validate_host_groups(module)


def get_by_id(falcon, module, object_id):
    """Return the exclusion with this ID, or None when the API returns 404."""
    query_result = falcon.get_exclusions(ids=[object_id])
    if query_result["status_code"] == 404:
        return None
    check_status(module, {"changed": False}, query_result, (200,))
    # Use only the exclusion with this ID; a delete must not get another one.
    for item in query_result["body"].get("resources") or []:
        if (item.get("id") or "").lower() == object_id:
            return item
    return None


def find_by_value(falcon, module, value):
    """Return the exclusion with exactly this value, or None."""
    query_result = falcon.query_exclusions(
        filter=f"value:'{escape_fql_value(value)}'", limit=SEARCH_LIMIT
    )
    check_status(module, {"changed": False}, query_result, (200,))
    ids = query_result["body"].get("resources") or []
    if not ids:
        return None

    get_result = falcon.get_exclusions(ids=ids)
    # An exclusion deleted after the search gives 404 with its ID, and the
    # others in resources. Keep the others.
    if not deleted_after_search(get_result):
        check_status(module, {"changed": False}, get_result, (200,))
    # The value filter is exact already; keep only exact values as a guard.
    matches = [
        item
        for item in get_result["body"].get("resources") or []
        if item.get("value") == value
    ]
    if len(matches) > 1:
        module.fail_json(
            msg=f"More than one sensor visibility exclusion has the value {value}",
            changed=False,
        )

    return matches[0] if matches else None


def check_status(module, result, query_result, ok_codes):
    """Fail on API errors, and on an unexpected status with no errors."""
    handle_return_errors(module, result, query_result)
    status_code = query_result["status_code"]
    if status_code not in ok_codes:
        module.fail_json(
            msg=f"Unexpected status {status_code} while managing the sensor visibility exclusion",
            **result,
        )


def diff_view(item):
    """Return the compared fields of an exclusion for the diff."""
    if not item:
        return {}
    return {
        "value": item.get("value"),
        "host_groups": sorted(current_host_groups(item)),
        "applied_globally": bool(item.get("applied_globally")),
        # The API omits the key when it is false or was never set.
        "is_descendant_process": bool(item.get("is_descendant_process")),
    }


def changed_fields(module, current):
    """Return the update body fields that differ from the current exclusion."""
    params = module.params
    changes = {}

    if (
        params["sensor_visibility_exclusion_id"]
        and params["value"] is not None
        and params["value"] != current.get("value")
    ):
        changes["value"] = params["value"]

    descendant = params["is_descendant_process"]
    if descendant is not None and descendant != bool(current.get("is_descendant_process")):
        changes["is_descendant_process"] = descendant

    groups = resolve_groups(module, current, CREATE_GROUPS_MSG)
    if groups is not None:
        is_global, group_ids = groups
        current_global = bool(current.get("applied_globally"))
        if is_global != current_global or (
            not is_global and set(group_ids) != set(current_host_groups(current))
        ):
            # The API replaces the whole list, so send the full wanted list.
            changes["groups"] = groups_body(is_global, group_ids)

    return changes


def predicted_view(current, changes):
    """Return the diff view of the exclusion after the changes."""
    after = diff_view(current)
    if "value" in changes:
        after["value"] = changes["value"]
    if "is_descendant_process" in changes:
        after["is_descendant_process"] = changes["is_descendant_process"]
    if "groups" in changes:
        is_global = changes["groups"] == [GLOBAL_GROUP]
        after["applied_globally"] = is_global
        after["host_groups"] = [] if is_global else sorted(changes["groups"])
    return after


def write(module, result, method, ok_codes, **kwargs):
    """Send a write call; every failure from here on reports changed=true."""
    # main() reads result["changed"] on an exception: a write that raised can
    # still have reached the API.
    result["changed"] = True
    write_result = method(**kwargs)
    check_status(module, result, write_result, ok_codes)
    return write_result


def handle_create(falcon, module, result):
    """Create the exclusion."""
    params = module.params
    is_global, group_ids = resolve_groups(module, None, CREATE_GROUPS_MSG)
    body = {
        "value": params["value"],
        "groups": groups_body(is_global, group_ids),
    }
    # The API stores false and not set the same way, so send only true.
    if params["is_descendant_process"]:
        body["is_descendant_process"] = True
    if params["comment"] is not None:
        body["comment"] = params["comment"]

    after = {
        "value": body["value"],
        "applied_globally": is_global,
        "groups": [{"id": group_id} for group_id in group_ids],
    }
    if params["is_descendant_process"]:
        after["is_descendant_process"] = True
    result["changed"] = True
    result["diff"] = {"before": {}, "after": diff_view(after)}
    if module.check_mode:
        result["sensor_visibility_exclusion"] = after
        return

    create_result = write(module, result, falcon.create_exclusions, (200, 201), body=body)
    result["sensor_visibility_exclusion"] = (create_result["body"].get("resources") or [None])[0]


def handle_present(falcon, module, result, current):
    """Create the exclusion, or update the values that differ."""
    if current is None:
        handle_create(falcon, module, result)
        return

    changes = changed_fields(module, current)
    result["sensor_visibility_exclusion"] = current
    if not changes:
        return

    result["changed"] = True
    result["diff"] = {
        "before": diff_view(current),
        "after": predicted_view(current, changes),
    }
    if module.check_mode:
        return

    body = dict(id=current["id"], **changes)
    if module.params["comment"] is not None:
        body["comment"] = module.params["comment"]
    update_result = write(module, result, falcon.update_exclusions, (200,), body=body)
    result["sensor_visibility_exclusion"] = (update_result["body"].get("resources") or [None])[0]


def handle_absent(falcon, module, result, current):
    """Delete the exclusion when it exists."""
    if current is None:
        return

    result["changed"] = True
    result["diff"] = {"before": diff_view(current), "after": {}}
    if module.check_mode:
        return

    kwargs = {"ids": [current["id"]]}
    if module.params["comment"] is not None:
        kwargs["comment"] = module.params["comment"]
    result["changed"] = True
    delete_result = falcon.delete_exclusions(**kwargs)
    if gone_before_delete(delete_result):
        # Another run, or the deletion of its last host group, deleted the
        # exclusion after the read. It is absent, so this run changed nothing.
        result["changed"] = False
        result.pop("diff", None)
        return
    check_status(module, result, delete_result, (200,))


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        required_one_of=[("value", "sensor_visibility_exclusion_id")],
    )

    if not HAS_FALCONPY:
        module.fail_json(
            msg=missing_required_lib("falconpy"), exception=FALCONPY_IMPORT_ERROR
        )

    check_falconpy_version(module)
    validate_params(module)

    result = dict(changed=False)
    falcon = authenticate(module, SensorVisibilityExclusions)

    try:
        object_id = module.params["sensor_visibility_exclusion_id"]
        if object_id:
            object_id = object_id.strip().lower()
            current = get_by_id(falcon, module, object_id)
            if current is None and module.params["state"] == "present":
                module.fail_json(
                    msg=f"Sensor visibility exclusion not found: {object_id}", **result
                )
        else:
            current = find_by_value(falcon, module, module.params["value"])

        if module.params["state"] == "present":
            handle_present(falcon, module, result, current)
        else:
            handle_absent(falcon, module, result, current)

    except Exception as e:
        # result["changed"] is true once write() sent a call.
        module.fail_json(
            msg=f"An error occurred while managing the sensor visibility exclusion: {str(e)}",
            **result,
        )

    if not module._diff:  # pylint: disable=protected-access
        result.pop("diff", None)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
