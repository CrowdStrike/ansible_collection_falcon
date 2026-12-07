#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: ml_exclusion

short_description: Manage Falcon machine learning exclusions

version_added: "4.16.0"

description:
  - Create, update and delete Falcon machine learning exclusions.
  - The same task creates the exclusion when it is missing, updates it when
    it is different, and deletes it with I(state=absent).
  - The module finds an existing exclusion by I(ml_exclusion_id), or else by I(value).
  - The module sends an update only when a value is different.

options:
  state:
    description:
      - The desired state of the machine learning exclusion.
      - With I(state=absent), the module uses only I(value) or I(ml_exclusion_id), and
        I(comment). It does not check the other options.
      - With I(state=absent), an exclusion that is deleted by another process after the module
        reads it is not a change.
    type: str
    choices: ["present", "absent"]
    default: present
  value:
    description:
      - The file path pattern of the exclusion, for example C(/opt/example/bin/*).
      - When I(ml_exclusion_id) is not set, the module finds the exclusion by this value.
        The match is exact and case-sensitive.
        The value is unique on the tenant, and another case is another exclusion.
      - When I(ml_exclusion_id) is set, this is the new value of the exclusion.
      - Required to create an exclusion.
      - At least one of I(value) and I(ml_exclusion_id) is required.
    type: str
  ml_exclusion_id:
    description:
      - The ID of an existing machine learning exclusion.
      - The ID is compared without regard to case.
      - With I(state=present), the module fails when the ID does not exist.
        With I(state=absent), a missing ID is not a change.
    type: str
  excluded_from:
    description:
      - What the exclusion applies to.
      - C(blocking) excludes the matching files from machine learning detections and preventions.
        C(extraction) excludes them from extraction (upload) to the cloud.
      - The values are compared as a set.
      - Required to create an exclusion. Must have at least one value.
      - When not set, the module does not change it.
    type: list
    elements: str
    choices: ["blocking", "extraction"]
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

attributes:
  check_mode:
    support: full
  diff_mode:
    support: full
  platform:
    platforms: all

seealso:
  - module: crowdstrike.falcon.ml_exclusion_info
    description: Get information about Falcon machine learning exclusions.
  - module: crowdstrike.falcon.host_group_info
    description: Get information about the host groups that exclusions apply to.
  - name: ML Exclusions API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/ml-exclusions

requirements:
  - Machine Learning Exclusions [B(READ), B(WRITE)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Create a machine learning exclusion on host groups
  crowdstrike.falcon.ml_exclusion:
    value: "/opt/example/bin/*"
    excluded_from:
      - blocking
      - extraction
    host_groups:
      - "abcdef1234567890abcdef1234567890"
    comment: "Managed by Ansible"

- name: Add a host group to the exclusion
  crowdstrike.falcon.ml_exclusion:
    value: "/opt/example/bin/*"
    host_groups:
      - "1234567890abcdef1234567890abcdef"

- name: Set the host groups of the exclusion exactly
  crowdstrike.falcon.ml_exclusion:
    value: "/opt/example/bin/*"
    host_groups:
      - "abcdef1234567890abcdef1234567890"
    purge_host_groups: true

- name: Apply the exclusion to all hosts
  crowdstrike.falcon.ml_exclusion:
    value: "/opt/example/bin/*"
    apply_globally: true

- name: Delete the exclusion by value
  crowdstrike.falcon.ml_exclusion:
    value: "/opt/example/bin/*"
    state: absent

- name: Delete an exclusion by ID
  crowdstrike.falcon.ml_exclusion:
    ml_exclusion_id: "12345678901234567890abcdef123456"
    state: absent

- name: Change the value of an exclusion by ID
  crowdstrike.falcon.ml_exclusion:
    ml_exclusion_id: "12345678901234567890abcdef123456"
    value: "/opt/example/sbin/*"
"""

RETURN = r"""
ml_exclusion:
  description:
    - The machine learning exclusion after the change, from the API response.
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
    excluded_from:
      description: What the exclusion turns off, for example C(blocking) and C(extraction).
      type: list
      elements: str
      returned: success
      sample: ["blocking", "extraction"]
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
from ansible_collections.crowdstrike.falcon.plugins.module_utils.ml_exclusion_utils import (
    deleted_after_search,
    escape_fql_value,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import MLExclusions

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The search returns nothing, with no error, above 500.
SEARCH_LIMIT = 500

GLOBAL_GROUP = "all"

EMPTY_GROUPS_MSG = (
    "Parameter 'host_groups' must name at least one host group; "
    "use apply_globally to apply the exclusion to all hosts"
)

GLOBAL_CURRENT_MSG = (
    "The exclusion is global; set apply_globally: false and "
    "purge_host_groups: true to apply it to host groups"
)

ML_EXCLUSION_ARGS = {
    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
    "value": {"type": "str", "required": False},
    "ml_exclusion_id": {"type": "str", "required": False},
    "excluded_from": {
        "type": "list",
        "elements": "str",
        "choices": ["blocking", "extraction"],
        "required": False,
    },
    "host_groups": {"type": "list", "elements": "str", "required": False},
    "purge_host_groups": {"type": "bool", "default": False},
    "apply_globally": {"type": "bool", "required": False},
    "comment": {"type": "str", "required": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(ML_EXCLUSION_ARGS)

    return args


def validate_params(module):
    """Validate the arguments that need no API call."""
    params = module.params

    if params["value"] is not None and not params["value"].strip():
        module.fail_json(msg="Parameter 'value' must not be empty")

    if params["ml_exclusion_id"] is not None and not params["ml_exclusion_id"].strip():
        module.fail_json(msg="Parameter 'ml_exclusion_id' must not be empty")

    # A delete does not use the other options, so do not refuse their values.
    if params["state"] == "absent":
        return

    if params["excluded_from"] is not None and not params["excluded_from"]:
        module.fail_json(msg="Parameter 'excluded_from' must have at least one value")

    host_groups = params["host_groups"]
    if host_groups is not None:
        if not host_groups:
            module.fail_json(msg=EMPTY_GROUPS_MSG)
        if any(not group_id.strip() for group_id in host_groups):
            module.fail_json(msg="Parameter 'host_groups' must not contain an empty ID")
        # The API makes an exclusion global when "all" is in its groups.
        if any(group_id.strip().lower() == GLOBAL_GROUP for group_id in host_groups):
            module.fail_json(
                msg="Parameter 'host_groups' must not contain 'all'; "
                "use apply_globally to apply the exclusion to all hosts"
            )
        if params["apply_globally"]:
            module.fail_json(
                msg="Parameters 'apply_globally: true' and 'host_groups' are mutually exclusive"
            )


def wanted_host_groups(module):
    """Return the stripped, lowercased host group IDs, each once, in order."""
    host_groups = module.params["host_groups"]
    if host_groups is None:
        return None
    return list(dict.fromkeys(group_id.strip().lower() for group_id in host_groups))


def current_host_groups(current):
    """Return the lowercased host group IDs of the current exclusion."""
    return [
        group["id"].lower() for group in current.get("groups") or [] if group.get("id")
    ]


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
        module.fail_json(msg=f"More than one ML exclusion has the value {value}", changed=False)

    return matches[0] if matches else None


def check_status(module, result, query_result, ok_codes):
    """Fail on API errors, and on an unexpected status with no errors."""
    handle_return_errors(module, result, query_result)
    status_code = query_result["status_code"]
    if status_code not in ok_codes:
        module.fail_json(
            msg=f"Unexpected status {status_code} while managing the ML exclusion",
            **result,
        )


def diff_view(item):
    """Return the compared fields of an exclusion for the diff."""
    if not item:
        return {}
    return {
        "value": item.get("value"),
        "excluded_from": sorted(item.get("excluded_from") or []),
        "host_groups": sorted(current_host_groups(item)),
        "applied_globally": bool(item.get("applied_globally")),
    }


def groups_body(is_global, group_ids):
    """Return the groups list that the API takes."""
    return [GLOBAL_GROUP] if is_global else list(group_ids)


def resolve_groups(module, current):
    """Return (global, group IDs) that the user wants, or None for no change."""
    params = module.params
    apply_globally = params["apply_globally"]
    host_groups = wanted_host_groups(module)

    if apply_globally:
        return True, []

    if current is None:
        if host_groups is None:
            module.fail_json(
                msg="Creating an ML exclusion needs 'host_groups' or 'apply_globally: true'",
                changed=False,
            )
        return False, host_groups

    current_global = bool(current.get("applied_globally"))
    if host_groups is None:
        if apply_globally is False and current_global:
            module.fail_json(msg=GLOBAL_CURRENT_MSG, changed=False)
        return None

    # Leaving global needs apply_globally: false and purge (a user decision).
    if current_global and (apply_globally is not False or not params["purge_host_groups"]):
        module.fail_json(msg=GLOBAL_CURRENT_MSG, changed=False)

    if params["purge_host_groups"]:
        return False, host_groups

    current_ids = current_host_groups(current)
    return False, current_ids + [gid for gid in host_groups if gid not in current_ids]


def changed_fields(module, current):
    """Return the update body fields that differ from the current exclusion."""
    params = module.params
    changes = {}

    if (
        params["ml_exclusion_id"]
        and params["value"] is not None
        and params["value"] != current.get("value")
    ):
        changes["value"] = params["value"]

    excluded_from = params["excluded_from"]
    if excluded_from is not None and set(excluded_from) != set(
        current.get("excluded_from") or []
    ):
        changes["excluded_from"] = list(dict.fromkeys(excluded_from))

    groups = resolve_groups(module, current)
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
    if "excluded_from" in changes:
        after["excluded_from"] = sorted(changes["excluded_from"])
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
    if not params["excluded_from"]:
        module.fail_json(msg="Creating an ML exclusion needs 'excluded_from'", changed=False)

    is_global, group_ids = resolve_groups(module, None)
    body = {
        "value": params["value"],
        "excluded_from": list(dict.fromkeys(params["excluded_from"])),
        "groups": groups_body(is_global, group_ids),
    }
    if params["comment"] is not None:
        body["comment"] = params["comment"]

    after = {
        "value": body["value"],
        "excluded_from": body["excluded_from"],
        "applied_globally": is_global,
        "groups": [{"id": group_id} for group_id in group_ids],
    }
    result["changed"] = True
    result["diff"] = {"before": {}, "after": diff_view(after)}
    if module.check_mode:
        result["ml_exclusion"] = after
        return

    create_result = write(module, result, falcon.create_exclusions, (200, 201), body=body)
    result["ml_exclusion"] = (create_result["body"].get("resources") or [None])[0]


def handle_present(falcon, module, result, current):
    """Create the exclusion, or update the values that differ."""
    if current is None:
        handle_create(falcon, module, result)
        return

    changes = changed_fields(module, current)
    result["ml_exclusion"] = current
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
    result["ml_exclusion"] = (update_result["body"].get("resources") or [None])[0]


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


def gone_before_delete(delete_result):
    """Return True for a delete 404 where each error is a 404 (no such ID)."""
    errors = delete_result["body"].get("errors") or []
    return delete_result["status_code"] == 404 and bool(errors) and all(
        err.get("code") == 404 for err in errors
    )


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        required_one_of=[("value", "ml_exclusion_id")],
    )

    if not HAS_FALCONPY:
        module.fail_json(
            msg=missing_required_lib("falconpy"), exception=FALCONPY_IMPORT_ERROR
        )

    check_falconpy_version(module)
    validate_params(module)

    result = dict(changed=False)
    falcon = authenticate(module, MLExclusions)

    try:
        object_id = module.params["ml_exclusion_id"]
        if object_id:
            object_id = object_id.strip().lower()
            current = get_by_id(falcon, module, object_id)
            if current is None and module.params["state"] == "present":
                module.fail_json(msg=f"ML exclusion not found: {object_id}", **result)
        else:
            current = find_by_value(falcon, module, module.params["value"])

        if module.params["state"] == "present":
            handle_present(falcon, module, result, current)
        else:
            handle_absent(falcon, module, result, current)

    except Exception as e:
        # result["changed"] is true once write() sent a call.
        module.fail_json(
            msg=f"An error occurred while managing the ML exclusion: {str(e)}",
            **result,
        )

    if not module._diff:  # pylint: disable=protected-access
        result.pop("diff", None)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
