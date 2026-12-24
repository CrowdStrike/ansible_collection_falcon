#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: user_group

short_description: Manage Flight Control user groups

version_added: "4.17.0"

description:
  - Create, update and delete Falcon Flight Control user groups, and manage their members.
  - The same task creates the user group when it is missing, updates its name, description
    and members when they are different, and deletes it with I(state=absent).
  - The module finds the user group by I(user_group_id), or by I(name) when no ID is given.

options:
  state:
    description:
      - The desired state of the user group.
      - With C(absent), the module removes all the members of the group first, because the
        API does not delete a group that has members.
    type: str
    choices: ["present", "absent"]
    default: present
  name:
    description:
      - The name of the user group.
      - Without I(user_group_id), the module finds the group by this name. The name must match
        exactly, with the same case. Two groups can have names that differ only in case.
      - With I(user_group_id), the module renames the group to this name.
      - Required to create a group.
      - Spaces around the name are removed. Must be 1 to 100 characters.
    type: str
  user_group_id:
    description:
      - The ID of an existing user group.
      - The ID is compared without regard to case.
      - With I(state=present), the module fails when no group has this ID.
    type: str
  description:
    description:
      - The description of the user group.
      - An empty string removes the description.
      - When not set, the module keeps the current description.
      - Must be at most 500 characters.
    type: str
  user_uuids:
    description:
      - The UUIDs of the users that are members of the group.
      - The UUIDs are compared without regard to case and sent in lower case. A UUID that is in
        the list more than once counts once.
      - The module adds the users that are not in the group yet. With I(purge_user_uuids=true),
        it also removes the members that are not in the list.
      - Each UUID must be a user of the CID. The API fails with an internal error for an
        unknown UUID.
      - A group can have at most 500 members. The module checks this before any change.
      - When not set, the module does not change the members of the group.
      - Ignored with I(state=absent).
    type: list
    elements: str
  purge_user_uuids:
    description:
      - If I(purge_user_uuids=true) and I(user_uuids) is set, the module removes the members of
        the group that are not in I(user_uuids).
      - If I(user_uuids) is not set, the module does not change the members, even if
        I(purge_user_uuids=true).
      - With I(user_uuids=[]) and I(purge_user_uuids=true), the module removes all the members
        of the group.
    type: bool
    default: false

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

seealso:
  - module: crowdstrike.falcon.user_group_info
    description: Get information about Flight Control user groups.
  - module: crowdstrike.falcon.user
    description: Create, update and delete Falcon users.
  - name: Flight Control API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/flight-control

requirements:
  - Flight Control [B(READ), B(WRITE)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Create a user group with two members
  crowdstrike.falcon.user_group:
    name: ansible-example-group
    description: An example user group
    user_uuids:
      - "00000000-0000-4000-8000-000000000001"
      - "00000000-0000-4000-8000-000000000002"
  register: group_result

- name: Set the exact members of the group
  crowdstrike.falcon.user_group:
    name: ansible-example-group
    user_uuids:
      - "00000000-0000-4000-8000-000000000001"
    purge_user_uuids: true

- name: Rename the group
  crowdstrike.falcon.user_group:
    user_group_id: "{{ group_result.user_group.user_group_id }}"
    name: ansible-example-group-renamed

- name: Remove the group
  crowdstrike.falcon.user_group:
    name: ansible-example-group-renamed
    state: absent
"""

RETURN = r"""
user_group:
  description:
    - The user group after the change, read again from the API.
    - With I(state=absent), the user group before the delete, or an empty dict when it did not exist.
    - In check mode, the user group as the change would make it. For a create, I(user_group_id)
      and I(cid) are C(null).
  type: dict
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
from ansible_collections.crowdstrike.falcon.plugins.module_utils.diff_utils import (
    diff_view,
    set_diff,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    call_with_retries,
    check_falconpy_version,
    handle_return_errors,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.user_group_utils import (
    build_group,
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

# The diff keys and the fields of the returned group that they show.
DIFF_FIELDS = {"name": "name", "description": "description", "user_uuids": "user_uuids"}

MAX_NAME = 100
MAX_DESCRIPTION = 500
MAX_MEMBERS = 500

# The per-member errors of an add or a remove that mean the member is already as wanted.
MEMBER_OK_ERRORS = ("already a member", "is not associated")

USER_GROUP_ARGS = {
    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
    "name": {"type": "str", "required": False},
    "user_group_id": {"type": "str", "required": False},
    "description": {"type": "str", "required": False},
    "user_uuids": {"type": "list", "elements": "str", "required": False},
    "purge_user_uuids": {"type": "bool", "default": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(USER_GROUP_ARGS)

    return args


def validate_params(module):
    """Validate and normalize the options before any API call."""
    params = module.params
    if params["name"] is not None:
        params["name"] = params["name"].strip()
        if not params["name"] or len(params["name"]) > MAX_NAME:
            module.fail_json(msg=f"Parameter 'name' must be 1 to {MAX_NAME} characters")

    if params["user_group_id"] is not None:
        params["user_group_id"] = params["user_group_id"].strip().lower()
        if not params["user_group_id"]:
            module.fail_json(msg="Parameter 'user_group_id' must not be empty")

    description = params["description"]
    if description is not None and len(description) > MAX_DESCRIPTION:
        module.fail_json(msg=f"Parameter 'description' must be at most {MAX_DESCRIPTION} characters")

    uuids = params["user_uuids"]
    if uuids is not None:
        if any(not uuid.strip() for uuid in uuids):
            module.fail_json(msg="Parameter 'user_uuids' must not contain an empty UUID")
        params["user_uuids"] = normalize_uuids(uuids)
        if len(params["user_uuids"]) > MAX_MEMBERS:
            module.fail_json(msg=f"A user group can have at most {MAX_MEMBERS} members")


class Writer:
    """Send the write calls and keep the changed value of the result right.

    A 4xx on the first write means that the API made no change, so changed
    is False. After a write was sent, every failure keeps changed True: a
    5xx or an exception can come after the API applied the write.
    """

    def __init__(self, module, result, falcon):
        self.module = module
        self.result = result
        self.falcon = falcon
        self.sent = False

    def call(self, method, action, ok_errors=(), hint=None, **kwargs):  # pylint: disable=too-many-arguments
        """Send one write call and fail on any error that is not in ok_errors.

        hint is added to the message of a 5xx failure. Returns the API result.
        """
        first = not self.sent
        self.sent = True
        self.result["changed"] = True
        api_result = call_with_retries(method, retry_server_errors=False, **kwargs)
        status_code = api_result["status_code"]
        body = api_result.get("body") or {}
        errors = [
            err for err in body.get("errors") or []
            if not (
                isinstance(err, dict)
                and any(text in (err.get("message") or "").lower() for text in ok_errors)
            )
        ]
        if not errors and 200 <= status_code < 300:
            return api_result

        if first and self.refused(status_code, body, errors):
            self.result["changed"] = False
        if errors:
            self.result["errors"] = errors
            first_error = errors[0]
            msg = first_error.get("message") if isinstance(first_error, dict) else str(first_error)
            msg = msg or "An unknown error occurred."
        else:
            msg = f"Unexpected status {status_code} while {action}"
        if hint and status_code >= 500:
            msg = f"{msg}. {hint}"
        self.module.fail_json(msg=msg, **self.result)
        return api_result

    @staticmethod
    def refused(status_code, body, errors):
        """Return True when the API refused the call and changed nothing."""
        if 400 <= status_code < 500:
            return True
        # A 207 with only 4xx errors and no resources (for example a duplicate name).
        return (
            status_code == 207
            and not body.get("resources")
            and bool(errors)
            and all(isinstance(err, dict) and 400 <= (err.get("code") or 0) < 500 for err in errors)
        )


def find_group(module, result, falcon):
    """Return the current group with its members, or None.

    By user_group_id when it is set, else by the exact name.
    """
    group_id = module.params["user_group_id"]
    if group_id is not None:
        groups = read_groups(module, result, falcon, [group_id], missing_ok=True)
        return groups[0] if groups else None

    ids = query_group_ids(module, result, falcon, name=module.params["name"])
    if len(ids) > 1:
        module.fail_json(msg=f"More than one user group is named '{module.params['name']}'", **result)
    if not ids:
        return None
    groups = read_groups(module, result, falcon, ids, missing_ok=True)
    return groups[0] if groups else None


def read_back(module, result, falcon, group_id, fallback):
    """Return the group read again from the API, or fallback when it is gone."""
    groups = read_groups(module, result, falcon, [group_id], missing_ok=True)
    return groups[0] if groups else fallback


def add_members(writer, group_id, uuids):
    """Add the users to the group."""
    # The API gives a 500 for a UUID that is not a user of the CID.
    return writer.call(
        writer.falcon.add_user_group_members, "adding user group members",
        ok_errors=MEMBER_OK_ERRORS[:1],
        hint="Check that each UUID in user_uuids is a user of this CID",
        body={"resources": [{"user_group_id": group_id, "user_uuids": uuids}]},
    )


def remove_members(writer, group_id, uuids):
    """Remove the users from the group."""
    return writer.call(
        writer.falcon.delete_user_group_members, "removing user group members",
        ok_errors=MEMBER_OK_ERRORS[1:],
        body={"resources": [{"user_group_id": group_id, "user_uuids": uuids}]},
    )


def plan_members(module, current_uuids):
    """Return the member UUIDs to add and to remove.

    The API can store an upper-case UUID as its own member. A member counts
    as wanted when its lower-case form is in user_uuids. A purge removes
    each other member in the form that the API stores, and also an
    upper-case member, whose lower-case form is then added.
    """
    wanted = module.params["user_uuids"]
    if wanted is None:
        return [], []
    to_remove = []
    if module.params["purge_user_uuids"]:
        wanted_set = set(wanted)
        to_remove = [uuid for uuid in current_uuids if uuid not in wanted_set]
    removed = set(to_remove)
    kept = {uuid.lower() for uuid in current_uuids if uuid not in removed}
    to_add = [uuid for uuid in wanted if uuid not in kept]
    return to_add, to_remove


def check_member_limit(module, result, count):
    """Fail before any write when the group would have too many members."""
    if count > MAX_MEMBERS:
        module.fail_json(
            msg=f"A user group can have at most {MAX_MEMBERS} members; the change would give {count}",
            **result,
        )


def create_group(module, result, falcon):
    """Create the group and add its members."""
    name = module.params["name"]
    if name is None:
        module.fail_json(msg="Parameter 'name' is required to create a user group", **result)

    uuids = module.params["user_uuids"] or []
    description = module.params["description"]
    planned = build_group(
        {"user_group_id": None, "cid": None, "name": name, "description": description or ""},
        uuids,
    )
    result["changed"] = True
    set_diff(module, result, {}, diff_view(planned, DIFF_FIELDS))
    if module.check_mode:
        result["user_group"] = planned
        return

    item = {"name": name}
    if description is not None:
        item["description"] = description
    writer = Writer(module, result, falcon)
    api_result = writer.call(
        falcon.create_user_groups, "creating the user group", body={"resources": [item]}
    )
    created = ((api_result.get("body") or {}).get("resources") or [{}])[0]
    group_id = (created.get("user_group_id") or "").lower()
    if not group_id:
        module.fail_json(msg="The API did not return the ID of the new user group", **result)

    if uuids:
        add_members(writer, group_id, uuids)

    group = read_back(module, result, falcon, group_id, build_group(created, uuids))
    result["user_group"] = group
    set_diff(module, result, {}, diff_view(group, DIFF_FIELDS))


def update_group(module, result, falcon, current):
    """Update the name, the description and the members when they differ."""
    group_id = current["user_group_id"]
    name = module.params["name"]
    description = module.params["description"]
    wanted_name = name if name is not None else current["name"]
    wanted_description = description if description is not None else current["description"]
    update = wanted_name != current["name"] or wanted_description != current["description"]

    to_add, to_remove = plan_members(module, current["user_uuids"])
    removed = set(to_remove)
    final_uuids = [uuid for uuid in current["user_uuids"] if uuid not in removed] + to_add
    check_member_limit(module, result, len(final_uuids))

    if not (update or to_add or to_remove):
        return

    planned = build_group(
        dict(current, name=wanted_name, description=wanted_description), final_uuids
    )
    result["changed"] = True
    set_diff(module, result, diff_view(current, DIFF_FIELDS), diff_view(planned, DIFF_FIELDS))
    if module.check_mode:
        result["user_group"] = planned
        return

    writer = Writer(module, result, falcon)
    if update:
        # The API needs the name on every update, and clears a description that is not sent.
        writer.call(
            falcon.update_user_groups, "updating the user group",
            body={"resources": [{
                "user_group_id": group_id, "name": wanted_name, "description": wanted_description,
            }]},
        )
    # Remove first, so that the group stays within the member limit.
    if to_remove:
        remove_members(writer, group_id, to_remove)
    if to_add:
        add_members(writer, group_id, to_add)

    group = read_back(module, result, falcon, group_id, planned)
    result["user_group"] = group
    set_diff(module, result, diff_view(current, DIFF_FIELDS), diff_view(group, DIFF_FIELDS))


def delete_group(module, result, falcon, current):
    """Remove all the members of the group, then delete it."""
    result["changed"] = True
    set_diff(module, result, diff_view(current, DIFF_FIELDS), {})
    if module.check_mode:
        return

    writer = Writer(module, result, falcon)
    # The API does not delete a group that has members.
    if current["user_uuids"]:
        remove_members(writer, current["user_group_id"], current["user_uuids"])

    first = not writer.sent
    api_result = call_with_retries(
        falcon.delete_user_groups, retry_server_errors=False,
        user_group_ids=[current["user_group_id"]],
    )
    writer.sent = True
    errors = (api_result.get("body") or {}).get("errors") or []
    gone = (
        api_result["status_code"] == 207
        and errors
        and all(isinstance(err, dict) and err.get("code") == 404 for err in errors)
    )
    if gone:
        # The group was deleted after the read.
        if first:
            result["changed"] = False
            result.pop("diff", None)
        return
    if first and Writer.refused(api_result["status_code"], api_result.get("body") or {}, errors):
        result["changed"] = False
    handle_return_errors(module, result, api_result, "deleting the user group")


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        required_one_of=[("name", "user_group_id")],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    validate_params(module)
    state = module.params["state"]

    result = dict(changed=False, user_group={})

    falcon = authenticate(module, FlightControl)

    try:
        current = find_group(module, result, falcon)
        if current is not None:
            result["user_group"] = current

        if state == "absent":
            if current is not None:
                delete_group(module, result, falcon, current)
        elif current is None:
            if module.params["user_group_id"] is not None:
                module.fail_json(
                    msg=f"User group not found: {module.params['user_group_id']}", **result
                )
            create_group(module, result, falcon)
        else:
            update_group(module, result, falcon, current)

    except Exception as e:
        # result["changed"] is True once a write call started, also when the write raised.
        module.fail_json(
            msg=f"An error occurred while managing the user group: {e}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
