#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: user_role_assignment

short_description: Manage the roles of Falcon users

version_added: "4.17.0"

description:
  - Grant roles to a Falcon user and revoke roles from a Falcon user.
  - With I(state=present), the module grants each role in I(role_ids) that the
    user does not have. With I(purge=true), it also revokes each direct grant
    that is not in I(role_ids).
  - With I(state=absent), the module revokes each role in I(role_ids) that the
    user has.
  - The module manages only the direct role grants of the user in the CID
    of the user.
  - Purge does not revoke temporary grants (grants with an expiry time) or
    grants of C(dynauth_) role IDs.
  - The module never grants a role again that the user already holds, also
    when the user holds it as a temporary grant or as a C(dynauth_) grant.
  - The module finds the user by its UUID or by its email address.
  - The module manages only the users of the CID of the API credentials. With
    the credentials of a Flight Control parent CID, the API also finds the users
    of the child CIDs, and the module fails for such a user. To manage the
    users of a child CID, set I(member_cid) to that CID.

options:
  user_uuid:
    description:
      - The UUID of the user.
      - Spaces around the UUID are removed and the UUID is put in lower case.
      - Mutually exclusive with I(email). One of I(user_uuid) and I(email) is required.
    type: str
  email:
    description:
      - The email address of the user (the C(uid) of the user).
      - The email is compared without regard to case.
      - Mutually exclusive with I(user_uuid). One of I(user_uuid) and I(email) is required.
    type: str
  role_ids:
    description:
      - The IDs of the roles.
      - Role IDs are case-sensitive. The IDs of the default roles are names
        such as C(falconhost_read_only) or C(help_desk).
      - Spaces around each ID are removed and duplicate IDs are removed.
      - With I(state=present) and I(purge=true), an empty list revokes every
        direct grant of the user except the temporary and C(dynauth_) grants.
    type: list
    elements: str
    required: true
  state:
    description:
      - With C(present), the user has each role in I(role_ids).
      - With C(absent), the user has none of the roles in I(role_ids).
    type: str
    choices: ["present", "absent"]
    default: present
  purge:
    description:
      - With I(state=present), also revoke every direct grant of the user that
        is not in I(role_ids).
      - Purge does not revoke temporary grants (grants with an expiry time) or
        grants of C(dynauth_) role IDs.
      - Cannot be C(true) with I(state=absent).
    type: bool
    default: false

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

attributes:
  check_mode:
    support: full
    details:
      - Check mode makes only read calls.
      - With I(state=present), the API checks the role IDs only when it grants
        them, so an unknown role ID, or a role ID in the wrong case, fails only
        in a real run.
      - With I(state=absent), the module ignores each role ID that the user does
        not hold, also an unknown role ID or a role ID in the wrong case, so it
        reports no change and no error for it, in check mode and in a real run.

seealso:
  - module: crowdstrike.falcon.user
    description: Manage Falcon users.
  - module: crowdstrike.falcon.user_info
    description: Get information about Falcon users.
  - name: User Management API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/user-management

requirements:
  - User Management [B(READ), B(WRITE)] API scope
  - Sensor download [B(READ)] API scope (to read the CID of the API credentials)

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Grant two roles to a user by UUID
  crowdstrike.falcon.user_role_assignment:
    user_uuid: "0123abcd-4567-89ef-0123-456789abcdef"
    role_ids:
      - falconhost_read_only
      - help_desk

- name: Grant a role to a user by email
  crowdstrike.falcon.user_role_assignment:
    email: user@example.com
    role_ids:
      - falconhost_read_only

- name: Make falconhost_read_only the only direct role of the user
  crowdstrike.falcon.user_role_assignment:
    email: user@example.com
    role_ids:
      - falconhost_read_only
    purge: true

- name: Revoke a role from the user
  crowdstrike.falcon.user_role_assignment:
    email: user@example.com
    role_ids:
      - help_desk
    state: absent
"""

RETURN = r"""
user_uuid:
  description: The UUID of the user, in lower case.
  type: str
  returned: success
  sample: "0123abcd-4567-89ef-0123-456789abcdef"
cid:
  description:
    - The CID of the user and of the role grants, in lower case.
    - This is always the CID of the API credentials.
  type: str
  returned: success
  sample: "1234567890abcdef1234567890abcdef"
role_ids:
  description:
    - The IDs of the direct role grants of the user after the change, sorted.
    - In check mode, the planned IDs.
  type: list
  elements: str
  returned: success
  sample:
    - "falconhost_read_only"
    - "help_desk"
roles:
  description:
    - The direct role grants of the user after the change, read again from the API.
    - In check mode, the current grants.
  type: list
  elements: dict
  returned: success
  contains:
    role_id:
      description: The ID of the role.
      type: str
      returned: success
      sample: "falconhost_read_only"
    role_name:
      description: The name of the role.
      type: str
      returned: success
      sample: "Falcon Analyst - Read Only"
    grant_type:
      description: The type of the grant.
      type: str
      returned: success
      sample: "direct"
    cid:
      description: The CID of the grant.
      type: str
      returned: success
      sample: "1234567890abcdef1234567890abcdef"
    uuid:
      description: The UUID of the user.
      type: str
      returned: success
      sample: "0123abcd-4567-89ef-0123-456789abcdef"
granted:
  description: The IDs of the roles that the module granted, or would grant in check mode, sorted.
  type: list
  elements: str
  returned: success
  sample:
    - "help_desk"
revoked:
  description: The IDs of the roles that the module revoked, or would revoke in check mode, sorted.
  type: list
  elements: str
  returned: success
  sample: []
"""

import time
import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.diff_utils import (
    set_diff,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    call_with_retries,
    check_falconpy_version,
    check_status,
    fetch_all_pages,
    handle_return_errors,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.user_utils import (
    find_users_by_email,
    get_users,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import SensorDownload, UserManagement

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The grants API returns 400 for a page size over 500.
GRANTS_LIMIT = 500
# A grant or a revoke can show in the read only after some time.
POLL_INTERVAL = 2
POLL_TIMEOUT = 30

USER_ROLE_ASSIGNMENT_ARGS = {
    "user_uuid": {"type": "str", "required": False},
    "email": {"type": "str", "required": False},
    "role_ids": {"type": "list", "elements": "str", "required": True},
    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
    "purge": {"type": "bool", "default": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(USER_ROLE_ASSIGNMENT_ARGS)

    return args


def validate_params(module):
    """Validate and normalize the options before any API call.

    authenticate() logs in, so a bad option must fail before it.
    Returns the user UUID (or None), the email (or None) and the role IDs.
    """
    if module.params["purge"] and module.params["state"] == "absent":
        module.fail_json(msg="Parameter 'purge' cannot be true with state=absent")

    user_uuid = module.params["user_uuid"]
    if user_uuid is not None:
        user_uuid = user_uuid.strip().lower()
        if not user_uuid:
            module.fail_json(msg="Parameter 'user_uuid' must not be empty")

    email = module.params["email"]
    if email is not None:
        email = email.strip().lower()
        if not email:
            module.fail_json(msg="Parameter 'email' must not be empty")

    # Role IDs are case-sensitive, so only spaces are removed.
    role_ids = list(dict.fromkeys(role_id.strip() for role_id in module.params["role_ids"]))
    if "" in role_ids:
        module.fail_json(msg="Parameter 'role_ids' must not have an empty role ID")

    return user_uuid, email, role_ids


def find_user(module, result, falcon, user_uuid, email):
    """Return the user of the UUID or the email, and fail when it does not exist.

    A grant to a deleted user gives a 500, so the module checks the user first.
    """
    if user_uuid is not None:
        users, dummy = get_users(module, result, falcon, [user_uuid])
        users = [user for user in users if (user.get("uuid") or "").strip().lower() == user_uuid]
    else:
        users = find_users_by_email(module, result, falcon, email)
        if len(users) > 1:
            module.fail_json(msg="More than one user has this email", **result)
    if not users:
        module.fail_json(msg="User not found", **result)
    return users[0]


def read_own_cid(module, result):
    """Return the CID of the API credentials, in lower case.

    The token does not carry the CID, so it comes from the CCID of the sensor
    download API, which is '<cid>-<checksum>'.
    """
    api_result = call_with_retries(authenticate(module, SensorDownload).get_sensor_installer_ccid)
    check_status(module, result, api_result, "reading the CID of the API credentials", ok_statuses=(200,))
    resources = (api_result.get("body") or {}).get("resources") or []
    ccid = resources[0] if resources and isinstance(resources[0], str) else ""
    cid = ccid.rsplit("-", 1)[0].strip().lower()
    if not cid:
        module.fail_json(msg="The API returned no CID for the API credentials", **result)
    return cid


def read_grants(module, result, falcon, user_uuid, cid):
    """Return the direct grants of the user in cid.

    Grants of another CID are left out.
    """
    grants, dummy = fetch_all_pages(
        module, result, falcon.get_user_roles_combined,
        {"user_uuid": user_uuid, "cid": cid, "direct_only": True},
        GRANTS_LIMIT, action="reading the roles of the user", id_key=None,
    )
    return [
        grant for grant in grants
        if (grant.get("cid") or "").strip().lower() == cid
    ]


def is_managed(grant):
    """Return False for a temporary grant (with an expiry time) or a dynauth_ grant.

    Purge does not revoke these grants.
    """
    role_id = (grant.get("role_id") or "").strip()
    return not grant.get("expires_at") and not role_id.startswith("dynauth_")


def role_set(grants):
    """Return the set of role IDs of the grants."""
    return {(grant.get("role_id") or "").strip() for grant in grants}


def refused(result, api_result, first_write):
    """Set changed to False when the API refused the first write call.

    A 4xx means that the API made no change. A 4xx on the revoke after a
    grant that worked keeps changed True. Any other error can come after the
    API applied the write, so changed stays True.
    """
    if first_write and 400 <= api_result["status_code"] < 500:
        result["changed"] = False


def roles_action(module, result, falcon, body, first_write):
    """Send one grant or revoke call. body has the action, the user, the CID and the role IDs."""
    # From here on, a failure can come after the API applied the change.
    result["changed"] = True
    api_result = call_with_retries(
        falcon.user_roles_action, retry_server_errors=False, body=body
    )
    refused(result, api_result, first_write)
    handle_return_errors(module, result, api_result, f"sending the {body['action']} of the roles")


def read_until(module, result, falcon, target, planned):
    """Read the grants again until the role IDs equal planned, or the time is up.

    target has the uuid of the user and the cid.
    """
    deadline = time.time() + POLL_TIMEOUT
    while True:
        grants = read_grants(module, result, falcon, target["uuid"], target["cid"])
        if role_set(grants) == planned:
            return grants
        if time.time() >= deadline:
            module.warn(
                "The roles of the user that the API returns do not match the planned roles yet. "
                "The module returns the last read."
            )
            return grants
        time.sleep(POLL_INTERVAL)


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        mutually_exclusive=[("user_uuid", "email")],
        required_one_of=[("user_uuid", "email")],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    user_uuid, email, role_ids = validate_params(module)
    state = module.params["state"]
    wanted = set(role_ids)

    result = dict(changed=False, granted=[], revoked=[])

    falcon = authenticate(module, UserManagement)

    try:
        user = find_user(module, result, falcon, user_uuid, email)
        user_uuid = (user.get("uuid") or "").strip().lower()
        # The grant API needs a CID in lower case; the module uses the CID of the user.
        cid = (user.get("cid") or "").strip().lower()
        if not cid:
            module.fail_json(msg="The API returned the user without a CID", **result)
        # With Flight Control parent credentials, the user lookups also return
        # the users of the child CIDs.
        if cid != read_own_cid(module, result):
            module.fail_json(
                msg="The user is in another CID than the API credentials. "
                    "To manage the users of a child CID, set member_cid to that CID.",
                **result,
            )
        result.update(user_uuid=user_uuid, cid=cid)

        grants = read_grants(module, result, falcon, user_uuid, cid)
        held = role_set(grants)
        managed = role_set(grant for grant in grants if is_managed(grant))

        if state == "present":
            # held has the temporary and dynauth_ grants too, so they are not granted again.
            to_grant = wanted - held
            to_revoke = managed - wanted if module.params["purge"] else set()
        else:
            to_grant = set()
            to_revoke = wanted & held
        planned = (held | to_grant) - to_revoke

        result.update(granted=sorted(to_grant), revoked=sorted(to_revoke))
        set_diff(module, result, {"role_ids": sorted(held)}, {"role_ids": sorted(planned)})

        if module.check_mode or not (to_grant or to_revoke):
            result["changed"] = bool(to_grant or to_revoke)
            result.update(role_ids=sorted(planned), roles=grants)
            module.exit_json(**result)

        target = {"uuid": user_uuid, "cid": cid}
        # Grant first: a failed revoke then leaves the wanted roles in place.
        if to_grant:
            body = dict(target, action="grant", role_ids=sorted(to_grant))
            roles_action(module, result, falcon, body, True)
        if to_revoke:
            body = dict(target, action="revoke", role_ids=sorted(to_revoke))
            roles_action(module, result, falcon, body, not to_grant)

        grants = read_until(module, result, falcon, target, planned)
        result.update(role_ids=sorted(role_set(grants)), roles=grants)
        set_diff(module, result, {"role_ids": sorted(held)}, {"role_ids": result["role_ids"]})

    except Exception as e:
        # result["changed"] is True once a write call started, also when the write raised.
        module.fail_json(
            msg=f"An error occurred while managing the roles of the user: {e}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
