#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: user

short_description: Manage Falcon users

version_added: "4.17.0"

description:
  - Create, update and delete Falcon users.
  - The same task creates the user when it is missing, updates its names when
    they are different, and deletes it with I(state=absent).
  - The module finds the user by its email address.
  - The module manages only the users of the CID of the API credentials. With
    the credentials of a Flight Control parent CID, the API also finds the users
    of the child CIDs. For such a user, the module fails with I(state=present)
    and makes no change with I(state=absent). To manage the users of a child CID,
    set I(member_cid) to that CID.

options:
  state:
    description:
      - The desired state of the user.
    type: str
    choices: ["present", "absent"]
    default: present
  email:
    description:
      - The email address of the user. It is the login of the user (the C(uid)).
      - The email is compared without regard to case. The API stores it in lower case.
      - The email of a user cannot change. A different email is a different user.
      - The domain of the email must be on the allowlist of the CID.
    type: str
    required: true
  first_name:
    description:
      - The first name of the user.
      - Required with I(last_name) when I(state=present) and the user does not exist.
      - When the user exists and this option is not set, the module keeps the current first name.
      - Must not be empty. Spaces around the name are removed.
    type: str
  last_name:
    description:
      - The last name of the user.
      - Required with I(first_name) when I(state=present) and the user does not exist.
      - When the user exists and this option is not set, the module keeps the current last name.
      - Must not be empty. Spaces around the name are removed.
    type: str
  password:
    description:
      - The password of a new user.
      - Used only when the module creates the user. The module does not compare
        it and does not change the password of an existing user.
      - When not set, Falcon emails the user a link to set a password.
      - The API refuses a weak password with the error C(invalid input).
    type: str

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

attributes:
  check_mode:
    support: full
    details:
      - Check mode makes only read calls. The API checks the email domain and the
        password only when it creates the user, so these errors show only in a real run.

seealso:
  - module: crowdstrike.falcon.user_info
    description: Get information about Falcon users.
  - name: User Management API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/user-management

requirements:
  - User Management [B(READ), B(WRITE)] API scope
  - Sensor download [B(READ)] API scope (to read the CID of the API credentials when the user exists)

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Create a user
  crowdstrike.falcon.user:
    email: user@example.com
    first_name: Example
    last_name: User

- name: Change the last name of the user
  crowdstrike.falcon.user:
    email: user@example.com
    last_name: Person

- name: Create a user with a password
  crowdstrike.falcon.user:
    email: user2@example.com
    first_name: Second
    last_name: User
    password: "{{ vault_user_password }}"

- name: Remove the user
  crowdstrike.falcon.user:
    email: user@example.com
    state: absent
"""

RETURN = r"""
user:
  description:
    - The user after the change, read again from the API.
    - With I(state=absent), the user before the delete, or an empty dict when it did not exist.
    - In check mode, the current user, or an empty dict when the module would create it.
  type: dict
  returned: success
  contains:
    uuid:
      description: The UUID of the user.
      type: str
      returned: success
      sample: "0123abcd-4567-89ef-0123-456789abcdef"
    uid:
      description: The email address of the user, in lower case.
      type: str
      returned: success
      sample: "user@example.com"
    first_name:
      description: The first name of the user.
      type: str
      returned: success
      sample: "Example"
    last_name:
      description: The last name of the user.
      type: str
      returned: success
      sample: "User"
    cid:
      description: The CID of the user.
      type: str
      returned: success
      sample: "1234567890abcdef1234567890abcdef"
    status:
      description: The status of the user.
      type: str
      returned: success
      sample: "active"
    created_at:
      description: The time when the user was created.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000Z"
    updated_at:
      description: The time when the user was last changed.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000Z"
    last_login_at:
      description: The time when the user last logged in.
      type: str
      returned: when the user has logged in
      sample: "2026-01-01T00:00:00.000000Z"
    factors:
      description: The multi-factor authentication factors of the user.
      type: list
      elements: str
      returned: when the user has a factor
      sample:
        - "TOTP"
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
from ansible_collections.crowdstrike.falcon.plugins.module_utils.user_utils import (
    find_users_by_email,
    get_users,
    read_own_cid,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import UserManagement

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The diff keys and the API fields that they show. The password is never in the diff.
DIFF_FIELDS = {"email": "uid", "first_name": "first_name", "last_name": "last_name"}

USER_ARGS = {
    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
    "email": {"type": "str", "required": True},
    "first_name": {"type": "str", "required": False},
    "last_name": {"type": "str", "required": False},
    "password": {"type": "str", "required": False, "no_log": True},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(USER_ARGS)

    return args


def validate_params(module):
    """Validate and normalize the options before any API call.

    Returns the email and the first and last name, normalized,
    keyed by diff key (None for an option that is not set).
    """
    email = module.params["email"].strip().lower()
    if not email:
        module.fail_json(msg="Parameter 'email' must not be empty")

    names = {}
    for key in ("first_name", "last_name"):
        value = module.params[key]
        if value is not None:
            value = value.strip()
            # The API refuses an empty name.
            if not value:
                module.fail_json(msg=f"Parameter '{key}' must not be empty")
        names[key] = value

    return dict(names, email=email)


def find_user(module, result, falcon, email):
    """Return the user with this email in the CID of the API credentials, or None.

    With Flight Control parent credentials, the search also finds the users of
    child CIDs. The CID is read only when the search found a user, so a create
    needs no Sensor download scope.
    """
    users = find_users_by_email(module, result, falcon, email)
    if users:
        own_cid = read_own_cid(module, result)
        own = [user for user in users if (user.get("cid") or "").strip().lower() == own_cid]
        if not own and module.params["state"] == "present":
            # A create would collide with the user of the other CID.
            module.fail_json(
                msg="The user is in another CID than the API credentials. "
                "To manage the users of a child CID, set member_cid to that CID.",
                **result,
            )
        users = own
    if len(users) > 1:
        module.fail_json(msg="More than one user has this email", **result)
    return users[0] if users else None


def read_back(module, result, falcon, uuid, fallback):
    """Return the user read again from the API, or fallback when the get has none."""
    users, dummy = get_users(module, result, falcon, [uuid])
    return users[0] if users else fallback


def refused(result, api_result):
    """Set changed to False when the API refused a write call.

    A 4xx (for example 409 for an email in use, or 400 for an email domain that
    the CID does not allow) means that the API made no change. Any other error
    can come after the API applied the write: FalconPy returns 500 for a
    timeout or a dropped connection, so changed stays True.
    """
    if 400 <= api_result["status_code"] < 500:
        result["changed"] = False


def create_user(module, result, falcon, planned):
    """Create the user."""
    if planned["first_name"] is None or planned["last_name"] is None:
        module.fail_json(msg="first_name and last_name are required to create a user", **result)

    set_diff(module, result, {}, diff_view(None, DIFF_FIELDS, planned))
    if module.check_mode:
        result["changed"] = True
        return

    body = {"uid": planned["email"], "first_name": planned["first_name"], "last_name": planned["last_name"]}
    if module.params["password"] is not None:
        body["password"] = module.params["password"]

    # From here on, a failure can come after the API made the user.
    result["changed"] = True
    api_result = call_with_retries(falcon.create_user_mssp, retry_server_errors=False, body=body)
    refused(result, api_result)
    handle_return_errors(module, result, api_result, "creating the user")

    created = ((api_result.get("body") or {}).get("resources") or [{}])[0]
    uuid = (created.get("uuid") or "").lower()
    user = read_back(module, result, falcon, uuid, created) if uuid else created
    result["user"] = user
    set_diff(module, result, {}, diff_view(user, DIFF_FIELDS))


def update_user(module, result, falcon, current, names):
    """Update the names of the user when they differ."""
    wanted = {
        key: names[key] if names[key] is not None else current.get(key)
        for key in ("first_name", "last_name")
    }
    if all(wanted[key] == current.get(key) for key in wanted):
        return

    result["changed"] = True
    set_diff(
        module,
        result,
        diff_view(current, DIFF_FIELDS),
        diff_view(current, DIFF_FIELDS, wanted),
    )
    if module.check_mode:
        return

    uuid = current["uuid"].lower()
    # The API needs both names, so the update sends the current value of a name that is not set.
    api_result = call_with_retries(
        falcon.update_user_mssp, retry_server_errors=False, user_uuid=uuid, body=wanted
    )
    refused(result, api_result)
    handle_return_errors(module, result, api_result, "updating the user")
    result["user"] = read_back(module, result, falcon, uuid, dict(current, **wanted))


def delete_user(module, result, falcon, current):
    """Delete the user."""
    result["changed"] = True
    set_diff(module, result, diff_view(current, DIFF_FIELDS), {})
    if module.check_mode:
        return

    api_result = call_with_retries(
        falcon.delete_user_mssp, retry_server_errors=False, user_uuid=current["uuid"].lower()
    )
    if api_result["status_code"] == 404:
        # The user was deleted after the search.
        result["changed"] = False
        result.pop("diff", None)
        return
    refused(result, api_result)
    handle_return_errors(module, result, api_result, "deleting the user")


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    planned = validate_params(module)
    email = planned["email"]
    state = module.params["state"]

    result = dict(changed=False, user={})

    falcon = authenticate(module, UserManagement)

    try:
        current = find_user(module, result, falcon, email)
        if current is not None:
            result["user"] = current

        if state == "absent":
            if current is not None:
                delete_user(module, result, falcon, current)
        elif current is None:
            create_user(module, result, falcon, planned)
        else:
            update_user(module, result, falcon, current, planned)

    except Exception as e:
        # result["changed"] is True once a write call started, also when the write raised.
        module.fail_json(
            msg=f"An error occurred while managing the user: {e}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
