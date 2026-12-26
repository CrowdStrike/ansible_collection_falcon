#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: user_info

short_description: Get information about Falcon users

version_added: "4.17.0"

description:
  - Returns details of Falcon users.
  - Gets users by UUID, by email, or searches for them with an FQL filter.
  - With no option, returns every user.
  - With the credentials of a Flight Control parent CID, the result can also
    have the users of the child CIDs. The C(cid) of each user shows its CID.

options:
  user_ids:
    description:
      - The UUIDs of the users to get.
      - The UUIDs are compared without regard to case. Each UUID is sent once.
      - An empty list returns no users.
      - The module fails when a UUID does not exist.
        Then the failed result has the users that were found in RV(users).
      - Mutually exclusive with I(email), I(filter), I(sort), I(limit) and I(offset).
    type: list
    elements: str
  email:
    description:
      - The email address (the C(uid)) of the user to get.
      - The email is compared without regard to case.
      - For an email with a single quote or a backslash, the module searches for the emails that
        start with the part before that character, then keeps only the exact email.
      - Returns one user, or no user when no user has this email.
      - Can be combined with I(filter) and I(sort).
      - Mutually exclusive with I(user_ids), I(limit) and I(offset).
    type: str
  filter:
    description:
      - The FQL filter to search for users.
      - C(uid:'user@example.com') matches one email exactly, without regard to case.
      - C(uid:*'user*') and C(uid:*'*@example.com') match emails with a C(*) wildcard.
        The C(~) operator does not work on C(uid).
      - C(first_name:'Example') and C(last_name:'User') match a name exactly, without regard to case.
      - C(status:'active') and C(cid:'<CID>') match the status and the CID of the users.
        The CID must be in lower case.
      - A filter on a field that the API does not know fails with an error.
      - With I(email), the module joins the email and the filter with C(+) (AND).
      - Mutually exclusive with I(user_ids).
    type: str
  sort:
    description:
      - The property and direction to sort the results by.
      - C(uid) sorts in byte order. C(first_name) and C(last_name) sort without regard to case.
      - Mutually exclusive with I(user_ids).
    type: str
    choices:
      - uid.asc
      - uid.desc
      - first_name.asc
      - first_name.desc
      - last_name.asc
      - last_name.desc
      - created_at.asc
      - created_at.desc
      - status.asc
      - status.desc
      - last_login_at.asc
      - last_login_at.desc
  limit:
    description:
      - The maximum number of users to return in one page.
      - Must be between 1 and 500.
      - When neither I(limit) nor I(offset) is set, the module returns all the
        users that match. When one of them is set, the module returns only that
        page, with C(100) as the default limit and C(0) as the default offset.
      - Mutually exclusive with I(user_ids) and I(email).
    type: int
  offset:
    description:
      - The number of users to skip before the first one returned.
      - Mutually exclusive with I(user_ids) and I(email).
    type: int

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.read_only

seealso:
  - module: crowdstrike.falcon.user
    description: Create, update and delete Falcon users.
  - name: User Management API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/user-management

requirements:
  - User Management [B(READ)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Get all users
  crowdstrike.falcon.user_info:

- name: Get users by UUID
  crowdstrike.falcon.user_info:
    user_ids:
      - "0123abcd-4567-89ef-0123-456789abcdef"
      - "89abcdef-0123-4567-89ab-cdef01234567"

- name: Get a user by email
  crowdstrike.falcon.user_info:
    email: user@example.com

- name: Get all users of an email domain
  crowdstrike.falcon.user_info:
    filter: "uid:*'*@example.com'"

- name: Get the first 10 users, sorted by email
  crowdstrike.falcon.user_info:
    sort: uid.asc
    limit: 10
"""

RETURN = r"""
users:
  description:
    - The users that match the UUIDs, the email or the filter.
    - For I(user_ids), in the order of the request. For a search, in the order of the search.
    - An empty list when nothing matches.
  type: list
  elements: dict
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
meta:
  description: Metadata about the query results.
  type: dict
  returned: success
  contains:
    pagination:
      description:
        - Pagination information.
        - For I(user_ids) and I(email), the limit and the total are the number of users returned.
      type: dict
      returned: success
      contains:
        offset:
          description: The starting index used for this query.
          type: int
          returned: success
          sample: 0
        limit:
          description: The limit used for this query.
          type: int
          returned: success
          sample: 100
        total:
          description: The total number of users that match the query.
          type: int
          returned: success
          sample: 56
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
    normalize_ids,
    search_info,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.user_utils import (
    MAX_LIMIT,
    find_users_by_email,
    get_users,
    in_order,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import UserManagement

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

SORT_CHOICES = [
    f"{prop}.{direction}"
    for prop in ("uid", "first_name", "last_name", "created_at", "status", "last_login_at")
    for direction in ("asc", "desc")
]

USER_INFO_ARGS = {
    "user_ids": {"type": "list", "elements": "str", "required": False},
    "email": {"type": "str", "required": False},
    "filter": {"type": "str", "required": False},
    "sort": {"type": "str", "choices": SORT_CHOICES, "required": False},
    "limit": {"type": "int", "required": False},
    "offset": {"type": "int", "required": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(USER_INFO_ARGS)

    return args


def validate_params(module):
    """Validate module parameters before any API call."""
    ids = module.params["user_ids"]
    if ids is not None and any(not user_id.strip() for user_id in ids):
        module.fail_json(msg="Parameter 'user_ids' must not contain an empty UUID")

    email = module.params["email"]
    if email is not None and not email.strip():
        module.fail_json(msg="Parameter 'email' must not be empty")

    limit = module.params["limit"]
    if limit is not None and (limit < 1 or limit > MAX_LIMIT):
        module.fail_json(msg=f"Parameter 'limit' must be between 1 and {MAX_LIMIT}")

    offset = module.params["offset"]
    if offset is not None and offset < 0:
        module.fail_json(msg="Parameter 'offset' must be 0 or greater")


def get_by_ids(module, result, falcon, uuids):
    """Put the users of the UUIDs in result, in request order, and fail on a missing UUID."""
    users, errors = get_users(module, result, falcon, uuids)
    result["users"] = in_order(users, uuids)
    result["meta"] = {
        "pagination": {"offset": 0, "limit": len(result["users"]), "total": len(result["users"])}
    }

    found = {user.get("uuid") for user in result["users"]}
    missing = [uuid for uuid in uuids if uuid not in found]
    if missing:
        if errors:
            result["errors"] = errors
        module.fail_json(msg=f"User not found: {', '.join(missing)}", **result)


def search(module, result, falcon):
    """Put the users that match the email, filter and sort options in result."""
    email = module.params["email"]
    if email is not None:
        users = find_users_by_email(
            module, result, falcon, email,
            user_filter=module.params["filter"], sort=module.params["sort"],
        )
        result["users"] = users
        result["meta"] = {"pagination": {"offset": 0, "limit": len(users), "total": len(users)}}
        return

    args = {}
    if module.params["sort"]:
        args["sort"] = module.params["sort"]
    if module.params["filter"]:
        args["filter"] = module.params["filter"]
    uuids, pagination = search_info(
        module, result, falcon.query_users, args, MAX_LIMIT,
        action="searching for users", id_key=None,
    )

    # A user deleted after the search is not in the get result. This is not a failure.
    users, dummy = get_users(module, result, falcon, uuids)
    result["users"] = in_order(users, uuids)
    result["meta"] = {"pagination": pagination}


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        mutually_exclusive=[
            ("user_ids", "email"),
            ("user_ids", "filter"),
            ("user_ids", "sort"),
            ("user_ids", "limit"),
            ("user_ids", "offset"),
            ("email", "limit"),
            ("email", "offset"),
        ],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    validate_params(module)

    result = dict(
        changed=False,
        users=[],
        meta={"pagination": {"offset": 0, "limit": 0, "total": 0}},
    )

    ids = module.params["user_ids"]
    # An empty list from a playbook means "no users", not "all users".
    # Exit before authenticate(), so that it makes no token request.
    if ids is not None and not ids:
        module.exit_json(**result)

    falcon = authenticate(module, UserManagement)

    try:
        if ids is not None:
            # normalize_ids strips each UUID and puts it in lower case, as the API stores it.
            get_by_ids(module, result, falcon, normalize_ids(ids))
        else:
            search(module, result, falcon)

    except Exception as e:
        module.fail_json(
            msg=f"An error occurred while getting users: {e}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
