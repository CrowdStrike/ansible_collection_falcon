# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared logic for the user, user_info and user_role_assignment modules.

The User Management search API has no exact match for every email, so the
modules search by email with email_filter(), get the users and keep only
the exact email.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import traceback

from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    call_with_retries,
    check_status,
    escape_fql_value,
    fetch_all_pages,
    name_and_filter,
    normalize_ids,
    text_before_special,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import SensorDownload

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The search API returns 400 for a page size over 500.
MAX_LIMIT = 500
# The get API takes at most 5000 UUIDs in one call.
GET_CHUNK = 5000


def get_users(module, result, falcon, uuids):
    """Return the users of the UUIDs that exist, and the errors of the API.

    The get gives 404 when no UUID of a chunk exists, and 200 with a 400
    error for each missing UUID when some exist. The caller compares the
    returned UUIDs, not the error text.
    """
    uuids = normalize_ids(uuids) or []
    users = []
    errors = []
    for start in range(0, len(uuids), GET_CHUNK):
        chunk = uuids[start:start + GET_CHUNK]
        api_result = call_with_retries(falcon.retrieve_users, ids=chunk)
        body = api_result.get("body") or {}
        if api_result["status_code"] == 404:
            errors.extend(body.get("errors") or [])
            continue
        check_status(module, result, api_result, "getting users", ok_statuses=(200,))
        errors.extend(body.get("errors") or [])
        users.extend(body.get("resources") or [])
    return users, errors


def in_order(users, uuids):
    """Return the users in the order of uuids; the get does not keep the order.

    The UUIDs are compared stripped and in lower case.
    """
    by_uuid = {(user.get("uuid") or "").strip().lower(): user for user in users}
    return [by_uuid[uuid] for uuid in normalize_ids(uuids) or [] if uuid in by_uuid]


def email_filter(email):
    """Return the uid filter for email, or None.

    An escaped quote or backslash in uid:'...' matches nothing, so such an
    email is searched by the part before it and compared after the get.
    The email is stripped and put in lower case, as the API stores it.
    """
    email = email.strip().lower()
    if "'" not in email and "\\" not in email:
        return f"uid:'{escape_fql_value(email)}'"
    before = text_before_special(email)
    return f"uid:*'{before}*'" if before else None


def find_users_by_email(module, result, falcon, email, *, user_filter=None, sort=None):  # pylint: disable=too-many-arguments
    """Return the users whose email is email, compared without regard to case.

    The email is stripped and put in lower case, as the API stores it.
    user_filter is joined to the email filter with + (AND).
    """
    email = (email or "").strip().lower()
    if not email:
        module.fail_json(msg="Parameter 'email' must not be empty", **result)

    args = {}
    if sort:
        args["sort"] = sort
    fql = name_and_filter(email_filter(email), user_filter)
    if fql:
        args["filter"] = fql
    uuids, dummy = fetch_all_pages(
        module, result, falcon.query_users, args, MAX_LIMIT,
        action="searching for users", id_key=None,
    )

    # A user deleted after the search is not in the get result. This is not a failure.
    users, dummy = get_users(module, result, falcon, uuids)
    users = in_order(users, uuids)
    # A guard: keep only the exact email.
    return [user for user in users if (user.get("uid") or "").lower() == email]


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
