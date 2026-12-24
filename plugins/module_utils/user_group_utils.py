# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared reads for the user_group and user_group_info modules.

The Flight Control user group API has no FQL filter. The search takes an
exact, case-sensitive name and a sort, and returns IDs only. The get and
the members get take at most about 100 IDs in one call (a longer URL
gives a 500), so both are sent in chunks.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    call_with_retries,
    check_status,
    fetch_all_pages,
    handle_return_errors,
)

# The page size of the search.
MAX_LIMIT = 500
# The IDs in one get or members get call.
GET_CHUNK = 100


def normalize_uuids(values):
    """Return each ID or UUID stripped, in lower case and once, in order. None stays None.

    The API stores the group IDs in lower case and finds no group by the
    upper-case form. It stores an upper-case user UUID as a separate member,
    so the modules always send the lower-case form.
    """
    if values is None:
        return None
    return list(dict.fromkeys(value.strip().lower() for value in values))


def query_group_ids(module, result, falcon, name=None, sort=None):
    """Return the IDs of every group that the search finds, from all pages."""
    args = {}
    if name is not None:
        args["name"] = name
    if sort:
        args["sort"] = sort
    ids, dummy = fetch_all_pages(
        module, result, falcon.query_user_groups, args, MAX_LIMIT,
        action="searching for user groups", id_key=None,
    )
    return ids


def _not_found(api_result):
    """Return True when a get reports only missing group IDs.

    A missing ID gives 400 Invalid User Group ID, and an ID that is not in
    lower case gives 207 with a 404 error.
    """
    errors = (api_result.get("body") or {}).get("errors") or []
    if not errors or not all(isinstance(err, dict) for err in errors):
        return False
    status_code = api_result.get("status_code")
    if status_code == 400:
        return all("invalid user group id" in (err.get("message") or "").lower() for err in errors)
    if status_code == 207:
        return all(err.get("code") == 404 for err in errors)
    return False


def get_groups(module, result, falcon, ids, missing_ok=False):
    """Return the groups of the IDs, as the API gives them.

    A missing ID fails the module with the API message, because the API
    then returns no group of the call. With missing_ok, missing IDs are
    skipped: the API answers a chunk with any missing ID with a 400 and no
    groups, so a chunk of more than one ID is read again one ID per call
    to keep the groups that exist.
    """
    ids = normalize_uuids(ids) or []
    groups = []
    for start in range(0, len(ids), GET_CHUNK):
        chunk = ids[start:start + GET_CHUNK]
        api_result = call_with_retries(falcon.get_user_groups_by_id, ids=chunk)
        if missing_ok and _not_found(api_result):
            if api_result.get("status_code") == 400 and len(chunk) > 1:
                for group_id in chunk:
                    groups.extend(get_groups(module, result, falcon, [group_id], missing_ok=True))
            continue
        check_status(module, result, api_result, "getting user groups", ok_statuses=(200,))
        handle_return_errors(module, result, api_result, "getting user groups")
        groups.extend((api_result.get("body") or {}).get("resources") or [])
    return groups


def _no_members(err):
    """Return True for the error that the API gives for a group with no members."""
    return (
        isinstance(err, dict)
        and err.get("code") == 404
        and "no members found" in (err.get("message") or "").lower()
    )


def get_members(module, result, falcon, ids):
    """Return a dict of group ID to the list of its member UUIDs, as the API stores them.

    The API reports a group with no members as a 207 with a 404 error.
    That group gets an empty list. Any other error fails the module.
    """
    ids = normalize_uuids(ids) or []
    members = {group_id: [] for group_id in ids}
    for start in range(0, len(ids), GET_CHUNK):
        chunk = ids[start:start + GET_CHUNK]
        api_result = call_with_retries(falcon.get_user_group_members_by_id, ids=chunk)
        check_status(
            module, result, api_result, "getting user group members", ok_statuses=(200, 207)
        )
        body = api_result.get("body") or {}
        errors = [err for err in body.get("errors") or [] if not _no_members(err)]
        if errors:
            handle_return_errors(
                module, result, {"status_code": api_result["status_code"], "body": {"errors": errors}},
                "getting user group members",
            )
        for item in body.get("resources") or []:
            group_id = (item.get("user_group_id") or "").lower()
            members[group_id] = list(item.get("user_uuids") or [])
    return members


def build_group(group, user_uuids):
    """Return the group as the modules return it, with the member UUIDs sorted."""
    return {
        "user_group_id": group.get("user_group_id"),
        "cid": group.get("cid"),
        "name": group.get("name"),
        "description": group.get("description"),
        "user_uuids": sorted(user_uuids or []),
    }


def read_groups(module, result, falcon, ids, missing_ok=False):
    """Return the groups of the IDs with their members, in the order of ids.

    The IDs are stripped, put in lower case and sent once.
    """
    ids = normalize_uuids(ids) or []
    groups = get_groups(module, result, falcon, ids, missing_ok=missing_ok)
    by_id = {(group.get("user_group_id") or "").lower(): group for group in groups}
    found = [group_id for group_id in ids if group_id in by_id]
    members = get_members(module, result, falcon, found)
    return [build_group(by_id[group_id], members.get(group_id)) for group_id in found]
