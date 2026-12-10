# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared helpers for the exclusion modules."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type


def deleted_after_search(query_result):
    """Return True for a get_exclusions 404 where each error names a missing ID.

    The API then puts the exclusions that still exist in resources.
    """
    errors = query_result["body"].get("errors") or []
    return query_result["status_code"] == 404 and bool(errors) and all(
        err.get("code") == 404 and err.get("id") for err in errors
    )


# The API makes an exclusion global when this value is in its groups.
GLOBAL_GROUP = "all"

EMPTY_GROUPS_MSG = (
    "Parameter 'host_groups' must name at least one host group; "
    "use apply_globally to apply the exclusion to all hosts"
)

GLOBAL_CURRENT_MSG = (
    "The exclusion is global; set apply_globally: false and "
    "purge_host_groups: true to apply it to host groups"
)


def _normalize_ids(group_ids):
    """Return the stripped, lowercased IDs, each once, in order."""
    return list(dict.fromkeys(group_id.strip().lower() for group_id in group_ids))


def validate_host_groups(module):
    """Fail on host_groups values that need no API call to refuse."""
    params = module.params
    host_groups = params["host_groups"]
    if host_groups is None:
        return
    if not host_groups:
        module.fail_json(msg=EMPTY_GROUPS_MSG)
    if any(not group_id.strip() for group_id in host_groups):
        module.fail_json(msg="Parameter 'host_groups' must not contain an empty ID")
    if any(group_id.strip().lower() == GLOBAL_GROUP for group_id in host_groups):
        module.fail_json(
            msg="Parameter 'host_groups' must not contain 'all'; "
            "use apply_globally to apply the exclusion to all hosts"
        )
    if params["apply_globally"]:
        module.fail_json(
            msg="Parameters 'apply_globally: true' and 'host_groups' are mutually exclusive"
        )


def wanted_host_groups(params):
    """Return the stripped, lowercased host group IDs, each once, in order."""
    host_groups = params["host_groups"]
    if host_groups is None:
        return None
    return _normalize_ids(host_groups)


def current_host_groups(current):
    """Return the lowercased host group IDs of the current exclusion."""
    return [
        group["id"].strip().lower()
        for group in current.get("groups") or []
        if (group.get("id") or "").strip()
    ]


def groups_body(is_global, group_ids):
    """Return the groups list that the API takes.

    Raise ValueError for a blank ID or "all": the API stores a blank ID as an
    empty group and makes the exclusion global on "all".
    """
    if is_global:
        return [GLOBAL_GROUP]
    ids = _normalize_ids(group_ids)
    if any(not group_id or group_id == GLOBAL_GROUP for group_id in ids):
        raise ValueError("host group IDs must not be empty or 'all'")
    return ids


def resolve_groups(module, current, create_msg):
    """Return (global, group IDs) that the user wants, or None for no change.

    create_msg is the failure message for a create with no host groups.
    """
    # Refuse "all", blank IDs and apply_globally with host_groups here too, so
    # that no caller can send them by skipping its own validation.
    validate_host_groups(module)
    params = module.params
    apply_globally = params["apply_globally"]
    host_groups = wanted_host_groups(params)

    if apply_globally:
        return True, []

    if current is None:
        if host_groups is None:
            module.fail_json(
                msg=create_msg,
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


def gone_before_delete(delete_result):
    """Return True for a delete 404 where each error is a 404 (no such ID)."""
    errors = delete_result["body"].get("errors") or []
    return delete_result["status_code"] == 404 and bool(errors) and all(
        err.get("code") == 404 for err in errors
    )
