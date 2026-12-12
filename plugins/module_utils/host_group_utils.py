# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared code for the host_groups option of the policy modules and for host group members."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    HEX_ID,
    check_status,
    escape_fql_value,
    fetch_all_pages,
    normalize_ids,
    same_name,
)

# The search API returns 400 for a page size over 500.
NAME_SEARCH_LIMIT = 500
# The member API returns 400 for a page size over 5000.
MEMBERS_LIMIT = 5000


def is_group_id(value):
    """Return True when a host_groups item is a host group ID and not a name."""
    return bool(HEX_ID.match(value)) and ":" not in value and "-" not in value


def resolve_host_groups(module, result, host_group, items):
    """Return the host group IDs for a list of IDs and names, each once, in order.

    An item that is a 32-character hex ID stays as it is. Any other item is a
    host group name: one search finds all the names, and the names are
    compared without regard to case (the API does not allow two groups whose
    names differ only in case). The module fails when a name is not found.

    Args:
        module: The AnsibleModule instance.
        result: The module result, for the failure output.
        host_group: A function that returns a FalconPy HostGroup client. It
            is called only when the list has names.
        items: The host group IDs and names.

    Returns:
        The list of host group IDs, or None when items is None.
    """
    items = normalize_ids(items)
    if items is None:
        return None
    names = [item for item in items if not is_group_id(item)]
    found = {}
    if names:
        # The API matches a name filter only with the lowercase form of the
        # name. Group names cannot hold a quote or a backslash.
        values = ",".join(f"'{escape_fql_value(name.lower())}'" for name in names)
        groups, dummy = fetch_all_pages(
            module, result, host_group().query_combined_host_groups,
            {"filter": f"name:[{values}]"}, NAME_SEARCH_LIMIT,
            action="searching for the host groups by name",
        )
        for name in names:
            matches = [group for group in groups if same_name(group.get("name"), name, casefold=True)]
            if matches:
                found[name] = matches[0]["id"].lower()
        missing = [name for name in names if name not in found]
        if missing:
            module.fail_json(msg=f"Host groups not found: {', '.join(missing)}", **result)
    return list(dict.fromkeys(found.get(item, item) for item in items))


def check_host_groups(module, result, host_group, group_ids, label):
    """Fail when a host group to add does not exist.

    The add-host-group action of the policy APIs returns 200 for a missing
    group and adds nothing, so the IDs are read first.

    Args:
        module: The AnsibleModule instance.
        result: The module result, for the failure output.
        host_group: A function that returns a FalconPy HostGroup client.
        group_ids: The host group IDs to add.
        label: The policy type for messages, for example "prevention policy".
    """
    group_ids = normalize_ids(group_ids)
    if not group_ids:
        return
    api_result = host_group().get_host_groups(ids=group_ids)
    if api_result["status_code"] == 200:
        return
    if api_result["status_code"] == 404:
        # The API returns 404 with the found groups in resources (or null).
        found = {
            (group.get("id") or "").lower()
            for group in api_result["body"].get("resources") or []
        }
        missing = sorted(set(group_ids) - found)
        if missing:
            module.fail_json(msg=f"Host groups not found: {', '.join(missing)}", **result)
    check_status(module, result, api_result, f"checking the host groups of the {label}")


def group_member_ids(module, result, falcon, group_id):
    """Return the IDs of the hosts in a host group, in lower case, from every page.

    The assignment rule of a static group can still list hosts that are not
    members (for example hosts that no longer exist), so the member API is
    the source of the current hosts.
    """
    members, dummy = fetch_all_pages(
        module, result, falcon.query_group_members, {"id": group_id}, MEMBERS_LIMIT,
        action=f"getting the hosts of host group {group_id}", id_key=None,
    )
    return {member.lower() for member in members if isinstance(member, str)}


def membership_changes(wanted, current, *, action=None, purge=False):
    """Return the sorted IDs to add and to remove.

    Args:
        wanted: The IDs that the user gave, or None.
        current: The current IDs, in lower case.
        action: "add" or "remove" for the old imperative options, or None
            for the declarative form (add the missing IDs).
        purge: With the declarative form, also remove the IDs that are not
            in wanted.

    Returns:
        A tuple of the list of IDs to add and the list of IDs to remove.
    """
    if wanted is None:
        return [], []
    wanted = set(normalize_ids(wanted))
    current = set(current)
    if action == "remove":
        return [], sorted(wanted & current)
    to_add = sorted(wanted - current)
    to_remove = sorted(current - wanted) if purge and action is None else []
    return to_add, to_remove
