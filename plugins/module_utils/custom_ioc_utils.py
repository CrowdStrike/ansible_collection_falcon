# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared code of the custom IOC modules.

The IOC API reads full objects with one call (indicator_combined_v1) and
pages with an after token. A get by ID returns no object at all when one
ID is missing, and returns deleted IOCs, so the modules read by ID with an
id filter on the combined call instead.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import ipaddress

from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    call_with_retries,
    check_status,
    escape_fql_value,
    handle_return_errors,
    name_and_filter,
    normalize_ids,
)

# The page size of each combined call.
PAGE_SIZE = 500
# The number of IDs in one id filter, to keep the URL short.
ID_CHUNK = 100

IOC_TYPES = ["sha256", "md5", "domain", "ipv4", "ipv6", "all_subdomains"]


def normalize_value(ioc_type, value):
    """Return the value in the form that the API stores for the IOC type.

    The API stores hashes and IPv6 addresses in lower case, and IPv6
    addresses compressed. Other values keep their case. None stays None.

    Raises:
        ValueError: The type is ipv6 and the value is not an IPv6 address.
    """
    if value is None:
        return None
    value = value.strip()
    if ioc_type in ("sha256", "md5"):
        return value.lower()
    if ioc_type == "ipv6":
        try:
            return str(ipaddress.IPv6Address(value))
        except ValueError as e:
            raise ValueError(f"'{value}' is not a valid IPv6 address") from e
    return value


def fetch_after_pages(module, result, method, args, *, action):
    """Read every page of a combined search with the after token.

    The first call has no after and no offset. Each next call sends the after
    of the last page. The loop stops at an empty page, a page with no after,
    a page with no new ID, or an after equal to the one just sent, so that a
    bad token cannot loop forever.
    The API fails (500) when a call has both after and offset, so offset is
    never sent. Each ID is kept once, in order.

    Args:
        module: The AnsibleModule instance.
        result: The module result, for the failure output.
        method: The FalconPy combined method.
        args: The other keyword arguments of the method (filter, sort).
        action: Text for the status message, for example "getting custom IOCs".

    Returns:
        The list of objects.
    """
    items = []
    seen = set()
    after = None
    while True:
        page_args = dict(args, limit=PAGE_SIZE)
        if after:
            page_args["after"] = after
        api_result = call_with_retries(method, **page_args)
        check_status(module, result, api_result, action, ok_statuses=(200,))
        # A 200 page with errors is not complete.
        handle_return_errors(module, result, api_result, action)

        body = api_result.get("body") or {}
        page = body.get("resources") or []
        added = 0
        for item in page:
            key = item.get("id") if isinstance(item, dict) else None
            if key is not None:
                if key in seen:
                    continue
                seen.add(key)
            items.append(item)
            added += 1

        sent = after
        pagination = (body.get("meta") or {}).get("pagination") or {}
        after = pagination.get("after")
        if not page or not after or not added or after == sent:
            break

    return items


def id_filter(ids):
    """Return the FQL filter that matches any of the IDs."""
    quoted = ",".join(f"'{escape_fql_value(i)}'" for i in ids)
    return f"id:[{quoted}]"


def validate_info(module):
    """Validate the info options before any API call.

    Returns:
        The normalized value, or None.
    """
    ids = module.params["ids"]
    if ids is not None and any(not object_id.strip() for object_id in ids):
        module.fail_json(msg="Parameter 'ids' must not contain an empty ID")

    value = module.params["value"]
    if value is not None and not value.strip():
        module.fail_json(msg="Parameter 'value' must not be empty")

    try:
        return normalize_value(module.params["type"], value)
    except ValueError as e:
        module.fail_json(msg=f"Parameter 'value': {e}")
    return None


def get_by_ids(module, result, method, ids):
    """Put the IOCs of the IDs in result, in the order of ids, and fail on a missing ID.

    Each ID is stripped, put in lower case and kept once, in order. The API
    IDs are lower case, and the id filter is case-sensitive.
    """
    # normalize_ids lowers only 32-hex IDs; IOC IDs are 64 hex, so lower here.
    ids = normalize_ids([i.strip().lower() for i in ids])
    found = {}
    for start in range(0, len(ids), ID_CHUNK):
        chunk = ids[start:start + ID_CHUNK]
        items = fetch_after_pages(
            module, result, method, {"filter": id_filter(chunk)}, action="getting custom IOCs"
        )
        for item in items:
            found[item.get("id")] = item
        result["custom_iocs"] = [found[i] for i in ids if i in found]

    missing = [i for i in ids if i not in found]
    if missing:
        module.fail_json(msg=f"Custom IOC not found: {', '.join(missing)}", **result)


def search(module, result, method, value):
    """Put the IOCs that match the type, value, filter and sort options in result."""
    ioc_type = module.params["type"]
    parts = []
    if ioc_type is not None:
        parts.append(f"type:'{escape_fql_value(ioc_type)}'")
    if value is not None:
        parts.append(f"value:'{escape_fql_value(value)}'")

    args = {}
    fql = name_and_filter("+".join(parts) or None, module.params["filter"])
    if fql:
        args["filter"] = fql
    if module.params["sort"]:
        args["sort"] = module.params["sort"]

    items = fetch_after_pages(module, result, method, args, action="searching for custom IOCs")

    # A guard: keep only the exact type and value.
    result["custom_iocs"] = [
        item for item in items
        if (value is None or item.get("value") == value)
        and (ioc_type is None or item.get("type") == ioc_type)
    ]


def execute_info(module, service_class, combined):
    """Run the custom_ioc_info module and exit with its result.

    Args:
        module: The AnsibleModule instance.
        service_class: The FalconPy IOC class.
        combined: A function that gets the FalconPy object and returns its
            combined search method.
    """
    value = validate_info(module)
    result = {"changed": False, "custom_iocs": []}

    ids = module.params["ids"]
    # An empty list from a playbook means "no IDs", not "all IOCs".
    # Exit before authenticate(), so that it makes no token request.
    if ids is not None and not ids:
        module.exit_json(**result)

    falcon = authenticate(module, service_class)
    method = combined(falcon)

    try:
        if ids is not None:
            get_by_ids(module, result, method, ids)
        else:
            search(module, result, method, value)

    except Exception as e:
        # result has the IOCs that were found before the error.
        module.fail_json(
            msg=f"An error occurred while getting custom IOCs: {e}",
            **result,
        )

    module.exit_json(**result)
