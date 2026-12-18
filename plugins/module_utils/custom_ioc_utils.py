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

import datetime
import ipaddress
import re

from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    call_with_retries,
    check_status,
    escape_fql_value,
    handle_return_errors,
    name_and_filter,
    normalize_ids,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.diff_utils import (
    diff_view,
    set_diff,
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


# The custom_ioc module

# The audit comment of a write when the user gives none.
DEFAULT_COMMENT = "Managed by the crowdstrike.falcon.custom_ioc module"
# The API clears the expiration only with this zero time; "" is refused.
CLEAR_EXPIRATION = "0001-01-01T00:00:00Z"
# The API refuses a date with no time (400), so validate() needs a time and a zone.
RFC3339_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|z|[+-]\d{2}:\d{2})")
GLOBAL_CURRENT_MSG = "The IOC is global; set apply_globally: false to apply it to host groups"
CREATE_GROUPS_MSG = "Creating a custom IOC needs 'host_groups' or 'apply_globally: true'"

# Diff key -> key of the IOC.
DIFF_FIELDS = {
    key: key for key in (
        "type", "value", "action", "mobile_action", "severity", "platforms", "tags",
        "description", "source", "expiration", "host_groups", "applied_globally",
    )
}
# The options that the module sends as they are.
PLAIN_FIELDS = ("action", "mobile_action", "source", "description")


def parse_time(value):
    """Return an RFC 3339 time as an aware UTC datetime, or None for no time.

    The API drops trailing zeros of the fraction (.500Z is stored .5Z), so
    the module compares the parsed times.
    """
    if not value or value == CLEAR_EXPIRATION:
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    match = re.match(r"^(.*T\d{2}:\d{2}:\d{2})(\.\d+)?(.*)$", text)
    if match:
        # fromisoformat on Python 3.10 takes only 3 or 6 digits of fraction.
        fraction = (match.group(2) or ".0")[1:7].ljust(6, "0")
        text = f"{match.group(1)}.{fraction}{match.group(3)}"
    parsed = datetime.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def _clean_groups(group_ids):
    """Return the stripped, lowercased IDs, each once, in order."""
    return list(dict.fromkeys(group_id.strip().lower() for group_id in group_ids))


def validate(module):
    """Validate the options before any API call and return the normalized value."""
    params = module.params
    if params["id"] is not None:
        params["id"] = params["id"].strip().lower()
        if not params["id"]:
            module.fail_json(msg="Parameter 'id' must not be empty")

    value = params["value"]
    if value is not None and not value.strip():
        module.fail_json(msg="Parameter 'value' must not be empty")
    try:
        value = normalize_value(params["type"], value)
    except ValueError as e:
        module.fail_json(msg=f"Parameter 'value': {e}")

    host_groups = params["host_groups"]
    if host_groups is not None:
        if not host_groups:
            module.fail_json(
                msg="Parameter 'host_groups' must not be empty; "
                "use apply_globally to apply the IOC to all hosts"
            )
        if any(not group_id.strip() for group_id in host_groups):
            module.fail_json(msg="Parameter 'host_groups' must not contain an empty ID")
        if any(group_id.strip().lower() == "all" for group_id in host_groups):
            module.fail_json(
                msg="Parameter 'host_groups' must not contain 'all'; "
                "use apply_globally to apply the IOC to all hosts"
            )
        if params["apply_globally"]:
            module.fail_json(
                msg="Parameters 'apply_globally: true' and 'host_groups' are mutually exclusive"
            )
        params["host_groups"] = _clean_groups(host_groups)

    if params["expiration"] is not None:
        params["expiration"] = params["expiration"].strip()
    if params["expiration"]:
        valid = RFC3339_RE.fullmatch(params["expiration"]) is not None
        if valid:
            try:
                parse_time(params["expiration"])
            except ValueError:
                valid = False
        if not valid:
            module.fail_json(
                msg="Parameter 'expiration' must be an RFC 3339 time, for example 2027-01-01T00:00:00Z"
            )
    return value


def find(module, result, combined, value):
    """Return the current IOC, or None when it does not exist."""
    params = module.params
    if params["id"] is not None:
        items = fetch_after_pages(
            module, result, combined, {"filter": id_filter([params["id"]])},
            action="getting the custom IOC",
        )
        items = [item for item in items if item.get("id") == params["id"]]
    else:
        ioc_type = params["type"]
        fql = f"type:'{escape_fql_value(ioc_type)}'+value:'{escape_fql_value(value)}'"
        items = fetch_after_pages(
            module, result, combined, {"filter": fql}, action="searching for the custom IOC"
        )
        # A guard: keep only the exact type and value.
        items = [
            item for item in items
            if item.get("type") == ioc_type and item.get("value") == value
        ]
    if len(items) > 1:
        module.fail_json(
            msg=f"More than one custom IOC matches: {', '.join(item.get('id', '') for item in items)}",
            **result,
        )
    return items[0] if items else None


def _merged_groups(params, current):
    """Return the host group IDs that the user wants on a group-scoped IOC."""
    current_ids = _clean_groups(
        str(group_id) for group_id in current.get("host_groups") or [] if str(group_id).strip()
    )
    if params["purge_host_groups"]:
        wanted = params["host_groups"]
    else:
        wanted = current_ids + [gid for gid in params["host_groups"] if gid not in current_ids]
    return None if set(wanted) == set(current_ids) else wanted


def plan_groups(module, current):
    """Return the group fields to send, {} for no change.

    The keys are applied_globally and host_groups, in the form that the API takes.
    """
    params = module.params
    apply_globally = params["apply_globally"]
    host_groups = params["host_groups"]
    current_global = current is not None and bool(current.get("applied_globally"))

    if apply_globally:
        changes = {} if current_global else {"applied_globally": True}
    elif current is None:
        if host_groups is None:
            module.fail_json(msg=CREATE_GROUPS_MSG, changed=False)
        changes = {"host_groups": host_groups}
    elif current_global:
        changes = {}
        if host_groups is not None or apply_globally is not None:
            # Leaving global needs both apply_globally: false and host_groups.
            if host_groups is None or apply_globally is not False:
                module.fail_json(msg=GLOBAL_CURRENT_MSG, changed=False)
            changes = {"applied_globally": False, "host_groups": host_groups}
    else:
        wanted = None if host_groups is None else _merged_groups(params, current)
        changes = {} if wanted is None else {"host_groups": wanted}
    return changes


def plan_fields(module, current):
    """Return the fields (other than the groups) to send, in the form that the API takes."""
    params = module.params
    current = current or {}
    changes = {}

    for key in PLAIN_FIELDS:
        wanted = params[key]
        if wanted is None:
            continue
        have = current.get(key)
        if key == "description" and wanted == "" and not have:
            continue
        if wanted != have:
            changes[key] = wanted

    if params["severity"] is not None:
        wanted = params["severity"].lower()
        if wanted != (current.get("severity") or "").lower():
            changes["severity"] = wanted

    if params["platforms"] is not None:
        if set(params["platforms"]) != set(current.get("platforms") or []):
            changes["platforms"] = params["platforms"]

    if params["tags"] is not None:
        if set(params["tags"]) != set(current.get("tags") or []):
            changes["tags"] = params["tags"]

    expiration = params["expiration"]
    if expiration is not None:
        have = current.get("expiration")
        try:
            have_time = parse_time(have)
        except ValueError:
            have_time = have
        if parse_time(expiration) != have_time:
            changes["expiration"] = expiration if expiration else CLEAR_EXPIRATION

    return changes


def stored_time(value):
    """Return an RFC 3339 time in the form that the API stores it.

    The API keeps the zone as sent and drops the trailing zeros of the
    fraction, and the dot when no digit is left (.500Z is stored .5Z).
    """
    match = re.match(r"^(.*T\d{2}:\d{2}:\d{2})\.(\d+)(.*)$", value)
    if not match:
        return value
    fraction = match.group(2).rstrip("0")
    return match.group(1) + ("." + fraction if fraction else "") + match.group(3)


def planned_object(current, changes):
    """Return the IOC as the API would store it after the changes (check mode)."""
    planned = dict(current or {})
    for key, value in changes.items():
        if key == "expiration":
            planned["expiration"] = None if value == CLEAR_EXPIRATION else stored_time(value)
        else:
            planned[key] = value
    if changes.get("applied_globally"):
        # The API returns no host_groups key for a global IOC.
        planned.pop("host_groups", None)
    elif "host_groups" in changes:
        planned["applied_globally"] = False
    return planned


def check_write(module, result, api_result, ok_statuses, action):
    """Fail on a refused write, with the text of resources[].message when the API gives it."""
    if api_result["status_code"] in ok_statuses:
        return
    body = api_result.get("body") or {}
    messages = [
        item.get("message") for item in body.get("resources") or []
        if isinstance(item, dict) and item.get("message")
    ]
    if messages:
        result["errors"] = body.get("errors")
        module.fail_json(msg="; ".join(messages), **result)
    check_status(module, result, api_result, action, ok_statuses=ok_statuses)


def _written(module, result, api_result):
    """Return resources[0] of a write response, or fail."""
    resources = (api_result.get("body") or {}).get("resources") or []
    if not resources or not isinstance(resources[0], dict):
        module.fail_json(msg="The API returned no custom IOC after the write", **result)
    return resources[0]


def check_own(module, result, current):
    """Fail before a write on an IOC of the parent CID (Flight Control)."""
    if current.get("from_parent"):
        result["changed"] = False
        module.fail_json(
            msg=f"The custom IOC {current.get('id')} comes from the parent CID; manage it in the parent CID",
            **result,
        )


def present(module, result, methods, current, value):
    """Create or update the IOC."""
    params = module.params
    if current is None and params["id"] is not None:
        module.fail_json(msg=f"Custom IOC not found: {params['id']}", **result)
    if current is None and not params["platforms"]:
        module.fail_json(msg="Creating a custom IOC needs 'platforms'", **result)

    changes = plan_fields(module, current)
    changes.update(plan_groups(module, current))
    comment = params["comment"] or DEFAULT_COMMENT

    if current is not None and not changes:
        result["custom_ioc"] = current
        view = diff_view(current, DIFF_FIELDS)
        set_diff(module, result, view, view)
        return

    if current is None:
        indicator = {"type": params["type"], "value": value}
        indicator.update(changes)
    else:
        check_own(module, result, current)
        indicator = {"id": current["id"]}
        indicator.update(changes)

    result["changed"] = True
    if module.check_mode:
        planned = planned_object(current, indicator if current is None else changes)
        result["custom_ioc"] = planned
    else:
        body = {"comment": comment, "indicators": [indicator]}
        if current is None:
            # A 429 is refused, so it is safe to send again; a 5xx is not.
            api_result = call_with_retries(methods["create"], retry_server_errors=False, body=body)
            check_write(module, result, api_result, (200, 201), "creating the custom IOC")
        else:
            api_result = call_with_retries(methods["update"], retry_server_errors=False, body=body)
            check_write(module, result, api_result, (200,), "updating the custom IOC")
        result["custom_ioc"] = _written(module, result, api_result)

    before = diff_view(current, DIFF_FIELDS)
    set_diff(module, result, before, diff_view(result["custom_ioc"], DIFF_FIELDS))


def absent(module, result, methods, current):
    """Delete the IOC when it exists."""
    if current is None:
        return
    check_own(module, result, current)
    result["changed"] = True
    if not module.check_mode:
        api_result = call_with_retries(
            methods["delete"], retry_server_errors=False,
            ids=[current["id"]], comment=module.params["comment"] or DEFAULT_COMMENT,
        )
        if api_result["status_code"] == 404:
            # Deleted between the read and the delete.
            result["changed"] = False
        else:
            check_status(module, result, api_result, "deleting the custom IOC", ok_statuses=(200,))
            handle_return_errors(module, result, api_result, "deleting the custom IOC")
    if result["changed"]:
        set_diff(module, result, diff_view(current, DIFF_FIELDS), {})


def execute(module, service_class, methods):
    """Run the custom_ioc module and exit with its result.

    Args:
        module: The AnsibleModule instance.
        service_class: The FalconPy IOC class.
        methods: A function that gets the FalconPy object and returns a dict
            of its combined, create, update and delete methods.
    """
    value = validate(module)
    params = module.params
    result = {"changed": False, "custom_ioc": {}}

    falcon = authenticate(module, service_class)
    calls = methods(falcon)

    try:
        current = find(module, result, calls["combined"], value)
        if params["state"] == "absent":
            absent(module, result, calls, current)
        else:
            present(module, result, calls, current, value)
    except Exception as e:  # pylint: disable=broad-exception-caught
        # A write can apply the change before a timeout, so keep changed.
        module.fail_json(msg=f"An error occurred while managing the custom IOC: {e}", **result)

    module.exit_json(**result)
