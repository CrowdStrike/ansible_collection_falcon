# -*- coding: utf-8 -*-

# Common helper functions for FalconPy modules.
# Copyright: (c) 2021, CrowdStrike Inc.
#
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

import re
import time

from ansible.module_utils.basic import missing_required_lib
from ansible_collections.crowdstrike.falcon.plugins.module_utils.version import (
    __version__,
)

FALCONPY_IMPORT_ERROR = None

try:
    from falconpy._version import _VERSION
except (ImportError, ModuleNotFoundError) as e:
    FALCONPY_IMPORT_ERROR = e

__metaclass__ = type

# The oldest FalconPy that the collection supports.
MINIMUM_FALCONPY_VERSION = "1.6.6"

# The API URL of each value of the cloud option. Keep this in sync with
# REGIONS in extensions/eda/plugins/event_source/eventstream.py.
CLOUD_URLS = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "us-3": "https://api.us-3.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
    "us-gov-2": "https://api.us-gov-2.crowdstrike.mil",
}


def _version_tuple(version):
    """Convert a dotted version string to a tuple of ints for safe comparison.

    String comparison is lexicographically wrong for multi-digit versions
    (e.g. "1.10.0" < "1.6.3" is True), so compare numerically instead.
    """
    return tuple(int(part) for part in version.split("."))


def check_falconpy_version(module, has_falconpy=True, import_error=None):
    """Fail the module when FalconPy is missing or older than the minimum.

    The version check runs before the check of the module's own FalconPy
    import. A FalconPy that is too old to have the module's service class
    then gets the "Upgrade" message, not a message that FalconPy is missing.

    Args:
        module: The AnsibleModule instance (used for fail_json).
        has_falconpy: False when the module could not import its FalconPy classes.
        import_error: The traceback of that import error.
    """
    if FALCONPY_IMPORT_ERROR:
        module.fail_json(
            msg=missing_required_lib("falconpy"),
            exception=import_error or str(FALCONPY_IMPORT_ERROR),
        )

    if _version_tuple(_VERSION) < _version_tuple(MINIMUM_FALCONPY_VERSION):
        module.fail_json(
            msg=f"Unsupported FalconPy version: {_VERSION}. Upgrade to {MINIMUM_FALCONPY_VERSION} or higher."
        )

    if not has_falconpy:
        module.fail_json(msg=missing_required_lib("falconpy"), exception=import_error)


def cloud_base_url(cloud):
    """Return the API URL of a cloud name, or the value itself when it is not a name.

    FalconPy before 1.6.5 does not know every cloud name (it sends us-3 to
    https://us-3), so the collection gives FalconPy the full URL.
    """
    return CLOUD_URLS.get(cloud, cloud)


def get_falconpy_credentials(module):
    """Check module args for credentials, if not then check for env variables."""
    cred_vars = [
        "client_id",
        "client_secret",
        "member_cid",
    ]

    creds = {}

    for var in cred_vars:
        value = module.params.get(var)
        if not value and var != "member_cid":
            module.fail_json(
                msg=f"Missing required parameter: {var}. See module documentation for help."
            )
        if value:
            creds[var] = value

    config = environ_configuration(module)

    if config:
        creds.update(config)

    return creds


def environ_configuration(module):
    """Check module args for environment configurations used with FalconPy."""
    environ_config = [
        "cloud",
        "ext_headers",
    ]

    default_user_agent = f"crowdstrike-ansible/{__version__}"
    config = {}

    # Handle the user_agent parameter specially
    user_agent = module.params.get("user_agent")
    if user_agent:
        config["user_agent"] = f"{user_agent} {default_user_agent}"
    else:
        config["user_agent"] = default_user_agent

    # Handle the other environment variables normally
    for var in environ_config:
        value = module.params.get(var)
        if value:
            if var == "cloud":
                config["base_url"] = cloud_base_url(value)
            else:
                config[var] = value

    return config


def authenticate(module, service_class):
    """Authenticate to the CrowdStrike Falcon API."""
    if module.params.get("auth"):
        service = service_class(
            access_token=module.params["auth"]["access_token"],
            base_url=cloud_base_url(module.params["auth"]["cloud"]),
        )
    else:
        service = service_class(**get_falconpy_credentials(module))

    return service


def _first_error_message(errors):
    """Return the message of the first API error, or a default text."""
    first = errors[0]
    if isinstance(first, dict):
        msg = first.get("message")
    else:
        msg = str(first)
    return msg or "An unknown error occurred."


def handle_return_errors(module, result, query_result, action=None):
    """Fail the module when the Falcon API call did not succeed.

    The module fails with the first API error message when the body has
    errors. It also fails on a status outside 2xx when the API returns no
    error (errors: [] or null), so that such a call does not pass as a
    success. A 2xx status with no errors passes: some APIs return 201,
    202 or 207 for a success.

    Args:
        module: The AnsibleModule instance.
        result: The module result. The API errors are put in it.
        query_result: The FalconPy response.
        action: Text for the status message, for example "getting hosts".
    """
    body = query_result.get("body")
    if isinstance(body, dict) and "errors" in body:
        result["errors"] = body["errors"]
        # The API returns errors: null for some empty results
        if body["errors"]:
            module.fail_json(msg=_first_error_message(body["errors"]), **result)

    status_code = query_result.get("status_code")
    if isinstance(status_code, int) and not 200 <= status_code < 300:
        if action:
            msg = f"Unexpected status {status_code} while {action}"
        else:
            msg = f"Unexpected status {status_code} from the Falcon API"
        module.fail_json(msg=msg, **result)


def check_status(module, result, api_result, action, ok_statuses=(200, 201)):
    """Fail when the status of an API call is not one of ok_statuses."""
    status_code = api_result["status_code"]
    if status_code in ok_statuses:
        return
    handle_return_errors(module, result, api_result, action)
    # A 2xx status that the caller does not expect, with no errors.
    module.fail_json(msg=f"Unexpected status {status_code} while {action}", **result)


# A 32-character hex ID, also with a parser version (":1.0.0") after it,
# or a UUID (case IDs).
HEX_ID = re.compile(
    r"^([0-9a-fA-F]{32}(:[0-9.]+)?|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$"
)


def normalize_id(value):
    """Return an object ID as the API stores it: stripped, and lowercase when it is hex.

    The APIs store hex IDs and UUIDs in lower case. Most of them do not find
    the upper-case form (404), or a module compares the ID in Python. Any
    other value keeps its case. None stays None.
    """
    if value is None:
        return None
    value = value.strip()
    return value.lower() if HEX_ID.match(value) else value


def normalize_id_params(module, *names):
    """Normalize the ID options in module.params, before any other use.

    A str option gets normalize_id and a list option gets normalize_ids.
    """
    for name in names:
        value = module.params.get(name)
        if isinstance(value, list):
            module.params[name] = normalize_ids(value)
        else:
            module.params[name] = normalize_id(value)


def normalize_ids(values):
    """Return each ID once, in order, with normalize_id applied. None stays None."""
    if values is None:
        return None
    return list(dict.fromkeys(normalize_id(value) for value in values))


def escape_fql_value(value):
    """Escape a value for a single-quoted FQL string."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


# Retries of a read call. A 429 means that the API refused the call, so it
# is safe to send again. FalconPy gives most connection errors as a 500.
RATE_LIMIT_RETRIES = 3
RATE_LIMIT_DEFAULT_WAIT = 5
RATE_LIMIT_MAX_WAIT = 30
SERVER_ERROR_RETRIES = 2
SERVER_ERROR_DELAY = 2
SERVER_ERROR_STATUSES = (500, 502, 503, 504)


def _rate_limit_wait(api_result):
    """Return the seconds to wait after a 429, from X-RateLimit-RetryAfter.

    The API sends the header as an epoch time (the next time the rate limit
    pool has a request free). The header name case can differ.
    """
    headers = api_result.get("headers") or {}
    value = None
    for key, header in headers.items():
        if str(key).lower() == "x-ratelimit-retryafter":
            value = header
            break
    try:
        wait = int(float(value))
    except (TypeError, ValueError):
        return RATE_LIMIT_DEFAULT_WAIT
    # A small value is a number of seconds, a large one an epoch time.
    if wait > 1000000000:
        wait = wait - int(time.time())
    return min(max(wait, 1), RATE_LIMIT_MAX_WAIT)


def call_with_retries(method, retry_server_errors=True, **kwargs):
    """Run an API call again after a 429, and a read also after a 5xx.

    Use retry_server_errors=False for a write call: after a 5xx the API can
    have done the write already.

    Args:
        method: The FalconPy method.
        retry_server_errors: Also retry after a 5xx status.
        **kwargs: The arguments of the method.

    Returns:
        The last FalconPy response.
    """
    limited = failures = 0
    while True:
        api_result = method(**kwargs)
        status_code = api_result.get("status_code")
        if status_code == 429 and limited < RATE_LIMIT_RETRIES:
            limited += 1
            time.sleep(_rate_limit_wait(api_result))
            continue
        if (
            retry_server_errors
            and status_code in SERVER_ERROR_STATUSES
            and failures < SERVER_ERROR_RETRIES
        ):
            failures += 1
            time.sleep(SERVER_ERROR_DELAY * failures)
            continue
        return api_result


def fetch_all_pages(module, result, method, args, page_size, *,  # pylint: disable=too-many-arguments
                    action, id_key="id", first_offset=0):
    """Read every page of an offset-paged search and return (items, total).

    The next offset is the count of results, because some APIs (Intel)
    return the offset of the request and not of the next page. The loop
    stops at an empty page, when the count reaches meta.pagination.total,
    or at a short page when the API gives no total. Items with an id_key
    value that an earlier page returned are left out: some APIs (NG-SIEM
    data connectors) return the same object on two pages.

    Args:
        module: The AnsibleModule instance.
        result: The module result, for the failure output.
        method: The FalconPy method.
        args: The other keyword arguments of the method.
        page_size: The limit of each call.
        action: Text for the status message, for example "searching for hosts".
        id_key: The key of the object ID, or None for no duplicate check.
        first_offset: The offset of the first call. get_paginated_results_info
            sends None, as it did before.

    Returns:
        A tuple of the list of items and the total from the API (or the count
        of items when the API gives no total).
    """
    items = []
    seen = set()
    offset = first_offset
    count = 0
    total = None
    while True:
        page_args = dict(args, limit=page_size, offset=offset)
        api_result = call_with_retries(method, **page_args)
        check_status(module, result, api_result, action, ok_statuses=(200,))
        # A 200 page with errors is not complete.
        handle_return_errors(module, result, api_result, action)

        body = api_result.get("body") or {}
        page = body.get("resources") or []
        pagination = (body.get("meta") or {}).get("pagination") or {}
        if pagination.get("total") is not None:
            total = pagination["total"]
        for item in page:
            key = item.get(id_key) if id_key and isinstance(item, dict) else None
            if key is not None:
                if key in seen:
                    continue
                seen.add(key)
            items.append(item)

        count += len(page)
        offset = count
        if not page:
            break
        if total is not None and count >= total:
            break
        if total is None and len(page) < page_size:
            break

    return items, total if total is not None else len(items)


def same_name(value, name, casefold=False):
    """Return True when value is the name, without regard to case if casefold.

    The wanted name is stripped first, as the modules strip their arguments.
    """
    value = value or ""
    name = name.strip()
    if casefold:
        return value.casefold() == name.casefold()
    return value == name


def text_before_special(value):
    """Return the part of value before the first single quote or backslash.

    Some APIs (NG-SIEM data connections, cases) find no object whose name
    holds one of these characters, also when they are escaped.
    """
    special = [i for i in (value.find("'"), value.find("\\")) if i >= 0]
    return value[:min(special)] if special else value


def find_by_exact_name(module, result, method, fql, name, *,  # pylint: disable=too-many-arguments
                       label, args=None, page_size=500, casefold=False, match=None):
    """Return the one object whose name is exactly name, or None.

    The search reads all pages of the FQL filter, and fails the module on an
    API error (a 429 or 5xx is retried first), so that a failed search does
    not look like a missing object and lead to a duplicate create. The
    caller gives the filter: FQL name operators are different for each API.

    Args:
        module: The AnsibleModule instance.
        result: The module result, for the failure output.
        method: The FalconPy search method that returns full objects.
        fql: The FQL filter.
        name: The wanted name.
        label: The object type for messages, for example "host group".
        args: Other keyword arguments of the method.
        page_size: The limit of each call.
        casefold: Compare the names without case, for an API that does not
            allow two names that differ only in case.
        match: A function that gets an object and returns False to leave it
            out (for example, another platform).

    Returns:
        The object, or None when no object has the name.
    """
    search_args = dict(args or {}, filter=fql)
    items, dummy = fetch_all_pages(
        module, result, method, search_args, page_size, action=f"searching for the {label}"
    )

    matches = [
        item for item in items
        if same_name(item.get("name"), name, casefold) and (match is None or match(item))
    ]
    if len(matches) > 1:
        module.fail_json(
            msg=f"More than one {label} is named '{name}'",
            **result,
        )
    return matches[0] if matches else None


def get_one_by_id(module, result, method, label, **kwargs):
    """Return the first object of a get-by-ID call, or None when it does not exist.

    The APIs report a missing ID as a 404 status, or as a 200 with a 404
    error. Any other error fails the module, so that a failed read does not
    look like a missing object.

    Args:
        module: The AnsibleModule instance.
        result: The module result, for the failure output.
        method: The FalconPy get method.
        label: The object type for messages, for example "host group".
        **kwargs: The arguments of the method, for example ids=[...].

    Returns:
        The object, or None.
    """
    api_result = call_with_retries(method, **kwargs)
    body = api_result.get("body") or {}
    errors = body.get("errors") or []
    not_found = errors and all(
        isinstance(err, dict) and err.get("code") == 404 for err in errors
    )
    if api_result.get("status_code") == 404 and (not_found or not errors):
        return None
    if api_result.get("status_code") == 200 and not_found:
        return None
    check_status(module, result, api_result, f"getting the {label}", ok_statuses=(200,))
    # A 200 can also carry an error that is not a missing ID.
    handle_return_errors(module, result, api_result, f"getting the {label}")
    return (body.get("resources") or [None])[0]


def name_and_filter(name_fql, user_filter):
    """Join a name filter and the filter of the user with AND.

    The parentheses keep a "," (OR) in the user filter under the "+" (AND).
    Either part can be None.
    """
    if not name_fql:
        return user_filter
    if not user_filter:
        return name_fql
    return f"{name_fql}+({user_filter})"


def search_info(module, result, method, args, max_limit, *,  # pylint: disable=too-many-arguments
                action, id_key="id", default_limit=100,
                name=None, name_fql=None, casefold=False):
    """Run the search of an _info module and return (items, pagination).

    When the user sets neither limit nor offset, read every page with the
    largest page size. When the user sets one of them, read only that page,
    with limit 100 and offset 0 as the defaults of the other.

    With name, read every page of name_fql joined with the filter in args,
    and keep only the objects whose name is equal to name. The caller gives
    name_fql, because FQL name operators are different for each API, and
    makes name mutually exclusive with limit and offset.

    Args:
        module: The AnsibleModule instance. Its limit and offset options
            default to None.
        result: The module result, for the failure output.
        method: The FalconPy search method.
        args: The other keyword arguments of the method (filter, sort).
        max_limit: The largest page size that the API accepts.
        action: Text for the status message, for example "searching for hosts".
        id_key: The key of the object ID, for the duplicate check.
        default_limit: The page size when the user sets only offset.
        name: The exact name to keep, or None.
        name_fql: The FQL filter that finds the objects with this name, or
            None to compare the names of all the objects that args finds.
        casefold: Compare the names without case.

    Returns:
        A tuple of the list of items and the pagination dict for meta.
    """
    if name is not None:
        search_args = dict(args)
        fql = name_and_filter(name_fql, search_args.pop("filter", None))
        if fql:
            search_args["filter"] = fql
        items, dummy = fetch_all_pages(
            module, result, method, search_args, max_limit, action=action, id_key=id_key
        )
        items = [item for item in items if same_name(item.get("name"), name, casefold)]
        return items, {"offset": 0, "limit": max_limit, "total": len(items)}

    limit = module.params.get("limit")
    offset = module.params.get("offset")
    if limit is None and offset is None:
        items, total = fetch_all_pages(
            module, result, method, args, max_limit, action=action, id_key=id_key
        )
        return items, {"offset": 0, "limit": max_limit, "total": total}

    limit = default_limit if limit is None else limit
    offset = 0 if offset is None else offset
    api_result = call_with_retries(method, **dict(args, limit=limit, offset=offset))
    check_status(module, result, api_result, action, ok_statuses=(200,))
    body = api_result.get("body") or {}
    items = body.get("resources") or []
    total = ((body.get("meta") or {}).get("pagination") or {}).get("total")
    if total is None:
        total = len(items)
    return items, {"offset": offset, "limit": limit, "total": total}


def get_paginated_results_info(module, args, limit, method, list_name):
    """Return paginated results from the Falcon API for info modules."""
    result = dict(
        changed=False,
        **{list_name: []},
    )
    items, dummy = fetch_all_pages(
        module, result, method, args, limit, action=f"getting {list_name.replace('_', ' ')}",
        id_key=None, first_offset=None,
    )
    result[list_name] = items
    return result


def sanitize_sensor_version(version):
    """
    Sanitize a sensor version string by removing any suffix (e.g., LTS designation).

    The sensor update policy API may return versions with suffixes like "(LTS)".
    The sensor download API requires clean version numbers without suffixes.

    Args:
        version: Version string (e.g., "7.32.20403 (LTS)" or "7.32.20403")

    Returns:
        Clean version string (e.g., "7.32.20403")
    """
    if not version or not isinstance(version, str):
        return version
    return version.split(" ")[0]


def get_cloud_from_url(module, base_url):
    """Return the cloud name from a base URL."""
    mapping = {url: name for name, url in CLOUD_URLS.items()}

    # fail if the base_url is not in the mapping
    cloud = mapping.get(base_url)

    if not cloud:
        module.fail_json(
            msg=f"Unknown cloud for base URL: {base_url}. See module documentation for help."
        )

    return cloud
