# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared logic for the *_policy_precedence modules.

A module builds its AnsibleModule from argspec() and calls execute() with the
name of its FalconPy service class, so every policy type with a precedence API
uses the same code. run() takes the FalconPy methods as arguments.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import traceback

from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
)

FALCONPY_IMPORT_ERROR = None
try:
    import falconpy

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

DEFAULT_POLICY_NAME = "platform_default"
# The largest page that the policy searches accept.
PAGE_LIMIT = 5000
ENFORCEMENT_CHOICES = ["dynamic", "strict"]
PLATFORM_CHOICES = ["Windows", "Mac", "Linux"]


def argspec():
    """Return the argument spec of the *_policy_precedence modules."""
    args = falconpy_arg_spec()
    args.update(
        platform_name={"type": "str", "required": True, "choices": PLATFORM_CHOICES},
        policy_ids={"type": "list", "elements": "str", "required": True},
        enforcement={"type": "str", "choices": ENFORCEMENT_CHOICES, "default": "dynamic"},
    )
    return args


class PrecedenceError(Exception):
    """A failure that the module reports with fail_json."""

    def __init__(self, msg, errors=None):
        super().__init__(msg)
        self.errors = errors
        # True when the error came after the order was set, so the tenant changed.
        self.changed = False


def capitalize(label):
    """Return the label with an upper-case first letter."""
    return label[:1].upper() + label[1:]


def find_duplicates(ids):
    """Return the sorted IDs that are in the list more than once, compared without regard to case."""
    seen, repeated = set(), set()
    for policy_id in (i.lower() for i in ids):
        (repeated if policy_id in seen else seen).add(policy_id)
    return sorted(repeated)


def check_response(response, action, label):
    """Raise PrecedenceError when a FalconPy response is not a success.

    The modules do not use handle_return_errors() here: it calls fail_json()
    itself, and a failed read after a successful set must still report
    changed=True. main() turns the PrecedenceError into fail_json().
    """
    status = response["status_code"]
    if status in (200, 201):
        return
    errors = (response.get("body") or {}).get("errors") or []
    message = errors[0].get("message") if errors else None
    raise PrecedenceError(
        message or f"Unexpected status {status} while {action} the {label} precedence",
        errors=errors or None,
    )


def read_policies(search, platform, label):
    """Return every policy of the platform in precedence order, from all pages.

    get_paginated_results_info() is not used for the same reason as in
    check_response(): it fails the module itself.
    """
    policies = []
    while True:
        response = search(
            filter=f"platform_name:'{platform}'",
            sort="precedence.asc",
            offset=len(policies),
            limit=PAGE_LIMIT,
        )
        check_response(response, "reading", label)
        body = response["body"]
        page = body.get("resources") or []
        policies.extend(page)
        total = ((body.get("meta") or {}).get("pagination") or {}).get("total", 0)
        # Stop on an empty page too, so a wrong total cannot loop forever.
        if not page or len(policies) >= total:
            return policies


def cid_of(policy):
    """Return the CID of a policy in lower case."""
    return (policy.get("cid") or "").lower()


def read_own_cid(get_ccid):
    """Return the CID of the credentials in lower case, or raise PrecedenceError.

    get_ccid returns the response of SensorDownload.get_sensor_installer_ccid().
    """
    response = get_ccid()
    status = response["status_code"]
    body = response.get("body") or {}
    errors = body.get("errors") or []
    resources = body.get("resources") or []
    if status != 200 or not resources:
        message = (errors[0].get("message") if errors else None) or f"unexpected status {status}"
        # Neutral text: find_own_cid() also gets here for an incomplete page, not only for Flight Control.
        raise PrecedenceError(
            f"Reading the CID of the API credentials failed: {message}. "
            "This needs the Sensor download [READ] API scope.",
            errors=errors or None,
        )
    # The CCID is '<cid>-<checksum>'.
    return resources[0].rsplit("-", 1)[0].lower()


def find_own_cid(search, get_ccid):
    """Return the CID of the credentials in lower case, or raise PrecedenceError.

    search is the policy search of the policy type; it is called with no
    filter. Each CID has its own default policies, so this search always has
    policies of the CID of the credentials. When all of them have one CID,
    that is the CID of the credentials and no other scope is needed (a CID
    without Flight Control, or a parent CID). Else (child CID credentials
    also see the parent policies) the CID comes from read_own_cid().
    """
    response = search(limit=PAGE_LIMIT)
    body = response.get("body") or {}
    if response["status_code"] != 200:
        errors = body.get("errors") or []
        message = errors[0].get("message") if errors else None
        raise PrecedenceError(
            message or f"Unexpected status {response['status_code']} while reading the policies of the CID",
            errors=errors or None,
        )
    policies = body.get("resources") or []
    total = ((body.get("meta") or {}).get("pagination") or {}).get("total")
    cids = {cid_of(policy) for policy in policies}
    # Only a complete answer: another page can have another CID.
    if len(cids) == 1 and "" not in cids and total == len(policies):
        return cids.pop()
    return read_own_cid(get_ccid)


def order_of(policies, cid=None):
    """Return (IDs of the non-default policies in order, set of the default policy IDs), in lower case.

    With a cid, the IDs are only those of the policies of that CID. The default
    IDs are from every CID, so a parent's platform_default still gets the
    "cannot be ordered" error and not "not found".
    """
    defaults = {p["id"].lower() for p in policies if p.get("name") == DEFAULT_POLICY_NAME}
    ids = [
        p["id"].lower()
        for p in policies
        if p.get("name") != DEFAULT_POLICY_NAME and (cid is None or cid_of(p) == cid)
    ]
    return ids, defaults


def plan_order(wanted, current, defaults, enforcement, *, label, platform):  # pylint: disable=too-many-arguments
    """Return the full order to set, or raise PrecedenceError."""
    bad_defaults = [i for i in wanted if i in defaults]
    if bad_defaults:
        raise PrecedenceError(
            f"The {DEFAULT_POLICY_NAME} {label} cannot be ordered: {', '.join(bad_defaults)}"
        )
    missing = [i for i in wanted if i not in current]
    if missing:
        raise PrecedenceError(f"{capitalize(label)} not found on {platform}: {', '.join(missing)}")
    if enforcement == "strict":
        absent = [i for i in current if i not in wanted]
        if absent:
            raise PrecedenceError(
                f"With enforcement=strict, policy_ids must list every {label} on {platform}. "
                f"Missing: {', '.join(absent)}"
            )
        return list(wanted)
    return list(wanted) + [i for i in current if i not in wanted]


def validate(policy_ids):
    """Return the IDs stripped and in lower case, or raise PrecedenceError before any API call."""
    if not policy_ids:
        raise PrecedenceError("Parameter 'policy_ids' must not be empty")
    # A YAML block scalar or a split string can leave spaces or a newline, and the API rejects a padded ID.
    policy_ids = [i.strip() for i in policy_ids]
    if not all(policy_ids):
        raise PrecedenceError("Parameter 'policy_ids' must not contain an empty ID")
    repeated = find_duplicates(policy_ids)
    if repeated:
        raise PrecedenceError(f"Parameter 'policy_ids' has an ID more than once: {', '.join(repeated)}")
    # The API stores the IDs in lower case and accepts the upper-case form as the same ID.
    return [i.lower() for i in policy_ids]


def set_order(set_precedence, order, platform, label):
    """Send the order, or raise PrecedenceError with changed set when the order can be applied."""
    try:
        response = set_precedence(body={"ids": order, "platform_name": platform})
    except Exception as error:
        wrapped = PrecedenceError(f"The {label} precedence may be set, but the set call failed: {error}")
        wrapped.changed = True
        raise wrapped from error
    try:
        check_response(response, "setting", label)
    except PrecedenceError as error:
        # A 4xx means that the API refused the order. Any other status can come
        # after the API applied it: FalconPy returns 500 for a timeout or a
        # dropped connection.
        if 400 <= response["status_code"] < 500:
            raise
        wrapped = PrecedenceError(
            f"The {label} precedence may be set, but the set call failed: {error}", errors=error.errors
        )
        wrapped.changed = True
        raise wrapped from error


def run(module, label, search, set_precedence, get_ccid):
    """Set the precedence of one policy type and return the module result.

    search is the combined policy search of the type and set_precedence its
    set_policies_precedence method. get_ccid returns the response of
    SensorDownload.get_sensor_installer_ccid(). It is called only when the
    search returns the policies of more than one CID (Flight Control), since
    the API orders only the policies of the CID of the credentials.

    The module also calls validate() before it authenticates, so bad input
    fails before a login. The API needs the full order of every non-default
    policy of the platform, so the full planned order is sent.
    """
    params = module.params
    platform = params["platform_name"]
    wanted = validate(params["policy_ids"])

    policies = read_policies(search, platform, label)
    cid = read_own_cid(get_ccid) if len({cid_of(p) for p in policies}) > 1 else None
    current, defaults = order_of(policies, cid)
    order = plan_order(wanted, current, defaults, params["enforcement"], label=label, platform=platform)
    result = {"changed": False, "precedence": current, "previous_precedence": current}
    if order == current:
        return result

    result["changed"] = True
    result["precedence"] = order
    if module._diff:  # pylint: disable=protected-access
        result["diff"] = {"before": {"precedence": current}, "after": {"precedence": order}}
    if module.check_mode:
        return result

    set_order(set_precedence, order, platform, label)
    try:
        after, _defaults = order_of(read_policies(search, platform, label), cid)
    except PrecedenceError as error:
        # The order is set at this point, so any failure after it reports changed=True.
        error.changed = True
        raise
    except Exception as error:
        wrapped = PrecedenceError(f"The {label} precedence was set, but reading it again failed: {error}")
        wrapped.changed = True
        raise wrapped from error
    result["precedence"] = after
    if result.get("diff"):
        result["diff"]["after"] = {"precedence": after}
    if after != order:
        module.warn(f"The {label} precedence after the change is not the order that was set")
    return result


def execute(module, label, service_class, *, search):
    """Run a *_policy_precedence module and exit with its result.

    service_class is the name of the FalconPy class of the policy type, and
    search the name of its combined policy search method.
    """
    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    try:
        # Validate before authenticate(): building the service class logs in.
        validate(module.params["policy_ids"])
    except PrecedenceError as error:
        module.fail_json(msg=str(error), changed=False)

    falcon = authenticate(module, getattr(falconpy, service_class))

    def get_ccid():
        # Only in Flight Control, so other tenants make no second login and need no Sensor download scope.
        return authenticate(module, falconpy.SensorDownload).get_sensor_installer_ccid()

    try:
        result = run(module, label, getattr(falcon, search), falcon.set_policies_precedence, get_ccid)
    except PrecedenceError as error:
        failed = {"changed": error.changed}
        if error.errors:
            failed["errors"] = error.errors
        module.fail_json(msg=str(error), **failed)
    except Exception as error:
        module.fail_json(msg=f"An error occurred while setting the {label} precedence: {error}", changed=False)

    module.exit_json(**result)
