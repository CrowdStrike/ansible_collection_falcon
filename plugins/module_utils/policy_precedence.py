# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared logic for the *_policy_precedence modules.

The functions take the FalconPy methods as arguments, so a module calls
authenticate() itself (the unit tests patch it there) and the same code
serves every policy type that has a precedence API.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DEFAULT_POLICY_NAME = "platform_default"
# The largest page that the policy searches accept.
PAGE_LIMIT = 5000
ENFORCEMENT_CHOICES = ["dynamic", "strict"]
PLATFORM_CHOICES = ["Windows", "Mac", "Linux"]

PRECEDENCE_ARGS = {
    "platform_name": {"type": "str", "required": True, "choices": PLATFORM_CHOICES},
    "policy_ids": {"type": "list", "elements": "str", "required": True},
    "enforcement": {"type": "str", "choices": ENFORCEMENT_CHOICES, "default": "dynamic"},
}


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


def order_of(policies):
    """Return (IDs of the non-default policies in order, set of the default policy IDs), in lower case."""
    defaults = {p["id"].lower() for p in policies if p.get("name") == DEFAULT_POLICY_NAME}
    ids = [p["id"].lower() for p in policies if p.get("name") != DEFAULT_POLICY_NAME]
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
    """Return the IDs in lower case, or raise PrecedenceError before any API call."""
    if not policy_ids:
        raise PrecedenceError("Parameter 'policy_ids' must not be empty")
    if not all(policy_ids):
        raise PrecedenceError("Parameter 'policy_ids' must not contain an empty ID")
    repeated = find_duplicates(policy_ids)
    if repeated:
        raise PrecedenceError(f"Parameter 'policy_ids' has an ID more than once: {', '.join(repeated)}")
    # The API stores the IDs in lower case and accepts the upper-case form as the same ID.
    return [i.lower() for i in policy_ids]


def run(module, label, search, set_precedence, wanted):
    """Set the precedence of one policy type and return the module result.

    search is the combined policy search of the type and set_precedence its
    set_policies_precedence method. wanted is the output of validate(), which
    the module calls before it authenticates. The API needs the full order of
    every non-default policy of the platform, so the full planned order is sent.
    """
    params = module.params
    platform = params["platform_name"]

    current, defaults = order_of(read_policies(search, platform, label))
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

    check_response(set_precedence(body={"ids": order, "platform_name": platform}), "setting", label)
    try:
        after, _defaults = order_of(read_policies(search, platform, label))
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
