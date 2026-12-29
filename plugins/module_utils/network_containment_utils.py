# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared code of the network containment allowlist rule modules.

The API builds the ID of a rule from its type and value, so a module finds
a rule with one get by ID. The search has no paging and no useful filter,
so a list reads every ID and then gets the rules in chunks.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    call_with_retries,
    check_status,
)

# The context of every allowlist rule that the API manages.
CONTEXT = "containment"
RULE_TYPES = ("ip_range", "ip_dns", "fqdn")
# The API refuses a get with more than 100 IDs.
ID_CHUNK = 100
# The messages of the API when it refuses a write for the whole CID. Check
# mode fails with the same text.
FQDN_WITHOUT_DNS_MSG = (
    "Adding FQDN containment rules without a DNS rule will create an incomplete containment policy. "
    "Be sure to add DNS rules before adding FQDN rules."
)
DELETE_LAST_DNS_MSG = (
    "By deleting the last DNS rule type, all FQDN containment rules would be disabled. "
    "Be sure to add a new DNS rule before deleting this or delete the remaining FQDN rules."
)


def rule_id(rule_type, rule):
    """Return the ID that the API gives a rule of this type and value.

    The value is stripped (the API refuses whitespace) and otherwise kept as
    given: the API stores it exactly, and the ID is case-sensitive.
    """
    rule = rule.strip()
    if rule_type == "ip_dns":
        return f"{CONTEXT}|dns|{rule}"
    return f"{CONTEXT}|{rule}"


def get_rules(module, falcon, ids, result=None):
    """Return the rules of the IDs that exist, read in chunks of ID_CHUNK.

    Each ID is stripped and kept once, in order. A missing ID is left out.
    result is the module result that a failure reports.
    """
    result = {} if result is None else result
    ids = list(dict.fromkeys(i.strip() for i in ids))
    rules = []
    for start in range(0, len(ids), ID_CHUNK):
        api_result = call_with_retries(
            falcon.get_allowlist_rules, ids=ids[start:start + ID_CHUNK]
        )
        check_status(
            module, result, api_result, "getting network containment allowlist rules",
            ok_statuses=(200,),
        )
        # The API returns resources: null when no ID exists.
        rules.extend((api_result.get("body") or {}).get("resources") or [])
    return rules


def list_rules(module, falcon, result=None):
    """Return every allowlist rule of the CID.

    The search returns all IDs in one call: it has no paging.
    """
    result = {} if result is None else result
    api_result = call_with_retries(falcon.query_allowlist_rules)
    check_status(
        module, result, api_result, "searching for network containment allowlist rules",
        ok_statuses=(200,),
    )
    ids = (api_result.get("body") or {}).get("resources") or []
    return get_rules(module, falcon, ids, result)


def view(rule):
    """Return the rule with allow_subdomains, so that every rule has the same keys.

    The API returns options only on fqdn rules.
    """
    out = dict(rule)
    out["allow_subdomains"] = bool((rule.get("options") or {}).get("allow_subdomain", False))
    return out
