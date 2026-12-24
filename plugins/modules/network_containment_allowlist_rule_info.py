#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: network_containment_allowlist_rule_info

short_description: Get information about Falcon network containment allowlist rules

version_added: "4.17.0"

description:
  - Returns details of the network containment allowlist rules of the CID.
  - A contained host can still reach the addresses and domains of these rules.
  - Gets rules by ID, or all rules, or all rules of one type.
  - The results are sorted by ID.

options:
  ids:
    description:
      - The IDs of the rules to get.
      - The API builds the ID from the type and the value of the rule.
        The ID of an C(ip_range) or C(fqdn) rule is C(containment|<rule>),
        and the ID of an C(ip_dns) rule is C(containment|dns|<rule>).
      - The IDs are case-sensitive, and each one must start with C(containment|).
      - An empty list returns no rules.
      - The module fails when an ID does not exist.
        Then the failed result has the rules that were found in RV(network_containment_allowlist_rules).
      - Can be combined with I(type).
    type: list
    elements: str
  type:
    description:
      - The type of the rules to get.
      - C(ip_range) rules allow an IPv4 or IPv6 address or CIDR range.
      - C(ip_dns) rules allow a DNS server address.
      - C(fqdn) rules allow a domain name.
    type: str
    choices:
      - ip_range
      - ip_dns
      - fqdn

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.read_only

seealso:
  - module: crowdstrike.falcon.network_containment_allowlist_rule
    description: Create, update and delete network containment allowlist rules.
  - module: crowdstrike.falcon.host_contain
    description: Contain hosts and lift the containment of hosts.

requirements:
  - Network Containment Allowlist [B(READ)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Get all network containment allowlist rules
  crowdstrike.falcon.network_containment_allowlist_rule_info:

- name: Get all fqdn rules
  crowdstrike.falcon.network_containment_allowlist_rule_info:
    type: fqdn

- name: Get rules by ID
  crowdstrike.falcon.network_containment_allowlist_rule_info:
    ids:
      - "containment|203.0.113.0/25"
      - "containment|dns|203.0.113.53"
      - "containment|updates.example"
"""

RETURN = r"""
network_containment_allowlist_rules:
  description:
    - The rules that match the IDs or the type, sorted by ID.
    - An empty list when nothing matches.
  type: list
  elements: dict
  returned: success
  contains:
    id:
      description: The ID of the rule.
      type: str
      returned: success
      sample: "containment|203.0.113.0/25"
    type:
      description: The type of the rule.
      type: str
      returned: success
      sample: "ip_range"
    rule:
      description: The address, CIDR range or domain of the rule, exactly as it was given.
      type: str
      returned: success
      sample: "203.0.113.0/25"
    label:
      description: The label of the rule. Labels are not unique.
      type: str
      returned: success
      sample: "Example allowlist rule"
    context:
      description: The context of the rule.
      type: str
      returned: success
      sample: "containment"
    cid:
      description: The CID of the rule.
      type: str
      returned: success
      sample: "1234567890abcdef1234567890abcdef"
    created_on:
      description:
        - The time when the rule was created or its label was last changed.
        - The API sets it again when it updates the label.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000Z"
    created_by:
      description:
        - The user or API client that created the rule.
        - An empty string after the API updated the label.
      type: str
      returned: success
      sample: "1234567890abcdef1234567890abcdef"
    allow_subdomains:
      description:
        - Whether an C(fqdn) rule also allows the subdomains of the domain.
        - Always C(false) for C(ip_range) and C(ip_dns) rules.
      type: bool
      returned: success
      sample: false
    options:
      description: The options of the rule, as the API returns them.
      type: dict
      returned: when the API returns it
      contains:
        allow_subdomain:
          description: Whether the rule also allows the subdomains of the domain.
          type: bool
          returned: when the API returns it
          sample: false
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.network_containment_utils import (
    CONTEXT,
    RULE_TYPES,
    get_rules,
    list_rules,
    view,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import NetworkContainment

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

NETWORK_CONTAINMENT_ALLOWLIST_RULE_INFO_ARGS = {
    "ids": {"type": "list", "elements": "str", "required": False},
    "type": {"type": "str", "choices": list(RULE_TYPES), "required": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(NETWORK_CONTAINMENT_ALLOWLIST_RULE_INFO_ARGS)

    return args


def validate_ids(module):
    """Return the stripped IDs, each once, or None; fail on a bad ID."""
    ids = module.params["ids"]
    if ids is None:
        return None
    ids = list(dict.fromkeys(object_id.strip() for object_id in ids))
    if any(not object_id for object_id in ids):
        module.fail_json(msg="Parameter 'ids' must not contain an empty ID")
    # The API fails with a 500 on an ID of another form.
    bad = [object_id for object_id in ids if not object_id.startswith(f"{CONTEXT}|")]
    if bad:
        module.fail_json(msg=f"Each ID must start with '{CONTEXT}|': {', '.join(bad)}")
    return ids


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    ids = validate_ids(module)
    rule_type = module.params["type"]
    result = {"changed": False, "network_containment_allowlist_rules": []}

    # An empty list from a playbook means "no IDs", not "all rules".
    # Exit before authenticate(), so that it makes no token request.
    if ids is not None and not ids:
        module.exit_json(**result)

    falcon = authenticate(module, NetworkContainment)

    missing = []
    try:
        if ids is not None:
            rules = get_rules(module, falcon, ids, result)
            found = {rule.get("id") for rule in rules}
            missing = [object_id for object_id in ids if object_id not in found]
        else:
            rules = list_rules(module, falcon, result)
    except Exception as e:  # pylint: disable=broad-exception-caught
        module.fail_json(
            msg=f"An error occurred while getting network containment allowlist rules: {e}",
            **result,
        )

    # The API ignores a type filter, so the module keeps the type here.
    rules = [view(rule) for rule in rules if rule_type is None or rule.get("type") == rule_type]
    result["network_containment_allowlist_rules"] = sorted(rules, key=lambda rule: rule.get("id") or "")

    if missing:
        module.fail_json(
            msg=f"Network containment allowlist rule not found: {', '.join(missing)}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
