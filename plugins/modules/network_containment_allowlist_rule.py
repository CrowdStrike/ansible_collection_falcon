#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: network_containment_allowlist_rule

short_description: Manage Falcon network containment allowlist rules

version_added: "4.17.0"

description:
  - Create, update and delete Falcon network containment allowlist rules.
  - A contained host can still reach the addresses and domains of these rules.
  - The same task creates the rule when it is missing, updates it when it is different,
    and deletes it with I(state=absent).
  - The module finds the rule by I(type) and I(rule). The API builds the ID of the rule from them,
    C(containment|<rule>) for C(ip_range) and C(fqdn) rules, and C(containment|dns|<rule>) for C(ip_dns) rules.
  - The API can update only the label of a rule. A change of I(allow_subdomains) deletes the rule
    and creates it again, so the rule gets a new creation time.
  - An C(fqdn) rule needs at least one C(ip_dns) rule. The API refuses to create an C(fqdn) rule when
    no C(ip_dns) rule exists, and refuses to delete the last C(ip_dns) rule while an C(fqdn) rule exists.
  - In check mode, the module reads all rules to predict these two refusals, and fails with the message of the API.
    It reads them only to create an C(fqdn) rule or to delete an C(ip_dns) rule.

options:
  state:
    description:
      - The desired state of the rule.
    type: str
    choices: ["present", "absent"]
    default: present
  type:
    description:
      - The type of the rule.
      - C(ip_range) allows an IPv4 or IPv6 address or CIDR range.
      - C(ip_dns) allows a DNS server, by its IPv4 or IPv6 address (not a CIDR range).
      - C(fqdn) allows a domain name. It needs at least one C(ip_dns) rule.
      - The type of a rule cannot change.
      - C(ip_range) and C(fqdn) rules with the same value have the same ID, so they are one rule.
        The module fails when the rule exists with the other of these two types, and does not change it.
      - An C(ip_dns) rule has its own ID, so it can have the same value as an C(ip_range) rule.
    type: str
    required: true
    choices:
      - ip_range
      - ip_dns
      - fqdn
  rule:
    description:
      - The address, CIDR range or domain of the rule.
      - The module strips the spaces at the start and the end.
      - The API stores the value exactly as given, and the match is case-sensitive.
        Two forms of the same address or domain, for example C(2001:db8::/32) and C(2001:DB8:0:0::/32),
        are two rules.
    type: str
    required: true
  label:
    description:
      - The label of the rule.
      - Required with I(state=present). It must not be empty.
      - Labels are not unique. The module does not find a rule by its label.
    type: str
  allow_subdomains:
    description:
      - Whether the rule also allows the subdomains of the domain.
      - Only for I(type=fqdn).
      - When it is not set, a new rule does not allow subdomains, and the value of an existing rule does not change.
      - A change of this value on an existing rule deletes the rule and creates it again.
    type: bool

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

seealso:
  - module: crowdstrike.falcon.network_containment_allowlist_rule_info
    description: Get information about network containment allowlist rules.
  - module: crowdstrike.falcon.host_contain
    description: Contain hosts and lift the containment of hosts.

requirements:
  - Network Containment Allowlist [B(READ)] API scope
  - Network Containment Allowlist [B(WRITE)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Allow a DNS server during network containment
  crowdstrike.falcon.network_containment_allowlist_rule:
    type: ip_dns
    rule: 203.0.113.53
    label: Example DNS server

- name: Allow an IPv4 range during network containment
  crowdstrike.falcon.network_containment_allowlist_rule:
    type: ip_range
    rule: 203.0.113.0/25
    label: Example IPv4 range

- name: Allow an IPv6 range during network containment
  crowdstrike.falcon.network_containment_allowlist_rule:
    type: ip_range
    rule: 2001:db8:a11::/48
    label: Example IPv6 range

- name: Allow a domain and its subdomains during network containment
  crowdstrike.falcon.network_containment_allowlist_rule:
    type: fqdn
    rule: updates.example
    label: Example update server
    allow_subdomains: true

- name: Delete a rule
  crowdstrike.falcon.network_containment_allowlist_rule:
    type: ip_range
    rule: 203.0.113.0/25
    state: absent
"""

RETURN = r"""
network_containment_allowlist_rule:
  description:
    - The rule after the task.
    - In check mode, the rule as the module plans it.
    - An empty dict with I(state=absent).
  type: dict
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
      description: The label of the rule.
      type: str
      returned: success
      sample: "Example IPv4 range"
    context:
      description: The context of the rule.
      type: str
      returned: success
      sample: "containment"
    cid:
      description: The CID of the rule.
      type: str
      returned: when the rule exists
      sample: "1234567890abcdef1234567890abcdef"
    created_on:
      description:
        - The time when the rule was created or its label was last changed.
        - The API sets it again when it updates the label.
      type: str
      returned: when the rule exists
      sample: "2026-01-01T00:00:00.000000Z"
    created_by:
      description:
        - The user or API client that created the rule.
        - An empty string after the API updated the label.
      type: str
      returned: when the rule exists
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
    call_with_retries,
    check_falconpy_version,
    handle_return_errors,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.diff_utils import (
    diff_view,
    set_diff,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.network_containment_utils import (
    CONTEXT,
    DELETE_LAST_DNS_MSG,
    FQDN_WITHOUT_DNS_MSG,
    RULE_TYPES,
    get_rules,
    list_rules,
    rule_id,
    view,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import NetworkContainment

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The diff keys and the API fields that they show (fields of view()).
DIFF_FIELDS = {key: key for key in ("id", "type", "rule", "label", "allow_subdomains")}

NETWORK_CONTAINMENT_ALLOWLIST_RULE_ARGS = {
    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
    "type": {"type": "str", "choices": list(RULE_TYPES), "required": True},
    "rule": {"type": "str", "required": True},
    "label": {"type": "str", "required": False},
    "allow_subdomains": {"type": "bool", "required": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(NETWORK_CONTAINMENT_ALLOWLIST_RULE_ARGS)

    return args


def validate(module):
    """Validate the options before any API call."""
    params = module.params
    params["rule"] = params["rule"].strip()
    if not params["rule"]:
        module.fail_json(msg="Parameter 'rule' must not be empty")
    # The API ignores an empty label on an update.
    if params["label"] is not None and not params["label"].strip():
        module.fail_json(msg="Parameter 'label' must not be empty")
    # The API ignores the option on other types.
    if params["allow_subdomains"] is not None and params["type"] != "fqdn":
        module.fail_json(msg="Parameter 'allow_subdomains' is only valid with type 'fqdn'")


def write(module, result, method, ok_statuses, *, action, applied=False, **kwargs):  # pylint: disable=too-many-arguments
    """Make a write call and fail when the API did not accept it.

    A 4xx status means that the API refused the call, so changed is applied
    (True only when an earlier write of the task was applied). After any other
    failure, and after an exception, the API can have made the change, so
    changed is True.
    """
    result["changed"] = True
    api_result = call_with_retries(method, retry_server_errors=False, **kwargs)
    status_code = api_result.get("status_code")
    if status_code in ok_statuses:
        return api_result
    if isinstance(status_code, int) and 400 <= status_code < 500:
        result["changed"] = applied
    handle_return_errors(module, result, api_result, action)
    module.fail_json(msg=f"Unexpected status {status_code} while {action}", **result)
    return api_result


def create(module, result, falcon, applied=False):
    """Create the rule of the options."""
    params = module.params
    new_rule = {
        "context": CONTEXT,
        "type": params["type"],
        "rule": params["rule"],
        "label": params["label"],
    }
    if params["type"] == "fqdn":
        new_rule["options"] = {"allow_subdomain": bool(params["allow_subdomains"])}
    write(
        module, result, falcon.create_allowlist_rules, (200, 201),
        action="creating the network containment allowlist rule", applied=applied,
        body={"rules": [new_rule]},
    )


def delete(module, result, falcon, object_id):
    """Delete the rule; return False when it was already gone (404)."""
    api_result = write(
        module, result, falcon.delete_allowlist_rules, (200, 404),
        action="deleting the network containment allowlist rule", ids=[object_id],
    )
    if api_result.get("status_code") == 404:
        result["changed"] = False
        return False
    return True


def read_back(module, result, falcon, object_id):
    """Return the view of the rule after a write, or fail."""
    rules = get_rules(module, falcon, [object_id], result)
    if not rules:
        module.fail_json(
            msg=f"The API returned no network containment allowlist rule {object_id} after the write",
            **result,
        )
    return view(rules[0])


def planned(module, current, object_id):
    """Return the rule as the module plans it (check mode).

    The API returns options only on an fqdn rule that allows subdomains, so
    the plan has options only then.
    """
    params = module.params
    out = dict(current or {"id": object_id, "type": params["type"], "rule": params["rule"], "context": CONTEXT})
    out.pop("options", None)
    out["label"] = params["label"]
    if params["allow_subdomains"] is not None:
        out["allow_subdomains"] = params["allow_subdomains"]
    elif current is None:
        out["allow_subdomains"] = False
    if out["allow_subdomains"]:
        out["options"] = {"allow_subdomain": True}
    return out


def check_tenant_refusal(module, result, falcon, current, object_id):
    """Fail in check mode when the API would refuse the write for the whole CID.

    The API refuses an fqdn rule when no ip_dns rule exists, and the delete of
    the last ip_dns rule while an fqdn rule exists. A real run lets the API decide.
    """
    params = module.params
    creating_fqdn = params["state"] == "present" and current is None and params["type"] == "fqdn"
    deleting_dns = params["state"] == "absent" and current is not None and params["type"] == "ip_dns"
    if not (creating_fqdn or deleting_dns):
        return
    rules = list_rules(module, falcon, result)
    dns_ids = {rule.get("id") for rule in rules if rule.get("type") == "ip_dns"}
    if creating_fqdn and not dns_ids:
        module.fail_json(msg=FQDN_WITHOUT_DNS_MSG, **result)
    if deleting_dns and dns_ids <= {object_id} and any(rule.get("type") == "fqdn" for rule in rules):
        module.fail_json(msg=DELETE_LAST_DNS_MSG, **result)


def present(module, result, falcon, current, object_id):
    """Create the rule, update its label, or replace it."""
    params = module.params
    replace = (
        current is not None
        and params["allow_subdomains"] is not None
        and params["allow_subdomains"] != current["allow_subdomains"]
    )
    relabel = current is not None and not replace and params["label"] != current.get("label")
    before = diff_view(current, DIFF_FIELDS)

    if current is not None and not replace and not relabel:
        result["network_containment_allowlist_rule"] = current
        set_diff(module, result, before, before)
        return

    result["changed"] = True
    if module.check_mode:
        result["network_containment_allowlist_rule"] = planned(module, current, object_id)
    else:
        if current is None:
            create(module, result, falcon)
        elif replace:
            # The API cannot update the options, so the module deletes the rule and creates it again.
            # A 404 on the delete applied nothing, so a refused create is not a change.
            create(module, result, falcon, applied=delete(module, result, falcon, object_id))
        else:
            write(
                module, result, falcon.update_allowlist_rules, (200,),
                action="updating the network containment allowlist rule",
                body={"rules": [{"id": object_id, "label": params["label"]}]},
            )
        result["changed"] = True
        result["network_containment_allowlist_rule"] = read_back(module, result, falcon, object_id)

    set_diff(module, result, before, diff_view(result["network_containment_allowlist_rule"], DIFF_FIELDS))


def absent(module, result, falcon, current, object_id):
    """Delete the rule when it exists."""
    if current is None:
        return
    result["changed"] = True
    if not module.check_mode:
        # A 404 means that the rule was deleted between the read and the delete.
        delete(module, result, falcon, object_id)
    if result["changed"]:
        set_diff(module, result, diff_view(current, DIFF_FIELDS), {})


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        required_if=[("state", "present", ("label",))],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    validate(module)
    params = module.params
    object_id = rule_id(params["type"], params["rule"])
    result = {"changed": False, "network_containment_allowlist_rule": {}}

    falcon = authenticate(module, NetworkContainment)

    try:
        rules = [rule for rule in get_rules(module, falcon, [object_id], result) if rule.get("id") == object_id]
        current = view(rules[0]) if rules else None
        # ip_range and fqdn rules share the containment|<rule> ID, so the ID
        # can match a rule of the other type.
        if current is not None and current.get("type") != params["type"]:
            module.fail_json(
                msg=f"Rule {params['rule']} already exists with type {current.get('type')}", **result
            )
        if module.check_mode:
            check_tenant_refusal(module, result, falcon, current, object_id)
        if params["state"] == "absent":
            absent(module, result, falcon, current, object_id)
        else:
            present(module, result, falcon, current, object_id)
    except Exception as e:  # pylint: disable=broad-exception-caught
        # A write can apply the change before a timeout, so keep changed.
        module.fail_json(
            msg=f"An error occurred while managing the network containment allowlist rule: {e}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
