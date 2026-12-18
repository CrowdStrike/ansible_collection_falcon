#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: custom_ioc

short_description: Manage Falcon custom IOCs

version_added: "4.17.0"

description:
  - Create, update and delete Falcon custom indicators of compromise (IOCs).
  - The same task creates the IOC when it is missing, updates it when it is different,
    and deletes it with I(state=absent).
  - The module finds the IOC by I(type) and I(value), or by I(id).
  - An update sends only the fields that are different.

options:
  state:
    description:
      - The desired state of the custom IOC.
    type: str
    choices: ["present", "absent"]
    default: present
  type:
    description:
      - The type of the IOC.
      - Required together with I(value).
      - Mutually exclusive with I(id).
    type: str
    choices:
      - sha256
      - md5
      - domain
      - ipv4
      - ipv6
      - all_subdomains
  value:
    description:
      - The value of the IOC.
      - The module puts hash values of I(type) C(sha256) or C(md5) in lower case,
        and IPv6 addresses in lower case and compressed form, as the API stores them.
      - The value of an IOC cannot change after the create.
      - Required together with I(type).
      - Mutually exclusive with I(id).
    type: str
  id:
    description:
      - The ID of an existing custom IOC.
      - With I(state=present), the module only updates the IOC and fails when the ID does not exist.
      - With I(state=absent), a missing or deleted ID makes no change.
      - Mutually exclusive with I(type) and I(value).
    type: str
  action:
    description:
      - The action of the IOC on hosts that are not mobile.
      - The API sets C(no_action) when the create does not give it.
      - Some actions need I(severity), for example C(detect). The API refuses the create or update when it is missing.
    type: str
    choices:
      - no_action
      - allow
      - prevent_no_ui
      - prevent
      - detect
  mobile_action:
    description:
      - The action of the IOC on mobile hosts.
      - The API sets C(no_action) when the create does not give it.
    type: str
    choices:
      - no_action
      - allow
      - prevent_no_ui
      - prevent
      - detect
  severity:
    description:
      - The severity of the IOC.
    type: str
    choices:
      - informational
      - low
      - medium
      - high
      - critical
  platforms:
    description:
      - The platforms that the IOC applies to.
      - Required to create an IOC.
      - The list replaces the current platforms. The order does not matter.
    type: list
    elements: str
    choices:
      - windows
      - mac
      - linux
      - ios
      - android
  tags:
    description:
      - The tags of the IOC.
      - The list replaces the current tags. The order does not matter.
      - An empty list removes all tags.
    type: list
    elements: str
  description:
    description:
      - The description of the IOC.
      - An empty string clears it.
    type: str
  source:
    description:
      - The source of the IOC.
    type: str
  expiration:
    description:
      - The time when the IOC expires, in RFC 3339 form with a time and a zone, for example C(2027-01-01T00:00:00Z).
      - A date with no time, or a time with no zone, is refused.
      - The time must be in the future.
      - An empty string removes the expiration.
    type: str
  host_groups:
    description:
      - The IDs of the host groups that the IOC applies to.
      - The IDs are compared without regard to case.
      - With I(purge_host_groups=false), the module adds these groups to the current groups.
        With I(purge_host_groups=true), the list replaces the current groups.
      - Must not be empty and must not contain C(all). Use I(apply_globally) to apply the IOC to all hosts.
      - To create an IOC, give I(host_groups) or I(apply_globally=true).
      - Mutually exclusive with I(apply_globally=true).
    type: list
    elements: str
  purge_host_groups:
    description:
      - Whether I(host_groups) replaces the current host groups of the IOC.
    type: bool
    default: false
  apply_globally:
    description:
      - Whether the IOC applies to all hosts.
      - C(true) makes the IOC global and removes its host groups.
      - To apply a global IOC to host groups, set C(false) and give I(host_groups).
    type: bool
  comment:
    description:
      - The audit comment of the create, update or delete.
      - The module sends a default comment when this is not set.
    type: str

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

seealso:
  - module: crowdstrike.falcon.custom_ioc_info
    description: Get information about Falcon custom IOCs.
  - name: IOC API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/ioc

notes:
  - The API checks the combination of the action, the severity, the type and the platforms.
    The module fails with the message of the API when the API refuses it.
  - The module does not change or delete an IOC that comes from the parent CID (Flight Control).
    It fails before any write call.

requirements:
  - IOC Management [B(READ)] API scope
  - IOC Management [B(WRITE)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Detect a domain on the hosts of a host group
  crowdstrike.falcon.custom_ioc:
    type: domain
    value: malware.example
    action: detect
    severity: high
    platforms:
      - windows
      - linux
    host_groups:
      - "abcdef1234567890abcdef1234567890"
    description: Known bad domain
    tags:
      - example

- name: Change the severity and set an expiration
  crowdstrike.falcon.custom_ioc:
    type: domain
    value: malware.example
    severity: medium
    expiration: "2027-06-01T00:00:00Z"

- name: Watch an IPv4 address on all hosts with no action
  crowdstrike.falcon.custom_ioc:
    type: ipv4
    value: 192.0.2.10
    action: no_action
    platforms:
      - linux
    apply_globally: true

- name: Remove the expiration of an IPv6 IOC
  crowdstrike.falcon.custom_ioc:
    type: ipv6
    value: "2001:db8::10"
    expiration: ""

- name: Delete a custom IOC by type and value
  crowdstrike.falcon.custom_ioc:
    type: domain
    value: malware.example
    state: absent

- name: Delete a custom IOC by ID
  crowdstrike.falcon.custom_ioc:
    id: "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
    state: absent
"""

RETURN = r"""
custom_ioc:
  description:
    - The custom IOC after the change, or the current IOC when nothing changed.
    - In check mode, the IOC as the module plans it.
    - An empty dict with I(state=absent).
  type: dict
  returned: success
  contains:
    id:
      description: The ID of the IOC.
      type: str
      returned: success
      sample: "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
    type:
      description: The type of the IOC.
      type: str
      returned: success
      sample: "domain"
    value:
      description: The value of the IOC, in the form that the API stores.
      type: str
      returned: success
      sample: "example.com"
    action:
      description: The action of the IOC, for example C(detect).
      type: str
      returned: success
      sample: "detect"
    mobile_action:
      description: The action of the IOC on mobile hosts.
      type: str
      returned: when the API returns it
      sample: "no_action"
    severity:
      description: The severity of the IOC. An empty string when the IOC has none.
      type: str
      returned: success
      sample: "low"
    platforms:
      description: The platforms that the IOC applies to.
      type: list
      elements: str
      returned: success
      sample:
        - "linux"
    applied_globally:
      description: Whether the IOC applies to all hosts.
      type: bool
      returned: success
      sample: true
    host_groups:
      description:
        - The IDs of the host groups that the IOC applies to.
        - The API does not return this key for IOCs that apply to all hosts.
      type: list
      elements: str
      returned: when the API returns it
      sample:
        - "abcdef1234567890abcdef1234567890"
    description:
      description: The description of the IOC.
      type: str
      returned: when the API returns it
      sample: "Example custom IOC"
    source:
      description: The source of the IOC.
      type: str
      returned: when the API returns it
      sample: "ansible-dev-source"
    tags:
      description: The tags of the IOC.
      type: list
      elements: str
      returned: when the API returns it
      sample:
        - "example"
    expiration:
      description: The time when the IOC expires.
      type: str
      returned: when the API returns it
      sample: "2027-01-01T00:00:00Z"
    expired:
      description: Whether the IOC has expired.
      type: bool
      returned: success
      sample: false
    deleted:
      description: Whether the IOC is deleted.
      type: bool
      returned: success
      sample: false
    from_parent:
      description: Whether the IOC comes from the parent CID.
      type: bool
      returned: success
      sample: false
    metadata:
      description: Data about the file of a hash IOC.
      type: dict
      returned: when the API returns it
      contains:
        filename:
          description: The name of the file.
          type: str
          returned: when the API returns it
          sample: "example.exe"
        av_hits:
          description: The number of antivirus engines that detect the file.
          type: int
          returned: when the API returns it
          sample: 0
        signed:
          description: Whether the file is signed.
          type: bool
          returned: when the API returns it
          sample: false
    created_by:
      description: The user or API client that created the IOC.
      type: str
      returned: success
      sample: "user@example.com"
    created_on:
      description: The time when the IOC was created.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000Z"
    modified_by:
      description: The user or API client that last changed the IOC.
      type: str
      returned: success
      sample: "user@example.com"
    modified_on:
      description: The time when the IOC was last changed.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000Z"
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    check_falconpy_version,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.custom_ioc_utils import (
    IOC_TYPES,
    execute,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import IOC

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

ACTIONS = ["no_action", "allow", "prevent_no_ui", "prevent", "detect"]
SEVERITIES = ["informational", "low", "medium", "high", "critical"]
PLATFORMS = ["windows", "mac", "linux", "ios", "android"]

CUSTOM_IOC_ARGS = {
    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
    "type": {"type": "str", "choices": IOC_TYPES, "required": False},
    "value": {"type": "str", "required": False},
    "id": {"type": "str", "required": False},
    "action": {"type": "str", "choices": ACTIONS, "required": False},
    "mobile_action": {"type": "str", "choices": ACTIONS, "required": False},
    "severity": {"type": "str", "choices": SEVERITIES, "required": False},
    "platforms": {"type": "list", "elements": "str", "choices": PLATFORMS, "required": False},
    "tags": {"type": "list", "elements": "str", "required": False},
    "description": {"type": "str", "required": False},
    "source": {"type": "str", "required": False},
    "expiration": {"type": "str", "required": False},
    "host_groups": {"type": "list", "elements": "str", "required": False},
    "purge_host_groups": {"type": "bool", "default": False},
    "apply_globally": {"type": "bool", "required": False},
    "comment": {"type": "str", "required": False},
}


def methods(falcon):
    """Return the FalconPy methods that the module calls."""
    return {
        "combined": falcon.indicator_combined_v1,
        "create": falcon.indicator_create_v1,
        "update": falcon.indicator_update_v1,
        "delete": falcon.indicator_delete_v1,
    }


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(CUSTOM_IOC_ARGS)

    return args


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        required_one_of=[("id", "value")],
        required_together=[("type", "value")],
        mutually_exclusive=[
            ("id", "type"),
            ("id", "value"),
        ],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    execute(module, IOC, methods)


if __name__ == "__main__":
    main()
