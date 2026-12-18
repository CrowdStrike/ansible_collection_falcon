#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: custom_ioc_info

short_description: Get information about Falcon custom IOCs

version_added: "4.17.0"

description:
  - Returns details of Falcon custom indicators of compromise (IOCs).
  - Gets custom IOCs by ID, by type and value, or searches for them with an FQL filter.
  - With no option, returns every custom IOC.
  - The search leaves out deleted IOCs unless the filter asks for C(deleted:true).

options:
  ids:
    description:
      - The IDs of the custom IOCs to get.
      - An empty list returns no custom IOCs.
      - The IDs are compared without regard to case.
      - The module fails when an ID does not exist or the IOC is deleted.
        Then the failed result has the IOCs that were found in RV(custom_iocs).
      - Mutually exclusive with I(type), I(value), I(filter) and I(sort).
    type: list
    elements: str
  type:
    description:
      - The type of the custom IOCs to get.
      - Can be combined with I(value) and I(filter).
      - Mutually exclusive with I(ids).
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
      - The exact value of the custom IOCs to get.
      - The match is exact and case-sensitive on the form that the API stores.
      - The module puts hash values of I(type) C(sha256) or C(md5) in lower case,
        and IPv6 addresses of I(type) C(ipv6) in lower case and compressed form.
      - Give I(type) so that the module can put a hash or an IPv6 address in the form that the API stores.
        Without I(type), the module only strips the value.
      - Can be combined with I(type) and I(filter).
      - Mutually exclusive with I(ids).
    type: str
  filter:
    description:
      - The FQL filter to search for custom IOCs.
      - C(type:'domain') matches one type, and C(type:['domain','ipv4']) matches any type of the list.
      - C(value:*'example*') matches values with a wildcard. The match is case-sensitive.
      - C(source:'<source>') and C(tags:'<tag>') match the source and a tag exactly.
      - C(description:~'word') matches descriptions that have the word.
      - C(host_groups:'<host group ID>') matches the IOCs that apply to that host group,
        and C(applied_globally:true) the IOCs that apply to all hosts.
      - C(action:'detect'), C(severity:'low') and C(platforms:'linux') match the action, the severity and a platform.
      - C(expiration:>'2027-01-01T00:00:00Z'), C(created_on:>'2026-01-01T00:00:00Z')
        and C(modified_on:>'2026-01-01T00:00:00Z') match the times.
      - Join conditions with C(+) (AND) or C(,) (OR), and group them with parentheses.
      - With I(type) or I(value), the module joins them and the filter with C(+) (AND).
      - A filter on a field that the API does not know returns no results, not an error.
      - Mutually exclusive with I(ids).
    type: str
  sort:
    description:
      - The property and direction to sort the results by.
      - C(value) sorts in byte order, so upper case letters come before lower case letters.
      - C(severity) sorts by the name of the severity, not by its level.
      - Mutually exclusive with I(ids).
    type: str
    choices:
      - value.asc
      - value.desc
      - type.asc
      - type.desc
      - action.asc
      - action.desc
      - severity.asc
      - severity.desc
      - source.asc
      - source.desc
      - applied_globally.asc
      - applied_globally.desc
      - expiration.asc
      - expiration.desc
      - expired.asc
      - expired.desc
      - created_on.asc
      - created_on.desc
      - created_by.asc
      - created_by.desc
      - modified_on.asc
      - modified_on.desc
      - modified_by.asc
      - modified_by.desc

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.read_only

seealso:
  - module: crowdstrike.falcon.custom_ioc
    description: Create, update and delete custom IOCs.
  - module: crowdstrike.falcon.host_group_info
    description: Get information about the host groups that custom IOCs apply to.
  - name: IOC API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/ioc

requirements:
  - IOC Management [B(READ)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Get all custom IOCs
  crowdstrike.falcon.custom_ioc_info:

- name: Get custom IOCs by ID
  crowdstrike.falcon.custom_ioc_info:
    ids:
      - "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"

- name: Get the custom IOC of an IPv4 address
  crowdstrike.falcon.custom_ioc_info:
    type: ipv4
    value: 192.0.2.10

- name: Get all domain IOCs, sorted by value
  crowdstrike.falcon.custom_ioc_info:
    type: domain
    sort: value.asc

- name: Get the custom IOCs of a source
  crowdstrike.falcon.custom_ioc_info:
    filter: "source:'ansible-dev-source'"
"""

RETURN = r"""
custom_iocs:
  description:
    - The custom IOCs that match the IDs, the type and value, or the filter.
    - An empty list when nothing matches.
  type: list
  elements: dict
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
    execute_info,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import IOC

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

SORT_FIELDS = [
    "value",
    "type",
    "action",
    "severity",
    "source",
    "applied_globally",
    "expiration",
    "expired",
    "created_on",
    "created_by",
    "modified_on",
    "modified_by",
]
SORT_CHOICES = [f"{field}.{order}" for field in SORT_FIELDS for order in ("asc", "desc")]

CUSTOM_IOC_INFO_ARGS = {
    "ids": {"type": "list", "elements": "str", "required": False},
    "type": {"type": "str", "choices": IOC_TYPES, "required": False},
    "value": {"type": "str", "required": False},
    "filter": {"type": "str", "required": False},
    "sort": {"type": "str", "choices": SORT_CHOICES, "required": False},
}


def combined(falcon):
    """Return the combined call: full objects with filter, sort and after paging."""
    return falcon.indicator_combined_v1


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(CUSTOM_IOC_INFO_ARGS)

    return args


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        mutually_exclusive=[
            ("ids", "type"),
            ("ids", "value"),
            ("ids", "filter"),
            ("ids", "sort"),
        ],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    execute_info(module, IOC, combined)


if __name__ == "__main__":
    main()
