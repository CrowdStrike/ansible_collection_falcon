#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: ioa_exclusion_info

short_description: Get information about Falcon IOA exclusions

version_added: "4.16.0"

description:
  - Returns details of Falcon indicator of attack (IOA) exclusions.
  - Gets IOA exclusions by ID, by name, by pattern ID, or searches for them with an FQL filter.
  - With no option, returns every IOA exclusion.

options:
  ids:
    description:
      - The IDs of the IOA exclusions to get.
      - An empty list returns no IOA exclusions.
      - The module fails when an ID does not exist.
        Then the failed result has the exclusions that were found in RV(ioa_exclusions), and the API errors.
      - The IDs are compared without regard to case.
      - Mutually exclusive with I(name), I(pattern_id), I(filter) and I(sort).
    type: list
    elements: str
  name:
    description:
      - The exact name of the IOA exclusions to get.
      - The match is exact and case-sensitive.
      - Names are not unique, so more than one IOA exclusion can be returned.
      - Can be combined with I(pattern_id) and I(filter).
      - Mutually exclusive with I(ids).
    type: str
  pattern_id:
    description:
      - The ID of the detection pattern of the IOA exclusions to get, for example C(10117).
      - The match is exact.
      - Can be combined with I(name) and I(filter).
      - Mutually exclusive with I(ids).
    type: str
  filter:
    description:
      - The FQL filter to search for IOA exclusions.
      - C(name:~'word other') matches names that have all these words, in any order, without regard to case.
      - C(pattern_id:'10117') matches the pattern ID exactly,
        and C(pattern_id:['10117','10118']) matches any pattern ID of the list.
      - C(host_groups:'<host group ID>') matches the exclusions that apply to that host group.
      - C(applied_globally:true) matches the exclusions that apply to all hosts.
      - C(description:~'word') matches descriptions that have the word.
      - C(created_on:>'2024-01-01T00:00:00Z') matches the creation time,
        and C(last_modified:>'2024-01-01T00:00:00Z') the last change.
      - Join conditions with C(+) (AND) or C(,) (OR), for example C(pattern_id:'10117'+applied_globally:true).
      - A filter on a field that the API does not know returns no results, not an error.
      - Mutually exclusive with I(ids).
    type: str
  sort:
    description:
      - The property and direction to sort the results by.
      - C(name) sorts in byte order, so upper case letters come before lower case letters.
      - Mutually exclusive with I(ids).
    type: str
    choices:
      - name.asc
      - name.desc
      - last_modified.asc
      - last_modified.desc
      - pattern_id.asc
      - pattern_id.desc
      - pattern_name.asc
      - pattern_name.desc
      - created_by.asc
      - created_by.desc
      - modified_by.asc
      - modified_by.desc

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes

attributes:
  check_mode:
    support: full
    details:
      - This action does not modify state.
  diff_mode:
    support: N/A
    details:
      - This action does not modify state.
  platform:
    platforms: all

seealso:
  - module: crowdstrike.falcon.ioa_exclusion
    description: Manage Falcon IOA exclusions.
  - module: crowdstrike.falcon.host_group_info
    description: Get information about the host groups that exclusions apply to.
  - name: IOA Exclusions API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/ioa-exclusions

requirements:
  - IOA Exclusions [B(READ)] API scope
  - CrowdStrike FalconPy >= 1.6.1

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Get all IOA exclusions
  crowdstrike.falcon.ioa_exclusion_info:

- name: Get IOA exclusions by ID
  crowdstrike.falcon.ioa_exclusion_info:
    ids:
      - "12345678901234567890abcdef123456"

- name: Get the IOA exclusions with a name
  crowdstrike.falcon.ioa_exclusion_info:
    name: "ansible-dev-ioa-exclusion"

- name: Get the IOA exclusions of a detection pattern, sorted by name
  crowdstrike.falcon.ioa_exclusion_info:
    pattern_id: "10117"
    sort: name.asc

- name: Get the IOA exclusions whose name has these words
  crowdstrike.falcon.ioa_exclusion_info:
    filter: "name:~'ansible-dev'"
"""

RETURN = r"""
ioa_exclusions:
  description:
    - The IOA exclusions that match the IDs, the name, the pattern ID or the filter.
    - An empty list when nothing matches.
  type: list
  elements: dict
  returned: success
  contains:
    id:
      description: The ID of the exclusion.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    name:
      description: The name of the exclusion.
      type: str
      returned: success
      sample: "ansible-dev-ioa-exclusion"
    description:
      description: The description of the exclusion.
      type: str
      returned: when the API returns it
      sample: "Example IOA exclusion"
    comment:
      description: The comment of the last change of the exclusion.
      type: str
      returned: when the API returns it
      sample: "Example comment"
    pattern_id:
      description: The ID of the detection pattern that the exclusion applies to.
      type: str
      returned: success
      sample: "10117"
    pattern_name:
      description: The name of the detection pattern. The API sets it from RV(ioa_exclusions[].pattern_id).
      type: str
      returned: success
      sample: "Example pattern"
    cl_regex:
      description: The regular expression for the command line of the process.
      type: str
      returned: success
      sample: "ansible-dev-example .*"
    ifn_regex:
      description: The regular expression for the image file name of the process.
      type: str
      returned: success
      sample: '.*\\ansible-dev-example\.exe'
    parent_cl_regex:
      description: The regular expression for the command line of the parent process.
      type: str
      returned: when the API returns it
      sample: ""
    parent_ifn_regex:
      description: The regular expression for the image file name of the parent process.
      type: str
      returned: when the API returns it
      sample: ""
    grandparent_cl_regex:
      description: The regular expression for the command line of the grandparent process.
      type: str
      returned: when the API returns it
      sample: ""
    grandparent_ifn_regex:
      description: The regular expression for the image file name of the grandparent process.
      type: str
      returned: when the API returns it
      sample: ""
    detection_json:
      description: The detection that the exclusion was made from, as a JSON string.
      type: str
      returned: when the API returns it
      sample: ""
    applied_globally:
      description:
        - Whether the exclusion applies to all hosts.
        - The API does not return this key for some exclusions that apply to host groups.
      type: bool
      returned: when the API returns it
      sample: true
    host_groups:
      description:
        - The IDs of the host groups that the exclusion applies to.
        - The API does not return this key, or returns null, for exclusions that apply to all hosts.
      type: list
      elements: str
      returned: when the API returns it
      sample:
        - "abcdef1234567890abcdef1234567890"
    created_by:
      description: The user who created the exclusion.
      type: str
      returned: success
      sample: "user@example.com"
    created_on:
      description: The time when the exclusion was created.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000000Z"
    modified_by:
      description: The user who last changed the exclusion.
      type: str
      returned: success
      sample: "user@example.com"
    last_modified:
      description: The time when the exclusion was last changed.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000000Z"
"""

import traceback

from ansible.module_utils.basic import AnsibleModule, missing_required_lib
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    check_falconpy_version,
    escape_fql_value,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.exclusion_utils import (
    ExclusionApi,
    ExclusionInfoKind,
    execute_info,
    info_argspec,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import IOAExclusions

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The v2 methods query_ss_exclusions and get_ss_exclusion_rules_v2.
MINIMUM_FALCONPY_VERSION = "1.6.1"

SORT_CHOICES = [
    "name.asc",
    "name.desc",
    "last_modified.asc",
    "last_modified.desc",
    "pattern_id.asc",
    "pattern_id.desc",
    "pattern_name.asc",
    "pattern_name.desc",
    "created_by.asc",
    "created_by.desc",
    "modified_by.asc",
    "modified_by.desc",
]

IOA_EXCLUSION_INFO_ARGS = {
    "name": {"type": "str", "required": False},
    "pattern_id": {"type": "str", "required": False},
    "filter": {"type": "str", "required": False},
    "sort": {"type": "str", "choices": SORT_CHOICES, "required": False},
}

# The info module reads only; the write methods are not used.
IOA_API = ExclusionApi(
    search=lambda falcon: falcon.query_ss_exclusions,
    get=lambda falcon: falcon.get_ss_exclusion_rules_v2,
    create=None,
    update=None,
    delete=None,
)


def validate(module):
    """Validate module parameters before any API call."""
    ids = module.params["ids"]
    if ids is not None and any(not object_id.strip() for object_id in ids):
        module.fail_json(msg="Parameter 'ids' must not contain an empty ID")

    for param in ("name", "pattern_id"):
        if module.params[param] is not None and not module.params[param].strip():
            module.fail_json(msg=f"Parameter '{param}' must not be empty")


def strip_or_none(value):
    """Return the stripped value, or None when it is None."""
    return None if value is None else value.strip()


def build_filter(module):
    """Build the FQL filter from the name, pattern_id and filter options."""
    parts = []
    name = strip_or_none(module.params["name"])
    pattern_id = strip_or_none(module.params["pattern_id"])
    user_filter = module.params["filter"]

    # The name filter is a word match; exact_names() keeps the exact names.
    if name is not None:
        parts.append(f"name:~'{escape_fql_value(name)}'")
    if pattern_id is not None:
        parts.append(f"pattern_id:'{escape_fql_value(pattern_id)}'")
    if user_filter:
        if not parts:
            return user_filter
        # The parentheses keep a "," (OR) in the user filter under the "+" (AND).
        parts.append(f"({user_filter})")

    return "+".join(parts) or None


def exact_names(module, items):
    """Return the items whose name is exactly the name option."""
    name = strip_or_none(module.params["name"])
    if name is None:
        return items
    # The ~ filter matches words in any case and order; keep exact names.
    return [item for item in items if item.get("name") == name]


INFO_KIND = ExclusionInfoKind(
    options=IOA_EXCLUSION_INFO_ARGS,
    mutually_exclusive=[
        ("ids", "name"),
        ("ids", "pattern_id"),
        ("ids", "filter"),
        ("ids", "sort"),
    ],
    validate=validate,
    make_filter=build_filter,
    post_filter=exact_names,
    api=IOA_API,
)


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=info_argspec(INFO_KIND),
        supports_check_mode=True,
        mutually_exclusive=INFO_KIND.mutually_exclusive,
    )

    if not HAS_FALCONPY:
        module.fail_json(
            msg=missing_required_lib("falconpy"), exception=FALCONPY_IMPORT_ERROR
        )

    check_falconpy_version(module, minimum_version=MINIMUM_FALCONPY_VERSION)
    execute_info(module, "IOA exclusion", "IOA exclusions", IOAExclusions, INFO_KIND)


if __name__ == "__main__":
    main()
