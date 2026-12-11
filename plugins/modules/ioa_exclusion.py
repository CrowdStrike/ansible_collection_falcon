#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: ioa_exclusion

short_description: Manage Falcon IOA exclusions

version_added: "4.16.0"

description:
  - Create, update and delete Falcon indicator of attack (IOA) exclusions.
  - The same task creates the exclusion when it is missing, updates it when
    it is different, and deletes it with I(state=absent).
  - The module finds an existing exclusion by I(ioa_exclusion_id), or else by I(name).
  - The module sends an update only when a value is different.

options:
  state:
    description:
      - The desired state of the IOA exclusion.
      - With I(state=absent), the module uses only I(name) or I(ioa_exclusion_id), and
        I(comment). It does not check the other options.
      - With I(state=absent), an exclusion that is deleted by another process after the module
        reads it is not a change.
    type: str
    choices: ["present", "absent"]
    default: present
  name:
    description:
      - The name of the exclusion.
      - When I(ioa_exclusion_id) is not set, the module finds the exclusion by this name.
        The match is exact and case-sensitive.
      - Names are not unique. When more than one IOA exclusion has the name, the module fails;
        use I(ioa_exclusion_id) to choose one.
      - When I(ioa_exclusion_id) is set, this is the new name of the exclusion.
      - Required to create an exclusion.
      - "The API allows only letters, digits, spaces and the characters C(- _ : ; . !) in a name.
        With I(state=present), the module refuses a name with any other character."
      - With I(state=present), the module also refuses a name with no letter or digit,
        because the API search cannot find such a name.
      - At least one of I(name) and I(ioa_exclusion_id) is required.
    type: str
  ioa_exclusion_id:
    description:
      - The ID of an existing IOA exclusion.
      - The ID is compared without regard to case.
      - With I(state=present), the module fails when the ID does not exist.
        With I(state=absent), a missing ID is not a change.
    type: str
  pattern_id:
    description:
      - The ID of the detection pattern that the exclusion applies to, for example C(30113).
      - Required to create an exclusion.
      - The API sets RV(ioa_exclusion.pattern_name) from the pattern ID on a create.
        It does not change it when the pattern ID changes later.
      - The API fails when the pattern ID does not exist.
    type: str
  ifn_regex:
    description:
      - The regular expression for the image file name of the process.
      - Required to create an exclusion.
      - The value is compared exactly.
    type: str
  cl_regex:
    description:
      - The regular expression for the command line of the process.
      - Required to create an exclusion.
      - The value is compared exactly.
    type: str
  parent_ifn_regex:
    description:
      - The regular expression for the image file name of the parent process.
      - Set all four of I(parent_ifn_regex), I(parent_cl_regex), I(grandparent_ifn_regex) and
        I(grandparent_cl_regex), or none of them. The API takes all four or none.
      - Set all four to an empty string to clear them. With I(state=present), the module refuses
        a set where some values are empty and others are not.
      - When not set, the module does not change them.
    type: str
  parent_cl_regex:
    description:
      - The regular expression for the command line of the parent process.
      - See I(parent_ifn_regex).
    type: str
  grandparent_ifn_regex:
    description:
      - The regular expression for the image file name of the grandparent process.
      - See I(parent_ifn_regex).
    type: str
  grandparent_cl_regex:
    description:
      - The regular expression for the command line of the grandparent process.
      - See I(parent_ifn_regex).
    type: str
  description:
    description:
      - The description of the exclusion.
      - An empty string clears it.
      - When not set, the module does not change it.
    type: str
  host_groups:
    description:
      - The IDs of the host groups that the exclusion applies to.
      - The IDs are compared without regard to case. An ID that is in the list more than once
        counts once.
      - The module adds these host groups to the current host groups, unless
        I(purge_host_groups=true).
      - Must name at least one host group. Use I(apply_globally) to apply the exclusion to all hosts.
        The value C(all) is refused for the same reason.
      - To create an exclusion, set I(host_groups) or I(apply_globally=true).
      - The API fails when a host group does not exist.
      - Mutually exclusive with I(apply_globally=true).
      - When not set, the module does not change the host groups.
      - Deleting a host group also deletes the exclusions that apply only to it.
    type: list
    elements: str
  purge_host_groups:
    description:
      - If I(purge_host_groups=true) and I(host_groups) is set, the exclusion applies to
        exactly the host groups in I(host_groups).
      - If I(host_groups) is not set, the module does not change the host groups, even if
        I(purge_host_groups=true).
      - To change a global exclusion to host groups, set I(apply_globally=false),
        I(host_groups) and I(purge_host_groups=true).
    type: bool
    default: false
  apply_globally:
    description:
      - If C(true), the exclusion applies to all hosts.
      - If C(false), the exclusion applies to the host groups in I(host_groups).
        A global exclusion then needs I(host_groups) and I(purge_host_groups=true).
      - When not set, the module does not change it.
    type: bool
  comment:
    description:
      - A comment for the audit log of the change.
      - The module sends it on a create, an update and a delete.
        An update is sent only when another value is different.
      - The module does not compare the comment.
    type: str

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes

attributes:
  check_mode:
    support: full
  diff_mode:
    support: full
  platform:
    platforms: all

seealso:
  - module: crowdstrike.falcon.ioa_exclusion_info
    description: Get information about Falcon IOA exclusions.
  - module: crowdstrike.falcon.host_group_info
    description: Get information about the host groups that exclusions apply to.
  - name: IOA Exclusions API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/ioa-exclusions

requirements:
  - IOA Exclusions [B(READ), B(WRITE)] API scope
  - CrowdStrike FalconPy >= 1.6.1

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Create an IOA exclusion on host groups
  crowdstrike.falcon.ioa_exclusion:
    name: "ansible-dev-ioa-exclusion"
    pattern_id: "30113"
    ifn_regex: ".*/tmp/ansible-dev/example"
    cl_regex: ".*ansible-dev-example.*"
    host_groups:
      - "abcdef1234567890abcdef1234567890"
    comment: "Managed by Ansible"

- name: Update the description of the exclusion
  crowdstrike.falcon.ioa_exclusion:
    name: "ansible-dev-ioa-exclusion"
    description: "Example IOA exclusion"

- name: Also match the parent and grandparent processes
  crowdstrike.falcon.ioa_exclusion:
    name: "ansible-dev-ioa-exclusion"
    parent_ifn_regex: ".*/tmp/ansible-dev/parent"
    parent_cl_regex: ".*ansible-dev-parent.*"
    grandparent_ifn_regex: ".*/tmp/ansible-dev/grandparent"
    grandparent_cl_regex: ".*ansible-dev-grandparent.*"

- name: Apply the exclusion to all hosts
  crowdstrike.falcon.ioa_exclusion:
    name: "ansible-dev-ioa-exclusion"
    apply_globally: true

- name: Delete the exclusion by name
  crowdstrike.falcon.ioa_exclusion:
    name: "ansible-dev-ioa-exclusion"
    state: absent

- name: Delete an exclusion by ID
  crowdstrike.falcon.ioa_exclusion:
    ioa_exclusion_id: "12345678901234567890abcdef123456"
    state: absent
"""

RETURN = r"""
ioa_exclusion:
  description:
    - The IOA exclusion after the change, from the API response.
    - In check mode, the current exclusion, or the wanted values when it does not exist.
  type: dict
  returned: when state=present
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
      sample: "Managed by Ansible"
    pattern_id:
      description: The ID of the detection pattern that the exclusion applies to.
      type: str
      returned: success
      sample: "30113"
    pattern_name:
      description:
        - The name of the detection pattern.
        - The API sets it from RV(ioa_exclusion.pattern_id) on a create, and does not change it
          when the pattern ID changes.
      type: str
      returned: when the API returns it
      sample: "Example pattern"
    cl_regex:
      description: The regular expression for the command line of the process.
      type: str
      returned: success
      sample: ".*ansible-dev-example.*"
    ifn_regex:
      description: The regular expression for the image file name of the process.
      type: str
      returned: success
      sample: ".*/tmp/ansible-dev/example"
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
      sample: false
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

import re
import traceback

from ansible.module_utils.basic import AnsibleModule, missing_required_lib
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    check_falconpy_version,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.exclusion_utils import (
    ExclusionApi,
    ExclusionKind,
    Identity,
    argspec,
    execute,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import IOAExclusions

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The v2 methods of IOAExclusions.
MINIMUM_FALCONPY_VERSION = "1.6.1"

# Required on create; the API refuses a create without each one.
CREATE_REQUIRED = ("name", "pattern_id", "ifn_regex", "cl_regex")

MAIN_REGEX_FIELDS = ("ifn_regex", "cl_regex")

# The API refuses a name with any other character.
NAME_PATTERN = re.compile(r"[A-Za-z0-9 _:;.!-]+")
# The ~ search finds a name only by its words, so a name needs a letter or a digit.
NAME_WORD = re.compile(r"[A-Za-z0-9]")
NAME_MSG = (
    "Parameter 'name' must have a letter or a digit, and only letters, digits, "
    "spaces and the characters - _ : ; . !"
)

# The API takes all four or none.
ANCESTOR_FIELDS = (
    "parent_ifn_regex",
    "parent_cl_regex",
    "grandparent_ifn_regex",
    "grandparent_cl_regex",
)
ANCESTOR_MSG = (
    "Parameters parent_ifn_regex, parent_cl_regex, grandparent_ifn_regex and "
    "grandparent_cl_regex must all be set to a value, or all be set to an empty string"
)

IOA_EXCLUSION_ARGS = {
    "pattern_id": {"type": "str", "required": False},
    "ifn_regex": {"type": "str", "required": False},
    "cl_regex": {"type": "str", "required": False},
    "parent_ifn_regex": {"type": "str", "required": False},
    "parent_cl_regex": {"type": "str", "required": False},
    "grandparent_ifn_regex": {"type": "str", "required": False},
    "grandparent_cl_regex": {"type": "str", "required": False},
    "description": {"type": "str", "required": False},
}

# The v2 API takes a list of exclusions in each write, and its host groups
# are ID strings.
IOA_API = ExclusionApi(
    search=lambda falcon: falcon.query_ss_exclusions,
    get=lambda falcon: falcon.get_ss_exclusion_rules_v2,
    create=lambda falcon: falcon.create_ss_exclusions,
    update=lambda falcon: falcon.update_ss_exclusions,
    delete=lambda falcon: falcon.delete_ss_exclusions,
    wrap_body=True,
    groups_key="host_groups",
    groups_view=list,
)


def prepare(module):
    """Strip the name, ID and pattern ID, and refuse blank values."""
    params = module.params
    for param in ("name", "ioa_exclusion_id", "pattern_id"):
        if params[param] is None:
            continue
        params[param] = params[param].strip()
        if not params[param]:
            module.fail_json(msg=f"Parameter '{param}' must not be empty")


def validate(module):
    """Refuse a name or a set of ancestor regexes that the API refuses (state=present only)."""
    # A delete does not refuse them: the lookup runs and finds nothing.
    params = module.params
    name = params["name"]
    if name is not None and not (NAME_PATTERN.fullmatch(name) and NAME_WORD.search(name)):
        module.fail_json(msg=NAME_MSG)

    # The API takes all four or none, and an empty string is none.
    ancestors = [params[field] for field in ANCESTOR_FIELDS]
    if any(value is not None for value in ancestors) and (
        None in ancestors or len({bool(value) for value in ancestors}) > 1
    ):
        module.fail_json(msg=ANCESTOR_MSG)


def create_fields(module):
    """Return the type fields of the create body, or fail when one is missing."""
    params = module.params
    missing = [param for param in CREATE_REQUIRED if params[param] is None]
    if missing:
        module.fail_json(
            msg=f"Creating an IOA exclusion needs these parameters: {', '.join(missing)}",
            changed=False,
        )

    fields = {param: params[param] for param in CREATE_REQUIRED if param != "name"}
    # The API stores a value that is not sent as "", so send only set values.
    if params["description"]:
        fields["description"] = params["description"]
    if any(params[field] for field in ANCESTOR_FIELDS):
        fields.update((field, params[field]) for field in ANCESTOR_FIELDS)
    return fields


def changed_fields(module, current):
    """Return the type fields that differ from the current exclusion."""
    params = module.params
    changes = {}

    if params["pattern_id"] is not None and params["pattern_id"] != str(current.get("pattern_id") or ""):
        changes["pattern_id"] = params["pattern_id"]

    for field in MAIN_REGEX_FIELDS + ("description",):
        if params[field] is not None and params[field] != (current.get(field) or ""):
            changes[field] = params[field]

    # The API refuses a partial set, so send all four when one differs.
    if params[ANCESTOR_FIELDS[0]] is not None and any(
        params[field] != (current.get(field) or "") for field in ANCESTOR_FIELDS
    ):
        changes.update((field, params[field]) for field in ANCESTOR_FIELDS)

    return changes


def diff_fields(item):
    """Return the type fields for the diff."""
    view = {"pattern_id": str(item.get("pattern_id") or "")}
    for field in MAIN_REGEX_FIELDS + ANCESTOR_FIELDS + ("description",):
        # The API stores an ancestor that was not sent as "".
        view[field] = item.get(field) or ""
    return view


KIND = ExclusionKind(
    "IOA exclusion",
    "an IOA exclusion",
    "ioa_exclusion_id",
    validate=validate,
    create_fields=create_fields,
    changed_fields=changed_fields,
    diff_fields=diff_fields,
    prepare=prepare,
    api=IOA_API,
    # Names are not unique, and the ~ filter matches words in any case and order.
    identity=Identity("name", "~", all_pages=True, duplicate_hint="; use ioa_exclusion_id"),
)


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(KIND, IOA_EXCLUSION_ARGS),
        supports_check_mode=True,
        required_one_of=[("name", "ioa_exclusion_id")],
    )

    if not HAS_FALCONPY:
        module.fail_json(
            msg=missing_required_lib("falconpy"), exception=FALCONPY_IMPORT_ERROR
        )

    check_falconpy_version(module, minimum_version=MINIMUM_FALCONPY_VERSION)
    execute(module, KIND, IOAExclusions)


if __name__ == "__main__":
    main()
