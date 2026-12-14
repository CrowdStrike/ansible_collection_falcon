#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: ml_exclusion

short_description: Manage Falcon machine learning exclusions

version_added: "4.16.0"

description:
  - Create, update and delete Falcon machine learning exclusions.
  - The same task creates the exclusion when it is missing, updates it when
    it is different, and deletes it with I(state=absent).
  - The module finds an existing exclusion by I(ml_exclusion_id), or else by I(value).
  - The module sends an update only when a value is different.

options:
  state:
    description:
      - The desired state of the machine learning exclusion.
      - With I(state=absent), the module uses only I(value) or I(ml_exclusion_id), and
        I(comment). It does not check the other options.
      - With I(state=absent), an exclusion that is deleted by another process after the module
        reads it is not a change.
    type: str
    choices: ["present", "absent"]
    default: present
  value:
    description:
      - The file path pattern of the exclusion, for example C(/opt/example/bin/*).
      - When I(ml_exclusion_id) is not set, the module finds the exclusion by this value.
        The match is exact and case-sensitive.
        The value is unique on the tenant, and another case is another exclusion.
      - When I(ml_exclusion_id) is set, this is the new value of the exclusion.
      - Required to create an exclusion.
      - At least one of I(value) and I(ml_exclusion_id) is required.
    type: str
  ml_exclusion_id:
    description:
      - The ID of an existing machine learning exclusion.
      - The ID is compared without regard to case.
      - With I(state=present), the module fails when the ID does not exist.
        With I(state=absent), a missing ID is not a change.
    type: str
  excluded_from:
    description:
      - What the exclusion applies to.
      - C(blocking) excludes the matching files from machine learning detections and preventions.
        C(extraction) excludes them from extraction (upload) to the cloud.
      - The values are compared as a set.
      - Required to create an exclusion. Must have at least one value.
      - When not set, the module does not change it.
    type: list
    elements: str
    choices: ["blocking", "extraction"]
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
      - The API does not return the comment, so the module does not compare it.
    type: str

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

seealso:
  - module: crowdstrike.falcon.ml_exclusion_info
    description: Get information about Falcon machine learning exclusions.
  - module: crowdstrike.falcon.host_group_info
    description: Get information about the host groups that exclusions apply to.
  - module: crowdstrike.falcon.sensor_visibility_exclusion
    description: Manage Falcon sensor visibility exclusions.
  - module: crowdstrike.falcon.certificate_exclusion
    description: Manage Falcon certificate based exclusions.
  - name: ML Exclusions API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/ml-exclusions

requirements:
  - Machine Learning Exclusions [B(READ), B(WRITE)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Create a machine learning exclusion on host groups
  crowdstrike.falcon.ml_exclusion:
    value: "/opt/example/bin/*"
    excluded_from:
      - blocking
      - extraction
    host_groups:
      - "abcdef1234567890abcdef1234567890"
    comment: "Managed by Ansible"

- name: Add a host group to the exclusion
  crowdstrike.falcon.ml_exclusion:
    value: "/opt/example/bin/*"
    host_groups:
      - "1234567890abcdef1234567890abcdef"

- name: Set the host groups of the exclusion exactly
  crowdstrike.falcon.ml_exclusion:
    value: "/opt/example/bin/*"
    host_groups:
      - "abcdef1234567890abcdef1234567890"
    purge_host_groups: true

- name: Apply the exclusion to all hosts
  crowdstrike.falcon.ml_exclusion:
    value: "/opt/example/bin/*"
    apply_globally: true

- name: Delete the exclusion by value
  crowdstrike.falcon.ml_exclusion:
    value: "/opt/example/bin/*"
    state: absent

- name: Delete an exclusion by ID
  crowdstrike.falcon.ml_exclusion:
    ml_exclusion_id: "12345678901234567890abcdef123456"
    state: absent

- name: Change the value of an exclusion by ID
  crowdstrike.falcon.ml_exclusion:
    ml_exclusion_id: "12345678901234567890abcdef123456"
    value: "/opt/example/sbin/*"
"""

RETURN = r"""
ml_exclusion:
  description:
    - The machine learning exclusion after the change, from the API response.
    - In check mode, the current exclusion, or the wanted values when it does not exist.
  type: dict
  returned: when state=present
  contains:
    id:
      description: The ID of the exclusion.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    value:
      description: The file path pattern of the exclusion.
      type: str
      returned: success
      sample: "/opt/example/bin/*"
    regexp_value:
      description: The regular expression that the API made from I(value).
      type: str
      returned: success
      sample: '\/opt\/example\/bin\/[^/\\]*'
    value_hash:
      description: The hash of the value.
      type: str
      returned: success
      sample: "abcdef1234567890abcdef1234567890"
    excluded_from:
      description: What the exclusion turns off, for example C(blocking) and C(extraction).
      type: list
      elements: str
      returned: success
      sample: ["blocking", "extraction"]
    applied_globally:
      description: Whether the exclusion applies to all hosts.
      type: bool
      returned: success
      sample: false
    groups:
      description:
        - The host groups that the exclusion applies to.
        - An empty list when the exclusion applies to all hosts.
      type: list
      elements: dict
      returned: success
      contains:
        id:
          description: The ID of the host group.
          type: str
          returned: success
          sample: "abcdef1234567890abcdef1234567890"
        name:
          description: The name of the host group.
          type: str
          returned: success
          sample: "Example host group"
        description:
          description: The description of the host group.
          type: str
          returned: success
          sample: "Example host group description"
        group_type:
          description: The type of the host group.
          type: str
          returned: success
          sample: "static"
        assignment_rule:
          description:
            - The assignment rule of the host group.
            - The API does not return this key for some groups.
          type: str
          returned: when the API returns it
          sample: "device_id:[''],hostname:['']"
        created_by:
          description: The user who created the host group.
          type: str
          returned: success
          sample: "user@example.com"
        created_timestamp:
          description: The time when the host group was created.
          type: str
          returned: success
          sample: "2026-01-01T00:00:00.000000000Z"
        modified_by:
          description: The user who last changed the host group.
          type: str
          returned: success
          sample: "user@example.com"
        modified_timestamp:
          description: The time when the host group was last changed.
          type: str
          returned: success
          sample: "2026-01-01T00:00:00.000000000Z"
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

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    check_falconpy_version,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.exclusion_utils import (
    ExclusionKind,
    argspec,
    execute,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import MLExclusions

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

ML_EXCLUSION_ARGS = {
    "excluded_from": {
        "type": "list",
        "elements": "str",
        "choices": ["blocking", "extraction"],
        "required": False,
    },
}


def validate(module):
    """Fail on an empty excluded_from list."""
    if module.params["excluded_from"] is not None and not module.params["excluded_from"]:
        module.fail_json(msg="Parameter 'excluded_from' must have at least one value")


def create_fields(module):
    """Return the excluded_from field of the create body."""
    if not module.params["excluded_from"]:
        module.fail_json(msg="Creating an ML exclusion needs 'excluded_from'", changed=False)
    return {"excluded_from": list(dict.fromkeys(module.params["excluded_from"]))}


def changed_fields(module, current):
    """Return excluded_from when it differs from the current exclusion."""
    excluded_from = module.params["excluded_from"]
    if excluded_from is not None and set(excluded_from) != set(current.get("excluded_from") or []):
        return {"excluded_from": list(dict.fromkeys(excluded_from))}
    return {}


def diff_fields(item):
    """Return excluded_from for the diff."""
    return {"excluded_from": sorted(item.get("excluded_from") or [])}


KIND = ExclusionKind(
    "ML exclusion",
    "an ML exclusion",
    "ml_exclusion_id",
    validate=validate,
    create_fields=create_fields,
    changed_fields=changed_fields,
    diff_fields=diff_fields,
)


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(KIND, ML_EXCLUSION_ARGS),
        supports_check_mode=True,
        required_one_of=[("value", "ml_exclusion_id")],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)

    execute(module, KIND, MLExclusions)


if __name__ == "__main__":
    main()
