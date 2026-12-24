#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: ioa_rule_group

short_description: Manage Falcon custom IOA rule groups and their rules

version_added: "4.17.0"

description:
  - Create, update and delete Falcon custom IOA rule groups, and the rules in them.
  - The same task creates the rule group when it is missing, updates it when it is different,
    and deletes it with I(state=absent).
  - The module finds the rule group by I(group_id), or by the exact I(name) and I(platform).
  - The module matches the rules of the group by their name.
  - Each change of a rule group or of its rules makes a new version of the rule group, so the
    module writes only when a value is different.

options:
  state:
    description:
      - The desired state of the rule group.
    type: str
    choices: ["present", "absent"]
    default: present
  group_id:
    description:
      - The ID of an existing rule group.
      - With I(state=present), the module only updates the rule group and fails when the ID does not exist.
      - With I(state=absent), a missing or deleted ID makes no change.
      - With I(group_id), I(name) renames the rule group.
      - One of I(group_id) and I(name) is required.
    type: str
  name:
    description:
      - The name of the rule group.
      - Without I(group_id), the module finds the rule group with this exact name (case-sensitive) and I(platform).
        It fails when more than one rule group has the name on the platform.
      - Required to create a rule group.
    type: str
  platform:
    description:
      - The platform of the rule group.
      - Required with I(name) when I(group_id) is not set.
      - The platform of a rule group cannot change. The module fails when it is different from the
        platform of the existing rule group.
    type: str
    choices:
      - Windows
      - Mac
      - Linux
  description:
    description:
      - The description of the rule group.
      - When not set, the module keeps the current description.
      - An empty string clears it.
    type: str
  enabled:
    description:
      - Whether the rule group is enabled.
      - When not set, the module keeps the current value. A new rule group is disabled.
    type: bool
  comment:
    description:
      - The audit comment that the module sends with each change.
      - The module does not compare it.
    type: str
    default: Managed by the crowdstrike.falcon.ioa_rule_group module
  rules:
    description:
      - The rules of the rule group.
      - When not set, the module does not change the rules.
      - The module matches each rule with the live rule of the same name. Each name must be once in the list.
      - A rule with a different I(rules[].type) than the live rule is deleted and created again.
      - The module fails when the rule group has more than one live rule with a name of the list.
    type: list
    elements: dict
    suboptions:
      name:
        description:
          - The name of the rule.
        type: str
        required: true
      type:
        description:
          - The type of the rule.
        type: str
        required: true
        choices:
          - Process Creation
          - File Creation
          - Network Connection
          - Domain Name
      action:
        description:
          - The action of the rule.
          - C(Block Execution) is the blocking action of a Windows or Mac C(Process Creation) rule.
            C(Kill Process) is the blocking action of the other rules.
        type: str
        required: true
        choices:
          - Monitor
          - Detect
          - Kill Process
          - Block Execution
      severity:
        description:
          - The severity of the rule.
        type: str
        required: true
        choices:
          - critical
          - high
          - medium
          - low
          - informational
      description:
        description:
          - The description of the rule.
        type: str
        default: ""
      enabled:
        description:
          - Whether the rule is enabled.
        type: bool
        default: false
      fields:
        description:
          - The fields that the rule matches. A field that is not set matches everything.
          - Every rule type has the fields I(image_filename), I(command_line), I(parent_image_filename),
            I(parent_command_line), I(grandparent_image_filename) and I(grandparent_command_line).
          - C(File Creation) rules also have I(file_path) and I(file_type).
          - C(Network Connection) rules also have I(remote_ip_address), I(remote_port) and I(connection_type).
          - C(Domain Name) rules also have I(domain_name).
          - The module fails on a field that the rule type does not have.
          - At least one field must have an I(include) regular expression other than C(.*),
            or I(file_type) or I(connection_type) must have a value.
          - A change of the fields sends all the fields of the rule.
        type: dict
        required: true
        suboptions:
          image_filename: &excludable
            description:
              - The regular expressions of the field.
            type: dict
            suboptions:
              include:
                description:
                  - The regular expression that the value must match.
                  - An empty string is the same as C(.*).
                type: str
                required: true
              exclude:
                description:
                  - The regular expression that the value must not match.
                type: str
          command_line: *excludable
          parent_image_filename: *excludable
          parent_command_line: *excludable
          grandparent_image_filename: *excludable
          grandparent_command_line: *excludable
          file_path: *excludable
          remote_ip_address: *excludable
          remote_port: *excludable
          domain_name: *excludable
          file_type:
            description:
              - The file types that the rule matches, for example C(PE), C(ELF) or C(SCRIPT) on Linux.
              - The values are case-sensitive and differ by platform. The C(FileType) options of the
                C(File Creation) rule type of the platform in the custom IOA rule types API list them.
              - The module fails on a value that the rule type of the platform does not list.
            type: list
            elements: str
          connection_type:
            description:
              - The connection types that the rule matches, for example C(TCP), C(UDP) or C(ICMP).
              - The values are case-sensitive. The C(ConnectionType) options of the C(Network Connection)
                rule type in the custom IOA rule types API list them.
              - The module fails on a value that the rule type of the platform does not list.
            type: list
            elements: str
  purge_rules:
    description:
      - Whether to delete the live rules whose name is not in I(rules).
      - Needs I(rules).
    type: bool
    default: false

notes:
  - The API can take a few seconds to list a new rule group. A task that finds the rule group by I(name)
    right after a create can miss it and create a second rule group with the same name, which the API allows.
    Use I(group_id) for tasks that run right after a create.
  - The API can return an error on a create and still create the rule group. The module then searches for
    the new rule group for a short time and continues with it, with a warning. A rule group that the API
    lists only later can still lead to a second rule group with the same name on a re-run by I(name), so use
    I(group_id) after a failed create.

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

seealso:
  - module: crowdstrike.falcon.ioa_rule_group_info
    description: Get information about Falcon custom IOA rule groups.
  - module: crowdstrike.falcon.prevention_policy
    description: Manage Falcon prevention policies.
  - module: crowdstrike.falcon.ioa_exclusion
    description: Manage Falcon IOA exclusions.
  - name: Custom IOA API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/custom-ioa

requirements:
  - Custom IOA rules [B(READ), B(WRITE)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Create a disabled Linux rule group with one Monitor rule
  crowdstrike.falcon.ioa_rule_group:
    name: "Monitor test tools"
    platform: Linux
    description: "Rules for Linux hosts"
    rules:
      - name: "Monitor a test command"
        type: Process Creation
        action: Monitor
        severity: informational
        fields:
          command_line:
            include: ".*example-test-tool.*"

- name: Update the rule to detect, with an exclude
  crowdstrike.falcon.ioa_rule_group:
    name: "Monitor test tools"
    platform: Linux
    rules:
      - name: "Monitor a test command"
        type: Process Creation
        action: Detect
        severity: low
        fields:
          command_line:
            include: ".*example-test-tool.*"
            exclude: ".*--help.*"

- name: Keep only the listed rules in the rule group
  crowdstrike.falcon.ioa_rule_group:
    name: "Monitor test tools"
    platform: Linux
    purge_rules: true
    rules:
      - name: "Monitor a test file"
        type: File Creation
        action: Monitor
        severity: informational
        fields:
          file_path:
            include: ".*/example-test-file"

- name: Delete a rule group by name and platform
  crowdstrike.falcon.ioa_rule_group:
    name: "Monitor test tools"
    platform: Linux
    state: absent

- name: Delete a rule group by ID
  crowdstrike.falcon.ioa_rule_group:
    group_id: "12345678901234567890abcdef123456"
    state: absent
"""

RETURN = r"""
ioa_rule_group:
  description:
    - The rule group after the change, read again from the API, or the current rule group when nothing changed.
    - The C(rules) list has only the rules that are not deleted.
    - In check mode, the current rule group (an empty dict for a new one). The diff shows the planned changes.
    - An empty dict with I(state=absent).
  type: dict
  returned: success
  contains:
    id:
      description: The ID of the rule group.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    name:
      description: The name of the rule group.
      type: str
      returned: success
      sample: "ansible-int-linux-group"
    description:
      description: The description of the rule group.
      type: str
      returned: success
      sample: "Rules for Linux hosts"
    comment:
      description: The comment of the last change to the rule group.
      type: str
      returned: success
      sample: "Managed by the crowdstrike.falcon.ioa_rule_group module"
    platform:
      description: The platform of the rule group, in lower case.
      type: str
      returned: success
      sample: "linux"
    enabled:
      description: Whether the rule group is enabled.
      type: bool
      returned: success
      sample: false
    version:
      description: The version of the rule group.
      type: int
      returned: success
      sample: 3
    rule_ids:
      description: The IDs of the rules of the rule group.
      type: list
      elements: str
      returned: success
      sample: ["1", "2"]
    rules:
      description:
        - The rules of the rule group that are not deleted.
        - Each rule has the keys that M(crowdstrike.falcon.ioa_rule_group_info) returns, for example
          C(instance_id), C(name), C(description), C(enabled), C(ruletype_id), C(ruletype_name),
          C(disposition_id), C(action_label), C(pattern_severity) and C(field_values).
      type: list
      elements: dict
      returned: success
      contains:
        instance_id:
          description: The ID of the rule in the rule group.
          type: str
          returned: success
          sample: "1"
        name:
          description: The name of the rule.
          type: str
          returned: success
          sample: "ansible-int-rule"
        enabled:
          description: Whether the rule is enabled.
          type: bool
          returned: success
          sample: false
        field_values:
          description:
            - The fields of the rule type and their values.
            - Each field also has a C(values) list, read with C(item['values']). For an C(excludable) field,
              each item has C(label) C(include) or C(exclude) and C(value), a regular expression. For a C(set)
              field, each item has C(label) and C(value), a value of the set (for example C(TCP)).
          type: list
          elements: dict
          returned: success
          contains:
            name:
              description: The name of the field.
              type: str
              returned: success
              sample: "ImageFilename"
            type:
              description: The type of the field.
              type: str
              returned: success
              sample: "excludable"
            final_value:
              description: The regular expression that the rule uses for the field.
              type: str
              returned: success
              sample: "(?i).*ansible-int-test.*"
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    check_falconpy_version,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.ioa_rule_group_utils import (
    ACTIONS,
    DEFAULT_COMMENT,
    FIELDS,
    PLATFORMS,
    SEVERITIES,
    TYPE_NAMES,
    execute,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import CustomIOA

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

EXCLUDABLE = {
    "type": "dict",
    "options": {
        "include": {"type": "str", "required": True},
        "exclude": {"type": "str", "required": False},
    },
}

FIELD_OPTIONS = {
    key: ({"type": "list", "elements": "str"} if kind == "set" else dict(EXCLUDABLE))
    for key, (dummy, dummy2, kind) in FIELDS.items()
}

RULE_OPTIONS = {
    "name": {"type": "str", "required": True},
    "type": {"type": "str", "required": True, "choices": TYPE_NAMES},
    "action": {"type": "str", "required": True, "choices": list(ACTIONS)},
    "severity": {"type": "str", "required": True, "choices": SEVERITIES},
    "description": {"type": "str", "default": ""},
    "enabled": {"type": "bool", "default": False},
    "fields": {"type": "dict", "required": True, "options": FIELD_OPTIONS},
}

IOA_RULE_GROUP_ARGS = {
    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
    "group_id": {"type": "str", "required": False},
    "name": {"type": "str", "required": False},
    "platform": {"type": "str", "choices": list(PLATFORMS), "required": False},
    "description": {"type": "str", "required": False},
    "enabled": {"type": "bool", "required": False},
    "comment": {"type": "str", "default": DEFAULT_COMMENT},
    "rules": {"type": "list", "elements": "dict", "required": False, "options": RULE_OPTIONS},
    "purge_rules": {"type": "bool", "default": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(IOA_RULE_GROUP_ARGS)

    return args


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        required_one_of=[("group_id", "name")],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    execute(module, CustomIOA)


if __name__ == "__main__":
    main()
