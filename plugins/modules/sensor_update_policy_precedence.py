#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: sensor_update_policy_precedence

short_description: Set the precedence of Falcon sensor update policies

version_added: "4.16.0"

description:
  - Sets the order in which Falcon applies the sensor update policies of one platform.
    When a host is in the host groups of more than one policy, the policy with the highest precedence applies.
  - The API needs the full order of every policy of the platform except C(platform_default),
    so the module reads the current order and sends the full list.
  - The module changes the order only when it differs, so a second run makes no change.
  - The C(platform_default) policy always has the lowest precedence and cannot be ordered.
  - In Flight Control, the policy search also returns the policies of the parent or the child CIDs.
    The module then reads the CID of the credentials and orders only the policies of that CID.

options:
  platform_name:
    description:
      - The platform of the sensor update policies. The value is case-sensitive.
    type: str
    required: true
    choices: ["Windows", "Mac", "Linux"]
  policy_ids:
    description:
      - The IDs of the sensor update policies, highest precedence first.
      - The IDs are compared without regard to case, after leading and trailing spaces are removed.
        An ID must be in the list only once.
      - The module fails before any change when an ID is not a policy on I(platform_name),
        or is the C(platform_default) policy.
    type: list
    elements: str
    required: true
  enforcement:
    description:
      - With C(dynamic), the policies in I(policy_ids) get the highest precedence, in that order,
        and the other policies keep their order after them.
      - With C(strict), I(policy_ids) must list every policy on the platform except C(platform_default).
        The module fails before any change when one is missing.
    type: str
    choices: ["dynamic", "strict"]
    default: dynamic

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
  - module: crowdstrike.falcon.sensor_update_policy
    description: Manage Falcon sensor update policies.
  - module: crowdstrike.falcon.sensor_update_policy_info
    description: Get information about Falcon sensor update policies.
  - name: Sensor Update Policy API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/sensor-update-policy

requirements:
  - Sensor update policies [B(READ), B(WRITE)] API scope
  - Sensor download [B(READ)] API scope, only in Flight Control, to read the CID of the credentials

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Give two Windows sensor update policies the highest precedence
  crowdstrike.falcon.sensor_update_policy_precedence:
    platform_name: Windows
    policy_ids:
      - "abcdef1234567890abcdef1234567890"
      - "1234567890abcdef1234567890abcdef"

- name: Set the full order of the Linux sensor update policies
  crowdstrike.falcon.sensor_update_policy_precedence:
    platform_name: Linux
    enforcement: strict
    policy_ids: "{{ linux_policy_ids }}"
"""

RETURN = r"""
precedence:
  description:
    - The IDs of the sensor update policies of the platform in precedence order, without C(platform_default),
      read again from the API after the change.
    - In check mode, the order that the module would set.
  type: list
  elements: str
  returned: success
  sample: ["abcdef1234567890abcdef1234567890", "1234567890abcdef1234567890abcdef"]
previous_precedence:
  description: The IDs in precedence order before the change.
  type: list
  elements: str
  returned: success
  sample: ["1234567890abcdef1234567890abcdef", "abcdef1234567890abcdef1234567890"]
"""

import traceback

from ansible.module_utils.basic import AnsibleModule, missing_required_lib
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.policy_precedence import (
    PRECEDENCE_ARGS,
    PrecedenceError,
    run,
    validate,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import SensorUpdatePolicy, SensorDownload

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

LABEL = "sensor update policy"


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(PRECEDENCE_ARGS)
    return args


def main():
    """Entry point for module execution."""
    module = AnsibleModule(argument_spec=argspec(), supports_check_mode=True)

    if not HAS_FALCONPY:
        module.fail_json(
            msg=missing_required_lib("falconpy"), exception=FALCONPY_IMPORT_ERROR
        )

    check_falconpy_version(module)
    try:
        # Validate before authenticate(): building the service class logs in.
        validate(module.params["policy_ids"])
    except PrecedenceError as error:
        module.fail_json(msg=str(error), changed=False)

    falcon = authenticate(module, SensorUpdatePolicy)

    def get_ccid():
        # Only in Flight Control, so other tenants make no second login and need no Sensor download scope.
        return authenticate(module, SensorDownload).get_sensor_installer_ccid()

    try:
        result = run(
            module, LABEL, falcon.query_combined_policies_v2, falcon.set_policies_precedence, get_ccid
        )
    except PrecedenceError as error:
        failed = {"changed": error.changed}
        if error.errors:
            failed["errors"] = error.errors
        module.fail_json(msg=str(error), **failed)
    except Exception as error:
        module.fail_json(
            msg=f"An error occurred while setting the {LABEL} precedence: {error}",
            changed=False,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
