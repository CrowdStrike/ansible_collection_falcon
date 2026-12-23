#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: install_token_settings

short_description: Manage the Falcon installation token settings

version_added: "4.17.0"

description:
  - Changes the installation token settings of the Falcon tenant.
  - The settings say whether a sensor install needs an installation token,
    and the maximum number of active installation tokens.
  - The module changes only the options that are set and that differ from
    the current settings.

notes:
  - The settings apply to the whole CID.
  - While I(tokens_required=true), a sensor install without a valid
    installation token fails.

options:
  tokens_required:
    description:
      - Whether a sensor install needs an installation token.
      - When this option is not set, the current value is kept.
    type: bool
  max_active_tokens:
    description:
      - The maximum number of active installation tokens.
      - When this option is not set, the current value is kept.
      - Must be at least 1. The API sets the maximum and refuses a value
        above it.
      - Check mode cannot know the maximum of the API, so it predicts a
        change for a value above it, and the real run fails.
    type: int

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

seealso:
  - module: crowdstrike.falcon.install_token_settings_info
    description: Get the installation token settings.

requirements:
  - Installation Tokens [B(READ)] API scope
  - Installation Tokens Settings [B(WRITE)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Require an installation token for sensor installs
  crowdstrike.falcon.install_token_settings:
    tokens_required: true

- name: Set the maximum number of active installation tokens
  crowdstrike.falcon.install_token_settings:
    max_active_tokens: 50

- name: Turn off the installation token requirement
  crowdstrike.falcon.install_token_settings:
    tokens_required: false
"""

RETURN = r"""
install_token_settings:
  description:
    - The installation token settings of the tenant.
    - After a change, the settings read again from the API.
    - In check mode, the current settings with the planned values.
  type: dict
  returned: success
  contains:
    tokens_required:
      description: Whether a sensor install needs an installation token.
      type: bool
      returned: success
      sample: false
    max_active_tokens:
      description: The maximum number of active installation tokens.
      type: int
      returned: success
      sample: 50
  sample:
    tokens_required: false
    max_active_tokens: 50
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.diff_utils import (
    diff_view,
    set_diff,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
    handle_return_errors,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.install_token_settings_utils import (
    read_settings,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import InstallationTokens

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The settings that the module compares and sends, with the type of each one.
SETTINGS_FIELDS = {"tokens_required": bool, "max_active_tokens": int}

# The diff keys and the API fields that they show.
DIFF_FIELDS = {
    "tokens_required": "tokens_required",
    "max_active_tokens": "max_active_tokens",
}

INSTALL_TOKEN_SETTINGS_ARGS = {
    "tokens_required": {"type": "bool", "required": False},
    "max_active_tokens": {"type": "int", "required": False, "no_log": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(INSTALL_TOKEN_SETTINGS_ARGS)
    return args


def changed_values(module, current):
    """Return the set options that differ from the current settings."""
    changes = {}
    for key, cast in SETTINGS_FIELDS.items():
        wanted = module.params.get(key)
        if wanted is None:
            continue
        current_value = current.get(key)
        if current_value is None or cast(current_value) != wanted:
            changes[key] = wanted
    return changes


def update_settings(falcon, module, result, body):
    """Send the changes. A 4xx refusal changed nothing; any other failure can have."""
    try:
        update_result = falcon.customer_settings_update(body=body)
    except Exception as error:  # pylint: disable=broad-exception-caught
        # A timeout can come after the API applied the change.
        result["changed"] = True
        module.fail_json(
            msg=f"Error while updating the installation token settings: {error}",
            **result,
        )

    status_code = update_result.get("status_code")
    result["changed"] = not (isinstance(status_code, int) and 400 <= status_code < 500)
    handle_return_errors(
        module, result, update_result, "updating the installation token settings"
    )
    result["changed"] = True


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        required_one_of=[["tokens_required", "max_active_tokens"]],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)

    result = dict(
        changed=False,
    )

    max_active_tokens = module.params.get("max_active_tokens")
    if max_active_tokens is not None and max_active_tokens < 1:
        module.fail_json(
            msg=f"max_active_tokens must be at least 1, got {max_active_tokens}.",
            **result,
        )

    falcon = authenticate(module, InstallationTokens)

    current = read_settings(falcon, module, result)
    changes = changed_values(module, current)

    if not changes:
        result["install_token_settings"] = current
        module.exit_json(**result)

    before = diff_view(current, DIFF_FIELDS)

    if module.check_mode:
        result["changed"] = True
        result["install_token_settings"] = dict(current, **changes)
        set_diff(module, result, before, diff_view(current, DIFF_FIELDS, changes))
        module.exit_json(**result)

    update_settings(falcon, module, result, changes)

    try:
        updated = read_settings(falcon, module, result)
    except Exception as error:  # pylint: disable=broad-exception-caught
        # The PATCH was sent, so a failure here still reports changed.
        module.fail_json(
            msg=f"The installation token settings were changed, but reading them again failed: {error}",
            **result,
        )
    result["install_token_settings"] = updated
    set_diff(module, result, before, diff_view(updated, DIFF_FIELDS))

    module.exit_json(**result)


if __name__ == "__main__":
    main()
