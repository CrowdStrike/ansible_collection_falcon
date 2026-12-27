#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: install_token_settings_info

short_description: Get the Falcon installation token settings

version_added: "4.17.0"

description:
  - Returns the installation token settings of the Falcon tenant.
  - The settings say whether a sensor install needs an installation token,
    and the maximum number of active installation tokens.

notes:
  - The settings apply to the whole CID.

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.read_only

seealso:
  - module: crowdstrike.falcon.install_token_settings
    description: Change the installation token settings.

requirements:
  - Installation Tokens [B(READ)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Get the installation token settings
  crowdstrike.falcon.install_token_settings_info:

- name: Show whether sensor installs need an installation token
  crowdstrike.falcon.install_token_settings_info:
  register: token_settings

- name: Report that installation tokens are required
  ansible.builtin.debug:
    msg: "Sensor installs need an installation token"
  when: token_settings.install_token_settings.tokens_required
"""

RETURN = r"""
install_token_settings:
  description:
    - The installation token settings of the tenant, as the API returns them.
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
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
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


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=falconpy_arg_spec(),
        supports_check_mode=True,
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)

    falcon = authenticate(module, InstallationTokens)

    result = dict(
        changed=False,
    )

    result["install_token_settings"] = read_settings(falcon, module, result)

    module.exit_json(**result)


if __name__ == "__main__":
    main()
