# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type


class ModuleDocFragment(object):
    """Module doc fragment for the attributes of the modules.

    Use it after ansible.builtin.action_common_attributes, which gives the
    descriptions. A module can set its own value for an attribute; that
    value takes precedence over the value of this fragment.
    """

    # The default: only the platform.
    DOCUMENTATION = r"""
attributes:
  platform:
    platforms: all
"""

    # Modules that only read.
    READ_ONLY = r"""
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
"""

    # Modules that predict changes in check mode and return a diff.
    STATE = r"""
attributes:
  check_mode:
    support: full
  diff_mode:
    support: full
  platform:
    platforms: all
"""
