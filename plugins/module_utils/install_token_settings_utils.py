# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared code for the install_token_settings and install_token_settings_info modules."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    handle_return_errors,
)


def read_settings(falcon, module, result):
    """Return the installation token settings of the tenant, or fail the module."""
    query_result = falcon.customer_settings_read()
    handle_return_errors(
        module, result, query_result, "getting the installation token settings"
    )

    resources = (query_result.get("body") or {}).get("resources")
    if not resources:
        module.fail_json(
            msg="The API returned no installation token settings.", **result
        )

    return resources[0]
