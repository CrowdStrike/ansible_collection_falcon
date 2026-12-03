# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""The NG-SIEM data connection modules need FalconPy 1.6.1, the first version with their methods."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import (
    ngsiem_data_connection,
    ngsiem_data_connection_info,
    ngsiem_data_connector_info,
)

MODULES = [ngsiem_data_connection, ngsiem_data_connection_info, ngsiem_data_connector_info]


@pytest.mark.parametrize("module", MODULES, ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_falconpy_older_than_1_6_1_fails_before_any_call(falcon_api, monkeypatch, run_module, module):
    monkeypatch.setattr(falconpy_utils, "_VERSION", "1.6.0")
    service = falcon_api(module, {})

    result = run_module(module, {"name": "ansible-unit-fixture-connection", "state": "absent"}
                        if module is ngsiem_data_connection else {})

    assert result["failed"] is True
    assert result["msg"] == "Unsupported FalconPy version: 1.6.0. Upgrade to 1.6.1 or higher."
    assert service.calls == []
