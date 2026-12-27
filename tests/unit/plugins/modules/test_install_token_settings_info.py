# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible.module_utils.basic import missing_required_lib

from ansible_collections.crowdstrike.falcon.plugins.modules import install_token_settings_info

SETTINGS = {"max_active_tokens": 50, "tokens_required": False}


def response_with(fixture, status_code, resources, errors):
    """Return a copy of the recorded settings read with other values.

    The tenant always returns its settings to credentials with the read
    scope, so the recorder cannot record an empty or failed read.
    """
    response = copy.deepcopy(fixture("install_token_settings/read"))
    del response["method"]
    response["status_code"] = status_code
    response["body"]["resources"] = resources
    response["body"]["errors"] = errors
    return response


@pytest.mark.parametrize("check_mode", [False, True], ids=["normal", "check-mode"])
def test_returns_settings(falcon_api, fixture, run_module, check_mode):
    service = falcon_api(
        install_token_settings_info, {"customer_settings_read": [fixture("install_token_settings/read")]}
    )

    result = run_module(install_token_settings_info, {}, check_mode=check_mode)

    assert result["changed"] is False
    assert result["install_token_settings"] == SETTINGS
    assert service.calls == [("customer_settings_read", {})]


def test_api_error_fails_with_message(falcon_api, fixture, run_module):
    falcon_api(
        install_token_settings_info,
        {
            "customer_settings_read": [
                response_with(fixture, 403, [], [{"code": 403, "message": "access denied, scope not permitted"}])
            ]
        },
    )

    result = run_module(install_token_settings_info, {})

    assert result["failed"] is True
    assert result["msg"] == "access denied, scope not permitted"
    assert result["errors"] == [{"code": 403, "message": "access denied, scope not permitted"}]
    assert "install_token_settings" not in result


def test_error_status_without_errors_fails_with_status(falcon_api, fixture, run_module):
    falcon_api(install_token_settings_info, {"customer_settings_read": [response_with(fixture, 500, [], [])]})

    result = run_module(install_token_settings_info, {})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while getting the installation token settings"
    assert "install_token_settings" not in result


@pytest.mark.parametrize("resources", [[], None], ids=["empty-list", "null"])
def test_empty_resources_fails_with_message(falcon_api, fixture, run_module, resources):
    service = falcon_api(
        install_token_settings_info, {"customer_settings_read": [response_with(fixture, 200, resources, [])]}
    )

    result = run_module(install_token_settings_info, {})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "The API returned no installation token settings."
    assert "install_token_settings" not in result
    assert service.calls == [("customer_settings_read", {})]


def test_missing_falconpy_fails(falcon_api, run_module, monkeypatch):
    monkeypatch.setattr(install_token_settings_info, "HAS_FALCONPY", False)
    monkeypatch.setattr(install_token_settings_info, "FALCONPY_IMPORT_ERROR", "ImportError: falconpy")
    service = falcon_api(install_token_settings_info, {})

    result = run_module(install_token_settings_info, {})

    assert result["failed"] is True
    assert result["msg"] == missing_required_lib("falconpy")
    assert service.calls == []
