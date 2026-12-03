# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.modules import cid_info


def test_returns_ccid(falcon_api, fixture, run_module):
    service = falcon_api(cid_info, {"get_sensor_installer_ccid": [fixture("sensor_download/ccid")]})

    result = run_module(cid_info, {})

    assert result["changed"] is False
    assert result["cid"] == "00000000000000000000000000000001-0F"
    assert service.called("get_sensor_installer_ccid") == [{}]


def test_api_error_fails_with_message(falcon_api, fixture, run_module):
    # The recorder's API client has the Sensor Download scope, so it cannot
    # record the 403: change a copy of a recorded response.
    response = copy.deepcopy(fixture("sensor_download/ccid"))
    del response["method"]
    response["status_code"] = 403
    response["body"]["resources"] = []
    response["body"]["errors"] = [{"code": 403, "message": "access denied, scope not permitted"}]
    falcon_api(cid_info, {"get_sensor_installer_ccid": [response]})

    result = run_module(cid_info, {})

    assert result["failed"] is True
    assert result["msg"] == "access denied, scope not permitted"
    assert "cid" not in result


def response_with(fixture, status_code, resources, errors):
    """Return a copy of the recorded CCID response with other values.

    The tenant always returns a CID for working credentials, so the recorder
    cannot record an empty or failed response.
    """
    response = copy.deepcopy(fixture("sensor_download/ccid"))
    del response["method"]
    response["status_code"] = status_code
    response["body"]["resources"] = resources
    response["body"]["errors"] = errors
    return response


@pytest.mark.parametrize("resources", [[], None], ids=["empty-list", "null"])
def test_empty_resources_fails_with_message(falcon_api, fixture, run_module, resources):
    falcon_api(
        cid_info,
        {"get_sensor_installer_ccid": [response_with(fixture, 200, resources, [])]},
    )

    result = run_module(cid_info, {})

    assert result["failed"] is True
    assert result["msg"] == "The API returned no CID for these credentials."
    assert "cid" not in result


def test_missing_resources_key_fails_with_message(falcon_api, fixture, run_module):
    response = response_with(fixture, 200, [], [])
    del response["body"]["resources"]
    falcon_api(cid_info, {"get_sensor_installer_ccid": [response]})

    result = run_module(cid_info, {})

    assert result["failed"] is True
    assert result["msg"] == "The API returned no CID for these credentials."


@pytest.mark.parametrize("errors", [[], None], ids=["errors-empty", "errors-null"])
def test_error_status_without_errors_fails_with_status(falcon_api, fixture, run_module, errors):
    falcon_api(
        cid_info,
        {"get_sensor_installer_ccid": [response_with(fixture, 500, [], errors)]},
    )

    result = run_module(cid_info, {})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while getting the CID"
    assert "cid" not in result
