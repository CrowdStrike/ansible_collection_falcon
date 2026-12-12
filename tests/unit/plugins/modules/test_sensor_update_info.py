# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Tests for the read-only modules that use the SensorUpdatePolicy service."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.modules import (
    kernel_support_info,
    sensor_update_builds_info,
    sensor_update_policy_info,
)


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches a module with recorded responses."""

    def make(module, **responses):
        return falcon_api(
            module,
            {
                method: [fixture("sensor_update_policy/" + case) for case in cases]
                for method, cases in responses.items()
            },
        )

    return make


def test_policy_info_follows_pagination(api, run_module):
    service = api(sensor_update_policy_info, query_combined_policies_v2=["query_page1", "query_page2"])

    result = run_module(sensor_update_policy_info, {"filter": "name:'x'", "sort": "name.asc"})

    assert [p["name"] for p in result["policies"]] == [
        "ansible-unit-fixture-a",
        "ansible-unit-fixture-b",
        "ansible-unit-fixture-c",
    ]
    # The next offset is the number of policies read so far.
    assert service.called("query_combined_policies_v2") == [
        {"filter": "name:'x'", "sort": "name.asc", "offset": None, "limit": 5000},
        {"filter": "name:'x'", "sort": "name.asc", "offset": 2, "limit": 5000},
    ]


def test_policy_info_empty_result(api, run_module):
    api(sensor_update_policy_info, query_combined_policies_v2=["query_by_name_missing"])

    result = run_module(sensor_update_policy_info, {"filter": "name:'missing'"})

    assert result["changed"] is False
    assert result["policies"] == []


def test_policy_info_api_error_fails(api, run_module):
    api(sensor_update_policy_info, query_combined_policies_v2=["query_bad_filter"])

    result = run_module(sensor_update_policy_info, {"filter": "name.raw:'"})

    assert result["failed"] is True
    assert result["msg"] == "Invalid filter expression supplied"


def test_builds_info_returns_builds(api, run_module):
    service = api(sensor_update_builds_info, query_combined_builds=["builds_linux"])

    result = run_module(sensor_update_builds_info, {"platform": "linux"})

    assert service.called("query_combined_builds") == [{"platform": "linux", "stage": "prod"}]
    assert result["builds"][0]["build"] == "19403|n-1|tagged|5"
    assert all(" " not in b["sensor_version"] for b in result["builds"])


def test_builds_info_api_error_fails(falcon_api, fixture, run_module):
    # The builds API returns 200 for an unknown platform or stage, so the
    # recorder cannot record an error: change a copy of a recorded response.
    response = copy.deepcopy(fixture("sensor_update_policy/builds_linux"))
    del response["method"]
    response["status_code"] = 500
    response["body"]["resources"] = []
    response["body"]["errors"] = [{"code": 500, "message": "Internal server error"}]
    falcon_api(sensor_update_builds_info, {"query_combined_builds": [response]})

    result = run_module(sensor_update_builds_info, {})

    assert result["failed"] is True
    assert result["msg"] == "Internal server error"


def test_kernel_support_info_returns_kernels(api, run_module):
    service = api(kernel_support_info, query_combined_kernels=["kernels_filtered"])

    result = run_module(kernel_support_info, {"filter": "release:'x'"})

    assert service.called("query_combined_kernels") == [
        {"filter": "release:'x'", "offset": None, "limit": 500}
    ]
    assert len(result["info"]) == 1
    assert result["info"][0]["vendor"] == "oracle"


def test_kernel_support_info_follows_pagination(api, run_module):
    # kernels_page has 2 of 20563 kernels; kernels_filtered has a total of 1,
    # so the module stops after the second call.
    service = api(kernel_support_info, query_combined_kernels=["kernels_page", "kernels_filtered"])

    result = run_module(kernel_support_info, {})

    assert [c["offset"] for c in service.called("query_combined_kernels")] == [None, 2]
    assert len(result["info"]) == 3


def test_kernel_support_info_api_error_fails(api, run_module):
    api(kernel_support_info, query_combined_kernels=["kernels_bad_filter"])

    result = run_module(kernel_support_info, {"filter": "release:'"})

    assert result["failed"] is True
    assert result["msg"] == "Invalid filter expression supplied"


POLICY_ID = "00000000000000000000000000000004"
MISSING_POLICY_ID = "00000000000000000000000000000003"


def test_policy_info_by_ids_sends_each_id_once_in_lower_case(api, run_module):
    service = api(sensor_update_policy_info, get_policies_v2=["get_one"])

    result = run_module(
        sensor_update_policy_info, {"policy_ids": [" %s" % POLICY_ID.upper(), POLICY_ID]}
    )

    assert service.called("get_policies_v2") == [{"ids": [POLICY_ID]}]
    assert [p["id"] for p in result["policies"]] == [POLICY_ID]
    assert result["changed"] is False


def test_policy_info_missing_id_fails_with_found_policies(api, run_module):
    api(sensor_update_policy_info, get_policies_v2=["get_partial"])

    result = run_module(sensor_update_policy_info, {"policy_ids": [POLICY_ID, MISSING_POLICY_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Sensor update policy not found: %s" % MISSING_POLICY_ID
    assert [p["id"] for p in result["policies"]] == [POLICY_ID]


def test_policy_info_empty_id_list_makes_no_call(api, run_module):
    service = api(sensor_update_policy_info)

    result = run_module(sensor_update_policy_info, {"policy_ids": []})

    assert result["policies"] == []
    assert service.calls == []


def test_policy_info_name_uses_tilde_filter_and_keeps_exact_name(api, run_module):
    service = api(sensor_update_policy_info, query_combined_policies_v2=["info_by_name"])

    result = run_module(
        sensor_update_policy_info,
        {"name": "ANSIBLE-unit-fixture-a", "filter": "platform_name:'Linux'"},
    )

    assert service.called("query_combined_policies_v2") == [
        {
            "filter": "name:~'ANSIBLE-unit-fixture-a'+(platform_name:'Linux')",
            "sort": None,
            "offset": None,
            "limit": 5000,
        }
    ]
    assert [p["name"] for p in result["policies"]] == ["ansible-unit-fixture-a"]


def test_policy_info_name_leaves_out_other_names(api, run_module):
    # name:~ matches words, so the API can return names that only hold the name.
    service = api(sensor_update_policy_info, query_combined_policies_v2=["query_page1", "query_page2"])

    result = run_module(sensor_update_policy_info, {"name": "ansible-unit-fixture-b"})

    assert [p["name"] for p in result["policies"]] == ["ansible-unit-fixture-b"]
    assert service.called("query_combined_policies_v2") == [
        {"filter": "name:~'ansible-unit-fixture-b'", "sort": None, "offset": None, "limit": 5000},
        {"filter": "name:~'ansible-unit-fixture-b'", "sort": None, "offset": 2, "limit": 5000},
    ]


@pytest.mark.parametrize(
    "args, message",
    [
        ({"policy_ids": [POLICY_ID], "name": "x"}, "parameters are mutually exclusive: policy_ids|name"),
        ({"policy_ids": [POLICY_ID], "filter": "x"}, "parameters are mutually exclusive: policy_ids|filter"),
        ({"policy_ids": [POLICY_ID], "sort": "x"}, "parameters are mutually exclusive: policy_ids|sort"),
        ({"policy_ids": [""]}, "Parameter 'policy_ids' must not contain an empty ID"),
        ({"name": ""}, "Parameter 'name' must not be empty"),
    ],
)
def test_policy_info_validation(api, run_module, args, message):
    service = api(sensor_update_policy_info)

    result = run_module(sensor_update_policy_info, args)

    assert result["failed"] is True
    assert result["msg"] == message
    assert service.calls == []
