# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Tests that each module sends its ID options as the API stores them.

The recorded fake IDs have only digits, so upper() does not change them. These
tests use a hex ID with letters instead. The ID goes only into the call
kwargs; the responses are the recorded "not found" fixtures of each service.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.modules import (
    case,
    case_info,
    correlation_rule,
    correlation_rule_info,
    host_group,
    host_group_info,
    ngsiem_parser,
    ngsiem_data_connection,
    ngsiem_data_connection_info,
    prevention_policy,
    prevention_policy_info,
    response_policy,
    response_policy_info,
    sensor_update_policy,
    sensor_update_policy_info,
)

HEX_ID = "abcdef1234567890abcdef1234567890"
OTHER_HEX_ID = "0123456789abcdef0123456789abcdef"
CASE_ID = "1b2c3d4e-5f60-4a7b-8c9d-0e1f2a3b4c5d"

# module, the ID option, the method that gets the ID, the fixture, and
# whether the option is a list.
STATE_MODULES = [
    pytest.param(host_group, "group_id", "get_host_groups", "host_group/get_missing", id="host_group"),
    pytest.param(
        sensor_update_policy, "policy_id", "get_policies_v2", "sensor_update_policy/get_missing",
        id="sensor_update_policy",
    ),
    pytest.param(prevention_policy, "policy_id", "get_policies", "prevention_policy/get_missing", id="prevention_policy"),
    pytest.param(response_policy, "policy_id", "get_policies", "response_policy/get_missing", id="response_policy"),
    pytest.param(correlation_rule, "rule_id", "get_rules", "correlation_rule/get_missing", id="correlation_rule"),
    pytest.param(
        ngsiem_data_connection, "connection_id", "get_connection_by_id", "ngsiem/connection_get_missing",
        id="ngsiem_data_connection",
    ),
]

INFO_MODULES = [
    pytest.param(host_group_info, "group_ids", "get_host_groups", "host_group/get_missing", id="host_group_info"),
    pytest.param(
        sensor_update_policy_info, "policy_ids", "get_policies_v2", "sensor_update_policy/get_missing",
        id="sensor_update_policy_info",
    ),
    pytest.param(
        prevention_policy_info, "policy_ids", "get_policies", "prevention_policy/get_missing",
        id="prevention_policy_info",
    ),
    pytest.param(
        response_policy_info, "policy_ids", "get_policies", "response_policy/get_missing",
        id="response_policy_info",
    ),
    pytest.param(
        correlation_rule_info, "rule_ids", "get_rules", "correlation_rule/get_missing", id="correlation_rule_info",
    ),
    pytest.param(
        ngsiem_data_connection_info, "connection_ids", "get_connection_by_id", "ngsiem/connection_get_missing",
        id="ngsiem_data_connection_info",
    ),
]


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches a module with one recorded response."""

    def make(module, method, case_name):
        return falcon_api(module, {method: [fixture(case_name)]})

    return make


@pytest.mark.parametrize("module, option, method, case_name", STATE_MODULES)
def test_state_module_sends_upper_case_id_with_spaces_in_lower_case(api, run_module, module, option, method, case_name):
    service = api(module, method, case_name)

    run_module(module, {option: "  %s\n" % HEX_ID.upper(), "state": "absent"})

    # The API stores the IDs in lower case, and the upper-case or padded
    # form is not found.
    assert service.calls[0] == (method, {"ids": [HEX_ID]})


@pytest.mark.parametrize("module, option, method, case_name", INFO_MODULES)
def test_info_module_sends_each_id_once_in_lower_case(api, run_module, module, option, method, case_name):
    service = api(module, method, case_name)

    run_module(module, {option: [HEX_ID.upper(), " %s " % OTHER_HEX_ID, HEX_ID]})

    # The data connection API returns 400 for a repeated ID, and the others
    # return the object twice, so each ID is sent once, in order.
    assert service.calls == [(method, {"ids": [HEX_ID, OTHER_HEX_ID]})]


def test_case_id_is_sent_in_lower_case_without_spaces(api, run_module):
    """The API stores case IDs (UUIDs) in lower case and finds both forms."""
    service = api(case, "get_cases", "case/get_missing")

    result = run_module(case, {"case_id": " %s " % CASE_ID.upper(), "severity": 60})

    assert service.calls == [("get_cases", {"body": {"ids": [CASE_ID]}})]
    assert result["msg"] == "Case not found: %s" % CASE_ID


def test_case_ids_are_sent_once_in_lower_case(api, run_module):
    service = api(case_info, "get_cases", "case/get_missing")

    run_module(case_info, {"case_ids": [CASE_ID.upper(), " %s" % CASE_ID.upper(), CASE_ID]})

    assert service.calls == [("get_cases", {"body": {"ids": [CASE_ID]}})]


@pytest.mark.parametrize(
    "module, args, message",
    [
        pytest.param(
            host_group, {"group_id": "   ", "state": "absent"}, "Either 'group_id' or 'name' is required when state=absent",
            id="host_group",
        ),
        pytest.param(case, {"case_id": "   "}, "Parameter 'case_id' must not be empty", id="case"),
    ],
)
def test_id_of_only_spaces_fails_before_any_call(falcon_api, run_module, module, args, message):
    service = falcon_api(module, {})

    result = run_module(module, args)

    assert result["failed"] is True
    assert result["msg"] == message
    assert service.calls == []


def test_parser_id_is_compared_in_lower_case(falcon_api, fixture, run_module):
    """The list returns lowercase parser IDs, and the module compares them in Python.

    The recorded ID has only digits, so the copy uses a hex ID with letters.
    """
    listed = "%s:1.21.0" % HEX_ID
    parsers = copy.deepcopy(fixture("ngsiem/parser_list_by_name"))
    parsers["body"]["resources"][0]["ID"] = listed
    service = falcon_api(
        ngsiem_parser,
        {"list_parsers": [parsers], "get_parser": [fixture("ngsiem/parser_get")]},
    )

    result = run_module(ngsiem_parser, {"parser_id": " %s " % listed.upper()})

    assert result["changed"] is False
    assert service.called("get_parser")[0]["ids"] == listed
