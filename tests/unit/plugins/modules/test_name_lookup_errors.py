# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""A failed lookup by name or ID must fail the CRUD module, not look like a missing object.

Before, a 429 or a 5xx on the name search made the module create a second
object with the same name, and on state=absent it reported that nothing was
there. The four modules share find_by_exact_name and get_one_by_id, so one
parametrized test file covers them.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import (
    correlation_rule,
    host_group,
    ngsiem_data_connection,
    sensor_update_policy,
)

TYPES = {
    "correlation_rule": dict(
        module=correlation_rule,
        search=("get_rules_combined", "correlation_rule/query_by_name_missing"),
        get=("get_rules", "correlation_rule/get_one"),
        create="create_rule",
        args={"name": "ansible-unit-fixture-a", "severity": 30, "status": "inactive",
              "search": {"filter": "#event_simpleName=ProcessRollup2", "lookback": "5m", "outcome": "detection"},
              "operation": {"schedule": {"definition": "*/5 * * * *"}}},
        id_option="rule_id",
        extra={"get_sensor_installer_ccid": "correlation_rule/ccid"},
        label="correlation rule",
    ),
    "sensor_update_policy": dict(
        module=sensor_update_policy,
        search=("query_combined_policies_v2", "sensor_update_policy/query_by_name_missing"),
        get=("get_policies_v2", "sensor_update_policy/get_one"),
        create="create_policies_v2",
        args={"name": "ansible-unit-fixture-a", "platform_name": "Linux"},
        id_option="sensor_update_policy",
        extra={},
        label="sensor update policy",
    ),
    "host_group": dict(
        module=host_group,
        search=("query_combined_host_groups", "host_group/query_by_name_missing"),
        get=("get_host_groups", "host_group/get_one"),
        create="create_host_groups",
        args={"name": "ansible-unit-fixture-a", "group_type": "static"},
        id_option="host_group",
        extra={},
        label="host group",
    ),
    "ngsiem_data_connection": dict(
        module=ngsiem_data_connection,
        search=("list_data_connections", "ngsiem/connection_list_missing"),
        get=("get_connection_by_id", "ngsiem/connection_get"),
        create="create_data_connection",
        args={"name": "ansible-unit-fixture-connection", "connector_id": "a1bfd0c4380f436790cb41afc2b95f38",
              "parser": "microsoft-edge"},
        id_option="connection_id",
        extra={},
        label="data connection",
    ),
}


@pytest.fixture(params=sorted(TYPES))
def kind(request):
    return TYPES[request.param]


@pytest.fixture
def clock(fake_clock):
    """The retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


def failed(response, status_code, errors=None, headers=None):
    """Return a copy of a recorded response with an error status.

    The API does not give a 429 or a 5xx on request, so the test changes the
    status of a recorded response.
    """
    response = copy.deepcopy(response)
    response["status_code"] = status_code
    response["body"]["errors"] = errors
    response["body"]["resources"] = None
    if headers is not None:
        response["headers"] = headers
    return response


def make_service(falcon_api, fixture, kind, responses):
    responses = dict(responses)
    for method, name in kind["extra"].items():
        responses[method] = [fixture(name)]
    # host_group and the others build their client with authenticate().
    return falcon_api(kind["module"], responses)


@pytest.mark.parametrize("state", ["present", "absent"])
@pytest.mark.parametrize("errors", [None, []], ids=["errors-null", "errors-empty"])
def test_failed_name_search_fails_and_does_not_write(falcon_api, fixture, run_module, clock, kind, state, errors):
    method, name = kind["search"]
    service = make_service(falcon_api, fixture, kind, {method: [failed(fixture(name), 500, errors)]})

    result = run_module(kind["module"], dict(kind["args"], state=state))

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while searching for the %s" % kind["label"]
    # The search is retried after a 5xx, then the module stops before any write.
    assert len(service.called(method)) == 1 + falconpy_utils.SERVER_ERROR_RETRIES
    assert not service.called(kind["create"])


def test_429_on_the_name_search_is_retried(falcon_api, fixture, run_module, clock, kind):
    method, name = kind["search"]
    service = make_service(falcon_api, fixture, kind, {
        method: [failed(fixture(name), 429, [{"code": 429, "message": "API rate limit exceeded."}], {}),
                 fixture(name)],
    })

    run_module(kind["module"], dict(kind["args"], state="absent"))

    assert len(service.called(method)) == 2
    assert clock.sleeps == [falconpy_utils.RATE_LIMIT_DEFAULT_WAIT]


def test_failed_get_by_id_fails_instead_of_not_found(falcon_api, fixture, run_module, clock, kind):
    method, name = kind["get"]
    response = failed(fixture(name), 500, [{"code": 500, "message": "Internal server error"}])
    service = make_service(falcon_api, fixture, kind, {method: [response]})

    result = run_module(kind["module"], {kind["id_option"]: "f" * 32, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "Internal server error"
    assert len(service.called(method)) == 1 + falconpy_utils.SERVER_ERROR_RETRIES
