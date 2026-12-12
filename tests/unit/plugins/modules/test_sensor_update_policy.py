# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import sensor_update_policy

NAME = "ansible-unit-fixture-a"
POLICY_ID = "00000000000000000000000000000004"
BUILD = "19403|n-1|tagged|5"
SCHEDULER = {
    "enabled": True,
    "timezone": "Etc/UTC",
    "schedules": [{"start": "08:00", "end": "14:00", "days": [1, 2, 3, 4, 5]}],
}
# The arguments that match the recorded policy.
MATCHING = {
    "name": NAME,
    "platform_name": "Linux",
    "description": "Fixture policy",
    "build": BUILD,
    "uninstall_protection": "DISABLED",
    "scheduler": SCHEDULER,
}


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches sensor_update_policy with recorded responses."""

    def make(**responses):
        return falcon_api(
            sensor_update_policy,
            {
                method: [fixture("sensor_update_policy/" + case) for case in cases]
                for method, cases in responses.items()
            },
        )

    return make


def methods(service):
    return [method for method, _kwargs in service.calls]


def test_present_creates_missing_policy(api, run_module):
    service = api(
        query_combined_policies_v2=["query_by_name_missing"],
        create_policies_v2=["create"],
        get_policies_v2=["get_one"],
    )

    result = run_module(sensor_update_policy, MATCHING)

    assert result["changed"] is True
    assert result["sensor_update_policy"]["id"] == POLICY_ID
    assert service.called("query_combined_policies_v2") == [
        {"filter": "name.raw:'%s'+platform_name:'Linux'" % NAME, "limit": 500, "offset": 0}
    ]
    assert service.called("create_policies_v2") == [
        {
            "body": {
                "resources": [
                    {
                        "name": NAME,
                        "platform_name": "Linux",
                        "description": "Fixture policy",
                        "settings": {
                            "build": BUILD,
                            "uninstall_protection": "DISABLED",
                            "scheduler": SCHEDULER,
                        },
                    }
                ]
            }
        }
    ]


def test_present_matching_policy_is_not_changed(api, run_module):
    # The API stores the scheduler as sent, so it compares equal.
    service = api(
        query_combined_policies_v2=["query_by_name"],
        get_policies_v2=["get_one"],
    )

    result = run_module(sensor_update_policy, MATCHING)

    assert result["changed"] is False
    assert methods(service) == ["query_combined_policies_v2", "get_policies_v2"]


def test_present_updates_changed_description(api, run_module):
    service = api(
        query_combined_policies_v2=["query_by_name"],
        update_policies_v2=["update_description"],
        get_policies_v2=["get_after_update"],
    )

    result = run_module(
        sensor_update_policy,
        {"name": NAME, "platform_name": "Linux", "description": "Fixture policy, updated"},
    )

    assert result["changed"] is True
    assert result["sensor_update_policy"]["description"] == "Fixture policy, updated"
    assert service.called("update_policies_v2") == [
        {"body": {"resources": [{"id": POLICY_ID, "name": NAME, "description": "Fixture policy, updated"}]}}
    ]


def test_present_enables_disabled_policy(api, run_module):
    service = api(
        query_combined_policies_v2=["query_by_name"],
        perform_policies_action=["enable"],
        get_policies_v2=["get_after_enable"],
    )

    result = run_module(sensor_update_policy, {"name": NAME, "platform_name": "Linux", "enabled": True})

    assert result["changed"] is True
    assert result["sensor_update_policy"]["enabled"] is True
    assert service.called("perform_policies_action") == [{"action_name": "enable", "ids": [POLICY_ID]}]


def test_present_enabled_policy_by_id_is_not_changed(api, run_module):
    service = api(get_policies_v2=["get_after_enable"])

    result = run_module(sensor_update_policy, {"policy_id": POLICY_ID, "enabled": True})

    assert result["changed"] is False
    assert methods(service) == ["get_policies_v2", "get_policies_v2"]


def test_check_mode_predicts_create_without_writing(api, run_module):
    service = api(query_combined_policies_v2=["query_by_name_missing"])

    result = run_module(sensor_update_policy, MATCHING, check_mode=True)

    assert result["changed"] is True
    assert result["sensor_update_policy"]["name"] == NAME
    assert methods(service) == ["query_combined_policies_v2"]


def test_check_mode_predicts_update_without_writing(api, run_module):
    service = api(query_combined_policies_v2=["query_by_name"])

    result = run_module(
        sensor_update_policy,
        {"name": NAME, "platform_name": "Linux", "description": "changed"},
        check_mode=True,
    )

    assert result["changed"] is True
    assert methods(service) == ["query_combined_policies_v2"]


def test_absent_disables_enabled_policy_before_delete(api, run_module):
    service = api(
        get_policies_v2=["get_after_enable"],
        perform_policies_action=["disable"],
        delete_policies=["delete"],
    )

    result = run_module(sensor_update_policy, {"policy_id": POLICY_ID, "state": "absent"})

    assert result["changed"] is True
    assert methods(service) == ["get_policies_v2", "perform_policies_action", "delete_policies"]
    assert service.called("perform_policies_action") == [{"action_name": "disable", "ids": [POLICY_ID]}]
    assert service.called("delete_policies") == [{"ids": [POLICY_ID]}]


def test_absent_missing_policy_is_not_changed(api, run_module):
    service = api(query_combined_policies_v2=["query_by_name_missing"])

    result = run_module(sensor_update_policy, {"name": NAME, "platform_name": "Linux", "state": "absent"})

    assert result["changed"] is False
    assert methods(service) == ["query_combined_policies_v2"]


def test_absent_by_id_that_does_not_exist_fails(api, run_module):
    api(get_policies_v2=["get_missing"])

    result = run_module(sensor_update_policy, {"policy_id": POLICY_ID, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "Sensor update policy with ID '%s' not found" % POLICY_ID


def test_duplicate_name_fails_with_api_message(api, run_module):
    api(
        query_combined_policies_v2=["query_by_name_missing"],
        create_policies_v2=["create_duplicate"],
    )

    result = run_module(sensor_update_policy, {"name": NAME, "platform_name": "Linux"})

    assert result["failed"] is True
    assert result["msg"] == "Duplicate policy name ansible-unit-fixture-a for Linux platform."


def test_add_host_group_sends_group_parameters(api, run_module):
    group_id = "00000000000000000000000000000009"
    service = api(
        query_combined_policies_v2=["query_by_name"],
        perform_policies_action=["add_host_group_missing"],
        get_policies_v2=["get_one"],
    )

    result = run_module(
        sensor_update_policy,
        {"name": NAME, "platform_name": "Linux", "host_groups": [group_id], "host_group_action": "add"},
    )

    assert service.called("perform_policies_action") == [
        {
            "action_name": "add-host-group",
            "ids": [POLICY_ID],
            "action_parameters": [{"name": "group_id", "value": group_id}],
        }
    ]
    # current behavior: the API returns 200 with no resources for a group
    # that does not exist, and the module reports a change for every action.
    assert result["changed"] is True
    assert result["host_group_results"] == {"successful_groups": [], "failed_groups": []}


@pytest.mark.parametrize(
    "args, message",
    [
        ({"name": NAME}, "'platform_name' is required when creating"),
        ({"name": NAME, "state": "absent"}, "'platform_name' is required when using 'name'"),
        ({"state": "absent"}, "Either 'policy_id'"),
        ({"policy_id": POLICY_ID, "host_groups": ["x"]}, "'host_group_action' is required"),
        ({"policy_id": POLICY_ID, "host_group_action": "add"}, "'host_groups' is required"),
    ],
    ids=["create-no-platform", "absent-no-platform", "absent-no-id", "groups-no-action", "action-no-groups"],
)
def test_invalid_arguments_fail_before_api_calls(api, run_module, args, message):
    service = api()

    result = run_module(sensor_update_policy, args)

    assert result["failed"] is True
    assert message in result["msg"]
    assert service.calls == []


def test_update_diff_shows_before_and_after(api, run_module):
    api(
        query_combined_policies_v2=["query_by_name"],
        update_policies_v2=["update_description"],
        get_policies_v2=["get_after_update"],
    )

    result = run_module(
        sensor_update_policy,
        {"name": NAME, "platform_name": "Linux", "description": "Fixture policy, updated", "_ansible_diff": True},
    )

    before = dict(MATCHING, enabled=False)
    assert result["diff"] == {
        "before": before,
        "after": dict(before, description="Fixture policy, updated"),
    }


def test_check_mode_diff_shows_create(api, run_module):
    service = api(query_combined_policies_v2=["query_by_name_missing"])

    result = run_module(sensor_update_policy, dict(MATCHING, enabled=True, _ansible_diff=True), check_mode=True)

    assert result["diff"] == {"before": {}, "after": dict(MATCHING, enabled=True)}
    assert methods(service) == ["query_combined_policies_v2"]


def test_check_mode_diff_shows_enable_and_host_group(api, run_module):
    service = api(query_combined_policies_v2=["query_by_name"])
    group_id = "00000000000000000000000000000009"

    result = run_module(
        sensor_update_policy,
        {
            "name": NAME,
            "platform_name": "Linux",
            "enabled": True,
            "host_groups": [group_id],
            "host_group_action": "add",
            "_ansible_diff": True,
        },
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["diff"]["before"]["enabled"] is False
    assert result["diff"]["before"]["groups"] == []
    assert result["diff"]["after"]["enabled"] is True
    assert result["diff"]["after"]["groups"] == [group_id]
    assert methods(service) == ["query_combined_policies_v2"]


def test_matching_policy_has_no_diff(api, run_module):
    api(query_combined_policies_v2=["query_by_name"], get_policies_v2=["get_one"])

    result = run_module(sensor_update_policy, dict(MATCHING, _ansible_diff=True))

    assert result["changed"] is False
    assert "diff" not in result


def test_absent_diff_shows_deleted_policy(api, run_module):
    service = api(query_combined_policies_v2=["query_by_name"])

    result = run_module(
        sensor_update_policy,
        {"name": NAME, "platform_name": "Linux", "state": "absent", "_ansible_diff": True},
        check_mode=True,
    )

    assert result["diff"] == {"before": dict(MATCHING, enabled=False), "after": {}}
    assert methods(service) == ["query_combined_policies_v2"]


def test_no_diff_without_diff_mode(api, run_module):
    api(query_combined_policies_v2=["query_by_name"])

    result = run_module(
        sensor_update_policy, {"name": NAME, "platform_name": "Linux", "description": "changed"}, check_mode=True
    )

    assert result["changed"] is True
    assert "diff" not in result


def test_failed_read_after_create_reports_changed(falcon_api, fixture, fake_clock, run_module):
    # The create worked, so a failed read after it must still report changed.
    fake_clock(falconpy_utils)
    failed_read = copy.deepcopy(fixture("sensor_update_policy/get_one"))
    failed_read["status_code"] = 500
    failed_read["body"]["errors"] = [{"code": 500, "message": "Internal server error"}]
    falcon_api(sensor_update_policy, {
        "query_combined_policies_v2": [fixture("sensor_update_policy/query_by_name_missing")],
        "create_policies_v2": [fixture("sensor_update_policy/create")],
        "get_policies_v2": [failed_read],
    })

    result = run_module(sensor_update_policy, MATCHING)

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "Internal server error"


def test_old_option_name_sensor_update_policy_still_works(api, run_module):
    service = api(get_policies_v2=["get_after_enable"])

    result = run_module(sensor_update_policy, {"sensor_update_policy": POLICY_ID, "enabled": True})

    assert result["changed"] is False
    assert methods(service) == ["get_policies_v2", "get_policies_v2"]
    assert service.called("get_policies_v2")[0] == {"ids": [POLICY_ID]}


def test_host_group_ids_are_sent_in_lower_case_without_spaces(api, run_module):
    group_id = "abcdef1234567890abcdef1234567890"
    service = api(
        query_combined_policies_v2=["query_by_name"],
        perform_policies_action=["add_host_group_missing"],
        get_policies_v2=["get_one"],
    )

    run_module(
        sensor_update_policy,
        {
            "name": NAME,
            "platform_name": "Linux",
            "host_groups": [" %s " % group_id.upper(), group_id],
            "host_group_action": "add",
        },
    )

    assert service.called("perform_policies_action") == [
        {
            "action_name": "add-host-group",
            "ids": [POLICY_ID],
            "action_parameters": [{"name": "group_id", "value": group_id}],
        }
    ]
