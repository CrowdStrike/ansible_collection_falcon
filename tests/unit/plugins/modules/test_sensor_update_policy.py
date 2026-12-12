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


# The static group that the recorder made and found by name, after sanitizing.
GROUP_NAME = "ansible-unit-fixture-sup-a"
GROUP_ID = "00000000000000000000000000000009"
OTHER_ID = "0000000000000000000000000000000a"


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches sensor_update_policy with recorded responses.

    The HostGroup calls (get_host_groups, query_combined_host_groups) go to
    the same FakeService: the patched authenticate binds both classes.
    """

    def make(**responses):
        return falcon_api(
            sensor_update_policy,
            {
                method: [
                    case if isinstance(case, (dict, Exception)) else fixture("sensor_update_policy/" + case)
                    for case in cases
                ]
                for method, cases in responses.items()
            },
        )

    return make


@pytest.fixture
def with_groups(fixture):
    """Return the recorded policy query page with the given host group IDs."""

    def make(*group_ids):
        page = copy.deepcopy(fixture("sensor_update_policy/query_by_name"))
        page["body"]["resources"][0]["groups"] = [{"id": group_id} for group_id in group_ids]
        return page

    return make


def group_action(action, *group_ids):
    return (
        "perform_policies_action",
        {
            "action_name": "%s-host-group" % action,
            "ids": [POLICY_ID],
            "action_parameters": [{"name": "group_id", "value": group_id} for group_id in group_ids],
        },
    )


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
    # The old host_group_action option still works.
    service = api(
        query_combined_policies_v2=["query_by_name"],
        get_host_groups=["hg_get_found"],
        perform_policies_action=["add_host_group"],
        get_policies_v2=["get_with_group"],
    )

    result = run_module(
        sensor_update_policy,
        {"name": NAME, "platform_name": "Linux", "host_groups": [GROUP_ID], "host_group_action": "add"},
    )

    assert methods(service) == [
        "query_combined_policies_v2", "get_host_groups", "perform_policies_action", "get_policies_v2",
    ]
    assert service.called("get_host_groups") == [{"ids": [GROUP_ID]}]
    assert service.calls[2] == group_action("add", GROUP_ID)
    assert result["changed"] is True
    assert result["host_group_results"] == {"successful_groups": [GROUP_ID], "failed_groups": []}


@pytest.mark.parametrize("host_group_action", [None, "add"])
def test_host_group_already_assigned_is_not_changed(api, with_groups, run_module, host_group_action):
    service = api(query_combined_policies_v2=[with_groups(GROUP_ID)], get_policies_v2=["get_with_group"])
    args = dict(MATCHING, host_groups=[GROUP_ID.upper()], _ansible_diff=True)
    if host_group_action:
        args["host_group_action"] = host_group_action

    result = run_module(sensor_update_policy, args)

    assert result["changed"] is False
    assert "diff" not in result
    assert "host_group_results" not in result
    assert methods(service) == ["query_combined_policies_v2", "get_policies_v2"]


def test_host_groups_adds_only_missing_groups(api, with_groups, run_module):
    service = api(
        query_combined_policies_v2=[with_groups(OTHER_ID)],
        get_host_groups=["hg_get_found"],
        perform_policies_action=["add_host_group"],
        get_policies_v2=["get_with_group"],
    )

    result = run_module(sensor_update_policy, dict(MATCHING, host_groups=[OTHER_ID, GROUP_ID], _ansible_diff=True))

    assert result["changed"] is True
    assert service.called("get_host_groups") == [{"ids": [GROUP_ID]}]
    assert service.called("perform_policies_action") == [group_action("add", GROUP_ID)[1]]
    assert result["diff"]["before"]["groups"] == [OTHER_ID]
    assert result["diff"]["after"]["groups"] == [GROUP_ID, OTHER_ID]


def test_purge_host_groups_removes_other_groups(api, with_groups, run_module):
    service = api(
        query_combined_policies_v2=[with_groups(GROUP_ID, OTHER_ID)],
        perform_policies_action=["remove_host_group"],
        get_policies_v2=["get_with_group"],
    )

    result = run_module(
        sensor_update_policy, dict(MATCHING, host_groups=[GROUP_ID], purge_host_groups=True, _ansible_diff=True)
    )

    assert result["changed"] is True
    assert service.called("perform_policies_action") == [group_action("remove", OTHER_ID)[1]]
    assert result["host_group_results"] == {"successful_groups": [OTHER_ID], "failed_groups": []}
    assert result["diff"]["after"]["groups"] == [GROUP_ID]


def test_purge_host_groups_removes_then_adds(api, with_groups, run_module):
    service = api(
        query_combined_policies_v2=[with_groups(OTHER_ID)],
        get_host_groups=["hg_get_found"],
        perform_policies_action=["remove_host_group", "add_host_group"],
        get_policies_v2=["get_with_group"],
    )

    run_module(sensor_update_policy, dict(MATCHING, host_groups=[GROUP_ID], purge_host_groups=True))

    assert service.called("perform_policies_action") == [
        group_action("remove", OTHER_ID)[1],
        group_action("add", GROUP_ID)[1],
    ]


def test_purge_with_empty_list_removes_all_groups(api, with_groups, run_module):
    service = api(
        query_combined_policies_v2=[with_groups(GROUP_ID, OTHER_ID)],
        perform_policies_action=["remove_host_group"],
        get_policies_v2=["get_one"],
    )

    run_module(sensor_update_policy, dict(MATCHING, host_groups=[], purge_host_groups=True))

    assert service.called("perform_policies_action") == [group_action("remove", GROUP_ID, OTHER_ID)[1]]


def test_remove_host_group_removes_only_assigned_groups(api, with_groups, run_module):
    # The old host_group_action option still works.
    service = api(
        query_combined_policies_v2=[with_groups(GROUP_ID)],
        perform_policies_action=["remove_host_group"],
        get_policies_v2=["get_one"],
    )

    result = run_module(
        sensor_update_policy, dict(MATCHING, host_groups=[GROUP_ID, OTHER_ID], host_group_action="remove")
    )

    assert result["changed"] is True
    assert service.called("perform_policies_action") == [group_action("remove", GROUP_ID)[1]]


def test_remove_host_group_not_assigned_is_not_changed(api, run_module):
    service = api(query_combined_policies_v2=["query_by_name"], get_policies_v2=["get_one"])

    result = run_module(sensor_update_policy, dict(MATCHING, host_groups=[GROUP_ID], host_group_action="remove"))

    assert result["changed"] is False
    assert methods(service) == ["query_combined_policies_v2", "get_policies_v2"]


def test_host_group_name_is_resolved(api, run_module):
    service = api(
        query_combined_policies_v2=["query_by_name"],
        query_combined_host_groups=["hg_search_by_name"],
        get_host_groups=["hg_get_found"],
        perform_policies_action=["add_host_group"],
        get_policies_v2=["get_with_group"],
    )

    result = run_module(sensor_update_policy, dict(MATCHING, host_groups=[GROUP_NAME.upper()]))

    assert result["changed"] is True
    assert service.called("query_combined_host_groups") == [
        {"filter": "name:['%s']" % GROUP_NAME, "limit": 500, "offset": 0}
    ]
    assert service.called("perform_policies_action") == [group_action("add", GROUP_ID)[1]]


def test_host_group_name_not_found_fails_before_any_change(api, run_module):
    service = api(query_combined_host_groups=["hg_search_by_name"])

    result = run_module(sensor_update_policy, dict(MATCHING, host_groups=[GROUP_NAME, "no such group"]))

    assert result["failed"] is True
    assert result["msg"] == "Host groups not found: no such group"
    assert methods(service) == ["query_combined_host_groups"]


def test_missing_host_group_id_fails_before_any_change(api, run_module, fixture):
    service = api(
        query_combined_policies_v2=["query_by_name"],
        get_host_groups=[fixture("prevention_policy/hg_get_all_missing")],
    )
    missing = "00000000000000000000000000000005"

    result = run_module(sensor_update_policy, dict(MATCHING, host_groups=[missing]))

    assert result["failed"] is True
    assert result["msg"] == "Host groups not found: %s" % missing
    assert "perform_policies_action" not in methods(service)


def test_host_groups_absent_does_not_read_groups(api, run_module):
    service = api(query_combined_policies_v2=["query_by_name"], delete_policies=["delete"])

    result = run_module(
        sensor_update_policy,
        {"name": NAME, "platform_name": "Linux", "state": "absent", "host_groups": ["Some Group"]},
    )

    assert result["changed"] is True
    assert methods(service) == ["query_combined_policies_v2", "delete_policies"]


@pytest.mark.parametrize(
    "args, message",
    [
        ({"name": NAME}, "'platform_name' is required when creating"),
        ({"name": NAME, "state": "absent"}, "'platform_name' is required when using 'name'"),
        ({"state": "absent"}, "Either 'policy_id'"),
        ({"policy_id": POLICY_ID, "host_group_action": "add"}, "'host_groups' is required"),
        ({"policy_id": POLICY_ID, "host_groups": [], "host_group_action": "add"}, "'host_groups' is required"),
        ({"policy_id": POLICY_ID, "host_groups": [" "]}, "'host_groups' must not contain an empty ID"),
        (
            {"policy_id": POLICY_ID, "host_groups": ["x"], "host_group_action": "add", "purge_host_groups": True},
            "mutually exclusive: purge_host_groups, host_group_action",
        ),
    ],
    ids=["create-no-platform", "absent-no-platform", "absent-no-id", "action-no-groups", "action-empty-groups",
         "empty-group", "purge-and-action"],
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
    service = api(query_combined_policies_v2=["query_by_name"], get_host_groups=["hg_get_found"])
    group_id = GROUP_ID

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
    assert result["host_group_results"] == {"successful_groups": [group_id], "failed_groups": []}
    assert methods(service) == ["query_combined_policies_v2", "get_host_groups"]


def test_check_mode_purge_predicts_remove_without_writing(api, with_groups, run_module):
    service = api(query_combined_policies_v2=[with_groups(GROUP_ID, OTHER_ID)])

    result = run_module(
        sensor_update_policy,
        dict(MATCHING, host_groups=[GROUP_ID], purge_host_groups=True, _ansible_diff=True),
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["diff"]["before"]["groups"] == [GROUP_ID, OTHER_ID]
    assert result["diff"]["after"]["groups"] == [GROUP_ID]
    assert methods(service) == ["query_combined_policies_v2"]


def test_check_mode_assigned_group_is_not_changed(api, with_groups, run_module):
    service = api(query_combined_policies_v2=[with_groups(GROUP_ID)])

    result = run_module(sensor_update_policy, dict(MATCHING, host_groups=[GROUP_ID]), check_mode=True)

    assert result["changed"] is False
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
        get_host_groups=["hg_get_found"],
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


def test_host_group_action_raise_reports_changed(api, run_module):
    service = api(
        query_combined_policies_v2=["query_by_name"],
        get_host_groups=["hg_get_found"],
        perform_policies_action=[TimeoutError("read timed out")],
    )

    result = run_module(sensor_update_policy, dict(MATCHING, host_groups=[GROUP_ID]))

    assert result["failed"] is True
    assert result["changed"] is True
    assert service.calls[-1] == group_action("add", GROUP_ID)


def test_host_group_action_error_reports_changed(api, fixture, with_groups, run_module):
    # The remove worked, so a failed add must still report changed.
    error = copy.deepcopy(fixture("sensor_update_policy/add_host_group"))
    error["status_code"] = 500
    error["body"]["errors"] = [{"code": 500, "message": "Internal server error"}]
    api(
        query_combined_policies_v2=[with_groups(OTHER_ID)],
        get_host_groups=["hg_get_found"],
        perform_policies_action=["remove_host_group", error],
    )

    result = run_module(sensor_update_policy, dict(MATCHING, host_groups=[GROUP_ID], purge_host_groups=True))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "Internal server error"
