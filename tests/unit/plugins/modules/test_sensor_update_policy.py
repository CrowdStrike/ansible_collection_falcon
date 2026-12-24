# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy
import os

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
# The search with no filter that gives the CID of the credentials.
QUERY_ALL = ("query_combined_policies_v2", {"limit": 5000, "offset": 0})


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches sensor_update_policy with recorded responses.

    The HostGroup calls (get_host_groups, query_combined_host_groups) go to
    the same FakeService: the patched authenticate binds both classes.

    A name search that matches is followed by the search with no filter that
    gives the own CID, so query_all is added after the given search responses.
    """

    def make(**responses):
        if "query_combined_policies_v2" in responses:
            responses["query_combined_policies_v2"] = list(responses["query_combined_policies_v2"]) + ["query_all"]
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
    assert methods(service) == ["query_combined_policies_v2", "query_combined_policies_v2", "get_policies_v2"]


def test_name_is_stripped_before_the_search(api, run_module):
    service = api(
        query_combined_policies_v2=["query_by_name"],
        get_policies_v2=["get_one"],
    )

    result = run_module(sensor_update_policy, dict(MATCHING, name=" %s " % NAME))

    assert result["changed"] is False
    assert service.calls == [
        ("query_combined_policies_v2", {"filter": "name.raw:'%s'+platform_name:'Linux'" % NAME, "limit": 500, "offset": 0}),
        QUERY_ALL,
        ("get_policies_v2", {"ids": [POLICY_ID]}),
    ]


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
        {"body": {"resources": [{"id": POLICY_ID, "description": "Fixture policy, updated"}]}}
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
    assert methods(service) == ["query_combined_policies_v2", "query_combined_policies_v2"]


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
    # Every failure after a write call reports changed, also a 4xx.
    assert result["changed"] is True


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
        "query_combined_policies_v2", "query_combined_policies_v2", "get_host_groups", "perform_policies_action", "get_policies_v2",
    ]
    assert service.called("get_host_groups") == [{"ids": [GROUP_ID]}]
    assert service.calls[3] == group_action("add", GROUP_ID)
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
    assert methods(service) == ["query_combined_policies_v2", "query_combined_policies_v2", "get_policies_v2"]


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
    assert methods(service) == ["query_combined_policies_v2", "query_combined_policies_v2", "get_policies_v2"]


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
    assert methods(service) == ["query_combined_policies_v2", "query_combined_policies_v2", "delete_policies"]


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
        (
            {"name": NAME, "platform_name": "Windows", "build_arm64": "19609"},
            "Parameter 'build_arm64' is only valid for Linux policies, not 'Windows'",
        ),
    ],
    ids=["create-no-platform", "absent-no-platform", "absent-no-id", "action-no-groups", "action-empty-groups",
         "empty-group", "purge-and-action", "arm64-on-windows"],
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
    assert methods(service) == ["query_combined_policies_v2", "query_combined_policies_v2", "get_host_groups"]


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
    assert methods(service) == ["query_combined_policies_v2", "query_combined_policies_v2"]


def test_check_mode_assigned_group_is_not_changed(api, with_groups, run_module):
    service = api(query_combined_policies_v2=[with_groups(GROUP_ID)])

    result = run_module(sensor_update_policy, dict(MATCHING, host_groups=[GROUP_ID]), check_mode=True)

    assert result["changed"] is False
    assert methods(service) == ["query_combined_policies_v2", "query_combined_policies_v2"]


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
    assert methods(service) == ["query_combined_policies_v2", "query_combined_policies_v2"]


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


@pytest.mark.parametrize(
    "args, responses, write",
    [
        (MATCHING, {"query_combined_policies_v2": ["query_by_name_missing"]}, "create_policies_v2"),
        (
            dict(MATCHING, description="changed"),
            {"query_combined_policies_v2": ["query_by_name"]},
            "update_policies_v2",
        ),
        (dict(MATCHING, enabled=True), {"query_combined_policies_v2": ["query_by_name"]}, "perform_policies_action"),
        ({"policy_id": POLICY_ID, "state": "absent"}, {"get_policies_v2": ["get_one"]}, "delete_policies"),
        (
            {"policy_id": POLICY_ID, "state": "absent"},
            {"get_policies_v2": ["get_after_enable"]},
            "perform_policies_action",
        ),
    ],
    ids=["create", "update", "enable", "delete", "disable-before-delete"],
)
def test_write_raise_reports_changed(api, run_module, args, responses, write):
    # A timeout can come after the API applied the write.
    service = api(**dict(responses, **{write: [TimeoutError("read timed out")]}))

    result = run_module(sensor_update_policy, args)

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "Unexpected error: read timed out"
    assert methods(service)[-1] == write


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


def test_update_sends_only_changed_settings(api, run_module):
    service = api(
        query_combined_policies_v2=["query_by_name"],
        update_policies_v2=["update_description"],
        get_policies_v2=["get_after_update"],
    )

    run_module(
        sensor_update_policy,
        dict(MATCHING, description="Fixture policy, updated", uninstall_protection="ENABLED"),
    )

    # The name, the build and the scheduler did not change, so the update leaves them out.
    assert service.called("update_policies_v2") == [
        {
            "body": {
                "resources": [
                    {
                        "id": POLICY_ID,
                        "description": "Fixture policy, updated",
                        "settings": {"uninstall_protection": "ENABLED"},
                    }
                ]
            }
        }
    ]


# The Mac platform_default policy of the test tenant, after sanitizing.
DEFAULT_NAME = "platform_default"
DEFAULT_ID = "00000000000000000000000000000011"
DEFAULT_BY_NAME = {"name": DEFAULT_NAME, "platform_name": "Mac"}
DEFAULT_FILTER = "name.raw:'platform_default'+platform_name:'Mac'"
DEFAULT_QUERY = {"filter": DEFAULT_FILTER, "limit": 500, "offset": 0}
LABEL = "platform_default sensor update policy"


@pytest.mark.parametrize("check_mode", [False, True], ids=["real", "check"])
@pytest.mark.parametrize(
    "args, message",
    [
        (dict(DEFAULT_BY_NAME, state="absent"), "The %s cannot be deleted" % LABEL),
        (dict(DEFAULT_BY_NAME, host_groups=[GROUP_ID]), "Host groups cannot be assigned to the %s" % LABEL),
        (
            dict(DEFAULT_BY_NAME, host_groups=[GROUP_ID], host_group_action="remove"),
            "Host groups cannot be assigned to the %s" % LABEL,
        ),
        (
            dict(DEFAULT_BY_NAME, host_groups=[GROUP_ID], purge_host_groups=True),
            "Host groups cannot be assigned to the %s" % LABEL,
        ),
        (dict(DEFAULT_BY_NAME, enabled=False), "The %s cannot be disabled" % LABEL),
    ],
    ids=["absent", "host-groups-add", "host-groups-remove", "host-groups-purge", "disable"],
)
def test_default_policy_refusals_make_no_write(api, run_module, args, message, check_mode):
    service = api(query_combined_policies_v2=["query_default_mac"])

    result = run_module(sensor_update_policy, args, check_mode=check_mode)

    assert result["failed"] is True
    assert result["msg"] == message
    assert result["changed"] is False
    assert service.calls == [("query_combined_policies_v2", DEFAULT_QUERY), QUERY_ALL]


@pytest.mark.parametrize("check_mode", [False, True], ids=["real", "check"])
def test_default_policy_rename_fails_before_write(api, run_module, check_mode):
    service = api(get_policies_v2=["get_default_mac"])

    result = run_module(sensor_update_policy, {"policy_id": DEFAULT_ID, "name": "renamed"}, check_mode=check_mode)

    assert result["failed"] is True
    assert result["msg"] == "The %s cannot be renamed" % LABEL
    assert service.calls == [("get_policies_v2", {"ids": [DEFAULT_ID]})]


@pytest.mark.parametrize(
    "extra",
    [{"host_groups": []}, {"host_groups": [], "purge_host_groups": True}, {"enabled": True}],
    ids=["no-host-groups", "purge-no-host-groups", "enabled"],
)
def test_default_policy_noop_makes_no_write(api, run_module, extra):
    # The default has no host groups and is always enabled (the API refuses to enable it).
    service = api(query_combined_policies_v2=["query_default_mac"], get_policies_v2=["get_default_mac"])

    result = run_module(sensor_update_policy, dict(DEFAULT_BY_NAME, **extra))

    assert result["changed"] is False
    assert result["sensor_update_policy"]["id"] == DEFAULT_ID
    assert service.calls == [
        ("query_combined_policies_v2", DEFAULT_QUERY), QUERY_ALL, ("get_policies_v2", {"ids": [DEFAULT_ID]}),
    ]


@pytest.mark.parametrize("check_mode", [False, True], ids=["real", "check"])
def test_missing_default_policy_fails_without_create(api, run_module, check_mode):
    service = api(query_combined_policies_v2=["query_by_name_missing"])

    result = run_module(sensor_update_policy, DEFAULT_BY_NAME, check_mode=check_mode)

    assert result["failed"] is True
    assert result["msg"] == "No %s was found for platform 'Mac'" % LABEL
    assert service.calls == [("query_combined_policies_v2", DEFAULT_QUERY)]


def test_default_policy_own_name_with_spaces_is_not_changed(api, run_module):
    # The API refuses any name in an update of a default policy, so the stripped name must match.
    service = api(get_policies_v2=["get_default_mac", "get_default_mac"])

    result = run_module(sensor_update_policy, {"policy_id": DEFAULT_ID, "name": DEFAULT_NAME + " "})

    assert result["changed"] is False
    assert methods(service) == ["get_policies_v2", "get_policies_v2"]


def test_reserved_name_on_other_policy_fails(api, run_module):
    service = api(get_policies_v2=["get_one"])

    result = run_module(sensor_update_policy, {"policy_id": POLICY_ID, "name": DEFAULT_NAME})

    assert result["failed"] is True
    assert result["msg"] == "The name platform_default is reserved for the default policy of each platform"
    assert service.calls == [("get_policies_v2", {"ids": [POLICY_ID]})]


def test_update_default_policy_sends_no_name(api, run_module):
    service = api(
        query_combined_policies_v2=["query_default_mac"],
        update_policies_v2=["update_description"],
        get_policies_v2=["get_default_mac"],
    )

    result = run_module(sensor_update_policy, dict(DEFAULT_BY_NAME, description="changed"))

    assert result["changed"] is True
    # The API refuses any name in an update of a default policy, also its own name.
    assert service.called("update_policies_v2") == [
        {"body": {"resources": [{"id": DEFAULT_ID, "description": "changed"}]}}
    ]
    assert methods(service) == [
        "query_combined_policies_v2", "query_combined_policies_v2", "update_policies_v2", "get_policies_v2", "get_policies_v2",
    ]


UPDATE_DEFAULT_SAME = os.path.join(
    os.path.dirname(__file__), "..", "fixtures", "sensor_update_policy", "update_default_same.json"
)


def test_update_default_policy_with_recorded_response(api, run_module):
    """Replay the recorded 200 of an update of the Mac default policy.

    The recorder writes update_default_same only with FALCON_TEST_DEFAULT_POLICY=1,
    so the test is skipped while the file is missing.
    """
    if not os.path.exists(UPDATE_DEFAULT_SAME):
        pytest.skip("update_default_same.json is not recorded (FALCON_TEST_DEFAULT_POLICY=1)")
    service = api(
        query_combined_policies_v2=["query_default_mac"],
        update_policies_v2=["update_default_same"],
        get_policies_v2=["get_default_mac"],
    )

    result = run_module(sensor_update_policy, dict(DEFAULT_BY_NAME, description="changed"))

    assert result["changed"] is True
    assert result["sensor_update_policy"]["id"] == DEFAULT_ID
    assert service.called("update_policies_v2") == [
        {"body": {"resources": [{"id": DEFAULT_ID, "description": "changed"}]}}
    ]


# The arm64 test policy that the recorder made, after sanitizing.
ARM64_NAME = "ansible-unit-fixture-arm64"
ARM64_ID = "00000000000000000000000000000010"
ARM64_BUILD = "19609|n-1|tagged|12"
ARM64_BUILD_2 = "19508|n-2|tagged|13"


def arm64(build):
    return {"variants": [{"platform": "LinuxArm64", "build": build}]}


def test_create_with_build_arm64_sends_variants(api, run_module):
    service = api(
        query_combined_policies_v2=["query_by_name_missing"],
        create_policies_v2=["create_arm64"],
        get_policies_v2=["get_arm64"],
    )

    result = run_module(
        sensor_update_policy,
        {"name": ARM64_NAME, "platform_name": "Linux", "description": "Fixture policy", "build_arm64": ARM64_BUILD},
    )

    assert result["changed"] is True
    assert result["sensor_update_policy"]["settings"]["variants"][0]["build"] == ARM64_BUILD
    assert service.called("create_policies_v2") == [
        {
            "body": {
                "resources": [
                    {
                        "name": ARM64_NAME,
                        "platform_name": "Linux",
                        "description": "Fixture policy",
                        "settings": arm64(ARM64_BUILD),
                    }
                ]
            }
        }
    ]


def test_update_build_arm64(api, run_module):
    service = api(
        get_policies_v2=["get_arm64", "get_after_arm64"],
        update_policies_v2=["update_arm64"],
    )

    result = run_module(sensor_update_policy, {"policy_id": ARM64_ID, "build_arm64": ARM64_BUILD_2})

    assert result["changed"] is True
    assert result["sensor_update_policy"]["settings"]["variants"][0]["build"] == ARM64_BUILD_2
    assert service.called("update_policies_v2") == [
        {"body": {"resources": [{"id": ARM64_ID, "settings": arm64(ARM64_BUILD_2)}]}}
    ]
    assert methods(service) == ["get_policies_v2", "update_policies_v2", "get_policies_v2", "get_policies_v2"]


@pytest.mark.parametrize(
    "case, build",
    [("get_arm64", ARM64_BUILD), ("get_after_arm64_off", "")],
    ids=["build", "off"],
)
def test_build_arm64_matching_is_not_changed(api, run_module, case, build):
    service = api(get_policies_v2=[case])

    result = run_module(sensor_update_policy, {"policy_id": ARM64_ID, "build_arm64": build})

    assert result["changed"] is False
    assert methods(service) == ["get_policies_v2", "get_policies_v2"]


def test_empty_build_arm64_turns_arm64_off(api, run_module):
    service = api(
        get_policies_v2=["get_arm64", "get_after_arm64_off"],
        update_policies_v2=["update_arm64_off"],
    )

    result = run_module(sensor_update_policy, {"policy_id": ARM64_ID, "build_arm64": ""})

    assert result["changed"] is True
    assert result["sensor_update_policy"]["settings"]["variants"] is None
    assert service.called("update_policies_v2") == [
        {"body": {"resources": [{"id": ARM64_ID, "settings": arm64("")}]}}
    ]


def test_build_arm64_api_error_fails(api, run_module):
    service = api(get_policies_v2=["get_arm64"], update_policies_v2=["update_arm64_bad"])

    # An x86 tagged build is not a valid arm64 build.
    result = run_module(sensor_update_policy, {"policy_id": ARM64_ID, "build_arm64": "19609|n-1|tagged|5"})

    assert result["failed"] is True
    assert result["msg"] == "invalid build 19609|n-1|tagged|5 for platform LinuxArm64"
    assert result["changed"] is True
    assert service.called("update_policies_v2") == [
        {"body": {"resources": [{"id": ARM64_ID, "settings": arm64("19609|n-1|tagged|5")}]}}
    ]
    assert methods(service) == ["get_policies_v2", "update_policies_v2"]


@pytest.mark.parametrize("check_mode", [False, True], ids=["real", "check"])
def test_build_arm64_on_mac_policy_fails_after_read(api, run_module, check_mode):
    service = api(get_policies_v2=["get_default_mac"])

    result = run_module(sensor_update_policy, {"policy_id": DEFAULT_ID, "build_arm64": "19609"}, check_mode=check_mode)

    assert result["failed"] is True
    assert result["msg"] == "Parameter 'build_arm64' is only valid for Linux policies, not 'Mac'"
    assert service.calls == [("get_policies_v2", {"ids": [DEFAULT_ID]})]


ARM64_VIEW = {
    "name": ARM64_NAME,
    "platform_name": "Linux",
    "description": "Fixture policy",
    "enabled": False,
    "build": "",
    "uninstall_protection": "DISABLED",
    "scheduler": {"enabled": False, "schedules": [], "timezone": ""},
}


def test_diff_shows_build_arm64(api, run_module):
    service = api(get_policies_v2=["get_arm64"])

    result = run_module(
        sensor_update_policy,
        {"policy_id": ARM64_ID, "build_arm64": ARM64_BUILD_2, "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["diff"] == {
        "before": dict(ARM64_VIEW, build_arm64=ARM64_BUILD),
        "after": dict(ARM64_VIEW, build_arm64=ARM64_BUILD_2),
    }
    assert methods(service) == ["get_policies_v2"]


def test_build_arm64_no_diff_without_diff_mode(api, run_module):
    api(get_policies_v2=["get_arm64"])

    result = run_module(sensor_update_policy, {"policy_id": ARM64_ID, "build_arm64": ARM64_BUILD_2}, check_mode=True)

    assert result["changed"] is True
    assert "diff" not in result


OTHER_CID = "fedcba0987654321fedcba0987654321"
OTHER_POLICY_ID = "fedcba0987654321fedcba0987654322"


def flight_control_query(fixture, *cids):
    """Return query_default_mac with one default policy for each CID.

    The test tenant has one CID, so the recorder cannot record a Flight
    Control search. Each copy gets its own ID; the first copy with the
    recorded CID keeps the recorded ID.
    """
    page = copy.deepcopy(fixture("sensor_update_policy/query_default_mac"))
    recorded = page["body"]["resources"][0]
    page["body"]["resources"] = []
    for index, cid in enumerate(cids):
        policy = copy.deepcopy(recorded)
        policy["cid"] = cid or recorded["cid"]
        if index:
            policy["id"] = "%s%02d" % (OTHER_POLICY_ID[:-2], index)
        page["body"]["resources"].append(policy)
    return page


def own_ccid(fixture):
    """Return the recorded CCID with the CID of the policy fixtures, upper case as the API sends it.

    The Sanitizer gives the CCID and the policies different fake CIDs.
    """
    response = copy.deepcopy(fixture("sensor_download/ccid"))
    cid = fixture("sensor_update_policy/query_default_mac")["body"]["resources"][0]["cid"]
    response["body"]["resources"] = ["%s-0F" % cid.upper()]
    return response


def with_other_cid(page, index=0):
    """Return a copy of a recorded search page whose policy at index has another CID."""
    page = copy.deepcopy(page)
    page["body"]["resources"][index]["cid"] = OTHER_CID
    return page


def test_flight_control_keeps_policy_of_own_cid(api, fixture, run_module):
    # The other CID's policy comes first, so a module that took the first match would read it.
    page = flight_control_query(fixture, OTHER_CID, None)
    own_id = page["body"]["resources"][1]["id"]
    service = api(query_combined_policies_v2=[page], get_policies_v2=["get_default_mac"])

    result = run_module(sensor_update_policy, DEFAULT_BY_NAME)

    assert result["changed"] is False
    # The search with no filter has one CID, so the module reads no CCID.
    assert service.calls == [
        ("query_combined_policies_v2", DEFAULT_QUERY),
        QUERY_ALL,
        ("get_policies_v2", {"ids": [own_id]}),
    ]


@pytest.mark.parametrize("check_mode", [False, True], ids=["real", "check"])
def test_flight_control_single_match_of_other_cid_creates_own_policy(api, fixture, run_module, check_mode):
    # A name that only a child CID has: the module must create its own policy, not update the child's.
    service = api(
        query_combined_policies_v2=[with_other_cid(fixture("sensor_update_policy/query_by_name"))],
        create_policies_v2=["create"],
        get_policies_v2=["get_one"],
    )

    result = run_module(sensor_update_policy, MATCHING, check_mode=check_mode)

    assert result["changed"] is True
    search = ("query_combined_policies_v2", {"filter": "name.raw:'%s'+platform_name:'Linux'" % NAME, "limit": 500, "offset": 0})
    create = ("create_policies_v2", {"body": {"resources": [dict(
        name=NAME, platform_name="Linux", description="Fixture policy",
        settings={"build": BUILD, "uninstall_protection": "DISABLED", "scheduler": SCHEDULER},
    )]}})
    read = ("get_policies_v2", {"ids": [POLICY_ID]})
    assert service.calls == ([search, QUERY_ALL] if check_mode else [search, QUERY_ALL, create, read, read])


@pytest.mark.parametrize("check_mode", [False, True], ids=["real", "check"])
def test_flight_control_single_match_of_other_cid_is_not_deleted(api, fixture, run_module, check_mode):
    service = api(query_combined_policies_v2=[with_other_cid(fixture("sensor_update_policy/query_by_name"))])

    result = run_module(
        sensor_update_policy, {"name": NAME, "platform_name": "Linux", "state": "absent"}, check_mode=check_mode
    )

    assert result["changed"] is False
    assert methods(service) == ["query_combined_policies_v2", "query_combined_policies_v2"]


def test_flight_control_member_cid_reads_ccid(api, fixture, run_module):
    # With member_cid, the search with no filter also returns the parent's policies.
    page = flight_control_query(fixture, OTHER_CID, None)
    own_id = page["body"]["resources"][1]["id"]
    service = api(
        query_combined_policies_v2=[page, with_other_cid(fixture("sensor_update_policy/query_all"))],
        get_sensor_installer_ccid=[own_ccid(fixture)],
        get_policies_v2=["get_default_mac"],
    )

    result = run_module(sensor_update_policy, DEFAULT_BY_NAME)

    assert result["changed"] is False
    assert service.calls == [
        ("query_combined_policies_v2", DEFAULT_QUERY),
        QUERY_ALL,
        ("get_sensor_installer_ccid", {}),
        ("get_policies_v2", {"ids": [own_id]}),
    ]


def test_flight_control_two_own_policies_fail(api, fixture, run_module):
    service = api(query_combined_policies_v2=[flight_control_query(fixture, None, None, OTHER_CID)])

    result = run_module(sensor_update_policy, DEFAULT_BY_NAME)

    assert result["failed"] is True
    assert result["msg"] == "More than one sensor update policy is named 'platform_default'"
    assert service.calls == [("query_combined_policies_v2", DEFAULT_QUERY), QUERY_ALL]


def test_flight_control_ccid_failure_fails(api, fixture, run_module):
    """The recorder's API client has the Sensor download scope, so the 403 response is a modified copy of the recorded CCID fixture."""
    denied = copy.deepcopy(fixture("sensor_download/ccid"))
    denied["status_code"] = 403
    denied["body"]["resources"] = []
    denied["body"]["errors"] = [{"code": 403, "message": "access denied, authorization failed"}]
    service = api(
        query_combined_policies_v2=[
            flight_control_query(fixture, None, OTHER_CID), with_other_cid(fixture("sensor_update_policy/query_all")),
        ],
        get_sensor_installer_ccid=[denied],
    )

    result = run_module(sensor_update_policy, DEFAULT_BY_NAME, check_mode=True)

    assert result["failed"] is True
    assert result["msg"] == (
        "The policy search returned the policies of more than one CID (Flight Control), and reading the CID "
        "of the credentials failed: access denied, authorization failed. This needs the Sensor download "
        "[READ] API scope."
    )
    assert result["errors"] == denied["body"]["errors"]
    assert methods(service) == [
        "query_combined_policies_v2", "query_combined_policies_v2", "get_sensor_installer_ccid",
    ]


def test_cid_read_failure_fails(api, fixture, run_module):
    # Any error response of the search with no filter stands in here; the bad filter one is recorded.
    service = api(query_combined_policies_v2=["query_default_mac", "query_bad_filter"])

    result = run_module(sensor_update_policy, DEFAULT_BY_NAME)

    assert result["failed"] is True
    assert result["msg"] == "Invalid filter expression supplied"
    assert methods(service) == ["query_combined_policies_v2", "query_combined_policies_v2"]


def test_no_match_makes_no_cid_read(api, run_module):
    service = api(query_combined_policies_v2=["query_by_name_missing"])

    run_module(sensor_update_policy, MATCHING, check_mode=True)

    assert methods(service) == ["query_combined_policies_v2"]


def test_two_matches_of_one_cid_fail_without_ccid_read(api, fixture, run_module):
    service = api(query_combined_policies_v2=[flight_control_query(fixture, None, None)])

    result = run_module(sensor_update_policy, DEFAULT_BY_NAME)

    assert result["failed"] is True
    assert result["msg"] == "More than one sensor update policy is named 'platform_default'"
    assert service.calls == [("query_combined_policies_v2", DEFAULT_QUERY), QUERY_ALL]


@pytest.mark.parametrize("check_mode", [False, True], ids=["real", "check"])
def test_reserved_name_on_other_policy_fails_for_absent(api, run_module, check_mode):
    service = api(get_policies_v2=["get_one"])

    result = run_module(
        sensor_update_policy, {"policy_id": POLICY_ID, "name": DEFAULT_NAME, "state": "absent"}, check_mode=check_mode
    )

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "The name platform_default is reserved for the default policy of each platform"
    assert service.calls == [("get_policies_v2", {"ids": [POLICY_ID]})]
