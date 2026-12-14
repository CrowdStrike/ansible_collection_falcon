# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.modules import host_group

NAME = "ansible-unit-fixture-a"
MIXED_NAME = "Ansible-Unit-Fixture-A"
GROUP_ID = "00000000000000000000000000000001"
HOST_1 = "0000000000000000000000000000000a"
HOST_2 = "0000000000000000000000000000000b"


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches host_group with recorded responses."""

    def make(**responses):
        return falcon_api(
            host_group,
            {
                method: [
                    case if isinstance(case, (dict, Exception)) else fixture("host_group/" + case) for case in cases
                ]
                for method, cases in responses.items()
            },
        )

    return make


@pytest.fixture
def members(fixture):
    """Return the recorded empty member ID page with the given host IDs in it.

    The recorder cannot add a real host to a group, so the tests put the IDs
    in the recorded empty page.
    """

    def make(*host_ids):
        page = copy.deepcopy(fixture("host_group/member_ids_empty"))
        page["body"]["resources"] = list(host_ids)
        page["body"]["meta"]["pagination"]["total"] = len(host_ids)
        return page

    return make


def members_call():
    return ("query_group_members", {"id": GROUP_ID, "limit": 5000, "offset": 0})


def hosts_call(action, *host_ids):
    return (
        "perform_group_action",
        {
            "action_name": "%s-hosts" % action,
            "ids": [GROUP_ID],
            "filter": 'device_id:["%s"]' % '","'.join(host_ids),
        },
    )


def test_present_creates_missing_group(api, run_module):
    service = api(
        query_combined_host_groups=["query_by_name_missing"],
        create_host_groups=["create_static"],
    )

    result = run_module(host_group, {"name": NAME, "description": "Fixture group"})

    assert result["changed"] is True
    assert result["host_group"]["id"] == GROUP_ID
    assert service.called("query_combined_host_groups") == [
        {"filter": "name:'%s'" % NAME, "limit": host_group.NAME_SEARCH_LIMIT, "offset": 0}
    ]
    assert service.called("create_host_groups") == [
        {"name": NAME, "group_type": "static", "description": "Fixture group"}
    ]


def mixed_case_query(fixture):
    """Return query_by_name with the group name in mixed case.

    The API name filter only matches the lowercase form of a name, and the
    response has the name as it was created.
    """
    response = copy.deepcopy(fixture("host_group/query_by_name"))
    response["body"]["resources"][0]["name"] = MIXED_NAME
    return response


@pytest.mark.parametrize("state", ["present", "absent"])
def test_mixed_case_name_is_searched_in_lowercase(falcon_api, fixture, run_module, state):
    service = falcon_api(
        host_group,
        {
            "query_combined_host_groups": [mixed_case_query(fixture)],
            "delete_host_groups": [fixture("host_group/delete")],
        },
    )

    result = run_module(host_group, {"name": MIXED_NAME, "description": "Fixture group", "state": state})

    assert service.called("query_combined_host_groups") == [
        {"filter": "name:'%s'" % NAME, "limit": host_group.NAME_SEARCH_LIMIT, "offset": 0}
    ]
    if state == "present":
        # No create response is given, so a second create fails the test.
        assert result["changed"] is False
        assert result["host_group"]["id"] == GROUP_ID
    else:
        assert result["changed"] is True
        assert service.called("delete_host_groups") == [{"ids": [GROUP_ID]}]


def test_name_with_other_case_updates_the_name(falcon_api, fixture, run_module):
    service = falcon_api(
        host_group,
        {
            "query_combined_host_groups": [mixed_case_query(fixture)],
            "update_host_groups": [fixture("host_group/update_description")],
            "get_host_groups": [fixture("host_group/get_after_update")],
        },
    )

    result = run_module(host_group, {"name": NAME})

    assert result["changed"] is True
    assert service.called("update_host_groups") == [{"id": GROUP_ID, "name": NAME}]


def test_name_search_picks_the_group_with_that_name(api, run_module):
    # query_page1 has the groups '...-a' and '...-b'.
    service = api(query_combined_host_groups=["query_page1"], delete_host_groups=["delete"])

    result = run_module(host_group, {"name": "ansible-unit-fixture-b", "state": "absent"})

    assert result["changed"] is True
    assert service.called("delete_host_groups") == [{"ids": ["00000000000000000000000000000004"]}]


def test_name_search_ignores_groups_with_other_names(api, run_module):
    service = api(query_combined_host_groups=["query_page1", "query_page2"])

    result = run_module(host_group, {"name": "ansible-unit-fixture", "state": "absent"})

    assert result["changed"] is False
    assert "failed" not in result
    # The search reads every page before it decides that no group has the name.
    assert [call["offset"] for call in service.called("query_combined_host_groups")] == [0, 2]


def test_name_search_escapes_quotes(api, run_module):
    service = api(query_combined_host_groups=["query_by_name_missing"])

    run_module(host_group, {"name": "O'Brien \\ Hosts", "state": "absent"})

    assert service.called("query_combined_host_groups")[0]["filter"] == "name:'o\\'brien \\\\ hosts'"


def test_present_creates_dynamic_group_with_rule(api, run_module):
    service = api(
        query_combined_host_groups=["query_by_name_missing"],
        create_host_groups=["create_dynamic"],
    )
    rule = "tags:'SensorGroupingTags/tag1'"

    result = run_module(
        host_group,
        {"name": "ansible-unit-fixture-dynamic", "group_type": "dynamic", "assignment_rule": rule},
    )

    assert result["changed"] is True
    assert result["host_group"]["assignment_rule"] == rule
    assert service.called("create_host_groups")[0]["assignment_rule"] == rule


def test_present_matching_group_is_not_changed(api, run_module):
    # No create or update response is given, so any write call fails the test.
    service = api(query_combined_host_groups=["query_by_name"])

    result = run_module(host_group, {"name": NAME, "description": "Fixture group"})

    assert result["changed"] is False
    assert result["host_group"]["description"] == "Fixture group"
    assert [method for method, _kwargs in service.calls] == ["query_combined_host_groups"]


def test_present_updates_changed_description(api, run_module):
    service = api(
        query_combined_host_groups=["query_by_name"],
        update_host_groups=["update_description"],
        get_host_groups=["get_after_update"],
    )

    result = run_module(host_group, {"name": NAME, "description": "Fixture group, updated"})

    assert result["changed"] is True
    assert result["host_group"]["description"] == "Fixture group, updated"
    assert service.called("update_host_groups") == [
        {"id": GROUP_ID, "name": NAME, "description": "Fixture group, updated"}
    ]


def test_present_by_id_that_does_not_exist_fails(api, run_module):
    api(get_host_groups=["get_missing"])

    result = run_module(host_group, {"group_id": GROUP_ID})

    assert result["failed"] is True
    assert result["msg"] == "Host group with ID '%s' not found" % GROUP_ID


def test_present_duplicate_name_fails_with_api_message(api, run_module):
    # The name search found nothing, but the API reports a duplicate.
    api(
        query_combined_host_groups=["query_by_name_missing"],
        create_host_groups=["create_duplicate"],
    )

    result = run_module(host_group, {"name": NAME})

    assert result["failed"] is True
    assert result["msg"] == "Duplicate group name ansible-unit-fixture-a."


def test_add_hosts_uses_device_id_filter(api, run_module):
    # The old host_action option still works.
    service = api(
        query_combined_host_groups=["query_by_name"],
        query_group_members=["member_ids_empty"],
        perform_group_action=["add_hosts_missing_host"],
    )

    result = run_module(
        host_group, {"name": NAME, "hosts": [HOST_1], "host_action": "add"}
    )

    assert service.calls[1:] == [members_call(), hosts_call("add", HOST_1)]
    # The API returns the group, not the hosts, also for a host that does
    # not exist. The module reports the host IDs that it sent.
    assert result["changed"] is True
    assert result["action_results"] == {"successful_hosts": [HOST_1], "failed_hosts": []}


def test_hosts_adds_only_the_missing_hosts(api, members, run_module):
    service = api(
        query_combined_host_groups=["query_by_name"],
        query_group_members=[members(HOST_1)],
        perform_group_action=["add_hosts_missing_host"],
    )

    result = run_module(host_group, {"name": NAME, "hosts": [HOST_1.upper(), HOST_2], "_ansible_diff": True})

    assert result["changed"] is True
    assert service.calls[1:] == [members_call(), hosts_call("add", HOST_2)]
    assert result["action_results"] == {"successful_hosts": [HOST_2], "failed_hosts": []}
    assert result["diff"]["before"]["hosts"] == [HOST_1]
    assert result["diff"]["after"]["hosts"] == [HOST_1, HOST_2]


@pytest.mark.parametrize("host_action", [None, "add"])
def test_hosts_already_in_group_are_not_changed(api, members, run_module, host_action):
    service = api(query_combined_host_groups=["query_by_name"], query_group_members=[members(HOST_1, HOST_2)])

    args = {"name": NAME, "hosts": [HOST_2, HOST_1], "_ansible_diff": True}
    if host_action:
        args["host_action"] = host_action

    result = run_module(host_group, args)

    assert result["changed"] is False
    assert "diff" not in result
    assert "action_results" not in result
    assert methods(service) == ["query_combined_host_groups", "query_group_members"]


def test_hosts_without_purge_keeps_other_hosts(api, members, run_module):
    service = api(query_combined_host_groups=["query_by_name"], query_group_members=[members(HOST_1, HOST_2)])

    result = run_module(host_group, {"name": NAME, "hosts": [HOST_1]})

    assert result["changed"] is False
    assert methods(service) == ["query_combined_host_groups", "query_group_members"]


def test_purge_hosts_removes_other_hosts(api, members, run_module):
    service = api(
        query_combined_host_groups=["query_by_name"],
        query_group_members=[members(HOST_1, HOST_2)],
        perform_group_action=["remove_hosts_missing_host"],
    )

    result = run_module(host_group, {"name": NAME, "hosts": [HOST_1], "purge_hosts": True, "_ansible_diff": True})

    assert result["changed"] is True
    assert service.calls[1:] == [members_call(), hosts_call("remove", HOST_2)]
    assert result["diff"]["after"]["hosts"] == [HOST_1]


def test_purge_hosts_with_empty_list_removes_all_hosts(api, members, run_module):
    service = api(
        query_combined_host_groups=["query_by_name"],
        query_group_members=[members(HOST_1, HOST_2)],
        perform_group_action=["remove_hosts_missing_host"],
    )

    result = run_module(host_group, {"name": NAME, "hosts": [], "purge_hosts": True})

    assert result["changed"] is True
    assert service.calls[1:] == [members_call(), hosts_call("remove", HOST_1, HOST_2)]


def test_purge_hosts_removes_then_adds(api, members, run_module):
    service = api(
        query_combined_host_groups=["query_by_name"],
        query_group_members=[members(HOST_1)],
        perform_group_action=["remove_hosts_missing_host", "add_hosts_missing_host"],
    )

    result = run_module(host_group, {"name": NAME, "hosts": [HOST_2], "purge_hosts": True})

    assert service.calls[1:] == [members_call(), hosts_call("remove", HOST_1), hosts_call("add", HOST_2)]
    assert result["action_results"]["successful_hosts"] == [HOST_1, HOST_2]


def test_remove_hosts_removes_only_hosts_in_group(api, members, run_module):
    # The old host_action option still works.
    service = api(
        query_combined_host_groups=["query_by_name"],
        query_group_members=[members(HOST_1)],
        perform_group_action=["remove_hosts_missing_host"],
    )

    result = run_module(host_group, {"name": NAME, "hosts": [HOST_1, HOST_2], "host_action": "remove"})

    assert result["changed"] is True
    assert service.calls[1:] == [members_call(), hosts_call("remove", HOST_1)]


def test_remove_hosts_not_in_group_is_not_changed(api, run_module):
    service = api(query_combined_host_groups=["query_by_name"], query_group_members=["member_ids_empty"])

    result = run_module(host_group, {"name": NAME, "hosts": [HOST_1], "host_action": "remove"})

    assert result["changed"] is False
    assert methods(service) == ["query_combined_host_groups", "query_group_members"]


def test_member_read_error_fails_with_api_message(api, run_module):
    api(get_host_groups=["get_one"], query_group_members=["member_ids_missing_group"])

    result = run_module(host_group, {"group_id": GROUP_ID, "hosts": [HOST_1]})

    assert result["failed"] is True
    assert result["msg"] == "Group not found"


def test_host_action_error_fails_and_reports_changed(api, fixture, members, run_module):
    # The API gives no error for a host filter, so the test changes the
    # status of a recorded response. The remove worked, so changed is true.
    error = copy.deepcopy(fixture("host_group/add_hosts_missing_host"))
    error["status_code"] = 500
    error["body"]["errors"] = [{"code": 500, "message": "Internal server error"}]
    service = api(
        query_combined_host_groups=["query_by_name"],
        query_group_members=[members(HOST_1)],
        perform_group_action=["remove_hosts_missing_host", error],
    )

    result = run_module(host_group, {"name": NAME, "hosts": [HOST_2], "purge_hosts": True})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "Internal server error"
    assert result["action_results"] == {"successful_hosts": [HOST_1], "failed_hosts": []}
    assert service.calls[1:] == [members_call(), hosts_call("remove", HOST_1), hosts_call("add", HOST_2)]


def test_host_action_raise_reports_changed(api, run_module):
    service = api(
        query_combined_host_groups=["query_by_name"],
        query_group_members=["member_ids_empty"],
        perform_group_action=[TimeoutError("read timed out")],
    )

    result = run_module(host_group, {"name": NAME, "hosts": [HOST_1]})

    assert result["failed"] is True
    assert result["changed"] is True
    assert service.calls[-1] == hosts_call("add", HOST_1)


def test_new_group_adds_hosts_without_member_read(api, run_module):
    service = api(
        query_combined_host_groups=["query_by_name_missing"],
        create_host_groups=["create_static"],
        perform_group_action=["add_hosts_missing_host"],
    )

    result = run_module(host_group, {"name": NAME, "hosts": [HOST_1], "_ansible_diff": True})

    assert result["changed"] is True
    assert methods(service) == ["query_combined_host_groups", "create_host_groups", "perform_group_action"]
    assert service.calls[2] == hosts_call("add", HOST_1)
    assert result["diff"]["after"]["hosts"] == [HOST_1]


def test_absent_deletes_existing_group(api, run_module):
    service = api(
        query_combined_host_groups=["query_by_name"],
        delete_host_groups=["delete"],
    )

    result = run_module(host_group, {"name": NAME, "state": "absent"})

    assert result["changed"] is True
    assert service.called("delete_host_groups") == [{"ids": [GROUP_ID]}]


def test_absent_missing_group_is_not_changed(api, run_module):
    api(query_combined_host_groups=["query_by_name_missing"])

    result = run_module(host_group, {"name": NAME, "state": "absent"})

    assert result["changed"] is False


def methods(service):
    return [method for method, _kwargs in service.calls]


def test_check_mode_predicts_create_without_writing(api, run_module):
    service = api(query_combined_host_groups=["query_by_name_missing"])

    result = run_module(
        host_group, {"name": NAME, "description": "Fixture group", "_ansible_diff": True}, check_mode=True
    )

    assert result["changed"] is True
    assert result["diff"] == {
        "before": {},
        "after": {"name": NAME, "group_type": "static", "description": "Fixture group"},
    }
    assert methods(service) == ["query_combined_host_groups"]


def test_check_mode_matching_group_is_not_changed(api, run_module):
    service = api(query_combined_host_groups=["query_by_name"])

    result = run_module(
        host_group, {"name": NAME, "description": "Fixture group", "_ansible_diff": True}, check_mode=True
    )

    assert result["changed"] is False
    assert "diff" not in result
    assert result["host_group"]["id"] == GROUP_ID
    assert methods(service) == ["query_combined_host_groups"]


def test_check_mode_predicts_update_without_writing(api, run_module):
    service = api(query_combined_host_groups=["query_by_name"])

    result = run_module(
        host_group,
        {"name": NAME, "description": "Fixture group, updated", "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["diff"] == {
        "before": {"name": NAME, "description": "Fixture group", "group_type": "static"},
        "after": {"name": NAME, "description": "Fixture group, updated", "group_type": "static"},
    }
    assert methods(service) == ["query_combined_host_groups"]


def test_check_mode_predicts_host_action_without_writing(api, run_module):
    service = api(query_combined_host_groups=["query_by_name"], query_group_members=["member_ids_empty"])

    result = run_module(
        host_group,
        {"name": NAME, "hosts": [HOST_1], "host_action": "add", "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["action_results"] == {"successful_hosts": [HOST_1], "failed_hosts": []}
    assert result["diff"]["before"]["hosts"] == []
    assert result["diff"]["after"]["hosts"] == [HOST_1]
    assert methods(service) == ["query_combined_host_groups", "query_group_members"]


def test_check_mode_hosts_in_group_are_not_changed(api, members, run_module):
    service = api(query_combined_host_groups=["query_by_name"], query_group_members=[members(HOST_1)])

    result = run_module(host_group, {"name": NAME, "hosts": [HOST_1]}, check_mode=True)

    assert result["changed"] is False
    assert methods(service) == ["query_combined_host_groups", "query_group_members"]


def test_check_mode_predicts_purge_without_writing(api, members, run_module):
    service = api(query_combined_host_groups=["query_by_name"], query_group_members=[members(HOST_1, HOST_2)])

    result = run_module(
        host_group, {"name": NAME, "hosts": [HOST_1], "purge_hosts": True, "_ansible_diff": True}, check_mode=True
    )

    assert result["changed"] is True
    assert result["action_results"]["successful_hosts"] == [HOST_2]
    assert result["diff"]["after"]["hosts"] == [HOST_1]
    assert methods(service) == ["query_combined_host_groups", "query_group_members"]


def test_check_mode_predicts_delete_without_deleting(api, run_module):
    service = api(query_combined_host_groups=["query_by_name"])

    result = run_module(host_group, {"name": NAME, "state": "absent", "_ansible_diff": True}, check_mode=True)

    assert result["changed"] is True
    assert result["diff"]["before"]["name"] == NAME
    assert result["diff"]["after"] == {}
    assert methods(service) == ["query_combined_host_groups"]


def test_update_diff_shows_before_and_after(api, run_module):
    api(
        query_combined_host_groups=["query_by_name"],
        update_host_groups=["update_description"],
        get_host_groups=["get_after_update"],
    )

    result = run_module(host_group, {"name": NAME, "description": "Fixture group, updated", "_ansible_diff": True})

    assert result["diff"]["before"]["description"] == "Fixture group"
    assert result["diff"]["after"]["description"] == "Fixture group, updated"


def test_create_and_delete_diff(api, run_module):
    api(query_combined_host_groups=["query_by_name_missing"], create_host_groups=["create_static"])

    created = run_module(host_group, {"name": NAME, "_ansible_diff": True})

    assert created["diff"] == {"before": {}, "after": {"name": NAME, "group_type": "static"}}

    api(query_combined_host_groups=["query_by_name"], delete_host_groups=["delete"])

    deleted = run_module(host_group, {"name": NAME, "state": "absent", "_ansible_diff": True})

    assert deleted["diff"]["after"] == {}
    assert deleted["diff"]["before"]["description"] == "Fixture group"


def test_no_diff_without_diff_mode(api, run_module):
    api(
        query_combined_host_groups=["query_by_name"],
        update_host_groups=["update_description"],
        get_host_groups=["get_after_update"],
    )

    result = run_module(host_group, {"name": NAME, "description": "Fixture group, updated"})

    assert result["changed"] is True
    assert "diff" not in result


@pytest.mark.parametrize(
    "args, message",
    [
        ({}, "Either 'name' (for new groups) or 'group_id'"),
        ({"state": "absent"}, "Either 'group_id' or 'name' is required"),
        ({"name": NAME, "group_type": "dynamic"}, "'assignment_rule' is required"),
        ({"name": NAME, "host_action": "add"}, "'hosts' is required"),
        ({"name": NAME, "hosts": [], "host_action": "add"}, "'hosts' is required"),
        ({"name": NAME, "hosts": [" "]}, "'hosts' must not contain an empty ID"),
        (
            {"name": NAME, "hosts": [HOST_1], "host_action": "add", "purge_hosts": True},
            "mutually exclusive: purge_hosts, host_action",
        ),
    ],
    ids=["no-name", "absent-no-name", "dynamic-no-rule", "action-no-hosts", "action-empty-hosts", "empty-host",
         "purge-and-action"],
)
def test_invalid_arguments_fail_before_api_calls(api, run_module, args, message):
    service = api()

    result = run_module(host_group, args)

    assert result["failed"] is True
    assert message in result["msg"]
    assert service.calls == []


def test_old_option_name_host_group_still_works(api, run_module):
    service = api(get_host_groups=["get_one"])

    result = run_module(host_group, {"host_group": GROUP_ID})

    assert result["changed"] is False
    assert result["host_group"]["id"] == GROUP_ID
    assert service.called("get_host_groups") == [{"ids": [GROUP_ID]}]
