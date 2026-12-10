# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest
from ansible.module_utils.basic import missing_required_lib

from ansible_collections.crowdstrike.falcon.plugins.modules import sensor_visibility_exclusion as sve
from ansible_collections.crowdstrike.falcon.plugins.module_utils import exclusion_utils

# The values that record_sensor_visibility_exclusion() used for its throwaway exclusions.
FOLDER = "/tmp/ansible-unit-fixture-sve"
VALUE_A = FOLDER + "/a/*"
CRUD_VALUE = FOLDER + "/crud/*"
CRUD2_VALUE = FOLDER + "/crud2/*"
DESC_VALUE = FOLDER + "/desc/*"
GLOBAL_VALUE = FOLDER + "/global/*"
MISSING_VALUE = FOLDER + "/none/*"
# The fake IDs that the Sanitizer gave them.
A_ID = "00000000000000000000000000000001"
HG = "00000000000000000000000000000003"
HG2 = "00000000000000000000000000000017"
CRUD_ID = "00000000000000000000000000000012"
GLOBAL_ID = "00000000000000000000000000000018"
# The ID that does not exist ("f" * 32 in the recorder), after sanitizing.
MISSING_ID = "00000000000000000000000000000009"
# An ID with hex letters, as the API returns them: lower case.
LETTERS_ID = "abcdef1234567890abcdef1234567890"

ERROR_MSG = "An error occurred while managing the sensor visibility exclusion: "
CLASH_MSG = "exact pattern %s or another equivalent pattern already exists"

SEARCH_A = ("query_exclusions", {"filter": "value:'%s'" % VALUE_A, "limit": 500})
GET_A = ("get_exclusions", {"ids": [A_ID]})
GET_CRUD = ("get_exclusions", {"ids": [CRUD_ID]})


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches the module with recorded responses."""

    def make(**responses):
        return falcon_api(
            sve,
            {
                method: [
                    case if isinstance(case, (dict, Exception)) else fixture("sensor_visibility_exclusion/" + case)
                    for case in cases
                ]
                for method, cases in responses.items()
            },
        )

    return make


def search(value):
    """Return the search call that the module makes for a value."""
    return ("query_exclusions", {"filter": "value:'%s'" % value, "limit": 500})


def resource(fixture, case):
    return fixture("sensor_visibility_exclusion/" + case)["body"]["resources"][0]


def as_get(fixture, case):
    """Return a recorded write response of the CRUD exclusion as a get response.

    The recorder made one exclusion and changed it step by step; each create
    or update response holds the whole object after that step, as a get of
    the same ID returns it (crud_update_descendant_on and crud_get_descendant
    show this). Only the method and the status change.
    """
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/" + case))
    response["method"] = "get_exclusions"
    response["status_code"] = 200
    return response


def status_without_errors(fixture, case, status=500):
    """Return a recorded response with another status and errors: [].

    The tenant cannot give a 500 with no errors on demand, so this copies a
    recorded response and changes only the status and the errors.
    """
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/" + case))
    response["status_code"] = status
    response["body"]["errors"] = []
    return response


def view(value, host_groups, applied_globally=False, descendant=False):
    return {
        "value": value,
        "host_groups": host_groups,
        "applied_globally": applied_globally,
        "is_descendant_process": descendant,
    }


# Create


def test_create_on_host_groups(api, fixture, run_module):
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create"])

    result = run_module(sve, {"value": CRUD_VALUE, "host_groups": [HG], "comment": "Fixture"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert result["sensor_visibility_exclusion"] == resource(fixture, "crud_create")
    assert "diff" not in result
    assert service.calls == [
        search(CRUD_VALUE),
        ("create_exclusions", {"body": {"value": CRUD_VALUE, "groups": [HG], "comment": "Fixture"}}),
    ]


def test_create_with_descendant(api, fixture, run_module):
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create_descendant"])

    result = run_module(sve, {"value": DESC_VALUE, "host_groups": [HG], "is_descendant_process": True})

    assert result["changed"] is True
    assert result["sensor_visibility_exclusion"] == resource(fixture, "crud_create_descendant")
    assert result["sensor_visibility_exclusion"]["is_descendant_process"] is True
    assert service.calls == [
        search(DESC_VALUE),
        ("create_exclusions", {"body": {"value": DESC_VALUE, "groups": [HG], "is_descendant_process": True}}),
    ]


def test_create_sends_group_ids_in_lower_case(api, run_module):
    """Send group IDs stripped and in lower case.

    The API stores an upper-case group ID as an empty group. The fake IDs of
    the fixtures are only digits, so this uses an ID with hex letters.
    """
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create"])

    run_module(sve, {"value": CRUD_VALUE, "host_groups": [" %s " % LETTERS_ID.upper()]})

    assert service.called("create_exclusions") == [{"body": {"value": CRUD_VALUE, "groups": [LETTERS_ID]}}]


def test_update_sends_group_ids_in_lower_case(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_create")], update_exclusions=["crud_update_groups_purge"])

    run_module(sve, {
        "sensor_visibility_exclusion_id": CRUD_ID,
        "host_groups": [LETTERS_ID.upper()],
        "purge_host_groups": True,
    })

    assert service.called("update_exclusions") == [{"body": {"id": CRUD_ID, "groups": [LETTERS_ID]}}]


def test_create_descendant_false_not_sent(api, run_module):
    # The API stores false and not set the same way.
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create"])

    run_module(sve, {"value": CRUD_VALUE, "host_groups": [HG], "is_descendant_process": False})

    assert service.called("create_exclusions") == [{"body": {"value": CRUD_VALUE, "groups": [HG]}}]


def test_create_global(api, fixture, run_module):
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create_global"])

    result = run_module(sve, {"value": GLOBAL_VALUE, "apply_globally": True})

    assert result["changed"] is True
    assert result["sensor_visibility_exclusion"] == resource(fixture, "crud_create_global")
    assert result["sensor_visibility_exclusion"]["applied_globally"] is True
    assert service.calls == [
        search(GLOBAL_VALUE),
        ("create_exclusions", {"body": {"value": GLOBAL_VALUE, "groups": ["all"]}}),
    ]


def test_create_check_mode(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"])

    result = run_module(
        sve, {"value": CRUD_VALUE, "host_groups": [HG], "_ansible_diff": True}, check_mode=True,
    )

    assert result["changed"] is True
    assert result["sensor_visibility_exclusion"] == {
        "value": CRUD_VALUE, "applied_globally": False, "groups": [{"id": HG}],
    }
    assert result["diff"] == {"before": {}, "after": view(CRUD_VALUE, [HG])}
    assert service.calls == [search(CRUD_VALUE)]


def test_create_descendant_check_mode(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"])

    result = run_module(
        sve,
        {"value": DESC_VALUE, "host_groups": [HG], "is_descendant_process": True, "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["sensor_visibility_exclusion"] == {
        "value": DESC_VALUE, "applied_globally": False, "groups": [{"id": HG}], "is_descendant_process": True,
    }
    assert result["diff"]["after"] == view(DESC_VALUE, [HG], descendant=True)
    assert service.calls == [search(DESC_VALUE)]


def test_create_global_check_mode(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"])

    result = run_module(sve, {"value": GLOBAL_VALUE, "apply_globally": True, "_ansible_diff": True}, check_mode=True)

    assert result["changed"] is True
    assert result["diff"]["after"] == view(GLOBAL_VALUE, [], True)
    assert service.calls == [search(GLOBAL_VALUE)]


def test_host_group_repeats_sent_once(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create"])

    run_module(sve, {"value": CRUD_VALUE, "host_groups": [HG, " %s " % HG]})

    assert service.called("create_exclusions") == [{"body": {"value": CRUD_VALUE, "groups": [HG]}}]


def test_create_needs_groups_or_global(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"])

    result = run_module(sve, {"value": CRUD_VALUE})

    assert result["failed"] is True
    assert result["msg"] == "Creating a sensor visibility exclusion needs 'host_groups' or 'apply_globally: true'"
    assert result["changed"] is False
    assert service.calls == [search(CRUD_VALUE)]


def test_create_duplicate_fails_changed(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create_duplicate"])

    result = run_module(sve, {"value": CRUD_VALUE, "host_groups": [HG]})

    assert result["failed"] is True
    assert result["msg"] == CLASH_MSG % CRUD_VALUE
    assert result["changed"] is True
    assert service.calls == [
        search(CRUD_VALUE),
        ("create_exclusions", {"body": {"value": CRUD_VALUE, "groups": [HG]}}),
    ]


def test_create_missing_group_fails_changed(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create_missing_group"])

    result = run_module(sve, {"value": FOLDER + "/nogroup/*", "host_groups": [MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "groups: one or more groups not found."
    assert result["changed"] is True
    assert service.called("create_exclusions") == [
        {"body": {"value": FOLDER + "/nogroup/*", "groups": [MISSING_ID]}},
    ]


def test_create_exception_reports_changed(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=[Exception("timed out")])

    result = run_module(sve, {"value": CRUD_VALUE, "host_groups": [HG]})

    assert result["failed"] is True
    assert result["msg"] == ERROR_MSG + "timed out"
    assert result["changed"] is True
    assert [method for method, _kwargs in service.calls] == ["query_exclusions", "create_exclusions"]


# No change


def test_present_no_change(api, fixture, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(sve, {
        "value": VALUE_A, "host_groups": [HG], "is_descendant_process": False, "_ansible_diff": True,
    })

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert result["sensor_visibility_exclusion"] == resource(fixture, "get_one")
    assert "diff" not in result
    assert service.calls == [SEARCH_A, GET_A]


def test_descendant_on_already_no_change(api, fixture, run_module):
    service = api(get_exclusions=["crud_get_descendant"])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "is_descendant_process": True})

    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_comment_alone_is_not_a_change(api, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(sve, {"value": VALUE_A, "host_groups": [HG], "comment": "Another comment"})

    assert result["changed"] is False
    assert service.calls == [SEARCH_A, GET_A]


def test_value_by_name_is_not_an_update(api, run_module):
    # Without an ID the value is the key, so it is never sent as a change.
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(sve, {"value": VALUE_A})

    assert result["changed"] is False
    assert service.calls == [SEARCH_A, GET_A]


def test_apply_globally_false_no_change(api, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(sve, {"value": VALUE_A, "apply_globally": False})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [SEARCH_A, GET_A]


def test_global_already_no_change(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_update_global")])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "apply_globally": True})

    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_host_group_ids_normalized(api, fixture, run_module):
    """Compare group IDs stripped, in lower case and as a set.

    The fake IDs of the fixtures are only digits, so their upper case form is
    the same string. This puts an ID with hex letters in the current groups.
    """
    current = as_get(fixture, "crud_create")
    current["body"]["resources"][0]["groups"][0]["id"] = LETTERS_ID
    service = api(get_exclusions=[current])

    result = run_module(sve, {
        "sensor_visibility_exclusion_id": CRUD_ID,
        "host_groups": [LETTERS_ID.upper(), " %s " % LETTERS_ID],
        "purge_host_groups": True,
    })

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_id_lowercased(api, fixture, run_module):
    """Send the ID stripped and in lower case.

    The fake IDs are only digits, so this puts an ID with hex letters in the
    recorded get_one response.
    """
    current = copy.deepcopy(fixture("sensor_visibility_exclusion/get_one"))
    current["body"]["resources"][0]["id"] = LETTERS_ID
    service = api(get_exclusions=[current])

    result = run_module(sve, {"sensor_visibility_exclusion_id": " %s " % LETTERS_ID.upper()})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [("get_exclusions", {"ids": [LETTERS_ID]})]


# Update


def test_update_value_by_id(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_create")], update_exclusions=["crud_update_value"])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "value": CRUD2_VALUE, "comment": "Fixture"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert result["sensor_visibility_exclusion"] == resource(fixture, "crud_update_value")
    assert "diff" not in result
    # No flag change, so no read after the update.
    assert service.calls == [
        GET_CRUD,
        ("update_exclusions", {"body": {"id": CRUD_ID, "value": CRUD2_VALUE, "comment": "Fixture"}}),
    ]


def test_diff_on_update(api, fixture, run_module):
    api(get_exclusions=[as_get(fixture, "crud_create")], update_exclusions=["crud_update_value"])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "value": CRUD2_VALUE, "_ansible_diff": True})

    assert result["diff"] == {"before": view(CRUD_VALUE, [HG]), "after": view(CRUD2_VALUE, [HG])}


def test_update_descendant_on(api, fixture, run_module):
    # The update response has the flag (recorded), so no read after the write.
    service = api(
        get_exclusions=[as_get(fixture, "crud_update_value")],
        update_exclusions=["crud_update_descendant_on"],
    )

    result = run_module(sve, {
        "sensor_visibility_exclusion_id": CRUD_ID, "is_descendant_process": True, "_ansible_diff": True,
    })

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert result["sensor_visibility_exclusion"] == resource(fixture, "crud_update_descendant_on")
    assert result["sensor_visibility_exclusion"]["is_descendant_process"] is True
    assert result["diff"] == {
        "before": view(CRUD2_VALUE, [HG]),
        "after": view(CRUD2_VALUE, [HG], descendant=True),
    }
    assert service.calls == [
        GET_CRUD,
        ("update_exclusions", {"body": {"id": CRUD_ID, "is_descendant_process": True}}),
    ]


def test_update_descendant_off(api, fixture, run_module):
    service = api(
        get_exclusions=["crud_get_descendant"],
        update_exclusions=["crud_update_descendant_off"],
    )

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "is_descendant_process": False})

    assert result["changed"] is True
    assert "is_descendant_process" not in result["sensor_visibility_exclusion"]
    assert service.calls == [
        GET_CRUD,
        ("update_exclusions", {"body": {"id": CRUD_ID, "is_descendant_process": False}}),
    ]


def test_update_descendant_check_mode(api, fixture, run_module):
    service = api(get_exclusions=["crud_get_descendant"])

    result = run_module(
        sve,
        {"sensor_visibility_exclusion_id": CRUD_ID, "is_descendant_process": False, "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["diff"]["after"] == view(CRUD2_VALUE, [HG])
    assert service.calls == [GET_CRUD]


def test_no_diff_without_diff_mode(api, fixture, run_module):
    api(get_exclusions=[as_get(fixture, "crud_create")], update_exclusions=["crud_update_value"])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "value": CRUD2_VALUE})

    assert result["changed"] is True
    assert "diff" not in result


def test_update_check_mode(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_update_value")])

    result = run_module(
        sve,
        {"sensor_visibility_exclusion_id": CRUD_ID, "host_groups": [HG2], "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["sensor_visibility_exclusion"] == resource(fixture, "crud_update_value")
    assert result["diff"]["after"] == view(CRUD2_VALUE, [HG, HG2])
    assert service.calls == [GET_CRUD]


def test_add_host_group_keeps_current(api, fixture, run_module):
    service = api(
        get_exclusions=[as_get(fixture, "crud_update_descendant_off")], update_exclusions=["crud_update_groups"],
    )

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "host_groups": [HG2]})

    assert result["changed"] is True
    assert result["sensor_visibility_exclusion"] == resource(fixture, "crud_update_groups")
    # The API replaces the list, so the module sends the current groups too.
    assert service.calls == [GET_CRUD, ("update_exclusions", {"body": {"id": CRUD_ID, "groups": [HG, HG2]}})]


def test_purge_host_groups(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_update_groups")], update_exclusions=["crud_update_groups_purge"])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "host_groups": [HG2], "purge_host_groups": True})

    assert result["changed"] is True
    assert result["sensor_visibility_exclusion"] == resource(fixture, "crud_update_groups_purge")
    assert service.calls == [GET_CRUD, ("update_exclusions", {"body": {"id": CRUD_ID, "groups": [HG2]}})]


def test_update_to_global(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_update_groups_purge")], update_exclusions=["crud_update_global"])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "apply_globally": True, "_ansible_diff": True})

    assert result["changed"] is True
    assert result["sensor_visibility_exclusion"] == resource(fixture, "crud_update_global")
    assert result["diff"]["after"] == view(CRUD2_VALUE, [], True)
    assert service.calls == [GET_CRUD, ("update_exclusions", {"body": {"id": CRUD_ID, "groups": ["all"]}})]


def test_from_global_needs_purge(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_update_global")])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "host_groups": [HG]})

    assert result["failed"] is True
    assert result["msg"] == exclusion_utils.GLOBAL_CURRENT_MSG
    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_apply_globally_false_needs_groups(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_update_global")])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "apply_globally": False})

    assert result["failed"] is True
    assert result["msg"] == exclusion_utils.GLOBAL_CURRENT_MSG
    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_from_global_purge_without_apply_globally_false_fails(api, fixture, run_module):
    # Leaving global needs apply_globally: false as well as purge.
    service = api(get_exclusions=[as_get(fixture, "crud_update_global")])

    result = run_module(sve, {
        "sensor_visibility_exclusion_id": CRUD_ID, "host_groups": [HG], "purge_host_groups": True,
    })

    assert result["failed"] is True
    assert result["msg"] == exclusion_utils.GLOBAL_CURRENT_MSG
    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_update_from_global(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_update_global")], update_exclusions=["crud_update_from_global"])

    result = run_module(sve, {
        "sensor_visibility_exclusion_id": CRUD_ID, "apply_globally": False, "host_groups": [HG],
        "purge_host_groups": True,
    })

    assert result["changed"] is True
    assert result["sensor_visibility_exclusion"] == resource(fixture, "crud_update_from_global")
    assert service.calls == [GET_CRUD, ("update_exclusions", {"body": {"id": CRUD_ID, "groups": [HG]}})]


def test_update_value_clash_fails_changed(api, fixture, run_module):
    service = api(
        get_exclusions=[as_get(fixture, "crud_update_from_global")], update_exclusions=["crud_update_value_clash"],
    )

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "value": VALUE_A})

    assert result["failed"] is True
    assert result["msg"] == CLASH_MSG % VALUE_A
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("update_exclusions", {"body": {"id": CRUD_ID, "value": VALUE_A}})]


def test_update_deleted_before_write_fails_changed(api, fixture, run_module):
    # The exclusion is deleted between the get and the update.
    service = api(
        get_exclusions=[as_get(fixture, "crud_update_from_global")], update_exclusions=["crud_update_missing"]
    )

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "value": FOLDER + "/m/*"})

    assert result["failed"] is True
    assert result["msg"] == "No resource found with ID %s" % MISSING_ID
    assert result["changed"] is True
    assert service.calls == [
        GET_CRUD,
        ("update_exclusions", {"body": {"id": CRUD_ID, "value": FOLDER + "/m/*"}}),
    ]


def test_write_exception_reports_changed(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_create")], update_exclusions=[Exception("timed out")])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "is_descendant_process": True})

    assert result["failed"] is True
    assert result["msg"] == ERROR_MSG + "timed out"
    assert result["changed"] is True
    assert [method for method, _kwargs in service.calls] == ["get_exclusions", "update_exclusions"]


def test_changed_does_not_leak_between_runs(api, run_module):
    api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create"])
    first = run_module(sve, {"value": CRUD_VALUE, "host_groups": [HG]})
    assert first["changed"] is True

    api(query_exclusions=[Exception("connection reset")])
    second = run_module(sve, {"value": CRUD_VALUE, "state": "absent"})

    assert second["failed"] is True
    assert second["msg"] == ERROR_MSG + "connection reset"
    assert second["changed"] is False


# Lookup errors


def test_present_missing_id_fails(api, run_module):
    service = api(get_exclusions=["get_missing"])

    result = run_module(sve, {"sensor_visibility_exclusion_id": MISSING_ID, "is_descendant_process": True})

    assert result["failed"] is True
    assert result["msg"] == "Sensor visibility exclusion not found: %s" % MISSING_ID
    assert result["changed"] is False
    assert service.calls == [("get_exclusions", {"ids": [MISSING_ID]})]


def test_query_error_fails(api, run_module):
    service = api(query_exclusions=["query_bad_filter"])

    result = run_module(sve, {"value": VALUE_A, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "Invalid filter expression supplied"
    assert result["changed"] is False
    assert result["errors"] == [{"code": 400, "message": "Invalid filter expression supplied"}]
    assert service.calls == [SEARCH_A]


def test_get_by_id_error_fails(api, fixture, run_module):
    service = api(get_exclusions=[status_without_errors(fixture, "get_one")])

    result = run_module(sve, {"sensor_visibility_exclusion_id": A_ID})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while managing the sensor visibility exclusion"
    assert result["changed"] is False
    assert service.calls == [GET_A]


def test_get_after_search_error_fails(api, fixture, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=[status_without_errors(fixture, "get_one")])

    result = run_module(sve, {"value": VALUE_A})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while managing the sensor visibility exclusion"
    assert result["changed"] is False
    assert service.calls == [SEARCH_A, GET_A]


def search_a_with_deleted_id(fixture):
    """Return the search for VALUE_A with one more ID, of an exclusion deleted since.

    The tenant cannot delete an exclusion between the two calls of one module
    run, so this adds the missing ID of get_one_missing to a recorded search.
    """
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/query_by_value"))
    response["body"]["resources"].append(MISSING_ID)
    response["body"]["meta"]["pagination"]["total"] = 2
    return response


def test_value_deleted_between_search_and_get(api, fixture, run_module):
    # A 404 that names the missing ID keeps the exclusions that were found.
    service = api(
        query_exclusions=[search_a_with_deleted_id(fixture)],
        get_exclusions=["get_one_missing"],
        delete_exclusions=["crud_delete"],
    )

    result = run_module(sve, {"value": VALUE_A, "state": "absent"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert service.calls == [
        SEARCH_A,
        ("get_exclusions", {"ids": [A_ID, MISSING_ID]}),
        ("delete_exclusions", {"ids": [A_ID]}),
    ]


def test_value_deleted_before_get_is_absent(api, run_module):
    # The only exclusion of the search was deleted before the get: nothing to delete.
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_missing"])

    result = run_module(sve, {"value": VALUE_A, "state": "absent"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [SEARCH_A, GET_A]


def test_value_get_404_without_ids_fails(api, fixture, run_module):
    """Only a 404 that names each missing ID means "deleted meanwhile".

    The tenant gives the ID in each 404 error, so this copies get_missing
    and removes the ID.
    """
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/get_missing"))
    for err in response["body"]["errors"]:
        err.pop("id")
    service = api(query_exclusions=["query_by_value"], get_exclusions=[response])

    result = run_module(sve, {"value": VALUE_A, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "Not Found"
    assert result["changed"] is False
    assert service.calls == [SEARCH_A, GET_A]


def test_value_guard_drops_other_values(api, run_module):
    """Keep only the exact value from the get.

    The API filter is exact already; the fake returns the recorded search for
    any filter, so a value of another case reaches the guard.
    """
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(sve, {"value": VALUE_A.upper(), "state": "absent"})

    assert result["changed"] is False
    assert service.calls == [search(VALUE_A.upper()), GET_A]


def test_value_matches_twice_fails(api, fixture, run_module):
    """Fail when two exclusions have the value.

    The API keeps values unique, so the tenant cannot give this. This copies
    get_several and sets every value to VALUE_A.
    """
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/get_several"))
    for item in response["body"]["resources"]:
        item["value"] = VALUE_A
    service = api(query_exclusions=["query_by_value"], get_exclusions=[response])

    result = run_module(sve, {"value": VALUE_A, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "More than one sensor visibility exclusion has the value %s" % VALUE_A
    assert result["changed"] is False
    assert service.calls == [SEARCH_A, GET_A]


def test_read_exception_reports_unchanged(api, run_module):
    service = api(query_exclusions=[Exception("boom")])

    result = run_module(sve, {"value": VALUE_A})

    assert result["failed"] is True
    assert result["msg"] == ERROR_MSG + "boom"
    assert result["changed"] is False
    assert service.calls == [SEARCH_A]


# Delete


def test_absent_by_value(api, run_module):
    service = api(
        query_exclusions=["crud_query_by_value"],
        get_exclusions=["crud_get_after"],
        delete_exclusions=["crud_delete"],
    )

    result = run_module(sve, {"value": CRUD2_VALUE, "state": "absent", "_ansible_diff": True})

    assert result["changed"] is True
    assert "sensor_visibility_exclusion" not in result
    assert result["diff"] == {"before": view(CRUD2_VALUE, [HG]), "after": {}}
    assert service.calls == [search(CRUD2_VALUE), GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


def test_absent_with_comment(api, run_module):
    service = api(get_exclusions=["crud_get_after"], delete_exclusions=["crud_delete"])

    result = run_module(sve, {
        "sensor_visibility_exclusion_id": CRUD_ID, "state": "absent", "comment": "Fixture delete",
    })

    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID], "comment": "Fixture delete"})]


def test_absent_by_id_ignores_value(api, run_module):
    service = api(get_exclusions=["crud_get_after"], delete_exclusions=["crud_delete"])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "value": "/other/*", "state": "absent"})

    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


def test_absent_global(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_create_global")], delete_exclusions=["crud_delete_global"])

    result = run_module(sve, {"sensor_visibility_exclusion_id": GLOBAL_ID, "state": "absent"})

    assert result["changed"] is True
    assert service.calls == [("get_exclusions", {"ids": [GLOBAL_ID]}), ("delete_exclusions", {"ids": [GLOBAL_ID]})]


def test_absent_check_mode(api, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(sve, {"value": VALUE_A, "state": "absent", "_ansible_diff": True}, check_mode=True)

    assert result["changed"] is True
    assert result["diff"] == {"before": view(VALUE_A, [HG]), "after": {}}
    assert service.calls == [SEARCH_A, GET_A]


def test_deleted_before_delete_is_no_change(api, run_module):
    # Another run, or a host group deletion, deleted the exclusion after the get.
    service = api(get_exclusions=["crud_get_after"], delete_exclusions=["crud_delete_missing"])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "state": "absent", "_ansible_diff": True})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert "diff" not in result
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


def test_delete_404_without_errors_fails_changed(api, fixture, run_module):
    # Only a 404 whose errors say "not found" means "already deleted".
    service = api(
        get_exclusions=["crud_get_after"],
        delete_exclusions=[status_without_errors(fixture, "crud_delete_missing", status=404)],
    )

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 404 while managing the sensor visibility exclusion"
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


def test_delete_exception_reports_changed(api, run_module):
    service = api(get_exclusions=["crud_get_after"], delete_exclusions=[Exception("timed out")])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == ERROR_MSG + "timed out"
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


def test_get_by_id_ignores_another_id(api, fixture, run_module):
    """Delete nothing when the get returns an exclusion with another ID.

    The tenant returns only the IDs that it was asked for, so this copies
    crud_get_after and changes the ID.
    """
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/crud_get_after"))
    response["body"]["resources"][0]["id"] = A_ID
    service = api(get_exclusions=[response])

    result = run_module(sve, {"sensor_visibility_exclusion_id": CRUD_ID, "state": "absent"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


@pytest.mark.parametrize(
    "args",
    [
        {"host_groups": []},
        {"host_groups": ["all"]},
        {"host_groups": [HG], "apply_globally": True},
    ],
)
def test_absent_ignores_create_options(api, run_module, args):
    service = api(get_exclusions=["crud_get_after"], delete_exclusions=["crud_delete"])

    result = run_module(sve, dict(args, sensor_visibility_exclusion_id=CRUD_ID, state="absent"))

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


def test_absent_missing_id_no_change(api, run_module):
    service = api(get_exclusions=["get_missing"])

    result = run_module(sve, {"sensor_visibility_exclusion_id": MISSING_ID, "state": "absent"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [("get_exclusions", {"ids": [MISSING_ID]})]


def test_absent_not_found(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"])

    result = run_module(sve, {"value": MISSING_VALUE, "state": "absent"})

    assert result["changed"] is False
    assert service.calls == [search(MISSING_VALUE)]


# Arguments


@pytest.mark.parametrize(
    "args, msg",
    [
        ({"value": " "}, "Parameter 'value' must not be empty"),
        ({"sensor_visibility_exclusion_id": " "}, "Parameter 'sensor_visibility_exclusion_id' must not be empty"),
        ({"value": VALUE_A, "host_groups": []}, exclusion_utils.EMPTY_GROUPS_MSG),
        ({"value": VALUE_A, "host_groups": [HG, " "]}, "Parameter 'host_groups' must not contain an empty ID"),
        (
            {"value": VALUE_A, "host_groups": [HG, " ALL "]},
            "Parameter 'host_groups' must not contain 'all'; use apply_globally to apply the exclusion to all hosts",
        ),
        (
            {"value": VALUE_A, "host_groups": [HG], "apply_globally": True},
            "Parameters 'apply_globally: true' and 'host_groups' are mutually exclusive",
        ),
        ({"state": "absent"}, "one of the following is required: value, sensor_visibility_exclusion_id"),
    ],
)
def test_invalid_arguments(api, run_module, args, msg):
    service = api()

    result = run_module(sve, args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []


def test_missing_falconpy_fails(api, run_module, monkeypatch):
    monkeypatch.setattr(sve, "HAS_FALCONPY", False)
    monkeypatch.setattr(sve, "FALCONPY_IMPORT_ERROR", "ImportError: falconpy")
    service = api()

    result = run_module(sve, {"value": VALUE_A})

    assert result["failed"] is True
    assert result["msg"] == missing_required_lib("falconpy")
    assert service.calls == []
