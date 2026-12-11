# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Tests of the ml_exclusion module that only this type has.

The tests that are the same for both exclusion types are in
test_exclusion_modules.py.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.modules import ml_exclusion
from ansible_collections.crowdstrike.falcon.plugins.module_utils import exclusion_utils
from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils

# The values that record_ml_exclusion() used for its throwaway exclusions.
FOLDER = "/tmp/ansible-unit-fixture-mle"
VALUE_A = FOLDER + "/a/*"
CRUD_VALUE = FOLDER + "/crud/*"
CRUD2_VALUE = FOLDER + "/crud2/*"
GLOBAL_VALUE = FOLDER + "/global/*"
# The fake IDs that the Sanitizer gave them.
A_ID = "00000000000000000000000000000001"
HG = "00000000000000000000000000000003"
HG2 = "00000000000000000000000000000014"
CRUD_ID = "00000000000000000000000000000012"
# The ID that does not exist ("f" * 32 in the recorder), after sanitizing.
MISSING_ID = "00000000000000000000000000000009"

SEARCH_A = ("query_exclusions", {"filter": "value:'%s'" % VALUE_A, "limit": 500})
GET_A = ("get_exclusions", {"ids": [A_ID]})
GET_CRUD = ("get_exclusions", {"ids": [CRUD_ID]})
# get_one_missing asks for A_ID and an ID that does not exist.
DELETED_ID = "00000000000000000000000000000009"


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches ml_exclusion with recorded responses."""

    def make(**responses):
        return falcon_api(
            exclusion_utils,
            {
                method: [
                    case if isinstance(case, (dict, Exception)) else fixture("ml_exclusion/" + case)
                    for case in cases
                ]
                for method, cases in responses.items()
            },
        )

    return make


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The read retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


def search(value):
    """Return the search call that the module makes for a value."""
    return ("query_exclusions", {"filter": "value:'%s'" % value, "limit": 500})


def resource(fixture, case):
    return fixture("ml_exclusion/" + case)["body"]["resources"][0]


def as_get(fixture, case):
    """Return a recorded write response of the CRUD exclusion as a get response.

    The recorder made one exclusion and changed it step by step; each create
    or update response holds the whole object after that step, as a get of
    the same ID returns it. This saves a get call for each step. Only the
    method and the status change.
    """
    response = copy.deepcopy(fixture("ml_exclusion/" + case))
    response["method"] = "get_exclusions"
    response["status_code"] = 200
    return response


def status_without_errors(fixture, case, status=500):
    """Return a recorded response with another status and errors: [].

    The tenant cannot give a 500 with no errors on demand, so this copies a
    recorded response and changes only the status and the errors.
    """
    response = copy.deepcopy(fixture("ml_exclusion/" + case))
    response["status_code"] = status
    response["body"]["errors"] = []
    return response


def view(value, excluded_from, host_groups, applied_globally=False):
    return {
        "value": value,
        "excluded_from": excluded_from,
        "host_groups": host_groups,
        "applied_globally": applied_globally,
    }


# Create


def test_create_on_host_groups(api, fixture, run_module):
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create"])

    result = run_module(ml_exclusion, {
        "value": CRUD_VALUE, "excluded_from": ["blocking"], "host_groups": [HG], "comment": "Fixture",
    })

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert result["ml_exclusion"] == resource(fixture, "crud_create")
    assert "diff" not in result
    assert service.calls == [
        search(CRUD_VALUE),
        ("create_exclusions", {"body": {
            "value": CRUD_VALUE, "excluded_from": ["blocking"], "groups": [HG], "comment": "Fixture",
        }}),
    ]


def test_create_global(api, fixture, run_module):
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create_global"])

    result = run_module(ml_exclusion, {"value": GLOBAL_VALUE, "excluded_from": ["blocking"], "apply_globally": True})

    assert result["changed"] is True
    assert result["ml_exclusion"] == resource(fixture, "crud_create_global")
    assert result["ml_exclusion"]["applied_globally"] is True
    assert service.calls == [
        search(GLOBAL_VALUE),
        ("create_exclusions", {"body": {"value": GLOBAL_VALUE, "excluded_from": ["blocking"], "groups": ["all"]}}),
    ]


def test_create_check_mode(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"])

    result = run_module(
        ml_exclusion,
        {"value": CRUD_VALUE, "excluded_from": ["blocking"], "host_groups": [HG], "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["ml_exclusion"] == {
        "value": CRUD_VALUE, "excluded_from": ["blocking"], "applied_globally": False, "groups": [{"id": HG}],
    }
    assert result["diff"] == {"before": {}, "after": view(CRUD_VALUE, ["blocking"], [HG])}
    assert service.calls == [search(CRUD_VALUE)]


def test_excluded_from_repeats_sent_once(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create"])

    run_module(ml_exclusion, {"value": CRUD_VALUE, "excluded_from": ["blocking", "blocking"], "host_groups": [HG, HG]})

    assert service.called("create_exclusions") == [
        {"body": {"value": CRUD_VALUE, "excluded_from": ["blocking"], "groups": [HG]}},
    ]


def test_create_needs_excluded_from(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"])

    result = run_module(ml_exclusion, {"value": CRUD_VALUE, "host_groups": [HG]})

    assert result["failed"] is True
    assert result["msg"] == "Creating an ML exclusion needs 'excluded_from'"
    assert result["changed"] is False
    assert service.calls == [search(CRUD_VALUE)]


def test_create_needs_groups_or_global(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"])

    result = run_module(ml_exclusion, {"value": CRUD_VALUE, "excluded_from": ["blocking"]})

    assert result["failed"] is True
    assert result["msg"] == "Creating an ML exclusion needs 'host_groups' or 'apply_globally: true'"
    assert result["changed"] is False
    assert service.calls == [search(CRUD_VALUE)]


def test_create_duplicate_fails_changed(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create_duplicate"])

    result = run_module(ml_exclusion, {"value": CRUD_VALUE, "excluded_from": ["blocking"], "host_groups": [HG]})

    assert result["failed"] is True
    assert result["msg"] == "exact pattern %s or another equivalent pattern already exists" % CRUD_VALUE
    assert result["changed"] is True
    assert [method for method, _kwargs in service.calls] == ["query_exclusions", "create_exclusions"]


def test_create_missing_group_fails_changed(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create_missing_group"])

    result = run_module(ml_exclusion, {
        "value": FOLDER + "/nogroup/*", "excluded_from": ["blocking"], "host_groups": [MISSING_ID],
    })

    assert result["failed"] is True
    assert result["msg"] == "groups: one or more groups not found."
    assert result["changed"] is True
    assert service.called("create_exclusions") == [
        {"body": {"value": FOLDER + "/nogroup/*", "excluded_from": ["blocking"], "groups": [MISSING_ID]}},
    ]


# No change


def test_present_no_change(api, fixture, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(ml_exclusion, {
        "value": VALUE_A, "excluded_from": ["blocking"], "host_groups": [HG], "_ansible_diff": True,
    })

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert result["ml_exclusion"] == resource(fixture, "get_one")
    assert "diff" not in result
    assert service.calls == [SEARCH_A, GET_A]


def test_comment_alone_is_not_a_change(api, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(ml_exclusion, {
        "value": VALUE_A, "excluded_from": ["blocking"], "host_groups": [HG], "comment": "Another comment",
    })

    assert result["changed"] is False
    assert service.calls == [SEARCH_A, GET_A]


def test_update_excluded_from(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_create")], update_exclusions=["crud_update_excluded_from"])

    result = run_module(ml_exclusion, {
        "ml_exclusion_id": CRUD_ID, "excluded_from": ["blocking", "extraction"], "comment": "Fixture",
    })

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert result["ml_exclusion"] == resource(fixture, "crud_update_excluded_from")
    assert "diff" not in result
    assert service.calls == [
        GET_CRUD,
        ("update_exclusions", {"body": {
            "id": CRUD_ID, "excluded_from": ["blocking", "extraction"], "comment": "Fixture",
        }}),
    ]


def test_diff_on_update(api, fixture, run_module):
    api(get_exclusions=[as_get(fixture, "crud_create")], update_exclusions=["crud_update_excluded_from"])

    result = run_module(ml_exclusion, {
        "ml_exclusion_id": CRUD_ID, "excluded_from": ["extraction", "blocking"], "_ansible_diff": True,
    })

    assert result["diff"] == {
        "before": view(CRUD_VALUE, ["blocking"], [HG]),
        "after": view(CRUD_VALUE, ["blocking", "extraction"], [HG]),
    }


def test_no_diff_without_diff_mode(api, fixture, run_module):
    api(get_exclusions=[as_get(fixture, "crud_create")], update_exclusions=["crud_update_excluded_from"])

    result = run_module(ml_exclusion, {"ml_exclusion_id": CRUD_ID, "excluded_from": ["blocking", "extraction"]})

    assert result["changed"] is True
    assert "diff" not in result


def test_update_check_mode(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_create")])

    result = run_module(
        ml_exclusion,
        {"ml_exclusion_id": CRUD_ID, "host_groups": [HG2], "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["ml_exclusion"] == resource(fixture, "crud_create")
    assert result["diff"]["after"] == view(CRUD_VALUE, ["blocking"], [HG, HG2])
    assert service.calls == [GET_CRUD]


def test_add_host_group_keeps_current(api, fixture, run_module):
    service = api(
        get_exclusions=[as_get(fixture, "crud_update_excluded_from")], update_exclusions=["crud_update_groups"],
    )

    result = run_module(ml_exclusion, {"ml_exclusion_id": CRUD_ID, "host_groups": [HG2]})

    assert result["changed"] is True
    assert result["ml_exclusion"] == resource(fixture, "crud_update_groups")
    # The API replaces the list, so the module sends the current groups too.
    assert service.calls == [GET_CRUD, ("update_exclusions", {"body": {"id": CRUD_ID, "groups": [HG, HG2]}})]


def test_update_to_global(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_update_groups_purge")], update_exclusions=["crud_update_global"])

    result = run_module(ml_exclusion, {"ml_exclusion_id": CRUD_ID, "apply_globally": True, "_ansible_diff": True})

    assert result["changed"] is True
    assert result["ml_exclusion"]["applied_globally"] is True
    assert result["diff"]["after"] == view(CRUD_VALUE, ["blocking", "extraction"], [], True)
    assert service.calls == [GET_CRUD, ("update_exclusions", {"body": {"id": CRUD_ID, "groups": ["all"]}})]


def test_apply_globally_false_needs_groups(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_update_global")])

    result = run_module(ml_exclusion, {"ml_exclusion_id": CRUD_ID, "apply_globally": False})

    assert result["failed"] is True
    assert result["msg"] == exclusion_utils.GLOBAL_CURRENT_MSG
    assert service.calls == [GET_CRUD]


def test_update_from_global(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_update_global")], update_exclusions=["crud_update_from_global"])

    result = run_module(ml_exclusion, {
        "ml_exclusion_id": CRUD_ID, "apply_globally": False, "host_groups": [HG], "purge_host_groups": True,
    })

    assert result["changed"] is True
    assert result["ml_exclusion"] == resource(fixture, "crud_update_from_global")
    assert service.calls == [GET_CRUD, ("update_exclusions", {"body": {"id": CRUD_ID, "groups": [HG]}})]


def test_update_value_by_id(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_update_from_global")], update_exclusions=["crud_update_value"])

    result = run_module(ml_exclusion, {"ml_exclusion_id": CRUD_ID, "value": CRUD2_VALUE})

    assert result["changed"] is True
    assert result["ml_exclusion"]["value"] == CRUD2_VALUE
    assert service.calls == [GET_CRUD, ("update_exclusions", {"body": {"id": CRUD_ID, "value": CRUD2_VALUE}})]


def test_update_value_clash_fails_changed(api, fixture, run_module):
    service = api(
        get_exclusions=[as_get(fixture, "crud_update_from_global")], update_exclusions=["crud_update_value_clash"],
    )

    result = run_module(ml_exclusion, {"ml_exclusion_id": CRUD_ID, "value": VALUE_A})

    assert result["failed"] is True
    assert result["msg"] == "exact pattern %s or another equivalent pattern already exists" % VALUE_A
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("update_exclusions", {"body": {"id": CRUD_ID, "value": VALUE_A}})]


def test_write_exception_reports_changed(api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, "crud_create")], update_exclusions=[Exception("timed out")])

    result = run_module(ml_exclusion, {"ml_exclusion_id": CRUD_ID, "excluded_from": ["extraction"]})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while managing the ML exclusion: timed out"
    assert result["changed"] is True
    assert [method for method, _kwargs in service.calls] == ["get_exclusions", "update_exclusions"]


def test_changed_does_not_leak_between_runs(api, run_module):
    api(query_exclusions=["query_by_value_missing"], create_exclusions=["crud_create"])
    first = run_module(ml_exclusion, {"value": CRUD_VALUE, "excluded_from": ["blocking"], "host_groups": [HG]})
    assert first["changed"] is True

    api(query_exclusions=[Exception("connection reset")])
    second = run_module(ml_exclusion, {"value": CRUD_VALUE, "state": "absent"})

    assert second["failed"] is True
    assert second["msg"] == "An error occurred while managing the ML exclusion: connection reset"
    assert second["changed"] is False


# Lookup errors


def test_present_missing_id_fails(api, run_module):
    service = api(get_exclusions=["get_missing"])

    result = run_module(ml_exclusion, {"ml_exclusion_id": MISSING_ID, "excluded_from": ["blocking"]})

    assert result["failed"] is True
    assert result["msg"] == "ML exclusion not found: %s" % MISSING_ID
    assert result["changed"] is False
    assert service.calls == [("get_exclusions", {"ids": [MISSING_ID]})]


def test_get_after_search_error_fails(api, fixture, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=[status_without_errors(fixture, "get_one")])

    result = run_module(ml_exclusion, {"value": VALUE_A})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while managing the ML exclusion"
    # The get is retried after a 5xx, then the module fails.
    assert service.calls == [SEARCH_A] + [GET_A] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def search_a_with_deleted_id(fixture):
    """Return the search for VALUE_A with one more ID, of an exclusion deleted since.

    The tenant cannot delete an exclusion between the two calls of one module
    run, so this adds the missing ID of get_one_missing to a recorded search.
    """
    response = copy.deepcopy(fixture("ml_exclusion/query_by_value"))
    response["body"]["resources"].append(DELETED_ID)
    response["body"]["meta"]["pagination"]["total"] = 2
    return response


def test_value_deleted_between_search_and_get(api, fixture, run_module):
    # A 404 that names the missing ID keeps the exclusions that were found.
    service = api(
        query_exclusions=[search_a_with_deleted_id(fixture)],
        get_exclusions=["get_one_missing"],
        delete_exclusions=["crud_delete"],
    )

    result = run_module(ml_exclusion, {"value": VALUE_A, "state": "absent"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert service.calls == [
        SEARCH_A,
        ("get_exclusions", {"ids": [A_ID, DELETED_ID]}),
        ("delete_exclusions", {"ids": [A_ID]}),
    ]


def test_value_guard_drops_other_values(api, run_module):
    """Keep only the exact value from the get.

    The API filter is exact already; the fake returns the recorded search for
    any filter, so a value of another case reaches the guard.
    """
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(ml_exclusion, {"value": VALUE_A.upper(), "state": "absent"})

    assert result["changed"] is False
    assert [method for method, _kwargs in service.calls] == ["query_exclusions", "get_exclusions"]


def test_read_exception_reports_unchanged(api, run_module):
    service = api(query_exclusions=[Exception("boom")])

    result = run_module(ml_exclusion, {"value": VALUE_A})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while managing the ML exclusion: boom"
    assert result["changed"] is False
    assert service.calls == [SEARCH_A]


# Delete


def test_absent_by_value(api, fixture, run_module):
    service = api(
        query_exclusions=["crud_query_by_value"],
        get_exclusions=["crud_get_after"],
        delete_exclusions=["crud_delete"],
    )

    result = run_module(ml_exclusion, {"value": CRUD2_VALUE, "state": "absent", "_ansible_diff": True})

    assert result["changed"] is True
    assert "ml_exclusion" not in result
    assert result["diff"] == {"before": view(CRUD2_VALUE, ["blocking", "extraction"], [HG]), "after": {}}
    assert service.calls == [search(CRUD2_VALUE), GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


def test_absent_with_comment(api, run_module):
    service = api(get_exclusions=["crud_get_after"], delete_exclusions=["crud_delete"])

    result = run_module(ml_exclusion, {"ml_exclusion_id": CRUD_ID, "state": "absent", "comment": "Fixture delete"})

    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID], "comment": "Fixture delete"})]


def test_absent_check_mode(api, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(ml_exclusion, {"value": VALUE_A, "state": "absent"}, check_mode=True)

    assert result["changed"] is True
    assert service.calls == [SEARCH_A, GET_A]


def test_delete_exception_reports_changed(api, run_module):
    service = api(get_exclusions=["crud_get_after"], delete_exclusions=[Exception("timed out")])

    result = run_module(ml_exclusion, {"ml_exclusion_id": CRUD_ID, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while managing the ML exclusion: timed out"
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


@pytest.mark.parametrize(
    "args",
    [
        {"host_groups": []},
        {"host_groups": ["all"]},
        {"host_groups": [HG], "apply_globally": True},
        {"excluded_from": []},
    ],
)
def test_absent_ignores_create_options(api, run_module, args):
    service = api(get_exclusions=["crud_get_after"], delete_exclusions=["crud_delete"])

    result = run_module(ml_exclusion, dict(args, ml_exclusion_id=CRUD_ID, state="absent"))

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


@pytest.mark.parametrize(
    "args, msg",
    [
        ({"value": " "}, "Parameter 'value' must not be empty"),
        ({"ml_exclusion_id": " "}, "Parameter 'ml_exclusion_id' must not be empty"),
        ({"value": VALUE_A, "excluded_from": []}, "Parameter 'excluded_from' must have at least one value"),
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
        ({"state": "absent"}, "one of the following is required: value, ml_exclusion_id"),
    ],
)
def test_invalid_arguments(api, run_module, args, msg):
    service = api()

    result = run_module(ml_exclusion, args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []
