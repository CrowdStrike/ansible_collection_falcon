# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Tests of the ml_exclusion and sensor_visibility_exclusion modules that are the same for both.

Every test runs once for each module, with the recorded fixtures of its type.
The tests of the fields that only one type has are in test_ml_exclusion.py and
test_sensor_visibility_exclusion.py.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy
import types

import pytest
from ansible.module_utils.basic import missing_required_lib

from ansible_collections.crowdstrike.falcon.plugins.module_utils import exclusion_utils
from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import ml_exclusion
from ansible_collections.crowdstrike.falcon.plugins.modules import sensor_visibility_exclusion

# The values that record_ml_exclusion() and record_sensor_visibility_exclusion()
# used for their throwaway exclusions, and the fake IDs that the Sanitizer gave
# them. The Sanitizer numbers the IDs in the order of the recorded calls, and
# the two recordings have different calls, so hg2 and the global exclusion have
# another fake ID in each type.
KINDS = {
    "ml": types.SimpleNamespace(
        module=ml_exclusion,
        fixture="ml_exclusion",
        tag="mle",
        id_param="ml_exclusion_id",
        key="ml_exclusion",
        label="ML exclusion",
        hg2="00000000000000000000000000000014",
        global_id="00000000000000000000000000000016",
    ),
    "sensor_visibility": types.SimpleNamespace(
        module=sensor_visibility_exclusion,
        fixture="sensor_visibility_exclusion",
        tag="sve",
        id_param="sensor_visibility_exclusion_id",
        key="sensor_visibility_exclusion",
        label="sensor visibility exclusion",
        hg2="00000000000000000000000000000017",
        global_id="00000000000000000000000000000018",
    ),
}
A_ID = "00000000000000000000000000000001"
HG = "00000000000000000000000000000003"
CRUD_ID = "00000000000000000000000000000012"
# The ID that does not exist ("f" * 32 in the recorder), after sanitizing.
MISSING_ID = "00000000000000000000000000000009"
# An ID with hex letters, as the API returns them: lower case.
LETTERS_ID = "abcdef1234567890abcdef1234567890"

GET_A = ("get_exclusions", {"ids": [A_ID]})
GET_CRUD = ("get_exclusions", {"ids": [CRUD_ID]})


@pytest.fixture(params=sorted(KINDS))
def kind(request):
    """The module under test, and the values and names of its type."""
    k = KINDS[request.param]
    k.folder = "/tmp/ansible-unit-fixture-" + k.tag
    k.value_a = k.folder + "/a/*"
    k.missing_value = k.folder + "/none/*"
    return k


@pytest.fixture
def api(falcon_api, fixture, kind):
    """Return a function that patches the module with recorded responses of its type."""

    def make(**responses):
        return falcon_api(
            exclusion_utils,
            {
                method: [
                    case if isinstance(case, (dict, Exception)) else fixture(kind.fixture + "/" + case)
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


def resource(fixture, kind, case):
    return fixture(kind.fixture + "/" + case)["body"]["resources"][0]


def as_get(fixture, kind, case):
    """Return a recorded write response of the CRUD exclusion as a get response.

    The recorder made one exclusion and changed it step by step; each create
    or update response holds the whole object after that step, as a get of
    the same ID returns it. Only the method and the status change.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/" + case))
    response["method"] = "get_exclusions"
    response["status_code"] = 200
    return response


def status_without_errors(fixture, kind, case, status=500):
    """Return a recorded response with another status and errors: [].

    The tenant cannot give a 500 with no errors on demand, so this copies a
    recorded response and changes only the status and the errors.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/" + case))
    response["status_code"] = status
    response["body"]["errors"] = []
    return response


# Present


def test_value_by_name_is_not_an_update(kind, api, run_module):
    # Without an ID the value is the key, so it is never sent as a change.
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(kind.module, {"value": kind.value_a})

    assert result["changed"] is False
    assert service.calls == [search(kind.value_a), GET_A]


def test_apply_globally_false_no_change(kind, api, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(kind.module, {"value": kind.value_a, "apply_globally": False})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [search(kind.value_a), GET_A]


def test_global_already_no_change(kind, api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, kind, "crud_update_global")])

    result = run_module(kind.module, {kind.id_param: CRUD_ID, "apply_globally": True})

    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_host_group_ids_normalized(kind, api, fixture, run_module):
    """Compare group IDs stripped, in lower case and as a set.

    The fake IDs of the fixtures are only digits, so their upper case form is
    the same string. This puts an ID with hex letters in the current groups.
    """
    current = as_get(fixture, kind, "crud_create")
    current["body"]["resources"][0]["groups"][0]["id"] = LETTERS_ID
    service = api(get_exclusions=[current])

    result = run_module(kind.module, {
        kind.id_param: CRUD_ID,
        "host_groups": [LETTERS_ID.upper(), " %s " % LETTERS_ID],
        "purge_host_groups": True,
    })

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_id_lowercased(kind, api, fixture, run_module):
    """Send the ID stripped and in lower case.

    The fake IDs are only digits, so this puts an ID with hex letters in the
    recorded get_one response.
    """
    current = copy.deepcopy(fixture(kind.fixture + "/get_one"))
    current["body"]["resources"][0]["id"] = LETTERS_ID
    service = api(get_exclusions=[current])

    result = run_module(kind.module, {kind.id_param: " %s " % LETTERS_ID.upper()})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [("get_exclusions", {"ids": [LETTERS_ID]})]


# Update


def test_purge_host_groups(kind, api, fixture, run_module):
    service = api(
        get_exclusions=[as_get(fixture, kind, "crud_update_groups")], update_exclusions=["crud_update_groups_purge"]
    )

    result = run_module(kind.module, {kind.id_param: CRUD_ID, "host_groups": [kind.hg2], "purge_host_groups": True})

    assert result["changed"] is True
    assert result[kind.key] == resource(fixture, kind, "crud_update_groups_purge")
    assert service.calls == [GET_CRUD, ("update_exclusions", {"body": {"id": CRUD_ID, "groups": [kind.hg2]}})]


def test_from_global_needs_purge(kind, api, fixture, run_module):
    service = api(get_exclusions=[as_get(fixture, kind, "crud_update_global")])

    result = run_module(kind.module, {kind.id_param: CRUD_ID, "host_groups": [HG]})

    assert result["failed"] is True
    assert result["msg"] == exclusion_utils.GLOBAL_CURRENT_MSG
    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_from_global_purge_without_apply_globally_false_fails(kind, api, fixture, run_module):
    # Leaving global needs apply_globally: false as well as purge.
    service = api(get_exclusions=[as_get(fixture, kind, "crud_update_global")])

    result = run_module(kind.module, {
        kind.id_param: CRUD_ID, "host_groups": [HG], "purge_host_groups": True,
    })

    assert result["failed"] is True
    assert result["msg"] == exclusion_utils.GLOBAL_CURRENT_MSG
    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_update_deleted_before_write_fails_changed(kind, api, fixture, run_module):
    # The exclusion is deleted between the get and the update.
    service = api(
        get_exclusions=[as_get(fixture, kind, "crud_update_from_global")], update_exclusions=["crud_update_missing"]
    )

    result = run_module(kind.module, {kind.id_param: CRUD_ID, "value": kind.folder + "/m/*"})

    assert result["failed"] is True
    assert result["msg"] == "No resource found with ID %s" % MISSING_ID
    assert result["changed"] is True
    assert service.calls == [
        GET_CRUD,
        ("update_exclusions", {"body": {"id": CRUD_ID, "value": kind.folder + "/m/*"}}),
    ]


def test_query_error_fails(kind, api, run_module):
    service = api(query_exclusions=["query_bad_filter"])

    result = run_module(kind.module, {"value": kind.value_a, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "Invalid filter expression supplied"
    assert result["changed"] is False
    assert result["errors"] == [{"code": 400, "message": "Invalid filter expression supplied"}]
    assert service.calls == [search(kind.value_a)]


def test_get_by_id_error_fails(kind, api, fixture, run_module):
    service = api(get_exclusions=[status_without_errors(fixture, kind, "get_one")])

    result = run_module(kind.module, {kind.id_param: A_ID})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while managing the %s" % kind.label
    assert result["changed"] is False
    # The get is retried after a 5xx, then the module fails.
    assert service.calls == [GET_A] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def test_value_deleted_before_get_is_absent(kind, api, fixture, run_module):
    """The only exclusion of the search was deleted before the get: nothing to delete.

    A 404 means "deleted" only when it names the requested ID. get_missing
    was recorded for the ID that does not exist, so this copy names A_ID, as
    the API does for the ID that it was sent.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/get_missing"))
    for err in response["body"]["errors"]:
        err["id"] = A_ID
    service = api(query_exclusions=["query_by_value"], get_exclusions=[response])

    result = run_module(kind.module, {"value": kind.value_a, "state": "absent"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [search(kind.value_a), GET_A]


def test_value_get_404_without_ids_fails(kind, api, fixture, run_module):
    """Only a 404 that names each missing ID means "deleted meanwhile".

    The tenant gives the ID in each 404 error, so this copies get_missing
    and removes the ID.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/get_missing"))
    for err in response["body"]["errors"]:
        err.pop("id")
    service = api(query_exclusions=["query_by_value"], get_exclusions=[response])

    result = run_module(kind.module, {"value": kind.value_a, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "Not Found"
    assert result["changed"] is False
    assert service.calls == [search(kind.value_a), GET_A]


def test_value_matches_twice_fails(kind, api, fixture, run_module):
    """Fail when two exclusions have the value.

    The API keeps values unique, so the tenant cannot give this. This copies
    get_several and sets every value to the value of the a/* exclusion.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/get_several"))
    for item in response["body"]["resources"]:
        item["value"] = kind.value_a
    service = api(query_exclusions=["query_by_value"], get_exclusions=[response])

    result = run_module(kind.module, {"value": kind.value_a, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "More than one %s has the value %s" % (kind.label, kind.value_a)
    assert result["changed"] is False
    assert service.calls == [search(kind.value_a), GET_A]


def test_absent_by_id_ignores_value(kind, api, run_module):
    service = api(get_exclusions=["crud_get_after"], delete_exclusions=["crud_delete"])

    result = run_module(kind.module, {kind.id_param: CRUD_ID, "value": "/other/*", "state": "absent"})

    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


def test_absent_global(kind, api, fixture, run_module):
    service = api(
        get_exclusions=[as_get(fixture, kind, "crud_create_global")], delete_exclusions=["crud_delete_global"]
    )

    result = run_module(kind.module, {kind.id_param: kind.global_id, "state": "absent"})

    assert result["changed"] is True
    assert service.calls == [
        ("get_exclusions", {"ids": [kind.global_id]}),
        ("delete_exclusions", {"ids": [kind.global_id]}),
    ]


def delete_missing(fixture, kind, object_id):
    """Return the recorded delete 404 with its error naming object_id.

    crud_delete_missing was recorded for the ID that does not exist, so this
    copies it and names the deleted ID, as the API does for the ID it was sent.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/crud_delete_missing"))
    for err in response["body"]["errors"]:
        err["message"] = "No resource found with ID %s" % object_id
    return response


def test_deleted_before_delete_is_no_change(kind, api, fixture, run_module):
    # Another run, or a host group deletion, deleted the exclusion after the get.
    service = api(get_exclusions=["crud_get_after"], delete_exclusions=[delete_missing(fixture, kind, CRUD_ID)])

    result = run_module(kind.module, {kind.id_param: CRUD_ID, "state": "absent", "_ansible_diff": True})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert "diff" not in result
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


def test_delete_404_without_errors_fails_changed(kind, api, fixture, run_module):
    # Only a 404 whose errors say "not found" means "already deleted".
    service = api(
        get_exclusions=["crud_get_after"],
        delete_exclusions=[status_without_errors(fixture, kind, "crud_delete_missing", status=404)],
    )

    result = run_module(kind.module, {kind.id_param: CRUD_ID, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 404 while managing the %s" % kind.label
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


def test_delete_route_404_fails_changed(kind, api, fixture, run_module):
    """A delete 404 whose error names no deleted ID is not "already deleted".

    The tenant cannot give a route 404 on demand, so this copies the recorded
    crud_delete_missing, which names another ID.
    """
    service = api(get_exclusions=["crud_get_after"], delete_exclusions=["crud_delete_missing"])

    result = run_module(kind.module, {kind.id_param: CRUD_ID, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "No resource found with ID %s" % MISSING_ID
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


def test_get_by_id_route_404_fails(kind, api, fixture, run_module):
    """A get 404 that names no requested ID is an error, not a missing exclusion.

    The tenant cannot give a route 404 on demand, so this copies get_missing
    and puts in a bare route error.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/get_missing"))
    response["body"]["errors"] = [{"code": 404, "message": "Not Found"}]
    service = api(get_exclusions=[response])

    result = run_module(kind.module, {kind.id_param: A_ID, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "Not Found"
    assert result["changed"] is False
    assert service.calls == [GET_A]


def test_get_by_id_ignores_another_id(kind, api, fixture, run_module):
    """Delete nothing when the get returns an exclusion with another ID.

    The tenant returns only the IDs that it was asked for, so this copies
    crud_get_after and changes the ID.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/crud_get_after"))
    response["body"]["resources"][0]["id"] = A_ID
    service = api(get_exclusions=[response])

    result = run_module(kind.module, {kind.id_param: CRUD_ID, "state": "absent"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_absent_missing_id_no_change(kind, api, run_module):
    service = api(get_exclusions=["get_missing"])

    result = run_module(kind.module, {kind.id_param: MISSING_ID, "state": "absent"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [("get_exclusions", {"ids": [MISSING_ID]})]


def test_absent_not_found(kind, api, run_module):
    service = api(query_exclusions=["query_by_value_missing"])

    result = run_module(kind.module, {"value": kind.missing_value, "state": "absent"})

    assert result["changed"] is False
    assert service.calls == [search(kind.missing_value)]


# Arguments


def test_missing_falconpy_fails(kind, api, run_module, monkeypatch):
    monkeypatch.setattr(kind.module, "HAS_FALCONPY", False)
    monkeypatch.setattr(kind.module, "FALCONPY_IMPORT_ERROR", "ImportError: falconpy")
    service = api()

    result = run_module(kind.module, {"value": kind.value_a})

    assert result["failed"] is True
    assert result["msg"] == missing_required_lib("falconpy")
    assert service.calls == []
