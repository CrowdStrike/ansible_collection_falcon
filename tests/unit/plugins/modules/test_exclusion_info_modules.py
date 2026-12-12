# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Tests for the ml_exclusion_info and sensor_visibility_exclusion_info modules.

Every test runs once for each module, with the recorded fixtures of its type.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy
import types

import pytest
from ansible.module_utils.basic import missing_required_lib

from ansible_collections.crowdstrike.falcon.plugins.module_utils import exclusion_utils
from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import ml_exclusion_info
from ansible_collections.crowdstrike.falcon.plugins.modules import sensor_visibility_exclusion_info

# The fixtures of record_ml_exclusion() and record_sensor_visibility_exclusion()
# use the same steps, so their fake IDs are the same. Each type has its own
# folder for the throwaway exclusions.
PREFIX = "ansible-unit-fixture"
KINDS = {
    "ml": types.SimpleNamespace(
        module=ml_exclusion_info,
        fixture="ml_exclusion",
        tag="mle",
        key="ml_exclusions",
        label="ML exclusion",
        plural="ML exclusions",
        # The fields of get_one that only this type has.
        own_fields={"excluded_from": ["blocking"]},
    ),
    "sensor_visibility": types.SimpleNamespace(
        module=sensor_visibility_exclusion_info,
        fixture="sensor_visibility_exclusion",
        tag="sve",
        key="sensor_visibility_exclusions",
        label="Sensor visibility exclusion",
        plural="sensor visibility exclusions",
        own_fields={},
    ),
}
# The fake IDs that the Sanitizer gave them.
A_ID = "00000000000000000000000000000001"
B_ID = "00000000000000000000000000000005"
C_ID = "00000000000000000000000000000007"
WINDOWS_ID = "00000000000000000000000000000010"
# get_windows_deleted asks for WINDOWS_ID and an ID that does not exist.
DELETED_ID = "00000000000000000000000000000009"
# The ID that does not exist ("f" * 32 in the recorder), after sanitizing.
MISSING_ID = "00000000000000000000000000000009"
# An ID with hex letters, as the API returns them: lower case.
LETTERS_ID = "abcdef1234567890abcdef1234567890"
NOT_FOUND = [{"code": 404, "id": MISSING_ID, "message": "Not Found"}]


@pytest.fixture(params=sorted(KINDS))
def kind(request):
    """The module under test, and the values and names of its type."""
    k = KINDS[request.param]
    k.folder = "/tmp/%s-%s" % (PREFIX, k.tag)
    k.value_a = k.folder + "/a/*"
    k.value_b = k.folder + "/B/*"
    k.value_c = k.folder + "/c/**"
    k.match_all = "value:*'*%s-%s*'" % (PREFIX, k.tag)
    k.windows_value = "C:\\%s-%s\\it's\\*" % (PREFIX, k.tag)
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


def search_kwargs(**kwargs):
    """Return the kwargs of the first search call that the module makes."""
    return dict(kwargs, offset=None, limit=500)


def ids_of(kind, result):
    return [e["id"] for e in result[kind.key]]


def status_without_errors(fixture, kind, case, status=500):
    """Return a recorded response with another status and errors: [].

    The tenant cannot give a 500 with no errors on demand, so this copies a
    recorded response and changes only the status and the errors.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/" + case))
    response["status_code"] = status
    response["body"]["errors"] = []
    return response


def query_page(fixture, kind, start, end, total):
    """Return one page of the recorded query_filter_sorted response.

    The module always asks for pages of 500, and the recorder does not make
    501 exclusions, so the tenant cannot give a second page with the module's
    kwargs. This splits the three recorded IDs into pages.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/query_filter_sorted"))
    body = response["body"]
    body["resources"] = body["resources"][start:end]
    body["meta"]["pagination"]["offset"] = end
    body["meta"]["pagination"]["total"] = total
    return response


# Get by ID


def test_get_by_one_id(kind, api, run_module):
    service = api(get_exclusions=["get_one"])

    result = run_module(kind.module, {"ids": [A_ID]})

    assert result["changed"] is False
    assert ids_of(kind, result) == [A_ID]
    assert result[kind.key][0]["value"] == kind.value_a
    assert result[kind.key][0]["applied_globally"] is False
    for field, value in kind.own_fields.items():
        assert result[kind.key][0][field] == value
    assert "errors" not in result
    assert service.calls == [("get_exclusions", {"ids": [A_ID]})]


def test_get_by_several_ids_keeps_order(kind, api, run_module):
    service = api(get_exclusions=["get_several"])

    result = run_module(kind.module, {"ids": [A_ID, B_ID, C_ID]})

    assert ids_of(kind, result) == [A_ID, B_ID, C_ID]
    assert [e["value"] for e in result[kind.key]] == [kind.value_a, kind.value_b, kind.value_c]
    assert service.calls == [("get_exclusions", {"ids": [A_ID, B_ID, C_ID]})]


def get_one_with_letters(fixture, kind):
    """Return the recorded get_one response with an ID that has hex letters.

    The fake IDs of the fixtures are only digits, so their upper case form is
    the same string. The tenant IDs have letters, and the recorder cannot keep
    them. This changes only the ID of the exclusion.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/get_one"))
    response["body"]["resources"][0]["id"] = LETTERS_ID
    return response


def test_get_by_upper_case_id_sends_lower_case_once(kind, api, fixture, run_module):
    # The API returns 404 for the upper case form of an ID, and a repeated ID
    # twice, so the module sends each ID once, stripped and in lower case.
    service = api(get_exclusions=[get_one_with_letters(fixture, kind)])

    result = run_module(kind.module, {"ids": [LETTERS_ID.upper(), " %s " % LETTERS_ID]})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(kind, result) == [LETTERS_ID]
    assert service.calls == [("get_exclusions", {"ids": [LETTERS_ID]})]


def test_get_by_ids_sends_each_id_once_in_order(kind, api, run_module):
    service = api(get_exclusions=["get_several"])

    result = run_module(kind.module, {"ids": [A_ID, B_ID, A_ID, C_ID, B_ID]})

    assert ids_of(kind, result) == [A_ID, B_ID, C_ID]
    assert service.calls == [("get_exclusions", {"ids": [A_ID, B_ID, C_ID]})]


def test_get_missing_id_fails(kind, api, run_module):
    service = api(get_exclusions=["get_missing"])

    result = run_module(kind.module, {"ids": [MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "%s not found: %s" % (kind.label, MISSING_ID)
    assert result[kind.key] == []
    assert result["errors"] == NOT_FOUND
    assert service.calls == [("get_exclusions", {"ids": [MISSING_ID]})]


def test_get_real_and_missing_id_fails_with_found_exclusion(kind, api, run_module):
    service = api(get_exclusions=["get_one_missing"])

    result = run_module(kind.module, {"ids": [A_ID, MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "%s not found: %s" % (kind.label, MISSING_ID)
    # The exclusion that exists is in the failed result.
    assert ids_of(kind, result) == [A_ID]
    assert result["errors"] == NOT_FOUND
    assert service.calls == [("get_exclusions", {"ids": [A_ID, MISSING_ID]})]


def test_get_by_more_than_500_ids_splits_the_calls(kind, api, fixture, run_module):
    """Send at most 500 IDs in each get call.

    The recorder does not make 501 exclusions, so this copies get_one with
    the ID of each call. The test checks the IDs of each call.
    """
    ids = ["%032x" % i for i in range(1, 502)]
    first = copy.deepcopy(fixture(kind.fixture + "/get_one"))
    item = first["body"]["resources"][0]
    first["body"]["resources"] = [dict(item, id=i) for i in ids[:500]]
    second = copy.deepcopy(fixture(kind.fixture + "/get_one"))
    second["body"]["resources"][0]["id"] = ids[500]
    service = api(get_exclusions=[first, second])

    result = run_module(kind.module, {"ids": ids})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(kind, result) == ids
    assert service.calls == [
        ("get_exclusions", {"ids": ids[:500]}),
        ("get_exclusions", {"ids": ids[500:]}),
    ]


def test_get_by_ids_not_found_in_any_call_fails(kind, api, run_module):
    """Missing IDs are the requested IDs that no get returned.

    Both calls return the recorded get_one response, so every ID but A_ID
    is missing.
    """
    ids = ["%032x" % i for i in range(1, 502)]
    service = api(get_exclusions=["get_one", "get_one"])

    result = run_module(kind.module, {"ids": ids})

    assert result["failed"] is True
    assert result["msg"] == "%s not found: %s" % (kind.label, ", ".join(ids[1:]))
    assert ids_of(kind, result) == [A_ID, A_ID]
    assert service.calls == [
        ("get_exclusions", {"ids": ids[:500]}),
        ("get_exclusions", {"ids": ids[500:]}),
    ]


def test_get_route_404_fails(kind, api, fixture, run_module):
    """A get 404 that names no requested ID fails, also with resources.

    The tenant cannot give a route 404 on demand, so this copies
    get_one_missing and names an ID that the module did not ask for.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/get_one_missing"))
    response["body"]["errors"] = [{"code": 404, "id": LETTERS_ID, "message": "Not Found"}]
    service = api(get_exclusions=[response])

    result = run_module(kind.module, {"ids": [A_ID, MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Not Found"
    assert service.calls == [("get_exclusions", {"ids": [A_ID, MISSING_ID]})]


def test_exception_after_first_get_keeps_found_exclusions(kind, api, run_module):
    # The first get call worked; the second raised. Report what was found.
    ids = ["%032x" % i for i in range(1, 502)]
    service = api(get_exclusions=["get_one", Exception("connection reset")])

    result = run_module(kind.module, {"ids": ids})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting %s: connection reset" % kind.plural
    assert ids_of(kind, result) == [A_ID]
    assert service.calls == [
        ("get_exclusions", {"ids": ids[:500]}),
        ("get_exclusions", {"ids": ids[500:]}),
    ]


def test_get_error_without_missing_id_fails_with_api_message(kind, api, fixture, run_module):
    """Fail with the API message when a get error names no missing ID.

    The tenant gives a 404 error with an id for each missing ID, so this
    copies the recorded get_missing response and removes the id.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/get_missing"))
    del response["body"]["errors"][0]["id"]
    service = api(get_exclusions=[response])

    result = run_module(kind.module, {"ids": [MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Not Found"
    assert result["errors"] == [{"code": 404, "message": "Not Found"}]
    assert service.calls == [("get_exclusions", {"ids": [MISSING_ID]})]


def test_get_error_status_with_no_errors_fails(kind, api, fixture, run_module):
    service = api(get_exclusions=[status_without_errors(fixture, kind, "get_one")])

    result = run_module(kind.module, {"ids": [A_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while getting %s" % kind.plural
    assert result["errors"] == []
    assert ids_of(kind, result) == [A_ID]
    # The get is retried after a 5xx, then the module fails.
    assert service.calls == [("get_exclusions", {"ids": [A_ID]})] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def test_get_by_empty_id_list_makes_no_call(kind, api, run_module):
    # An empty list means "no IDs", not "every exclusion".
    service = api()

    result = run_module(kind.module, {"ids": []})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert result[kind.key] == []
    assert service.calls == []


def test_api_exception_fails_with_message(kind, api, run_module):
    service = api(get_exclusions=[Exception("connection reset")])

    result = run_module(kind.module, {"ids": [A_ID]})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting %s: connection reset" % kind.plural
    assert result[kind.key] == []
    assert service.calls == [("get_exclusions", {"ids": [A_ID]})]


# Search


def test_search_with_no_option_reads_all(kind, api, run_module):
    # The real response would be every exclusion in the tenant, so a recorded
    # search response stands in for it. The kwargs are what this test checks.
    service = api(query_exclusions=["query_filter_sorted"], get_exclusions=["get_sorted"])

    result = run_module(kind.module, {})

    assert result["changed"] is False
    assert ids_of(kind, result) == [B_ID, A_ID, C_ID]
    assert service.calls == [
        ("query_exclusions", search_kwargs()),
        ("get_exclusions", {"ids": [B_ID, A_ID, C_ID]}),
    ]


def test_search_with_empty_filter_sends_no_filter(kind, api, run_module):
    service = api(query_exclusions=["query_filter_sorted"], get_exclusions=["get_sorted"])

    run_module(kind.module, {"filter": ""})

    assert service.calls == [
        ("query_exclusions", search_kwargs()),
        ("get_exclusions", {"ids": [B_ID, A_ID, C_ID]}),
    ]


def test_search_by_value(kind, api, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(kind.module, {"value": kind.value_a})

    assert result["changed"] is False
    assert ids_of(kind, result) == [A_ID]
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'%s'" % kind.value_a)),
        ("get_exclusions", {"ids": [A_ID]}),
    ]


def test_search_by_value_with_empty_filter_sends_only_the_value(kind, api, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(kind.module, {"value": kind.value_a, "filter": ""})

    assert ids_of(kind, result) == [A_ID]
    assert service.calls == [
        ("query_exclusions", {"filter": "value:'%s'" % kind.value_a, "offset": None, "limit": 500}),
        ("get_exclusions", {"ids": [A_ID]}),
    ]


def test_search_by_value_and_filter(kind, api, run_module):
    # The user filter goes in parentheses so that a "," in it stays under the "+".
    service = api(query_exclusions=["query_by_value_filter"], get_exclusions=["get_one"])

    result = run_module(kind.module, {"value": kind.value_a, "filter": "applied_globally:false"})

    assert ids_of(kind, result) == [A_ID]
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'%s'+(applied_globally:false)" % kind.value_a)),
        ("get_exclusions", {"ids": [A_ID]}),
    ]


def test_search_by_value_keeps_only_exact_values(kind, api, run_module):
    """Drop the objects whose value is not the exact value.

    The exact value filter of the API never returns another value, so the
    recorded get_several response (three values) stands in for one that does.
    """
    service = api(query_exclusions=["query_filter_sorted"], get_exclusions=["get_several"])

    result = run_module(kind.module, {"value": kind.value_a})

    assert ids_of(kind, result) == [A_ID]
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'%s'" % kind.value_a)),
        ("get_exclusions", {"ids": [B_ID, A_ID, C_ID]}),
    ]


def test_search_by_windows_value_escapes_backslash_and_quote(kind, api, run_module):
    # The recorded search used this escaped filter and found the exclusion.
    service = api(query_exclusions=["query_by_value_windows"], get_exclusions=["get_windows"])

    result = run_module(kind.module, {"value": kind.windows_value})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(kind, result) == [WINDOWS_ID]
    assert result[kind.key][0]["value"] == kind.windows_value
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'C:\\\\%s-%s\\\\it\\'s\\\\*'" % (PREFIX, kind.tag))),
        ("get_exclusions", {"ids": [WINDOWS_ID]}),
    ]


def search_with_deleted_id(fixture, kind):
    """Return the Windows search with one more ID, of an exclusion deleted since.

    The tenant cannot delete an exclusion between the two calls of one module
    run, so this adds the missing ID of get_windows_deleted to a recorded search.
    """
    response = copy.deepcopy(fixture(kind.fixture + "/query_by_value_windows"))
    response["body"]["resources"].append(DELETED_ID)
    response["body"]["meta"]["pagination"]["total"] = 2
    return response


def test_search_skips_exclusion_deleted_after_the_search(kind, api, fixture, run_module):
    service = api(
        query_exclusions=[search_with_deleted_id(fixture, kind)],
        get_exclusions=["get_windows_deleted"],
    )

    result = run_module(kind.module, {"filter": "value:'x'"})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(kind, result) == [WINDOWS_ID]
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'x'")),
        ("get_exclusions", {"ids": [WINDOWS_ID, DELETED_ID]}),
    ]


def test_search_get_404_without_ids_still_fails(kind, api, fixture, run_module):
    # Only a 404 that names each missing ID means "deleted meanwhile".
    response = copy.deepcopy(fixture(kind.fixture + "/get_windows_deleted"))
    for err in response["body"]["errors"]:
        err.pop("id")
    service = api(query_exclusions=[search_with_deleted_id(fixture, kind)], get_exclusions=[response])

    result = run_module(kind.module, {"filter": "value:'x'"})

    assert result["failed"] is True
    assert result["msg"] == "Not Found"
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'x'")),
        ("get_exclusions", {"ids": [WINDOWS_ID, DELETED_ID]}),
    ]


def test_search_with_no_match_makes_no_get_call(kind, api, run_module):
    service = api(query_exclusions=["query_by_value_missing"])

    result = run_module(kind.module, {"value": kind.folder + "/none/*"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert result[kind.key] == []
    assert service.calls == [("query_exclusions", search_kwargs(filter="value:'%s/none/*'" % kind.folder))]


def test_search_with_filter_and_sort_keeps_the_order(kind, api, run_module):
    service = api(query_exclusions=["query_filter_sorted"], get_exclusions=["get_sorted"])

    result = run_module(kind.module, {"filter": kind.match_all, "sort": "value.asc"})

    # value.asc sorts in byte order, so B/ comes before a/.
    assert [e["value"] for e in result[kind.key]] == [kind.value_b, kind.value_a, kind.value_c]
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter=kind.match_all, sort="value.asc")),
        ("get_exclusions", {"ids": [B_ID, A_ID, C_ID]}),
    ]


def test_search_with_sort_only(kind, api, run_module):
    service = api(query_exclusions=["query_filter_sorted"], get_exclusions=["get_sorted"])

    run_module(kind.module, {"sort": "value.asc"})

    assert service.calls == [
        ("query_exclusions", search_kwargs(sort="value.asc")),
        ("get_exclusions", {"ids": [B_ID, A_ID, C_ID]}),
    ]


def test_search_reads_second_page(kind, api, fixture, run_module):
    service = api(
        query_exclusions=[query_page(fixture, kind, 0, 2, total=3), query_page(fixture, kind, 2, 3, total=3)],
        get_exclusions=["get_sorted"],
    )

    result = run_module(kind.module, {"filter": kind.match_all})

    assert ids_of(kind, result) == [B_ID, A_ID, C_ID]
    # The next offset is the number of IDs read so far.
    assert service.calls == [
        ("query_exclusions", {"filter": kind.match_all, "offset": None, "limit": 500}),
        ("query_exclusions", {"filter": kind.match_all, "offset": 2, "limit": 500}),
        ("get_exclusions", {"ids": [B_ID, A_ID, C_ID]}),
    ]


def test_search_with_more_than_500_ids_splits_the_get_calls(kind, api, fixture, run_module):
    """Get the found IDs in calls of at most 500, in search order.

    The recorder does not make 501 exclusions, so this copies the recorded
    query_filter_sorted response with 501 IDs, and both get calls return
    the recorded get_one response.
    """
    ids = ["%032x" % i for i in range(1, 502)]
    response = copy.deepcopy(fixture(kind.fixture + "/query_filter_sorted"))
    response["body"]["resources"] = ids
    response["body"]["meta"]["pagination"]["offset"] = 501
    response["body"]["meta"]["pagination"]["total"] = 501
    service = api(query_exclusions=[response], get_exclusions=["get_one", "get_one"])

    result = run_module(kind.module, {"filter": kind.match_all})

    assert ids_of(kind, result) == [A_ID, A_ID]
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter=kind.match_all)),
        ("get_exclusions", {"ids": ids[:500]}),
        ("get_exclusions", {"ids": ids[500:]}),
    ]


def test_search_bad_filter_fails_with_api_message(kind, api, run_module):
    service = api(query_exclusions=["query_bad_filter"])

    result = run_module(kind.module, {"filter": "value:'"})

    assert result["failed"] is True
    assert result["msg"] == "Invalid filter expression supplied"
    assert result["errors"] == [{"code": 400, "message": "Invalid filter expression supplied"}]
    assert result[kind.key] == []
    assert service.calls == [("query_exclusions", search_kwargs(filter="value:'"))]


def test_search_error_status_with_no_errors_fails(kind, api, fixture, run_module):
    service = api(query_exclusions=[status_without_errors(fixture, kind, "query_by_value")])

    result = run_module(kind.module, {"value": kind.value_a})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while getting %s" % kind.plural
    assert result["errors"] == []
    assert result[kind.key] == []
    # The search is retried after a 5xx, then the module fails.
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'%s'" % kind.value_a))
    ] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)
    assert not service.called("get_exclusions")


def test_search_429_is_retried(kind, api, fixture, run_module, clock):
    response = status_without_errors(fixture, kind, "query_by_value", status=429)
    response["body"]["errors"] = [{"code": 429, "message": "API rate limit exceeded."}]
    response["headers"] = {}
    service = api(query_exclusions=[response, "query_by_value"], get_exclusions=["get_one"])

    result = run_module(kind.module, {"value": kind.value_a})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(kind, result) == [A_ID]
    assert len(service.called("query_exclusions")) == 2
    assert clock.sleeps == [falconpy_utils.RATE_LIMIT_DEFAULT_WAIT]


def test_search_get_error_status_with_no_errors_fails(kind, api, fixture, run_module):
    service = api(
        query_exclusions=["query_by_value"],
        get_exclusions=[status_without_errors(fixture, kind, "get_one")],
    )

    result = run_module(kind.module, {"value": kind.value_a})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while getting %s" % kind.plural
    assert result["errors"] == []
    assert result[kind.key] == []
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'%s'" % kind.value_a)),
    ] + [("get_exclusions", {"ids": [A_ID]})] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def test_search_exception_fails_with_message(kind, api, run_module):
    service = api(query_exclusions=[Exception("connection reset")])

    result = run_module(kind.module, {"filter": kind.match_all})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting %s: connection reset" % kind.plural
    assert result[kind.key] == []
    assert service.calls == [("query_exclusions", search_kwargs(filter=kind.match_all))]


# Check mode and repeated runs


@pytest.mark.parametrize("by", ["id", "value"])
def test_check_mode_makes_the_same_read_calls(kind, api, run_module, by):
    if by == "id":
        args = {"ids": [A_ID]}
        responses = {"get_exclusions": ["get_one"]}
        calls = [("get_exclusions", {"ids": [A_ID]})]
    else:
        args = {"value": kind.value_a}
        responses = {"query_exclusions": ["query_by_value"], "get_exclusions": ["get_one"]}
        calls = [
            ("query_exclusions", search_kwargs(filter="value:'%s'" % kind.value_a)),
            ("get_exclusions", {"ids": [A_ID]}),
        ]
    normal = api(**responses)
    expected = run_module(kind.module, args)
    checked = api(**responses)

    result = run_module(kind.module, args, check_mode=True)

    assert result["changed"] is False
    assert result[kind.key] == expected[kind.key]
    assert normal.calls == calls
    assert checked.calls == calls


def test_repeated_search_is_not_changed(kind, api, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    first = run_module(kind.module, {"value": kind.value_a})
    second = run_module(kind.module, {"value": kind.value_a})

    assert first["changed"] is False
    assert second["changed"] is False
    assert second[kind.key] == first[kind.key]
    assert [m for m, _kwargs in service.calls] == [
        "query_exclusions", "get_exclusions", "query_exclusions", "get_exclusions",
    ]


# Argument validation


@pytest.mark.parametrize(
    "args, message",
    [
        ({"value": ""}, "Parameter 'value' must not be empty"),
        ({"ids": [A_ID, ""]}, "Parameter 'ids' must not contain an empty ID"),
        ({"ids": [A_ID, "  "]}, "Parameter 'ids' must not contain an empty ID"),
        ({"ids": [A_ID], "value": "/tmp/x/*"}, "parameters are mutually exclusive: ids|value"),
        ({"ids": [A_ID], "filter": "x"}, "parameters are mutually exclusive: ids|filter"),
        ({"ids": [A_ID], "sort": "value.asc"}, "parameters are mutually exclusive: ids|sort"),
    ],
    ids=["empty-value", "empty-id", "blank-id", "ids-and-value", "ids-and-filter", "ids-and-sort"],
)
def test_invalid_arguments_fail(kind, api, run_module, args, message):
    service = api()

    result = run_module(kind.module, args)

    assert result["failed"] is True
    assert result["msg"] == message
    assert service.calls == []


def test_sort_outside_choices_fails(kind, api, run_module):
    # created_by.asc returns no results and no error from the API, so it is not a choice.
    service = api()

    result = run_module(kind.module, {"sort": "created_by.asc"})

    assert result["failed"] is True
    assert result["msg"].startswith("value of sort must be one of: value.asc, value.desc,")
    assert result["msg"].endswith("got: created_by.asc")
    assert service.calls == []


def test_missing_falconpy_fails(kind, api, run_module, monkeypatch):
    monkeypatch.setattr(kind.module, "HAS_FALCONPY", False)
    monkeypatch.setattr(kind.module, "FALCONPY_IMPORT_ERROR", "ImportError: falconpy")
    service = api()

    result = run_module(kind.module, {})

    assert result["failed"] is True
    assert result["msg"] == missing_required_lib("falconpy")
    assert service.calls == []
