# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest
from ansible.module_utils.basic import missing_required_lib

from ansible_collections.crowdstrike.falcon.plugins.modules import sensor_visibility_exclusion_info

# The values that record_sensor_visibility_exclusion() used for its throwaway exclusions.
PREFIX = "ansible-unit-fixture"
FOLDER = "/tmp/ansible-unit-fixture-sve"
VALUE_A = FOLDER + "/a/*"
VALUE_B = FOLDER + "/B/*"
VALUE_C = FOLDER + "/c/**"
MATCH_ALL = "value:*'*%s-sve*'" % PREFIX
# The fake IDs that the Sanitizer gave them.
A_ID = "00000000000000000000000000000001"
B_ID = "00000000000000000000000000000005"
C_ID = "00000000000000000000000000000007"
WINDOWS_VALUE = "C:\\%s-sve\\it's\\*" % PREFIX
WINDOWS_ID = "00000000000000000000000000000010"
# get_windows_deleted asks for WINDOWS_ID and an ID that does not exist.
DELETED_ID = "00000000000000000000000000000009"
# The ID that does not exist ("f" * 32 in the recorder), after sanitizing.
MISSING_ID = "00000000000000000000000000000009"
# An ID with hex letters, as the API returns them: lower case.
LETTERS_ID = "abcdef1234567890abcdef1234567890"
NOT_FOUND = [{"code": 404, "id": MISSING_ID, "message": "Not Found"}]


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches sensor_visibility_exclusion_info with recorded responses."""

    def make(**responses):
        return falcon_api(
            sensor_visibility_exclusion_info,
            {
                method: [
                    case if isinstance(case, (dict, Exception)) else fixture("sensor_visibility_exclusion/" + case)
                    for case in cases
                ]
                for method, cases in responses.items()
            },
        )

    return make


def search_kwargs(**kwargs):
    """Return the kwargs of the first search call that the module makes."""
    return dict(kwargs, offset=None, limit=500)


def ids_of(result):
    return [e["id"] for e in result["sensor_visibility_exclusions"]]


def status_without_errors(fixture, case, status=500):
    """Return a recorded response with another status and errors: [].

    The tenant cannot give a 500 with no errors on demand, so this copies a
    recorded response and changes only the status and the errors.
    """
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/" + case))
    response["status_code"] = status
    response["body"]["errors"] = []
    return response


def query_page(fixture, start, end, total):
    """Return one page of the recorded query_filter_sorted response.

    The module always asks for pages of 500, and the recorder does not make
    501 exclusions, so the tenant cannot give a second page with the module's
    kwargs. This splits the three recorded IDs into pages.
    """
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/query_filter_sorted"))
    body = response["body"]
    body["resources"] = body["resources"][start:end]
    body["meta"]["pagination"]["offset"] = end
    body["meta"]["pagination"]["total"] = total
    return response


# Get by ID


def test_get_by_one_id(api, run_module):
    service = api(get_exclusions=["get_one"])

    result = run_module(sensor_visibility_exclusion_info, {"ids": [A_ID]})

    assert result["changed"] is False
    assert ids_of(result) == [A_ID]
    assert result["sensor_visibility_exclusions"][0]["value"] == VALUE_A
    assert result["sensor_visibility_exclusions"][0]["applied_globally"] is False
    assert "errors" not in result
    assert service.calls == [("get_exclusions", {"ids": [A_ID]})]


def test_get_by_several_ids_keeps_order(api, run_module):
    service = api(get_exclusions=["get_several"])

    result = run_module(sensor_visibility_exclusion_info, {"ids": [A_ID, B_ID, C_ID]})

    assert ids_of(result) == [A_ID, B_ID, C_ID]
    assert [e["value"] for e in result["sensor_visibility_exclusions"]] == [VALUE_A, VALUE_B, VALUE_C]
    assert service.calls == [("get_exclusions", {"ids": [A_ID, B_ID, C_ID]})]


def get_one_with_letters(fixture):
    """Return the recorded get_one response with an ID that has hex letters.

    The fake IDs of the fixtures are only digits, so their upper case form is
    the same string. The tenant IDs have letters, and the recorder cannot keep
    them. This changes only the ID of the exclusion.
    """
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/get_one"))
    response["body"]["resources"][0]["id"] = LETTERS_ID
    return response


def test_get_by_upper_case_id_sends_lower_case_once(api, fixture, run_module):
    # The API returns 404 for the upper case form of an ID, and a repeated ID
    # twice, so the module sends each ID once, stripped and in lower case.
    service = api(get_exclusions=[get_one_with_letters(fixture)])

    result = run_module(sensor_visibility_exclusion_info, {"ids": [LETTERS_ID.upper(), " %s " % LETTERS_ID]})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [LETTERS_ID]
    assert service.calls == [("get_exclusions", {"ids": [LETTERS_ID]})]


def test_get_by_ids_sends_each_id_once_in_order(api, run_module):
    service = api(get_exclusions=["get_several"])

    result = run_module(sensor_visibility_exclusion_info, {"ids": [A_ID, B_ID, A_ID, C_ID, B_ID]})

    assert ids_of(result) == [A_ID, B_ID, C_ID]
    assert service.calls == [("get_exclusions", {"ids": [A_ID, B_ID, C_ID]})]


def test_get_missing_id_fails(api, run_module):
    service = api(get_exclusions=["get_missing"])

    result = run_module(sensor_visibility_exclusion_info, {"ids": [MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Sensor visibility exclusion not found: %s" % MISSING_ID
    assert result["sensor_visibility_exclusions"] == []
    assert result["errors"] == NOT_FOUND
    assert service.calls == [("get_exclusions", {"ids": [MISSING_ID]})]


def test_get_real_and_missing_id_fails_with_found_exclusion(api, run_module):
    service = api(get_exclusions=["get_one_missing"])

    result = run_module(sensor_visibility_exclusion_info, {"ids": [A_ID, MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Sensor visibility exclusion not found: %s" % MISSING_ID
    # The exclusion that exists is in the failed result.
    assert ids_of(result) == [A_ID]
    assert result["errors"] == NOT_FOUND
    assert service.calls == [("get_exclusions", {"ids": [A_ID, MISSING_ID]})]


def test_get_by_more_than_500_ids_splits_the_calls(api, fixture, run_module):
    """Send at most 500 IDs in each get call.

    The recorder does not make 501 exclusions, so both calls return the
    recorded get_one response. The test checks the IDs of each call.
    """
    ids = ["%032x" % i for i in range(1, 502)]
    service = api(get_exclusions=["get_one", "get_one"])

    result = run_module(sensor_visibility_exclusion_info, {"ids": ids})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [A_ID, A_ID]
    assert service.calls == [
        ("get_exclusions", {"ids": ids[:500]}),
        ("get_exclusions", {"ids": ids[500:]}),
    ]


def test_exception_after_first_get_keeps_found_exclusions(api, run_module):
    # The first get call worked; the second raised. Report what was found.
    ids = ["%032x" % i for i in range(1, 502)]
    service = api(get_exclusions=["get_one", Exception("connection reset")])

    result = run_module(sensor_visibility_exclusion_info, {"ids": ids})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting sensor visibility exclusions: connection reset"
    assert ids_of(result) == [A_ID]
    assert service.calls == [
        ("get_exclusions", {"ids": ids[:500]}),
        ("get_exclusions", {"ids": ids[500:]}),
    ]


def test_get_error_without_missing_id_fails_with_api_message(api, fixture, run_module):
    """Fail with the API message when a get error names no missing ID.

    The tenant gives a 404 error with an id for each missing ID, so this
    copies the recorded get_missing response and removes the id.
    """
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/get_missing"))
    del response["body"]["errors"][0]["id"]
    service = api(get_exclusions=[response])

    result = run_module(sensor_visibility_exclusion_info, {"ids": [MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Not Found"
    assert result["errors"] == [{"code": 404, "message": "Not Found"}]
    assert service.calls == [("get_exclusions", {"ids": [MISSING_ID]})]


def test_get_error_status_with_no_errors_fails(api, fixture, run_module):
    service = api(get_exclusions=[status_without_errors(fixture, "get_one")])

    result = run_module(sensor_visibility_exclusion_info, {"ids": [A_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while getting sensor visibility exclusions"
    assert result["errors"] == []
    assert ids_of(result) == [A_ID]
    assert service.calls == [("get_exclusions", {"ids": [A_ID]})]


def test_get_by_empty_id_list_makes_no_call(api, run_module):
    # An empty list means "no IDs", not "every exclusion".
    service = api()

    result = run_module(sensor_visibility_exclusion_info, {"ids": []})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert result["sensor_visibility_exclusions"] == []
    assert service.calls == []


def test_api_exception_fails_with_message(api, run_module):
    service = api(get_exclusions=[Exception("connection reset")])

    result = run_module(sensor_visibility_exclusion_info, {"ids": [A_ID]})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting sensor visibility exclusions: connection reset"
    assert result["sensor_visibility_exclusions"] == []
    assert service.calls == [("get_exclusions", {"ids": [A_ID]})]


# Search


def test_search_with_no_option_reads_all(api, run_module):
    # The real response would be every exclusion in the tenant, so a recorded
    # search response stands in for it. The kwargs are what this test checks.
    service = api(query_exclusions=["query_filter_sorted"], get_exclusions=["get_sorted"])

    result = run_module(sensor_visibility_exclusion_info, {})

    assert result["changed"] is False
    assert ids_of(result) == [B_ID, A_ID, C_ID]
    assert service.calls == [
        ("query_exclusions", search_kwargs()),
        ("get_exclusions", {"ids": [B_ID, A_ID, C_ID]}),
    ]


def test_search_with_empty_filter_sends_no_filter(api, run_module):
    service = api(query_exclusions=["query_filter_sorted"], get_exclusions=["get_sorted"])

    run_module(sensor_visibility_exclusion_info, {"filter": ""})

    assert service.calls == [
        ("query_exclusions", search_kwargs()),
        ("get_exclusions", {"ids": [B_ID, A_ID, C_ID]}),
    ]


def test_search_by_value(api, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(sensor_visibility_exclusion_info, {"value": VALUE_A})

    assert result["changed"] is False
    assert ids_of(result) == [A_ID]
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'%s'" % VALUE_A)),
        ("get_exclusions", {"ids": [A_ID]}),
    ]


def test_search_by_value_with_empty_filter_sends_only_the_value(api, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    result = run_module(sensor_visibility_exclusion_info, {"value": VALUE_A, "filter": ""})

    assert ids_of(result) == [A_ID]
    assert service.calls == [
        ("query_exclusions", {"filter": "value:'%s'" % VALUE_A, "offset": None, "limit": 500}),
        ("get_exclusions", {"ids": [A_ID]}),
    ]


def test_search_by_value_and_filter(api, run_module):
    # The user filter goes in parentheses so that a "," in it stays under the "+".
    service = api(query_exclusions=["query_by_value_filter"], get_exclusions=["get_one"])

    result = run_module(sensor_visibility_exclusion_info, {"value": VALUE_A, "filter": "applied_globally:false"})

    assert ids_of(result) == [A_ID]
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'%s'+(applied_globally:false)" % VALUE_A)),
        ("get_exclusions", {"ids": [A_ID]}),
    ]


def test_search_by_value_keeps_only_exact_values(api, run_module):
    """Drop the objects whose value is not the exact value.

    The exact value filter of the API never returns another value, so the
    recorded get_several response (three values) stands in for one that does.
    """
    service = api(query_exclusions=["query_filter_sorted"], get_exclusions=["get_several"])

    result = run_module(sensor_visibility_exclusion_info, {"value": VALUE_A})

    assert ids_of(result) == [A_ID]
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'%s'" % VALUE_A)),
        ("get_exclusions", {"ids": [B_ID, A_ID, C_ID]}),
    ]


def test_search_by_windows_value_escapes_backslash_and_quote(api, run_module):
    # The recorded search used this escaped filter and found the exclusion.
    service = api(query_exclusions=["query_by_value_windows"], get_exclusions=["get_windows"])

    result = run_module(sensor_visibility_exclusion_info, {"value": WINDOWS_VALUE})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [WINDOWS_ID]
    assert result["sensor_visibility_exclusions"][0]["value"] == WINDOWS_VALUE
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'C:\\\\%s-sve\\\\it\\'s\\\\*'" % PREFIX)),
        ("get_exclusions", {"ids": [WINDOWS_ID]}),
    ]


def search_with_deleted_id(fixture):
    """Return the Windows search with one more ID, of an exclusion deleted since.

    The tenant cannot delete an exclusion between the two calls of one module
    run, so this adds the missing ID of get_windows_deleted to a recorded search.
    """
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/query_by_value_windows"))
    response["body"]["resources"].append(DELETED_ID)
    response["body"]["meta"]["pagination"]["total"] = 2
    return response


def test_search_skips_exclusion_deleted_after_the_search(api, fixture, run_module):
    service = api(
        query_exclusions=[search_with_deleted_id(fixture)],
        get_exclusions=["get_windows_deleted"],
    )

    result = run_module(sensor_visibility_exclusion_info, {"filter": "value:'x'"})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [WINDOWS_ID]
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'x'")),
        ("get_exclusions", {"ids": [WINDOWS_ID, DELETED_ID]}),
    ]


def test_search_get_404_without_ids_still_fails(api, fixture, run_module):
    # Only a 404 that names each missing ID means "deleted meanwhile".
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/get_windows_deleted"))
    for err in response["body"]["errors"]:
        err.pop("id")
    service = api(query_exclusions=[search_with_deleted_id(fixture)], get_exclusions=[response])

    result = run_module(sensor_visibility_exclusion_info, {"filter": "value:'x'"})

    assert result["failed"] is True
    assert result["msg"] == "Not Found"
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'x'")),
        ("get_exclusions", {"ids": [WINDOWS_ID, DELETED_ID]}),
    ]


def test_search_with_no_match_makes_no_get_call(api, run_module):
    service = api(query_exclusions=["query_by_value_missing"])

    result = run_module(sensor_visibility_exclusion_info, {"value": FOLDER + "/none/*"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert result["sensor_visibility_exclusions"] == []
    assert service.calls == [("query_exclusions", search_kwargs(filter="value:'%s/none/*'" % FOLDER))]


def test_search_with_filter_and_sort_keeps_the_order(api, run_module):
    service = api(query_exclusions=["query_filter_sorted"], get_exclusions=["get_sorted"])

    result = run_module(sensor_visibility_exclusion_info, {"filter": MATCH_ALL, "sort": "value.asc"})

    # value.asc sorts in byte order, so B/ comes before a/.
    assert [e["value"] for e in result["sensor_visibility_exclusions"]] == [VALUE_B, VALUE_A, VALUE_C]
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter=MATCH_ALL, sort="value.asc")),
        ("get_exclusions", {"ids": [B_ID, A_ID, C_ID]}),
    ]


def test_search_with_sort_only(api, run_module):
    service = api(query_exclusions=["query_filter_sorted"], get_exclusions=["get_sorted"])

    run_module(sensor_visibility_exclusion_info, {"sort": "value.asc"})

    assert service.calls == [
        ("query_exclusions", search_kwargs(sort="value.asc")),
        ("get_exclusions", {"ids": [B_ID, A_ID, C_ID]}),
    ]


def test_search_reads_second_page(api, fixture, run_module):
    service = api(
        query_exclusions=[query_page(fixture, 0, 2, total=3), query_page(fixture, 2, 3, total=3)],
        get_exclusions=["get_sorted"],
    )

    result = run_module(sensor_visibility_exclusion_info, {"filter": MATCH_ALL})

    assert ids_of(result) == [B_ID, A_ID, C_ID]
    # The next offset is the number of IDs read so far.
    assert service.calls == [
        ("query_exclusions", {"filter": MATCH_ALL, "offset": None, "limit": 500}),
        ("query_exclusions", {"filter": MATCH_ALL, "offset": 2, "limit": 500}),
        ("get_exclusions", {"ids": [B_ID, A_ID, C_ID]}),
    ]


def test_search_with_more_than_500_ids_splits_the_get_calls(api, fixture, run_module):
    """Get the found IDs in calls of at most 500, in search order.

    The recorder does not make 501 exclusions, so this copies the recorded
    query_filter_sorted response with 501 IDs, and both get calls return
    the recorded get_one response.
    """
    ids = ["%032x" % i for i in range(1, 502)]
    response = copy.deepcopy(fixture("sensor_visibility_exclusion/query_filter_sorted"))
    response["body"]["resources"] = ids
    response["body"]["meta"]["pagination"]["offset"] = 501
    response["body"]["meta"]["pagination"]["total"] = 501
    service = api(query_exclusions=[response], get_exclusions=["get_one", "get_one"])

    result = run_module(sensor_visibility_exclusion_info, {"filter": MATCH_ALL})

    assert ids_of(result) == [A_ID, A_ID]
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter=MATCH_ALL)),
        ("get_exclusions", {"ids": ids[:500]}),
        ("get_exclusions", {"ids": ids[500:]}),
    ]


def test_search_bad_filter_fails_with_api_message(api, run_module):
    service = api(query_exclusions=["query_bad_filter"])

    result = run_module(sensor_visibility_exclusion_info, {"filter": "value:'"})

    assert result["failed"] is True
    assert result["msg"] == "Invalid filter expression supplied"
    assert result["errors"] == [{"code": 400, "message": "Invalid filter expression supplied"}]
    assert result["sensor_visibility_exclusions"] == []
    assert service.calls == [("query_exclusions", search_kwargs(filter="value:'"))]


def test_search_error_status_with_no_errors_fails(api, fixture, run_module):
    service = api(query_exclusions=[status_without_errors(fixture, "query_by_value")])

    result = run_module(sensor_visibility_exclusion_info, {"value": VALUE_A})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while getting sensor visibility exclusions"
    assert result["errors"] == []
    assert result["sensor_visibility_exclusions"] == []
    assert service.calls == [("query_exclusions", search_kwargs(filter="value:'%s'" % VALUE_A))]


def test_search_get_error_status_with_no_errors_fails(api, fixture, run_module):
    service = api(
        query_exclusions=["query_by_value"],
        get_exclusions=[status_without_errors(fixture, "get_one")],
    )

    result = run_module(sensor_visibility_exclusion_info, {"value": VALUE_A})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 500 while getting sensor visibility exclusions"
    assert result["errors"] == []
    assert result["sensor_visibility_exclusions"] == []
    assert service.calls == [
        ("query_exclusions", search_kwargs(filter="value:'%s'" % VALUE_A)),
        ("get_exclusions", {"ids": [A_ID]}),
    ]


def test_search_exception_fails_with_message(api, run_module):
    service = api(query_exclusions=[Exception("connection reset")])

    result = run_module(sensor_visibility_exclusion_info, {"filter": MATCH_ALL})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting sensor visibility exclusions: connection reset"
    assert result["sensor_visibility_exclusions"] == []
    assert service.calls == [("query_exclusions", search_kwargs(filter=MATCH_ALL))]


# Check mode and repeated runs


@pytest.mark.parametrize(
    "args, responses, calls",
    [
        (
            {"ids": [A_ID]},
            {"get_exclusions": ["get_one"]},
            [("get_exclusions", {"ids": [A_ID]})],
        ),
        (
            {"value": VALUE_A},
            {"query_exclusions": ["query_by_value"], "get_exclusions": ["get_one"]},
            [
                ("query_exclusions", search_kwargs(filter="value:'%s'" % VALUE_A)),
                ("get_exclusions", {"ids": [A_ID]}),
            ],
        ),
    ],
    ids=["by-id", "by-value"],
)
def test_check_mode_makes_the_same_read_calls(api, run_module, args, responses, calls):
    normal = api(**responses)
    expected = run_module(sensor_visibility_exclusion_info, args)
    checked = api(**responses)

    result = run_module(sensor_visibility_exclusion_info, args, check_mode=True)

    assert result["changed"] is False
    assert result["sensor_visibility_exclusions"] == expected["sensor_visibility_exclusions"]
    assert normal.calls == calls
    assert checked.calls == calls


def test_repeated_search_is_not_changed(api, run_module):
    service = api(query_exclusions=["query_by_value"], get_exclusions=["get_one"])

    first = run_module(sensor_visibility_exclusion_info, {"value": VALUE_A})
    second = run_module(sensor_visibility_exclusion_info, {"value": VALUE_A})

    assert first["changed"] is False
    assert second["changed"] is False
    assert second["sensor_visibility_exclusions"] == first["sensor_visibility_exclusions"]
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
        ({"ids": [A_ID], "value": VALUE_A}, "parameters are mutually exclusive: ids|value"),
        ({"ids": [A_ID], "filter": "x"}, "parameters are mutually exclusive: ids|filter"),
        ({"ids": [A_ID], "sort": "value.asc"}, "parameters are mutually exclusive: ids|sort"),
    ],
    ids=["empty-value", "empty-id", "blank-id", "ids-and-value", "ids-and-filter", "ids-and-sort"],
)
def test_invalid_arguments_fail(api, run_module, args, message):
    service = api()

    result = run_module(sensor_visibility_exclusion_info, args)

    assert result["failed"] is True
    assert result["msg"] == message
    assert service.calls == []


def test_sort_outside_choices_fails(api, run_module):
    # created_by.asc returns no results and no error from the API, so it is not a choice.
    service = api()

    result = run_module(sensor_visibility_exclusion_info, {"sort": "created_by.asc"})

    assert result["failed"] is True
    assert result["msg"].startswith("value of sort must be one of: value.asc, value.desc,")
    assert result["msg"].endswith("got: created_by.asc")
    assert service.calls == []


def test_missing_falconpy_fails(api, run_module, monkeypatch):
    monkeypatch.setattr(sensor_visibility_exclusion_info, "HAS_FALCONPY", False)
    monkeypatch.setattr(sensor_visibility_exclusion_info, "FALCONPY_IMPORT_ERROR", "ImportError: falconpy")
    service = api()

    result = run_module(sensor_visibility_exclusion_info, {})

    assert result["failed"] is True
    assert result["msg"] == missing_required_lib("falconpy")
    assert service.calls == []
