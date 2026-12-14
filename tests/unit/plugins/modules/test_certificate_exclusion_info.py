# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest
from ansible.module_utils.basic import missing_required_lib

from ansible_collections.crowdstrike.falcon.plugins.module_utils import exclusion_utils, falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import certificate_exclusion_info

# The names that record_certificate_exclusion() used for its throwaway exclusions.
PREFIX = "ansible-unit-fixture-cbe"
ALPHA = PREFIX + "-alpha"
UPPER_BETA = PREFIX + "-Beta"
BETA = PREFIX + "-beta"
SAME = PREFIX + "-same"
SPECIAL = PREFIX + "-it's\\x"
MATCH_ALL = "name:*'%s-*'" % PREFIX
# The fake IDs that the Sanitizer gave them.
ALPHA_ID = "00000000000000000000000000000001"
BETA_ID = "00000000000000000000000000000005"
SPECIAL_ID = "00000000000000000000000000000006"
UPPER_BETA_ID = "00000000000000000000000000000009"
SAME_IDS = ["00000000000000000000000000000010", "00000000000000000000000000000011"]
# The ID that does not exist. A missing ID is in no response, so the
# Sanitizer never saw it.
MISSING_ID = "f" * 32
# The search order of name.asc and name.desc over the six fixture exclusions.
ASC_IDS = [UPPER_BETA_ID, ALPHA_ID, BETA_ID, SPECIAL_ID] + SAME_IDS
DESC_IDS = SAME_IDS + [SPECIAL_ID, BETA_ID, ALPHA_ID, UPPER_BETA_ID]
# An ID with hex letters, as the API returns them: lower case.
LETTERS_ID = "abcdef1234567890abcdef1234567890"
UNEXPECTED = "Unexpected status 500 while getting certificate based exclusions"


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches certificate_exclusion_info with recorded responses."""

    def make(**responses):
        return falcon_api(
            exclusion_utils,
            {
                method: [
                    case if isinstance(case, (dict, Exception)) else fixture("certificate_exclusion/" + case)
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


def get_call(ids):
    return ("get_exclusions", {"ids": ids})


def query_call(**kwargs):
    # The module sends filter and sort only when set, offset=None and limit=100.
    return ("query_certificates", dict(kwargs, offset=None, limit=100))


def ids_of(result):
    return [e["id"] for e in result["certificate_exclusions"]]


def get_order(fixture, case):
    """Return the IDs of a recorded get response, in the order the API gave them."""
    return [r["id"] for r in fixture("certificate_exclusion/" + case)["body"]["resources"]]


def with_ids(fixture, case, ids):
    """Return a copy of a recorded get response with one object per ID.

    The recorder does not make more than 100 exclusions, so this copies the
    first recorded object with the ID of each object.
    """
    response = copy.deepcopy(fixture("certificate_exclusion/" + case))
    item = response["body"]["resources"][0]
    response["body"]["resources"] = [dict(item, id=i) for i in ids]
    return response


def status_without_errors(fixture, case, status=500):
    """Return a recorded response with another status and errors: [].

    The tenant cannot give a 500 with no errors on demand, so this copies a
    recorded response and changes only the status and the errors.
    """
    response = copy.deepcopy(fixture("certificate_exclusion/" + case))
    response["status_code"] = status
    response["body"]["errors"] = []
    return response


# Get by ID


def test_get_by_one_id(api, run_module):
    service = api(get_exclusions=["get_one"])

    result = run_module(certificate_exclusion_info, {"ids": [ALPHA_ID]})

    assert result["changed"] is False
    assert ids_of(result) == [ALPHA_ID]
    exclusion = result["certificate_exclusions"][0]
    assert exclusion["name"] == ALPHA
    assert exclusion["description"] == "Fixture description"
    assert exclusion["comment"] == "Fixture comment"
    assert exclusion["status"] == "enabled"
    assert exclusion["certificate"]["issuer"] == "CN=%s-ca" % PREFIX
    assert "errors" not in result
    assert service.calls == [get_call([ALPHA_ID])]


def test_get_by_several_ids(api, run_module):
    service = api(get_exclusions=["get_several"])

    result = run_module(certificate_exclusion_info, {"ids": [ALPHA_ID, BETA_ID, SPECIAL_ID]})

    assert ids_of(result) == [ALPHA_ID, BETA_ID, SPECIAL_ID]
    assert result["certificate_exclusions"][2]["name"] == SPECIAL
    assert service.calls == [get_call([ALPHA_ID, BETA_ID, SPECIAL_ID])]


def test_get_by_ids_returns_the_requested_order(api, fixture, run_module):
    # The get call does not keep the order of the IDs; the module puts it back.
    service = api(get_exclusions=["get_sorted_asc"])

    result = run_module(certificate_exclusion_info, {"ids": ASC_IDS})

    assert not result.get("failed"), result.get("msg")
    assert ASC_IDS != get_order(fixture, "get_sorted_asc")
    assert ids_of(result) == ASC_IDS
    assert service.calls == [get_call(ASC_IDS)]


def test_get_by_upper_case_space_and_repeated_id_sends_lower_case_once(api, fixture, run_module):
    """Send each ID once, stripped and in lower case.

    The fake IDs of the fixtures are only digits, so their upper case form is
    the same string. This copies get_one with an ID that has hex letters.
    """
    response = with_ids(fixture, "get_one", [LETTERS_ID])
    service = api(get_exclusions=[response])

    result = run_module(certificate_exclusion_info, {"ids": [LETTERS_ID.upper(), " %s " % LETTERS_ID, LETTERS_ID]})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [LETTERS_ID]
    assert service.calls == [get_call([LETTERS_ID])]


def test_get_upper_case_id_response_is_found(api, fixture, run_module):
    """Match a found ID in any case with the lower case request ID.

    The recorded get_upper call sent an upper case ID and got the object.
    This copy gives the found object an upper case ID with hex letters.
    """
    response = copy.deepcopy(fixture("certificate_exclusion/get_upper"))
    response["body"]["resources"][0]["id"] = LETTERS_ID.upper()
    service = api(get_exclusions=[response])

    result = run_module(certificate_exclusion_info, {"ids": [LETTERS_ID]})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [LETTERS_ID.upper()]
    assert service.calls == [get_call([LETTERS_ID])]


def test_get_missing_id_fails(api, run_module):
    # The API gives 200 and resources: null for a missing ID, not a 404.
    service = api(get_exclusions=["get_missing"])

    result = run_module(certificate_exclusion_info, {"ids": [MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Certificate exclusion not found: %s" % MISSING_ID
    assert result["certificate_exclusions"] == []
    assert result["errors"] == []
    assert service.calls == [get_call([MISSING_ID])]


def test_get_real_and_missing_id_fails_with_found_exclusion(api, run_module):
    service = api(get_exclusions=["get_one_missing"])

    result = run_module(certificate_exclusion_info, {"ids": [ALPHA_ID, MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Certificate exclusion not found: %s" % MISSING_ID
    assert ids_of(result) == [ALPHA_ID]
    assert result["errors"] == []
    assert service.calls == [get_call([ALPHA_ID, MISSING_ID])]


def test_get_route_404_fails(api, fixture, run_module):
    """A get 404 whose error names no ID fails with the API message.

    The tenant cannot give a route 404 on demand, so this copies
    get_one_missing with the status and the error of a route 404.
    """
    message = "Not Found: Please provide trace-id='00000000-0000-0000-0000-000000000000' to support"
    response = copy.deepcopy(fixture("certificate_exclusion/get_one_missing"))
    response["status_code"] = 404
    response["body"]["errors"] = [{"code": 404, "message": message}]
    service = api(get_exclusions=[response])

    result = run_module(certificate_exclusion_info, {"ids": [ALPHA_ID, MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == message
    assert service.calls == [get_call([ALPHA_ID, MISSING_ID])]


def test_get_by_more_than_100_ids_splits_the_calls(api, fixture, run_module):
    # The API takes at most 100 IDs in a get call.
    ids = ["%032x" % i for i in range(1, 102)]
    service = api(get_exclusions=[with_ids(fixture, "get_one", ids[:100]), with_ids(fixture, "get_one", ids[100:])])

    result = run_module(certificate_exclusion_info, {"ids": ids})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == ids
    assert service.calls == [get_call(ids[:100]), get_call(ids[100:])]


def test_get_error_status_with_no_errors_fails(api, fixture, run_module):
    service = api(get_exclusions=[status_without_errors(fixture, "get_one")])

    result = run_module(certificate_exclusion_info, {"ids": [ALPHA_ID]})

    assert result["failed"] is True
    assert result["msg"] == UNEXPECTED
    assert result["errors"] == []
    # The get is retried after a 5xx, then the module fails.
    assert service.calls == [get_call([ALPHA_ID])] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def test_get_by_empty_id_list_makes_no_call(api, run_module, mocker):
    # An empty list means "no IDs", not "every exclusion"; no token request.
    service = api()
    auth = mocker.patch.object(exclusion_utils, "authenticate")

    result = run_module(certificate_exclusion_info, {"ids": []})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert result["certificate_exclusions"] == []
    assert auth.call_count == 0
    assert service.calls == []


def test_get_exception_fails_with_message(api, run_module):
    service = api(get_exclusions=[Exception("connection reset")])

    result = run_module(certificate_exclusion_info, {"ids": [ALPHA_ID]})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting certificate based exclusions: connection reset"
    assert result["certificate_exclusions"] == []
    assert service.calls == [get_call([ALPHA_ID])]


# Search


def test_search_with_no_option_reads_all(api, run_module):
    # query_all has other tenant exclusions too; get_sorted_asc stands in for
    # their objects. The kwargs are what this test checks.
    service = api(query_certificates=["query_all"], get_exclusions=["get_sorted_asc"])

    result = run_module(certificate_exclusion_info, {})

    assert not result.get("failed"), result.get("msg")
    assert service.calls[0] == query_call()
    assert [m for m, _kwargs in service.calls] == ["query_certificates", "get_exclusions"]
    assert len(service.calls[1][1]["ids"]) == 14


def test_search_by_name(api, run_module):
    service = api(query_certificates=["query_by_name"], get_exclusions=["get_one"])

    result = run_module(certificate_exclusion_info, {"name": ALPHA})

    assert ids_of(result) == [ALPHA_ID]
    assert service.calls == [query_call(filter="name:'%s'" % ALPHA), get_call([ALPHA_ID])]


def test_search_by_name_is_case_sensitive(api, run_module):
    # The exact name filter does not match -Beta for -beta.
    service = api(query_certificates=["query_by_name_case"], get_exclusions=["get_several"])

    result = run_module(certificate_exclusion_info, {"name": BETA})

    assert ids_of(result) == [BETA_ID]
    assert service.calls == [query_call(filter="name:'%s'" % BETA), get_call([BETA_ID])]


def test_search_by_name_drops_other_names(api, run_module):
    # A guard: an object with another name (here in another case) is dropped.
    service = api(query_certificates=["query_sorted_asc"], get_exclusions=["get_sorted_asc"])

    result = run_module(certificate_exclusion_info, {"name": BETA})

    assert ids_of(result) == [BETA_ID]
    assert service.calls == [query_call(filter="name:'%s'" % BETA), get_call(ASC_IDS)]


def test_search_by_name_keeps_every_object_with_that_name(api, run_module):
    service = api(query_certificates=["query_by_name_same"], get_exclusions=["get_name_same"])

    result = run_module(certificate_exclusion_info, {"name": SAME})

    assert ids_of(result) == SAME_IDS
    assert service.calls == [query_call(filter="name:'%s'" % SAME), get_call(SAME_IDS)]


def test_search_by_name_escapes_quote_and_backslash(api, run_module):
    service = api(query_certificates=["query_by_name_special"], get_exclusions=["get_name_special"])

    result = run_module(certificate_exclusion_info, {"name": SPECIAL})

    assert ids_of(result) == [SPECIAL_ID]
    assert service.calls == [
        query_call(filter="name:'%s-it\\'s\\\\x'" % PREFIX),
        get_call([SPECIAL_ID]),
    ]


def test_search_by_name_is_not_stripped(api, run_module):
    # The API keeps spaces in a name, so the name goes into the filter as is.
    name = ALPHA + " "
    service = api(query_certificates=["query_empty"])

    result = run_module(certificate_exclusion_info, {"name": name})

    assert not result.get("failed"), result.get("msg")
    assert result["certificate_exclusions"] == []
    assert service.calls == [query_call(filter="name:'%s'" % name)]


def test_search_by_name_and_filter_joins_them(api, run_module):
    service = api(query_certificates=["query_name_filter"], get_exclusions=["get_one"])

    result = run_module(certificate_exclusion_info, {"name": ALPHA, "filter": "status:'enabled'"})

    assert ids_of(result) == [ALPHA_ID]
    assert service.calls == [query_call(filter="name:'%s'+(status:'enabled')" % ALPHA), get_call([ALPHA_ID])]


def test_search_with_filter_sends_it_as_given(api, run_module):
    service = api(query_certificates=["query_status_disabled"], get_exclusions=["get_deleted"])
    fql = "%s+status:'disabled'" % MATCH_ALL

    result = run_module(certificate_exclusion_info, {"filter": fql})

    assert ids_of(result) == [UPPER_BETA_ID]
    assert result["certificate_exclusions"][0]["status"] == "disabled"
    assert service.calls == [query_call(filter=fql), get_call([UPPER_BETA_ID])]


@pytest.mark.parametrize(
    "sort, query, get, ids",
    [
        ("name.asc", "query_sorted_asc", "get_sorted_asc", ASC_IDS),
        ("name.desc", "query_sorted_desc", "get_sorted_desc", DESC_IDS),
    ],
    ids=["asc", "desc"],
)
def test_search_with_sort_returns_search_order(api, fixture, run_module, sort, query, get, ids):
    # The get call returns the objects in another order than the search.
    service = api(query_certificates=[query], get_exclusions=[get])

    result = run_module(certificate_exclusion_info, {"filter": MATCH_ALL, "sort": sort})

    assert ids != get_order(fixture, get)
    assert ids_of(result) == ids
    assert service.calls == [query_call(filter=MATCH_ALL, sort=sort), get_call(ids)]


def test_search_with_no_match_makes_no_get_call(api, run_module):
    service = api(query_certificates=["query_empty"])

    result = run_module(certificate_exclusion_info, {"filter": "name:'%s-none'" % PREFIX})

    assert not result.get("failed"), result.get("msg")
    assert result["certificate_exclusions"] == []
    assert service.calls == [query_call(filter="name:'%s-none'" % PREFIX)]


def test_search_with_more_than_100_ids_reads_pages_and_splits_the_get_calls(api, fixture, run_module):
    """Read pages of 100 and get the IDs in calls of at most 100.

    The recorder does not make 101 exclusions, so this copies the recorded
    query_sorted_asc and get_one responses with 101 IDs.
    """
    ids = ["%032x" % i for i in range(1, 102)]
    pages = []
    for start, end in ((0, 100), (100, 101)):
        page = copy.deepcopy(fixture("certificate_exclusion/query_sorted_asc"))
        page["body"]["resources"] = ids[start:end]
        page["body"]["meta"]["pagination"].update(offset=end, total=101)
        pages.append(page)
    service = api(
        query_certificates=pages,
        get_exclusions=[with_ids(fixture, "get_one", ids[:100]), with_ids(fixture, "get_one", ids[100:])],
    )

    result = run_module(certificate_exclusion_info, {"filter": MATCH_ALL})

    assert ids_of(result) == ids
    assert service.calls == [
        query_call(filter=MATCH_ALL),
        ("query_certificates", {"filter": MATCH_ALL, "offset": 100, "limit": 100}),
        get_call(ids[:100]),
        get_call(ids[100:]),
    ]


def test_search_skips_exclusion_deleted_after_the_search(api, fixture, run_module):
    """An exclusion deleted between the search and the get is left out.

    The tenant cannot delete an exclusion between the two calls of one run,
    so this adds the missing ID to a recorded search.
    """
    response = copy.deepcopy(fixture("certificate_exclusion/query_status_disabled"))
    response["body"]["resources"] = [UPPER_BETA_ID, MISSING_ID]
    response["body"]["meta"]["pagination"].update(offset=2, total=2)
    service = api(query_certificates=[response], get_exclusions=["get_deleted"])

    result = run_module(certificate_exclusion_info, {"filter": MATCH_ALL})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [UPPER_BETA_ID]
    assert service.calls == [query_call(filter=MATCH_ALL), get_call([UPPER_BETA_ID, MISSING_ID])]


def test_search_bad_filter_fails_with_api_message(api, run_module):
    # A filter with bad syntax gives 500 from this API.
    service = api(query_certificates=["query_bad_filter"])

    result = run_module(certificate_exclusion_info, {"filter": "name:'x"})

    assert result["failed"] is True
    assert result["msg"].startswith("Internal Server Error: Please provide trace-id=")
    assert [e["code"] for e in result["errors"]] == [500]
    assert result["certificate_exclusions"] == []
    # The search is retried after a 5xx, then the module fails.
    assert service.calls == [query_call(filter="name:'x")] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def test_search_429_is_retried(api, fixture, run_module, clock):
    response = status_without_errors(fixture, "query_by_name", status=429)
    response["body"]["errors"] = [{"code": 429, "message": "API rate limit exceeded."}]
    response["headers"] = {}
    service = api(query_certificates=[response, "query_by_name"], get_exclusions=["get_one"])

    result = run_module(certificate_exclusion_info, {"name": ALPHA})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [ALPHA_ID]
    assert service.calls == [query_call(filter="name:'%s'" % ALPHA)] * 2 + [get_call([ALPHA_ID])]
    assert clock.sleeps == [falconpy_utils.RATE_LIMIT_DEFAULT_WAIT]


def test_search_get_error_status_with_no_errors_fails(api, fixture, run_module):
    service = api(query_certificates=["query_by_name"], get_exclusions=[status_without_errors(fixture, "get_one")])

    result = run_module(certificate_exclusion_info, {"name": ALPHA})

    assert result["failed"] is True
    assert result["msg"] == UNEXPECTED
    assert result["errors"] == []
    assert result["certificate_exclusions"] == []
    assert service.calls == (
        [query_call(filter="name:'%s'" % ALPHA)]
        + [get_call([ALPHA_ID])] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)
    )


def test_search_exception_fails_with_message(api, run_module):
    service = api(query_certificates=[Exception("connection reset")])

    result = run_module(certificate_exclusion_info, {"filter": MATCH_ALL})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting certificate based exclusions: connection reset"
    assert result["certificate_exclusions"] == []
    assert service.calls == [query_call(filter=MATCH_ALL)]


def test_check_mode_makes_the_same_read_calls(api, run_module):
    service = api(query_certificates=["query_by_name"], get_exclusions=["get_one"])

    result = run_module(certificate_exclusion_info, {"name": ALPHA}, check_mode=True)

    assert result["changed"] is False
    assert ids_of(result) == [ALPHA_ID]
    assert service.calls == [query_call(filter="name:'%s'" % ALPHA), get_call([ALPHA_ID])]


# Argument validation


@pytest.mark.parametrize(
    "args, message",
    [
        ({"name": ""}, "Parameter 'name' must not be empty"),
        ({"name": "  "}, "Parameter 'name' must not be empty"),
        ({"ids": [ALPHA_ID, ""]}, "Parameter 'ids' must not contain an empty ID"),
        ({"ids": [ALPHA_ID, "  "]}, "Parameter 'ids' must not contain an empty ID"),
        ({"ids": [ALPHA_ID], "name": ALPHA}, "parameters are mutually exclusive: ids|name"),
        ({"ids": [ALPHA_ID], "filter": "x"}, "parameters are mutually exclusive: ids|filter"),
        ({"ids": [ALPHA_ID], "sort": "name.asc"}, "parameters are mutually exclusive: ids|sort"),
    ],
    ids=["empty-name", "blank-name", "empty-id", "blank-id", "ids-and-name", "ids-and-filter", "ids-and-sort"],
)
def test_invalid_arguments_fail(api, run_module, args, message):
    service = api()

    result = run_module(certificate_exclusion_info, args)

    assert result["failed"] is True
    assert result["msg"] == message
    assert service.calls == []


def test_sort_outside_choices_fails(api, run_module):
    service = api()

    result = run_module(certificate_exclusion_info, {"sort": "status.asc"})

    assert result["failed"] is True
    assert result["msg"].startswith("value of sort must be one of: name.asc, name.desc,")
    assert result["msg"].endswith("got: status.asc")
    assert service.calls == []


def test_missing_falconpy_fails(api, run_module, monkeypatch):
    monkeypatch.setattr(certificate_exclusion_info, "HAS_FALCONPY", False)
    monkeypatch.setattr(certificate_exclusion_info, "FALCONPY_IMPORT_ERROR", "ImportError: falconpy")
    service = api()

    result = run_module(certificate_exclusion_info, {})

    assert result["failed"] is True
    assert result["msg"] == missing_required_lib("falconpy")
    assert service.calls == []
