# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest
from ansible.module_utils.basic import missing_required_lib

from ansible_collections.crowdstrike.falcon.plugins.module_utils import exclusion_utils, falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import ioa_exclusion_info

# The names that record_ioa_exclusion() used for its throwaway exclusions.
PREFIX = "ansible-unit-fixture-ioae"
ALPHA = PREFIX + "-alpha"
BETA_GAMMA = PREFIX + "-Beta-Gamma"
GAMMA_BETA = PREFIX + "-gamma-beta"
SAME = PREFIX + "-same"
PARENTS = PREFIX + "-parents"
MATCH_ALL = "name:~'%s'" % PREFIX
# The fake IDs that the Sanitizer gave them.
ALPHA_ID = "00000000000000000000000000000001"
BETA_GAMMA_ID = "00000000000000000000000000000004"
PARENTS_ID = "00000000000000000000000000000005"
GAMMA_BETA_ID = "00000000000000000000000000000009"
SAME_IDS = ["00000000000000000000000000000010", "00000000000000000000000000000011"]
# The ID that does not exist ("f" * 32 in the recorder), after sanitizing.
MISSING_ID = "00000000000000000000000000000006"
# The order of name.asc and name.desc over the six fixture exclusions.
ASC_IDS = [BETA_GAMMA_ID, ALPHA_ID, GAMMA_BETA_ID, PARENTS_ID] + SAME_IDS
DESC_IDS = SAME_IDS + [PARENTS_ID, GAMMA_BETA_ID, ALPHA_ID, BETA_GAMMA_ID]
# An ID with hex letters, as the API returns them: lower case.
LETTERS_ID = "abcdef1234567890abcdef1234567890"
# The 404 errors of this API have no id key.
NOT_FOUND = [{"code": 404, "message": "No resource found with ID %s" % MISSING_ID}]
UNEXPECTED = "Unexpected status 500 while getting IOA exclusions"


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches ioa_exclusion_info with recorded responses."""

    def make(**responses):
        return falcon_api(
            exclusion_utils,
            {
                method: [
                    case if isinstance(case, (dict, Exception)) else fixture("ioa_exclusion/" + case)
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


def get_call(ids):
    return ("get_ss_exclusion_rules_v2", {"ids": ids})


def query_call(**kwargs):
    return ("query_ss_exclusions", search_kwargs(**kwargs))


def ids_of(result):
    return [e["id"] for e in result["ioa_exclusions"]]


def status_without_errors(fixture, case, status=500):
    """Return a recorded response with another status and errors: [].

    The tenant cannot give a 500 with no errors on demand, so this copies a
    recorded response and changes only the status and the errors.
    """
    response = copy.deepcopy(fixture("ioa_exclusion/" + case))
    response["status_code"] = status
    response["body"]["errors"] = []
    return response


# Get by ID


def test_get_by_one_id(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["get_one"])

    result = run_module(ioa_exclusion_info, {"ids": [ALPHA_ID]})

    assert result["changed"] is False
    assert ids_of(result) == [ALPHA_ID]
    exclusion = result["ioa_exclusions"][0]
    assert exclusion["name"] == ALPHA
    assert exclusion["description"] == "Fixture description"
    assert exclusion["pattern_id"] == "30113"
    assert "errors" not in result
    assert service.calls == [get_call([ALPHA_ID])]


def test_get_by_several_ids_keeps_order(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["get_several"])

    result = run_module(ioa_exclusion_info, {"ids": [ALPHA_ID, BETA_GAMMA_ID, PARENTS_ID]})

    assert ids_of(result) == [ALPHA_ID, BETA_GAMMA_ID, PARENTS_ID]
    parents = result["ioa_exclusions"][2]
    assert parents["parent_ifn_regex"] == ".*/tmp/%s/ep" % PREFIX
    assert parents["grandparent_cl_regex"] == ".*%s-eg.*" % PREFIX
    assert service.calls == [get_call([ALPHA_ID, BETA_GAMMA_ID, PARENTS_ID])]


def get_one_with_letters(fixture):
    """Return the recorded get_one response with an ID that has hex letters.

    The fake IDs of the fixtures are only digits, so their upper case form is
    the same string. The tenant IDs have letters, and the recorder cannot keep
    them. This changes only the ID of the exclusion.
    """
    response = copy.deepcopy(fixture("ioa_exclusion/get_one"))
    response["body"]["resources"][0]["id"] = LETTERS_ID
    return response


def test_get_by_upper_case_id_sends_lower_case_once(api, fixture, run_module):
    # Repeated IDs come back repeated, so the module sends each ID once,
    # stripped and in lower case, and compares the found IDs in lower case.
    service = api(get_ss_exclusion_rules_v2=[get_one_with_letters(fixture)])

    result = run_module(ioa_exclusion_info, {"ids": [LETTERS_ID.upper(), " %s " % LETTERS_ID]})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [LETTERS_ID]
    assert service.calls == [get_call([LETTERS_ID])]


def test_get_upper_case_id_found_in_upper_case(api, fixture, run_module):
    """Match a found ID in any case with the lower case request ID.

    The recorded get_upper call sent an upper case ID and got the object. This
    copy gives the found object an upper case ID to show the compare is in
    lower case.
    """
    response = copy.deepcopy(fixture("ioa_exclusion/get_upper"))
    response["body"]["resources"][0]["id"] = LETTERS_ID.upper()
    service = api(get_ss_exclusion_rules_v2=[response])

    result = run_module(ioa_exclusion_info, {"ids": [LETTERS_ID]})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [LETTERS_ID.upper()]
    assert service.calls == [get_call([LETTERS_ID])]


def test_get_by_ids_sends_each_id_once_in_order(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["get_several"])

    result = run_module(ioa_exclusion_info, {"ids": [ALPHA_ID, BETA_GAMMA_ID, ALPHA_ID, PARENTS_ID, BETA_GAMMA_ID]})

    assert ids_of(result) == [ALPHA_ID, BETA_GAMMA_ID, PARENTS_ID]
    assert service.calls == [get_call([ALPHA_ID, BETA_GAMMA_ID, PARENTS_ID])]


def test_get_missing_id_fails(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["get_missing"])

    result = run_module(ioa_exclusion_info, {"ids": [MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "IOA exclusion not found: %s" % MISSING_ID
    assert result["ioa_exclusions"] == []
    assert result["errors"] == NOT_FOUND
    assert service.calls == [get_call([MISSING_ID])]


def test_get_real_and_missing_id_fails_with_found_exclusion(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["get_one_missing"])

    result = run_module(ioa_exclusion_info, {"ids": [ALPHA_ID, MISSING_ID]})

    assert result["failed"] is True
    # The errors name no ID, so the missing IDs are the request minus the found ones.
    assert result["msg"] == "IOA exclusion not found: %s" % MISSING_ID
    assert ids_of(result) == [ALPHA_ID]
    assert result["errors"] == NOT_FOUND
    assert service.calls == [get_call([ALPHA_ID, MISSING_ID])]


def test_get_by_more_than_500_ids_splits_the_calls(api, run_module):
    """Send at most 500 IDs in each get call.

    The recorder does not make 501 exclusions, so both calls return the
    recorded get_one response, and the IDs that were not found fail the run.
    The test checks the IDs of each call.
    """
    ids = ["%032x" % i for i in range(2, 503)]
    service = api(get_ss_exclusion_rules_v2=["get_one", "get_one"])

    result = run_module(ioa_exclusion_info, {"ids": ids})

    assert result["failed"] is True
    assert result["msg"] == "IOA exclusion not found: %s" % ", ".join(ids)
    assert ids_of(result) == [ALPHA_ID, ALPHA_ID]
    assert service.calls == [get_call(ids[:500]), get_call(ids[500:])]


def test_get_by_501_ids_found_in_two_calls(api, fixture, run_module):
    """Collect the found exclusions of every get call.

    The recorder does not make 501 exclusions, so this copies get_one with
    the ID of each call.
    """
    ids = ["%032x" % i for i in range(1, 502)]
    first = copy.deepcopy(fixture("ioa_exclusion/get_one"))
    item = first["body"]["resources"][0]
    first["body"]["resources"] = [dict(item, id=i) for i in ids[:500]]
    second = copy.deepcopy(fixture("ioa_exclusion/get_one"))
    second["body"]["resources"][0]["id"] = ids[500]
    service = api(get_ss_exclusion_rules_v2=[first, second])

    result = run_module(ioa_exclusion_info, {"ids": ids})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == ids
    assert service.calls == [get_call(ids[:500]), get_call(ids[500:])]


def test_exception_after_first_get_keeps_found_exclusions(api, run_module):
    # The first get call worked; the second raised. Report what was found.
    ids = ["%032x" % i for i in range(1, 502)]
    service = api(get_ss_exclusion_rules_v2=["get_one", Exception("connection reset")])

    result = run_module(ioa_exclusion_info, {"ids": ids})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting IOA exclusions: connection reset"
    assert ids_of(result) == [ALPHA_ID]
    assert service.calls == [get_call(ids[:500]), get_call(ids[500:])]


def test_get_error_status_with_no_errors_fails(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[status_without_errors(fixture, "get_one")])

    result = run_module(ioa_exclusion_info, {"ids": [ALPHA_ID]})

    assert result["failed"] is True
    assert result["msg"] == UNEXPECTED
    assert result["errors"] == []
    assert ids_of(result) == [ALPHA_ID]
    # The get is retried after a 5xx, then the module fails.
    assert service.calls == [get_call([ALPHA_ID])] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def test_get_error_status_with_errors_fails_with_api_message(api, fixture, run_module):
    """Fail with the API message for an error that is not a 404.

    The tenant gives only 404 errors for a get, so this copies get_missing
    with a 500 status and error.
    """
    response = copy.deepcopy(fixture("ioa_exclusion/get_missing"))
    response["status_code"] = 500
    response["body"]["errors"] = [{"code": 500, "message": "Internal Server Error"}]
    service = api(get_ss_exclusion_rules_v2=[response])

    result = run_module(ioa_exclusion_info, {"ids": [MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Internal Server Error"
    assert result["errors"] == [{"code": 500, "message": "Internal Server Error"}]
    # The get is retried after a 5xx, then the module fails.
    assert service.calls == [get_call([MISSING_ID])] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def test_get_by_empty_id_list_makes_no_call(api, run_module):
    # An empty list means "no IDs", not "every exclusion".
    service = api()

    result = run_module(ioa_exclusion_info, {"ids": []})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert result["ioa_exclusions"] == []
    assert service.calls == []


def test_api_exception_fails_with_message(api, run_module):
    service = api(get_ss_exclusion_rules_v2=[Exception("connection reset")])

    result = run_module(ioa_exclusion_info, {"ids": [ALPHA_ID]})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting IOA exclusions: connection reset"
    assert result["ioa_exclusions"] == []
    assert service.calls == [get_call([ALPHA_ID])]


# Search


def test_search_with_no_option_reads_all(api, run_module):
    # query_all has other tenant exclusions too; get_sorted_asc stands in for
    # their objects. The kwargs are what this test checks.
    service = api(query_ss_exclusions=["query_all"], get_ss_exclusion_rules_v2=["get_sorted_asc"])

    result = run_module(ioa_exclusion_info, {})

    assert result["changed"] is False
    assert ids_of(result) == ASC_IDS
    all_ids = service.calls[1][1]["ids"]
    assert len(all_ids) == 13
    assert service.calls == [query_call(), get_call(all_ids)]


def test_search_with_empty_filter_sends_no_filter(api, run_module):
    service = api(query_ss_exclusions=["query_sorted_asc"], get_ss_exclusion_rules_v2=["get_sorted_asc"])

    run_module(ioa_exclusion_info, {"filter": ""})

    assert service.calls == [query_call(), get_call(ASC_IDS)]


def test_search_with_filter_sends_it_as_given(api, run_module):
    service = api(query_ss_exclusions=["query_sorted_asc"], get_ss_exclusion_rules_v2=["get_sorted_asc"])

    result = run_module(ioa_exclusion_info, {"filter": MATCH_ALL})

    assert ids_of(result) == ASC_IDS
    assert service.calls == [query_call(filter=MATCH_ALL), get_call(ASC_IDS)]


def test_search_by_name(api, run_module):
    service = api(query_ss_exclusions=["query_by_name"], get_ss_exclusion_rules_v2=["get_one"])

    result = run_module(ioa_exclusion_info, {"name": ALPHA})

    assert result["changed"] is False
    assert ids_of(result) == [ALPHA_ID]
    assert service.calls == [query_call(filter="name:~'%s'" % ALPHA), get_call([ALPHA_ID])]


def test_search_by_name_drops_other_names_with_the_same_words(api, run_module):
    # The ~ filter found both names (same words, other case and order).
    service = api(query_ss_exclusions=["query_by_name_words"], get_ss_exclusion_rules_v2=["get_name_words"])

    result = run_module(ioa_exclusion_info, {"name": BETA_GAMMA})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [BETA_GAMMA_ID]
    assert result["ioa_exclusions"][0]["name"] == BETA_GAMMA
    assert service.calls == [
        query_call(filter="name:~'%s'" % BETA_GAMMA),
        get_call([BETA_GAMMA_ID, GAMMA_BETA_ID]),
    ]


def test_search_by_name_keeps_every_object_with_that_name(api, run_module):
    # Names are not unique.
    service = api(query_ss_exclusions=["query_by_name_same"], get_ss_exclusion_rules_v2=["get_name_same"])

    result = run_module(ioa_exclusion_info, {"name": SAME})

    assert ids_of(result) == SAME_IDS
    assert service.calls == [query_call(filter="name:~'%s'" % SAME), get_call(SAME_IDS)]


def test_search_by_name_escapes_quote(api, run_module):
    service = api(query_ss_exclusions=["query_empty"])

    result = run_module(ioa_exclusion_info, {"name": "it's"})

    assert result["ioa_exclusions"] == []
    assert service.calls == [query_call(filter="name:~'it\\'s'")]


def test_search_by_pattern_id(api, run_module):
    # query_by_pattern has one more tenant exclusion with pattern 30113;
    # get_sorted_asc stands in for the objects.
    service = api(query_ss_exclusions=["query_by_pattern"], get_ss_exclusion_rules_v2=["get_sorted_asc"])

    result = run_module(ioa_exclusion_info, {"pattern_id": "30113"})

    assert ids_of(result) == ASC_IDS
    found = service.calls[1][1]["ids"]
    assert len(found) == 7
    assert service.calls == [query_call(filter="pattern_id:'30113'"), get_call(found)]


def test_search_by_pattern_id_with_spaces_sends_it_stripped(api, run_module):
    service = api(query_ss_exclusions=["query_by_pattern"], get_ss_exclusion_rules_v2=["get_sorted_asc"])

    result = run_module(ioa_exclusion_info, {"pattern_id": " 30113 "})

    assert ids_of(result) == ASC_IDS
    assert service.calls[0] == query_call(filter="pattern_id:'30113'")


def test_search_by_name_with_spaces_sends_and_compares_it_stripped(api, run_module):
    service = api(query_ss_exclusions=["query_by_name"], get_ss_exclusion_rules_v2=["get_one"])

    result = run_module(ioa_exclusion_info, {"name": "  %s " % ALPHA})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [ALPHA_ID]
    assert service.calls == [query_call(filter="name:~'%s'" % ALPHA), get_call([ALPHA_ID])]


def test_search_by_name_pattern_id_and_filter_joins_in_order(api, run_module):
    # The user filter goes in parentheses so that a "," in it stays under the "+".
    service = api(query_ss_exclusions=["query_name_pattern_filter"], get_ss_exclusion_rules_v2=["get_one"])

    result = run_module(
        ioa_exclusion_info, {"name": ALPHA, "pattern_id": "30113", "filter": "description:~'fixture'"},
    )

    assert ids_of(result) == [ALPHA_ID]
    assert service.calls == [
        query_call(filter="name:~'%s'+pattern_id:'30113'+(description:~'fixture')" % ALPHA),
        get_call([ALPHA_ID]),
    ]


def test_search_by_name_and_filter(api, run_module):
    service = api(query_ss_exclusions=["query_by_name"], get_ss_exclusion_rules_v2=["get_one"])

    result = run_module(ioa_exclusion_info, {"name": ALPHA, "filter": "pattern_id:'30113',pattern_id:'1'"})

    assert ids_of(result) == [ALPHA_ID]
    assert service.calls == [
        query_call(filter="name:~'%s'+(pattern_id:'30113',pattern_id:'1')" % ALPHA),
        get_call([ALPHA_ID]),
    ]


@pytest.mark.parametrize(
    "sort, query, get, ids",
    [
        ("name.asc", "query_sorted_asc", "get_sorted_asc", ASC_IDS),
        ("name.desc", "query_sorted_desc", "get_sorted_desc", DESC_IDS),
    ],
    ids=["asc", "desc"],
)
def test_search_with_filter_and_sort_keeps_the_order(api, run_module, sort, query, get, ids):
    service = api(query_ss_exclusions=[query], get_ss_exclusion_rules_v2=[get])

    result = run_module(ioa_exclusion_info, {"filter": MATCH_ALL, "sort": sort})

    assert ids_of(result) == ids
    assert service.calls == [query_call(filter=MATCH_ALL, sort=sort), get_call(ids)]


def test_search_with_sort_only(api, run_module):
    service = api(query_ss_exclusions=["query_sorted_asc"], get_ss_exclusion_rules_v2=["get_sorted_asc"])

    run_module(ioa_exclusion_info, {"sort": "name.asc"})

    assert service.calls == [query_call(sort="name.asc"), get_call(ASC_IDS)]


def test_search_with_no_match_makes_no_get_call(api, run_module):
    service = api(query_ss_exclusions=["query_empty"])

    result = run_module(ioa_exclusion_info, {"name": PREFIX + "-none"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert result["ioa_exclusions"] == []
    assert service.calls == [query_call(filter="name:~'%s-none'" % PREFIX)]


def query_page(fixture, start, end, total):
    """Return one page of the recorded query_sorted_asc response.

    The module always asks for pages of 500, and the recorder does not make
    501 exclusions, so the tenant cannot give a second page with the module's
    kwargs. This splits the six recorded IDs into pages.
    """
    response = copy.deepcopy(fixture("ioa_exclusion/query_sorted_asc"))
    body = response["body"]
    body["resources"] = body["resources"][start:end]
    body["meta"]["pagination"]["offset"] = end
    body["meta"]["pagination"]["total"] = total
    return response


def test_search_same_id_on_two_pages_is_got_once(api, fixture, run_module):
    """An ID that moves to the next page between the reads is got once.

    The tenant cannot change exclusions between two pages of one run, so
    this repeats the last ID of the first recorded page on the second page.
    """
    second = query_page(fixture, 3, 6, total=6)
    second["body"]["meta"]["pagination"]["offset"] = 6
    service = api(
        query_ss_exclusions=[query_page(fixture, 0, 4, total=6), second],
        get_ss_exclusion_rules_v2=["get_sorted_asc"],
    )

    result = run_module(ioa_exclusion_info, {"filter": MATCH_ALL})

    assert ids_of(result) == ASC_IDS
    assert service.calls[-1] == get_call(ASC_IDS)


def test_search_reads_second_page(api, fixture, run_module):
    service = api(
        query_ss_exclusions=[query_page(fixture, 0, 4, total=6), query_page(fixture, 4, 6, total=6)],
        get_ss_exclusion_rules_v2=["get_sorted_asc"],
    )

    result = run_module(ioa_exclusion_info, {"filter": MATCH_ALL})

    assert ids_of(result) == ASC_IDS
    # The next offset is the number of IDs read so far.
    assert service.calls == [
        ("query_ss_exclusions", {"filter": MATCH_ALL, "offset": None, "limit": 500}),
        ("query_ss_exclusions", {"filter": MATCH_ALL, "offset": 4, "limit": 500}),
        get_call(ASC_IDS),
    ]


def test_search_with_more_than_500_ids_splits_the_get_calls(api, fixture, run_module):
    """Get the found IDs in calls of at most 500, in search order.

    The recorder does not make 501 exclusions, so this copies the recorded
    query_sorted_asc response with 501 IDs, and both get calls return the
    recorded get_one response.
    """
    ids = ["%032x" % i for i in range(1, 502)]
    response = copy.deepcopy(fixture("ioa_exclusion/query_sorted_asc"))
    response["body"]["resources"] = ids
    response["body"]["meta"]["pagination"]["offset"] = 501
    response["body"]["meta"]["pagination"]["total"] = 501
    service = api(query_ss_exclusions=[response], get_ss_exclusion_rules_v2=["get_one", "get_one"])

    result = run_module(ioa_exclusion_info, {"filter": MATCH_ALL})

    assert ids_of(result) == [ALPHA_ID, ALPHA_ID]
    assert service.calls == [query_call(filter=MATCH_ALL), get_call(ids[:500]), get_call(ids[500:])]


def search_with_deleted_id(fixture):
    """Return a search with the ID of an exclusion deleted since.

    The tenant cannot delete an exclusion between the two calls of one module
    run, so this adds the missing ID of get_deleted to a recorded search.
    """
    response = copy.deepcopy(fixture("ioa_exclusion/query_by_name"))
    response["body"]["resources"] = [PARENTS_ID, MISSING_ID]
    response["body"]["meta"]["pagination"]["total"] = 2
    return response


def test_search_skips_exclusion_deleted_after_the_search(api, fixture, run_module):
    service = api(
        query_ss_exclusions=[search_with_deleted_id(fixture)],
        get_ss_exclusion_rules_v2=["get_deleted"],
    )

    result = run_module(ioa_exclusion_info, {"filter": MATCH_ALL})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [PARENTS_ID]
    # The search puts the errors of its pages (none) in the result.
    assert not result.get("errors")
    assert service.calls == [query_call(filter=MATCH_ALL), get_call([PARENTS_ID, MISSING_ID])]


def test_search_get_404_with_route_error_fails(api, fixture, run_module):
    """A get 404 whose error names no requested ID is not a deleted exclusion.

    The tenant cannot give a route 404 on demand, so this copies get_deleted
    and replaces its error with one that has no ID.
    """
    response = copy.deepcopy(fixture("ioa_exclusion/get_deleted"))
    response["body"]["errors"] = [{"code": 404, "message": "Not Found"}]
    service = api(
        query_ss_exclusions=[search_with_deleted_id(fixture)],
        get_ss_exclusion_rules_v2=[response],
    )

    result = run_module(ioa_exclusion_info, {"filter": MATCH_ALL})

    assert result["failed"] is True
    assert result["msg"] == "Not Found"
    assert service.calls == [query_call(filter=MATCH_ALL), get_call([PARENTS_ID, MISSING_ID])]


def test_search_bad_filter_fails_with_api_message(api, run_module):
    # A filter with bad syntax gives 500 from this API.
    service = api(query_ss_exclusions=["query_bad_filter"])

    result = run_module(ioa_exclusion_info, {"filter": "name:'x"})

    assert result["failed"] is True
    assert result["msg"].startswith("Internal Server Error: Please provide trace-id=")
    assert [e["code"] for e in result["errors"]] == [500]
    assert result["ioa_exclusions"] == []
    # The search is retried after a 5xx, then the module fails.
    assert service.calls == [query_call(filter="name:'x")] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def test_search_error_status_with_no_errors_fails(api, fixture, run_module):
    service = api(query_ss_exclusions=[status_without_errors(fixture, "query_by_name")])

    result = run_module(ioa_exclusion_info, {"name": ALPHA})

    assert result["failed"] is True
    assert result["msg"] == UNEXPECTED
    assert result["errors"] == []
    assert result["ioa_exclusions"] == []
    # The search is retried after a 5xx, then the module fails.
    assert service.calls == [query_call(filter="name:~'%s'" % ALPHA)] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def test_search_get_error_status_with_no_errors_fails(api, fixture, run_module):
    service = api(
        query_ss_exclusions=["query_by_name"],
        get_ss_exclusion_rules_v2=[status_without_errors(fixture, "get_one")],
    )

    result = run_module(ioa_exclusion_info, {"name": ALPHA})

    assert result["failed"] is True
    assert result["msg"] == UNEXPECTED
    assert result["errors"] == []
    assert result["ioa_exclusions"] == []
    # The get is retried after a 5xx, then the module fails.
    assert service.calls == [query_call(filter="name:~'%s'" % ALPHA)] + [get_call([ALPHA_ID])] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def test_search_exception_fails_with_message(api, run_module):
    service = api(query_ss_exclusions=[Exception("connection reset")])

    result = run_module(ioa_exclusion_info, {"filter": MATCH_ALL})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting IOA exclusions: connection reset"
    assert result["ioa_exclusions"] == []
    assert service.calls == [query_call(filter=MATCH_ALL)]


# Check mode and repeated runs


@pytest.mark.parametrize(
    "args, responses, calls",
    [
        (
            {"ids": [ALPHA_ID]},
            {"get_ss_exclusion_rules_v2": ["get_one"]},
            [get_call([ALPHA_ID])],
        ),
        (
            {"name": ALPHA},
            {"query_ss_exclusions": ["query_by_name"], "get_ss_exclusion_rules_v2": ["get_one"]},
            [query_call(filter="name:~'%s'" % ALPHA), get_call([ALPHA_ID])],
        ),
    ],
    ids=["by-id", "by-name"],
)
def test_check_mode_makes_the_same_read_calls(api, run_module, args, responses, calls):
    normal = api(**responses)
    expected = run_module(ioa_exclusion_info, args)
    checked = api(**responses)

    result = run_module(ioa_exclusion_info, args, check_mode=True)

    assert result["changed"] is False
    assert result["ioa_exclusions"] == expected["ioa_exclusions"]
    assert normal.calls == calls
    assert checked.calls == calls


def test_repeated_search_is_not_changed(api, run_module):
    service = api(query_ss_exclusions=["query_by_name"], get_ss_exclusion_rules_v2=["get_one"])

    first = run_module(ioa_exclusion_info, {"name": ALPHA})
    second = run_module(ioa_exclusion_info, {"name": ALPHA})

    assert first["changed"] is False
    assert second["changed"] is False
    assert second["ioa_exclusions"] == first["ioa_exclusions"]
    assert [m for m, _kwargs in service.calls] == [
        "query_ss_exclusions", "get_ss_exclusion_rules_v2", "query_ss_exclusions", "get_ss_exclusion_rules_v2",
    ]


# Argument validation


@pytest.mark.parametrize(
    "args, message",
    [
        ({"name": ""}, "Parameter 'name' must not be empty"),
        ({"pattern_id": ""}, "Parameter 'pattern_id' must not be empty"),
        ({"name": "  "}, "Parameter 'name' must not be empty"),
        ({"pattern_id": " \t"}, "Parameter 'pattern_id' must not be empty"),
        ({"ids": [ALPHA_ID, ""]}, "Parameter 'ids' must not contain an empty ID"),
        ({"ids": [ALPHA_ID, "  "]}, "Parameter 'ids' must not contain an empty ID"),
        ({"ids": [ALPHA_ID], "name": ALPHA}, "parameters are mutually exclusive: ids|name"),
        ({"ids": [ALPHA_ID], "pattern_id": "30113"}, "parameters are mutually exclusive: ids|pattern_id"),
        ({"ids": [ALPHA_ID], "filter": "x"}, "parameters are mutually exclusive: ids|filter"),
        ({"ids": [ALPHA_ID], "sort": "name.asc"}, "parameters are mutually exclusive: ids|sort"),
    ],
    ids=[
        "empty-name", "empty-pattern-id", "blank-name", "blank-pattern-id", "empty-id", "blank-id",
        "ids-and-name", "ids-and-pattern-id", "ids-and-filter", "ids-and-sort",
    ],
)
def test_invalid_arguments_fail(api, run_module, args, message):
    service = api()

    result = run_module(ioa_exclusion_info, args)

    assert result["failed"] is True
    assert result["msg"] == message
    assert service.calls == []


def test_sort_outside_choices_fails(api, run_module):
    service = api()

    result = run_module(ioa_exclusion_info, {"sort": "id.asc"})

    assert result["failed"] is True
    assert result["msg"].startswith("value of sort must be one of: name.asc, name.desc,")
    assert result["msg"].endswith("got: id.asc")
    assert service.calls == []


def test_falconpy_below_1_6_1_fails(api, run_module, monkeypatch):
    monkeypatch.setattr(falconpy_utils, "_VERSION", "1.6.0")
    service = api()

    result = run_module(ioa_exclusion_info, {})

    assert result["failed"] is True
    assert result["msg"] == "Unsupported FalconPy version: 1.6.0. Upgrade to 1.6.1 or higher."
    assert service.calls == []


def test_missing_falconpy_fails(api, run_module, monkeypatch):
    monkeypatch.setattr(ioa_exclusion_info, "HAS_FALCONPY", False)
    monkeypatch.setattr(ioa_exclusion_info, "FALCONPY_IMPORT_ERROR", "ImportError: falconpy")
    service = api()

    result = run_module(ioa_exclusion_info, {})

    assert result["failed"] is True
    assert result["msg"] == missing_required_lib("falconpy")
    assert service.calls == []
