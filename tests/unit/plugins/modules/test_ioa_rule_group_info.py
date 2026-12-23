# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils, ioa_rule_group_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import ioa_rule_group_info

# The names that record_ioa_rule_group() used for its throwaway groups.
PREFIX = "ansible-unit-fixture-iorg-"
NAME_A = PREFIX + "a"
NAME_UPPER = PREFIX + "A"
PREFIX_FILTER = "name:~'ansible-unit-fixture-iorg'"
# The fake IDs that the Sanitizer gave them. A and A2 have the same name.
A_ID = "%032d" % 1
A2_ID = "%032d" % 6
UPPER_ID = "%032d" % 4
DELETED_ID = "%032d" % 5
MISSING_ID = "f" * 32
# An ID with hex letters, as the API stores it: lower case.
LETTERS_ID = "abcdef1234567890" * 2
GET = "get_rule_groups"
SEARCH = "query_rule_groups_full"


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches the module with recorded responses."""

    def make(**responses):
        return falcon_api(
            ioa_rule_group_info,
            {
                method: [c if isinstance(c, (dict, Exception)) else fixture("ioa_rule_group/" + c) for c in cases]
                for method, cases in responses.items()
            },
        )

    return make


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The read retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


def get(*ids):
    return (GET, {"ids": list(ids)})


def search(limit=500, offset=0, **kwargs):
    return (SEARCH, dict(kwargs, limit=limit, offset=offset))


def ids_of(result):
    return [g["id"] for g in result["ioa_rule_groups"]]


# By ID


def test_ids_one_found(api, run_module):
    service = api(get_rule_groups=["ids_one"])

    result = run_module(ioa_rule_group_info, {"ids": [A_ID]})

    assert result["changed"] is False
    assert ids_of(result) == [A_ID]
    assert result["ioa_rule_groups"][0]["name"] == NAME_A
    assert result["ioa_rule_groups"][0]["rules"] == []
    assert service.calls == [get(A_ID)]


def test_ids_keep_request_order(api, run_module):
    service = api(get_rule_groups=["ids_two"])

    result = run_module(ioa_rule_group_info, {"ids": [UPPER_ID, A_ID]})

    assert ids_of(result) == [UPPER_ID, A_ID]
    assert service.calls == [get(UPPER_ID, A_ID)]


def test_ids_found_and_missing_fails(api, run_module):
    service = api(get_rule_groups=["ids_mixed"])

    result = run_module(ioa_rule_group_info, {"ids": [A_ID, MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "IOA rule group not found: %s" % MISSING_ID
    assert ids_of(result) == [A_ID]
    assert service.calls == [get(A_ID, MISSING_ID)]


def test_ids_all_missing_fails(api, run_module):
    service = api(get_rule_groups=["ids_missing"])

    result = run_module(ioa_rule_group_info, {"ids": [MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "IOA rule group not found: %s" % MISSING_ID
    assert result["ioa_rule_groups"] == []
    assert service.calls == [get(MISSING_ID)]


def test_ids_deleted_group_is_missing(api, run_module, fixture):
    # The get returns a deleted group with deleted: true.
    assert fixture("ioa_rule_group/ids_deleted")["body"]["resources"][0]["deleted"] is True
    service = api(get_rule_groups=["ids_deleted"])

    result = run_module(ioa_rule_group_info, {"ids": [DELETED_ID]})

    assert result["failed"] is True
    assert result["msg"] == "IOA rule group not found: %s" % DELETED_ID
    assert result["ioa_rule_groups"] == []
    assert service.calls == [get(DELETED_ID)]


def test_ids_upper_case_and_spaces_are_cleaned(api, run_module, fixture):
    """The fake IDs have only digits, so .lower() cannot change them.

    This copy of a recorded get gives the group an ID with hex letters, as
    the API stores it, and the test sends the upper-case form.
    """
    response = copy.deepcopy(fixture("ioa_rule_group/ids_one"))
    response["body"]["resources"][0]["id"] = LETTERS_ID
    service = api(get_rule_groups=[response])

    result = run_module(ioa_rule_group_info, {"ids": [" %s " % LETTERS_ID.upper()]})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [LETTERS_ID]
    assert service.calls == [get(LETTERS_ID)]


def test_ids_duplicates_sent_once(api, run_module):
    service = api(get_rule_groups=["ids_one"])

    result = run_module(ioa_rule_group_info, {"ids": [A_ID, " %s" % A_ID, A_ID]})

    assert ids_of(result) == [A_ID]
    assert service.calls == [get(A_ID)]


def test_ids_are_read_in_chunks(api, run_module, monkeypatch):
    monkeypatch.setattr(ioa_rule_group_utils, "ID_CHUNK", 1)
    service = api(get_rule_groups=["ids_one", "ids_missing"])

    result = run_module(ioa_rule_group_info, {"ids": [A_ID, MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "IOA rule group not found: %s" % MISSING_ID
    assert ids_of(result) == [A_ID]
    assert service.calls == [get(A_ID), get(MISSING_ID)]


def test_exception_keeps_groups_found(api, run_module, monkeypatch):
    monkeypatch.setattr(ioa_rule_group_utils, "ID_CHUNK", 1)
    service = api(get_rule_groups=["ids_one", Exception("connection reset")])

    result = run_module(ioa_rule_group_info, {"ids": [A_ID, MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting IOA rule groups: connection reset"
    assert ids_of(result) == [A_ID]
    assert service.calls == [get(A_ID), get(MISSING_ID)]


def test_empty_ids_makes_no_call(api, run_module):
    service = api()

    result = run_module(ioa_rule_group_info, {"ids": []})

    assert result["changed"] is False
    assert result["ioa_rule_groups"] == []
    assert service.calls == []


def test_check_mode_reads(api, run_module):
    service = api(get_rule_groups=["ids_one"])

    result = run_module(ioa_rule_group_info, {"ids": [A_ID], "_ansible_check_mode": True})

    assert result["changed"] is False
    assert ids_of(result) == [A_ID]
    assert service.calls == [get(A_ID)]


# Argument validation


@pytest.mark.parametrize(
    "args, msg",
    [
        ({"ids": [A_ID, " "]}, "Parameter 'ids' must not contain an empty ID"),
        ({"name": "  "}, "Parameter 'name' must not be empty"),
        ({"limit": 0}, "Parameter 'limit' must be between 1 and 500"),
        ({"limit": 501}, "Parameter 'limit' must be between 1 and 500"),
        ({"offset": -1}, "Parameter 'offset' must be 0 or greater"),
    ],
)
def test_invalid_params_fail(api, run_module, args, msg):
    service = api()

    result = run_module(ioa_rule_group_info, args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []


@pytest.mark.parametrize(
    "args, pair",
    [
        ({"ids": [A_ID], "name": NAME_A}, "ids|name"),
        ({"ids": [A_ID], "platform": "Linux"}, "ids|platform"),
        ({"ids": [A_ID], "filter": "enabled:false"}, "ids|filter"),
        ({"ids": [A_ID], "sort": "name.asc"}, "ids|sort"),
        ({"ids": [A_ID], "limit": 1}, "ids|limit"),
        ({"ids": [A_ID], "offset": 1}, "ids|offset"),
        ({"name": NAME_A, "limit": 1}, "name|limit"),
        ({"name": NAME_A, "offset": 1}, "name|offset"),
    ],
)
def test_mutually_exclusive(api, run_module, args, pair):
    service = api()

    result = run_module(ioa_rule_group_info, args)

    assert result["failed"] is True
    assert result["msg"] == "parameters are mutually exclusive: %s" % pair
    assert service.calls == []


def test_bad_sort_is_refused(api, run_module):
    # The API returns 400 for an unknown sort field; the choices stop it first.
    service = api()

    result = run_module(ioa_rule_group_info, {"sort": "platform.asc"})

    assert result["failed"] is True
    assert result["msg"].startswith("value of sort must be one of: name.asc, name.desc,")
    assert service.calls == []


# Search


def test_no_options_reads_all(api, run_module):
    service = api(query_rule_groups_full=["all"])

    result = run_module(ioa_rule_group_info, {})

    assert result["changed"] is False
    assert sorted(ids_of(result)) == sorted([A_ID, A2_ID, UPPER_ID])
    assert service.calls == [search()]


def test_platform_filter(api, run_module):
    service = api(query_rule_groups_full=["platform"])

    result = run_module(ioa_rule_group_info, {"platform": "Linux"})

    assert sorted(ids_of(result)) == sorted([A_ID, A2_ID, UPPER_ID])
    assert {g["platform"] for g in result["ioa_rule_groups"]} == {"linux"}
    assert service.calls == [search(filter="platform:'linux'")]


def test_name_exact_match(api, run_module):
    service = api(query_rule_groups_full=["name"])

    result = run_module(ioa_rule_group_info, {"name": " %s " % NAME_A})

    # Names are not unique: both groups with the name come back.
    assert ids_of(result) == [A_ID, A2_ID]
    assert service.calls == [search(filter="name:'%s'" % NAME_A)]


def test_name_drops_other_case(api, run_module):
    """The API name match is case-sensitive, so it never returns the other case.

    This gives the name search the recorded prefix search, which also has
    the group whose name differs only in case, to prove that the module
    compares the names itself.
    """
    service = api(query_rule_groups_full=["prefix"])

    result = run_module(ioa_rule_group_info, {"name": NAME_A})

    assert sorted(ids_of(result)) == sorted([A_ID, A2_ID])
    assert service.calls == [search(filter="name:'%s'" % NAME_A)]


def test_name_platform_filter_join(api, run_module):
    service = api(query_rule_groups_full=["name_platform_filter"])

    result = run_module(
        ioa_rule_group_info, {"name": NAME_A, "platform": "Linux", "filter": "enabled:false"}
    )

    assert ids_of(result) == [A_ID, A2_ID]
    assert service.calls == [search(filter="name:'%s'+platform:'linux'+(enabled:false)" % NAME_A)]


def test_platform_and_filter_join(api, run_module):
    service = api(query_rule_groups_full=["platform_filter"])

    result = run_module(ioa_rule_group_info, {"platform": "Linux", "filter": PREFIX_FILTER})

    assert sorted(ids_of(result)) == [A_ID, UPPER_ID, A2_ID]
    assert service.calls == [search(filter="platform:'linux'+(%s)" % PREFIX_FILTER)]


def test_filter_and_sort(api, run_module):
    service = api(query_rule_groups_full=["sort"])

    result = run_module(ioa_rule_group_info, {"filter": PREFIX_FILTER, "sort": "name.asc"})

    assert ids_of(result) == [A_ID, A2_ID, UPPER_ID]
    assert service.calls == [search(filter=PREFIX_FILTER, sort="name.asc")]


def test_limit_offset_one_page(api, run_module):
    service = api(query_rule_groups_full=["one_page"])

    result = run_module(
        ioa_rule_group_info, {"filter": PREFIX_FILTER, "sort": "name.asc", "limit": 1, "offset": 1}
    )

    assert ids_of(result) == [A2_ID]
    assert service.calls == [search(filter=PREFIX_FILTER, sort="name.asc", limit=1, offset=1)]


def test_all_pages_walk(api, run_module, monkeypatch):
    monkeypatch.setattr(ioa_rule_group_info, "MAX_LIMIT", 2)
    service = api(query_rule_groups_full=["page1", "page2"])

    result = run_module(ioa_rule_group_info, {"filter": PREFIX_FILTER, "sort": "name.asc"})

    assert ids_of(result) == [A_ID, A2_ID, UPPER_ID]
    assert service.calls == [
        search(filter=PREFIX_FILTER, sort="name.asc", limit=2, offset=0),
        search(filter=PREFIX_FILTER, sort="name.asc", limit=2, offset=2),
    ]


def test_empty_search(api, run_module):
    service = api(query_rule_groups_full=["empty"])

    result = run_module(ioa_rule_group_info, {"filter": "name:'%snone'" % PREFIX})

    assert not result.get("failed"), result.get("msg")
    assert result["ioa_rule_groups"] == []
    assert service.calls == [search(filter="name:'%snone'" % PREFIX)]


# Errors


def test_bad_filter_fails_with_api_message(api, run_module):
    service = api(query_rule_groups_full=["bad_filter"])

    result = run_module(ioa_rule_group_info, {"filter": "x:'y'"})

    message = (
        'invalid filter expression: unsupported filter field "x"; allowed fields: id, enabled, platform, '
        "name, description, created_on, modified_on, created_by, modified_by, committed_on"
    )
    assert result["failed"] is True
    assert result["msg"] == message
    assert result["errors"][0]["message"] == message
    assert result["ioa_rule_groups"] == []
    assert service.calls == [search(filter="x:'y'")]


def test_unexpected_status_fails(api, run_module, fixture):
    """The tenant does not give a 2xx other than 200 on request; this copies a recorded page."""
    response = copy.deepcopy(fixture("ioa_rule_group/empty"))
    response["status_code"] = 201
    service = api(query_rule_groups_full=[response])

    result = run_module(ioa_rule_group_info, {})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 201 while searching for IOA rule groups"
    assert service.calls == [search()]


def get_error(fixture):
    """Return a get_rule_groups error response.

    No get_rule_groups call returns an error on request (bad, empty and 2000
    IDs all give 200), so this copies the recorded 500 of get_rules, another
    get of the same service, into a get_rule_groups response.
    """
    response = copy.deepcopy(fixture("ioa_rule_group/rules_error"))
    response["method"] = GET
    return response


def test_get_error_fails_with_api_message(api, run_module, fixture, clock):
    service = api(get_rule_groups=[get_error(fixture)])

    result = run_module(ioa_rule_group_info, {"ids": [A_ID]})

    message = "Internal Server Error: Please provide trace-id='00000000-0000-0000-0000-000000000001' to support"
    assert result["failed"] is True
    assert result["msg"] == message
    assert result["errors"] == [{"code": 500, "message": message}]
    assert result["ioa_rule_groups"] == []
    # A read is sent again after a 5xx.
    assert service.calls == [get(A_ID)] * 3
    assert clock.sleeps == [2, 4]


def test_search_exception_fails(api, run_module):
    service = api(query_rule_groups_full=[Exception("connection reset")])

    result = run_module(ioa_rule_group_info, {})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting IOA rule groups: connection reset"
    assert result["ioa_rule_groups"] == []
    assert service.calls == [search()]
