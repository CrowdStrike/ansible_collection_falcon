# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils, install_token_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import install_token_info

# The fake IDs that the Sanitizer gave the tenant tokens, in search order.
ID1, ID2, ID3, ID4 = ("%032d" % n for n in range(1, 5))
ALL_IDS = [ID1, ID2, ID3, ID4]
# The ID that record_install_token() read as missing, after the Sanitizer.
MISSING_ID = "%032d" % 5
# The fake label of ID3, the token that query_by_name found.
LABEL = "token1"
# An ID with hex letters, as the API returns it: lower case.
LETTERS_ID = "abcdef1234567890" * 2
QUERY = "tokens_query"
READ = "tokens_read"


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches install_token_info with recorded responses."""

    def make(query=(), read=()):
        def load(cases):
            return [c if isinstance(c, (dict, Exception)) else fixture("install_token/" + c) for c in cases]

        responses = {}
        if query:
            responses[QUERY] = load(query)
        if read:
            responses[READ] = load(read)
        return falcon_api(install_token_info, responses)

    return make


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The read retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


def query(**kwargs):
    return (QUERY, kwargs)


def read(*ids):
    return (READ, {"ids": list(ids)})


def ids_of(result):
    return [t["id"] for t in result["install_tokens"]]


def read_with(fixture, case, changes):
    """Return a copy of a recorded read with changed tokens.

    changes maps a recorded token ID to a dict of new values for it.
    """
    response = copy.deepcopy(fixture("install_token/" + case))
    for token in response["body"]["resources"]:
        token.update(changes.get(token["id"], {}))
    return response


# Argument validation


@pytest.mark.parametrize("args, msg", [
    ({"name": "  "}, "Parameter 'name' must not be empty"),
    ({"token_ids": [ID1, " "]}, "Parameter 'token_ids' must not contain an empty ID"),
    ({"limit": 0}, "Parameter 'limit' must be between 1 and 1000"),
    ({"limit": 1001}, "Parameter 'limit' must be between 1 and 1000"),
    ({"offset": -1}, "Parameter 'offset' must be 0 or greater"),
])
def test_invalid_args_fail_before_any_call(api, run_module, args, msg):
    service = api()

    result = run_module(install_token_info, args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []


@pytest.mark.parametrize("args", [
    {"token_ids": [ID1], "name": LABEL},
    {"token_ids": [ID1], "filter": "status:'valid'"},
    {"token_ids": [ID1], "sort": "label.asc"},
    {"token_ids": [ID1], "limit": 2},
    {"token_ids": [ID1], "offset": 2},
    {"name": LABEL, "limit": 2},
    {"name": LABEL, "offset": 2},
])
def test_mutually_exclusive_args_fail(api, run_module, args):
    service = api()

    result = run_module(install_token_info, args)

    assert result["failed"] is True
    assert result["msg"].startswith("parameters are mutually exclusive: ")
    assert service.calls == []


def test_bad_sort_choice_fails_before_any_call(api, run_module):
    service = api()

    result = run_module(install_token_info, {"sort": "status.asc"})

    assert result["failed"] is True
    assert "value of sort must be one of" in result["msg"]
    assert service.calls == []


# By ID


def test_token_ids_empty_makes_no_call_and_no_auth(run_module, monkeypatch):
    logins = []
    monkeypatch.setattr(install_token_info, "authenticate", lambda *args: logins.append(args))

    result = run_module(install_token_info, {"token_ids": []})

    assert result["changed"] is False
    assert result["install_tokens"] == []
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 0, "total": 0}}
    assert logins == []


def test_token_ids_in_request_order(api, run_module):
    service = api(read=["read_all"])

    result = run_module(install_token_info, {"token_ids": [ID2, ID4, ID1, ID3]})

    # The API returned them in another order (3, 1, 4, 2).
    assert ids_of(result) == [ID2, ID4, ID1, ID3]
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 4, "total": 4}}
    assert service.calls == [read(ID2, ID4, ID1, ID3)]


def test_token_ids_found_and_missing_fails_with_found(api, run_module):
    service = api(read=["read_found_missing"])

    result = run_module(install_token_info, {"token_ids": [ID1, MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Installation token not found: %s" % MISSING_ID
    assert ids_of(result) == [ID1]
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 1, "total": 1}}
    assert service.calls == [read(ID1, MISSING_ID)]


def test_token_ids_missing_only_fails(api, run_module):
    service = api(read=["read_missing"])

    result = run_module(install_token_info, {"token_ids": [MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Installation token not found: %s" % MISSING_ID
    assert result["install_tokens"] == []
    assert service.calls == [read(MISSING_ID)]


def test_token_ids_upper_case_sent_lower_case(api, fixture, run_module):
    """The fake IDs have only digits, so this copy gives a token an ID with hex letters."""
    service = api(read=[read_with(fixture, "read_all", {ID1: {"id": LETTERS_ID}})])

    result = run_module(install_token_info, {"token_ids": [" %s " % LETTERS_ID.upper()]})

    assert ids_of(result) == [LETTERS_ID]
    assert service.calls == [read(LETTERS_ID)]


def test_token_ids_repeated_sent_once(api, run_module):
    service = api(read=["read_all"])

    result = run_module(install_token_info, {"token_ids": [ID1, ID1]})

    assert ids_of(result) == [ID1]
    assert service.calls == [read(ID1)]


def test_token_ids_more_than_chunk_split_calls(api, run_module, monkeypatch):
    monkeypatch.setattr(install_token_utils, "READ_CHUNK", 2)
    service = api(read=["read_all"])

    result = run_module(install_token_info, {"token_ids": [ID1, ID2, ID3]})

    assert ids_of(result) == [ID1, ID2, ID3]
    assert service.calls == [read(ID1, ID2), read(ID3)]


def test_token_ids_bad_id_fails(api, run_module):
    service = api(read=["read_bad_id"])

    result = run_module(install_token_info, {"token_ids": ["not-an-id"]})

    assert result["failed"] is True
    assert result["msg"] == 'failed to parse token id from "not-an-id": invalid input string'
    assert result["install_tokens"] == []
    assert service.calls == [read("not-an-id")]


def test_read_with_non_404_error_fails(api, fixture, run_module):
    """The tenant gives only 404 errors in a 200 read; this copy makes the error a 403."""
    response = copy.deepcopy(fixture("install_token/read_found_missing"))
    response["body"]["errors"][0].update(code=403, message="Forbidden")
    service = api(read=[response])

    result = run_module(install_token_info, {"token_ids": [ID1, MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Forbidden"
    assert result["errors"] == [{"code": 403, "id": MISSING_ID, "message": "Forbidden"}]
    assert service.calls == [read(ID1, MISSING_ID)]


# Search


def test_no_options_reads_all(api, run_module):
    service = api(query=["query_all"], read=["read_all"])

    result = run_module(install_token_info, {})

    assert result["changed"] is False
    assert ids_of(result) == ALL_IDS
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 1000, "total": 4}}
    assert service.calls == [query(limit=1000, offset=0), read(*ALL_IDS)]


def test_several_pages_read_until_total(api, run_module, monkeypatch):
    # A page size of 2 gives the recorded pages of 2 tokens each.
    monkeypatch.setattr(install_token_info, "MAX_LIMIT", 2)
    service = api(query=["query_page1", "query_page2"], read=["read_all"])

    result = run_module(install_token_info, {})

    assert ids_of(result) == ALL_IDS
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 2, "total": 4}}
    assert service.calls == [query(limit=2, offset=0), query(limit=2, offset=2), read(*ALL_IDS)]


def test_limit_and_offset_read_one_page(api, run_module):
    service = api(query=["query_page2"], read=["read_all"])

    result = run_module(install_token_info, {"limit": 2, "offset": 2})

    assert ids_of(result) == [ID3, ID4]
    assert result["meta"] == {"pagination": {"offset": 2, "limit": 2, "total": 4}}
    assert service.calls == [query(limit=2, offset=2), read(ID3, ID4)]


def test_offset_only_uses_default_limit(api, run_module):
    service = api(query=["query_page2"], read=["read_all"])

    result = run_module(install_token_info, {"offset": 2})

    assert result["meta"] == {"pagination": {"offset": 2, "limit": 100, "total": 4}}
    assert service.calls == [query(limit=100, offset=2), read(ID3, ID4)]


def test_filter_and_sort_passed_through(api, run_module):
    """No filtered search was recorded; status:'valid' matches all 4 tenant tokens (facts row 8e)."""
    service = api(query=["query_all"], read=["read_all"])

    result = run_module(install_token_info, {"filter": "status:'valid'", "sort": "label.asc"})

    assert ids_of(result) == ALL_IDS
    assert service.calls == [
        query(filter="status:'valid'", sort="label.asc", limit=1000, offset=0),
        read(*ALL_IDS),
    ]


def test_name_exact_match(api, run_module):
    # read_all also holds the other tokens; only the searched ID is returned.
    service = api(query=["query_by_name"], read=["read_all"])

    result = run_module(install_token_info, {"name": " %s " % LABEL})

    assert ids_of(result) == [ID3]
    assert result["install_tokens"][0]["label"] == LABEL
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 1, "total": 1}}
    assert service.calls == [query(filter="label:'%s'" % LABEL, limit=1000, offset=0), read(ID3)]


def test_name_joined_with_filter_and_sort(api, run_module):
    service = api(query=["query_by_name"], read=["read_all"])

    result = run_module(install_token_info, {"name": LABEL, "filter": "status:'valid'", "sort": "label.asc"})

    assert ids_of(result) == [ID3]
    assert service.calls == [
        query(filter="label:'%s'+(status:'valid')" % LABEL, sort="label.asc", limit=1000, offset=0),
        read(ID3),
    ]


def test_name_quote_escaped(api, run_module):
    service = api(query=["query_by_name_missing"])

    result = run_module(install_token_info, {"name": "a'b"})

    assert result["install_tokens"] == []
    assert service.calls == [query(filter="label:'a\\'b'", limit=1000, offset=0)]


def test_name_other_case_not_matched(api, fixture, run_module):
    """The API filter is case-sensitive; this copy gives the found token a label in another case."""
    service = api(query=["query_by_name"], read=[read_with(fixture, "read_all", {ID3: {"label": "Token1"}})])

    result = run_module(install_token_info, {"name": LABEL})

    assert result["install_tokens"] == []
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 0, "total": 0}}
    assert service.calls == [query(filter="label:'%s'" % LABEL, limit=1000, offset=0), read(ID3)]


def test_name_no_match_makes_no_read(api, run_module):
    # The read API gives a 500 for an empty list, so the module must not call it.
    service = api(query=["query_by_name_missing"])

    result = run_module(install_token_info, {"name": "ansible-unit-fixture-missing"})

    assert result["changed"] is False
    assert result["install_tokens"] == []
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 0, "total": 0}}
    assert service.calls == [query(filter="label:'ansible-unit-fixture-missing'", limit=1000, offset=0)]


def test_token_deleted_after_search_dropped(api, run_module):
    # read_found_missing returns only ID1 and a 404 error, as for tokens deleted after the search.
    service = api(query=["query_all"], read=["read_found_missing"])

    result = run_module(install_token_info, {})

    assert "failed" not in result
    assert ids_of(result) == [ID1]
    assert service.calls == [query(limit=1000, offset=0), read(*ALL_IDS)]


@pytest.mark.parametrize("case, args, msg", [
    ("query_bad_filter", {"filter": "badfield:'x'"}, "invalid FQL request: fql: badfield is an unknown property"),
    ("query_bad_sort", {}, "invalid sort: unsupported property: last_used_timestamp"),
])
def test_search_error_fails(api, run_module, case, args, msg):
    service = api(query=[case])

    result = run_module(install_token_info, args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert result["install_tokens"] == []
    assert [m for m, dummy in service.calls] == [QUERY]


def test_search_exception_fails(api, run_module):
    service = api(query=[RuntimeError("connection reset")])

    result = run_module(install_token_info, {})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting installation tokens: connection reset"
    assert service.calls == [query(limit=1000, offset=0)]


# The token value


def test_value_removed_by_default(api, run_module):
    service = api(query=["query_all"], read=["read_all"])

    result = run_module(install_token_info, {})

    assert len(result["install_tokens"]) == 4
    assert all("value" not in token for token in result["install_tokens"])
    assert all("label" in token for token in result["install_tokens"])
    assert [m for m, dummy in service.calls] == [QUERY, READ]


def test_value_removed_by_id(api, run_module):
    api(read=["read_all"])

    result = run_module(install_token_info, {"token_ids": [ID1, ID2], "include_value": False})

    assert all("value" not in token for token in result["install_tokens"])


def test_include_value_keeps_value(api, run_module):
    service = api(query=["query_all"], read=["read_all"])

    result = run_module(install_token_info, {"include_value": True})

    assert [t["value"] for t in result["install_tokens"]] == ["REDACTED"] * 4
    assert service.calls == [query(limit=1000, offset=0), read(*ALL_IDS)]
