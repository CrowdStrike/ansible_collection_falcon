# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import user_info

QUERY = "query_users"
GET = "retrieve_users"
# The fake UUIDs that the Sanitizer gave the users of the recording.
U1, U2, U3 = ("00000000-0000-0000-0000-%012d" % n for n in (1, 2, 3))
ALL_UUIDS = ["00000000-0000-0000-0000-%012d" % n for n in range(1, 57)]
EMAIL_UUID = "00000000-0000-0000-0000-000000000030"
EMAIL = "user1@example.com"
# record_user() asks for this UUID, which no user has.
MISSING = "00000000-0000-0000-0000-000000000000"
# The no-match filter of record_user().
NOBODY = "uid:'ansible-unit-fixture-nobody@example.com'"


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches user_info with recorded responses per method."""

    def make(**cases):
        return falcon_api(
            user_info,
            {
                method: [c if isinstance(c, (dict, Exception)) else fixture("user/" + c) for c in items]
                for method, items in cases.items()
            },
        )

    return make


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The read retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


def test_search_all_returns_users_in_query_order(api, fixture, run_module):
    service = api(query_users=["query_all"], retrieve_users=["get_all"])

    result = run_module(user_info, {})

    assert result["changed"] is False
    # The get does not keep the order; the module returns the order of the search.
    assert [u["uuid"] for u in result["users"]] == ALL_UUIDS
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 500, "total": 56}}
    assert result["users"][0] == next(
        u for u in fixture("user/get_all")["body"]["resources"] if u["uuid"] == U1
    )
    assert service.calls == [(QUERY, {"limit": 500, "offset": 0}), (GET, {"ids": ALL_UUIDS})]


def test_search_filter_and_sort_kwargs(api, fixture, run_module):
    service = api(query_users=["query_filter_sort"], retrieve_users=["get_all"])

    result = run_module(user_info, {"filter": "status:'active'", "sort": "uid.asc"})

    # The module keeps the order of the sorted query, not of the get.
    query_order = fixture("user/query_filter_sort")["body"]["resources"]
    assert [u["uuid"] for u in result["users"]] == query_order
    assert len(query_order) == 56
    assert service.called(QUERY) == [
        {"filter": "status:'active'", "sort": "uid.asc", "limit": 500, "offset": 0}
    ]


def test_search_page_returns_only_that_page(api, run_module):
    service = api(query_users=["query_page"], retrieve_users=["get_several"])

    result = run_module(user_info, {"limit": 2})

    # get_several also has U3; the module keeps only the UUIDs of the page.
    assert [u["uuid"] for u in result["users"]] == [U1, U2]
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 2, "total": 56}}
    assert service.calls == [(QUERY, {"limit": 2, "offset": 0}), (GET, {"ids": [U1, U2]})]


def test_search_offset_only_uses_default_limit(api, run_module):
    service = api(query_users=["query_offset_only"], retrieve_users=["get_all"])

    result = run_module(user_info, {"offset": 0})

    assert [u["uuid"] for u in result["users"]] == ALL_UUIDS
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 100, "total": 56}}
    assert service.calls == [(QUERY, {"limit": 100, "offset": 0}), (GET, {"ids": ALL_UUIDS})]


def test_search_bad_filter_fails(api, run_module):
    service = api(query_users=["query_bad_filter"])

    result = run_module(user_info, {"filter": "nosuchfield:'x'"})

    assert result["failed"] is True
    assert result["msg"] == "fql: nosuchfield is an unknown property"
    assert result["users"] == []
    assert service.calls == [(QUERY, {"filter": "nosuchfield:'x'", "limit": 500, "offset": 0})]


def test_search_no_match_makes_no_get(api, run_module):
    service = api(query_users=["query_none"])

    result = run_module(user_info, {"filter": NOBODY})

    assert result["users"] == []
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 500, "total": 0}}
    assert service.calls == [(QUERY, {"filter": NOBODY, "limit": 500, "offset": 0})]


def test_search_drops_users_deleted_before_the_get(api, run_module):
    """query_page has U1 and U2; get_found_missing has only U1, as after a delete of U2."""
    service = api(query_users=["query_page"], retrieve_users=["get_found_missing"])

    result = run_module(user_info, {"limit": 2})

    assert "failed" not in result
    assert [u["uuid"] for u in result["users"]] == [U1]
    assert "errors" not in result
    assert service.calls == [(QUERY, {"limit": 2, "offset": 0}), (GET, {"ids": [U1, U2]})]


def test_search_get_404_returns_no_users(api, run_module):
    """All the UUIDs of query_page are gone at the get: the get gives 404."""
    service = api(query_users=["query_page"], retrieve_users=["get_missing"])

    result = run_module(user_info, {"limit": 2})

    assert "failed" not in result
    assert result["users"] == []
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 2, "total": 56}}
    assert service.calls == [(QUERY, {"limit": 2, "offset": 0}), (GET, {"ids": [U1, U2]})]


def test_email_returns_one_user(api, run_module):
    service = api(query_users=["query_by_email"], retrieve_users=["get_by_email"])

    result = run_module(user_info, {"email": "  User1@Example.COM "})

    assert [u["uid"] for u in result["users"]] == [EMAIL]
    assert result["users"][0]["uuid"] == EMAIL_UUID
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 1, "total": 1}}
    assert service.calls == [
        (QUERY, {"filter": "uid:'%s'" % EMAIL, "limit": 500, "offset": 0}),
        (GET, {"ids": [EMAIL_UUID]}),
    ]


def test_email_joins_filter_and_sort(api, run_module):
    service = api(query_users=["query_by_email"], retrieve_users=["get_by_email"])

    run_module(user_info, {"email": EMAIL, "filter": "status:'active',status:'x'", "sort": "uid.desc"})

    assert service.called(QUERY) == [{
        "filter": "uid:'%s'+(status:'active',status:'x')" % EMAIL,
        "sort": "uid.desc", "limit": 500, "offset": 0,
    }]


def test_email_guard_drops_other_user(api, fixture, run_module):
    """The user of the search has another email in the get.

    The API matches uid exactly, so the tenant cannot give this; it is
    get_by_email with another uid.
    """
    response = copy.deepcopy(fixture("user/get_by_email"))
    response["body"]["resources"][0]["uid"] = "other@example.com"
    service = api(query_users=["query_by_email"], retrieve_users=[response])

    result = run_module(user_info, {"email": EMAIL})

    assert result["users"] == []
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 0, "total": 0}}
    assert [m for m, _kwargs in service.calls] == [QUERY, GET]


@pytest.mark.parametrize(
    "email, uid_filter",
    [
        ("O'Brien\\x@Example.com", "uid:*'o*'"),
        ("a\\b'c@example.com", "uid:*'a*'"),
        ("'quoted@example.com", None),
    ],
)
def test_email_with_quote_or_backslash_searches_by_prefix(api, run_module, email, uid_filter):
    """An escaped quote or backslash in uid:'...' matches nothing (facts record).

    The test tenant has no user with such an email, so the search response
    is query_by_email and the get gives get_by_email (user1). The exact
    compare then drops user1.
    """
    service = api(query_users=["query_by_email"], retrieve_users=["get_by_email"])

    result = run_module(user_info, {"email": email, "filter": "status:'active'"})

    assert result["users"] == []
    expected = "%s+(status:'active')" % uid_filter if uid_filter else "status:'active'"
    assert service.calls == [
        (QUERY, {"filter": expected, "limit": 500, "offset": 0}),
        (GET, {"ids": [EMAIL_UUID]}),
    ]


def test_email_starting_with_quote_and_no_filter_sends_no_filter(api, run_module):
    """The test tenant has no user whose email starts with a quote; see above."""
    service = api(query_users=["query_by_email"], retrieve_users=["get_by_email"])

    result = run_module(user_info, {"email": "'x@example.com"})

    assert result["users"] == []
    assert service.called(QUERY) == [{"limit": 500, "offset": 0}]


def test_email_with_quote_keeps_exact_match(api, fixture, run_module):
    """The tenant has no user with a quote in the email, so this is get_by_email with such a uid."""
    response = copy.deepcopy(fixture("user/get_by_email"))
    response["body"]["resources"][0]["uid"] = "o'brien@example.com"
    service = api(query_users=["query_by_email"], retrieve_users=[response])

    result = run_module(user_info, {"email": "O'Brien@example.com"})

    assert [u["uid"] for u in result["users"]] == ["o'brien@example.com"]
    assert service.called(QUERY) == [{"filter": "uid:*'o*'", "limit": 500, "offset": 0}]


def test_ids_returns_users_in_request_order(api, run_module):
    service = api(retrieve_users=["get_several"])

    result = run_module(user_info, {"user_ids": [U2, " %s " % U1, U3, U2]})

    # The recorded get returns U3, U2, U1.
    assert [u["uuid"] for u in result["users"]] == [U2, U1, U3]
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 3, "total": 3}}
    assert "errors" not in result
    assert service.calls == [(GET, {"ids": [U2, U1, U3]})]


def test_ids_are_sent_in_lower_case(api, fixture, run_module):
    """The fake UUIDs have only digits, so the case test uses a UUID with letters."""
    upper = "ABCDEF12-3456-7890-ABCD-EF1234567890"
    response = copy.deepcopy(fixture("user/get_by_email"))
    response["body"]["resources"][0]["uuid"] = upper.lower()
    service = api(retrieve_users=[response])

    result = run_module(user_info, {"user_ids": [upper]})

    assert [u["uuid"] for u in result["users"]] == [upper.lower()]
    assert service.calls == [(GET, {"ids": [upper.lower()]})]


def test_ids_found_and_missing_fails(api, fixture, run_module):
    service = api(retrieve_users=["get_found_missing"])

    result = run_module(user_info, {"user_ids": [U1, MISSING]})

    assert result["failed"] is True
    assert result["msg"] == "User not found: %s" % MISSING
    assert [u["uuid"] for u in result["users"]] == [U1]
    assert result["errors"] == fixture("user/get_found_missing")["body"]["errors"]
    assert service.calls == [(GET, {"ids": [U1, MISSING]})]


def test_ids_all_missing_fails(api, fixture, run_module):
    service = api(retrieve_users=["get_missing"])

    result = run_module(user_info, {"user_ids": [MISSING]})

    assert result["failed"] is True
    assert result["msg"] == "User not found: %s" % MISSING
    assert result["users"] == []
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 0, "total": 0}}
    assert result["errors"] == fixture("user/get_missing")["body"]["errors"]
    assert service.calls == [(GET, {"ids": [MISSING]})]


def test_get_error_fails(api, fixture, run_module):
    """A get status other than 200 and 404 fails.

    The tenant cannot give such an error for a read with a valid scope, so
    this is the recorded 404 with status 403.
    """
    response = copy.deepcopy(fixture("user/get_missing"))
    response["status_code"] = 403
    service = api(retrieve_users=[response])

    result = run_module(user_info, {"user_ids": [U1]})

    assert result["failed"] is True
    assert result["msg"] == "failed to get users by uuid(s)"
    assert service.calls == [(GET, {"ids": [U1]})]


def test_empty_ids_returns_no_users_without_auth(monkeypatch, run_module):
    def no_auth(*args, **kwargs):
        raise AssertionError("authenticate() was called")

    monkeypatch.setattr(user_info, "authenticate", no_auth)

    result = run_module(user_info, {"user_ids": []})

    assert result["changed"] is False
    assert result["users"] == []
    assert result["meta"] == {"pagination": {"offset": 0, "limit": 0, "total": 0}}


@pytest.mark.parametrize(
    "args, msg",
    [
        ({"user_ids": [U1, " "]}, "Parameter 'user_ids' must not contain an empty UUID"),
        ({"email": "  "}, "Parameter 'email' must not be empty"),
        ({"limit": 0}, "Parameter 'limit' must be between 1 and 500"),
        ({"limit": 501}, "Parameter 'limit' must be between 1 and 500"),
        ({"offset": -1}, "Parameter 'offset' must be 0 or greater"),
    ],
)
def test_invalid_params_fail(api, run_module, args, msg):
    service = api()

    result = run_module(user_info, args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []


@pytest.mark.parametrize(
    "args",
    [
        {"user_ids": [U1], "email": EMAIL},
        {"user_ids": [U1], "filter": "status:'active'"},
        {"user_ids": [U1], "sort": "uid.asc"},
        {"user_ids": [U1], "limit": 1},
        {"user_ids": [U1], "offset": 0},
        {"email": EMAIL, "limit": 1},
        {"email": EMAIL, "offset": 0},
    ],
)
def test_mutually_exclusive_options_fail(api, run_module, args):
    service = api()

    result = run_module(user_info, args)

    assert result["failed"] is True
    assert result["msg"].startswith("parameters are mutually exclusive: ")
    assert service.calls == []


def test_bad_sort_fails_before_api(api, run_module):
    service = api()

    result = run_module(user_info, {"sort": "bogus.asc"})

    assert result["failed"] is True
    assert "value of sort must be one of" in result["msg"]
    assert service.calls == []


def test_exception_fails_with_message(api, run_module):
    service = api(retrieve_users=[RuntimeError("boom")])

    result = run_module(user_info, {"user_ids": [U1]})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting users: boom"
    assert service.calls == [(GET, {"ids": [U1]})]


def test_check_mode_makes_the_same_reads(api, run_module):
    service = api(query_users=["query_page"], retrieve_users=["get_several"])

    result = run_module(user_info, {"limit": 2, "_ansible_check_mode": True})

    assert result["changed"] is False
    assert [u["uuid"] for u in result["users"]] == [U1, U2]
    assert service.calls == [(QUERY, {"limit": 2, "offset": 0}), (GET, {"ids": [U1, U2]})]
