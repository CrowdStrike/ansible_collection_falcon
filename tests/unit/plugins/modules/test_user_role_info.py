# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import user_role_info

# The fake ID of the custom role, and the fake CID, that the Sanitizer gave them.
CUSTOM_ID = "%032d" % 1
CID = "%032d" % 4
DEFAULT_IDS = ["falconhost_read_only", "help_desk"]
# A role ID with hex letters, as the API stores it: lower case.
LETTERS_ID = "0123456789abcdef0123456789abcdef"
QUERY = "query_roles"
GET = "get_roles_mssp"


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches user_role_info with recorded responses."""

    def make(queries, gets=None):
        def load(cases):
            return [c if isinstance(c, (dict, Exception)) else fixture("user_role/" + c) for c in cases]

        responses = {QUERY: load(queries)}
        if gets is not None:
            responses[GET] = load(gets)
        return falcon_api(user_role_info, responses)

    return make


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The read retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


def all_ids(fixture):
    return fixture("user_role/query_all")["body"]["resources"]


def with_ids(fixture, ids):
    """Return the recorded query response with other role IDs.

    The tenant has 148 roles and no IDs with hex letters (the Sanitizer
    makes digit-only IDs), so the chunk and the case tests need a copy.
    """
    response = copy.deepcopy(fixture("user_role/query_all"))
    response["body"]["resources"] = ids
    return response


def test_no_ids_returns_all_roles(api, fixture, run_module):
    service = api(["query_all"], ["get_several"])

    result = run_module(user_role_info, {})

    assert result["changed"] is False
    assert [r["id"] for r in result["user_roles"]] == DEFAULT_IDS + [CUSTOM_ID]
    assert service.calls == [(QUERY, {}), (GET, {"ids": all_ids(fixture)})]
    assert len(service.called(GET)[0]["ids"]) == 148


def test_ids_returned_in_requested_order(api, run_module):
    service = api(["query_all"], ["get_several"])
    ids = [CUSTOM_ID, "help_desk", "falconhost_read_only"]

    result = run_module(user_role_info, {"ids": ids})

    assert result["changed"] is False
    assert [r["id"] for r in result["user_roles"]] == ids
    custom = result["user_roles"][0]
    assert custom["type"] == "custom" and custom["cid"] == CID and custom["is_global"] is False
    assert service.calls == [(QUERY, {}), (GET, {"ids": ids})]


def test_missing_id_fails_before_get(api, run_module):
    service = api(["query_all"])
    missing = "f" * 32

    result = run_module(user_role_info, {"ids": ["help_desk", missing, "no_such_role"]})

    assert result["failed"] is True
    assert result["msg"] == "User role not found: %s, no_such_role" % missing
    assert result["user_roles"] == []
    assert service.calls == [(QUERY, {})]


def test_empty_ids_makes_no_call(api, run_module):
    service = api([])

    result = run_module(user_role_info, {"ids": []})

    assert "failed" not in result
    assert result["changed"] is False
    assert result["user_roles"] == []
    assert service.calls == []


@pytest.mark.parametrize("blank", ["", "   "])
def test_blank_id_fails(api, run_module, blank):
    service = api([])

    result = run_module(user_role_info, {"ids": ["help_desk", blank]})

    assert result["failed"] is True
    assert result["msg"] == "Parameter 'ids' must not contain an empty ID"
    assert service.calls == []


def test_ids_stripped_and_deduplicated(api, run_module):
    service = api(["query_all"], ["get_several"])

    ids = [" help_desk ", "help_desk", "falconhost_read_only ", " " + CUSTOM_ID, CUSTOM_ID]
    wanted = ["help_desk", "falconhost_read_only", CUSTOM_ID]

    result = run_module(user_role_info, {"ids": ids})

    assert "failed" not in result
    assert service.calls == [(QUERY, {}), (GET, {"ids": wanted})]
    assert [r["id"] for r in result["user_roles"]] == wanted


def test_upper_case_custom_id_is_lowercased(api, fixture, run_module):
    service = api([with_ids(fixture, ["help_desk", LETTERS_ID])], ["get_several"])

    result = run_module(user_role_info, {"ids": [LETTERS_ID.upper(), "help_desk"]})

    assert "failed" not in result
    assert service.calls == [(QUERY, {}), (GET, {"ids": [LETTERS_ID, "help_desk"]})]


def test_default_id_keeps_its_case(api, run_module):
    """Default role IDs are case-sensitive: the upper-case form is not found."""
    service = api(["query_all"])

    result = run_module(user_role_info, {"ids": ["HELP_DESK"]})

    assert result["failed"] is True
    assert result["msg"] == "User role not found: HELP_DESK"
    assert service.calls == [(QUERY, {})]


def test_more_than_max_ids_are_chunked(api, fixture, run_module):
    ids = ["role_%d" % n for n in range(user_role_info.MAX_IDS + 1)]
    service = api([with_ids(fixture, ids)], ["get_several"])

    result = run_module(user_role_info, {})

    assert "failed" not in result
    assert service.calls == [
        (QUERY, {}),
        (GET, {"ids": ids[:user_role_info.MAX_IDS]}),
        (GET, {"ids": ids[user_role_info.MAX_IDS:]}),
    ]
    assert len(result["user_roles"]) == 6


def test_get_server_error_fails_after_retries(api, fixture, run_module, clock):
    service = api(["query_all"], ["get_missing"])

    result = run_module(user_role_info, {})

    assert result["failed"] is True
    assert result["msg"] == fixture("user_role/get_missing")["body"]["errors"][0]["message"]
    assert result["user_roles"] == []
    get = (GET, {"ids": all_ids(fixture)})
    assert service.calls == [(QUERY, {}), get, get, get]
    assert len(clock.sleeps) == 2


def test_exception_fails_with_message(api, run_module):
    service = api(["query_all"], [RuntimeError("connection reset")])

    result = run_module(user_role_info, {"ids": ["help_desk"]})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting user roles: connection reset"
    assert service.calls == [(QUERY, {}), (GET, {"ids": ["help_desk"]})]


def test_check_mode_makes_same_reads(api, run_module):
    service = api(["query_all"], ["get_several"])

    ids = DEFAULT_IDS + [CUSTOM_ID]

    result = run_module(user_role_info, {"ids": ids}, check_mode=True)

    assert result["changed"] is False
    assert [r["id"] for r in result["user_roles"]] == ids
    assert service.calls == [(QUERY, {}), (GET, {"ids": ids})]
