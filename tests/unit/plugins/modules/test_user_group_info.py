# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import user_group_info

QUERY = "query_user_groups"
GET = "get_user_groups_by_id"
MEMBERS = "get_user_group_members_by_id"

CID = "00000000000000000000000000000002"
# The two recorder groups and the two groups of the tenant, as the Sanitizer wrote them.
GROUP_A = "00000000000000000000000000000001"
GROUP_B = "00000000000000000000000000000003"
TENANT_1 = "00000000000000000000000000000004"
TENANT_2 = "00000000000000000000000000000005"
MISSING = "00000000000000000000000000000006"
U1 = "00000000-0000-0000-0000-000000000003"
U2 = "00000000-0000-0000-0000-000000000004"
NAME_A = "ansible-unit-fixture-ug-a"

ALL_IDS = [GROUP_A, GROUP_B, TENANT_1, TENANT_2]


def group(group_id, name, description="", uuids=()):
    return {
        "user_group_id": group_id, "cid": CID, "name": name,
        "description": description, "user_uuids": list(uuids),
    }


GROUPS = {
    GROUP_A: group(GROUP_A, NAME_A, "Unit fixture group A"),
    GROUP_B: group(GROUP_B, "ansible-unit-fixture-ug-b"),
    TENANT_1: group(TENANT_1, "tenant-group-1", uuids=["00000000-0000-0000-0000-000000000001"]),
    TENANT_2: group(TENANT_2, "tenant-group-2", uuids=["00000000-0000-0000-0000-000000000002"]),
}


def query(**kwargs):
    return (QUERY, dict(kwargs, limit=500, offset=0))


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches user_group_info with recorded responses per method."""

    def make(**cases):
        return falcon_api(
            user_group_info,
            {
                method: [c if isinstance(c, (dict, Exception)) else fixture("user_group/" + c) for c in items]
                for method, items in cases.items()
            },
        )

    return make


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The read retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


def test_all_groups_with_members(api, run_module):
    service = api(query_user_groups=["query_all"], get_user_groups_by_id=["get_all"],
                  get_user_group_members_by_id=["members_all"])

    result = run_module(user_group_info, {})

    assert result["changed"] is False
    # A group with no members (207 with a 404 error) gets an empty list.
    assert result["user_groups"] == [GROUPS[i] for i in ALL_IDS]
    assert service.calls == [query(), (GET, {"ids": ALL_IDS}), (MEMBERS, {"ids": ALL_IDS})]


def test_sort_keeps_the_api_order(api, run_module):
    service = api(query_user_groups=["query_sort"], get_user_groups_by_id=["get_all"],
                  get_user_group_members_by_id=["members_all"])

    result = run_module(user_group_info, {"sort": "name.desc"})

    order = list(reversed(ALL_IDS))
    assert [g["user_group_id"] for g in result["user_groups"]] == order
    assert service.calls == [query(sort="name.desc"), (GET, {"ids": order}), (MEMBERS, {"ids": order})]


def test_by_name_finds_one_group(api, run_module):
    service = api(query_user_groups=["query_by_name"], get_user_groups_by_id=["get_created"],
                  get_user_group_members_by_id=["members_empty"])

    result = run_module(user_group_info, {"name": NAME_A})

    assert result["user_groups"] == [GROUPS[GROUP_A]]
    # The name is sent as given: the API match is exact and case-sensitive.
    assert service.calls == [query(name=NAME_A), (GET, {"ids": [GROUP_A]}), (MEMBERS, {"ids": [GROUP_A]})]


def test_name_is_stripped_before_the_search(api, run_module):
    service = api(query_user_groups=["query_by_name"], get_user_groups_by_id=["get_created"],
                  get_user_group_members_by_id=["members_empty"])

    result = run_module(user_group_info, {"name": "  %s  " % NAME_A})

    assert result["user_groups"] == [GROUPS[GROUP_A]]
    assert service.calls[0] == query(name=NAME_A)


def test_name_with_no_match_returns_no_groups(api, run_module):
    service = api(query_user_groups=["query_name_missing"])

    result = run_module(user_group_info, {"name": "no-such-group"})

    assert result["changed"] is False
    assert result["user_groups"] == []
    assert service.calls == [query(name="no-such-group")]


def test_ids_are_stripped_lowered_and_sent_once(api, run_module):
    service = api(get_user_groups_by_id=["get_created"], get_user_group_members_by_id=["members_found"])

    result = run_module(user_group_info, {"user_group_ids": [" %s " % GROUP_A, GROUP_A]})

    assert result["user_groups"] == [dict(GROUPS[GROUP_A], user_uuids=[U1, U2])]
    assert service.calls == [(GET, {"ids": [GROUP_A]}), (MEMBERS, {"ids": [GROUP_A]})]


def test_upper_case_ids_are_sent_in_lower_case(api, run_module, fixture):
    """The Sanitizer IDs have no letters, so the test gives the get a hex ID with letters."""
    hex_id = "abcdef1234567890abcdef1234567890"
    get = copy.deepcopy(fixture("user_group/get_created"))
    get["body"]["resources"][0]["user_group_id"] = hex_id
    members = copy.deepcopy(fixture("user_group/members_empty"))
    members["body"]["errors"][0]["id"] = hex_id
    service = api(get_user_groups_by_id=[get], get_user_group_members_by_id=[members])

    result = run_module(user_group_info, {"user_group_ids": [hex_id.upper()]})

    assert [g["user_group_id"] for g in result["user_groups"]] == [hex_id]
    assert service.calls == [(GET, {"ids": [hex_id]}), (MEMBERS, {"ids": [hex_id]})]


def test_ids_are_read_in_chunks_of_100(api, run_module, fixture):
    """The API refuses a long URL, so 150 IDs need two get and two members calls."""
    ids = ["%032x" % (n + 1) for n in range(150)]

    def get(chunk):
        response = copy.deepcopy(fixture("user_group/get_created"))
        base = response["body"]["resources"][0]
        response["body"]["resources"] = [dict(base, user_group_id=i, name="g-" + i) for i in chunk]
        return response

    def members(chunk):
        response = copy.deepcopy(fixture("user_group/members_found"))
        response["body"]["resources"] = [{"user_group_id": i, "user_uuids": [U1]} for i in chunk]
        return response

    service = api(
        get_user_groups_by_id=[get(ids[:100]), get(ids[100:])],
        get_user_group_members_by_id=[members(ids[:100]), members(ids[100:])],
    )

    result = run_module(user_group_info, {"user_group_ids": ids})

    assert [g["user_group_id"] for g in result["user_groups"]] == ids
    assert service.calls == [
        (GET, {"ids": ids[:100]}), (GET, {"ids": ids[100:]}),
        (MEMBERS, {"ids": ids[:100]}), (MEMBERS, {"ids": ids[100:]}),
    ]


def test_missing_id_fails_with_the_api_message(api, run_module):
    service = api(get_user_groups_by_id=["get_found_missing"])

    result = run_module(user_group_info, {"user_group_ids": [GROUP_A, MISSING]})

    assert result["failed"] is True
    assert result["msg"] == "Invalid User Group ID=%s" % MISSING
    assert result["user_groups"] == []
    assert service.calls == [(GET, {"ids": [GROUP_A, MISSING]})]


def test_not_found_207_fails(api, run_module):
    service = api(get_user_groups_by_id=["get_deleted"])

    result = run_module(user_group_info, {"user_group_ids": [GROUP_A]})

    assert result["failed"] is True
    assert result["msg"] == "No existing group with user_group_id=%s found" % GROUP_A
    assert service.calls == [(GET, {"ids": [GROUP_A]})]


def test_members_error_other_than_no_members_fails(api, run_module, fixture):
    """The tenant gives no other members error; the copy changes the 404 into a 500."""
    members = copy.deepcopy(fixture("user_group/members_mixed"))
    members["body"]["errors"] = [{"code": 500, "message": "members failed"}]
    service = api(get_user_groups_by_id=["get_created"], get_user_group_members_by_id=[members])

    result = run_module(user_group_info, {"user_group_ids": [GROUP_A]})

    assert result["failed"] is True
    assert result["msg"] == "members failed"
    assert service.calls == [(GET, {"ids": [GROUP_A]}), (MEMBERS, {"ids": [GROUP_A]})]


def test_query_error_fails(api, run_module, fixture):
    """The module allows only the sorts that work, so the tenant gives no search error to record."""
    error = copy.deepcopy(fixture("user_group/query_name_missing"))
    error["status_code"] = 400
    error["body"]["errors"] = [{"code": 400, "message": "search failed"}]
    service = api(query_user_groups=[error])

    result = run_module(user_group_info, {"sort": "name.asc"})

    assert result["failed"] is True
    assert result["msg"] == "search failed"
    assert service.calls == [query(sort="name.asc")]


def test_exception_fails(api, run_module):
    service = api(query_user_groups=[RuntimeError("boom")])

    result = run_module(user_group_info, {})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting user groups: boom"
    assert result["changed"] is False
    assert service.calls == [query()]


@pytest.mark.parametrize("check_mode", [False, True])
def test_empty_ids_returns_no_groups_without_auth(monkeypatch, run_module, check_mode):
    def no_auth(*args, **kwargs):
        raise AssertionError("authenticate() was called")

    monkeypatch.setattr(user_group_info, "authenticate", no_auth)

    result = run_module(user_group_info, {"user_group_ids": []}, check_mode=check_mode)

    assert result["changed"] is False
    assert result["user_groups"] == []


def test_check_mode_reads(api, run_module):
    service = api(query_user_groups=["query_name_missing"])

    result = run_module(user_group_info, {"name": "x"}, check_mode=True)

    assert result["user_groups"] == []
    assert service.calls == [query(name="x")]


@pytest.mark.parametrize(
    "args, msg",
    [
        ({"name": ""}, "Parameter 'name' must not be empty"),
        ({"name": "   "}, "Parameter 'name' must not be empty"),
        ({"user_group_ids": [GROUP_A, "  "]}, "Parameter 'user_group_ids' must not contain an empty ID"),
        ({"user_group_ids": [GROUP_A], "name": NAME_A}, "parameters are mutually exclusive: user_group_ids|name"),
        ({"user_group_ids": [GROUP_A], "sort": "name.asc"}, "parameters are mutually exclusive: user_group_ids|sort"),
    ],
)
def test_invalid_params_fail_before_api(api, run_module, args, msg):
    service = api()

    result = run_module(user_group_info, args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []


def test_bad_sort_fails_before_api(api, run_module):
    service = api()

    result = run_module(user_group_info, {"sort": "description.asc"})

    assert result["failed"] is True
    assert result["msg"].startswith("value of sort must be one of: name.asc, name.desc,")
    assert service.calls == []
