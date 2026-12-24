# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import user_group

QUERY = "query_user_groups"
GET = "get_user_groups_by_id"
MEMBERS = "get_user_group_members_by_id"
CREATE = "create_user_groups"
UPDATE = "update_user_groups"
ADD = "add_user_group_members"
REMOVE = "delete_user_group_members"
DELETE = "delete_user_groups"

CID = "00000000000000000000000000000002"
GROUP_A = "00000000000000000000000000000001"
GROUP_B = "00000000000000000000000000000003"
MISSING = "00000000000000000000000000000006"
U1 = "00000000-0000-0000-0000-000000000003"
U2 = "00000000-0000-0000-0000-000000000004"
NAME_A = "ansible-unit-fixture-ug-a"
NAME_A2 = "ansible-unit-fixture-ug-a2"
NAME_B = "ansible-unit-fixture-ug-b"
DESC_A = "Unit fixture group A"
DESC_A2 = "Unit fixture group A2"
HINT = "Check that each UUID in user_uuids is a user of this CID"
# A UUID with letters, for the case tests: the Sanitizer UUIDs have digits only.
LETTERS = "abcdef12-3456-4789-8abc-def123456789"


def group(group_id=GROUP_A, name=NAME_A, description=DESC_A, uuids=()):
    return {
        "user_group_id": group_id, "cid": CID, "name": name,
        "description": description, "user_uuids": sorted(uuids),
    }


def view(name=NAME_A, description=DESC_A, uuids=()):
    return {"name": name, "description": description, "user_uuids": sorted(uuids)}


def query(**kwargs):
    return (QUERY, dict(kwargs, limit=500, offset=0))


def get(group_id=GROUP_A):
    return (GET, {"ids": [group_id]})


def members(group_id=GROUP_A):
    return (MEMBERS, {"ids": [group_id]})


def member_call(method, uuids, group_id=GROUP_A):
    return (method, {"body": {"resources": [{"user_group_id": group_id, "user_uuids": uuids}]}})


FIND_A = [query(name=NAME_A), get(), members()]


def methods(service):
    return [call[0] for call in service.calls]


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches user_group with recorded responses per method."""

    def make(**cases):
        return falcon_api(
            user_group,
            {
                method: [c if isinstance(c, (dict, Exception)) else fixture("user_group/" + c) for c in items]
                for method, items in cases.items()
            },
        )

    return make


@pytest.fixture
def members_of(fixture):
    """Return a members get response of GROUP_A with the given UUIDs, as the API stores them.

    The recorder cannot make users with upper-case or letter UUIDs, so the
    case tests change a copy of a recorded response.
    """

    def make(uuids):
        response = copy.deepcopy(fixture("user_group/members_found"))
        response["body"]["resources"][0]["user_uuids"] = list(uuids)
        return response

    return make


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The read retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


def found_a(api, members_case="members_empty", **cases):
    """A service whose name search finds group A with the members of members_case."""
    reads = {
        "query_user_groups": ["query_by_name"],
        "get_user_groups_by_id": ["get_created"],
        "get_user_group_members_by_id": [members_case] if not isinstance(members_case, list) else members_case,
    }
    reads.update(cases)
    return api(**reads)


# --- validation before any API call --------------------------------------


@pytest.mark.parametrize(
    "args, msg",
    [
        ({"name": "   "}, "Parameter 'name' must be 1 to 100 characters"),
        ({"name": "x" * 101}, "Parameter 'name' must be 1 to 100 characters"),
        ({"user_group_id": "  "}, "Parameter 'user_group_id' must not be empty"),
        ({"name": NAME_A, "description": "d" * 501}, "Parameter 'description' must be at most 500 characters"),
        ({"name": NAME_A, "user_uuids": [U1, " "]}, "Parameter 'user_uuids' must not contain an empty UUID"),
        (
            {"name": NAME_A, "user_uuids": ["%08d-0000-4000-8000-000000000000" % n for n in range(501)]},
            "A user group can have at most 500 members",
        ),
        ({"state": "absent"}, "one of the following is required: name, user_group_id"),
    ],
)
@pytest.mark.parametrize("check_mode", [False, True])
def test_invalid_params_fail_before_api(api, run_module, args, msg, check_mode):
    service = api()

    result = run_module(user_group, args, check_mode=check_mode)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []


def test_500_unique_members_pass_validation(api, run_module):
    """Duplicates and case variants count once, so 500 UUIDs given twice are 500 members."""
    uuids = ["%08d-0000-4000-8000-00000000000a" % n for n in range(500)]
    service = api(query_user_groups=["query_name_missing"])

    result = run_module(user_group, {"name": NAME_A, "user_uuids": uuids + [u.upper() for u in uuids]},
                        check_mode=True)

    assert result["changed"] is True
    assert result["user_group"]["user_uuids"] == sorted(uuids)
    assert service.calls == [query(name=NAME_A)]


# --- create ------------------------------------------------------------------


def test_create_with_members(api, run_module):
    service = api(
        query_user_groups=["query_name_missing"], create_user_groups=["create"],
        add_user_group_members=["add_members"], get_user_groups_by_id=["get_created"],
        get_user_group_members_by_id=["members_found"],
    )

    result = run_module(user_group, {
        "name": " %s " % NAME_A, "description": DESC_A, "user_uuids": [U2.upper(), U1, " %s" % U2],
        "_ansible_diff": True,
    })

    assert result["changed"] is True
    assert result["user_group"] == group(uuids=[U1, U2])
    # after comes from the group that the module read back.
    assert result["diff"] == {"before": {}, "after": view(uuids=[U1, U2])}
    assert service.calls == [
        query(name=NAME_A),
        (CREATE, {"body": {"resources": [{"name": NAME_A, "description": DESC_A}]}}),
        member_call(ADD, [U2, U1]),
        get(), members(),
    ]


def test_create_without_description_sends_no_description(api, run_module):
    service = api(
        query_user_groups=["query_name_missing"], create_user_groups=["create_no_description"],
        get_user_groups_by_id=["get_several"], get_user_group_members_by_id=["members_empty"],
    )

    result = run_module(user_group, {"name": NAME_B})

    assert result["changed"] is True
    assert result["user_group"] == group(GROUP_B, NAME_B, "")
    assert service.calls == [
        query(name=NAME_B),
        (CREATE, {"body": {"resources": [{"name": NAME_B}]}}),
        get(GROUP_B), members(GROUP_B),
    ]


def test_create_read_back_gone_returns_the_created_group(api, run_module):
    service = api(
        query_user_groups=["query_name_missing"], create_user_groups=["create"],
        get_user_groups_by_id=["get_deleted"],
    )

    result = run_module(user_group, {"name": NAME_A, "description": DESC_A})

    assert result["changed"] is True
    assert result["user_group"] == group()
    assert service.calls == [
        query(name=NAME_A),
        (CREATE, {"body": {"resources": [{"name": NAME_A, "description": DESC_A}]}}),
        get(),
    ]


def test_create_check_mode_predicts_change(api, run_module):
    service = api(query_user_groups=["query_name_missing"])

    result = run_module(
        user_group, {"name": NAME_A, "user_uuids": [U2, U1], "_ansible_diff": True}, check_mode=True
    )

    assert result["changed"] is True
    assert result["user_group"] == {
        "user_group_id": None, "cid": None, "name": NAME_A, "description": "", "user_uuids": [U1, U2],
    }
    assert result["diff"] == {"before": {}, "after": view(description="", uuids=[U1, U2])}
    assert service.calls == [query(name=NAME_A)]


def test_create_check_mode_no_diff_without_diff_mode(api, run_module):
    service = api(query_user_groups=["query_name_missing"])

    result = run_module(user_group, {"name": NAME_A}, check_mode=True)

    assert result["changed"] is True
    assert "diff" not in result
    assert service.calls == [query(name=NAME_A)]


def test_name_found_but_gone_before_the_get_creates(api, run_module):
    service = api(query_user_groups=["query_by_name"], get_user_groups_by_id=["get_deleted"])

    result = run_module(user_group, {"name": NAME_A}, check_mode=True)

    assert result["changed"] is True
    assert service.calls == [query(name=NAME_A), get()]


def test_create_duplicate_is_not_a_change(api, run_module):
    service = api(query_user_groups=["query_name_missing"], create_user_groups=["create_duplicate"])

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [U1]})

    assert result["failed"] is True
    # A 207 with only 4xx errors and no resources on the first write changed nothing.
    assert result["changed"] is False
    assert result["msg"] == "Rejected as another user group with name='%s' already exists" % NAME_A
    assert result["errors"] == [{"code": 409, "message": result["msg"]}]
    assert service.calls == [query(name=NAME_A), (CREATE, {"body": {"resources": [{"name": NAME_A}]}})]


def test_create_then_unknown_uuid_is_a_change_with_hint(api, run_module):
    service = api(
        query_user_groups=["query_name_missing"], create_user_groups=["create"],
        add_user_group_members=["add_unknown"],
    )

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [U1]})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == (
        "Internal Server Error: Please provide trace-id='00000000-0000-0000-0000-000000000005' to support. "
        + HINT
    )
    # A write is not sent again after a 5xx.
    assert service.calls == [
        query(name=NAME_A), (CREATE, {"body": {"resources": [{"name": NAME_A}]}}), member_call(ADD, [U1]),
    ]


def test_add_500_with_no_errors_reports_the_status_and_hint(api, run_module, fixture):
    """The tenant gives the 500 with an error; the copy drops it to reach the status message."""
    error = copy.deepcopy(fixture("user_group/add_unknown"))
    error["body"]["errors"] = []
    found_a(api, add_user_group_members=[error])

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [U1]})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "Unexpected status 500 while adding user group members. " + HINT


def test_create_exception_is_a_change(api, run_module):
    service = api(query_user_groups=["query_name_missing"], create_user_groups=[RuntimeError("timeout")])

    result = run_module(user_group, {"name": NAME_A})

    assert result["failed"] is True
    # The API can have made the group before the exception.
    assert result["changed"] is True
    assert result["msg"] == "An error occurred while managing the user group: timeout"
    assert methods(service) == [QUERY, CREATE]


def test_create_with_no_id_in_the_response_fails(api, run_module, fixture):
    """The API always returns the ID; the copy drops it to reach the check."""
    created = copy.deepcopy(fixture("user_group/create"))
    del created["body"]["resources"][0]["user_group_id"]
    service = api(query_user_groups=["query_name_missing"], create_user_groups=[created])

    result = run_module(user_group, {"name": NAME_A})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "The API did not return the ID of the new user group"
    assert methods(service) == [QUERY, CREATE]


def test_missing_id_with_state_present_fails(api, run_module):
    service = api(get_user_groups_by_id=["get_missing"])

    result = run_module(user_group, {"user_group_id": MISSING, "name": NAME_A})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "User group not found: %s" % MISSING
    assert service.calls == [get(MISSING)]


def test_more_than_one_group_with_the_name_fails(api, run_module):
    service = api(query_user_groups=["query_all"])

    result = run_module(user_group, {"name": NAME_A})

    assert result["failed"] is True
    assert result["msg"] == "More than one user group is named '%s'" % NAME_A
    assert service.calls == [query(name=NAME_A)]


# --- find by ID: not found ---------------------------------------------------


@pytest.mark.parametrize("case", ["get_missing", "get_upper", "get_deleted"])
def test_absent_by_id_not_found_is_no_change(api, run_module, case):
    """400 Invalid ID, and a 207 with only 404 errors, both mean that the group does not exist."""
    service = api(get_user_groups_by_id=[case])

    result = run_module(user_group, {"user_group_id": " %s " % GROUP_A, "state": "absent"})

    assert "failed" not in result
    assert result["changed"] is False
    assert result["user_group"] == {}
    assert service.calls == [get()]


@pytest.mark.parametrize(
    "error",
    [
        # A 207 with a 404 and another error is not "not found".
        ("get_upper", [{"code": 404, "message": "No existing group"}, {"code": 500, "message": "boom"}],
         "No existing group"),
        # A 400 with another message is not "not found".
        ("get_missing", [{"code": 400, "message": "Invalid User Group ID=x"}, {"code": 400, "message": "bad"}],
         "Invalid User Group ID=x"),
        ("get_missing", ["Invalid User Group ID=x"], "Invalid User Group ID=x"),
    ],
)
def test_by_id_other_errors_fail(api, run_module, fixture, error):
    """The tenant gives each not-found error alone; the copies mix in other errors."""
    case, errors, msg = error
    response = copy.deepcopy(fixture("user_group/" + case))
    response["body"]["errors"] = errors
    service = api(get_user_groups_by_id=[response])

    result = run_module(user_group, {"user_group_id": GROUP_A, "state": "absent"})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == msg
    assert service.calls == [get()]


def test_by_id_upper_case_is_sent_in_lower_case(api, run_module, fixture):
    """The Sanitizer IDs have no letters, so the copy uses a hex ID with letters."""
    hex_id = "abcdef1234567890abcdef1234567890"
    response = copy.deepcopy(fixture("user_group/get_created"))
    response["body"]["resources"][0]["user_group_id"] = hex_id
    service = api(get_user_groups_by_id=[response], get_user_group_members_by_id=["members_empty"])

    result = run_module(user_group, {"user_group_id": hex_id.upper(), "name": NAME_A, "description": DESC_A})

    assert result["changed"] is False
    assert result["user_group"]["user_group_id"] == hex_id
    assert service.calls == [get(hex_id), members(hex_id)]


# --- update ------------------------------------------------------------------


def test_rename_and_description_by_id(api, run_module):
    service = api(
        get_user_groups_by_id=["get_created", "get_updated"],
        get_user_group_members_by_id=["members_empty"], update_user_groups=["update"],
    )

    result = run_module(user_group, {
        "user_group_id": GROUP_A, "name": NAME_A2, "description": DESC_A2, "_ansible_diff": True,
    })

    assert result["changed"] is True
    assert result["user_group"] == group(name=NAME_A2, description=DESC_A2)
    assert result["diff"] == {"before": view(), "after": view(NAME_A2, DESC_A2)}
    assert service.calls == [
        get(), members(),
        (UPDATE, {"body": {"resources": [{"user_group_id": GROUP_A, "name": NAME_A2, "description": DESC_A2}]}}),
        get(), members(),
    ]


def test_rename_keeps_the_description(api, run_module):
    service = api(
        get_user_groups_by_id=["get_created", "get_updated"],
        get_user_group_members_by_id=["members_empty"], update_user_groups=["update"],
    )

    result = run_module(user_group, {"user_group_id": GROUP_A, "name": NAME_A2})

    assert result["changed"] is True
    # The API clears a description that the update does not send.
    assert service.called(UPDATE) == [
        {"body": {"resources": [{"user_group_id": GROUP_A, "name": NAME_A2, "description": DESC_A}]}}
    ]


def test_description_only_sends_the_current_name(api, run_module):
    service = found_a(api, update_user_groups=["update"])

    result = run_module(user_group, {"name": NAME_A, "description": ""})

    assert result["changed"] is True
    assert service.called(UPDATE) == [
        {"body": {"resources": [{"user_group_id": GROUP_A, "name": NAME_A, "description": ""}]}}
    ]


def test_update_check_mode_predicts_change_without_writes(api, run_module):
    service = found_a(api, "members_found")

    result = run_module(
        user_group,
        {"name": NAME_A, "description": DESC_A2, "user_uuids": [U1], "purge_user_uuids": True, "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["user_group"] == group(description=DESC_A2, uuids=[U1])
    assert result["diff"] == {"before": view(uuids=[U1, U2]), "after": view(description=DESC_A2, uuids=[U1])}
    assert service.calls == FIND_A


def test_update_no_diff_without_diff_mode(api, run_module):
    service = found_a(api)

    result = run_module(user_group, {"name": NAME_A, "description": DESC_A2}, check_mode=True)

    assert result["changed"] is True
    assert "diff" not in result
    assert service.calls == FIND_A


def test_rename_to_an_existing_name_is_not_a_change(api, run_module):
    service = api(
        get_user_groups_by_id=["get_created"], get_user_group_members_by_id=["members_empty"],
        update_user_groups=["update_existing_name"],
    )

    result = run_module(user_group, {"user_group_id": GROUP_A, "name": NAME_A2})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "Rejected as asnother User Group with name=%s already exists" % NAME_A2
    assert methods(service) == [GET, MEMBERS, UPDATE]


def test_update_400_on_the_first_write_is_not_a_change(api, run_module, fixture):
    """A group deleted after the read gives 400 on update (not recorded); the copy sets the status."""
    error = copy.deepcopy(fixture("user_group/update_existing_name"))
    error["status_code"] = 400
    error["body"]["errors"] = [{"code": 400, "message": "Invalid user_group_id=%s" % GROUP_A}]
    found_a(api, update_user_groups=[error])

    result = run_module(user_group, {"name": NAME_A, "description": DESC_A2})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "Invalid user_group_id=%s" % GROUP_A


def test_failure_after_a_write_is_a_change(api, run_module, fixture):
    """Another client filled the group after the read (207 with a 403); not recorded, so a copy."""
    limit = "Maximum allowed limit of 500 members per User Group will exceed"
    error = copy.deepcopy(fixture("user_group/add_again"))
    error["body"]["errors"] = [{"code": 403, "message": limit}]
    service = found_a(api, update_user_groups=["update"], add_user_group_members=[error])

    result = run_module(user_group, {"name": NAME_A, "description": DESC_A2, "user_uuids": [U1]})

    # The update went through, so the 4xx of the add still reports a change.
    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == limit
    assert result["errors"] == [{"code": 403, "message": limit}]
    assert methods(service) == [QUERY, GET, MEMBERS, UPDATE, ADD]


def test_second_run_is_a_no_op(api, run_module):
    service = found_a(api, "members_found")

    result = run_module(user_group, {
        "name": NAME_A, "description": DESC_A, "user_uuids": [U2, U1.upper()], "purge_user_uuids": True,
        "_ansible_diff": True,
    })

    assert result["changed"] is False
    assert result["user_group"] == group(uuids=[U1, U2])
    assert "diff" not in result
    assert service.calls == FIND_A


def test_check_mode_no_op(api, run_module):
    service = found_a(api, "members_found")

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [U1]}, check_mode=True)

    assert result["changed"] is False
    assert service.calls == FIND_A


# --- members -----------------------------------------------------------------


def test_add_members(api, run_module):
    service = found_a(
        api, ["members_empty", "members_found"], add_user_group_members=["add_members"],
    )

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [U1, U2], "_ansible_diff": True})

    assert result["changed"] is True
    assert result["user_group"] == group(uuids=[U1, U2])
    assert result["diff"] == {"before": view(), "after": view(uuids=[U1, U2])}
    assert service.calls == FIND_A + [member_call(ADD, [U1, U2]), get(), members()]


def test_add_ignores_already_a_member(api, run_module):
    """The members changed after the read: the API reports the member as already added."""
    service = found_a(
        api, ["members_after_remove", "members_found"], add_user_group_members=["add_again"],
    )

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [U2]})

    assert result["changed"] is True
    assert "failed" not in result
    assert service.calls == FIND_A + [member_call(ADD, [U2]), get(), members()]


def test_remove_ignores_not_associated(api, run_module):
    service = found_a(
        api, ["members_found", "members_after_remove"], delete_user_group_members=["remove_non_member"],
    )

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [U1], "purge_user_uuids": True})

    assert result["changed"] is True
    assert "failed" not in result
    assert result["user_group"] == group(uuids=[U1])
    assert service.calls == FIND_A + [member_call(REMOVE, [U2]), get(), members()]


def test_add_does_not_ignore_not_associated(api, run_module, fixture):
    """The API gives "not associated" only for a remove; the copy checks that the add does not ignore it."""
    error = copy.deepcopy(fixture("user_group/add_again"))
    error["body"]["errors"][0]["message"] = "Rejected as user=%s is not associated with it" % U1
    service = found_a(api, add_user_group_members=[error])

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [U1]})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "Rejected as user=%s is not associated with it" % U1
    assert service.calls == FIND_A + [member_call(ADD, [U1])]


def test_remove_does_not_ignore_already_a_member(api, run_module, fixture):
    """The API gives "already a member" only for an add; the copy checks that the remove does not ignore it."""
    error = copy.deepcopy(fixture("user_group/remove_non_member"))
    error["body"]["errors"][0]["message"] = "Rejected as user=%s already a member" % U2
    service = found_a(api, "members_found", delete_user_group_members=[error])

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [U1], "purge_user_uuids": True})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "Rejected as user=%s already a member" % U2
    assert service.calls == FIND_A + [member_call(REMOVE, [U2])]


def test_207_with_resources_and_errors_is_a_change(api, run_module, fixture):
    """A mixed add adds the new member and rejects another; the copy uses an error that is not ok."""
    response = copy.deepcopy(fixture("user_group/add_members"))
    response["status_code"] = 207
    response["body"]["errors"] = [{"code": 400, "message": "rejected"}]
    found_a(api, add_user_group_members=[response])

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [U1, U2]})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "rejected"


def test_purge_with_an_empty_list_removes_all(api, run_module):
    service = found_a(
        api, ["members_found", "members_empty"], delete_user_group_members=["remove_members"],
    )

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [], "purge_user_uuids": True})

    assert result["changed"] is True
    assert result["user_group"] == group()
    assert service.calls == FIND_A + [member_call(REMOVE, [U1, U2]), get(), members()]


def test_without_purge_other_members_stay(api, run_module):
    service = found_a(api, "members_found")

    result = run_module(user_group, {"name": NAME_A, "user_uuids": []})

    assert result["changed"] is False
    assert service.calls == FIND_A


def test_without_user_uuids_members_stay(api, run_module):
    service = found_a(api, "members_found")

    result = run_module(user_group, {"name": NAME_A, "purge_user_uuids": True})

    assert result["changed"] is False
    assert service.calls == FIND_A


def test_upper_case_member_with_purge_is_replaced(api, run_module, members_of):
    """The API stores an upper-case UUID as its own member."""
    service = found_a(
        api, [members_of([LETTERS.upper()]), members_of([LETTERS])],
        delete_user_group_members=["remove_members"], add_user_group_members=["add_members"],
    )

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [LETTERS.upper()], "purge_user_uuids": True})

    assert result["changed"] is True
    assert result["user_group"]["user_uuids"] == [LETTERS]
    # The upper-case entry goes first, then the lower-case form is added.
    assert service.calls == FIND_A + [
        member_call(REMOVE, [LETTERS.upper()]), member_call(ADD, [LETTERS]), get(), members(),
    ]


def test_upper_case_member_without_purge_is_kept(api, run_module, members_of):
    service = found_a(api, [members_of([LETTERS.upper()])])

    result = run_module(user_group, {"name": NAME_A, "user_uuids": [LETTERS]})

    assert result["changed"] is False
    assert service.calls == FIND_A


def test_member_limit_fails_before_any_write(api, run_module):
    service = found_a(api, "members_found")
    uuids = ["%08d-0000-4000-8000-00000000000b" % n for n in range(499)]

    result = run_module(user_group, {"name": NAME_A, "user_uuids": uuids})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "A user group can have at most 500 members; the change would give 501"
    assert service.calls == FIND_A


def test_member_limit_counts_the_purge(api, run_module):
    """500 new members with a purge of the 2 current ones stay in the limit, and the remove goes first."""
    uuids = ["%08d-0000-4000-8000-00000000000b" % n for n in range(500)]
    service = found_a(
        api, ["members_found", "members_empty"],
        delete_user_group_members=["remove_members"], add_user_group_members=["add_members"],
    )

    result = run_module(user_group, {"name": NAME_A, "user_uuids": uuids, "purge_user_uuids": True})

    assert result["changed"] is True
    assert service.calls == FIND_A + [member_call(REMOVE, [U1, U2]), member_call(ADD, uuids), get(), members()]


# --- delete ------------------------------------------------------------------


def test_delete_removes_members_first(api, run_module):
    service = found_a(
        api, "members_found", delete_user_group_members=["remove_members"], delete_user_groups=["delete"],
    )

    result = run_module(user_group, {"name": NAME_A, "state": "absent", "_ansible_diff": True})

    assert result["changed"] is True
    # The result is the group as it was before the delete.
    assert result["user_group"] == group(uuids=[U1, U2])
    assert result["diff"] == {"before": view(uuids=[U1, U2]), "after": {}}
    assert service.calls == FIND_A + [member_call(REMOVE, [U1, U2]), (DELETE, {"user_group_ids": [GROUP_A]})]


def test_delete_without_members(api, run_module):
    service = found_a(api, delete_user_groups=["delete"])

    result = run_module(user_group, {"name": NAME_A, "state": "absent"})

    assert result["changed"] is True
    assert "diff" not in result
    assert service.calls == FIND_A + [(DELETE, {"user_group_ids": [GROUP_A]})]


def test_delete_check_mode_predicts_change(api, run_module):
    service = found_a(api, "members_found")

    result = run_module(user_group, {"name": NAME_A, "state": "absent", "_ansible_diff": True}, check_mode=True)

    assert result["changed"] is True
    assert result["diff"] == {"before": view(uuids=[U1, U2]), "after": {}}
    assert service.calls == FIND_A


def test_delete_gone_meanwhile_on_the_first_write_is_no_change(api, run_module):
    service = found_a(api, delete_user_groups=["delete_again"])

    result = run_module(user_group, {"name": NAME_A, "state": "absent", "_ansible_diff": True})

    assert "failed" not in result
    assert result["changed"] is False
    assert "diff" not in result
    assert service.calls == FIND_A + [(DELETE, {"user_group_ids": [GROUP_A]})]


def test_delete_gone_after_a_member_removal_is_a_change(api, run_module):
    service = found_a(
        api, "members_found", delete_user_group_members=["remove_members"], delete_user_groups=["delete_again"],
    )

    result = run_module(user_group, {"name": NAME_A, "state": "absent", "_ansible_diff": True})

    assert "failed" not in result
    assert result["changed"] is True
    assert result["diff"] == {"before": view(uuids=[U1, U2]), "after": {}}
    assert methods(service) == [QUERY, GET, MEMBERS, REMOVE, DELETE]


def test_delete_refused_on_the_first_write_is_no_change(api, run_module):
    """A member was added after the read, so the API refuses the delete."""
    service = found_a(api, delete_user_groups=["delete_with_members"])

    result = run_module(user_group, {"name": NAME_A, "state": "absent"})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "Rejected as user group with user_group_id=%s has users associated to it" % GROUP_A
    assert methods(service) == [QUERY, GET, MEMBERS, DELETE]


def test_delete_refused_after_a_member_removal_is_a_change(api, run_module):
    service = found_a(
        api, "members_found", delete_user_group_members=["remove_members"],
        delete_user_groups=["delete_with_members"],
    )

    result = run_module(user_group, {"name": NAME_A, "state": "absent"})

    assert result["failed"] is True
    assert result["changed"] is True
    assert methods(service) == [QUERY, GET, MEMBERS, REMOVE, DELETE]


def test_delete_exception_is_a_change(api, run_module):
    service = found_a(api, delete_user_groups=[RuntimeError("timeout")])

    result = run_module(user_group, {"name": NAME_A, "state": "absent"})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "An error occurred while managing the user group: timeout"
    assert methods(service) == [QUERY, GET, MEMBERS, DELETE]


def test_delete_missing_by_name_is_no_change(api, run_module):
    service = api(query_user_groups=["query_name_missing"])

    result = run_module(user_group, {"name": NAME_A, "state": "absent"})

    assert result["changed"] is False
    assert result["user_group"] == {}
    assert service.calls == [query(name=NAME_A)]


def test_read_exception_is_no_change(api, run_module):
    service = api(query_user_groups=[RuntimeError("boom")])

    result = run_module(user_group, {"name": NAME_A, "state": "absent"})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "An error occurred while managing the user group: boom"
    assert service.calls == [query(name=NAME_A)]
