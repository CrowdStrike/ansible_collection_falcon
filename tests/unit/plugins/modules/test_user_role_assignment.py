# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils, user_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import user_role_assignment as module

QUERY = "query_users"
GET = "retrieve_users"
GRANTS = "get_user_roles_combined"
ACTION = "user_roles_action"
CCID = "get_sensor_installer_ccid"
# The user of the recording, as the Sanitizer wrote it.
EMAIL = "user1@example.com"
UUID = "00000000-0000-0000-0000-000000000001"
CID = "00000000000000000000000000000001"
OTHER_CID = "0123456789abcdef0123456789abcdef"
READ_ONLY = "falconhost_read_only"
HELP_DESK = "help_desk"
# The role ID of the grant_unknown and revoke_unknown recordings.
UNKNOWN = "ansible_unit_no_such_role"
LAG_WARNING = (
    "The roles of the user that the API returns do not match the planned roles yet. "
    "The module returns the last read."
)


def visible(result):
    """The result without invocation and the internal keys."""
    return {k: v for k, v in result.items() if k != "invocation" and not k.startswith("_")}


def warning_text(result):
    # ansible-core 2.19+ returns warnings as dicts, 2.20 nests the text.
    return " ".join(
        w if isinstance(w, str) else w.get("msg", w.get("event", {}).get("msg", ""))
        for w in result.get("warnings", [])
    )


def grants_call(uuid=UUID, cid=CID):
    return (GRANTS, {"user_uuid": uuid, "cid": cid, "direct_only": True, "limit": 500, "offset": 0})


def action_call(action, role_ids, uuid=UUID, cid=CID):
    return (ACTION, {"body": {"uuid": uuid, "cid": cid, "action": action, "role_ids": role_ids}})


def by_email():
    return (QUERY, {"filter": "uid:'%s'" % EMAIL, "limit": 500, "offset": 0})


# The calls before the first grants read, for a user found by UUID.
FIND = [(GET, {"ids": [UUID]}), (CCID, {})]


@pytest.fixture
def api(falcon_api, fixture, monkeypatch):
    """Return a function that patches the module with recorded responses per method.

    read_own_cid() logs in through user_utils, so that authenticate() gives
    the same FakeService.
    """

    def make(**cases):
        cases.setdefault(GET, ["get_user"])
        # The CID of the recorded credentials is the CID of the recorded user.
        cases.setdefault(CCID, [fixture("sensor_download/ccid")])
        service = falcon_api(
            module,
            {
                method: [
                    c if isinstance(c, (dict, Exception)) else fixture("user_role_assignment/" + c)
                    for c in items
                ]
                for method, items in cases.items()
            },
        )

        def authenticate(dummy_module, service_class):
            service.bind(service_class)
            return service

        monkeypatch.setattr(user_utils, "authenticate", authenticate)
        return service

    return make


@pytest.fixture(autouse=True)
def retry_clock(fake_clock):
    """The read retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


@pytest.fixture
def clock(fake_clock):
    """The read-after poll of the module."""
    return fake_clock(module)


def grant_rows(fixture, name):
    return fixture("user_role_assignment/" + name)["body"]["resources"]


# --- validation before any API call --------------------------------------


@pytest.mark.parametrize(
    "args, msg",
    [
        ({"user_uuid": UUID, "email": EMAIL, "role_ids": [READ_ONLY]},
         "parameters are mutually exclusive: user_uuid|email"),
        ({"role_ids": [READ_ONLY]}, "one of the following is required: user_uuid, email"),
        ({"user_uuid": UUID, "role_ids": [READ_ONLY], "state": "absent", "purge": True},
         "Parameter 'purge' cannot be true with state=absent"),
        ({"user_uuid": "   ", "role_ids": [READ_ONLY]}, "Parameter 'user_uuid' must not be empty"),
        ({"user_uuid": UUID, "role_ids": [READ_ONLY, "  "]},
         "Parameter 'role_ids' must not have an empty role ID"),
        ({"email": "  ", "role_ids": [READ_ONLY]}, "Parameter 'email' must not be empty"),
    ],
)
@pytest.mark.parametrize("check_mode", [False, True])
def test_invalid_params_fail_before_writes(api, run_module, args, msg, check_mode):
    service = api()

    result = run_module(module, args, check_mode=check_mode)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert result.get("changed", False) is False
    assert service.calls == []


@pytest.mark.parametrize("email", ["", "   "])
def test_blank_email_fails_before_authenticate(run_module, monkeypatch, email):
    """authenticate() logs in, so a blank email must fail before it."""
    logins = []
    monkeypatch.setattr(module, "authenticate", lambda *args, **kwargs: logins.append(args))

    result = run_module(module, {"email": email, "role_ids": [READ_ONLY]})

    assert result["failed"] is True
    assert result["msg"] == "Parameter 'email' must not be empty"
    assert logins == []


# --- finding the user --------------------------------------------------------


def test_find_by_uuid_strips_the_uuid(api, run_module):
    service = api(get_user_roles_combined=["grants_two"])

    result = run_module(module, {"user_uuid": "  %s " % UUID, "role_ids": [READ_ONLY, HELP_DESK]})

    assert result["changed"] is False
    assert result["user_uuid"] == UUID
    assert service.calls == FIND + [grants_call()]


def test_find_by_uuid_sends_the_uuid_in_lower_case(api, fixture, run_module):
    """The API finds a user only by the lower-case UUID.

    The Sanitizer writes digits only, so this copy has hex letters.
    """
    hex_uuid = "abcdef12-3456-7890-abcd-ef1234567890"
    found = copy.deepcopy(fixture("user_role_assignment/get_user"))
    found["body"]["resources"][0]["uuid"] = hex_uuid.upper()
    service = api(retrieve_users=[found], get_user_roles_combined=["grants_empty"])

    result = run_module(module, {"user_uuid": hex_uuid.upper(), "role_ids": [READ_ONLY]}, check_mode=True)

    assert result["user_uuid"] == hex_uuid
    assert service.calls == [(GET, {"ids": [hex_uuid]}), (CCID, {}), grants_call(uuid=hex_uuid)]


def test_find_by_email(api, run_module):
    service = api(query_users=["query_by_email"], get_user_roles_combined=["grants_two"])

    result = run_module(module, {"email": EMAIL.upper(), "role_ids": [READ_ONLY, HELP_DESK]})

    assert result["changed"] is False
    assert result["user_uuid"] == UUID
    assert service.calls == [by_email(), (GET, {"ids": [UUID]}), (CCID, {}), grants_call()]


def test_more_than_one_user_with_the_email_fails(api, fixture, run_module):
    """The tenant has one user per email; this copy has the user twice with two UUIDs."""
    second = "00000000-0000-0000-0000-000000000099"
    query = copy.deepcopy(fixture("user_role_assignment/query_by_email"))
    query["body"]["resources"].append(second)
    found = copy.deepcopy(fixture("user_role_assignment/get_user"))
    found["body"]["resources"].append(dict(found["body"]["resources"][0], uuid=second))
    service = api(query_users=[query], retrieve_users=[found])

    result = run_module(module, {"email": EMAIL, "role_ids": [READ_ONLY]})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "More than one user has this email"
    assert service.calls == [by_email(), (GET, {"ids": [UUID, second]})]


@pytest.mark.parametrize("check_mode", [False, True])
def test_user_not_found_by_uuid_fails(api, run_module, check_mode):
    service = api(retrieve_users=["get_deleted"])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [READ_ONLY]}, check_mode=check_mode)

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "User not found"
    assert service.calls == [(GET, {"ids": [UUID]})]


def test_user_deleted_after_the_email_search_fails(api, run_module):
    service = api(query_users=["query_by_email"], retrieve_users=["get_deleted"])

    result = run_module(module, {"email": EMAIL, "role_ids": [READ_ONLY]})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "User not found"
    assert service.calls == [by_email(), (GET, {"ids": [UUID]})]


# --- the CID of the user -------------------------------------------------------


def test_cid_of_the_user_is_sent_in_lower_case(api, fixture, run_module, clock):
    """The grant API needs the CID in lower case.

    The Sanitizer writes digits only, so this copy of the user has a CID with
    hex letters, in upper case and with spaces. The copy of the grant read has
    the same CID in lower case, as the API returns it.
    """
    hex_cid = "abcdef1234567890abcdef1234567890"
    found = copy.deepcopy(fixture("user_role_assignment/get_user"))
    found["body"]["resources"][0]["cid"] = " %s " % hex_cid.upper()
    after = copy.deepcopy(fixture("user_role_assignment/grants_one"))
    for row in after["body"]["resources"]:
        row["cid"] = hex_cid
    ccid = copy.deepcopy(fixture("sensor_download/ccid"))
    ccid["body"]["resources"] = ["%s-0F" % hex_cid.upper()]
    service = api(
        retrieve_users=[found], get_sensor_installer_ccid=[ccid],
        get_user_roles_combined=["grants_empty", after], user_roles_action=["grant_one"],
    )

    result = run_module(module, {"user_uuid": UUID, "role_ids": [READ_ONLY]})

    assert result["changed"] is True
    assert result["cid"] == hex_cid
    assert result["role_ids"] == [READ_ONLY]
    assert clock.sleeps == []
    assert service.calls == FIND + [
        grants_call(cid=hex_cid),
        action_call("grant", [READ_ONLY], cid=hex_cid),
        grants_call(cid=hex_cid),
    ]


@pytest.mark.parametrize("cid", [None, "", "   "])
@pytest.mark.parametrize("check_mode", [False, True])
def test_user_without_a_cid_fails(api, fixture, run_module, cid, check_mode):
    """The API returns each user with a CID; this copy of the user has none."""
    found = copy.deepcopy(fixture("user_role_assignment/get_user"))
    if cid is None:
        del found["body"]["resources"][0]["cid"]
    else:
        found["body"]["resources"][0]["cid"] = cid
    service = api(retrieve_users=[found])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [READ_ONLY]}, check_mode=check_mode)

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "The API returned the user without a CID"
    assert service.calls == [(GET, {"ids": [UUID]})]


CHILD_CID_MSG = (
    "The user is in another CID than the API credentials. "
    "To manage the users of a child CID, set member_cid to that CID."
)


def child_user(fixture):
    """A Flight Control parent finds the users of its children; this copy puts the user in another CID."""
    found = copy.deepcopy(fixture("user_role_assignment/get_user"))
    found["body"]["resources"][0]["cid"] = OTHER_CID
    return found


@pytest.mark.parametrize("check_mode", [False, True])
def test_user_of_another_cid_by_uuid_fails_before_any_grant_call(api, fixture, run_module, check_mode):
    service = api(retrieve_users=[child_user(fixture)])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [READ_ONLY], "purge": True}, check_mode=check_mode)

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == CHILD_CID_MSG
    assert service.calls == FIND


def test_user_of_another_cid_by_email_fails_before_any_grant_call(api, fixture, run_module):
    service = api(query_users=["query_by_email"], retrieve_users=[child_user(fixture)])

    result = run_module(module, {"email": EMAIL, "role_ids": [READ_ONLY]})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == CHILD_CID_MSG
    assert service.calls == [by_email()] + FIND


@pytest.mark.parametrize(
    "ccid, msg",
    [
        ({"status_code": 403, "body": {"errors": [{"code": 403, "message": "access denied, authorization failed"}],
                                       "resources": []}},
         "access denied, authorization failed"),
        ({"status_code": 200, "body": {"errors": [], "resources": []}},
         "The API returned no CID for the API credentials"),
    ],
)
def test_ccid_read_failure_fails_before_any_grant_call(api, run_module, ccid, msg):
    """Without the Sensor download scope the CCID read gives 403; these responses are built, not recorded."""
    service = api(get_sensor_installer_ccid=[dict(ccid, method=CCID)])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [READ_ONLY]})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == msg
    assert service.calls == FIND


# --- grant, revoke, purge, absent -------------------------------------------------


def test_grant_sends_sorted_unique_role_ids_and_reads_back(api, fixture, run_module):
    service = api(
        get_user_roles_combined=["grants_empty", "grants_two"], user_roles_action=["grant_two"]
    )

    result = run_module(
        module, {"user_uuid": UUID, "role_ids": [" help_desk ", READ_ONLY, HELP_DESK]}
    )

    assert visible(result) == {
        "changed": True,
        "user_uuid": UUID,
        "cid": CID,
        # The errors of the last read; the recorded reads have none.
        "errors": [],
        "granted": [READ_ONLY, HELP_DESK],
        "revoked": [],
        "role_ids": [READ_ONLY, HELP_DESK],
        "roles": grant_rows(fixture, "grants_two"),
    }
    assert service.calls == FIND + [
        grants_call(),
        action_call("grant", [READ_ONLY, HELP_DESK]),
        grants_call(),
    ]


def test_purge_revokes_the_roles_not_listed(api, fixture, run_module):
    service = api(
        get_user_roles_combined=["grants_two", "grants_help_desk"], user_roles_action=["revoke_one"]
    )

    result = run_module(module, {"user_uuid": UUID, "role_ids": [HELP_DESK], "purge": True})

    assert result["changed"] is True
    assert result["granted"] == []
    assert result["revoked"] == [READ_ONLY]
    assert result["role_ids"] == [HELP_DESK]
    assert result["roles"] == grant_rows(fixture, "grants_help_desk")
    assert service.calls == FIND + [grants_call(), action_call("revoke", [READ_ONLY]), grants_call()]


def test_present_without_purge_keeps_other_roles(api, run_module):
    service = api(get_user_roles_combined=["grants_two"])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [HELP_DESK]})

    assert result["changed"] is False
    assert result["revoked"] == []
    assert result["role_ids"] == [READ_ONLY, HELP_DESK]
    assert service.calls == FIND + [grants_call()]


def test_absent_revokes_only_held_listed_roles(api, fixture, run_module):
    service = api(
        get_user_roles_combined=["grants_two", "grants_help_desk"], user_roles_action=["revoke_one"]
    )

    result = run_module(
        module, {"user_uuid": UUID, "role_ids": [READ_ONLY, "ansible_unit_not_held"], "state": "absent"}
    )

    assert result["changed"] is True
    assert result["granted"] == []
    assert result["revoked"] == [READ_ONLY]
    assert result["role_ids"] == [HELP_DESK]
    assert result["roles"] == grant_rows(fixture, "grants_help_desk")
    assert service.calls == FIND + [grants_call(), action_call("revoke", [READ_ONLY]), grants_call()]


@pytest.mark.parametrize(
    "args, grants, role_ids",
    [
        ({"role_ids": [READ_ONLY, HELP_DESK]}, "grants_two", [READ_ONLY, HELP_DESK]),
        ({"role_ids": [READ_ONLY, HELP_DESK], "purge": True}, "grants_two", [READ_ONLY, HELP_DESK]),
        ({"role_ids": [READ_ONLY], "state": "absent"}, "grants_empty", []),
        ({"role_ids": [READ_ONLY], "state": "absent"}, "grants_help_desk", [HELP_DESK]),
        ({"role_ids": [], "purge": True}, "grants_empty", []),
    ],
)
@pytest.mark.parametrize("check_mode", [False, True])
def test_no_change_makes_no_write(api, fixture, run_module, args, grants, role_ids, check_mode):
    service = api(get_user_roles_combined=[grants])

    result = run_module(module, dict(args, user_uuid=UUID), check_mode=check_mode)

    assert visible(result) == {
        "changed": False,
        "user_uuid": UUID,
        "cid": CID,
        # The errors of the last read; the recorded reads have none.
        "errors": [],
        "granted": [],
        "revoked": [],
        "role_ids": role_ids,
        "roles": grant_rows(fixture, grants),
    }
    assert service.calls == FIND + [grants_call()]


def test_grant_with_an_expiry_is_kept_and_a_grant_of_another_cid_is_left_out(api, fixture, run_module):
    """The tenant has no temporary grant and one CID; this copy marks the two recorded grants."""
    grants = copy.deepcopy(fixture("user_role_assignment/grants_two"))
    grants["body"]["resources"][0]["expires_at"] = "2027-01-01T00:00:00Z"
    grants["body"]["resources"][1]["cid"] = OTHER_CID
    service = api(get_user_roles_combined=[grants])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [], "purge": True}, check_mode=True)

    assert result["changed"] is False
    assert result["revoked"] == []
    assert result["role_ids"] == [READ_ONLY]
    assert result["roles"] == [grants["body"]["resources"][0]]
    assert service.calls == FIND + [grants_call()]


def test_wanted_role_held_as_a_temporary_grant_is_not_granted_again(api, fixture, run_module):
    """The tenant cannot make a temporary grant through this API; this copy gives the grant an expiry time."""
    grants = copy.deepcopy(fixture("user_role_assignment/grants_one"))
    grants["body"]["resources"][0]["expires_at"] = "2027-01-01T00:00:00Z"
    service = api(get_user_roles_combined=[grants])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [READ_ONLY]})

    assert result["changed"] is False
    assert result["granted"] == []
    assert result["role_ids"] == [READ_ONLY]
    assert service.calls == FIND + [grants_call()]


def test_purge_keeps_temporary_and_dynauth_grants(api, fixture, run_module):
    """The tenant has no temporary or dynauth_ grant; this copy adds one of each to the recorded grants."""
    dynauth = "dynauth_ansible_unit"
    grants = copy.deepcopy(fixture("user_role_assignment/grants_two"))
    rows = grants["body"]["resources"]
    rows[1]["expires_at"] = "2027-01-01T00:00:00Z"
    rows.append(dict(rows[0], role_id=dynauth, role_name="Dynamic"))
    after = copy.deepcopy(grants)
    after["body"]["resources"] = rows[1:]
    service = api(get_user_roles_combined=[grants, after], user_roles_action=["revoke_one"])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [], "purge": True})

    assert result["changed"] is True
    assert result["revoked"] == [READ_ONLY]
    assert result["role_ids"] == [dynauth, HELP_DESK]
    assert service.calls == FIND + [grants_call(), action_call("revoke", [READ_ONLY]), grants_call()]


def test_absent_revokes_a_listed_dynauth_grant(api, fixture, run_module):
    """The tenant has no dynauth_ grant; this copy renames the recorded grant."""
    dynauth = "dynauth_ansible_unit"
    grants = copy.deepcopy(fixture("user_role_assignment/grants_one"))
    grants["body"]["resources"][0]["role_id"] = dynauth
    service = api(
        get_user_roles_combined=[grants, "grants_empty"], user_roles_action=["revoke_one"]
    )

    result = run_module(module, {"user_uuid": UUID, "role_ids": [dynauth], "state": "absent"})

    assert result["changed"] is True
    assert result["revoked"] == [dynauth]
    assert result["role_ids"] == []
    assert service.calls == FIND + [grants_call(), action_call("revoke", [dynauth]), grants_call()]


# --- check mode and diff ------------------------------------------------------------


@pytest.mark.parametrize(
    "args, grants, granted, revoked, planned",
    [
        ({"role_ids": [READ_ONLY, HELP_DESK]}, "grants_empty", [READ_ONLY, HELP_DESK], [], [READ_ONLY, HELP_DESK]),
        ({"role_ids": [READ_ONLY, "ansible_unit_new"], "purge": True}, "grants_help_desk",
         ["ansible_unit_new", READ_ONLY], [HELP_DESK], ["ansible_unit_new", READ_ONLY]),
        ({"role_ids": [HELP_DESK], "state": "absent"}, "grants_two", [], [HELP_DESK], [READ_ONLY]),
    ],
)
def test_check_mode_predicts_without_writing(api, fixture, run_module, args, grants, granted, revoked, planned):
    service = api(get_user_roles_combined=[grants])

    result = run_module(module, dict(args, user_uuid=UUID, _ansible_diff=True), check_mode=True)

    assert visible(result) == {
        "changed": True,
        "user_uuid": UUID,
        "cid": CID,
        # The errors of the last read; the recorded reads have none.
        "errors": [],
        "granted": granted,
        "revoked": revoked,
        "role_ids": planned,
        "roles": grant_rows(fixture, grants),
        "diff": {
            "before": {"role_ids": sorted(r["role_id"] for r in grant_rows(fixture, grants))},
            "after": {"role_ids": planned},
        },
    }
    assert service.calls == FIND + [grants_call()]


def test_diff_of_a_real_run(api, run_module):
    service = api(
        get_user_roles_combined=["grants_two", "grants_help_desk"], user_roles_action=["revoke_one"]
    )

    result = run_module(module, {"user_uuid": UUID, "role_ids": [HELP_DESK], "purge": True, "_ansible_diff": True})

    assert result["diff"] == {
        "before": {"role_ids": [READ_ONLY, HELP_DESK]},
        "after": {"role_ids": [HELP_DESK]},
    }
    assert [m for m, dummy in service.calls] == [GET, CCID, GRANTS, ACTION, GRANTS]


def test_no_diff_without_diff_mode(api, run_module):
    service = api(get_user_roles_combined=["grants_empty"])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [READ_ONLY]}, check_mode=True)

    assert result["changed"] is True
    assert "diff" not in result
    assert service.calls == FIND + [grants_call()]


# --- errors of the write calls -------------------------------------------------------


def test_first_write_4xx_reports_no_change(api, run_module):
    service = api(get_user_roles_combined=["grants_empty"], user_roles_action=["grant_unknown"])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [UNKNOWN]})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "invalid roleID='ansible_unit_no_such_role' specified"
    assert service.calls == FIND + [grants_call(), action_call("grant", [UNKNOWN])]


def held_unknown_role(fixture):
    """The tenant cannot hold a grant of an unknown role; this copy renames the recorded grant.

    With it, the module sends the unknown role ID that revoke_unknown was recorded with.
    """
    grants = copy.deepcopy(fixture("user_role_assignment/grants_one"))
    grants["body"]["resources"][0]["role_id"] = UNKNOWN
    return grants


def test_first_write_4xx_on_a_revoke_reports_no_change(api, fixture, run_module):
    service = api(get_user_roles_combined=[held_unknown_role(fixture)], user_roles_action=["revoke_unknown"])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [UNKNOWN], "state": "absent"})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "invalid roleID='ansible_unit_no_such_role' specified"
    assert service.calls == FIND + [grants_call(), action_call("revoke", [UNKNOWN])]


def test_revoke_4xx_after_a_grant_reports_change(api, fixture, run_module):
    """The grant worked, so a refused revoke after it still changed the user."""
    service = api(
        get_user_roles_combined=[held_unknown_role(fixture)], user_roles_action=["grant_one", "revoke_unknown"]
    )

    result = run_module(module, {"user_uuid": UUID, "role_ids": [READ_ONLY], "purge": True})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "invalid roleID='ansible_unit_no_such_role' specified"
    assert service.calls == FIND + [
        grants_call(),
        action_call("grant", [READ_ONLY]),
        action_call("revoke", [UNKNOWN]),
    ]


def test_write_5xx_reports_change_and_is_not_retried(api, run_module):
    """A 5xx can come after the API applied the grant, so changed stays true."""
    service = api(get_user_roles_combined=["grants_empty"], user_roles_action=["grant_deleted"])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [READ_ONLY]})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"].startswith("Internal Server Error")
    assert service.calls == FIND + [grants_call(), action_call("grant", [READ_ONLY])]


def test_write_exception_reports_change(api, run_module):
    """A timeout can come after the API applied the grant."""
    service = api(get_user_roles_combined=["grants_empty"], user_roles_action=[RuntimeError("timeout")])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [READ_ONLY]})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "An error occurred while managing the roles of the user: timeout"
    assert result["granted"] == [READ_ONLY]
    assert service.calls == FIND + [grants_call(), action_call("grant", [READ_ONLY])]


# --- the read after the write ------------------------------------------------------------


def test_read_after_polls_until_the_grants_match(api, fixture, run_module, clock):
    """An earlier recording read no grant right after a grant. This test uses
    grants_empty, recorded before the grant, as that lagging first read after
    the write, and grants_one as the second read.
    """
    service = api(
        get_user_roles_combined=["grants_empty", "grants_empty", "grants_one"], user_roles_action=["grant_one"]
    )

    result = run_module(module, {"user_uuid": UUID, "role_ids": [READ_ONLY]})

    assert result["changed"] is True
    assert result["role_ids"] == [READ_ONLY]
    assert result["roles"] == grant_rows(fixture, "grants_one")
    assert "warnings" not in result
    assert clock.sleeps == [2]
    assert service.calls == FIND + [
        grants_call(),
        action_call("grant", [READ_ONLY]),
        grants_call(),
        grants_call(),
    ]


def test_read_after_timeout_warns_and_returns_the_last_read(api, fixture, run_module, clock):
    # The last response repeats: the read never shows the second grant.
    service = api(get_user_roles_combined=["grants_empty", "grants_one"], user_roles_action=["grant_two"])

    result = run_module(module, {"user_uuid": UUID, "role_ids": [READ_ONLY, HELP_DESK], "_ansible_diff": True})

    assert result.get("failed") is not True
    assert result["changed"] is True
    assert result["granted"] == [READ_ONLY, HELP_DESK]
    assert result["role_ids"] == [READ_ONLY]
    assert result["roles"] == grant_rows(fixture, "grants_one")
    # The diff shows the read-back, not the planned roles.
    assert result["diff"] == {"before": {"role_ids": []}, "after": {"role_ids": result["role_ids"]}}
    assert warning_text(result) == LAG_WARNING
    assert clock.sleeps == [2] * 15
    assert service.calls == FIND + [grants_call(), action_call("grant", [READ_ONLY, HELP_DESK])] + [grants_call()] * 16
