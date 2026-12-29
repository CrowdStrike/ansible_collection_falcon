# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils, user_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import user

QUERY = "query_users"
GET = "retrieve_users"
CREATE = "create_user_mssp"
UPDATE = "update_user_mssp"
DELETE = "delete_user_mssp"
CCID = "get_sensor_installer_ccid"
# The user of query_by_email/get_by_email, as the Sanitizer wrote it.
EMAIL = "user1@example.com"
UUID = "00000000-0000-0000-0000-000000000030"
NEW_EMAIL = "new-user@example.com"
PASSWORD = "Unit-Test-Password-1"
BEFORE = {"email": EMAIL, "first_name": "First1", "last_name": "Last1"}


def visible(result):
    """The result without invocation and the internal keys (2.22 lists the no_log values for masking)."""
    return {k: v for k, v in result.items() if k != "invocation" and not k.startswith("_")}


def search(email):
    return (QUERY, {"filter": "uid:'%s'" % email, "limit": 500, "offset": 0})


@pytest.fixture
def api(falcon_api, fixture, monkeypatch):
    """Return a function that patches user with recorded responses per method.

    read_own_cid() logs in through user_utils, so that authenticate() gives
    the same FakeService. The CID of the recorded credentials is the CID of
    the recorded users.
    """

    def make(**cases):
        cases.setdefault(CCID, [fixture("sensor_download/ccid")])
        service = falcon_api(
            user,
            {
                method: [c if isinstance(c, (dict, Exception)) else fixture("user/" + c) for c in items]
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
def clock(fake_clock):
    """The read retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


def existing(api, **cases):
    """A service whose email search finds user1."""
    return api(query_users=["query_by_email"], retrieve_users=["get_by_email"], **cases)


# --- validation before any API call --------------------------------------


@pytest.mark.parametrize(
    "args, msg",
    [
        ({"email": "   "}, "Parameter 'email' must not be empty"),
        ({"email": EMAIL, "first_name": "  "}, "Parameter 'first_name' must not be empty"),
        ({"email": EMAIL, "last_name": ""}, "Parameter 'last_name' must not be empty"),
    ],
)
@pytest.mark.parametrize("check_mode", [False, True])
def test_invalid_params_fail_before_api(api, run_module, args, msg, check_mode):
    service = api()

    result = run_module(user, args, check_mode=check_mode)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []


# --- create -----------------------------------------------------------------


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    "names",
    [{}, {"first_name": "Ansible"}, {"last_name": "Unit"}],
)
def test_create_without_names_fails_before_any_write(api, run_module, names, check_mode):
    service = api(query_users=["query_none"])

    result = run_module(user, dict(names, email=NEW_EMAIL), check_mode=check_mode)

    assert result["failed"] is True
    assert result["msg"] == "first_name and last_name are required to create a user"
    assert result["changed"] is False
    # The search finds no UUID, so there is no get and no write.
    assert service.calls == [search(NEW_EMAIL)]


def test_create_check_mode_predicts_change_with_diff(api, run_module):
    service = api(query_users=["query_none"])

    result = run_module(
        user,
        {
            "email": "  New-User@Example.COM ",
            "first_name": " Ansible ",
            "last_name": "Unit ",
            "password": PASSWORD,
            "_ansible_diff": True,
        },
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["user"] == {}
    # The email is stripped and in lower case; the names are stripped.
    assert result["diff"] == {
        "before": {},
        "after": {"email": NEW_EMAIL, "first_name": "Ansible", "last_name": "Unit"},
    }
    assert service.calls == [search(NEW_EMAIL)]
    assert PASSWORD not in repr(visible(result))


def test_create_check_mode_no_diff_without_diff_mode(api, run_module):
    service = api(query_users=["query_none"])

    result = run_module(
        user, {"email": NEW_EMAIL, "first_name": "Ansible", "last_name": "Unit"}, check_mode=True
    )

    assert result["changed"] is True
    assert "diff" not in result
    assert service.calls == [search(NEW_EMAIL)]


def test_create_body_and_exception_reports_changed(api, run_module):
    """A create that raises can come after the API made the user, so changed is true.

    The body has no cid: the API creates the user in the CID of the credentials.
    """
    service = api(query_users=["query_none"], create_user_mssp=[RuntimeError("timeout")])

    result = run_module(
        user,
        {"email": " New-User@Example.com", "first_name": " Ansible", "last_name": "Unit ",
         "password": PASSWORD},
    )

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "An error occurred while managing the user: timeout"
    assert service.calls == [
        search(NEW_EMAIL),
        (CREATE, {"body": {"uid": NEW_EMAIL, "first_name": "Ansible", "last_name": "Unit",
                           "password": PASSWORD}}),
    ]
    assert PASSWORD not in repr(visible(result))


def test_create_body_without_password(api, run_module):
    service = api(query_users=["query_none"], create_user_mssp=[RuntimeError("timeout")])

    run_module(user, {"email": NEW_EMAIL, "first_name": "Ansible", "last_name": "Unit"})

    assert service.called(CREATE) == [
        {"body": {"uid": NEW_EMAIL, "first_name": "Ansible", "last_name": "Unit"}}
    ]


@pytest.mark.parametrize(
    "email, uid_filter",
    [("O'Brien@Example.com", "uid:*'o*'"), ("a\\b@example.com", "uid:*'a*'")],
)
def test_email_with_quote_searches_by_prefix(api, run_module, email, uid_filter):
    """An escaped quote or backslash in uid:'...' matches nothing (facts record).

    The tenant has no user with such an email, so the search response is
    query_by_email and the get gives user1; the exact compare drops user1,
    so the module plans a create.
    """
    service = existing(api)

    result = run_module(
        user, {"email": email, "first_name": "Ansible", "last_name": "Unit"}, check_mode=True
    )

    assert result["changed"] is True
    assert service.calls == [
        (QUERY, {"filter": uid_filter, "limit": 500, "offset": 0}),
        (GET, {"ids": [UUID]}),
    ]


def test_more_than_one_user_with_the_email_fails(api, fixture, run_module):
    """The API keeps one user per email; a copy with two such users tests the guard."""
    response = copy.deepcopy(fixture("user/get_by_email"))
    twin = dict(response["body"]["resources"][0], uuid="00000000-0000-0000-0000-000000000011")
    response["body"]["resources"].append(twin)
    query = copy.deepcopy(fixture("user/query_by_email"))
    query["body"]["resources"].append(twin["uuid"])
    service = api(query_users=[query], retrieve_users=[response])

    result = run_module(user, {"email": EMAIL, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "More than one user has this email"
    assert [m for m, dummy in service.calls] == [QUERY, GET, CCID]


# --- update -----------------------------------------------------------------


@pytest.mark.parametrize(
    "names",
    [
        {},
        {"first_name": "First1"},
        {"first_name": " First1 ", "last_name": "Last1  "},
    ],
)
def test_no_change_makes_no_write(api, fixture, run_module, names):
    service = existing(api)

    result = run_module(user, dict(names, email=" USER1@example.com ", _ansible_diff=True))

    assert result["changed"] is False
    assert result["user"] == fixture("user/get_by_email")["body"]["resources"][0]
    assert "diff" not in result
    assert service.calls == [search(EMAIL), (GET, {"ids": [UUID]}), (CCID, {})]


@pytest.mark.parametrize(
    "names, after",
    [
        ({"first_name": "Ansible", "last_name": "Unit"}, {"first_name": "Ansible", "last_name": "Unit"}),
        ({"first_name": "Ansible"}, {"first_name": "Ansible", "last_name": "Last1"}),
        ({"last_name": " Unit "}, {"first_name": "First1", "last_name": "Unit"}),
    ],
)
def test_update_check_mode_predicts_change_with_diff(api, run_module, names, after):
    service = existing(api)

    result = run_module(user, dict(names, email=EMAIL, _ansible_diff=True), check_mode=True)

    assert result["changed"] is True
    assert result["diff"] == {"before": BEFORE, "after": dict(BEFORE, **after)}
    assert service.calls == [search(EMAIL), (GET, {"ids": [UUID]}), (CCID, {})]


def test_update_no_diff_without_diff_mode(api, run_module):
    service = existing(api)

    result = run_module(user, {"email": EMAIL, "first_name": "Ansible"}, check_mode=True)

    assert result["changed"] is True
    assert "diff" not in result
    assert service.calls == [search(EMAIL), (GET, {"ids": [UUID]}), (CCID, {})]


@pytest.mark.parametrize(
    "names, body",
    [
        ({"first_name": "Ansible", "last_name": "Unit"}, {"first_name": "Ansible", "last_name": "Unit"}),
        # The API needs both names, so the module sends the current last name.
        ({"first_name": " Ansible "}, {"first_name": "Ansible", "last_name": "Last1"}),
    ],
)
def test_update_exception_reports_changed(api, run_module, names, body):
    """An update that raises can come after the API applied it, so changed is true."""
    service = existing(api, update_user_mssp=[RuntimeError("timeout")])

    result = run_module(user, dict(names, email=EMAIL, password=PASSWORD))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "An error occurred while managing the user: timeout"
    assert service.calls == [
        search(EMAIL),
        (GET, {"ids": [UUID]}),
        (CCID, {}),
        (UPDATE, {"user_uuid": UUID, "body": body}),
    ]
    # The password is not sent on update and is not in the result.
    assert PASSWORD not in repr(visible(result))


def test_update_sends_uuid_in_lower_case(api, fixture, run_module):
    """The Sanitizer's UUIDs have only digits, so a copy with hex letters in upper case tests the case."""
    upper = "ABCDEF12-3456-7890-ABCD-EF1234567890"
    query = copy.deepcopy(fixture("user/query_by_email"))
    query["body"]["resources"] = [upper]
    found = copy.deepcopy(fixture("user/get_by_email"))
    found["body"]["resources"][0]["uuid"] = upper
    service = api(query_users=[query], retrieve_users=[found], update_user_mssp=[RuntimeError("x")])

    run_module(user, {"email": EMAIL, "first_name": "Ansible"})

    assert service.called(UPDATE) == [
        {"user_uuid": upper.lower(), "body": {"first_name": "Ansible", "last_name": "Last1"}}
    ]


# --- delete -----------------------------------------------------------------


def test_delete_missing_user_is_no_change(api, run_module):
    service = api(query_users=["query_none"])

    result = run_module(user, {"email": NEW_EMAIL, "state": "absent", "_ansible_diff": True})

    assert result["changed"] is False
    assert result["user"] == {}
    assert "diff" not in result
    assert service.calls == [search(NEW_EMAIL)]


def test_delete_check_mode_predicts_change_with_diff(api, run_module):
    service = existing(api)

    result = run_module(user, {"email": EMAIL, "state": "absent", "_ansible_diff": True}, check_mode=True)

    assert result["changed"] is True
    assert result["diff"] == {"before": BEFORE, "after": {}}
    assert service.calls == [search(EMAIL), (GET, {"ids": [UUID]}), (CCID, {})]


def test_delete_no_diff_without_diff_mode(api, run_module):
    service = existing(api)

    result = run_module(user, {"email": EMAIL, "state": "absent"}, check_mode=True)

    assert result["changed"] is True
    assert "diff" not in result
    assert service.calls == [search(EMAIL), (GET, {"ids": [UUID]}), (CCID, {})]


def test_delete_exception_reports_changed(api, fixture, run_module):
    """A delete that raises can come after the API deleted the user, so changed is true.

    A copy with hex letters in upper case also tests that the UUID is sent in lower case.
    """
    upper = "ABCDEF12-3456-7890-ABCD-EF1234567890"
    query = copy.deepcopy(fixture("user/query_by_email"))
    query["body"]["resources"] = [upper]
    found = copy.deepcopy(fixture("user/get_by_email"))
    found["body"]["resources"][0]["uuid"] = upper
    service = api(query_users=[query], retrieve_users=[found], delete_user_mssp=[RuntimeError("timeout")])

    result = run_module(user, {"email": EMAIL, "state": "absent"})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "An error occurred while managing the user: timeout"
    assert service.calls == [
        search(EMAIL),
        (GET, {"ids": [upper.lower()]}),
        (CCID, {}),
        (DELETE, {"user_uuid": upper.lower()}),
    ]


# --- recorded create, update and delete -------------------------------------
# The fixtures of record_user_crud(), as the Sanitizer wrote them: the
# recorder sends Ansible/Unit names, and the files have fake names.
CRUD_EMAIL = "user57@example.com"
CRUD_UUID = "00000000-0000-0000-0000-000000000057"


def crud_user(fixture, name):
    return fixture("user/" + name)["body"]["resources"][0]


def crud_view(user_obj):
    return {"email": user_obj["uid"], "first_name": user_obj["first_name"],
            "last_name": user_obj["last_name"]}


def crud_existing(api, **cases):
    """A service whose email search finds the user of the CRUD recording."""
    return api(query_users=["query_new_found"], retrieve_users=["get_created"], **cases)


def test_create_reads_back_the_user(api, fixture, run_module):
    """The user and the diff after come from the get after the create, not from the arguments."""
    service = api(
        query_users=["query_new_missing"], create_user_mssp=["create"], retrieve_users=["get_created"]
    )

    result = run_module(
        user,
        {"email": " User57@Example.com ", "first_name": "Ansible", "last_name": "Unit",
         "password": PASSWORD, "_ansible_diff": True},
    )

    read_back = crud_user(fixture, "get_created")
    assert result.get("failed") is not True
    assert result["changed"] is True
    assert result["user"] == read_back
    assert result["diff"] == {"before": {}, "after": crud_view(read_back)}
    assert service.calls == [
        search(CRUD_EMAIL),
        (CREATE, {"body": {"uid": CRUD_EMAIL, "first_name": "Ansible", "last_name": "Unit",
                           "password": PASSWORD}}),
        (GET, {"ids": [CRUD_UUID]}),
    ]
    assert PASSWORD not in repr(visible(result))


def test_create_duplicate_409_fails_without_change(api, run_module):
    """A 409 means another run made the user after the search: this run made nothing."""
    service = api(query_users=["query_new_missing"], create_user_mssp=["create_duplicate"])

    result = run_module(user, {"email": CRUD_EMAIL, "first_name": "Ansible", "last_name": "Unit"})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "user with uid/email='%s' already exists" % CRUD_EMAIL
    assert result["errors"] == [{"code": 409, "message": "user with uid/email='%s' already exists" % CRUD_EMAIL}]
    assert service.calls == [
        search(CRUD_EMAIL),
        (CREATE, {"body": {"uid": CRUD_EMAIL, "first_name": "Ansible", "last_name": "Unit"}}),
    ]


def test_create_bad_domain_400_fails_without_change(api, run_module):
    """The API refuses an email domain that the tenant does not allow.

    A 4xx means that the API made no user, so changed is false.
    """
    service = api(query_users=["query_new_missing"], create_user_mssp=["create_bad_domain"])

    result = run_module(user, {"email": NEW_EMAIL, "first_name": "Ansible", "last_name": "Unit"})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "invalid user domain='example.com' specified"
    assert result["user"] == {}
    assert service.calls == [
        search(NEW_EMAIL),
        (CREATE, {"body": {"uid": NEW_EMAIL, "first_name": "Ansible", "last_name": "Unit"}}),
    ]


def test_create_server_error_reports_change(api, fixture, run_module):
    """A 5xx can come after the API made the user, so changed stays true.

    The tenant gives no 5xx on demand: this is create_bad_domain with status 500.
    """
    response = copy.deepcopy(fixture("user/create_bad_domain"))
    response["status_code"] = 500
    service = api(query_users=["query_new_missing"], create_user_mssp=[response])

    result = run_module(user, {"email": NEW_EMAIL, "first_name": "Ansible", "last_name": "Unit"})

    assert result["failed"] is True
    assert result["changed"] is True
    assert service.calls == [
        search(NEW_EMAIL),
        (CREATE, {"body": {"uid": NEW_EMAIL, "first_name": "Ansible", "last_name": "Unit"}}),
    ]


@pytest.mark.parametrize(
    "names, body, read_back",
    [
        ({"first_name": "Ansible2", "last_name": "Unit2"},
         {"first_name": "Ansible2", "last_name": "Unit2"}, "get_updated_both"),
        # The API needs both names, so the module sends the current last name.
        ({"first_name": "Ansible3"}, {"first_name": "Ansible3", "last_name": "Last57"}, "get_updated_one"),
    ],
)
def test_update_writes_and_reads_back(api, fixture, run_module, names, body, read_back):
    update_fixture = "update_both" if read_back == "get_updated_both" else "update_one"
    service = api(
        query_users=["query_new_found"],
        retrieve_users=["get_created", read_back],
        update_user_mssp=[update_fixture],
    )

    result = run_module(user, dict(names, email=CRUD_EMAIL, _ansible_diff=True))

    current = crud_user(fixture, "get_created")
    assert result.get("failed") is not True
    assert result["changed"] is True
    assert result["user"] == crud_user(fixture, read_back)
    assert result["diff"] == {"before": crud_view(current), "after": dict(crud_view(current), **body)}
    assert service.calls == [
        search(CRUD_EMAIL),
        (GET, {"ids": [CRUD_UUID]}),
        (CCID, {}),
        (UPDATE, {"user_uuid": CRUD_UUID, "body": body}),
        (GET, {"ids": [CRUD_UUID]}),
    ]


def test_delete_existing_user(api, fixture, run_module):
    service = crud_existing(api, delete_user_mssp=["delete"])

    result = run_module(user, {"email": CRUD_EMAIL, "state": "absent", "_ansible_diff": True})

    current = crud_user(fixture, "get_created")
    assert result.get("failed") is not True
    assert result["changed"] is True
    assert result["user"] == current
    assert result["diff"] == {"before": crud_view(current), "after": {}}
    assert service.calls == [
        search(CRUD_EMAIL),
        (GET, {"ids": [CRUD_UUID]}),
        (CCID, {}),
        (DELETE, {"user_uuid": CRUD_UUID}),
    ]


def test_delete_404_after_search_is_no_change(api, fixture, run_module):
    """A 404 means another run deleted the user after the search."""
    service = crud_existing(api, delete_user_mssp=["delete_missing"])

    result = run_module(user, {"email": CRUD_EMAIL, "state": "absent", "_ansible_diff": True})

    assert result.get("failed") is not True
    assert result["changed"] is False
    assert "diff" not in result
    assert result["user"] == crud_user(fixture, "get_created")
    assert service.calls == [
        search(CRUD_EMAIL),
        (GET, {"ids": [CRUD_UUID]}),
        (CCID, {}),
        (DELETE, {"user_uuid": CRUD_UUID}),
    ]


def test_update_missing_name_400_fails_without_change(api, run_module):
    """The API refuses an update without both names (update_missing_last_name is its 400).

    The module always sends both names, so the update fixture is the recorded
    400 answer to the module's call; a 4xx means that the API made no change.
    """
    service = crud_existing(api, update_user_mssp=["update_missing_last_name"])

    result = run_module(user, {"email": CRUD_EMAIL, "first_name": "Ansible4"})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "invalid last_name='' specified"
    assert service.calls == [
        search(CRUD_EMAIL),
        (GET, {"ids": [CRUD_UUID]}),
        (CCID, {}),
        (UPDATE, {"user_uuid": CRUD_UUID, "body": {"first_name": "Ansible4", "last_name": "Last57"}}),
    ]


def test_delete_400_fails_without_change(api, run_module):
    """A 4xx from the delete means that the API deleted nothing.

    The module sends the found UUID; the response is the recorded 400 of
    delete_bad_uuid (a delete of the all-zero UUID).
    """
    service = crud_existing(api, delete_user_mssp=["delete_bad_uuid"])

    result = run_module(user, {"email": CRUD_EMAIL, "state": "absent"})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "no valid user UUID specified in request"
    assert service.calls == [
        search(CRUD_EMAIL),
        (GET, {"ids": [CRUD_UUID]}),
        (CCID, {}),
        (DELETE, {"user_uuid": CRUD_UUID}),
    ]


# --- users of another CID (Flight Control) ------------------------------------
OTHER_CID = "00000000000000000000000000000002"
CHILD_CID_MSG = (
    "The user is in another CID than the API credentials. "
    "To manage the users of a child CID, set member_cid to that CID."
)


def child_user(fixture):
    """A Flight Control parent finds the users of its children; this copy puts user1 in another CID.

    The test tenant has no child CID, so the recorder cannot record such a user.
    """
    found = copy.deepcopy(fixture("user/get_by_email"))
    found["body"]["resources"][0]["cid"] = OTHER_CID
    return found


@pytest.mark.parametrize("check_mode", [False, True])
def test_absent_user_of_another_cid_is_no_change(api, fixture, run_module, check_mode):
    service = api(query_users=["query_by_email"], retrieve_users=[child_user(fixture)])

    result = run_module(user, {"email": EMAIL, "state": "absent", "_ansible_diff": True}, check_mode=check_mode)

    assert result.get("failed") is not True
    assert result["changed"] is False
    assert result["user"] == {}
    assert "diff" not in result
    assert service.calls == [search(EMAIL), (GET, {"ids": [UUID]}), (CCID, {})]


@pytest.mark.parametrize("names", [{}, {"first_name": "Ansible"}])
@pytest.mark.parametrize("check_mode", [False, True])
def test_present_user_of_another_cid_fails_before_any_write(api, fixture, run_module, names, check_mode):
    service = api(query_users=["query_by_email"], retrieve_users=[child_user(fixture)])

    result = run_module(
        user, dict(names, email=EMAIL, last_name="Unit", _ansible_diff=True), check_mode=check_mode
    )

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == CHILD_CID_MSG
    assert "diff" not in result
    assert service.calls == [search(EMAIL), (GET, {"ids": [UUID]}), (CCID, {})]


def test_only_the_user_of_the_own_cid_is_updated(api, fixture, run_module):
    """A parent search can find the same email in its own CID and in a child CID.

    The copy adds a user of another CID; the CID compare is in lower case and
    without spaces, so the own user has a hex CID in upper case.
    """
    hex_cid = "abcdef1234567890abcdef1234567890"
    child_uuid = "00000000-0000-0000-0000-000000000011"
    found = copy.deepcopy(fixture("user/get_by_email"))
    found["body"]["resources"][0]["cid"] = " %s " % hex_cid.upper()
    found["body"]["resources"].insert(
        0, dict(found["body"]["resources"][0], uuid=child_uuid, cid=OTHER_CID)
    )
    query = copy.deepcopy(fixture("user/query_by_email"))
    query["body"]["resources"].insert(0, child_uuid)
    ccid = copy.deepcopy(fixture("sensor_download/ccid"))
    ccid["body"]["resources"] = ["%s-0F" % hex_cid.upper()]
    service = api(
        query_users=[query], retrieve_users=[found], get_sensor_installer_ccid=[ccid],
        update_user_mssp=[RuntimeError("timeout")],
    )

    run_module(user, {"email": EMAIL, "first_name": "Ansible"})

    assert service.calls == [
        search(EMAIL),
        (GET, {"ids": [child_uuid, UUID]}),
        (CCID, {}),
        (UPDATE, {"user_uuid": UUID, "body": {"first_name": "Ansible", "last_name": "Last1"}}),
    ]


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
@pytest.mark.parametrize("state", ["present", "absent"])
def test_ccid_read_failure_fails_before_any_write(api, run_module, ccid, msg, state):
    """Without the Sensor download scope the CCID read gives 403; these responses are built, not recorded."""
    service = existing(api, get_sensor_installer_ccid=[dict(ccid, method=CCID)])

    result = run_module(user, {"email": EMAIL, "first_name": "Ansible", "state": state})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == msg
    assert service.calls == [search(EMAIL), (GET, {"ids": [UUID]}), (CCID, {})]
