# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy
import datetime

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import install_token

# The tenant token that query_by_name found (read-only fixtures), and its fake label.
TENANT_ID = "%032d" % 3
TENANT_LABEL = "token1"
# The ID that record_install_token() read as missing, after the Sanitizer.
MISSING_ID = "%032d" % 5
# An ID with hex letters, as the API returns it: lower case.
LETTERS_ID = "abcdef1234567890" * 2

QUERY = "tokens_query"
READ = "tokens_read"
CREATE = "tokens_create"
UPDATE = "tokens_update"
DELETE = "tokens_delete"
NOT_FOUND = "Installation token not found: %s"
DUPLICATE = "More than one installation token is named '%s'. Use token_id."
ERROR_PREFIX = "An error occurred while managing the installation token: "


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches install_token with responses.

    Each keyword is a FalconPy method and its list of responses; a string
    is the name of a recorded fixture of install_token.
    """

    def make(**responses):
        return falcon_api(
            install_token,
            {
                method: [
                    fixture("install_token/" + r) if isinstance(r, str) else r for r in items
                ]
                for method, items in responses.items()
            },
        )

    return make


def load(fixture, case):
    return copy.deepcopy(fixture("install_token/" + case))


def token_of(fixture, case, token_id):
    return [t for t in load(fixture, case)["body"]["resources"] if t["id"] == token_id][0]


def query(name):
    return (QUERY, {"filter": "label:'%s'" % name, "limit": 1000, "offset": 0})


def read(*ids):
    return (READ, {"ids": list(ids)})


def without_value(token):
    return {k: v for k, v in token.items() if k != "value"}


# Argument validation


@pytest.mark.parametrize("args, msg", [
    ({"name": "  "}, "Parameter 'name' must not be empty"),
    ({"name": "a" * 257}, "Parameter 'name' must have 256 characters or fewer"),
    ({"token_id": "  "}, "Parameter 'token_id' must not be empty"),
] + [
    ({"name": "x", "expires_timestamp": value},
     "Parameter 'expires_timestamp' must be an RFC 3339 time with a time and a zone, "
     "for example 2027-01-01T00:00:00Z")
    for value in ("2027-01-01", "2027-01-01T00:00:00", "tomorrow", "2027-13-01T00:00:00Z")
])
def test_invalid_args_fail_before_auth(run_module, monkeypatch, args, msg):
    logins = []
    monkeypatch.setattr(install_token, "authenticate", lambda *a: logins.append(a))

    result = run_module(install_token, args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert logins == []


def test_name_or_token_id_required(run_module, monkeypatch):
    logins = []
    monkeypatch.setattr(install_token, "authenticate", lambda *a: logins.append(a))

    result = run_module(install_token, {"state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "one of the following is required: name, token_id"
    assert logins == []


@pytest.mark.parametrize("value", [
    "2027-01-01T00:00:00Z", "2027-01-01T00:00:00z", "2027-01-01T02:00:00+02:00",
    "2027-01-01T00:00:00.999Z", " 2027-01-01T00:00:00.5+00:00 ",
])
def test_valid_time_forms_compare_to_the_second(value):
    assert install_token.stored_time(value) == "2027-01-01T00:00:00Z"


def test_name_with_256_characters_is_valid(api, run_module):
    name = "a" * 256
    service = api(tokens_query=["query_by_name_missing"])

    result = run_module(install_token, {"name": " %s " % name}, check_mode=True)

    assert result["changed"] is True
    assert result["install_token"]["label"] == name
    assert service.calls == [query(name)]


# Find by token_id


def test_token_id_missing_present_fails(api, run_module):
    service = api(tokens_read=["read_missing"])

    result = run_module(install_token, {"token_id": MISSING_ID})

    assert result["failed"] is True
    assert result["msg"] == NOT_FOUND % MISSING_ID
    assert result["changed"] is False
    assert service.calls == [read(MISSING_ID)]


def test_token_id_missing_absent_is_unchanged(api, run_module):
    service = api(tokens_read=["read_missing"])

    result = run_module(install_token, {"token_id": MISSING_ID, "state": "absent", "_ansible_diff": True})

    assert result["changed"] is False
    assert result["install_token"] == {}
    assert "diff" not in result
    assert service.calls == [read(MISSING_ID)]


def test_token_id_upper_case_sent_lower_case(api, fixture, run_module):
    """The fake IDs have only digits, so this copy gives the token an ID with hex letters."""
    response = load(fixture, "read_all")
    for token in response["body"]["resources"]:
        if token["id"] == TENANT_ID:
            token["id"] = LETTERS_ID
    service = api(tokens_read=[response])

    result = run_module(install_token, {"token_id": " %s " % LETTERS_ID.upper()})

    assert result["changed"] is False
    assert result["install_token"]["id"] == LETTERS_ID
    assert service.calls == [read(LETTERS_ID)]


# Find by name: one token, no change


def test_name_found_no_options_is_unchanged(api, fixture, run_module):
    service = api(tokens_query=["query_by_name"], tokens_read=["read_all"])

    result = run_module(install_token, {"name": TENANT_LABEL, "_ansible_diff": True})

    current = token_of(fixture, "read_all", TENANT_ID)
    assert result["changed"] is False
    assert result["install_token"] == without_value(current)
    assert "value" not in result["install_token"]
    view = {"name": TENANT_LABEL, "expires_timestamp": None, "revoked": False}
    assert result["diff"] == {"before": view, "after": view}
    assert service.calls == [query(TENANT_LABEL), read(TENANT_ID)]


def test_name_found_revoked_false_on_valid_is_unchanged(api, run_module):
    service = api(tokens_query=["query_by_name"], tokens_read=["read_all"])

    result = run_module(install_token, {"name": TENANT_LABEL, "revoked": False, "expires_timestamp": ""})

    # "" asks for no expiry, and the token does not expire.
    assert result["changed"] is False
    assert service.calls == [query(TENANT_LABEL), read(TENANT_ID)]


def test_include_value_true_returns_value(api, run_module):
    service = api(tokens_query=["query_by_name"], tokens_read=["read_all"])

    result = run_module(install_token, {"name": TENANT_LABEL, "include_value": True})

    assert result["changed"] is False
    assert result["install_token"]["value"] == "REDACTED"
    assert service.calls == [query(TENANT_LABEL), read(TENANT_ID)]


def test_no_diff_without_diff_mode(api, run_module):
    service = api(tokens_query=["query_by_name"], tokens_read=["read_all"])

    result = run_module(install_token, {"name": TENANT_LABEL, "revoked": True}, check_mode=True)

    assert result["changed"] is True
    assert "diff" not in result
    assert service.calls == [query(TENANT_LABEL), read(TENANT_ID)]


# Check mode: only reads


def test_check_mode_create_predicts_token(api, run_module, pin_now):
    name = "ansible-unit-fixture-missing"
    pin_now("2027-01-01T00:00:00Z")
    service = api(tokens_query=["query_by_name_missing"])

    result = run_module(
        install_token,
        {"name": name, "expires_timestamp": "2027-01-01T02:00:00.5+02:00", "revoked": True,
         "include_value": True, "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["install_token"] == {
        "type": "customer_managed", "status": "revoked", "label": name,
        "expires_timestamp": "2027-01-01T00:00:00Z",
    }
    assert result["diff"] == {
        "before": {},
        "after": {"name": name, "expires_timestamp": "2027-01-01T00:00:00Z", "revoked": True},
    }
    assert service.calls == [query(name)]


def test_check_mode_update_predicts_token(api, fixture, run_module):
    service = api(tokens_query=["query_by_name"], tokens_read=["read_all"])

    result = run_module(
        install_token,
        {"name": TENANT_LABEL, "expires_timestamp": "2027-01-01T00:00:00Z", "revoked": True,
         "include_value": True, "_ansible_diff": True},
        check_mode=True,
    )

    planned = without_value(token_of(fixture, "read_all", TENANT_ID))
    planned.update({"expires_timestamp": "2027-01-01T00:00:00Z", "status": "revoked"})
    # Check mode cannot know the revoke time that the API sets.
    del planned["revoked_timestamp"]
    assert result["changed"] is True
    assert result["install_token"] == planned
    assert result["diff"] == {
        "before": {"name": TENANT_LABEL, "expires_timestamp": None, "revoked": False},
        "after": {"name": TENANT_LABEL, "expires_timestamp": "2027-01-01T00:00:00Z", "revoked": True},
    }
    assert service.calls == [query(TENANT_LABEL), read(TENANT_ID)]


def test_check_mode_update_by_id_renames(api, fixture, run_module):
    service = api(tokens_read=["read_all"])

    result = run_module(
        install_token, {"token_id": TENANT_ID, "name": "ansible-new", "_ansible_diff": True}, check_mode=True,
    )

    assert result["changed"] is True
    assert result["install_token"]["label"] == "ansible-new"
    assert result["diff"] == {
        "before": {"name": TENANT_LABEL, "expires_timestamp": None, "revoked": False},
        "after": {"name": "ansible-new", "expires_timestamp": None, "revoked": False},
    }
    assert service.calls == [read(TENANT_ID)]


def test_check_mode_delete_predicts_change(api, run_module):
    service = api(tokens_query=["query_by_name"], tokens_read=["read_all"])

    result = run_module(
        install_token, {"name": TENANT_LABEL, "state": "absent", "_ansible_diff": True}, check_mode=True,
    )

    assert result["changed"] is True
    assert result["install_token"] == {}
    assert result["diff"] == {
        "before": {"name": TENANT_LABEL, "expires_timestamp": None, "revoked": False},
        "after": {},
    }
    assert service.calls == [query(TENANT_LABEL), read(TENANT_ID)]


def test_absent_name_missing_is_unchanged(api, run_module):
    name = "ansible-unit-fixture-missing"
    service = api(tokens_query=["query_by_name_missing"])

    result = run_module(install_token, {"name": name, "state": "absent"})

    assert result["changed"] is False
    assert service.calls == [query(name)]


# Read errors before any write


def test_read_error_fails_unchanged(api, run_module):
    service = api(tokens_read=["read_bad_id"])

    result = run_module(install_token, {"token_id": "not-an-id"})

    assert result["failed"] is True
    assert result["changed"] is False
    assert service.calls == [read("not-an-id")]


# The throwaway tokens of record_install_token_crud(), and their fake IDs.
PREFIX = "ansible-unit-fixture-itok-"
NAME = PREFIX + "a"
RENAMED = PREFIX + "b"
NEVER_NAME = PREFIX + "never"
REVOKE_NAME = PREFIX + "revoke"
TOKEN_ID = "%032d" % 6
NEVER_ID = "%032d" % 7
DUP_ID = "%032d" % 8
REVOKE_ID = "%032d" % 9


PAST_CREATE = "Parameter 'expires_timestamp' must be in the future to create an installation token"


def stamp_from_now(seconds):
    """Return a stored UTC time relative to now: the fixtures have real times."""
    moment = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=seconds)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
def pin_now(monkeypatch):
    """Return a function that sets now in install_token to one hour before an expiry.

    A create refuses a past expiry, and the recorded expiries are one or two
    days after the recording, so the create tests set now from the expiry
    that they send. The tests that use stamp_from_now() keep the real clock.
    """

    def pin(expires):
        moment = datetime.datetime.strptime(expires, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        moment -= datetime.timedelta(hours=1)
        monkeypatch.setattr(install_token, "utc_now", lambda: moment)
        return moment

    return pin


def created(fixture, case):
    return load(fixture, case)["body"]["resources"][0]


def expiry(fixture, case):
    """The recorded expiry: the recorder writes real times, so tests read them."""
    return created(fixture, case)["expires_timestamp"]


def create_body(label, expires):
    return (CREATE, {"body": {"label": label, "expires_timestamp": expires, "type": "customer_managed"}})


def update_call(token_id, body):
    return (UPDATE, {"ids": [token_id], "body": body})


def view(token):
    return {
        "name": token["label"], "expires_timestamp": token["expires_timestamp"],
        "revoked": token["status"] == "revoked",
    }


def shift(stamp, form):
    """Return the recorded UTC time in another form of the same second."""
    if form == "fraction":
        return stamp[:-1] + ".750Z"
    if form == "lower":
        return stamp[:-1] + "z"
    moment = datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ") + datetime.timedelta(hours=2)
    return moment.strftime("%Y-%m-%dT%H:%M:%S+02:00")


# Create


def test_create_sends_exact_body(api, fixture, run_module, pin_now):
    expires = expiry(fixture, "crud_create")
    pin_now(expires)
    service = api(tokens_query=["query_by_name_missing"], tokens_create=["crud_create"])

    result = run_module(install_token, {"name": " %s " % NAME, "expires_timestamp": expires, "_ansible_diff": True})

    token = created(fixture, "crud_create")
    assert result["changed"] is True
    assert result["install_token"] == without_value(token)
    assert result["diff"] == {"before": {}, "after": view(token)}
    assert service.calls == [query(NAME), create_body(NAME, expires)]


@pytest.mark.parametrize("args", [{}, {"expires_timestamp": ""}, {"expires_timestamp": "  "}, {"revoked": False}])
def test_create_never_expires_sends_none(api, fixture, run_module, args):
    service = api(tokens_query=["query_by_name_missing"], tokens_create=["crud_create_never"])

    result = run_module(install_token, dict(args, name=NEVER_NAME))

    assert result["changed"] is True
    assert result["install_token"] == without_value(created(fixture, "crud_create_never"))
    # revoked false on a new token makes no second write.
    assert service.calls == [query(NEVER_NAME), create_body(NEVER_NAME, None)]


def test_create_with_offset_time_sends_stored_utc(api, fixture, run_module, pin_now):
    expires = expiry(fixture, "crud_create")
    pin_now(expires)
    service = api(tokens_query=["query_by_name_missing"], tokens_create=["crud_create"])

    result = run_module(install_token, {"name": NAME, "expires_timestamp": shift(expires, "fraction")})

    assert result["changed"] is True
    assert service.calls == [query(NAME), create_body(NAME, expires)]


def test_create_include_value_returns_value(api, fixture, run_module):
    service = api(tokens_query=["query_by_name_missing"], tokens_create=["crud_create_never"])

    result = run_module(install_token, {"name": NEVER_NAME, "include_value": True})

    assert result["install_token"] == created(fixture, "crud_create_never")
    assert result["install_token"]["value"] == "REDACTED"
    assert service.calls == [query(NEVER_NAME), create_body(NEVER_NAME, None)]


def test_create_revoked_makes_second_write(api, fixture, run_module, pin_now):
    expires = expiry(fixture, "crud_create_for_revoke")
    pin_now(expires)
    service = api(
        tokens_query=["query_by_name_missing"], tokens_create=["crud_create_for_revoke"],
        tokens_update=["crud_revoke_new"],
    )

    result = run_module(
        install_token, {"name": REVOKE_NAME, "expires_timestamp": expires, "revoked": True, "_ansible_diff": True},
    )

    token = created(fixture, "crud_revoke_new")
    assert result["changed"] is True
    assert result["install_token"] == without_value(token)
    assert result["install_token"]["status"] == "revoked"
    assert result["diff"] == {"before": {}, "after": view(token)}
    assert service.calls == [
        query(REVOKE_NAME), create_body(REVOKE_NAME, expires), update_call(REVOKE_ID, {"revoked": True}),
    ]


def test_create_with_recorded_expiry_needs_pinned_now(api, fixture, run_module, monkeypatch):
    """After the recorded expiry, the create fails: the create tests need pin_now."""
    expires = expiry(fixture, "crud_create")
    after = datetime.datetime.strptime(expires, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    monkeypatch.setattr(install_token, "utc_now", lambda: after + datetime.timedelta(days=1))
    service = api(tokens_query=["query_by_name_missing"])

    result = run_module(install_token, {"name": NAME, "expires_timestamp": expires})

    assert result["failed"] is True
    assert result["msg"] == PAST_CREATE
    assert result["changed"] is False
    assert service.calls == [query(NAME)]


def test_create_with_past_expiry_fails_before_write(api, run_module):
    name = PREFIX + "past"
    service = api(tokens_query=["query_by_name_missing"])

    result = run_module(install_token, {"name": name, "expires_timestamp": "2020-01-01T00:00:00Z"})

    assert result["failed"] is True
    assert result["msg"] == PAST_CREATE
    assert result["changed"] is False
    assert service.calls == [query(name)]


def test_check_mode_create_with_past_expiry_fails(api, run_module):
    name = PREFIX + "past"
    past = stamp_from_now(-60)
    service = api(tokens_query=["query_by_name_missing"])

    result = run_module(install_token, {"name": name, "expires_timestamp": past}, check_mode=True)

    assert result["failed"] is True
    assert result["msg"] == PAST_CREATE
    assert result["changed"] is False
    assert service.calls == [query(name)]


def test_create_error_fails(api, fixture, run_module, monkeypatch):
    """The module takes the time as future, so it sends the create and gets the recorded 400."""
    monkeypatch.setattr(
        install_token, "utc_now", lambda: datetime.datetime(2019, 1, 1, tzinfo=datetime.timezone.utc)
    )
    service = api(tokens_query=["query_by_name_missing"], tokens_create=["crud_create_past"])

    result = run_module(install_token, {"name": PREFIX + "past", "expires_timestamp": "2020-01-01T00:00:00Z"})

    assert result["failed"] is True
    assert result["msg"] == "expiration timestamp must be in the future"
    # A failure after a write call reports changed true.
    assert result["changed"] is True
    assert service.calls == [query(PREFIX + "past"), create_body(PREFIX + "past", "2020-01-01T00:00:00Z")]


def test_create_then_revoke_failure_reports_changed(api, fixture, run_module, pin_now):
    expires = expiry(fixture, "crud_create_for_revoke")
    pin_now(expires)
    service = api(
        tokens_query=["query_by_name_missing"], tokens_create=["crud_create_for_revoke"],
        tokens_update=["crud_update_missing"],
    )

    result = run_module(install_token, {"name": REVOKE_NAME, "expires_timestamp": expires, "revoked": True})

    assert result["failed"] is True
    assert result["msg"] == "Not Found"
    assert result["changed"] is True
    assert service.calls == [
        query(REVOKE_NAME), create_body(REVOKE_NAME, expires), update_call(REVOKE_ID, {"revoked": True}),
    ]


def test_create_response_without_token_fails_changed(api, fixture, run_module):
    """A 201 with no resources: the recorder cannot get it, so this empties a recorded create."""
    response = load(fixture, "crud_create_never")
    response["body"]["resources"] = []
    service = api(tokens_query=["query_by_name_missing"], tokens_create=[response])

    result = run_module(install_token, {"name": NEVER_NAME})

    assert result["failed"] is True
    assert result["msg"] == "The API returned no installation token while creating the installation token"
    assert result["changed"] is True
    assert service.calls == [query(NEVER_NAME), create_body(NEVER_NAME, None)]


def test_create_exception_reports_changed(api, run_module):
    service = api(tokens_query=["query_by_name_missing"], tokens_create=[RuntimeError("timed out")])

    result = run_module(install_token, {"name": NEVER_NAME})

    assert result["failed"] is True
    assert result["msg"] == ERROR_PREFIX + "timed out"
    assert result["changed"] is True
    assert service.calls == [query(NEVER_NAME), create_body(NEVER_NAME, None)]


# Find by name: two tokens


def test_name_found_twice_fails(api, run_module):
    service = api(tokens_query=["crud_find_two"], tokens_read=["crud_read_two"])

    result = run_module(install_token, {"name": NAME, "revoked": True})

    assert result["failed"] is True
    assert result["msg"] == DUPLICATE % NAME
    assert result["changed"] is False
    assert service.calls == [query(NAME), read(TOKEN_ID, DUP_ID)]


# Update: only the changed fields, in one call


def test_update_label_by_id(api, fixture, run_module):
    current = created(fixture, "crud_read")
    service = api(tokens_read=["crud_read"], tokens_update=["crud_update_label"])

    result = run_module(
        install_token,
        {"token_id": TOKEN_ID, "name": RENAMED, "expires_timestamp": current["expires_timestamp"],
         "revoked": False, "_ansible_diff": True},
    )

    token = created(fixture, "crud_update_label")
    assert result["changed"] is True
    assert result["install_token"] == without_value(token)
    assert result["diff"] == {"before": view(current), "after": view(token)}
    assert service.calls == [read(TOKEN_ID), update_call(TOKEN_ID, {"label": RENAMED})]


def test_update_expiry_only(api, fixture, run_module):
    wanted = expiry(fixture, "crud_update_expiry")
    service = api(tokens_query=["crud_find_one"], tokens_read=["crud_read"], tokens_update=["crud_update_expiry"])

    result = run_module(install_token, {"name": NAME, "expires_timestamp": shift(wanted, "fraction")})

    assert result["changed"] is True
    assert result["install_token"] == without_value(created(fixture, "crud_update_expiry"))
    assert service.calls == [query(NAME), read(TOKEN_ID), update_call(TOKEN_ID, {"expires_timestamp": wanted})]


def test_update_clear_expiry_sends_none(api, fixture, run_module):
    service = api(tokens_query=["crud_find_one"], tokens_read=["crud_read"], tokens_update=["crud_update_clear"])

    result = run_module(install_token, {"name": NAME, "expires_timestamp": "", "_ansible_diff": True})

    assert result["changed"] is True
    assert result["diff"]["before"]["expires_timestamp"] == expiry(fixture, "crud_read")
    assert result["diff"]["after"]["expires_timestamp"] is None
    assert service.calls == [query(NAME), read(TOKEN_ID), update_call(TOKEN_ID, {"expires_timestamp": None})]


def test_update_revoke(api, fixture, run_module):
    service = api(tokens_read=["crud_read_never"], tokens_update=["crud_update_revoke"])

    result = run_module(install_token, {"token_id": NEVER_ID, "revoked": True})

    assert result["changed"] is True
    assert result["install_token"]["status"] == "revoked"
    assert "value" not in result["install_token"]
    assert service.calls == [read(NEVER_ID), update_call(NEVER_ID, {"revoked": True})]


def test_update_unrevoke(api, fixture, run_module):
    service = api(tokens_read=["crud_read_revoked"], tokens_update=["crud_update_unrevoke"])

    result = run_module(install_token, {"token_id": TOKEN_ID, "revoked": False, "_ansible_diff": True})

    token = created(fixture, "crud_update_unrevoke")
    assert result["changed"] is True
    assert result["install_token"] == without_value(token)
    assert result["diff"] == {"before": view(created(fixture, "crud_read_revoked")), "after": view(token)}
    assert service.calls == [read(TOKEN_ID), update_call(TOKEN_ID, {"revoked": False})]


def test_check_mode_unrevoke_matches_real_update(api, fixture, run_module):
    service = api(tokens_read=["crud_read_revoked"])

    result = run_module(install_token, {"token_id": TOKEN_ID, "revoked": False}, check_mode=True)

    # The API clears revoked_timestamp, so check mode returns null as the real run does.
    assert result["changed"] is True
    assert result["install_token"] == without_value(created(fixture, "crud_update_unrevoke"))
    assert result["install_token"]["revoked_timestamp"] is None
    assert service.calls == [read(TOKEN_ID)]


def test_check_mode_revoke_leaves_out_revoke_time(api, fixture, run_module):
    service = api(tokens_read=["crud_read_never"])

    result = run_module(install_token, {"token_id": NEVER_ID, "revoked": True}, check_mode=True)

    # The API sets a revoke time (crud_update_revoke) that check mode cannot know.
    planned = without_value(created(fixture, "crud_read_never"))
    planned["status"] = "revoked"
    del planned["revoked_timestamp"]
    assert result["changed"] is True
    assert result["install_token"] == planned
    assert service.calls == [read(NEVER_ID)]


def test_check_mode_keeps_revoke_time_when_revoke_unchanged(api, fixture, run_module):
    service = api(tokens_read=["crud_read_revoked"])

    result = run_module(install_token, {"token_id": TOKEN_ID, "name": NAME}, check_mode=True)

    planned = without_value(created(fixture, "crud_read_revoked"))
    planned["label"] = NAME
    assert result["changed"] is True
    assert result["install_token"] == planned
    assert service.calls == [read(TOKEN_ID)]


def test_update_several_fields_in_one_call(api, fixture, run_module):
    service = api(tokens_read=["crud_read"], tokens_update=["crud_update_revoke"])

    result = run_module(install_token, {"token_id": TOKEN_ID, "name": RENAMED, "expires_timestamp": "", "revoked": True})

    assert result["changed"] is True
    assert service.calls == [
        read(TOKEN_ID),
        update_call(TOKEN_ID, {"label": RENAMED, "expires_timestamp": None, "revoked": True}),
    ]


def test_update_include_value_returns_value(api, fixture, run_module):
    service = api(tokens_read=["crud_read_never"], tokens_update=["crud_update_revoke"])

    result = run_module(install_token, {"token_id": NEVER_ID, "revoked": True, "include_value": True})

    assert result["install_token"]["value"] == "REDACTED"
    assert service.calls == [read(NEVER_ID), update_call(NEVER_ID, {"revoked": True})]


def test_update_error_after_find_reports_changed(api, fixture, run_module):
    service = api(tokens_query=["crud_find_one"], tokens_read=["crud_read"], tokens_update=["crud_update_bad_label"])

    result = run_module(install_token, {"name": NAME, "revoked": True})

    assert result["failed"] is True
    assert result["msg"] == "token label contains invalid characters"
    assert result["changed"] is True
    assert service.calls == [query(NAME), read(TOKEN_ID), update_call(TOKEN_ID, {"revoked": True})]


def test_update_exception_reports_changed(api, run_module):
    service = api(tokens_read=["crud_read"], tokens_update=[RuntimeError("timed out")])

    result = run_module(install_token, {"token_id": TOKEN_ID, "revoked": True})

    assert result["failed"] is True
    assert result["msg"] == ERROR_PREFIX + "timed out"
    assert result["changed"] is True
    assert service.calls == [read(TOKEN_ID), update_call(TOKEN_ID, {"revoked": True})]


def test_update_response_without_token_fails_changed(api, run_module):
    """A 200 with only a 404 error (the token was deleted after the read) has no token."""
    service = api(tokens_read=["crud_read"], tokens_update=["crud_update_missing"])

    result = run_module(install_token, {"token_id": TOKEN_ID, "name": RENAMED})

    assert result["failed"] is True
    assert result["msg"] == "Not Found"
    assert result["changed"] is True
    assert service.calls == [read(TOKEN_ID), update_call(TOKEN_ID, {"label": RENAMED})]


# Idempotence: no write


@pytest.mark.parametrize("form", ["same", "fraction", "lower", "offset"])
def test_same_expiry_in_another_form_is_unchanged(api, fixture, run_module, form):
    expires = expiry(fixture, "crud_read")
    wanted = expires if form == "same" else shift(expires, form)
    service = api(tokens_query=["crud_find_one"], tokens_read=["crud_read"])

    result = run_module(install_token, {"name": NAME, "expires_timestamp": wanted, "revoked": False})

    assert result["changed"] is False
    assert result["install_token"] == without_value(created(fixture, "crud_read"))
    assert service.calls == [query(NAME), read(TOKEN_ID)]


def test_expiry_unset_keeps_expiring_token(api, fixture, run_module):
    service = api(tokens_query=["crud_find_one"], tokens_read=["crud_read"])

    result = run_module(install_token, {"name": NAME, "_ansible_diff": True})

    current = created(fixture, "crud_read")
    assert result["changed"] is False
    assert result["diff"] == {"before": view(current), "after": view(current)}
    assert service.calls == [query(NAME), read(TOKEN_ID)]


@pytest.mark.parametrize("revoked", [True, None])
def test_revoked_token_is_unchanged(api, run_module, revoked):
    service = api(tokens_read=["crud_read_revoked"])
    args = {"token_id": TOKEN_ID, "name": RENAMED}
    if revoked is not None:
        args["revoked"] = revoked

    result = run_module(install_token, args)

    assert result["changed"] is False
    assert result["install_token"]["status"] == "revoked"
    assert service.calls == [read(TOKEN_ID)]


def test_check_mode_create_without_value_or_write(api, run_module):
    service = api(tokens_query=["query_by_name_missing"])

    result = run_module(install_token, {"name": NEVER_NAME}, check_mode=True)

    assert result["changed"] is True
    assert result["install_token"] == {
        "type": "customer_managed", "status": "valid", "label": NEVER_NAME, "expires_timestamp": None,
    }
    assert service.calls == [query(NEVER_NAME)]


def test_check_mode_clear_expiry_predicts_none(api, fixture, run_module):
    service = api(tokens_query=["crud_find_one"], tokens_read=["crud_read"])

    result = run_module(install_token, {"name": NAME, "expires_timestamp": "", "include_value": True}, check_mode=True)

    planned = without_value(created(fixture, "crud_read"))
    planned["expires_timestamp"] = None
    assert result["changed"] is True
    assert result["install_token"] == planned
    assert service.calls == [query(NAME), read(TOKEN_ID)]


def test_check_mode_no_change_hides_value(api, run_module):
    service = api(tokens_query=["query_by_name"], tokens_read=["read_all"])

    result = run_module(install_token, {"name": TENANT_LABEL, "include_value": True}, check_mode=True)

    assert result["changed"] is False
    assert "value" not in result["install_token"]
    assert service.calls == [query(TENANT_LABEL), read(TENANT_ID)]


def test_check_mode_update_past_expiry_predicts_expired(api, run_module):
    past = stamp_from_now(-60)
    service = api(tokens_read=["crud_read"])

    result = run_module(install_token, {"token_id": TOKEN_ID, "expires_timestamp": past}, check_mode=True)

    assert result["changed"] is True
    assert result["install_token"]["expires_timestamp"] == past
    assert result["install_token"]["status"] == "expired"
    assert service.calls == [read(TOKEN_ID)]


def test_check_mode_unrevoke_with_past_expiry_predicts_expired(api, fixture, run_module):
    """The recorded revoked token never expires, so this copy gives it a past expiry."""
    response = load(fixture, "crud_read_revoked")
    response["body"]["resources"][0]["expires_timestamp"] = stamp_from_now(-60)
    service = api(tokens_read=[response])

    result = run_module(install_token, {"token_id": TOKEN_ID, "revoked": False}, check_mode=True)

    assert result["changed"] is True
    assert result["install_token"]["status"] == "expired"
    assert service.calls == [read(TOKEN_ID)]


# Delete


def test_delete_found_token(api, fixture, run_module):
    service = api(tokens_query=["crud_find_one"], tokens_read=["crud_read"], tokens_delete=["crud_delete"])

    result = run_module(install_token, {"name": NAME, "state": "absent", "_ansible_diff": True})

    assert result["changed"] is True
    assert result["install_token"] == {}
    assert result["diff"] == {"before": view(created(fixture, "crud_read")), "after": {}}
    assert service.calls == [query(NAME), read(TOKEN_ID), (DELETE, {"ids": [TOKEN_ID]})]


@pytest.mark.parametrize("value", ["2027-01-01", "tomorrow"])
def test_delete_ignores_expires_timestamp(api, run_module, value):
    service = api(tokens_read=["crud_read"], tokens_delete=["crud_delete"])

    result = run_module(install_token, {"token_id": TOKEN_ID, "state": "absent", "expires_timestamp": value})

    assert result["changed"] is True
    assert "failed" not in result
    assert service.calls == [read(TOKEN_ID), (DELETE, {"ids": [TOKEN_ID]})]


def test_delete_already_deleted_is_unchanged(api, run_module):
    service = api(tokens_read=["crud_read"], tokens_delete=["crud_delete_again"])

    result = run_module(install_token, {"token_id": TOKEN_ID, "state": "absent", "_ansible_diff": True})

    assert result["changed"] is False
    assert "diff" not in result
    assert service.calls == [read(TOKEN_ID), (DELETE, {"ids": [TOKEN_ID]})]


def test_delete_error_fails_changed(api, run_module):
    service = api(tokens_read=["crud_read"], tokens_delete=["crud_delete_bad"])

    result = run_module(install_token, {"token_id": TOKEN_ID, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == 'failed to parse token id from "not-an-id": invalid input string'
    assert result["changed"] is True
    assert service.calls == [read(TOKEN_ID), (DELETE, {"ids": [TOKEN_ID]})]


def test_delete_exception_reports_changed(api, run_module):
    service = api(tokens_read=["crud_read"], tokens_delete=[RuntimeError("timed out")])

    result = run_module(install_token, {"token_id": TOKEN_ID, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == ERROR_PREFIX + "timed out"
    assert result["changed"] is True
    assert service.calls == [read(TOKEN_ID), (DELETE, {"ids": [TOKEN_ID]})]
