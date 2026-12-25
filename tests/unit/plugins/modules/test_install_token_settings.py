# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible.module_utils.basic import missing_required_lib

from ansible_collections.crowdstrike.falcon.plugins.modules import install_token_settings

# The settings in install_token_settings/read.json.
SETTINGS = {"max_active_tokens": 50, "tokens_required": False}

OVER_LIMIT_MSG = "customer maximum tokens value must not be greater than the maximum configurable value 2000"


def settings_of(fixture, name):
    """Return the settings item of a recorded read or update."""
    return fixture(name)["body"]["resources"][0]


def changed_copy(fixture, name, status_code, resources, errors):
    """Return a copy of a recorded response with other values.

    The tenant always returns its settings to credentials with the scopes,
    and an update with a valid body succeeds, so the recorder cannot record
    an empty or failed read, or a 500 from an update.
    """
    response = copy.deepcopy(fixture(name))
    response["status_code"] = status_code
    response["body"]["resources"] = resources
    response["body"]["errors"] = errors
    return response


def read_without(fixture, key):
    """Return a copy of the recorded read with one setting left out.

    The API always returns both settings, so the recorder cannot record a
    read without one of them.
    """
    response = copy.deepcopy(fixture("install_token_settings/read"))
    del response["body"]["resources"][0][key]
    return response


def write_api(falcon_api, fixture, update=None, after=None):
    """Make a FakeService with the baseline read, one update and one read after it."""
    return falcon_api(
        install_token_settings,
        {
            "customer_settings_read": [
                fixture("install_token_settings/read"),
                after or fixture("install_token_settings_write/read_restore"),
            ],
            "customer_settings_update": [update or fixture("install_token_settings_write/update_max")],
        },
    )


@pytest.mark.parametrize("check_mode", [False, True], ids=["normal", "check-mode"])
@pytest.mark.parametrize(
    "args",
    [
        {"tokens_required": False, "max_active_tokens": 50},
        {"tokens_required": False},
        {"max_active_tokens": 50},
    ],
    ids=["both", "required-only", "max-only"],
)
def test_no_change_makes_no_write(falcon_api, fixture, run_module, args, check_mode):
    service = falcon_api(
        install_token_settings, {"customer_settings_read": [fixture("install_token_settings/read")]}
    )

    result = run_module(install_token_settings, dict(args, _ansible_diff=True), check_mode=check_mode)

    assert result["changed"] is False
    assert result["install_token_settings"] == SETTINGS
    assert "diff" not in result
    assert service.calls == [("customer_settings_read", {})]


@pytest.mark.parametrize(
    "args, body",
    [
        ({"max_active_tokens": 49}, {"max_active_tokens": 49}),
        ({"tokens_required": True}, {"tokens_required": True}),
        ({"tokens_required": True, "max_active_tokens": 49}, {"tokens_required": True, "max_active_tokens": 49}),
        ({"tokens_required": False, "max_active_tokens": 49}, {"max_active_tokens": 49}),
        ({"tokens_required": True, "max_active_tokens": 50}, {"tokens_required": True}),
    ],
    ids=["max-only", "required-only", "both-differ", "required-equal", "max-equal"],
)
def test_update_sends_only_changed_values(falcon_api, fixture, run_module, args, body):
    service = write_api(falcon_api, fixture)

    result = run_module(install_token_settings, args)

    assert result["changed"] is True
    assert result["install_token_settings"] == settings_of(fixture, "install_token_settings_write/read_restore")
    assert "diff" not in result
    assert service.calls == [
        ("customer_settings_read", {}),
        ("customer_settings_update", {"body": body}),
        ("customer_settings_read", {}),
    ]


def test_update_sends_value_missing_from_read(falcon_api, fixture, run_module):
    service = falcon_api(
        install_token_settings,
        {
            "customer_settings_read": [
                read_without(fixture, "tokens_required"),
                fixture("install_token_settings_write/read_restore"),
            ],
            "customer_settings_update": [fixture("install_token_settings_write/update_required")],
        },
    )

    result = run_module(install_token_settings, {"tokens_required": False})

    assert result["changed"] is True
    assert service.called("customer_settings_update") == [{"body": {"tokens_required": False}}]


def test_diff_mode_shows_read_before_and_after(falcon_api, fixture, run_module):
    start = settings_of(fixture, "install_token_settings_write/read_start")
    after = settings_of(fixture, "install_token_settings_write/read_after_max")
    service = falcon_api(
        install_token_settings,
        {
            "customer_settings_read": [
                fixture("install_token_settings_write/read_start"),
                fixture("install_token_settings_write/read_after_max"),
            ],
            "customer_settings_update": [fixture("install_token_settings_write/update_max")],
        },
    )

    result = run_module(
        install_token_settings, {"max_active_tokens": after["max_active_tokens"], "_ansible_diff": True}
    )

    assert result["changed"] is True
    assert result["install_token_settings"] == after
    assert result["diff"] == {
        "before": {"tokens_required": start["tokens_required"], "max_active_tokens": start["max_active_tokens"]},
        "after": {"tokens_required": after["tokens_required"], "max_active_tokens": after["max_active_tokens"]},
    }
    assert service.calls == [
        ("customer_settings_read", {}),
        ("customer_settings_update", {"body": {"max_active_tokens": after["max_active_tokens"]}}),
        ("customer_settings_read", {}),
    ]


def test_check_mode_predicts_change_without_writing(falcon_api, fixture, run_module):
    service = falcon_api(
        install_token_settings, {"customer_settings_read": [fixture("install_token_settings/read")]}
    )

    result = run_module(
        install_token_settings,
        {"tokens_required": True, "max_active_tokens": 50, "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["install_token_settings"] == {"tokens_required": True, "max_active_tokens": 50}
    assert result["diff"] == {
        "before": {"tokens_required": False, "max_active_tokens": 50},
        "after": {"tokens_required": True, "max_active_tokens": 50},
    }
    assert service.calls == [("customer_settings_read", {})]


def test_check_mode_no_diff_without_diff_mode(falcon_api, fixture, run_module):
    service = falcon_api(
        install_token_settings, {"customer_settings_read": [fixture("install_token_settings/read")]}
    )

    result = run_module(install_token_settings, {"max_active_tokens": 49}, check_mode=True)

    assert result["changed"] is True
    assert result["install_token_settings"] == {"tokens_required": False, "max_active_tokens": 49}
    assert "diff" not in result
    assert service.calls == [("customer_settings_read", {})]


def test_update_refused_fails_unchanged(falcon_api, fixture, run_module):
    service = write_api(falcon_api, fixture, update=fixture("install_token_settings_write/update_over_limit"))

    result = run_module(install_token_settings, {"max_active_tokens": 2001})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == OVER_LIMIT_MSG
    assert "install_token_settings" not in result
    assert service.calls == [
        ("customer_settings_read", {}),
        ("customer_settings_update", {"body": {"max_active_tokens": 2001}}),
    ]


def test_update_server_error_fails_changed(falcon_api, fixture, run_module):
    update = changed_copy(fixture, "install_token_settings_write/update_max", 500, [], [])
    service = write_api(falcon_api, fixture, update=update)

    result = run_module(install_token_settings, {"max_active_tokens": 49})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "Unexpected status 500 while updating the installation token settings"
    assert service.calls == [
        ("customer_settings_read", {}),
        ("customer_settings_update", {"body": {"max_active_tokens": 49}}),
    ]


def test_update_exception_fails_changed(falcon_api, fixture, run_module):
    service = write_api(falcon_api, fixture, update=Exception("read timed out"))

    result = run_module(install_token_settings, {"max_active_tokens": 49})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "Error while updating the installation token settings: read timed out"
    assert service.calls == [
        ("customer_settings_read", {}),
        ("customer_settings_update", {"body": {"max_active_tokens": 49}}),
    ]


def test_read_after_update_fails_changed(falcon_api, fixture, run_module):
    after = changed_copy(fixture, "install_token_settings/read", 500, [], [])
    service = write_api(falcon_api, fixture, after=after)

    result = run_module(install_token_settings, {"max_active_tokens": 49})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "Unexpected status 500 while getting the installation token settings"
    assert service.calls == [
        ("customer_settings_read", {}),
        ("customer_settings_update", {"body": {"max_active_tokens": 49}}),
        ("customer_settings_read", {}),
    ]


def test_read_after_update_exception_fails_changed(falcon_api, fixture, run_module):
    service = write_api(falcon_api, fixture, after=Exception("read timed out"))

    result = run_module(install_token_settings, {"max_active_tokens": 49})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == (
        "The installation token settings were changed, but reading them again failed: read timed out"
    )
    assert service.calls == [
        ("customer_settings_read", {}),
        ("customer_settings_update", {"body": {"max_active_tokens": 49}}),
        ("customer_settings_read", {}),
    ]


def test_read_without_body_fails_before_write(falcon_api, fixture, run_module):
    """A read with status 200 and no body fails with the module message.

    The API always returns a body, so the recorder cannot record a read
    without one. The copy of the recorded read drops the body.
    """
    read = copy.deepcopy(fixture("install_token_settings/read"))
    del read["body"]
    service = falcon_api(install_token_settings, {"customer_settings_read": [read]})

    result = run_module(install_token_settings, {"max_active_tokens": 49})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "The API returned no installation token settings."
    assert service.calls == [("customer_settings_read", {})]


@pytest.mark.parametrize(
    "status_code, errors, msg",
    [
        (403, [{"code": 403, "message": "access denied, scope not permitted"}], "access denied, scope not permitted"),
        (500, [], "Unexpected status 500 while getting the installation token settings"),
    ],
    ids=["403", "500"],
)
def test_read_error_fails_before_write(falcon_api, fixture, run_module, status_code, errors, msg):
    read = changed_copy(fixture, "install_token_settings/read", status_code, [], errors)
    service = falcon_api(install_token_settings, {"customer_settings_read": [read]})

    result = run_module(install_token_settings, {"max_active_tokens": 49})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == msg
    assert service.calls == [("customer_settings_read", {})]


@pytest.mark.parametrize("resources", [[], None], ids=["empty-list", "null"])
def test_empty_read_fails_before_write(falcon_api, fixture, run_module, resources):
    read = changed_copy(fixture, "install_token_settings/read", 200, resources, [])
    service = falcon_api(install_token_settings, {"customer_settings_read": [read]})

    result = run_module(install_token_settings, {"max_active_tokens": 49})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "The API returned no installation token settings."
    assert service.calls == [("customer_settings_read", {})]


@pytest.mark.parametrize("value", [0, -1])
def test_max_below_one_fails_before_any_call(run_module, monkeypatch, value):
    logins = []
    monkeypatch.setattr(install_token_settings, "authenticate", lambda *args, **kwargs: logins.append(args))

    result = run_module(install_token_settings, {"max_active_tokens": value})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "max_active_tokens must be at least 1, got %d." % value
    assert logins == []


def test_no_option_fails(falcon_api, run_module):
    service = falcon_api(install_token_settings, {})

    result = run_module(install_token_settings, {})

    assert result["failed"] is True
    assert result["msg"] == "one of the following is required: tokens_required, max_active_tokens"
    assert service.calls == []


def test_missing_falconpy_fails(falcon_api, run_module, monkeypatch):
    monkeypatch.setattr(install_token_settings, "HAS_FALCONPY", False)
    monkeypatch.setattr(install_token_settings, "FALCONPY_IMPORT_ERROR", "ImportError: falconpy")
    service = falcon_api(install_token_settings, {})

    result = run_module(install_token_settings, {"max_active_tokens": 49})

    assert result["failed"] is True
    assert result["msg"] == missing_required_lib("falconpy")
    assert service.calls == []
