# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Tests for the safety checks of tests/integration/precedence_guard.py.

The guard deletes policies, so these tests pin the checks that run before any
API call and the filter that picks the policies to delete. They also pin the
settings that the restore sends back to the default prevention policies.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import argparse
import importlib.util
import json
import os

import pytest

GUARD_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "integration", "precedence_guard.py"
)
CID = "00000000000000000000000000000002"
OTHER_CID = "fedcba0987654321fedcba0987654321"
PREFIX = "ansible-int-prec-"


@pytest.fixture
def guard():
    """Load the guard script as a module. It is not in plugins/, so it cannot be imported by name."""
    spec = importlib.util.spec_from_file_location("precedence_guard", GUARD_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def no_login(guard, monkeypatch):
    """Fail the test if the guard reads the credentials, which comes before every API call."""

    def load_creds(_env_file):
        raise AssertionError("the guard read the credentials")

    monkeypatch.setattr(guard, "load_creds", load_creds)


@pytest.mark.parametrize("command", ["restore", "verify"])
@pytest.mark.parametrize(
    "prefix",
    ["ansible-", "ansible-p", "ansible-int-", "ansible-unit-fixture-", "Ansible-int-pp-", "prod-"],
)
def test_main_short_or_wrong_prefix_exits_2_before_login(guard, no_login, capsys, command, prefix):
    with pytest.raises(SystemExit) as exit_info:
        guard.main([command, "--snapshot", "/nonexistent", "--prefix", prefix])

    assert exit_info.value.code == 2
    assert "prefix must be 'ansible-int-' or 'ansible-unit-fixture-' and more" in capsys.readouterr().err


@pytest.mark.parametrize("prefix", [PREFIX, "ansible-int-prec-sup-", "ansible-unit-fixture-prec-"])
def test_main_test_prefix_passes_check(guard, no_login, prefix):
    with pytest.raises(AssertionError, match="the guard read the credentials"):
        guard.main(["verify", "--snapshot", "/nonexistent", "--prefix", prefix])


def test_load_creds_missing_exits_2(guard, monkeypatch, tmp_path, capsys):
    # A folder with no .env, so the guard reads only the environment (and needs no python-dotenv).
    monkeypatch.setattr(guard, "COLLECTION_ROOT", tmp_path)
    monkeypatch.delenv("FALCON_CLIENT_ID", raising=False)
    monkeypatch.delenv("FALCON_CLIENT_SECRET", raising=False)

    with pytest.raises(SystemExit) as exit_info:
        guard.load_creds(None)

    assert exit_info.value.code == 2
    assert capsys.readouterr().err.strip() == (
        "error: missing environment variable(s): FALCON_CLIENT_ID, FALCON_CLIENT_SECRET"
    )


def policy(policy_id, name, cid=CID):
    return {"id": policy_id, "name": name, "cid": cid}


def test_find_test_policies_only_own_new_case_sensitive_matches(guard):
    policies = [
        policy("1", PREFIX + "a"),
        policy("2", PREFIX + "in-snapshot"),
        policy("3", PREFIX.upper() + "b"),
        policy("4", "Ansible-prod-win"),
        policy("5", PREFIX + "child", cid=OTHER_CID),
        policy("6", PREFIX + "upper-cid", cid=CID.upper()),
    ]

    found = guard.find_test_policies(policies, {"2"}, PREFIX, CID)

    assert [p["id"] for p in found] == ["1", "6"]


def default_policy(policy_id, settings, cid=CID, name="platform_default"):
    """A default prevention policy with {setting ID: stored value} as its one settings category."""
    return {
        "id": policy_id,
        "name": name,
        "cid": cid,
        "prevention_settings": [
            {"name": "Category", "settings": [{"id": k, "type": "toggle", "value": v} for k, v in settings.items()]}
        ],
    }


def test_default_settings_keeps_own_defaults_and_sent_keys(guard):
    policies = [
        default_policy("1", {"A": {"enabled": True, "configured": True}, "S": {"detection": "MODERATE", "prevention": "CAUTIOUS"}}),
        default_policy("2", {"A": {"enabled": True}}, cid=OTHER_CID),
        default_policy("3", {"A": {"enabled": True}}, name=PREFIX + "x"),
    ]

    assert guard.default_settings(policies, CID) == {
        "1": {"A": {"enabled": True}, "S": {"detection": "MODERATE", "prevention": "CAUTIOUS"}},
    }


def test_settings_diff_sends_back_only_changed_settings(guard, capsys):
    expected = {"1": {"A": {"enabled": True}, "B": {"enabled": False}}, "gone": {"A": {"enabled": True}}}
    state = {
        "prevention:Mac": (None, [default_policy("1", {"A": {"enabled": False}, "B": {"enabled": False}})]),
        # Only prevention policies have prevention settings.
        "sensor_update:Mac": (None, [default_policy("1", {"A": {"enabled": True}})]),
    }

    assert guard.settings_diff(expected, state, CID) == {"1": [{"id": "A", "value": {"enabled": True}}]}
    assert "default prevention policy gone no longer exists" in capsys.readouterr().out


def test_settings_diff_same_settings_is_empty(guard):
    expected = {"1": {"A": {"enabled": True}}}
    state = {"prevention:Mac": (None, [default_policy("1", {"A": {"enabled": True, "configured": True}})])}

    assert guard.settings_diff(expected, state, CID) == {}


def test_settings_diff_setting_gone_from_policy_is_not_sent(guard, capsys):
    # "gone" is in the snapshot but the current policy no longer has it.
    expected = {
        "1": {"A": {"enabled": True}, "gone": {"enabled": True}},
        "2": {"gone": {"enabled": False}},
    }
    state = {
        "prevention:Mac": (
            None,
            [default_policy("1", {"A": {"enabled": False}}), default_policy("2", {"B": {"enabled": True}})],
        )
    }

    # Policy 2 differs only in a gone ID, so it gets no update at all.
    assert guard.settings_diff(expected, state, CID) == {"1": [{"id": "A", "value": {"enabled": True}}]}
    assert capsys.readouterr().out.splitlines() == [
        "warning: default prevention policy 1 no longer has setting gone",
        "warning: default prevention policy 2 no longer has setting gone",
    ]


# cmd_restore() and cmd_verify(): the guard reads the tenant with
# current_state() and the CID with own_cid(), so the tests patch both and
# give a fake prevention service. No API call is made.


class FakePrevention(object):
    """The PreventionPolicy methods that the restore calls, with the kwargs of each call."""

    def __init__(self, status=200):
        self.status = status
        self.calls = []

    def update_policies(self, **kwargs):
        self.calls.append(("update_policies", kwargs))
        return {"status_code": self.status, "body": {"errors": [{"code": self.status, "message": "denied"}]}}

    def __getattr__(self, name):
        raise AssertionError("unexpected call: %s" % name)


@pytest.fixture
def tenant(guard, monkeypatch, tmp_path):
    """Return a function that writes a snapshot and patches the tenant reads of the guard."""

    def make(snapshot_settings, policies, status=200):
        snapshot = {"cid": CID, "orders": {"prevention:Mac": []}}
        if snapshot_settings is not None:
            snapshot["default_settings"] = snapshot_settings
        path = tmp_path / "snapshot.json"
        path.write_text(json.dumps(snapshot), encoding="utf-8")
        service = FakePrevention(status)
        monkeypatch.setattr(guard, "own_cid", lambda _creds: CID)
        monkeypatch.setattr(guard, "current_state", lambda _creds: {"prevention:Mac": (service, policies)})
        args = argparse.Namespace(snapshot=str(path), prefix=PREFIX)
        return service, args

    return make


def changed_defaults():
    """The own default policy and one of another CID, both with A changed from the snapshot."""
    return [
        default_policy("1", {"A": {"enabled": False}, "B": {"enabled": True}}),
        default_policy("9", {"A": {"enabled": False}}, cid=OTHER_CID),
    ]


SNAPSHOT_SETTINGS = {"1": {"A": {"enabled": True}, "B": {"enabled": True}}, "9": {"A": {"enabled": True}}}


def test_cmd_restore_sends_changed_settings_of_own_defaults_only(guard, tenant, capsys):
    service, args = tenant(SNAPSHOT_SETTINGS, changed_defaults())

    assert guard.cmd_restore({}, args) == 0
    assert service.calls == [
        ("update_policies", {"body": {"resources": [{"id": "1", "settings": [{"id": "A", "value": {"enabled": True}}]}]}}),
    ]
    out = capsys.readouterr().out.splitlines()
    assert "default prevention policy 1: 1 settings restored" in out
    assert "warning: default prevention policy 9 no longer exists" in out


def test_cmd_restore_settings_update_error_exits_1(guard, tenant, capsys):
    service, args = tenant(SNAPSHOT_SETTINGS, changed_defaults(), status=403)

    assert guard.cmd_restore({}, args) == 1
    assert [name for name, _kwargs in service.calls] == ["update_policies"]
    out = capsys.readouterr().out
    assert "error: default prevention policy 1: settings restore failed: [{'code': 403, 'message': 'denied'}]" in out
    assert "settings restored" not in out


def test_cmd_restore_snapshot_without_settings_sends_nothing(guard, tenant):
    # A snapshot of an older guard has no default_settings key.
    service, args = tenant(None, changed_defaults())

    assert guard.cmd_restore({}, args) == 0
    assert service.calls == []


def test_cmd_verify_matching_settings_prints_ok(guard, tenant, capsys):
    service, args = tenant({"1": {"A": {"enabled": True}}}, [default_policy("1", {"A": {"enabled": True}})])

    assert guard.cmd_verify({}, args) == 0
    assert service.calls == []
    assert capsys.readouterr().out.splitlines() == [
        (
            "OK: 1 precedence orders and the settings of 1 default prevention policies match the snapshot, "
            "0 test policies left"
        )
    ]


def test_cmd_verify_changed_setting_exits_1(guard, tenant, capsys):
    service, args = tenant({"1": {"A": {"enabled": True}}}, [default_policy("1", {"A": {"enabled": False}})])

    assert guard.cmd_verify({}, args) == 1
    assert service.calls == []
    assert capsys.readouterr().out.splitlines() == ["DIFF default prevention policy 1: settings A"]
