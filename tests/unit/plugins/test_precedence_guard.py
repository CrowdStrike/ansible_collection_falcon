# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Tests for the safety checks of tests/integration/precedence_guard.py.

The guard deletes policies, so these tests pin the checks that run before any
API call and the filter that picks the policies to delete.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import importlib.util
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
