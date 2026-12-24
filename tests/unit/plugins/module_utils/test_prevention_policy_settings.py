# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for the prevention settings table and helpers in module_utils/prevention_policy_settings.py."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import re

import pytest
import yaml

from ansible_collections.crowdstrike.falcon.plugins.module_utils import prevention_policy_settings as pps
from ansible_collections.crowdstrike.falcon.plugins.modules import prevention_policy

KINDS = {"toggle", "slider", "detection_slider"}


def policy(values):
    """A policy as the API returns it, with the settings {API ID: value} in one category."""
    return {"prevention_settings": [{"name": "Category", "settings": [{"id": k, "value": v} for k, v in values.items()]}]}


# The table


def test_table_has_the_module_platforms():
    assert sorted(pps.SETTINGS) == ["Linux", "Mac", "Windows", "Windows_Legacy"]
    platforms = prevention_policy.PREVENTION_POLICY_ARGS["platform_name"]["choices"]
    assert sorted(platforms) == sorted(pps.SETTINGS)


@pytest.mark.parametrize("platform", sorted(pps.SETTINGS))
def test_each_name_maps_to_one_id_and_kind(platform):
    table = pps.SETTINGS[platform]
    ids = [api_id for api_id, _kind in table.values()]
    # Each API ID has one name on a platform.
    assert len(ids) == len(set(ids))
    for name, (api_id, kind) in table.items():
        assert re.fullmatch(r"[a-z0-9]+(_[a-z0-9]+)*", name), name
        assert isinstance(api_id, str) and api_id.strip() == api_id and api_id
        assert kind in KINDS


def test_detection_sliders():
    found = sorted(
        (platform, name)
        for platform, table in pps.SETTINGS.items()
        for name, (_api_id, kind) in table.items()
        if kind == "detection_slider"
    )
    assert found == [("Windows", "cloud_based_anomalous_process_execution")]
    # The API stores a prevention level for this one.
    assert pps.SETTINGS["Windows"]["extended_user_mode_data"] == ("ExtendedUserModeDataSlider", "slider")


def test_levels_order():
    assert pps.LEVELS == ("DISABLED", "CAUTIOUS", "MODERATE", "AGGRESSIVE", "EXTRA_AGGRESSIVE")


def doc_lists():
    """Return {platform: {name: (api_id, kind)}} from the prevention_settings option docs."""
    doc = yaml.safe_load(prevention_policy.DOCUMENTATION)
    found = {}
    for line in doc["options"]["prevention_settings"]["description"]:
        match = re.match(r"The settings of C\((\w+)\) policies, each as name \(API ID, kind\), are (.*)\.$", line)
        if not match:
            continue
        found[match.group(1)] = {
            name: (api_id, kind)
            for name, api_id, kind in re.findall(r"C\(([a-z0-9_]+)\) \(C\(([^)]+)\), (\w+)\)", match.group(2))
        }
    return found


def test_documentation_lists_match_the_table():
    assert doc_lists() == pps.SETTINGS


# validate_settings


def test_validate_settings_converts_values():
    checked = pps.validate_settings("Linux", {
        "quarantine": "yes",
        "sensor_tampering_protection": False,
        "cloud_anti_malware": {"detection": " moderate ", "prevention": "Cautious"},
        "sensor_anti_malware": {"prevention": "disabled"},
    })

    assert checked == {
        "cloud_anti_malware": {"detection": "MODERATE", "prevention": "CAUTIOUS"},
        "quarantine": True,
        "sensor_anti_malware": {"prevention": "DISABLED"},
        "sensor_tampering_protection": False,
    }


def test_validate_settings_unknown_names_list_the_valid_names():
    with pytest.raises(ValueError) as error:
        pps.validate_settings("Windows_Legacy", {"zeta": True, "alpha": 1, "detection_enabled": True})

    assert str(error.value) == (
        "Unknown prevention settings for Windows_Legacy: alpha, zeta. "
        "Valid settings: detection_enabled, disable_sensor, prevention_enabled"
    )


def test_validate_settings_name_of_another_platform_is_unknown():
    with pytest.raises(ValueError, match=r"^Unknown prevention settings for Linux: force_aslr\. "):
        pps.validate_settings("Linux", {"force_aslr": True})


@pytest.mark.parametrize("value", ["maybe", 2, None, {"enabled": True}, ["true"]])
def test_validate_settings_bad_toggle(value):
    with pytest.raises(ValueError) as error:
        pps.validate_settings("Linux", {"quarantine": value})

    assert str(error.value) == "Prevention setting 'quarantine' needs true or false"


@pytest.mark.parametrize(
    "value",
    [{}, "MODERATE", True, None, {"detection": "NOPE"}, {"detection": None}, {"prevention": 3},
     {"detection": "MODERATE", "other": "MODERATE"}],
)
def test_validate_settings_bad_slider(value):
    with pytest.raises(ValueError) as error:
        pps.validate_settings("Linux", {"cloud_anti_malware": value})

    assert str(error.value) == "Prevention setting 'cloud_anti_malware' needs a dict with detection and prevention levels"


def test_validate_settings_detection_slider_refuses_prevention():
    name = "cloud_based_anomalous_process_execution"
    with pytest.raises(ValueError) as error:
        pps.validate_settings("Windows", {name: {"detection": "MODERATE", "prevention": "DISABLED"}})

    assert str(error.value) == "Prevention setting '%s' has only a detection level" % name
    assert pps.validate_settings("Windows", {name: {"detection": "aggressive"}}) == {name: {"detection": "AGGRESSIVE"}}


# plan_settings


def test_plan_settings_sends_only_differences_and_user_keys():
    current = pps.stored_values(policy({
        "SensorTamperingProtection": {"enabled": True, "configured": False},
        "NextGenAV": {"enabled": False},
        "CloudAntiMalware": {"detection": "MODERATE", "prevention": "CAUTIOUS"},
        "OnSensorMLSlider": {"detection": "MODERATE", "prevention": "DISABLED"},
    }))
    checked = pps.validate_settings("Linux", {
        "sensor_tampering_protection": True,
        "quarantine": True,
        "cloud_anti_malware": {"detection": "MODERATE", "prevention": "CAUTIOUS"},
        "sensor_anti_malware": {"detection": "AGGRESSIVE"},
    })

    to_send, before, after = pps.plan_settings("Linux", checked, current)

    assert to_send == [
        {"id": "NextGenAV", "value": {"enabled": True}},
        {"id": "OnSensorMLSlider", "value": {"detection": "AGGRESSIVE"}},
    ]
    assert before == {
        "cloud_anti_malware": {"detection": "MODERATE", "prevention": "CAUTIOUS"},
        "quarantine": False,
        "sensor_anti_malware": {"detection": "MODERATE", "prevention": "DISABLED"},
        "sensor_tampering_protection": True,
    }
    assert after == {
        "cloud_anti_malware": {"detection": "MODERATE", "prevention": "CAUTIOUS"},
        "quarantine": True,
        "sensor_anti_malware": {"detection": "AGGRESSIVE", "prevention": "DISABLED"},
        "sensor_tampering_protection": True,
    }


def test_plan_settings_send_all_sends_values_equal_to_the_current_ones():
    """A create sends every setting: a new Windows policy has RedactHTTPDetectionDetails on, not off."""
    current = pps.new_policy_values("Windows")
    checked = pps.validate_settings("Windows", {
        "redact_http_detection_details": False,
        "cloud_anti_malware": {"detection": "DISABLED"},
    })

    assert pps.plan_settings("Windows", checked, current)[0] == []
    to_send = pps.plan_settings("Windows", checked, current, send_all=True)[0]

    assert to_send == [
        {"id": "CloudAntiMalware", "value": {"detection": "DISABLED"}},
        {"id": "RedactHTTPDetectionDetails", "value": {"enabled": False}},
    ]


@pytest.mark.parametrize("stored", [{}, {"configured": True}, "not a dict"])
def test_plan_settings_toggle_without_enabled_differs(stored):
    to_send, before, _after = pps.plan_settings("Linux", {"quarantine": False}, {"NextGenAV": stored})

    assert to_send == [{"id": "NextGenAV", "value": {"enabled": False}}]
    assert before == {"quarantine": None}


def test_plan_settings_slider_missing_key_differs():
    current = {"CloudBasedAnomalousProcessExecution": {}}
    name = "cloud_based_anomalous_process_execution"

    to_send, before, after = pps.plan_settings("Windows", {name: {"detection": "DISABLED"}}, current)

    assert to_send == [{"id": "CloudBasedAnomalousProcessExecution", "value": {"detection": "DISABLED"}}]
    assert before == {name: {}}
    assert after == {name: {"detection": "DISABLED"}}


@pytest.mark.parametrize(
    "stored, wanted, msg",
    [
        ({}, {"detection": "CAUTIOUS", "prevention": "MODERATE"}, "MODERATE prevention is more restrictive than CAUTIOUS detection"),
        ({"detection": "AGGRESSIVE", "prevention": "AGGRESSIVE"}, {"detection": "MODERATE"},
         "AGGRESSIVE prevention is more restrictive than MODERATE detection"),
        ({"detection": "DISABLED", "prevention": "DISABLED"}, {"prevention": "CAUTIOUS"},
         "CAUTIOUS prevention is more restrictive than DISABLED detection"),
    ],
)
def test_plan_settings_level_order(stored, wanted, msg):
    with pytest.raises(ValueError) as error:
        pps.plan_settings("Linux", {"cloud_anti_malware": wanted}, {"CloudAntiMalware": stored})

    assert str(error.value) == "Prevention setting 'cloud_anti_malware': %s" % msg


@pytest.mark.parametrize("pair", [("EXTRA_AGGRESSIVE", "DISABLED"), ("MODERATE", "MODERATE"), ("CAUTIOUS", None)])
def test_plan_settings_allowed_level_pairs(pair):
    wanted = {"detection": pair[0]}
    if pair[1]:
        wanted["prevention"] = pair[1]

    to_send, _before, _after = pps.plan_settings("Linux", {"cloud_anti_malware": wanted}, {"CloudAntiMalware": {}})

    assert to_send == [{"id": "CloudAntiMalware", "value": wanted}]


def test_new_policy_values():
    values = pps.current_values("Windows", None)

    assert len(values) == len(pps.SETTINGS["Windows"])
    assert values["ForceASLR"] == {"enabled": False}
    assert values["CloudAntiMalware"] == {"detection": "DISABLED", "prevention": "DISABLED"}
    assert values["CloudBasedAnomalousProcessExecution"] == {"detection": "DISABLED"}


def test_current_values_of_a_policy():
    stored = policy({"NextGenAV": {"enabled": True}, "CloudAntiMalware": None})
    stored["prevention_settings"].append(None)
    stored["prevention_settings"].append({"settings": [None, {"value": {}}]})

    assert pps.current_values("Linux", stored) == {"NextGenAV": {"enabled": True}, "CloudAntiMalware": {}}


# missing_on_policy and not_applied


def test_missing_on_policy():
    checked = {"quarantine": True, "sensor_tampering_protection": True, "cloud_anti_malware": {"detection": "MODERATE"}}
    stored = policy({"NextGenAV": {"enabled": False}})

    assert pps.missing_on_policy("Linux", checked, stored) == ["cloud_anti_malware", "sensor_tampering_protection"]
    assert pps.missing_on_policy("Linux", {"quarantine": True}, stored) == []


def test_not_applied():
    sent = [
        {"id": "NextGenAV", "value": {"enabled": True}},
        {"id": "CloudAntiMalware", "value": {"detection": "AGGRESSIVE"}},
        {"id": "SensorTamperingProtection", "value": {"enabled": False}},
    ]
    stored = policy({
        "NextGenAV": {"enabled": True, "configured": False},
        "CloudAntiMalware": {"detection": "MODERATE", "prevention": "CAUTIOUS"},
    })

    assert pps.not_applied("Linux", sent, stored) == ["cloud_anti_malware", "sensor_tampering_protection"]
    assert pps.not_applied("Linux", sent[:1], stored) == []
    assert pps.not_applied("Linux", sent[:1], None) == ["quarantine"]
    assert pps.not_applied("Linux", [], None) == []
