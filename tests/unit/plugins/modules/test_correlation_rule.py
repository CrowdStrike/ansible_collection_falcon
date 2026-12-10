# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.modules import correlation_rule

NAME = "ansible-unit-fixture-a"
RULE_ID = "00000000000000000000000000000002"
CUSTOMER_ID = "00000000000000000000000000000001"
SEARCH = {"filter": "#event_simpleName=ProcessRollup2", "lookback": "5m", "outcome": "detection"}
OPERATION = {"schedule": {"definition": "*/5 * * * *"}}
# The arguments that match the recorded rule.
MATCHING = {
    "name": NAME,
    "description": "Fixture rule",
    "severity": 30,
    "status": "inactive",
    "search": SEARCH,
    "operation": OPERATION,
}


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches correlation_rule with recorded responses.

    The module builds a CorrelationRules and a SensorDownload client; both
    come from the same FakeService. A case is a fixture name or a response.
    """

    def make(**responses):
        responses.setdefault("get_sensor_installer_ccid", ["ccid"])
        return falcon_api(
            correlation_rule,
            {
                method: [
                    fixture("correlation_rule/" + case) if isinstance(case, str) else case
                    for case in cases
                ]
                for method, cases in responses.items()
            },
        )

    return make


def methods(service):
    return [method for method, _kwargs in service.calls]


def warning_text(result):
    # ansible-core 2.19+ returns warnings as dicts, 2.20 nests the text.
    return " ".join(
        w if isinstance(w, str) else w.get("msg", w.get("event", {}).get("msg", ""))
        for w in result.get("warnings", [])
    )


def test_present_creates_missing_rule(api, run_module):
    service = api(get_rules_combined=["query_by_name_missing"], create_rule=["create"])

    result = run_module(correlation_rule, MATCHING)

    assert result["changed"] is True
    assert result["correlation_rule"]["rule_id"] == RULE_ID
    assert service.called("get_rules_combined") == [{"filter": "name:'%s'" % NAME, "limit": 500, "offset": 0}]
    # The customer ID is the CCID without its checksum, in lowercase.
    assert service.called("create_rule") == [dict(MATCHING, customer_id=CUSTOMER_ID)]


def test_present_matching_rule_is_not_changed(api, run_module):
    # The API adds search keys such as execution_mode; only the keys in the
    # task are compared.
    service = api(get_rules_combined=["query_by_name"])

    result = run_module(correlation_rule, MATCHING)

    assert result["changed"] is False
    assert methods(service) == ["get_sensor_installer_ccid", "get_rules_combined"]


def test_present_rule_in_transition_is_not_updated(api, run_module):
    # The API refuses updates while a rule is 'creating', so the module
    # leaves it alone even when the task asks for a change.
    service = api(get_rules_combined=["query_by_name_creating"])

    result = run_module(correlation_rule, dict(MATCHING, description="changed"))

    assert result["changed"] is False
    assert "update_rule" not in methods(service)


def test_present_updates_changed_description(api, run_module):
    service = api(
        get_rules_combined=["query_by_name"],
        update_rule=["update_description"],
        get_rules=["get_after_update"],
    )

    result = run_module(correlation_rule, {"name": NAME, "description": "Fixture rule, updated"})

    assert result["changed"] is True
    assert result["correlation_rule"]["description"] == "Fixture rule, updated"
    assert service.called("update_rule") == [
        {"id": RULE_ID, "customer_id": CUSTOMER_ID, "name": NAME, "description": "Fixture rule, updated"}
    ]


def test_present_update_with_publish_does_not_fail(api, run_module):
    # update_rule publishes the new version, and publish_rule_version would
    # return 409 "version is already published" (the recorded publish case).
    service = api(
        get_rules_combined=["query_by_name"],
        update_rule=["update_description"],
        get_rules=["get_after_update"],
        get_latest_rule_versions=["latest_versions_after_update"],
        publish_rule_version=["publish"],
    )

    result = run_module(
        correlation_rule, {"name": NAME, "description": "Fixture rule, updated", "publish": True}
    )

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert service.called("get_latest_rule_versions") == [{"rule_ids": [RULE_ID]}]
    assert "publish_rule_version" not in methods(service)


def test_present_create_with_publish_skips_published_version(api, run_module):
    # create_rule also returns a version that is already published.
    service = api(
        get_rules_combined=["query_by_name_missing"],
        create_rule=["create"],
        get_latest_rule_versions=["latest_versions"],
        publish_rule_version=["publish"],
    )

    result = run_module(correlation_rule, dict(MATCHING, publish=True))

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert service.called("get_latest_rule_versions") == [{"rule_ids": [RULE_ID]}]
    assert "publish_rule_version" not in methods(service)


def test_present_create_with_publish_publishes_unpublished_version(api, fixture, run_module):
    # The recorder only gets published versions, so both responses are
    # recorded responses, changed: the version has another state
    # ("unpublished" is not a recorded value), and the 409 publish response
    # is a 200 with no errors.
    versions = copy.deepcopy(fixture("correlation_rule/latest_versions"))
    versions["body"]["resources"][0]["state"] = "unpublished"
    published = copy.deepcopy(fixture("correlation_rule/publish"))
    published["status_code"] = 200
    published["body"]["errors"] = []
    service = api(
        get_rules_combined=["query_by_name_missing"],
        create_rule=["create"],
        get_latest_rule_versions=[versions],
        publish_rule_version=[published],
    )

    result = run_module(correlation_rule, dict(MATCHING, publish=True))

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert service.called("publish_rule_version") == [{"id": versions["body"]["resources"][0]["id"]}]


def test_present_by_id_that_does_not_exist_fails(api, run_module):
    api(get_rules=["get_missing"])

    result = run_module(correlation_rule, {"rule_id": RULE_ID})

    assert result["failed"] is True
    assert result["msg"] == "Correlation rule with ID '%s' not found" % RULE_ID


def test_customer_id_lookup_failure_fails(api, fixture, run_module):
    # The recorder's API client has the Sensor Download scope, so it cannot
    # record a CCID error: change a copy of a recorded response.
    response = copy.deepcopy(fixture("correlation_rule/ccid"))
    del response["method"]
    response["status_code"] = 403
    response["body"]["resources"] = []
    response["body"]["errors"] = [{"code": 403, "message": "access denied, scope not permitted"}]
    api(get_sensor_installer_ccid=[response])

    result = run_module(correlation_rule, MATCHING)

    assert result["failed"] is True
    assert result["msg"] == "Failed to resolve customer ID (CID) from API"


def test_absent_deletes_existing_rule(api, run_module):
    service = api(get_rules_combined=["query_by_name"], delete_rules=["delete"])

    result = run_module(correlation_rule, {"name": NAME, "state": "absent"})

    assert result["changed"] is True
    assert service.called("delete_rules") == [{"ids": [RULE_ID]}]
    # Deleting does not need the customer ID.
    assert "get_sensor_installer_ccid" not in methods(service)


def test_absent_rule_in_transition_fails_with_clear_message(api, run_module):
    service = api(get_rules_combined=["query_by_name_creating"], delete_rules=["delete_in_transition"])

    result = run_module(correlation_rule, {"name": NAME, "state": "absent"})

    assert result["failed"] is True
    assert result["changed"] is False
    # The API returns 409 "cannot delete unpublished version while rule is
    # in transition state".
    assert result["msg"] == (
        "Correlation rule '%s' (%s) is in the 'creating' status. The API cannot "
        "delete a rule until it leaves this status, which for a new rule can take "
        "about 40 minutes. Run the task again later." % (NAME, RULE_ID)
    )
    assert service.called("delete_rules") == [{"ids": [RULE_ID]}]


def test_absent_409_for_rule_not_in_transition_fails_with_api_message(api, run_module):
    # The rule can leave its transition status after the lookup; then the
    # module gives the message from the API.
    api(get_rules_combined=["query_by_name"], delete_rules=["delete_in_transition"])

    result = run_module(correlation_rule, {"name": NAME, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "cannot delete unpublished version while rule is in transition state"


def test_absent_missing_rule_is_not_changed(api, run_module):
    service = api(get_rules_combined=["query_by_name_missing"])

    result = run_module(correlation_rule, {"name": NAME, "state": "absent"})

    assert result["changed"] is False
    assert "delete_rules" not in methods(service)


def test_check_mode_predicts_create_without_creating(api, run_module):
    service = api(get_rules_combined=["query_by_name_missing"])

    result = run_module(correlation_rule, dict(MATCHING, publish=True), check_mode=True)

    assert result["changed"] is True
    assert methods(service) == ["get_sensor_installer_ccid", "get_rules_combined"]


def test_check_mode_matching_rule_is_not_changed(api, run_module):
    service = api(get_rules_combined=["query_by_name"])

    result = run_module(correlation_rule, MATCHING, check_mode=True)

    assert result["changed"] is False
    assert result["correlation_rule"]["rule_id"] == RULE_ID
    assert methods(service) == ["get_sensor_installer_ccid", "get_rules_combined"]


def test_check_mode_predicts_update_without_updating(api, run_module):
    service = api(get_rules_combined=["query_by_name"])

    result = run_module(
        correlation_rule,
        {"name": NAME, "description": "Fixture rule, updated", "publish": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["correlation_rule"]["rule_id"] == RULE_ID
    assert methods(service) == ["get_sensor_installer_ccid", "get_rules_combined"]


def test_check_mode_rule_in_transition_is_not_changed(api, run_module):
    # A real run does not update a rule in transition, so check mode does not
    # predict a change.
    service = api(get_rules_combined=["query_by_name_creating"])

    result = run_module(correlation_rule, dict(MATCHING, description="changed"), check_mode=True)

    assert result["changed"] is False
    assert "update_rule" not in methods(service)


def test_check_mode_by_id_that_does_not_exist_fails(api, run_module):
    api(get_rules=["get_missing"])

    result = run_module(correlation_rule, {"rule_id": RULE_ID}, check_mode=True)

    assert result["failed"] is True
    assert result["msg"] == "Correlation rule with ID '%s' not found" % RULE_ID


def test_check_mode_predicts_delete_without_deleting(api, run_module):
    service = api(get_rules=["get_one"])

    result = run_module(correlation_rule, {"rule_id": RULE_ID, "state": "absent"}, check_mode=True)

    assert result["changed"] is True
    assert methods(service) == ["get_rules"]
    assert warning_text(result) == ""


def test_check_mode_delete_of_rule_in_transition_warns(api, run_module):
    service = api(get_rules_combined=["query_by_name_creating"])

    result = run_module(correlation_rule, {"name": NAME, "state": "absent"}, check_mode=True)

    assert result["changed"] is True
    assert "delete_rules" not in methods(service)
    assert "is in the 'creating' status" in warning_text(result)


def test_check_mode_delete_of_missing_rule_is_not_changed(api, run_module):
    service = api(get_rules_combined=["query_by_name_missing"])

    result = run_module(correlation_rule, {"name": NAME, "state": "absent"}, check_mode=True)

    assert result["changed"] is False
    assert methods(service) == ["get_rules_combined"]


@pytest.mark.parametrize("state", ["present", "absent"])
def test_name_or_rule_id_is_required(api, run_module, state):
    service = api()

    result = run_module(correlation_rule, {"state": state})

    assert result["failed"] is True
    assert "Either" in result["msg"]
    assert service.calls == []


DIFF_BEFORE = {
    "name": NAME,
    "description": "Fixture rule",
    "severity": 30,
    "status": "inactive",
    "tactic": "",
    "technique": "",
    "search": {
        "execution_mode": "scheduled",
        "filter": "#event_simpleName=ProcessRollup2",
        "lookback": "5m",
        "outcome": "detection",
        "trigger_mode": "",
        "use_ingest_time": False,
    },
    "operation": {"schedule": {"definition": "*/5 * * * *"}, "start_on": "2026-11-09T22:02:40.560360673Z"},
}


def test_check_mode_diff_shows_update(api, run_module):
    service = api(get_rules_combined=["query_by_name"])

    result = run_module(
        correlation_rule,
        {"name": NAME, "description": "Fixture rule, updated", "search": {"lookback": "10m"}, "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["diff"]["before"] == DIFF_BEFORE
    assert result["diff"]["after"] == dict(
        DIFF_BEFORE,
        description="Fixture rule, updated",
        search=dict(DIFF_BEFORE["search"], lookback="10m"),
    )
    assert methods(service) == ["get_sensor_installer_ccid", "get_rules_combined"]


def test_check_mode_diff_shows_create(api, run_module):
    api(get_rules_combined=["query_by_name_missing"])

    result = run_module(correlation_rule, dict(MATCHING, _ansible_diff=True), check_mode=True)

    assert result["diff"] == {"before": {}, "after": MATCHING}


def test_check_mode_diff_shows_delete(api, run_module):
    api(get_rules_combined=["query_by_name"])

    result = run_module(correlation_rule, {"name": NAME, "state": "absent", "_ansible_diff": True}, check_mode=True)

    assert result["diff"] == {"before": DIFF_BEFORE, "after": {}}


def test_matching_rule_has_no_diff(api, run_module):
    api(get_rules_combined=["query_by_name"])

    result = run_module(correlation_rule, dict(MATCHING, _ansible_diff=True))

    assert result["changed"] is False
    assert "diff" not in result


def test_no_diff_without_diff_mode(api, run_module):
    api(get_rules_combined=["query_by_name"])

    result = run_module(correlation_rule, {"name": NAME, "state": "absent"}, check_mode=True)

    assert result["changed"] is True
    assert "diff" not in result
