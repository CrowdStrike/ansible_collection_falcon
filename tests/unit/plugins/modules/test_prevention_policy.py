# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.modules import prevention_policy

# The policy that record_prevention_policy() made for the prevention_policy cases.
NAME = "ansible-unit-fixture-crud"
# The fake ID that the Sanitizer gave it.
POLICY_ID = "00000000000000000000000000000007"
# The ID that does not exist ("f" * 32 in the recorder), after sanitizing.
MISSING_ID = "00000000000000000000000000000005"
FQL = "name:~'%s'+platform_name:'Linux'" % NAME
UPDATED = "Updated fixture policy"


def load_policy_responses(fixture, responses):
    """Return the PreventionPolicy responses, with query_own_cid after the name search.

    A name search that finds a policy is followed by the search with no
    filter that gives the CID of the credentials (find_own_cid). A test that
    needs another answer for it gives a second query_combined_policies case.
    """
    responses = dict(responses)
    if len(responses.get("query_combined_policies") or []) == 1:
        responses["query_combined_policies"] = list(responses["query_combined_policies"]) + ["query_own_cid"]
    return {
        method: [case if isinstance(case, (dict, Exception)) else fixture("prevention_policy/" + case) for case in cases]
        for method, cases in responses.items()
    }


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches prevention_policy with recorded responses."""

    def make(**responses):
        return falcon_api(prevention_policy, load_policy_responses(fixture, responses))

    return make


def by_name(**kwargs):
    return dict({"name": NAME, "platform_name": "Linux"}, **kwargs)


def search_call(name=NAME, platform="Linux"):
    return ("query_combined_policies", {"filter": "name:~'%s'+platform_name:'%s'" % (name, platform), "limit": 5000})


# The search with no filter that gives the CID of the credentials, after a name search that finds a policy.
OWN_CID_CALL = ("query_combined_policies", {"limit": 5000})


def get_call(policy_id=POLICY_ID):
    return ("get_policies", {"ids": [policy_id]})


def action_call(action):
    return ("perform_policies_action", {"action_name": action, "ids": [POLICY_ID]})


def update_call(description):
    return ("update_policies", {"body": {"resources": [{"id": POLICY_ID, "description": description}]}})


def create_call(**extra):
    return ("create_policies", {"body": {"resources": [dict({"name": NAME, "platform_name": "Linux"}, **extra)]}})


# Argument validation


@pytest.mark.parametrize("key", ["name", "policy_id"])
def test_empty_name_or_id_fails_before_any_call(api, run_module, key):
    service = api()
    args = {"policy_id": ""} if key == "policy_id" else {"name": "", "platform_name": "Linux"}

    result = run_module(prevention_policy, args)

    assert result["failed"] is True
    assert result["msg"] == "Parameter '%s' must not be empty" % key
    assert service.calls == []


def test_name_without_platform_fails(api, run_module):
    service = api()

    result = run_module(prevention_policy, {"name": NAME})

    assert result["failed"] is True
    assert result["msg"] == "missing parameter(s) required by 'name': platform_name"
    assert service.calls == []


# Create


def test_present_creates_missing_policy(api, run_module):
    service = api(
        query_combined_policies=["query_by_exact_name_missing"],
        create_policies=["create"],
        get_policies=["get_disabled"],
    )

    result = run_module(prevention_policy, by_name(description="Fixture policy", _ansible_diff=True))

    assert result["changed"] is True
    assert result["prevention_policy"]["id"] == POLICY_ID
    assert result["diff"] == {
        "before": {},
        "after": {"name": NAME, "platform_name": "Linux", "description": "Fixture policy", "enabled": False},
    }
    assert service.calls == [search_call(), create_call(description="Fixture policy"), get_call()]


def test_present_creates_and_enables_policy(api, run_module):
    service = api(
        query_combined_policies=["query_by_exact_name_missing"],
        create_policies=["create"],
        perform_policies_action=["enable"],
        get_policies=["get_enabled"],
    )

    result = run_module(prevention_policy, by_name(enabled=True))

    assert result["changed"] is True
    assert result["prevention_policy"]["enabled"] is True
    assert "diff" not in result
    assert service.calls == [search_call(), create_call(), action_call("enable"), get_call()]


def test_check_mode_predicts_create_without_writing(api, run_module):
    service = api(query_combined_policies=["query_by_exact_name_missing"])

    result = run_module(prevention_policy, by_name(enabled=True), check_mode=True)

    assert result["changed"] is True
    assert result["prevention_policy"] == {"name": NAME, "platform_name": "Linux", "enabled": True}
    assert service.calls == [search_call()]


def test_create_error_fails_with_api_message(api, run_module):
    service = api(
        query_combined_policies=["query_by_exact_name_missing"],
        create_policies=["create_duplicate"],
    )

    result = run_module(prevention_policy, by_name())

    assert result["failed"] is True
    assert result["msg"] == "Duplicate policy name ansible-unit-fixture-crud for Linux platform."
    assert service.calls == [search_call(), create_call()]


# Update and idempotence


def test_present_with_same_values_makes_no_write(api, run_module):
    service = api(query_combined_policies=["query_by_exact_name"])

    result = run_module(prevention_policy, by_name(description="Fixture policy", enabled=False))

    assert result["changed"] is False
    assert result["prevention_policy"]["id"] == POLICY_ID
    assert service.calls == [search_call(), OWN_CID_CALL]


def test_name_in_other_case_finds_policy(api, run_module):
    service = api(query_combined_policies=["query_by_exact_name"])

    result = run_module(prevention_policy, by_name(name=NAME.upper()))

    assert result["changed"] is False
    assert result["prevention_policy"]["name"] == NAME
    assert service.calls == [search_call(name=NAME.upper()), OWN_CID_CALL]


def test_name_with_quote_is_escaped(api, run_module):
    service = api(query_combined_policies=["query_by_exact_name_missing"])

    run_module(prevention_policy, by_name(name="it's\\x"), check_mode=True)

    assert service.calls == [search_call(name="it\\'s\\\\x")]


def test_present_updates_description(api, run_module):
    service = api(
        query_combined_policies=["query_by_exact_name"],
        update_policies=["update_description"],
        get_policies=["get_disabled"],
    )

    result = run_module(prevention_policy, by_name(description=UPDATED, _ansible_diff=True))

    assert result["changed"] is True
    assert result["prevention_policy"]["description"] == UPDATED
    assert result["diff"]["before"]["description"] == "Fixture policy"
    assert result["diff"]["after"]["description"] == UPDATED
    assert service.calls == [search_call(), OWN_CID_CALL, update_call(UPDATED), get_call()]


def test_present_clears_description(api, run_module):
    service = api(
        query_combined_policies=["query_by_exact_name"],
        update_policies=["update_description"],
        get_policies=["get_disabled"],
    )

    result = run_module(prevention_policy, by_name(description=""))

    assert result["changed"] is True
    assert service.calls == [search_call(), OWN_CID_CALL, update_call(""), get_call()]


def test_present_enables_policy(api, run_module):
    service = api(
        query_combined_policies=["query_by_exact_name"],
        perform_policies_action=["enable"],
        get_policies=["get_enabled"],
    )

    result = run_module(prevention_policy, by_name(enabled=True))

    assert result["changed"] is True
    assert result["prevention_policy"]["enabled"] is True
    assert service.calls == [search_call(), OWN_CID_CALL, action_call("enable"), get_call()]


def test_present_by_id_disables_policy(api, run_module):
    service = api(get_policies=["get_enabled", "get_disabled"], perform_policies_action=["disable"])

    result = run_module(prevention_policy, {"policy_id": POLICY_ID, "enabled": False})

    assert result["changed"] is True
    assert result["prevention_policy"]["enabled"] is False
    assert service.calls == [get_call(), action_call("disable"), get_call()]


def test_check_mode_predicts_update_without_writing(api, run_module):
    service = api(query_combined_policies=["query_by_exact_name"])

    result = run_module(prevention_policy, by_name(description=UPDATED, enabled=True, _ansible_diff=True), check_mode=True)

    assert result["changed"] is True
    assert result["diff"]["after"]["description"] == UPDATED
    assert result["diff"]["after"]["enabled"] is True
    assert service.calls == [search_call(), OWN_CID_CALL]


def test_update_error_fails_with_api_message(api, run_module):
    service = api(
        query_combined_policies=["query_by_exact_name"],
        update_policies=["update_missing"],
    )

    result = run_module(prevention_policy, by_name(description=UPDATED))

    assert result["failed"] is True
    assert result["msg"] == "Policy %s not found for update." % MISSING_ID
    assert service.calls == [search_call(), OWN_CID_CALL, update_call(UPDATED)]


# Lookup


def test_present_by_id_not_found_fails(api, run_module):
    service = api(get_policies=["get_missing"])

    result = run_module(prevention_policy, {"policy_id": MISSING_ID})

    assert result["failed"] is True
    assert result["msg"] == "Prevention policy not found: %s" % MISSING_ID
    assert service.calls == [get_call(MISSING_ID)]


def test_policy_id_is_sent_in_lower_case(api, run_module):
    """The Sanitizer writes digit-only IDs, so this sends an upper-case ID with letters."""
    service = api(get_policies=["get_missing"])

    run_module(prevention_policy, {"policy_id": "ABCDEF1234567890ABCDEF1234567890", "state": "absent"})

    assert service.calls == [get_call("abcdef1234567890abcdef1234567890")]


def test_two_policies_with_the_name_fail(api, run_module, fixture):
    """Two exact matches on one platform fail.

    The recorder cannot record this: the API does not allow two policies with
    the same name on one platform. The copy adds a second policy with another
    ID and the name in another case.
    """
    response = copy.deepcopy(fixture("prevention_policy/query_by_exact_name"))
    other = copy.deepcopy(response["body"]["resources"][0])
    other["id"] = "abcdef1234567890abcdef1234567890"
    other["name"] = NAME.upper()
    response["body"]["resources"].append(other)
    service = api(query_combined_policies=[response])

    result = run_module(prevention_policy, by_name())

    assert result["failed"] is True
    assert result["msg"] == "More than one prevention policy is named '%s' on Linux" % NAME
    assert service.calls == [search_call(), OWN_CID_CALL]


def test_policy_on_other_platform_is_not_a_match(api, run_module, fixture):
    """A search result on another platform is not a match.

    The search filters on platform_name, so the tenant does not return such a
    result. The copy changes the platform of the recorded policy to check
    that the module does not depend on the filter alone.
    """
    response = copy.deepcopy(fixture("prevention_policy/query_by_exact_name"))
    response["body"]["resources"][0]["platform_name"] = "Windows"
    service = api(query_combined_policies=[response])

    result = run_module(prevention_policy, by_name(), check_mode=True)

    assert result["changed"] is True
    assert result["prevention_policy"] == {"name": NAME, "platform_name": "Linux", "enabled": False}
    assert service.calls == [search_call()]


def test_search_error_fails_with_api_message(api, run_module):
    service = api(query_combined_policies=["query_bad_filter"])

    result = run_module(prevention_policy, by_name())

    assert result["failed"] is True
    assert result["msg"] == "Invalid filter expression supplied"
    assert service.calls == [search_call()]


def test_exception_fails_with_message(api, run_module):
    service = api(query_combined_policies=[Exception("boom")])

    result = run_module(prevention_policy, by_name())

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while managing the prevention policy: boom"
    assert service.calls == [search_call()]


# Delete


def test_absent_deletes_disabled_policy(api, run_module):
    service = api(query_combined_policies=["query_by_exact_name"], delete_policies=["delete"])

    result = run_module(prevention_policy, by_name(state="absent", _ansible_diff=True))

    assert result["changed"] is True
    assert result["diff"]["after"] == {}
    assert result["diff"]["before"]["name"] == NAME
    assert service.calls == [search_call(), OWN_CID_CALL, ("delete_policies", {"ids": [POLICY_ID]})]


def test_absent_disables_enabled_policy_before_delete(api, run_module):
    service = api(
        get_policies=["get_enabled"],
        perform_policies_action=["disable"],
        delete_policies=["delete"],
    )

    result = run_module(prevention_policy, {"policy_id": POLICY_ID, "state": "absent"})

    assert result["changed"] is True
    assert service.calls == [get_call(), action_call("disable"), ("delete_policies", {"ids": [POLICY_ID]})]


def test_absent_missing_policy_is_unchanged(api, run_module):
    service = api(query_combined_policies=["query_by_exact_name_missing"])

    result = run_module(prevention_policy, by_name(state="absent"))

    assert result["changed"] is False
    assert service.calls == [search_call()]


def test_absent_by_missing_id_is_unchanged(api, run_module):
    service = api(get_policies=["get_missing"])

    result = run_module(prevention_policy, {"policy_id": MISSING_ID, "state": "absent"})

    assert result["changed"] is False
    assert service.calls == [get_call(MISSING_ID)]


def test_check_mode_predicts_delete_without_writing(api, run_module):
    service = api(get_policies=["get_enabled"])

    result = run_module(prevention_policy, {"policy_id": POLICY_ID, "state": "absent"}, check_mode=True)

    assert result["changed"] is True
    assert service.calls == [get_call()]


def test_delete_of_enabled_policy_error_fails(api, run_module):
    # The recorded 400 of a delete before the disable, given here to the delete
    # after the disable to test the status check of the delete call.
    service = api(
        get_policies=["get_enabled"],
        perform_policies_action=["disable"],
        delete_policies=["delete_enabled"],
    )

    result = run_module(prevention_policy, {"policy_id": POLICY_ID, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "Policy ansible-unit-fixture-crud is enabled, cannot delete enabled policies"
    assert service.calls == [get_call(), action_call("disable"), ("delete_policies", {"ids": [POLICY_ID]})]


# Host groups

# The two static groups that record_prevention_policy() made, after sanitizing.
GROUP_1 = "00000000000000000000000000000008"
GROUP_2 = "00000000000000000000000000000009"


@pytest.fixture
def build_fakes(monkeypatch, falcon_api, fixture):
    """Return a function that gives each FalconPy class of the module its own FakeService.

    The patched authenticate picks the fake by the class name and keeps the
    names in order, so a test can assert which clients the module built.
    """

    def fake(responses, spec):
        # attr: a name that the module does not use, so that falcon_api does
        # not replace the authenticate that this fixture patches.
        return falcon_api(prevention_policy, responses, attr="_unit_test_" + spec.__name__, spec=spec)

    def load(responses):
        return {
            method: [case if isinstance(case, (dict, Exception)) else fixture("prevention_policy/" + case) for case in cases]
            for method, cases in responses.items()
        }

    def make(ioa=None, ccid=None, host_group=None, **policy_responses):
        fakes = {
            "PreventionPolicy": fake(load_policy_responses(fixture, policy_responses), prevention_policy.PreventionPolicy),
            "CustomIOA": fake(load(ioa or {}), prevention_policy.CustomIOA),
            "HostGroup": fake(load(host_group or {}), prevention_policy.HostGroup),
            "SensorDownload": fake(load(ccid or {}), prevention_policy.SensorDownload),
        }
        built = []

        def authenticate(module, service_class):
            built.append(service_class.__name__)
            return fakes[service_class.__name__]

        monkeypatch.setattr(prevention_policy, "authenticate", authenticate)
        return fakes, built

    return make


@pytest.fixture
def group_api(build_fakes):
    """Return a function that gives (PreventionPolicy fake, HostGroup fake, built class names)."""

    def make(host_group=None, group_search=None, **policy_responses):
        fakes, built = build_fakes(
            host_group={"get_host_groups": host_group or [], "query_combined_host_groups": group_search or []},
            **policy_responses,
        )
        return fakes["PreventionPolicy"], fakes["HostGroup"], built

    return make


def hg_call(*ids):
    return ("get_host_groups", {"ids": list(ids)})


def group_action_call(action, *ids):
    return (
        "perform_policies_action",
        {
            "action_name": "%s-host-group" % action,
            "ids": [POLICY_ID],
            "action_parameters": [{"name": "group_id", "value": group_id} for group_id in ids],
        },
    )


def test_host_groups_not_set_makes_no_group_call(group_api, run_module):
    policy, groups, built = group_api(query_combined_policies=["query_by_exact_name"])

    result = run_module(prevention_policy, by_name(purge_host_groups=True, _ansible_diff=True))

    assert result["changed"] is False
    assert built == ["PreventionPolicy"]
    assert groups.calls == []
    assert policy.calls == [search_call(), OWN_CID_CALL]


def test_present_adds_host_groups_on_update(group_api, run_module):
    policy, groups, built = group_api(
        host_group=["hg_get_found"],
        query_combined_policies=["query_by_exact_name"],
        perform_policies_action=["add_groups"],
        get_policies=["get_with_groups"],
    )

    result = run_module(prevention_policy, by_name(host_groups=[GROUP_2, GROUP_1], _ansible_diff=True))

    assert result["changed"] is True
    # The API does not sort the groups of a policy.
    assert sorted(g["id"] for g in result["prevention_policy"]["groups"]) == [GROUP_1, GROUP_2]
    assert result["diff"]["before"]["groups"] == []
    assert result["diff"]["after"]["groups"] == [GROUP_1, GROUP_2]
    assert built == ["PreventionPolicy", "HostGroup"]
    assert groups.calls == [hg_call(GROUP_1, GROUP_2)]
    assert policy.calls == [search_call(), OWN_CID_CALL, group_action_call("add", GROUP_1, GROUP_2), get_call()]


def test_present_adds_host_groups_after_create(group_api, run_module):
    policy, groups, _built = group_api(
        host_group=["hg_get_found"],
        query_combined_policies=["query_by_exact_name_missing"],
        create_policies=["create"],
        perform_policies_action=["add_groups"],
        get_policies=["get_with_groups"],
    )

    result = run_module(prevention_policy, by_name(host_groups=[GROUP_1, GROUP_2], _ansible_diff=True))

    assert result["changed"] is True
    assert result["diff"]["after"]["groups"] == [GROUP_1, GROUP_2]
    assert groups.calls == [hg_call(GROUP_1, GROUP_2)]
    assert policy.calls == [
        search_call(),
        create_call(),
        group_action_call("add", GROUP_1, GROUP_2),
        get_call(),
    ]


def test_purge_removes_only_current_members_not_wanted(group_api, run_module):
    policy, groups, built = group_api(
        get_policies=["get_with_groups", "get_after_remove"],
        perform_policies_action=["remove_group"],
    )

    result = run_module(
        prevention_policy,
        {"policy_id": POLICY_ID, "host_groups": [GROUP_2], "purge_host_groups": True, "_ansible_diff": True},
    )

    assert result["changed"] is True
    assert result["diff"]["before"]["groups"] == [GROUP_1, GROUP_2]
    assert result["diff"]["after"]["groups"] == [GROUP_2]
    # The module returns the policy that it read after the remove.
    assert [g["id"] for g in result["prevention_policy"]["groups"]] == [GROUP_2]
    # Nothing to add, so the module does not build a HostGroup client.
    assert built == ["PreventionPolicy"]
    assert groups.calls == []
    assert policy.calls == [get_call(), group_action_call("remove", GROUP_1), get_call()]


def test_purge_with_empty_list_removes_all_groups(group_api, run_module):
    policy, groups, _built = group_api(
        get_policies=["get_with_groups", "get_disabled"],
        perform_policies_action=["remove_group"],
    )

    result = run_module(
        prevention_policy,
        {"policy_id": POLICY_ID, "host_groups": [], "purge_host_groups": True, "_ansible_diff": True},
    )

    assert result["changed"] is True
    assert result["diff"]["after"]["groups"] == []
    assert groups.calls == []
    assert policy.calls == [get_call(), group_action_call("remove", GROUP_1, GROUP_2), get_call()]


def test_without_purge_extra_groups_stay(group_api, run_module):
    policy, groups, built = group_api(get_policies=["get_with_groups"])

    result = run_module(prevention_policy, {"policy_id": POLICY_ID, "host_groups": [GROUP_2]})

    assert result["changed"] is False
    assert built == ["PreventionPolicy"]
    assert groups.calls == []
    assert policy.calls == [get_call()]


def test_same_host_groups_make_no_write_and_no_group_call(group_api, run_module):
    policy, groups, built = group_api(get_policies=["get_with_groups"])

    result = run_module(
        prevention_policy,
        {"policy_id": POLICY_ID, "host_groups": [GROUP_1, GROUP_2], "purge_host_groups": True},
    )

    assert result["changed"] is False
    assert built == ["PreventionPolicy"]
    assert groups.calls == []
    assert policy.calls == [get_call()]


def test_check_mode_predicts_group_update_with_reads_only(group_api, run_module):
    policy, groups, _built = group_api(
        host_group=["hg_get_found"],
        query_combined_policies=["query_by_exact_name"],
    )

    result = run_module(
        prevention_policy, by_name(host_groups=[GROUP_1, GROUP_2], _ansible_diff=True), check_mode=True
    )

    assert result["changed"] is True
    assert result["diff"]["before"]["groups"] == []
    assert result["diff"]["after"]["groups"] == [GROUP_1, GROUP_2]
    assert groups.calls == [hg_call(GROUP_1, GROUP_2)]
    assert policy.calls == [search_call(), OWN_CID_CALL]


def test_check_mode_predicts_purge_with_reads_only(group_api, run_module):
    policy, groups, built = group_api(get_policies=["get_with_groups"])

    result = run_module(
        prevention_policy,
        {"policy_id": POLICY_ID, "host_groups": [GROUP_2], "purge_host_groups": True, "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["diff"]["before"]["groups"] == [GROUP_1, GROUP_2]
    assert result["diff"]["after"]["groups"] == [GROUP_2]
    assert built == ["PreventionPolicy"]
    assert groups.calls == []
    assert policy.calls == [get_call()]


def test_check_mode_predicts_create_with_groups_with_reads_only(group_api, run_module):
    policy, groups, _built = group_api(
        host_group=["hg_get_found"],
        query_combined_policies=["query_by_exact_name_missing"],
    )

    result = run_module(
        prevention_policy, by_name(host_groups=[GROUP_2, GROUP_1], _ansible_diff=True), check_mode=True
    )

    assert result["changed"] is True
    assert result["diff"] == {
        "before": {},
        "after": {"name": NAME, "platform_name": "Linux", "enabled": False, "groups": [GROUP_1, GROUP_2]},
    }
    assert result["prevention_policy"]["groups"] == [{"id": GROUP_1}, {"id": GROUP_2}]
    assert groups.calls == [hg_call(GROUP_1, GROUP_2)]
    assert policy.calls == [search_call()]


def test_upper_case_and_duplicate_ids_are_sent_once_in_lower_case(group_api, run_module):
    """The recorded IDs have only digits, so .lower() cannot change them.

    A hex ID with letters shows the case handling. Only the kwargs matter
    here; the recorded 200 responses are reused for the calls.
    """
    hex_id = "abcdef1234567890abcdef1234567890"
    policy, groups, _built = group_api(
        host_group=["hg_get_found"],
        query_combined_policies=["query_by_exact_name"],
        perform_policies_action=["add_groups"],
        get_policies=["get_with_groups"],
    )

    result = run_module(prevention_policy, by_name(host_groups=[hex_id.upper(), hex_id, GROUP_1, GROUP_1]))

    assert result["changed"] is True
    assert groups.calls == [hg_call(GROUP_1, hex_id)]
    assert policy.calls == [search_call(), OWN_CID_CALL, group_action_call("add", GROUP_1, hex_id), get_call()]


def test_empty_host_group_id_fails_before_any_call(group_api, run_module):
    policy, groups, built = group_api()

    result = run_module(prevention_policy, by_name(host_groups=[GROUP_1, ""]))

    assert result["failed"] is True
    assert result["msg"] == "Parameter 'host_groups' must not contain an empty ID"
    assert built == []
    assert policy.calls == []
    assert groups.calls == []


def test_missing_host_group_fails_before_any_write(group_api, run_module):
    policy, groups, _built = group_api(
        host_group=["hg_get_some_missing"],
        query_combined_policies=["query_by_exact_name"],
    )

    result = run_module(prevention_policy, by_name(host_groups=[GROUP_1, MISSING_ID]))

    assert result["failed"] is True
    assert result["msg"] == "Host groups not found: %s" % MISSING_ID
    assert groups.calls == [hg_call(MISSING_ID, GROUP_1)]
    assert policy.calls == [search_call(), OWN_CID_CALL]


def test_missing_host_group_fails_before_create(group_api, run_module):
    policy, groups, _built = group_api(
        host_group=["hg_get_all_missing"],
        query_combined_policies=["query_by_exact_name_missing"],
    )

    result = run_module(prevention_policy, by_name(host_groups=[MISSING_ID]))

    assert result["failed"] is True
    assert result["msg"] == "Host groups not found: %s" % MISSING_ID
    assert groups.calls == [hg_call(MISSING_ID)]
    assert policy.calls == [search_call()]


def test_host_group_check_error_fails_with_api_message(group_api, run_module):
    policy, groups, _built = group_api(
        host_group=["hg_get_bad_id"],
        query_combined_policies=["query_by_exact_name"],
    )

    result = run_module(prevention_policy, by_name(host_groups=[GROUP_1]))

    assert result["failed"] is True
    # The recorded 400 of the check: the module gives the API message.
    assert result["msg"] == "An item in query string parameter 'ids' has length 7, at least 32 expected"
    assert groups.calls == [hg_call(GROUP_1)]
    assert policy.calls == [search_call(), OWN_CID_CALL]


def test_add_host_groups_error_fails_with_api_message(group_api, run_module):
    policy, groups, _built = group_api(
        host_group=["hg_get_found"],
        query_combined_policies=["query_by_exact_name"],
        perform_policies_action=["add_groups_missing_policy"],
    )

    result = run_module(prevention_policy, by_name(host_groups=[GROUP_1]))

    assert result["failed"] is True
    assert result["msg"] == "Policy %s not found for update." % MISSING_ID
    assert groups.calls == [hg_call(GROUP_1)]
    assert policy.calls == [search_call(), OWN_CID_CALL, group_action_call("add", GROUP_1)]


def test_remove_host_groups_error_fails_with_api_message(group_api, run_module):
    policy, groups, _built = group_api(
        get_policies=["get_with_groups"],
        perform_policies_action=["remove_groups_missing_policy"],
    )

    result = run_module(
        prevention_policy, {"policy_id": POLICY_ID, "host_groups": [GROUP_2], "purge_host_groups": True}
    )

    assert result["failed"] is True
    assert result["msg"] == "Policy %s not found for update." % MISSING_ID
    assert groups.calls == []
    assert policy.calls == [get_call(), group_action_call("remove", GROUP_1)]


def test_absent_ignores_host_groups(group_api, run_module):
    policy, groups, built = group_api(get_policies=["get_disabled"], delete_policies=["delete"])

    result = run_module(
        prevention_policy,
        {"policy_id": POLICY_ID, "state": "absent", "host_groups": [GROUP_1], "_ansible_diff": True},
    )

    assert result["changed"] is True
    assert "groups" not in result["diff"]["before"]
    assert built == ["PreventionPolicy"]
    assert groups.calls == []
    assert policy.calls == [get_call(), ("delete_policies", {"ids": [POLICY_ID]})]


def test_host_group_ids_with_spaces_and_repeats_are_sent_once(group_api, run_module):
    policy, groups, built = group_api(
        host_group=["hg_get_found"],
        query_combined_policies=["query_by_exact_name"],
        perform_policies_action=["add_groups"],
        get_policies=["get_with_groups"],
    )

    result = run_module(prevention_policy, by_name(host_groups=[" %s " % GROUP_2, GROUP_1, GROUP_2]))

    assert result["changed"] is True
    assert groups.calls == [hg_call(GROUP_1, GROUP_2)]
    assert policy.calls == [search_call(), OWN_CID_CALL, group_action_call("add", GROUP_1, GROUP_2), get_call()]


# Host group names in host_groups

GROUP_NAME = "ansible-unit-fixture-pp-a"


def name_search_call(*names):
    return (
        "query_combined_host_groups",
        {"filter": "name:[%s]" % ",".join("'%s'" % name for name in names), "limit": 500, "offset": 0},
    )


def test_host_group_name_is_resolved_to_its_id(group_api, run_module):
    policy, groups, _built = group_api(
        group_search=["hg_search_by_name"],
        host_group=["hg_get_found"],
        query_combined_policies=["query_by_exact_name"],
        perform_policies_action=["add_groups"],
        get_policies=["get_with_groups"],
    )

    result = run_module(prevention_policy, by_name(host_groups=[GROUP_NAME.upper()]))

    assert result["changed"] is True
    assert groups.calls[0] == name_search_call(GROUP_NAME)
    assert groups.calls[1] == hg_call(GROUP_1)
    assert policy.calls == [search_call(), OWN_CID_CALL, group_action_call("add", GROUP_1), get_call()]


def test_host_group_names_and_ids_are_mixed(group_api, run_module):
    policy, groups, _built = group_api(
        group_search=["hg_search_by_name"],
        host_group=["hg_get_found"],
        query_combined_policies=["query_by_exact_name"],
        perform_policies_action=["add_groups"],
        get_policies=["get_with_groups"],
    )

    run_module(prevention_policy, by_name(host_groups=[GROUP_2.upper(), GROUP_NAME, GROUP_1]))

    # The name search has only the names, and an ID that is in the list twice counts once.
    assert groups.calls[0] == name_search_call(GROUP_NAME)
    assert policy.calls == [search_call(), OWN_CID_CALL, group_action_call("add", GROUP_1, GROUP_2), get_call()]


def test_host_group_name_not_found_fails_before_any_change(group_api, run_module):
    policy, groups, _built = group_api(group_search=["hg_search_by_name"])

    result = run_module(prevention_policy, by_name(host_groups=[GROUP_NAME, "pp-missing", "Other Group"]))

    assert result["failed"] is True
    assert result["msg"] == "Host groups not found: pp-missing, Other Group"
    assert groups.calls == [name_search_call(GROUP_NAME, "pp-missing", "other group")]
    assert policy.calls == []


def test_host_group_ids_do_not_search_names(group_api, run_module):
    policy, groups, _built = group_api(
        host_group=["hg_get_found"],
        query_combined_policies=["query_by_exact_name"],
        perform_policies_action=["add_groups"],
        get_policies=["get_with_groups"],
    )

    run_module(prevention_policy, by_name(host_groups=[GROUP_1, GROUP_2]))

    assert [method for method, _kwargs in groups.calls] == ["get_host_groups"]


def test_host_group_names_are_not_resolved_for_absent(group_api, run_module):
    policy, groups, _built = group_api(query_combined_policies=["query_by_exact_name_missing"])

    result = run_module(prevention_policy, by_name(state="absent", host_groups=["Some Group"]))

    assert result["changed"] is False
    assert groups.calls == []


# prevention_settings, ioa_rule_groups and the platform_default policy

# The policies that record_prevention_policy_settings() made, after sanitizing.
SET_NAME = "ansible-unit-fixture-settings"
SET_ID = "00000000000000000000000000000010"
WIN_NAME = "ansible-unit-fixture-settings-windows"
WIN_ID = "00000000000000000000000000000011"
WL_NAME = "ansible-unit-fixture-settings-wl"
# Its IOA rule groups: two Linux groups, a Windows group, a deleted Linux group.
IOA_LIN = "00000000000000000000000000000013"
IOA_LIN2 = "00000000000000000000000000000014"
IOA_WIN = "00000000000000000000000000000015"
IOA_DEL = "00000000000000000000000000000016"
IOA_PREFIX = "ansible-unit-fixture-ppioa-"
# The Mac platform_default policy that the recorder only read.
DEFAULT_ID = "00000000000000000000000000000019"
DEFAULT_DESCRIPTION = "managed by terraform"


@pytest.fixture
def services(build_fakes):
    """Return a function that gives (PreventionPolicy fake, CustomIOA fake, built class names)."""

    def make(**responses):
        fakes, built = build_fakes(**responses)
        return fakes["PreventionPolicy"], fakes["CustomIOA"], built

    return make


def set_search_call(name=SET_NAME, platform="Linux"):
    return search_call(name=name, platform=platform)


def set_get_call(policy_id=SET_ID):
    return ("get_policies", {"ids": [policy_id]})


def settings_update_call(policy_id, settings, description=None):
    resource = {"id": policy_id}
    if description is not None:
        resource["description"] = description
    resource["settings"] = settings
    return ("update_policies", {"body": {"resources": [resource]}})


def ioa_action_call(action, *ids, policy_id=SET_ID):
    return (
        "perform_policies_action",
        {
            "action_name": "%s-rule-group" % action,
            "ids": [policy_id],
            "action_parameters": [{"name": "rule_group_id", "value": group_id} for group_id in ids],
        },
    )


def ioa_get_call(*ids):
    return ("get_rule_groups", {"ids": list(ids)})


def ioa_search_call(name, platform="linux"):
    return (
        "query_rule_groups_full",
        {"filter": "name:'%s'+platform:'%s'" % (name, platform), "limit": 500, "offset": 0},
    )


def set_by_name(**kwargs):
    return dict({"name": SET_NAME, "platform_name": "Linux"}, **kwargs)


def by_set_id(**kwargs):
    return dict({"policy_id": SET_ID}, **kwargs)


def setting(response, setting_id):
    """Return the stored setting with this ID of the first policy of a response."""
    for category in response["body"]["resources"][0]["prevention_settings"]:
        for item in category["settings"]:
            if item["id"] == setting_id:
                return item
    raise KeyError(setting_id)


STP = "SensorTamperingProtection"
CAM = "CloudAntiMalware"


# prevention_settings: create, update, idempotence


def test_create_with_settings_sends_them_in_the_create(services, run_module):
    policy, ioa, built = services(
        query_combined_policies=["query_by_exact_name_missing"],
        create_policies=["set_create"],
        get_policies=["set_get"],
    )
    settings = {"sensor_tampering_protection": True, "cloud_anti_malware": {"detection": "moderate", "prevention": "Cautious"}}

    result = run_module(
        prevention_policy,
        set_by_name(description="Fixture policy", prevention_settings=settings, _ansible_diff=True),
    )

    assert result["changed"] is True
    assert result["prevention_policy"]["id"] == SET_ID
    assert result["diff"] == {
        "before": {},
        "after": {
            "name": SET_NAME,
            "platform_name": "Linux",
            "description": "Fixture policy",
            "enabled": False,
            "prevention_settings": {
                "cloud_anti_malware": {"detection": "MODERATE", "prevention": "CAUTIOUS"},
                "sensor_tampering_protection": True,
            },
        },
    }
    assert policy.calls == [
        set_search_call(),
        (
            "create_policies",
            {"body": {"resources": [{
                "name": SET_NAME,
                "platform_name": "Linux",
                "description": "Fixture policy",
                "settings": [
                    {"id": CAM, "value": {"detection": "MODERATE", "prevention": "CAUTIOUS"}},
                    {"id": STP, "value": {"enabled": True}},
                ],
            }]}},
        ),
        set_get_call(),
    ]
    assert built == ["PreventionPolicy"]
    assert ioa.calls == []


def test_create_sends_settings_that_equal_the_assumed_new_policy_values(services, run_module):
    """A create sends every wanted setting: the values of a new policy differ by platform."""
    policy, _ioa, _built = services(
        query_combined_policies=["query_by_exact_name_missing"],
        create_policies=["set_create"],
        get_policies=["set_get"],
    )

    result = run_module(prevention_policy, set_by_name(prevention_settings={"quarantine": False}))

    assert result["changed"] is True
    assert policy.calls[1] == (
        "create_policies",
        {"body": {"resources": [{
            "name": SET_NAME, "platform_name": "Linux",
            "settings": [{"id": "NextGenAV", "value": {"enabled": False}}],
        }]}},
    )


def create_call_for(name, platform="Linux"):
    return ("create_policies", {"body": {"resources": [{"name": name, "platform_name": platform}]}})


def test_check_mode_predicts_create_with_settings_without_writing(services, run_module):
    policy, _ioa, _built = services(query_combined_policies=["query_by_exact_name_missing"])

    result = run_module(
        prevention_policy, set_by_name(prevention_settings={"sensor_tampering_protection": True}), check_mode=True
    )

    assert result["changed"] is True
    assert policy.calls == [set_search_call()]


def test_create_level_order_uses_new_policy_levels_and_fails_before_create(services, run_module):
    policy, _ioa, _built = services(query_combined_policies=["query_by_exact_name_missing"])

    result = run_module(prevention_policy, set_by_name(prevention_settings={"cloud_anti_malware": {"prevention": "CAUTIOUS"}}))

    assert result["failed"] is True
    assert result["msg"] == (
        "Prevention setting 'cloud_anti_malware': CAUTIOUS prevention is more restrictive than DISABLED detection"
    )
    assert policy.calls == [set_search_call()]


def test_update_settings_and_description_in_one_call(services, run_module):
    policy, ioa, built = services(
        query_combined_policies=["set_query_by_name"],
        update_policies=["set_update"],
        get_policies=["set_get_after_update"],
    )

    result = run_module(
        prevention_policy,
        set_by_name(
            description=UPDATED,
            prevention_settings={"sensor_tampering_protection": False, "cloud_anti_malware": {"detection": "aggressive"}},
            _ansible_diff=True,
        ),
    )

    assert result["changed"] is True
    assert result["prevention_policy"]["description"] == UPDATED
    assert result["diff"] == {
        "before": {
            "name": SET_NAME,
            "platform_name": "Linux",
            "description": "Fixture policy",
            "enabled": False,
            "prevention_settings": {
                "cloud_anti_malware": {"detection": "MODERATE", "prevention": "CAUTIOUS"},
                "sensor_tampering_protection": True,
            },
        },
        "after": {
            "name": SET_NAME,
            "platform_name": "Linux",
            "description": UPDATED,
            "enabled": False,
            "prevention_settings": {
                "cloud_anti_malware": {"detection": "AGGRESSIVE", "prevention": "CAUTIOUS"},
                "sensor_tampering_protection": False,
            },
        },
    }
    # One update with the description and only the slider key that the user set; never the name.
    assert policy.calls == [
        set_search_call(), OWN_CID_CALL,
        settings_update_call(
            SET_ID,
            [{"id": CAM, "value": {"detection": "AGGRESSIVE"}}, {"id": STP, "value": {"enabled": False}}],
            description=UPDATED,
        ),
        set_get_call(),
    ]
    assert built == ["PreventionPolicy"]
    assert ioa.calls == []


def test_update_sends_only_the_settings_that_differ(services, run_module):
    policy, _ioa, _built = services(
        get_policies=["set_get", "set_get_after_update"],
        update_policies=["set_update"],
    )

    result = run_module(
        prevention_policy,
        by_set_id(prevention_settings={
            "sensor_tampering_protection": True,
            "cloud_anti_malware": {"detection": "AGGRESSIVE", "prevention": "CAUTIOUS"},
        }),
    )

    # sensor_tampering_protection is already true, so only the slider is sent.
    assert result["changed"] is True
    assert policy.calls == [
        set_get_call(),
        settings_update_call(SET_ID, [{"id": CAM, "value": {"detection": "AGGRESSIVE", "prevention": "CAUTIOUS"}}]),
        set_get_call(),
    ]


def test_same_settings_make_no_write(services, run_module):
    policy, ioa, built = services(get_policies=["set_get_after_update"])

    result = run_module(
        prevention_policy,
        by_set_id(
            description=UPDATED,
            prevention_settings={
                "sensor_tampering_protection": "no",
                "cloud_anti_malware": {"detection": "AGGRESSIVE", "prevention": "cautious"},
                "sensor_anti_malware": {"prevention": "DISABLED"},
            },
        ),
    )

    assert result["changed"] is False
    assert policy.calls == [set_get_call()]
    assert built == ["PreventionPolicy"]
    assert ioa.calls == []


def test_empty_settings_dict_makes_no_write(services, run_module):
    policy, _ioa, _built = services(get_policies=["set_get_after_update"])

    result = run_module(prevention_policy, by_set_id(prevention_settings={}, _ansible_diff=True))

    assert result["changed"] is False
    assert "diff" not in result
    assert policy.calls == [set_get_call()]


def test_stored_empty_toggle_counts_as_different(services, run_module, fixture):
    """A stored toggle value of {} (a wrong-shape write corrupts it so) differs from false.

    The recorder does not write a wrong shape, so the copy empties the
    stored value of the toggle.
    """
    current = copy.deepcopy(fixture("prevention_policy/set_get_after_update"))
    setting(current, STP)["value"] = {}
    policy, _ioa, _built = services(get_policies=[current, "set_get_after_update"], update_policies=["set_update"])

    result = run_module(prevention_policy, by_set_id(prevention_settings={"sensor_tampering_protection": False}))

    assert result["changed"] is True
    assert policy.calls == [
        set_get_call(),
        settings_update_call(SET_ID, [{"id": STP, "value": {"enabled": False}}]),
        set_get_call(),
    ]


def test_check_mode_predicts_settings_update_without_writing(services, run_module):
    policy, _ioa, _built = services(query_combined_policies=["set_query_by_name"])

    result = run_module(
        prevention_policy,
        set_by_name(prevention_settings={"sensor_tampering_protection": False}, _ansible_diff=True),
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["diff"] == {
        "before": {
            "name": SET_NAME, "platform_name": "Linux", "description": "Fixture policy", "enabled": False,
            "prevention_settings": {"sensor_tampering_protection": True},
        },
        "after": {
            "name": SET_NAME, "platform_name": "Linux", "description": "Fixture policy", "enabled": False,
            "prevention_settings": {"sensor_tampering_protection": False},
        },
    }
    assert policy.calls == [set_search_call(), OWN_CID_CALL]


def test_no_settings_diff_without_diff_mode(services, run_module):
    policy, _ioa, _built = services(query_combined_policies=["set_query_by_name"])

    result = run_module(
        prevention_policy, set_by_name(prevention_settings={"sensor_tampering_protection": False}), check_mode=True
    )

    assert result["changed"] is True
    assert "diff" not in result
    assert policy.calls == [set_search_call(), OWN_CID_CALL]


# prevention_settings: validation, before any write


def valid_linux_names():
    from ansible_collections.crowdstrike.falcon.plugins.module_utils.prevention_policy_settings import SETTINGS

    return ", ".join(sorted(SETTINGS["Linux"]))


@pytest.mark.parametrize("check_mode", [False, True])
def test_unknown_setting_fails_before_any_write(services, run_module, check_mode):
    # The API resets every setting for an update whose IDs are all unknown, so
    # no write call may be made. force_aslr is a Windows setting.
    policy, ioa, built = services(query_combined_policies=["set_query_by_name"])

    result = run_module(
        prevention_policy,
        set_by_name(prevention_settings={"force_aslr": True, "no_such_setting": False, "quarantine": True}),
        check_mode=check_mode,
    )

    assert result["failed"] is True
    assert result["msg"] == (
        "Unknown prevention settings for Linux: force_aslr, no_such_setting. Valid settings: %s" % valid_linux_names()
    )
    assert policy.calls == [set_search_call(), OWN_CID_CALL]
    assert built == ["PreventionPolicy"]
    assert ioa.calls == []


def test_unknown_setting_by_policy_id_uses_the_platform_of_the_policy(services, run_module):
    policy, _ioa, _built = services(get_policies=["set_get"])

    result = run_module(prevention_policy, by_set_id(prevention_settings={"SensorTamperingProtection": True}))

    assert result["failed"] is True
    assert result["msg"].startswith("Unknown prevention settings for Linux: SensorTamperingProtection. Valid settings: ")
    assert policy.calls == [set_get_call()]


def test_unknown_setting_fails_before_create(services, run_module):
    policy, _ioa, _built = services(query_combined_policies=["query_by_exact_name_missing"])

    result = run_module(prevention_policy, set_by_name(prevention_settings={"force_aslr": True}))

    assert result["failed"] is True
    assert result["msg"].startswith("Unknown prevention settings for Linux: force_aslr. ")
    assert policy.calls == [set_search_call()]


SLIDER_MSG = "Prevention setting 'cloud_anti_malware' needs a dict with detection and prevention levels"
TOGGLE_MSG = "Prevention setting 'sensor_tampering_protection' needs true or false"


@pytest.mark.parametrize(
    "settings, msg",
    [
        ({"sensor_tampering_protection": "maybe"}, TOGGLE_MSG),
        ({"sensor_tampering_protection": {"enabled": True}}, TOGGLE_MSG),
        ({"sensor_tampering_protection": None}, TOGGLE_MSG),
        ({"cloud_anti_malware": "MODERATE"}, SLIDER_MSG),
        ({"cloud_anti_malware": True}, SLIDER_MSG),
        ({"cloud_anti_malware": {}}, SLIDER_MSG),
        ({"cloud_anti_malware": {"detection": "NOPE"}}, SLIDER_MSG),
        ({"cloud_anti_malware": {"detection": 1}}, SLIDER_MSG),
        ({"cloud_anti_malware": {"detection": "MODERATE", "enabled": True}}, SLIDER_MSG),
    ],
)
def test_wrong_setting_value_fails_before_any_write(services, run_module, settings, msg):
    policy, _ioa, _built = services(query_combined_policies=["set_query_by_name"])

    result = run_module(prevention_policy, set_by_name(prevention_settings=settings))

    assert result["failed"] is True
    assert result["msg"] == msg
    assert policy.calls == [set_search_call(), OWN_CID_CALL]


def test_detection_only_slider_with_prevention_fails(services, run_module):
    policy, _ioa, _built = services(query_combined_policies=["win_query_by_name"])

    result = run_module(
        prevention_policy,
        {
            "name": WIN_NAME,
            "platform_name": "Windows",
            "prevention_settings": {"cloud_based_anomalous_process_execution": {"detection": "MODERATE", "prevention": "DISABLED"}},
        },
    )

    assert result["failed"] is True
    assert result["msg"] == "Prevention setting 'cloud_based_anomalous_process_execution' has only a detection level"
    assert policy.calls == [set_search_call(WIN_NAME, "Windows"), OWN_CID_CALL]


def test_windows_detection_slider_and_slider_are_sent(services, run_module, fixture):
    """A detection_slider sends only detection, a slider both keys.

    The recorder does not update the Windows policy, so the read after the
    update is a copy of its recorded search result with the sent values (the
    update response is the recorded one of the Linux policy: only its status
    is used).
    """
    after = copy.deepcopy(fixture("prevention_policy/win_query_by_name"))
    after["method"] = "get_policies"
    setting(after, "CloudBasedAnomalousProcessExecution")["value"] = {"detection": "MODERATE"}
    setting(after, "ExtendedUserModeDataSlider")["value"] = {"detection": "MODERATE", "prevention": "CAUTIOUS"}
    policy, _ioa, _built = services(
        query_combined_policies=["win_query_by_name"],
        update_policies=["set_update"],
        get_policies=[after],
    )

    result = run_module(
        prevention_policy,
        {
            "name": WIN_NAME,
            "platform_name": "Windows",
            "prevention_settings": {
                "cloud_based_anomalous_process_execution": {"detection": "MODERATE"},
                "extended_user_mode_data": {"detection": "MODERATE", "prevention": "CAUTIOUS"},
            },
        },
    )

    assert result["changed"] is True
    assert policy.calls == [
        set_search_call(WIN_NAME, "Windows"), OWN_CID_CALL,
        settings_update_call(
            WIN_ID,
            [
                {"id": "CloudBasedAnomalousProcessExecution", "value": {"detection": "MODERATE"}},
                {"id": "ExtendedUserModeDataSlider", "value": {"detection": "MODERATE", "prevention": "CAUTIOUS"}},
            ],
        ),
        set_get_call(WIN_ID),
    ]


@pytest.mark.parametrize(
    "value, msg",
    [
        (
            {"detection": "CAUTIOUS", "prevention": "AGGRESSIVE"},
            "Prevention setting 'cloud_anti_malware': AGGRESSIVE prevention is more restrictive than CAUTIOUS detection",
        ),
        # The stored prevention level is CAUTIOUS.
        (
            {"detection": "DISABLED"},
            "Prevention setting 'cloud_anti_malware': CAUTIOUS prevention is more restrictive than DISABLED detection",
        ),
        # The stored detection level is MODERATE.
        (
            {"prevention": "extra_aggressive"},
            "Prevention setting 'cloud_anti_malware': EXTRA_AGGRESSIVE prevention is more restrictive than "
            "MODERATE detection",
        ),
    ],
)
@pytest.mark.parametrize("check_mode", [False, True])
def test_level_order_fails_before_any_write(services, run_module, value, msg, check_mode):
    policy, _ioa, _built = services(query_combined_policies=["set_query_by_name"])

    result = run_module(prevention_policy, set_by_name(prevention_settings={"cloud_anti_malware": value}), check_mode=check_mode)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert policy.calls == [set_search_call(), OWN_CID_CALL]


def test_setting_that_the_policy_does_not_have_fails(services, run_module, fixture):
    """A cloud or subscription can lack a setting of the table.

    The recorder cannot record a policy without a setting of its platform,
    so the copy removes one setting from the recorded policy.
    """
    current = copy.deepcopy(fixture("prevention_policy/set_get"))
    for category in current["body"]["resources"][0]["prevention_settings"]:
        category["settings"] = [s for s in category["settings"] if s["id"] != STP]
    policy, _ioa, _built = services(get_policies=[current])

    result = run_module(
        prevention_policy, by_set_id(prevention_settings={"sensor_tampering_protection": False, "quarantine": True})
    )

    assert result["failed"] is True
    assert result["msg"] == "Prevention settings that this policy does not have: sensor_tampering_protection"
    assert policy.calls == [set_get_call()]


def test_setting_not_applied_fails_with_changed(services, run_module):
    # The final read is the policy before the update, so the sent value is not stored.
    policy, _ioa, _built = services(get_policies=["set_get", "set_get"], update_policies=["set_update"])

    result = run_module(prevention_policy, by_set_id(prevention_settings={"sensor_tampering_protection": False}))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "The API did not apply these prevention settings: sensor_tampering_protection"
    assert policy.calls == [
        set_get_call(),
        settings_update_call(SET_ID, [{"id": STP, "value": {"enabled": False}}]),
        set_get_call(),
    ]


def test_settings_are_ignored_for_absent(services, run_module):
    policy, _ioa, _built = services(get_policies=["set_get"], delete_policies=["delete"])

    result = run_module(
        prevention_policy, by_set_id(state="absent", prevention_settings={"no_such_setting": True})
    )

    assert result["changed"] is True
    assert policy.calls == [set_get_call(), ("delete_policies", {"ids": [SET_ID]})]


# ioa_rule_groups


def test_ioa_group_by_name_is_added(services, run_module):
    policy, ioa, built = services(
        ioa={"query_rule_groups_full": ["ioa_search_lin"], "get_rule_groups": ["ioa_get_lin"]},
        get_policies=["set_get_after_update", "ioa_get_with_group"],
        perform_policies_action=["ioa_add"],
    )

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[" %slin " % IOA_PREFIX], _ansible_diff=True))

    assert result["changed"] is True
    assert [g["id"] for g in result["prevention_policy"]["ioa_rule_groups"]] == [IOA_LIN]
    assert result["diff"]["before"]["ioa_rule_groups"] == []
    assert result["diff"]["after"]["ioa_rule_groups"] == [IOA_LIN]
    assert set(result["diff"]["before"]) == {"name", "platform_name", "description", "enabled", "ioa_rule_groups"}
    assert built == ["PreventionPolicy", "CustomIOA"]
    assert ioa.calls == [ioa_search_call(IOA_PREFIX + "lin"), ioa_get_call(IOA_LIN)]
    assert policy.calls == [set_get_call(), ioa_action_call("add", IOA_LIN), set_get_call()]


def test_ioa_group_upper_case_id_is_sent_in_lower_case(services, run_module, fixture):
    """The Sanitizer writes digit-only IDs, so .lower() cannot change them.

    The copies give the recorded group and policy a hex ID with letters.
    """
    hex_id = "abcdef1234567890abcdef1234567890"
    group = copy.deepcopy(fixture("prevention_policy/ioa_get_lin"))
    group["body"]["resources"][0]["id"] = hex_id
    after = copy.deepcopy(fixture("prevention_policy/ioa_get_with_group"))
    after["body"]["resources"][0]["ioa_rule_groups"][0]["id"] = hex_id
    policy, ioa, _built = services(
        ioa={"get_rule_groups": [group]},
        get_policies=["set_get_after_update", after],
        perform_policies_action=["ioa_add"],
    )

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[hex_id.upper(), hex_id]))

    assert result["changed"] is True
    assert ioa.calls == [ioa_get_call(hex_id)]
    assert policy.calls == [set_get_call(), ioa_action_call("add", hex_id), set_get_call()]


def test_ioa_group_ids_do_not_search_names(services, run_module):
    policy, ioa, _built = services(
        ioa={"get_rule_groups": ["ioa_get_lin"]},
        get_policies=["set_get_after_update", "ioa_get_with_group"],
        perform_policies_action=["ioa_add"],
    )

    run_module(prevention_policy, by_set_id(ioa_rule_groups=[IOA_LIN]))

    assert ioa.calls == [ioa_get_call(IOA_LIN)]
    assert policy.calls == [set_get_call(), ioa_action_call("add", IOA_LIN), set_get_call()]


def test_ioa_groups_are_added_after_create(services, run_module):
    policy, ioa, _built = services(
        ioa={"get_rule_groups": ["ioa_get_lin"]},
        query_combined_policies=["query_by_exact_name_missing"],
        create_policies=["set_create"],
        perform_policies_action=["ioa_add"],
        get_policies=["ioa_get_with_group"],
    )

    result = run_module(prevention_policy, set_by_name(ioa_rule_groups=[IOA_LIN], _ansible_diff=True))

    assert result["changed"] is True
    assert result["diff"]["after"]["ioa_rule_groups"] == [IOA_LIN]
    assert ioa.calls == [ioa_get_call(IOA_LIN)]
    assert policy.calls == [set_search_call(), create_call_for(SET_NAME), ioa_action_call("add", IOA_LIN), set_get_call()]


def test_check_mode_predicts_ioa_add_with_reads_only(services, run_module):
    policy, ioa, _built = services(ioa={"get_rule_groups": ["ioa_get_lin"]}, get_policies=["set_get_after_update"])

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[IOA_LIN], _ansible_diff=True), check_mode=True)

    assert result["changed"] is True
    assert result["diff"]["before"]["ioa_rule_groups"] == []
    assert result["diff"]["after"]["ioa_rule_groups"] == [IOA_LIN]
    assert ioa.calls == [ioa_get_call(IOA_LIN)]
    assert policy.calls == [set_get_call()]


def test_check_mode_predicts_create_with_ioa_groups(services, run_module):
    policy, ioa, _built = services(
        ioa={"get_rule_groups": ["ioa_get_lin"]}, query_combined_policies=["query_by_exact_name_missing"]
    )

    result = run_module(prevention_policy, set_by_name(ioa_rule_groups=[IOA_LIN]), check_mode=True)

    assert result["changed"] is True
    assert result["prevention_policy"]["ioa_rule_groups"] == [{"id": IOA_LIN}]
    assert ioa.calls == [ioa_get_call(IOA_LIN)]
    assert policy.calls == [set_search_call()]


def test_same_ioa_groups_make_no_write_and_no_ioa_call(services, run_module):
    policy, ioa, built = services(get_policies=["ioa_get_with_group"])

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[IOA_LIN], purge_ioa_rule_groups=True))

    assert result["changed"] is False
    assert built == ["PreventionPolicy"]
    assert ioa.calls == []
    assert policy.calls == [set_get_call()]


def test_without_purge_extra_ioa_groups_stay(services, run_module):
    policy, ioa, built = services(get_policies=["ioa_get_with_group"])

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[]))

    assert result["changed"] is False
    assert built == ["PreventionPolicy"]
    assert policy.calls == [set_get_call()]


def test_ioa_purge_removes_then_adds_with_one_call_each(services, run_module):
    policy, ioa, _built = services(
        ioa={"get_rule_groups": ["ioa_get_lin2"]},
        get_policies=["ioa_get_with_group", "ioa_get_with_group2"],
        perform_policies_action=["ioa_remove", "ioa_add2"],
    )

    result = run_module(
        prevention_policy, by_set_id(ioa_rule_groups=[IOA_LIN2], purge_ioa_rule_groups=True, _ansible_diff=True)
    )

    assert result["changed"] is True
    assert result["diff"]["before"]["ioa_rule_groups"] == [IOA_LIN]
    assert result["diff"]["after"]["ioa_rule_groups"] == [IOA_LIN2]
    assert ioa.calls == [ioa_get_call(IOA_LIN2)]
    assert policy.calls == [
        set_get_call(),
        ioa_action_call("remove", IOA_LIN),
        ioa_action_call("add", IOA_LIN2),
        set_get_call(),
    ]


def test_ioa_empty_list_with_purge_removes_all(services, run_module):
    policy, ioa, built = services(
        get_policies=["ioa_get_with_group", "ioa_get_after_remove"],
        perform_policies_action=["ioa_remove"],
    )

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[], purge_ioa_rule_groups=True, _ansible_diff=True))

    assert result["changed"] is True
    assert result["diff"]["after"]["ioa_rule_groups"] == []
    assert built == ["PreventionPolicy"]
    assert ioa.calls == []
    assert policy.calls == [set_get_call(), ioa_action_call("remove", IOA_LIN), set_get_call()]


def test_missing_ioa_group_fails_before_any_write(services, run_module):
    # The get returns 200 with only the groups that it found.
    policy, ioa, _built = services(ioa={"get_rule_groups": ["ioa_get_missing"]}, get_policies=["set_get_after_update"])

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[IOA_LIN, MISSING_ID]))

    assert result["failed"] is True
    assert result["msg"] == "IOA rule groups not found: %s" % MISSING_ID
    assert ioa.calls == [ioa_get_call(MISSING_ID, IOA_LIN)]
    assert policy.calls == [set_get_call()]


def test_deleted_ioa_group_fails_before_any_write(services, run_module):
    policy, ioa, _built = services(ioa={"get_rule_groups": ["ioa_get_deleted"]}, get_policies=["set_get_after_update"])

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[IOA_DEL]))

    assert result["failed"] is True
    assert result["msg"] == "IOA rule groups not found: %s" % IOA_DEL
    assert ioa.calls == [ioa_get_call(IOA_DEL)]
    assert policy.calls == [set_get_call()]


@pytest.mark.parametrize("check_mode", [False, True])
def test_ioa_group_of_other_platform_fails_before_any_write(services, run_module, check_mode):
    policy, ioa, _built = services(ioa={"get_rule_groups": ["ioa_get_win"]}, get_policies=["set_get_after_update"])

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[IOA_WIN]), check_mode=check_mode)

    assert result["failed"] is True
    assert result["msg"] == "IOA rule groups of another platform: %s" % IOA_WIN
    assert ioa.calls == [ioa_get_call(IOA_WIN)]
    assert policy.calls == [set_get_call()]


def test_ioa_group_name_not_found_fails_before_any_write(services, run_module):
    policy, ioa, _built = services(ioa={"query_rule_groups_full": ["ioa_search_missing"]}, get_policies=["set_get_after_update"])

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[IOA_PREFIX + "missing"]))

    assert result["failed"] is True
    assert result["msg"] == "IOA rule groups not found: %smissing" % IOA_PREFIX
    assert ioa.calls == [ioa_search_call(IOA_PREFIX + "missing")]
    assert policy.calls == [set_get_call()]


def test_two_ioa_groups_with_the_name_fail(services, run_module):
    policy, ioa, _built = services(ioa={"query_rule_groups_full": ["ioa_search_dup"]}, get_policies=["set_get_after_update"])

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[IOA_PREFIX + "dup"]))

    assert result["failed"] is True
    assert result["msg"] == "More than one IOA rule group is named '%sdup'" % IOA_PREFIX
    assert ioa.calls == [ioa_search_call(IOA_PREFIX + "dup")]
    assert policy.calls == [set_get_call()]


def test_ioa_group_not_added_fails_with_changed(services, run_module):
    # The final read has no group: the add did not apply.
    policy, _ioa, _built = services(
        ioa={"get_rule_groups": ["ioa_get_lin"]},
        get_policies=["set_get_after_update", "ioa_get_after_remove"],
        perform_policies_action=["ioa_add"],
    )

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[IOA_LIN]))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "IOA rule groups were not added: %s" % IOA_LIN
    assert policy.calls == [set_get_call(), ioa_action_call("add", IOA_LIN), set_get_call()]


def test_empty_ioa_group_item_fails_before_any_call(services, run_module):
    policy, ioa, built = services()

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[IOA_LIN, " "]))

    assert result["failed"] is True
    assert result["msg"] == "Parameter 'ioa_rule_groups' must not contain an empty ID"
    assert built == []
    assert policy.calls == []
    assert ioa.calls == []


@pytest.mark.parametrize("check_mode", [False, True])
def test_windows_legacy_ioa_groups_fail_before_any_write(services, run_module, check_mode):
    policy, ioa, built = services(query_combined_policies=["wl_query_by_name"])

    result = run_module(
        prevention_policy,
        {"name": WL_NAME, "platform_name": "Windows_Legacy", "ioa_rule_groups": [IOA_WIN]},
        check_mode=check_mode,
    )

    assert result["failed"] is True
    assert result["msg"] == "Windows_Legacy prevention policies cannot have IOA rule groups"
    assert built == ["PreventionPolicy"]
    assert ioa.calls == []
    assert policy.calls == [set_search_call(WL_NAME, "Windows_Legacy"), OWN_CID_CALL]


def test_windows_legacy_empty_ioa_groups_with_purge_is_unchanged(services, run_module):
    policy, ioa, built = services(query_combined_policies=["wl_query_by_name"])

    result = run_module(
        prevention_policy,
        {
            "name": WL_NAME, "platform_name": "Windows_Legacy", "ioa_rule_groups": [], "purge_ioa_rule_groups": True,
            "prevention_settings": {"detection_enabled": False},
        },
    )

    assert result["changed"] is False
    assert built == ["PreventionPolicy"]
    assert policy.calls == [set_search_call(WL_NAME, "Windows_Legacy"), OWN_CID_CALL]


def test_ioa_groups_are_ignored_for_absent(services, run_module):
    policy, ioa, built = services(get_policies=["set_get"], delete_policies=["delete"])

    result = run_module(prevention_policy, by_set_id(state="absent", ioa_rule_groups=["Some group"]))

    assert result["changed"] is True
    assert built == ["PreventionPolicy"]
    assert ioa.calls == []
    assert policy.calls == [set_get_call(), ("delete_policies", {"ids": [SET_ID]})]


# The platform_default policy


def default_search_call(name="platform_default"):
    return search_call(name=name, platform="Mac")


def default_by_name(**kwargs):
    return dict({"name": "platform_default", "platform_name": "Mac"}, **kwargs)


def default_after(fixture, description=DEFAULT_DESCRIPTION):
    """The read of the default policy after the update.

    The recorder does not write to a default policy: the update and the read
    after it come from a Mac test policy (the same shape). The copy gives the
    read the ID, the name and the description of the default policy.
    """
    after = copy.deepcopy(fixture("prevention_policy/mac_get_after_update"))
    resource = after["body"]["resources"][0]
    resource.update(id=DEFAULT_ID, name="platform_default", description=description, enabled=True)
    return after


def test_default_policy_settings_are_updated(services, run_module, fixture):
    policy, _ioa, _built = services(
        query_combined_policies=["default_query_mac"],
        update_policies=["mac_update"],
        get_policies=[default_after(fixture)],
    )

    result = run_module(
        prevention_policy,
        default_by_name(enabled=True, host_groups=[], purge_host_groups=True, prevention_settings={"sensor_tampering_protection": False}),
    )

    assert result["changed"] is True
    assert result["prevention_policy"]["id"] == DEFAULT_ID
    # The update has no name: the API refuses it for the default policy.
    assert policy.calls == [
        default_search_call(), OWN_CID_CALL,
        settings_update_call(DEFAULT_ID, [{"id": STP, "value": {"enabled": False}}]),
        set_get_call(DEFAULT_ID),
    ]


def test_default_policy_description_is_updated(services, run_module, fixture):
    policy, _ioa, _built = services(
        query_combined_policies=["default_query_mac"],
        update_policies=["mac_update"],
        get_policies=[default_after(fixture, UPDATED)],
    )

    result = run_module(prevention_policy, default_by_name(description=UPDATED))

    assert result["changed"] is True
    assert policy.calls == [
        default_search_call(), OWN_CID_CALL,
        ("update_policies", {"body": {"resources": [{"id": DEFAULT_ID, "description": UPDATED}]}}),
        set_get_call(DEFAULT_ID),
    ]


# Flight Control: a search also returns the policies of other CIDs. The test
# tenant has one CID, so no recording can give these responses; the copies
# below change the CID of recorded policies.
OTHER_CID = "0" * 31 + "b"
OTHER_ID = "0" * 31 + "a"


def own_cid(fixture):
    return fixture("prevention_policy/query_own_cid")["body"]["resources"][0]["cid"]


def ccid_of(fixture, cid):
    """The CCID read of the credentials of this CID."""
    ccid = copy.deepcopy(fixture("sensor_download/ccid"))
    ccid["body"]["resources"] = ["%s-0F" % cid.upper()]
    return ccid


def with_other_cid(response, keep_own=True):
    """Return the response with a copy of its first policy in another CID, first in the list.

    keep_own=False changes the CID of the recorded policy instead (a name that only another CID has).
    """
    response = copy.deepcopy(response)
    found = response["body"]["resources"]
    other = copy.deepcopy(found[0])
    other.update(id=OTHER_ID, cid=OTHER_CID, description="Other CID")
    if keep_own:
        found.insert(0, other)
    else:
        found[0] = other
    response["body"]["meta"]["pagination"]["total"] = len(found)
    return response


def two_cid_defaults(fixture):
    """The Mac default read with a second default policy of another CID."""
    return with_other_cid(fixture("prevention_policy/default_query_mac"))


def child_view(fixture):
    """The search with no filter for child CID credentials: their own policies and the parent policies."""
    return with_other_cid(fixture("prevention_policy/query_own_cid"))


def test_default_policy_of_the_credentials_cid_is_kept(services, run_module, fixture):
    # Parent CID credentials: the search with no filter has only their CID, so no CCID read.
    policy, _ioa, built = services(
        query_combined_policies=[two_cid_defaults(fixture), "query_own_cid"],
        update_policies=["mac_update"],
        get_policies=[default_after(fixture, UPDATED)],
    )

    result = run_module(prevention_policy, default_by_name(description=UPDATED))

    assert result["changed"] is True
    assert result["prevention_policy"]["id"] == DEFAULT_ID
    assert built == ["PreventionPolicy"]
    assert policy.calls == [
        default_search_call(), OWN_CID_CALL,
        ("update_policies", {"body": {"resources": [{"id": DEFAULT_ID, "description": UPDATED}]}}),
        set_get_call(DEFAULT_ID),
    ]


def test_child_cid_credentials_read_the_ccid(services, run_module, fixture):
    # The search with no filter has two CIDs, so the CID comes from the CCID.
    ccid = ccid_of(fixture, own_cid(fixture))
    policy, _ioa, built = services(
        query_combined_policies=[two_cid_defaults(fixture), child_view(fixture)],
        update_policies=["mac_update"],
        get_policies=[default_after(fixture, UPDATED)],
        ccid={"get_sensor_installer_ccid": [ccid]},
    )

    result = run_module(prevention_policy, default_by_name(description=UPDATED))

    assert result["changed"] is True
    assert result["prevention_policy"]["id"] == DEFAULT_ID
    assert built == ["PreventionPolicy", "SensorDownload"]
    assert policy.calls == [
        default_search_call(), OWN_CID_CALL,
        ("update_policies", {"body": {"resources": [{"id": DEFAULT_ID, "description": UPDATED}]}}),
        set_get_call(DEFAULT_ID),
    ]


def test_incomplete_own_cid_search_reads_the_ccid(services, run_module, fixture):
    # A next page could have another CID, so one page of one CID is not enough.
    view = copy.deepcopy(fixture("prevention_policy/query_own_cid"))
    view["body"]["meta"]["pagination"]["total"] += 1
    policy, _ioa, built = services(
        query_combined_policies=["query_by_exact_name", view],
        ccid={"get_sensor_installer_ccid": [ccid_of(fixture, own_cid(fixture))]},
    )

    result = run_module(prevention_policy, by_name(description="Fixture policy"))

    assert result["changed"] is False
    assert result["prevention_policy"]["id"] == POLICY_ID
    assert built == ["PreventionPolicy", "SensorDownload"]
    assert policy.calls == [search_call(), OWN_CID_CALL]


def test_default_policy_of_two_cids_fails_when_the_cid_read_fails(services, run_module, fixture):
    denied = {"status_code": 403, "body": {"errors": [{"code": 403, "message": "access denied, scope not permitted"}], "resources": None}}
    policy, _ioa, built = services(
        query_combined_policies=[two_cid_defaults(fixture), child_view(fixture)],
        ccid={"get_sensor_installer_ccid": [denied]},
    )

    result = run_module(prevention_policy, default_by_name(description=UPDATED))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == (
        "Reading the CID of the API credentials failed: access denied, scope not permitted. "
        "This needs the Sensor download [READ] API scope."
    )
    assert built == ["PreventionPolicy", "SensorDownload"]
    assert policy.calls == [default_search_call(), OWN_CID_CALL]


def test_own_cid_search_error_fails_before_any_write(services, run_module, fixture):
    policy, _ioa, built = services(query_combined_policies=["query_by_exact_name", "query_bad_filter"])

    result = run_module(prevention_policy, by_name(description=UPDATED))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "Invalid filter expression supplied"
    assert built == ["PreventionPolicy"]
    assert policy.calls == [search_call(), OWN_CID_CALL]


def test_default_policy_of_no_own_cid_fails_as_not_found(services, run_module, fixture):
    # Each returned default policy is of another CID: it is not the default of the credentials.
    others = with_other_cid(fixture("prevention_policy/default_query_mac"), keep_own=False)
    policy, _ioa, _built = services(query_combined_policies=[others, "query_own_cid"])

    result = run_module(prevention_policy, default_by_name(description=UPDATED))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "The platform_default prevention policy of Mac was not found"
    assert policy.calls == [default_search_call(), OWN_CID_CALL]


def test_name_of_another_cid_only_is_created_in_own_cid(services, run_module, fixture):
    # Parent credentials and a name that only a child CID has: create in the own CID, never update the child.
    others = with_other_cid(fixture("prevention_policy/query_by_exact_name"), keep_own=False)
    policy, _ioa, _built = services(
        query_combined_policies=[others, "query_own_cid"],
        create_policies=["create"],
        get_policies=["get_disabled"],
    )

    result = run_module(prevention_policy, by_name(description="Fixture policy"))

    assert result["changed"] is True
    assert result["prevention_policy"]["id"] == POLICY_ID
    assert policy.calls == [
        search_call(), OWN_CID_CALL, create_call(description="Fixture policy"), get_call(),
    ]


def test_name_of_another_cid_only_is_not_deleted(services, run_module, fixture):
    others = with_other_cid(fixture("prevention_policy/query_by_exact_name"), keep_own=False)
    policy, _ioa, _built = services(query_combined_policies=[others, "query_own_cid"])

    result = run_module(prevention_policy, by_name(state="absent"))

    assert result["changed"] is False
    assert policy.calls == [search_call(), OWN_CID_CALL]


def test_name_of_another_cid_only_gets_no_settings_or_ioa_purge(services, run_module, fixture):
    # The case of the review: settings and an IOA purge must not reach the policy of a child CID.
    others = with_other_cid(fixture("prevention_policy/set_query_by_name"), keep_own=False)
    policy, ioa, _built = services(query_combined_policies=[others, "query_own_cid"])

    result = run_module(
        prevention_policy,
        set_by_name(
            prevention_settings={"sensor_tampering_protection": False},
            ioa_rule_groups=[],
            purge_ioa_rule_groups=True,
        ),
        check_mode=True,
    )

    # In check mode the module predicts a create in the own CID and makes no write.
    assert result["changed"] is True
    assert "id" not in result["prevention_policy"]
    assert ioa.calls == []
    assert policy.calls == [set_search_call(), OWN_CID_CALL]


# Failures after a write report changed=True.


def test_settings_update_exception_fails_with_changed(services, run_module):
    # A timeout can come after the API applied the update.
    policy, _ioa, _built = services(get_policies=["set_get"], update_policies=[Exception("timeout")])

    result = run_module(prevention_policy, by_set_id(prevention_settings={"sensor_tampering_protection": False}))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "An error occurred while managing the prevention policy: timeout"
    assert policy.calls == [set_get_call(), settings_update_call(SET_ID, [{"id": STP, "value": {"enabled": False}}])]


SERVER_ERROR = {"status_code": 500, "body": {"errors": [{"code": 500, "message": "Internal server error"}], "resources": None}}


def test_settings_update_500_fails_with_changed(services, run_module):
    policy, _ioa, _built = services(get_policies=["set_get"], update_policies=[SERVER_ERROR])

    result = run_module(prevention_policy, by_set_id(prevention_settings={"sensor_tampering_protection": False}))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "Internal server error"
    assert policy.calls == [set_get_call(), settings_update_call(SET_ID, [{"id": STP, "value": {"enabled": False}}])]


def test_add_ioa_group_500_fails_with_changed(services, run_module):
    policy, ioa, _built = services(
        ioa={"get_rule_groups": ["ioa_get_lin"]},
        get_policies=["set_get_after_update"],
        perform_policies_action=[SERVER_ERROR],
    )

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[IOA_LIN]))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "Internal server error"
    assert ioa.calls == [ioa_get_call(IOA_LIN)]
    assert policy.calls == [set_get_call(), ioa_action_call("add", IOA_LIN)]


def test_remove_ioa_group_exception_fails_with_changed(services, run_module):
    policy, ioa, _built = services(
        get_policies=["ioa_get_with_group"],
        perform_policies_action=[Exception("timeout")],
    )

    result = run_module(prevention_policy, by_set_id(ioa_rule_groups=[], purge_ioa_rule_groups=True))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "An error occurred while managing the prevention policy: timeout"
    assert ioa.calls == []
    assert policy.calls == [set_get_call(), ioa_action_call("remove", IOA_LIN)]


def test_default_policy_enabled_true_is_unchanged(services, run_module):
    policy, _ioa, _built = services(query_combined_policies=["default_query_mac"])

    result = run_module(prevention_policy, default_by_name(enabled=True, description=DEFAULT_DESCRIPTION))

    assert result["changed"] is False
    assert policy.calls == [default_search_call(), OWN_CID_CALL]


@pytest.mark.parametrize(
    "args, msg",
    [
        ({"state": "absent"}, "The platform_default prevention policy cannot be deleted"),
        ({"enabled": False}, "The platform_default prevention policy cannot be disabled"),
        ({"host_groups": [GROUP_1]}, "The platform_default prevention policy cannot have host groups"),
    ],
)
@pytest.mark.parametrize("check_mode", [False, True])
def test_default_policy_refusals_make_no_write(services, run_module, args, msg, check_mode):
    policy, ioa, built = services(query_combined_policies=["default_query_mac"])

    result = run_module(prevention_policy, default_by_name(**args), check_mode=check_mode)

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == msg
    assert built == ["PreventionPolicy"]
    assert policy.calls == [default_search_call(), OWN_CID_CALL]


def test_default_policy_by_id_cannot_be_deleted(services, run_module, fixture):
    """The recorder reads the default policy only by name; the copy gives that read to get_policies."""
    current = copy.deepcopy(fixture("prevention_policy/default_query_mac"))
    current["method"] = "get_policies"
    policy, _ioa, _built = services(get_policies=[current])

    result = run_module(prevention_policy, {"policy_id": DEFAULT_ID, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "The platform_default prevention policy cannot be deleted"
    assert policy.calls == [set_get_call(DEFAULT_ID)]


@pytest.mark.parametrize("name", ["platform_default", "Platform_Default"])
def test_default_policy_not_found_is_not_created(services, run_module, name):
    policy, _ioa, _built = services(query_combined_policies=["query_by_exact_name_missing"])

    result = run_module(prevention_policy, default_by_name(name=name))

    assert result["failed"] is True
    assert result["msg"] == "The platform_default prevention policy of Mac was not found"
    assert policy.calls == [default_search_call(name)]


def test_default_policy_absent_when_not_found_is_unchanged(services, run_module):
    policy, _ioa, _built = services(query_combined_policies=["query_by_exact_name_missing"])

    result = run_module(prevention_policy, default_by_name(state="absent"))

    assert result["changed"] is False
    assert policy.calls == [default_search_call()]
