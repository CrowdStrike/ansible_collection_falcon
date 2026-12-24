# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils, ioa_rule_group_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import ioa_rule_group

# The values that record_ioa_rule_group_crud() used for its throwaway groups.
NAME = "ansible-unit-fixture-iorg-crud-g"
DUP_NAME = "ansible-unit-fixture-iorg-crud-dup"
REGEX = ".*ansible-unit-fixture-iorg-crud.*"
IP = r"192\.0\.2\.10"
DESCRIPTION = "Fixture CRUD group"
CHANGED = "Fixture CRUD group changed"
# The fake IDs that the Sanitizer gave them.
G_ID = "%032d" % 1
DUP_ID = "%032d" % 4
SET_ID = "%032d" % 5
PROC_ID, NET_ID, ON_ID = "host1", "host2", "host3"
FILE_REGEX = ".*/ansible-unit-fixture-iorg-crud-file"
SET_IP = r"192\.0\.2\.11"
MISSING_ID = "f" * 32
NAME_FILTER = "name:'%s'+platform:'linux'" % NAME
COMMENT = "Managed by the crowdstrike.falcon.ioa_rule_group module"
CONFLICT = "The IOA rule group changed during the run, run the task again"
ERROR_PREFIX = "An error occurred while managing the IOA rule group: "

GET = "get_rule_groups"
SEARCH = "query_rule_groups_full"
CREATE_GROUP = "create_rule_group"
UPDATE_GROUP = "update_rule_group"
DELETE_GROUPS = "delete_rule_groups"
CREATE_RULE = "create_rule"
UPDATE_RULES = "update_rules_v2"
DELETE_RULES = "delete_rules"
RULE_TYPES = "get_rule_types"
WRITES = {CREATE_GROUP, UPDATE_GROUP, DELETE_GROUPS, CREATE_RULE, UPDATE_RULES, DELETE_RULES}


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


@pytest.fixture(autouse=True)
def group_clock(fake_clock):
    """The waits of the create recovery sleep in ioa_rule_group_utils."""
    return fake_clock(ioa_rule_group_utils)


@pytest.fixture
def api(falcon_api, fixture):
    """Patch ioa_rule_group_utils; a string is a fixture of ioa_rule_group_crud (or 'info/<case>')."""

    def resolve(item):
        if not isinstance(item, str):
            return item
        if item.startswith("info/"):
            return fixture("ioa_rule_group/" + item[5:])
        return fixture("ioa_rule_group_crud/" + item)

    def make(**responses):
        return falcon_api(
            ioa_rule_group_utils,
            {method: [resolve(r) for r in items] for method, items in responses.items()},
        )

    return make


def load(fixture, case):
    return copy.deepcopy(fixture("ioa_rule_group_crud/" + case))


# Options and expected calls


def rule(name, severity="informational", rtype="Process Creation", enabled=False, action="Monitor", **fields):
    return {
        "name": name, "type": rtype, "action": action, "severity": severity, "description": "",
        "enabled": enabled, "fields": fields or {"image_filename": {"include": REGEX}},
    }


def net_rule(**kwargs):
    return rule(
        "net", rtype="Network Connection",
        image_filename={"include": REGEX}, remote_ip_address={"include": IP}, connection_type=["TCP"], **kwargs
    )


IMAGE = {"name": "ImageFilename", "label": "Image Filename", "type": "excludable",
         "values": [{"label": "include", "value": REGEX}]}
NET_FIELDS = [
    {"name": "ConnectionType", "label": "Connection Type", "type": "set", "values": [{"label": "TCP", "value": "TCP"}]},
    IMAGE,
    {"name": "RemoteIPAddress", "label": "Remote IP Address", "type": "excludable",
     "values": [{"label": "include", "value": IP}]},
]


def get(group_id=G_ID):
    return (GET, {"ids": [group_id]})


def search(flt=NAME_FILTER):
    return (SEARCH, {"filter": flt, "limit": 500, "offset": 0})


def create_rule_call(name, ruletype_id="12", fields=None, group_id=G_ID):
    return (CREATE_RULE, {"body": {
        "rulegroup_id": group_id, "ruletype_id": ruletype_id, "disposition_id": 10, "name": name,
        "description": "", "pattern_severity": "informational", "field_values": fields or [IMAGE],
        "comment": COMMENT,
    }})


def update_group_call(version, description=CHANGED, enabled=False, name=NAME):
    return (UPDATE_GROUP, {"body": {
        "id": G_ID, "name": name, "description": description, "enabled": enabled,
        "comment": COMMENT, "rulegroup_version": version,
    }})


def update_rules_call(version, *updates):
    return (UPDATE_RULES, {"body": {
        "rulegroup_id": G_ID, "rulegroup_version": version, "comment": COMMENT,
        "rule_updates": [
            {"instance_id": iid, "rulegroup_version": version, "name": name, "description": "",
             "disposition_id": 10, "pattern_severity": severity, "enabled": enabled, "field_values": [IMAGE]}
            for iid, name, severity, enabled in updates
        ],
    }})


def methods(service):
    return [m for m, dummy in service.calls]


def rule_view(name, severity="informational", enabled=False, rtype="Process Creation"):
    fields = {"image_filename": {"include": REGEX, "exclude": ""}}
    if rtype == "Network Connection":
        fields.update(remote_ip_address={"include": IP, "exclude": ""}, connection_type=["TCP"])
    return {"name": name, "type": rtype, "action": "Monitor", "severity": severity, "description": "",
            "enabled": enabled, "fields": fields}


V3_RULES = [rule_view("net", rtype="Network Connection"), rule_view("proc")]
V7_RULES = [rule_view("net", rtype="Network Connection"), rule_view("on", enabled=True), rule_view("proc", "low")]


def group_diff(description, rules, enabled=False):
    return {"name": NAME, "platform": "linux", "description": description, "enabled": enabled, "rules": rules}


def by_id(**args):
    return dict(args, group_id=G_ID)


def by_name(**args):
    return dict(dict(name=NAME, platform="Linux"), **args)


# Validation (no API call)


@pytest.mark.parametrize(
    "args, msg",
    [
        ({"group_id": "  "}, "Parameter 'group_id' must not be empty"),
        ({"name": " ", "platform": "Linux"}, "Parameter 'name' must not be empty"),
        ({"name": NAME}, "Parameter 'platform' is required to find a rule group by 'name'"),
        ({"group_id": G_ID, "purge_rules": True}, "Parameter 'purge_rules' needs 'rules'"),
        ({}, "one of the following is required: group_id, name"),
        (by_id(rules=[rule(" ")]), "A rule in 'rules' has an empty name"),
        (by_id(rules=[rule("proc"), rule(" proc ")]), "The rule name 'proc' is in 'rules' more than once"),
        (
            by_id(rules=[rule("proc", file_path={"include": REGEX})]),
            "Rule 'proc': the rule type 'Process Creation' has no field file_path; its fields are image_filename, "
            "command_line, parent_image_filename, parent_command_line, grandparent_image_filename, "
            "grandparent_command_line",
        ),
        (
            by_id(rules=[rule("proc", image_filename={"include": ".*", "exclude": REGEX})]),
            "Rule 'proc': set an include regex other than '.*' on at least one field, "
            "or a file_type or connection_type value (the API refuses a rule without one)",
        ),
        (
            by_id(rules=[rule("proc", command_line={"include": ""})]),
            "Rule 'proc': set an include regex other than '.*' on at least one field, "
            "or a file_type or connection_type value (the API refuses a rule without one)",
        ),
        (
            by_id(rules=[rule("net", rtype="Network Connection", connection_type=[])]),
            "Rule 'net': set an include regex other than '.*' on at least one field, "
            "or a file_type or connection_type value (the API refuses a rule without one)",
        ),
        (
            by_name(platform="Windows", rules=[rule("proc", action="Kill Process")]),
            "Rule 'proc': the action of a Windows Process Creation rule is 'Block Execution', not 'Kill Process'",
        ),
        (
            by_name(platform="Mac", rules=[rule("proc", action="Kill Process")]),
            "Rule 'proc': the action of a Mac Process Creation rule is 'Block Execution', not 'Kill Process'",
        ),
        (
            by_name(rules=[rule("proc", action="Block Execution")]),
            "Rule 'proc': the action of a Linux Process Creation rule is 'Kill Process', not 'Block Execution'",
        ),
        (
            by_name(platform="Windows", rules=[net_rule(action="Block Execution")]),
            "Rule 'net': the action of a Windows Network Connection rule is 'Kill Process', not 'Block Execution'",
        ),
    ],
)
def test_invalid_params_fail_before_any_call(api, run_module, args, msg):
    service = api()

    result = run_module(ioa_rule_group, args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []


def test_wrong_action_with_group_id_fails_after_the_read(api, run_module):
    service = api(get_rule_groups=["crud_get_after_creates"])

    result = run_module(ioa_rule_group, by_id(rules=[rule("proc", action="Block Execution")]))

    assert result["failed"] is True
    assert result["msg"] == (
        "Rule 'proc': the action of a Linux Process Creation rule is 'Kill Process', not 'Block Execution'"
    )
    assert result["changed"] is False
    assert service.calls == [get()]


def test_absent_skips_rule_checks(api, run_module):
    service = api(get_rule_groups=["info/ids_missing"])

    result = run_module(ioa_rule_group, {"group_id": MISSING_ID, "state": "absent", "rules": [rule(" ")]})

    assert result["changed"] is False
    assert service.calls == [get(MISSING_ID)]


# Finding the group


def test_absent_id_is_stripped_and_lowercased(api, run_module):
    service = api(get_rule_groups=["info/ids_missing"])

    result = run_module(ioa_rule_group, {"group_id": "  " + MISSING_ID.upper() + " ", "state": "absent"})

    assert (result["changed"], result["ioa_rule_group"], result["errors"]) == (False, {}, [])
    assert service.calls == [get(MISSING_ID)]


def test_present_missing_id_fails(api, run_module):
    service = api(get_rule_groups=["info/ids_missing"])

    result = run_module(ioa_rule_group, {"group_id": MISSING_ID, "description": "x"})

    assert result["failed"] is True
    assert result["msg"] == "IOA rule group not found: %s" % MISSING_ID
    assert result["changed"] is False
    assert service.calls == [get(MISSING_ID)]


def test_present_deleted_id_fails(api, run_module):
    service = api(get_rule_groups=["crud_get_deleted"])

    result = run_module(ioa_rule_group, by_id(description="x"))

    assert result["failed"] is True
    assert result["msg"] == "IOA rule group not found: %s" % G_ID
    assert service.calls == [get()]


def test_absent_deleted_id_is_unchanged(api, run_module):
    service = api(get_rule_groups=["crud_get_deleted"])

    result = run_module(ioa_rule_group, by_id(state="absent"))

    assert result["changed"] is False
    assert service.calls == [get()]


def test_name_two_matches_fails(api, run_module):
    service = api(query_rule_groups_full=["info/name"])
    name = "ansible-unit-fixture-iorg-a"

    result = run_module(ioa_rule_group, {"name": name, "platform": "Linux"})

    assert result["failed"] is True
    assert result["msg"] == "More than one IOA rule group is named '%s'" % name
    assert service.calls == [search("name:'%s'+platform:'linux'" % name)]


def test_read_error_fails_unchanged(api, run_module):
    service = api(query_rule_groups_full=[Exception("connection reset")])

    result = run_module(ioa_rule_group, by_name())

    assert result["failed"] is True
    assert result["msg"] == ERROR_PREFIX + "connection reset"
    assert result["changed"] is False
    assert service.calls == [search()]


def test_platform_change_fails(api, run_module):
    service = api(get_rule_groups=["crud_get_after_creates"])

    result = run_module(ioa_rule_group, by_id(platform="Windows"))

    assert result["failed"] is True
    assert result["msg"] == (
        "The platform of the IOA rule group is Linux; the platform of a rule group cannot change"
    )
    assert service.calls == [get()]


# Create


def test_create_group_with_rules(api, run_module):
    service = api(
        query_rule_groups_full=["crud_find_missing"],
        create_rule_group=["crud_create_group"],
        get_rule_types=["crud_rule_types"],
        create_rule=["crud_create_rule_process", "crud_create_rule_network"],
        get_rule_groups=["crud_get_after_creates"],
    )

    result = run_module(
        ioa_rule_group, by_name(description=DESCRIPTION, rules=[rule("proc"), net_rule()], _ansible_diff=True)
    )

    assert result["changed"] is True
    # The rule types give the label of the TCP connection type before the first write.
    assert service.calls == [
        search(),
        (RULE_TYPES, {"ids": ["17"]}),
        (CREATE_GROUP, {"body": {"name": NAME, "platform": "linux", "description": DESCRIPTION, "comment": COMMENT}}),
        create_rule_call("proc"),
        create_rule_call("net", "17", NET_FIELDS),
        get(),
    ]
    group = result["ioa_rule_group"]
    assert (group["id"], group["version"]) == (G_ID, 3)
    assert [r["instance_id"] for r in group["rules"]] == [PROC_ID, NET_ID]
    assert result["diff"] == {"before": {}, "after": group_diff(DESCRIPTION, V3_RULES)}


def test_create_without_rules_reads_back(api, run_module):
    service = api(
        query_rule_groups_full=["crud_find_missing"],
        create_rule_group=["crud_create_group"],
        get_rule_groups=["crud_get_after_creates"],
    )

    result = run_module(ioa_rule_group, by_name(comment="fixture comment"))

    assert result["changed"] is True
    assert service.calls == [
        search(),
        (CREATE_GROUP, {"body": {"name": NAME, "platform": "linux", "description": "", "comment": "fixture comment"}}),
        get(),
    ]


def test_create_enabled_group_enables_after_create(api, run_module):
    service = api(
        query_rule_groups_full=["crud_find_missing"],
        create_rule_group=["crud_create_group"],
        update_rule_group=["crud_update_group"],
        get_rule_groups=["crud_get_after_updates"],
    )

    result = run_module(ioa_rule_group, by_name(description=DESCRIPTION, enabled=True))

    assert result["changed"] is True
    assert methods(service) == [SEARCH, CREATE_GROUP, UPDATE_GROUP, GET]
    assert service.calls[2] == update_group_call(1, DESCRIPTION, enabled=True)


def test_create_response_without_group_fails_changed(api, run_module, fixture):
    """The API always returns the new group; the copy has none to reach the check."""
    response = load(fixture, "crud_create_group")
    response["body"]["resources"] = []
    service = api(query_rule_groups_full=["crud_find_missing"], create_rule_group=[response])

    result = run_module(ioa_rule_group, by_name())

    assert result["failed"] is True
    assert result["msg"] == "The API returned no IOA rule group after the create"
    assert result["changed"] is True
    assert methods(service) == [SEARCH, CREATE_GROUP]


def test_check_mode_create_makes_only_reads(api, run_module):
    service = api(query_rule_groups_full=["crud_find_missing"], get_rule_types=["crud_rule_types"])

    result = run_module(
        ioa_rule_group,
        by_name(description=DESCRIPTION, rules=[rule("proc"), net_rule()], _ansible_diff=True),
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["ioa_rule_group"] == {}
    assert service.calls == [search(), (RULE_TYPES, {"ids": ["17"]})]
    assert result["diff"] == {"before": {}, "after": {
        "name": NAME, "platform": "linux", "description": DESCRIPTION, "enabled": False, "rules": V3_RULES,
    }}


# Update


def test_update_group_before_rules_with_versions(api, run_module):
    service = api(
        get_rule_groups=["crud_get_after_creates", "crud_get_after_updates"],
        update_rule_group=["crud_update_group"],
        update_rules_v2=["crud_update_rules"],
    )

    result = run_module(
        ioa_rule_group, by_id(description=CHANGED, rules=[rule("proc", "low"), net_rule()], _ansible_diff=True)
    )

    assert result["changed"] is True
    # Version 3 from the read, then 4 from the group update response.
    assert service.calls == [
        get(), update_group_call(3), update_rules_call(4, (PROC_ID, "proc", "low", False)), get(),
    ]
    assert result["diff"] == {
        "before": group_diff(DESCRIPTION, V3_RULES),
        "after": group_diff(CHANGED, V7_RULES),
    }


def test_no_diff_without_diff_mode(api, run_module):
    api(
        get_rule_groups=["crud_get_after_creates", "crud_get_after_updates"],
        update_rule_group=["crud_update_group"],
    )

    result = run_module(ioa_rule_group, by_id(description=CHANGED))

    assert result["changed"] is True
    assert "diff" not in result


def test_rename_through_group_id(api, run_module):
    service = api(
        get_rule_groups=["crud_get_after_creates", "crud_get_after_creates"],
        update_rule_group=["crud_update_group"],
    )

    result = run_module(ioa_rule_group, by_id(name=" new-name "))

    assert result["changed"] is True
    assert service.calls == [get(), update_group_call(3, DESCRIPTION, name="new-name"), get()]


def test_update_group_response_without_group_reads_again(api, run_module, fixture):
    """The recorded update returns the group; the copy has none to reach the read again."""
    response = load(fixture, "crud_update_group")
    response["body"]["resources"] = []
    service = api(
        get_rule_groups=["crud_get_after_creates", "crud_get_after_updates"],
        update_rule_group=[response],
        update_rules_v2=["crud_update_rules"],
    )

    result = run_module(ioa_rule_group, by_id(description=CHANGED, rules=[rule("proc", "low"), net_rule()]))

    assert result["changed"] is True
    # The version of the read again (7), not of the first read.
    assert service.calls == [
        get(), update_group_call(3), get(), update_rules_call(7, (PROC_ID, "proc", "low", False)), get(),
    ]


def test_new_enabled_rule_is_enabled_after_create(api, run_module):
    service = api(
        get_rule_groups=["crud_get_after_creates", "crud_get_after_updates"],
        create_rule=["crud_create_rule_enabled"],
        update_rules_v2=["crud_update_rules_enable"],
    )

    result = run_module(ioa_rule_group, by_id(rules=[rule("proc"), net_rule(), rule("on", enabled=True)]))

    assert result["changed"] is True
    # Each create bumps the version: 3 + 1.
    assert service.calls == [get(), create_rule_call("on"), update_rules_call(4, (ON_ID, "on", "informational", True)), get()]


def test_new_enabled_rule_without_instance_id_reads_again(api, run_module, fixture):
    """The API returns the new rule; the copy has none to reach the lookup by name."""
    response = load(fixture, "crud_create_rule_enabled")
    response["body"]["resources"] = []
    service = api(
        get_rule_groups=["crud_get_after_creates", "crud_get_after_updates"],
        create_rule=[response],
        update_rules_v2=["crud_update_rules_enable"],
    )

    result = run_module(ioa_rule_group, by_id(rules=[rule("proc"), net_rule(), rule("on", enabled=True)]))

    assert result["changed"] is True
    assert service.calls == [
        get(), create_rule_call("on"), get(), update_rules_call(7, (ON_ID, "on", "informational", True)), get(),
    ]


def test_group_enable_is_the_last_write(api, run_module):
    service = api(
        get_rule_groups=["crud_get_after_creates", "crud_get_after_updates"],
        create_rule=["crud_create_rule_enabled"],
        update_rules_v2=["crud_update_rules_enable"],
        update_rule_group=["crud_update_group"],
    )

    result = run_module(
        ioa_rule_group, by_id(enabled=True, rules=[rule("proc"), net_rule(), rule("on", enabled=True)])
    )

    assert result["changed"] is True
    # The group update takes version 7 from the rule update response.
    assert service.calls == [
        get(),
        create_rule_call("on"),
        update_rules_call(4, (ON_ID, "on", "informational", True)),
        update_group_call(7, enabled=True),
        get(),
    ]


def test_type_change_deletes_and_creates(api, run_module):
    service = api(
        get_rule_groups=["crud_get_after_creates", "crud_get_after_delete_rules", "crud_get_after_updates"],
        delete_rules=["crud_delete_rules"],
        create_rule=["crud_create_rule_process"],
    )

    result = run_module(ioa_rule_group, by_id(rules=[rule("proc"), rule("net")], _ansible_diff=True))

    assert result["changed"] is True
    assert service.calls == [
        get(),
        (DELETE_RULES, {"rule_group_id": G_ID, "ids": [NET_ID], "comment": COMMENT}),
        get(),
        create_rule_call("net"),
        get(),
    ]


def test_check_mode_type_change_diff(api, run_module):
    service = api(get_rule_groups=["crud_get_after_creates"])

    result = run_module(ioa_rule_group, by_id(rules=[rule("proc"), rule("net")], _ansible_diff=True), check_mode=True)

    assert result["changed"] is True
    assert service.calls == [get()]
    assert result["diff"] == {
        "before": group_diff(DESCRIPTION, V3_RULES),
        "after": group_diff(DESCRIPTION, [rule_view("net"), rule_view("proc")]),
    }


def test_purge_deletes_rules_not_listed(api, run_module):
    service = api(
        get_rule_groups=["crud_get_after_updates", "crud_get_after_delete_rules"],
        delete_rules=["crud_delete_rules"],
    )

    result = run_module(
        ioa_rule_group,
        by_id(rules=[rule("proc", "low"), rule("on", enabled=True)], purge_rules=True, _ansible_diff=True),
    )

    assert result["changed"] is True
    assert service.calls == [
        get(), (DELETE_RULES, {"rule_group_id": G_ID, "ids": [NET_ID], "comment": COMMENT}), get(), get(),
    ]
    # The deleted rule stays in rules[] with deleted: true; the module returns only live rules.
    assert [r["name"] for r in result["ioa_rule_group"]["rules"]] == ["proc", "on"]
    assert result["diff"] == {
        "before": group_diff(CHANGED, V7_RULES),
        "after": group_diff(CHANGED, [rule_view("on", enabled=True), rule_view("proc", "low")]),
    }


def test_purge_ignores_deleted_rules(api, run_module):
    service = api(get_rule_groups=["crud_get_after_delete_rules"])

    result = run_module(
        ioa_rule_group, by_id(rules=[rule("proc", "low"), rule("on", enabled=True)], purge_rules=True)
    )

    assert result["changed"] is False
    assert service.calls == [get()]
    assert [r["name"] for r in result["ioa_rule_group"]["rules"]] == ["proc", "on"]


def test_group_gone_after_rule_delete_fails_changed(api, run_module):
    service = api(
        get_rule_groups=["crud_get_after_updates", "crud_get_deleted"],
        delete_rules=["crud_delete_rules"],
    )

    result = run_module(
        ioa_rule_group, by_id(rules=[rule("proc", "low"), rule("on", enabled=True)], purge_rules=True)
    )

    assert result["failed"] is True
    assert result["msg"] == "IOA rule group not found: %s" % G_ID
    assert result["changed"] is True
    assert methods(service) == [GET, DELETE_RULES, GET]


def test_duplicate_live_rule_names_fail(api, run_module):
    service = api(get_rule_groups=["crud_get_dup"])

    result = run_module(ioa_rule_group, {"group_id": DUP_ID, "rules": [rule("same")]})

    assert result["failed"] is True
    assert result["msg"] == "More than one rule of the IOA rule group is named 'same'"
    assert service.calls == [get(DUP_ID)]


def test_check_mode_update_makes_only_reads(api, run_module):
    service = api(get_rule_groups=["crud_get_after_creates"])

    result = run_module(
        ioa_rule_group, by_id(description=CHANGED, enabled=True, rules=[rule("proc", "low"), net_rule()],
                              _ansible_diff=True),
        check_mode=True,
    )

    assert result["changed"] is True
    assert service.calls == [get()]
    assert result["diff"] == {
        "before": group_diff(DESCRIPTION, V3_RULES),
        "after": group_diff(CHANGED, [rule_view("net", rtype="Network Connection"), rule_view("proc", "low")],
                            enabled=True),
    }


# Idempotence


def test_second_run_by_name_makes_no_write(api, run_module):
    service = api(query_rule_groups_full=["crud_find_found"])
    args = by_name(
        description=CHANGED, enabled=False,
        rules=[rule("proc", "low"), net_rule(), rule("on", enabled=True)], _ansible_diff=True,
    )

    result = run_module(ioa_rule_group, args)

    assert result["changed"] is False
    assert service.calls == [search()]
    assert result["diff"] == {"before": group_diff(CHANGED, V7_RULES), "after": group_diff(CHANGED, V7_RULES)}


@pytest.mark.parametrize("check_mode", [False, True])
def test_second_run_by_id_makes_no_write(api, run_module, check_mode):
    service = api(get_rule_groups=["crud_get_after_updates"])

    result = run_module(
        ioa_rule_group,
        by_id(name=NAME, description=CHANGED, rules=[rule("proc", "low"), net_rule(), rule("on", enabled=True)]),
        check_mode=check_mode,
    )

    assert result["changed"] is False
    assert result["ioa_rule_group"]["version"] == 7
    assert service.calls == [get()]


def test_set_field_order_does_not_matter(api, run_module, fixture):
    """The recorded rule has one connection type; the copy has two to test the sort."""
    response = load(fixture, "crud_get_after_updates")
    net = response["body"]["resources"][0]["rules"][1]
    connection = next(f for f in net["field_values"] if f["name"] == "ConnectionType")
    connection["values"] = [{"label": "UDP", "value": "UDP"}, {"label": "TCP", "value": "TCP"}]
    service = api(get_rule_groups=[response])
    wanted = net_rule()
    wanted["fields"]["connection_type"] = ["TCP", "UDP"]

    result = run_module(ioa_rule_group, by_id(rules=[rule("proc", "low"), wanted, rule("on", enabled=True)]))

    assert result["changed"] is False
    assert service.calls == [get()]


@pytest.mark.parametrize(
    "fields",
    [
        {"image_filename": {"include": REGEX, "exclude": ".*other.*"}},
        {"image_filename": {"include": REGEX}, "command_line": {"include": REGEX}},
    ],
)
def test_field_change_updates_the_rule(api, run_module, fields):
    service = api(
        get_rule_groups=["crud_get_after_updates", "crud_get_after_updates"],
        update_rules_v2=["crud_update_rules"],
    )
    wanted = rule("proc", "low", **fields)

    result = run_module(ioa_rule_group, by_id(rules=[wanted, net_rule(), rule("on", enabled=True)]))

    assert result["changed"] is True
    assert methods(service) == [GET, UPDATE_RULES, GET]
    body = service.called(UPDATE_RULES)[0]["body"]
    assert body["rulegroup_version"] == 7
    assert body["rule_updates"][0]["field_values"] == ioa_rule_group_utils.field_values(wanted, {})


@pytest.mark.parametrize("include", [".*", ""])
def test_explicit_default_include_is_ignored(api, run_module, include):
    service = api(get_rule_groups=["crud_get_after_updates"])
    wanted = rule("proc", "low", image_filename={"include": REGEX}, command_line={"include": include})

    result = run_module(ioa_rule_group, by_id(rules=[wanted, net_rule(), rule("on", enabled=True)]))

    assert result["changed"] is False
    assert service.calls == [get()]
    assert [field["name"] for field in ioa_rule_group_utils.field_values(wanted, {})] == ["ImageFilename"]


def test_rules_unset_are_not_managed(api, run_module):
    service = api(get_rule_groups=["crud_get_after_updates"])

    result = run_module(ioa_rule_group, by_id(description=CHANGED))

    assert result["changed"] is False
    assert service.calls == [get()]
    assert len(result["ioa_rule_group"]["rules"]) == 3


# Conflicts and errors after a write


def test_conflict_on_first_write_is_unchanged(api, run_module):
    service = api(get_rule_groups=["crud_get_after_creates"], update_rule_group=["crud_update_group_stale"])

    result = run_module(ioa_rule_group, by_id(description=CHANGED))

    assert result["failed"] is True
    assert result["msg"] == CONFLICT
    assert result["changed"] is False
    assert result["errors"] == [{"code": 409, "message": "rule group version mismatch, reload data and try again"}]
    assert service.calls == [get(), update_group_call(3)]


def test_conflict_after_a_write_is_changed(api, run_module):
    service = api(
        get_rule_groups=["crud_get_after_creates"],
        update_rule_group=["crud_update_group"],
        update_rules_v2=["crud_update_rules_stale"],
    )

    result = run_module(ioa_rule_group, by_id(description=CHANGED, rules=[rule("proc", "low"), net_rule()]))

    assert result["failed"] is True
    assert result["msg"] == CONFLICT
    assert result["changed"] is True
    assert result["errors"][0]["code"] == 409
    assert service.calls == [get(), update_group_call(3), update_rules_call(4, (PROC_ID, "proc", "low", False))]


def test_error_after_a_write_is_changed(api, run_module):
    service = api(
        get_rule_groups=["crud_get_after_creates"],
        create_rule=["crud_create_rule_enabled"],
        update_rules_v2=["crud_update_rules_missing"],
    )

    result = run_module(ioa_rule_group, by_id(rules=[rule("proc"), net_rule(), rule("on", enabled=True)]))

    assert result["failed"] is True
    assert result["msg"] == "rule instance ID 999999 does NOT exist"
    assert result["changed"] is True
    assert result["errors"] == [{"code": 400, "message": "rule instance ID 999999 does NOT exist"}]
    assert methods(service) == [GET, CREATE_RULE, UPDATE_RULES]


def test_refused_first_write_is_changed(api, run_module):
    """current behavior: a refused write (400) also reports changed, as any failure after a write call.

    The response is borrowed: the module always sends the rule type of the group platform, so no
    request of the module gets a 400 on create_rule. The recorded wrong-type 400 stands in for any refusal.
    """
    service = api(get_rule_groups=["crud_get_after_creates"], create_rule=["crud_create_rule_wrong_type"])

    result = run_module(ioa_rule_group, by_id(rules=[rule("proc"), net_rule(), rule("new")]))

    assert result["failed"] is True
    assert result["msg"] == "RuleType platform 'windows' and RuleGroup platform 'linux' do not match"
    assert result["changed"] is True
    assert service.calls == [get(), create_rule_call("new")]


def test_write_exception_keeps_changed(api, run_module):
    service = api(
        query_rule_groups_full=["crud_find_missing"],
        create_rule_group=["crud_create_group"],
        create_rule=[Exception("read timeout")],
    )

    result = run_module(ioa_rule_group, by_name(rules=[rule("proc")]))

    assert result["failed"] is True
    assert result["msg"] == ERROR_PREFIX + "read timeout"
    assert result["changed"] is True
    assert methods(service) == [SEARCH, CREATE_GROUP, CREATE_RULE]


def test_write_not_retried_after_server_error(api, run_module, fixture, clock):
    """No write returns a 5xx on request; the copy puts the recorded get_rules 500 on update_rule_group."""
    response = copy.deepcopy(fixture("ioa_rule_group/rules_error"))
    response["method"] = UPDATE_GROUP
    service = api(get_rule_groups=["crud_get_after_creates"], update_rule_group=[response])

    result = run_module(ioa_rule_group, by_id(description=CHANGED))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == response["body"]["errors"][0]["message"]
    assert service.calls == [get(), update_group_call(3)]
    assert clock.sleeps == []


def create_error(fixture):
    """No create_rule_group returns a 5xx on request (the API gives one often, not on demand).

    The copy puts the recorded get_rules 500 of the same service on create_rule_group.
    """
    response = copy.deepcopy(fixture("ioa_rule_group/rules_error"))
    response["method"] = CREATE_GROUP
    return response


RECOVERED = (
    "The API returned an error on the create, but it created the rule group %s; the module continued with it" % G_ID
)


def warning_texts(result):
    # ansible-core 2.19+ returns each warning as a summary dict.
    return [w["event"]["msg"] if isinstance(w, dict) else w for w in result.get("warnings", [])]


def test_create_server_error_continues_with_the_new_group(api, run_module, fixture, group_clock):
    # The first wait finds nothing (search lag), the second finds the new group.
    service = api(
        query_rule_groups_full=["crud_find_missing", "crud_find_missing", "crud_find_found"],
        create_rule_group=[create_error(fixture)],
        create_rule=["crud_create_rule_process"],
        get_rule_groups=["crud_get_after_creates"],
    )

    result = run_module(ioa_rule_group, by_name(description=DESCRIPTION, rules=[rule("proc")]))

    assert result.get("failed") is not True
    assert result["changed"] is True
    assert warning_texts(result) == [RECOVERED]
    assert service.calls == [
        search(),
        (CREATE_GROUP, {"body": {"name": NAME, "platform": "linux", "description": DESCRIPTION, "comment": COMMENT}}),
        search(),
        search(),
        get(),
        create_rule_call("proc"),
        get(),
    ]
    assert group_clock.sleeps == [2, 4]
    assert result["ioa_rule_group"]["id"] == G_ID


def test_create_server_error_without_a_new_group_fails_changed(api, run_module, fixture, group_clock):
    error = create_error(fixture)
    service = api(query_rule_groups_full=["crud_find_missing"], create_rule_group=[error])

    result = run_module(ioa_rule_group, by_name(rules=[rule("proc")]))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == error["body"]["errors"][0]["message"]
    assert "warnings" not in result
    create = (CREATE_GROUP, {"body": {"name": NAME, "platform": "linux", "description": "", "comment": COMMENT}})
    # One search after each wait, then the failure.
    assert service.calls == [search(), create, search(), search(), search()]
    assert group_clock.sleeps == list(ioa_rule_group_utils.CREATE_RECOVERY_WAITS)


def test_create_server_error_with_two_new_groups_fails_changed(api, run_module, fixture):
    error = create_error(fixture)
    name = "ansible-unit-fixture-iorg-a"
    service = api(query_rule_groups_full=["crud_find_missing", "info/name"], create_rule_group=[error])

    result = run_module(ioa_rule_group, {"name": name, "platform": "Linux"})

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == error["body"]["errors"][0]["message"]
    assert methods(service) == [SEARCH, CREATE_GROUP, SEARCH]
    assert service.calls[2] == search("name:'%s'+platform:'linux'" % name)


def test_create_client_error_is_not_recovered(api, run_module, fixture, group_clock):
    """Only a 5xx starts the search; the recorded create_rule 400 stands in for a refused create."""
    response = load(fixture, "crud_create_rule_wrong_type")
    response["method"] = CREATE_GROUP
    service = api(query_rule_groups_full=["crud_find_missing"], create_rule_group=[response])

    result = run_module(ioa_rule_group, by_name())

    assert result["failed"] is True
    assert result["changed"] is True
    assert methods(service) == [SEARCH, CREATE_GROUP]
    assert group_clock.sleeps == []


# state: absent


def test_absent_deletes_group(api, run_module):
    service = api(get_rule_groups=["crud_get_after_updates"], delete_rule_groups=["crud_delete_group"])

    result = run_module(ioa_rule_group, by_id(state="absent", _ansible_diff=True))

    assert result["changed"] is True
    assert service.calls == [get(), (DELETE_GROUPS, {"ids": [G_ID], "comment": COMMENT})]
    assert result["diff"] == {"before": group_diff(CHANGED, V7_RULES), "after": {}}


def test_absent_by_name_deletes_group(api, run_module):
    service = api(query_rule_groups_full=["crud_find_found"], delete_rule_groups=["crud_delete_group"])

    result = run_module(ioa_rule_group, by_name(state="absent", comment="bye"))

    assert result["changed"] is True
    assert service.calls == [search(), (DELETE_GROUPS, {"ids": [G_ID], "comment": "bye"})]


def test_absent_missing_name_is_unchanged(api, run_module):
    service = api(query_rule_groups_full=["crud_find_missing"])

    result = run_module(ioa_rule_group, by_name(state="absent"))

    assert result["changed"] is False
    assert service.calls == [search()]


def test_check_mode_absent_makes_only_reads(api, run_module):
    service = api(get_rule_groups=["crud_get_after_updates"])

    result = run_module(ioa_rule_group, by_id(state="absent"), check_mode=True)

    assert result["changed"] is True
    assert service.calls == [get()]
    assert not WRITES & set(methods(service))


# Set fields (file_type, connection_type)


def file_rule(name="ftype", file_type=("PE", "ELF")):
    fields = {"file_path": {"include": FILE_REGEX}}
    if file_type is not None:
        fields["file_type"] = list(file_type)
    return rule(name, rtype="File Creation", **fields)


def icmp_rule(name="icmp", connection_type=("ICMP",)):
    fields = {"remote_ip_address": {"include": SET_IP}}
    if connection_type is not None:
        fields["connection_type"] = list(connection_type)
    return rule(name, rtype="Network Connection", **fields)


def excludable(api_name, label, include):
    return {"name": api_name, "label": label, "type": "excludable", "values": [{"label": "include", "value": include}]}


FILE_FIELDS = [
    excludable("FilePath", "File Path", FILE_REGEX),
    {"name": "FileType", "label": "File Type", "type": "set", "values": [
        {"label": "Executable and Linkable Format", "value": "ELF"}, {"label": "PE", "value": "PE"},
    ]},
]
ICMP_FIELDS = [
    {"name": "ConnectionType", "label": "Connection Type", "type": "set",
     "values": [{"label": "ICMP (Ping)", "value": "ICMP"}]},
    excludable("RemoteIPAddress", "Remote IP Address", SET_IP),
]
SET_RULES = [file_rule(), file_rule("fnoset", None), icmp_rule(), icmp_rule("nnoset", None)]


def test_set_fields_send_the_api_labels(api, run_module):
    service = api(
        get_rule_groups=["crud_get_after_creates", "crud_get_set_rules"],
        get_rule_types=["crud_rule_types"],
        create_rule=["crud_create_rule_file_types", "crud_create_rule_icmp"],
    )

    result = run_module(ioa_rule_group, by_id(rules=[rule("proc"), net_rule(), file_rule(), icmp_rule()]))

    assert result["changed"] is True
    assert service.calls == [
        get(),
        (RULE_TYPES, {"ids": ["13", "17"]}),
        create_rule_call("ftype", "13", FILE_FIELDS),
        create_rule_call("icmp", "17", ICMP_FIELDS),
        get(),
    ]


def test_set_field_update_sends_the_api_labels(api, run_module):
    service = api(
        get_rule_groups=["crud_get_set_rules", "crud_get_set_rules"],
        get_rule_types=["crud_rule_types"],
        update_rules_v2=["crud_update_rules"],
    )
    wanted = icmp_rule("nnoset")

    result = run_module(ioa_rule_group, {"group_id": SET_ID, "rules": [file_rule(), wanted]})

    assert result["changed"] is True
    assert methods(service) == [GET, RULE_TYPES, UPDATE_RULES, GET]
    assert service.calls[1] == (RULE_TYPES, {"ids": ["17"]})
    assert service.called(UPDATE_RULES)[0]["body"]["rule_updates"][0]["field_values"] == ICMP_FIELDS


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    "wanted, msg",
    [
        (file_rule(file_type=["pe"]), "Rule 'ftype': 'pe' is not a valid file_type for a Linux File Creation rule"),
        (icmp_rule(connection_type=["PING"]),
         "Rule 'icmp': 'PING' is not a valid connection_type for a Linux Network Connection rule"),
    ],
)
def test_wrong_set_value_fails_before_any_write(api, run_module, check_mode, wanted, msg):
    service = api(get_rule_groups=["crud_get_after_creates"], get_rule_types=["crud_rule_types"])

    result = run_module(ioa_rule_group, by_id(rules=[wanted]), check_mode=check_mode)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert result["changed"] is False
    assert methods(service) == [GET, RULE_TYPES]


def test_check_mode_set_only_rule_is_valid(api, run_module):
    """A rule whose only non-default field is a set field is valid (the API accepts it)."""
    service = api(query_rule_groups_full=["crud_find_missing"], get_rule_types=["crud_rule_types"])
    wanted = rule("ftype", rtype="File Creation", file_type=["PE"])

    result = run_module(ioa_rule_group, by_name(rules=[wanted]), check_mode=True)

    assert result["changed"] is True
    assert service.calls == [search(), (RULE_TYPES, {"ids": ["13"]})]


@pytest.mark.parametrize("check_mode", [False, True])
def test_unset_set_fields_second_run_makes_no_write(api, run_module, check_mode):
    """An unset set field comes back as values: []; the set fields compare on values, not labels."""
    service = api(get_rule_groups=["crud_get_set_rules"])
    rules = copy.deepcopy(SET_RULES)
    # A value in the list twice counts once.
    rules[0]["fields"]["file_type"] = ["ELF", "PE", "PE"]

    result = run_module(ioa_rule_group, {"group_id": SET_ID, "rules": rules, "purge_rules": True}, check_mode=check_mode)

    assert result["changed"] is False
    assert service.calls == [get(SET_ID)]


def test_get_by_ids_fails_on_an_empty_id(api, run_module):
    """The helper checks the IDs itself; the info module checks them before it."""

    class Module:
        def fail_json(self, **kwargs):
            raise SystemExit(kwargs)

    service = api()
    with pytest.raises(SystemExit) as exc:
        ioa_rule_group_utils.get_by_ids(Module(), {}, service, [G_ID, " "])

    assert exc.value.args[0]["msg"] == "Parameter 'ids' must not contain an empty ID"
    assert service.calls == []
    assert ioa_rule_group_utils.clean_ids([" A ", "", "a", "  "]) == ["a"]
