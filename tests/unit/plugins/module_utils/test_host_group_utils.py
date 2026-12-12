# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for the shared host group code in module_utils/host_group_utils.py."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from falconpy import HostGroup

from ansible_collections.crowdstrike.falcon.plugins.module_utils import host_group_utils

# The group that record_prevention_policy() found by name, after sanitizing.
GROUP_NAME = "ansible-unit-fixture-pp-a"
GROUP_ID = "00000000000000000000000000000008"
OTHER_ID = "00000000000000000000000000000009"
MEMBER_GROUP_ID = "00000000000000000000000000000001"


class Failed(Exception):
    """Raised by FakeModule.fail_json, as AnsibleModule.fail_json exits."""

    def __init__(self, kwargs):
        super(Failed, self).__init__(kwargs.get("msg"))
        self.kwargs = kwargs


class FakeModule(object):
    """The parts of AnsibleModule that the helpers use."""

    params = {}

    def fail_json(self, **kwargs):
        raise Failed(kwargs)


@pytest.fixture
def client(falcon_api, fixture):
    """Return a function that makes a HostGroup FakeService with recorded responses."""

    def make(**responses):
        service = falcon_api(
            host_group_utils,
            {method: [case if isinstance(case, dict) else fixture(case) for case in cases]
             for method, cases in responses.items()},
            attr="_unit_test_host_group",
            spec=HostGroup,
        )
        return service

    return make


@pytest.mark.parametrize(
    "value, expected",
    [
        ("abcdef1234567890abcdef1234567890", True),
        ("ABCDEF1234567890ABCDEF1234567890", True),
        ("abcdefg", False),
        ("Web Servers", False),
        ("abcdef1234567890abcdef1234567890:1.0", False),
        ("12345678-1234-1234-1234-123456789012", False),
        ("abcdef1234567890abcdef123456789", False),
    ],
)
def test_is_group_id(value, expected):
    assert host_group_utils.is_group_id(value) is expected


def test_resolve_none_stays_none(client):
    service = client()

    assert host_group_utils.resolve_host_groups(FakeModule(), {}, lambda: service, None) is None
    assert service.calls == []


def test_resolve_ids_only_makes_no_call():
    def no_client():
        raise AssertionError("the client must not be built for a list of IDs")

    result = host_group_utils.resolve_host_groups(
        FakeModule(), {}, no_client, [" %s " % GROUP_ID.upper(), GROUP_ID, OTHER_ID]
    )

    assert result == [GROUP_ID, OTHER_ID]


def test_resolve_names_keeps_order_and_counts_each_id_once(client):
    service = client(query_combined_host_groups=["prevention_policy/hg_search_by_name"])

    result = host_group_utils.resolve_host_groups(
        FakeModule(), {}, lambda: service, [OTHER_ID, GROUP_NAME.title(), GROUP_ID]
    )

    assert result == [OTHER_ID, GROUP_ID]
    assert service.calls == [
        ("query_combined_host_groups", {"filter": "name:['%s']" % GROUP_NAME, "limit": 500, "offset": 0})
    ]


def test_resolve_name_needs_the_exact_name(client, fixture):
    # The search can return a group with another name (the API filter is not
    # always exact), and the module keeps only the exact name.
    page = copy.deepcopy(fixture("prevention_policy/hg_search_by_name"))
    page["body"]["resources"][0]["name"] = GROUP_NAME + "-other"
    service = client(query_combined_host_groups=[page])

    with pytest.raises(Failed) as error:
        host_group_utils.resolve_host_groups(FakeModule(), {}, lambda: service, [GROUP_NAME])

    assert error.value.kwargs["msg"] == "Host groups not found: %s" % GROUP_NAME


def test_resolve_escapes_quotes(client):
    service = client(query_combined_host_groups=["prevention_policy/hg_search_by_name"])

    with pytest.raises(Failed):
        host_group_utils.resolve_host_groups(FakeModule(), {}, lambda: service, ["O'Brien \\ Hosts"])

    assert service.calls[0][1]["filter"] == "name:['o\\'brien \\\\ hosts']"


def test_check_host_groups_found_passes(client):
    service = client(get_host_groups=["prevention_policy/hg_get_found"])

    host_group_utils.check_host_groups(FakeModule(), {}, lambda: service, [GROUP_ID, OTHER_ID], "policy")

    assert service.calls == [("get_host_groups", {"ids": [GROUP_ID, OTHER_ID]})]


def test_check_host_groups_some_missing_fails(client):
    service = client(get_host_groups=["prevention_policy/hg_get_some_missing"])
    missing = "00000000000000000000000000000005"

    with pytest.raises(Failed) as error:
        host_group_utils.check_host_groups(FakeModule(), {}, lambda: service, [GROUP_ID, missing], "policy")

    assert error.value.kwargs["msg"] == "Host groups not found: %s" % missing


def test_check_host_groups_normalizes_the_ids(client):
    service = client(get_host_groups=["prevention_policy/hg_get_found"])

    host_group_utils.check_host_groups(
        FakeModule(), {}, lambda: service, [" %s " % GROUP_ID.upper(), OTHER_ID, GROUP_ID], "policy"
    )

    assert service.calls == [("get_host_groups", {"ids": [GROUP_ID, OTHER_ID]})]


def test_check_host_groups_empty_makes_no_call():
    def no_client():
        raise AssertionError("the client must not be built for no groups")

    host_group_utils.check_host_groups(FakeModule(), {}, no_client, [], "policy")


def test_group_member_ids_reads_every_page(client, fixture):
    first = copy.deepcopy(fixture("host_group/member_ids_empty"))
    first["body"]["resources"] = ["A" * 32, "b" * 32]
    first["body"]["meta"]["pagination"]["total"] = 3
    second = copy.deepcopy(fixture("host_group/member_ids_empty"))
    second["body"]["resources"] = ["c" * 32]
    second["body"]["meta"]["pagination"].update(offset=2, total=3)
    service = client(query_group_members=[first, second])

    members = host_group_utils.group_member_ids(FakeModule(), {}, service, MEMBER_GROUP_ID)

    assert members == {"a" * 32, "b" * 32, "c" * 32}
    assert [kwargs["offset"] for _method, kwargs in service.calls] == [0, 2]


def test_group_member_ids_missing_group_fails(client):
    service = client(query_group_members=["host_group/member_ids_missing_group"])

    with pytest.raises(Failed) as error:
        host_group_utils.group_member_ids(FakeModule(), {}, service, "f" * 32)

    assert error.value.kwargs["msg"] == "Group not found"


@pytest.mark.parametrize(
    "wanted, current, kwargs, expected",
    [
        (None, {"a"}, {"purge": True}, ([], [])),
        (["a", "b"], {"a", "c"}, {}, (["b"], [])),
        (["a", "b"], {"a", "c"}, {"purge": True}, (["b"], ["c"])),
        ([], {"a", "c"}, {"purge": True}, ([], ["a", "c"])),
        (["a", "b"], {"a", "c"}, {"action": "add"}, (["b"], [])),
        (["a", "b"], {"a", "c"}, {"action": "remove"}, ([], ["a"])),
        (["a"], {"a"}, {}, ([], [])),
        ([" %s " % ("A" * 32)], {"a" * 32}, {"purge": True}, ([], [])),
    ],
    ids=["not-set", "add-missing", "purge", "purge-all", "action-add", "action-remove", "no-change", "normalized"],
)
def test_membership_changes(wanted, current, kwargs, expected):
    assert host_group_utils.membership_changes(wanted, current, **kwargs) == expected
