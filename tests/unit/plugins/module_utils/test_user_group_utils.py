# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for the shared user group reads in module_utils/user_group_utils.py."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from falconpy import FlightControl

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils, user_group_utils

GET = "get_user_groups_by_id"
MEMBERS = "get_user_group_members_by_id"
GROUP_A = "00000000000000000000000000000001"
MISSING = "00000000000000000000000000000006"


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


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The read retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


@pytest.fixture
def client(falcon_api, fixture):
    """Return a function that makes a FlightControl FakeService with recorded responses."""

    def make(**responses):
        return falcon_api(
            user_group_utils,
            {method: [fixture("user_group/" + case) for case in cases] for method, cases in responses.items()},
            attr="_unit_test_flight_control",
            spec=FlightControl,
        )

    return make


def test_get_groups_missing_ok_keeps_the_found_group_of_a_mixed_chunk(client):
    """The API answers a chunk with any missing ID with a 400 and no groups, so each ID is read again."""
    service = client(get_user_groups_by_id=["get_found_missing", "get_created", "get_missing"])

    groups = user_group_utils.get_groups(FakeModule(), {}, service, [GROUP_A, MISSING], missing_ok=True)

    assert [g["user_group_id"] for g in groups] == [GROUP_A]
    assert service.calls == [
        (GET, {"ids": [GROUP_A, MISSING]}), (GET, {"ids": [GROUP_A]}), (GET, {"ids": [MISSING]}),
    ]


def test_read_groups_missing_ok_reads_members_of_the_found_group_only(client):
    service = client(
        get_user_groups_by_id=["get_found_missing", "get_created", "get_missing"],
        get_user_group_members_by_id=["members_empty"],
    )

    groups = user_group_utils.read_groups(FakeModule(), {}, service, [GROUP_A, MISSING], missing_ok=True)

    assert [g["user_group_id"] for g in groups] == [GROUP_A]
    assert service.calls == [
        (GET, {"ids": [GROUP_A, MISSING]}), (GET, {"ids": [GROUP_A]}), (GET, {"ids": [MISSING]}),
        (MEMBERS, {"ids": [GROUP_A]}),
    ]


def test_get_groups_missing_ok_single_missing_id_is_not_read_again(client):
    service = client(get_user_groups_by_id=["get_missing"])

    groups = user_group_utils.get_groups(FakeModule(), {}, service, [MISSING], missing_ok=True)

    assert groups == []
    assert service.calls == [(GET, {"ids": [MISSING]})]


def test_get_groups_without_missing_ok_fails_on_a_mixed_chunk(client):
    service = client(get_user_groups_by_id=["get_found_missing"])

    with pytest.raises(Failed) as failed:
        user_group_utils.get_groups(FakeModule(), {}, service, [GROUP_A, MISSING])

    assert failed.value.kwargs["msg"] == "Invalid User Group ID=%s" % MISSING
    assert service.calls == [(GET, {"ids": [GROUP_A, MISSING]})]
