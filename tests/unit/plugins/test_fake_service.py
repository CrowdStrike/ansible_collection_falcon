# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Tests for the FakeService in conftest.py."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy
import types

import pytest
from falconpy import APIHarnessV2, HostGroup, Hosts


@pytest.fixture
def service(falcon_api):
    """Return a function that makes a FakeService for a stand-in plugin."""

    def make(responses, spec=HostGroup):
        plugin = types.SimpleNamespace(authenticate=None)
        return falcon_api(plugin, responses, spec=spec)

    return make


def test_fixture_from_the_called_method_is_returned(service, fixture):
    fake = service({"get_host_groups": [fixture("host_group/get_one")]})

    result = fake.get_host_groups(ids=["1"])

    assert result["status_code"] == 200
    assert "method" not in result
    assert fake.unexpected == []


def test_fixture_from_another_method_fails_the_test(service, fixture):
    fake = service({"create_host_groups": [fixture("host_group/get_one")]})

    with pytest.raises(AssertionError) as err:
        fake.create_host_groups(body={})

    assert str(err.value) == "response recorded from get_host_groups returned for create_host_groups"
    # _no_unexpected_api_calls fails the test at teardown for this entry, so
    # clear it after the check.
    assert fake.unexpected == [("create_host_groups", {"body": {}})]
    fake.unexpected = []


def test_override_and_command_fixtures_match_their_keys(service, fixture):
    fake = service(
        {
            "override:GET /sensors/combined/installers/v2": [fixture("sensor_download/installers_linux")],
            "command:ExternalGetDataConnectionToken": [fixture("ngsiem/token_first")],
        },
        spec=[Hosts, APIHarnessV2],
    )

    fake.override("GET", "/sensors/combined/installers/v2", parameters={})
    fake.command("ExternalGetDataConnectionToken", id="1")

    assert fake.unexpected == []


def test_response_without_method_key_is_returned(service, fixture):
    response = copy.deepcopy(fixture("host_group/get_one"))
    del response["method"]
    fake = service({"create_host_groups": [response, {"status_code": 500, "body": {}}]})

    assert fake.create_host_groups(body={})["status_code"] == 200
    assert fake.create_host_groups(body={})["status_code"] == 500
    assert fake.unexpected == []


def _take_unexpected(fake):
    """Return and clear the unexpected calls, so that teardown does not fail the test."""
    unexpected, fake.unexpected = fake.unexpected, []
    return unexpected


def test_method_that_the_class_does_not_have_fails(service):
    fake = service({"get_host_group": [{"status_code": 200, "body": {}}]})

    with pytest.raises(AssertionError) as err:
        fake.get_host_group(ids=["1"])

    assert str(err.value) == "get_host_group is not a method of HostGroup in the installed FalconPy"
    assert _take_unexpected(fake) == [("get_host_group", {"ids": ["1"]})]


def test_command_needs_a_class_with_command(service, fixture):
    # The service classes have override() but not command(): only the Uber class has it.
    fake = service({"command:ExternalGetDataConnectionToken": [fixture("ngsiem/token_first")]}, spec=Hosts)

    with pytest.raises(AssertionError, match="command is not a method of Hosts"):
        fake.command("ExternalGetDataConnectionToken", id="1")

    assert _take_unexpected(fake) == [("command:ExternalGetDataConnectionToken", {"id": "1"})]


def test_fake_without_a_class_fails(service):
    fake = service({"get_host_groups": [{"status_code": 200, "body": {}}]}, spec=None)

    with pytest.raises(AssertionError, match="no FalconPy class for get_host_groups"):
        fake.get_host_groups(ids=["1"])

    assert len(_take_unexpected(fake)) == 1


def test_authenticate_binds_the_class_of_its_call(falcon_api, fixture):
    plugin = types.SimpleNamespace(authenticate=None)
    fake = falcon_api(plugin, {"get_host_groups": [fixture("host_group/get_one")]})

    # module_utils order: authenticate(module, cls)
    assert plugin.authenticate(object(), HostGroup) is fake
    assert fake.specs == [HostGroup]
    assert fake.get_host_groups(ids=["1"])["status_code"] == 200


def test_authenticate_binds_the_class_in_plugin_utils_order(falcon_api):
    plugin = types.SimpleNamespace(authenticate=None)
    fake = falcon_api(plugin, {})

    # plugin_utils order: authenticate(cls, get_option)
    plugin.authenticate(Hosts, lambda name: None)

    assert fake.specs == [Hosts]


def test_attr_that_is_a_falconpy_class_binds_it(falcon_api):
    plugin = types.SimpleNamespace(Hosts=Hosts)
    fake = falcon_api(plugin, {}, attr="Hosts")

    assert fake.specs == [Hosts]
    assert plugin.Hosts(client_id="x") is fake


def test_spec_must_be_a_falconpy_class(falcon_api):
    with pytest.raises(TypeError, match="spec must be a FalconPy service class"):
        falcon_api(types.SimpleNamespace(authenticate=None), {}, spec=dict)
