# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy
import json

import pytest

from ansible.errors import AnsibleError
from ansible.inventory.data import InventoryData
from ansible.parsing.dataloader import DataLoader
from ansible.plugins.loader import inventory_loader

from ansible_collections.crowdstrike.falcon.plugins.inventory import falcon_discover
from ansible_collections.crowdstrike.falcon.plugins.plugin_utils import falconpy_utils

PLUGIN = "crowdstrike.falcon.falcon_discover"
CID = "%032d" % 1
ASSETS = ["%s_asset%d" % (CID, n) for n in (1, 2, 3, 4)]
CREDS = {"client_id": "fake-id", "client_secret": "fake-secret"}


@pytest.fixture(autouse=True)
def _no_env_credentials(monkeypatch):
    for name in ("FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_MEMBER_CID", "FALCON_CLOUD"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches the Discover class with recorded responses."""

    def make(query=("query_page1", "query_page2", "query_empty"), hosts=("hosts_page1", "hosts_page2")):
        responses = {"query_hosts": [fixture("discover/" + c) for c in query]}
        if hosts:
            responses["get_hosts"] = [fixture("discover/" + c) for c in hosts]
        return falcon_api(falcon_discover, responses, attr="Discover")

    return make


@pytest.fixture
def parse(tmp_path):
    """Return a function that parses an inventory source with the given options."""

    def run(options=None, creds=True):
        config = dict(plugin=PLUGIN, **(options or {}))
        if creds:
            config.update(CREDS)
        path = tmp_path / "test.falcon_discover.yml"
        # JSON is valid YAML.
        path.write_text(json.dumps(config))
        inventory = InventoryData()
        inventory_loader.get(PLUGIN).parse(inventory, DataLoader(), str(path), cache=False)
        return inventory

    return run


def test_adds_hosts_from_all_pages(api, parse):
    service = api()

    inventory = parse({"filter": "platform_name:'Linux'"})

    assert sorted(inventory.hosts) == ["host1", "host2", "host3", "host4"]
    # The next offset is the current offset plus the page size of 100.
    assert [c["offset"] for c in service.called("query_hosts")] == [None, 100, 102]
    assert service.called("query_hosts")[0] == {"filter": "platform_name:'Linux'", "offset": None, "limit": 100}
    assert service.called("get_hosts") == [{"ids": ASSETS[:2]}, {"ids": ASSETS[2:]}]


def test_ansible_host_is_the_external_ip(api, parse):
    api()

    inventory = parse()

    host_vars = inventory.get_host("host1").vars
    assert host_vars["ansible_host"] == "192.0.2.2"
    assert host_vars["current_local_ip"] == "192.0.2.3"
    assert host_vars["id"] == ASSETS[0]


def test_only_known_fields_become_host_variables(api, parse):
    api()

    inventory = parse()

    # product_type_desc is in the API response but not in the plugin's list.
    assert "product_type_desc" not in inventory.get_host("host1").vars
    assert inventory.get_host("host3").vars["tags"] == ["SensorGroupingTags/tag1"]


@pytest.mark.parametrize("allow_duplicates, expected", [(False, 2), (True, 4)])
def test_duplicate_hostnames(api, parse, allow_duplicates, expected):
    # get_hosts returns the same two hosts for both pages.
    api(hosts=("hosts_page1",))

    inventory = parse({"allow_duplicates": allow_duplicates})

    assert len(inventory.hosts) == expected
    if allow_duplicates:
        assert "host1_%s" % ASSETS[0] in inventory.hosts


def test_keyed_groups(api, parse):
    api()

    inventory = parse({"keyed_groups": [{"key": "platform_name", "prefix": "platform"}]})

    assert len(inventory.groups["platform_Linux"].get_hosts()) == 4


def test_no_hosts(api, parse):
    service = api(query=("query_empty",), hosts=())

    inventory = parse()

    assert inventory.hosts == {}
    assert "get_hosts" not in [m for m, _kwargs in service.calls]


def test_missing_credentials_raise(api, parse):
    service = api(query=(), hosts=())

    with pytest.raises(Exception, match="You must provide a client_id and client_secret"):
        parse(creds=False)
    assert service.calls == []


def test_cloud_from_environment(monkeypatch, api, parse):
    monkeypatch.setenv("FALCON_CLOUD", "eu-1")
    service = api(query=("query_empty",), hosts=())
    created = []
    monkeypatch.setattr(falcon_discover, "Discover", lambda **kwargs: created.append(kwargs) or service)

    parse()

    assert created[0]["base_url"] == "https://api.eu-1.crowdstrike.com"


def test_cloud_option_overrides_environment(monkeypatch, api, parse):
    monkeypatch.setenv("FALCON_CLOUD", "eu-1")
    service = api(query=("query_empty",), hosts=())
    created = []
    monkeypatch.setattr(falcon_discover, "Discover", lambda **kwargs: created.append(kwargs) or service)

    parse({"cloud": "us-2"})

    assert created[0]["base_url"] == "https://api.us-2.crowdstrike.com"


@pytest.mark.parametrize("cloud", sorted(falconpy_utils.CLOUD_URLS))
def test_each_cloud_is_sent_as_its_url(monkeypatch, api, parse, cloud):
    service = api(query=("query_empty",), hosts=())
    created = []
    monkeypatch.setattr(falcon_discover, "Discover", lambda **kwargs: created.append(kwargs) or service)

    parse({"cloud": cloud})

    assert created[0]["base_url"] == falconpy_utils.CLOUD_URLS[cloud]


def test_api_error_raises_ansible_error(api, parse):
    api(query=("query_bad_filter",), hosts=())

    with pytest.raises(AnsibleError, match="Unable to query hosts: .*cannot be parsed"):
        parse({"filter": "hostname:'"})


def without_method(response):
    response = copy.deepcopy(response)
    del response["method"]
    return response


def test_list_error_message_has_the_status_code(api, parse):
    api(query=("query_bad_filter",), hosts=())

    with pytest.raises(AnsibleError) as error:
        parse({"filter": "hostname:'"})

    assert str(error.value) == (
        "Unable to query hosts: hostname:' filter is invalid, cannot be parsed (status code 400)"
    )


@pytest.mark.parametrize(
    "body",
    [None, {}, {"errors": None}, {"errors": []}],
    ids=["no-body", "no-errors-key", "errors-null", "errors-empty"],
)
def test_list_error_without_messages_raises_with_the_status_code(falcon_api, fixture, parse, body):
    # The API always sends an errors list for a failed list call, so the
    # recorder cannot record a body without one. Change a copy of the
    # recorded error response to check that the plugin does not need it.
    response = without_method(fixture("discover/query_bad_filter"))
    response["status_code"] = 500
    response["body"] = body
    falcon_api(falcon_discover, {"query_hosts": [response]}, attr="Discover")

    with pytest.raises(AnsibleError) as error:
        parse()

    assert str(error.value) == "Unable to query hosts (status code 500)"


def test_details_error_raises_with_status_code_and_message(falcon_api, fixture, parse):
    # No recorded fixture has a failed get_hosts call, so change a copy of
    # the recorded list error for the details response.
    response = without_method(fixture("discover/query_bad_filter"))
    service = falcon_api(
        falcon_discover,
        {"query_hosts": [fixture("discover/query_page1")], "get_hosts": [response]},
        attr="Discover",
    )

    with pytest.raises(AnsibleError) as error:
        parse()

    assert str(error.value) == (
        "Unable to get host details: hostname:' filter is invalid, cannot be parsed (status code 400)"
    )
    assert [m for m, _kwargs in service.calls] == ["query_hosts", "get_hosts"]


def test_details_with_null_resources_raises_the_error_not_a_type_error(falcon_api, fixture, parse):
    # No recorded fixture has a failed get_hosts call: change a copy of the recorded list error.
    response = without_method(fixture("discover/query_bad_filter"))
    response["status_code"] = 500
    response["body"]["errors"] = None
    falcon_api(
        falcon_discover,
        {"query_hosts": [fixture("discover/query_page1")], "get_hosts": [response]},
        attr="Discover",
    )

    with pytest.raises(AnsibleError) as error:
        parse()

    assert str(error.value) == "Unable to get host details (status code 500)"


def test_details_with_null_resources_and_ok_status_adds_no_hosts(falcon_api, fixture, parse):
    # No recorded fixture has a 200 details response with null resources:
    # change a copy of a recorded details response.
    response = without_method(fixture("discover/hosts_page1"))
    response["body"]["resources"] = None
    falcon_api(
        falcon_discover,
        {
            "query_hosts": [fixture("discover/query_page1"), fixture("discover/query_empty")],
            "get_hosts": [response],
        },
        attr="Discover",
    )

    result = parse()

    assert result.hosts == {}


def test_pagination_ends_when_details_return_fewer_hosts_than_ids(falcon_api, fixture, parse):
    # The details call can return fewer hosts than ids. The query then never
    # reaches the total, so the loop must end on the empty page.
    one_host = without_method(fixture("discover/hosts_page1"))
    one_host["body"]["resources"] = one_host["body"]["resources"][:1]
    service = falcon_api(
        falcon_discover,
        {
            "query_hosts": [fixture("discover/query_page1"), fixture("discover/query_empty")],
            "get_hosts": [one_host],
        },
        attr="Discover",
    )

    inventory = parse()

    assert sorted(inventory.hosts) == ["host1"]
    assert [c["offset"] for c in service.called("query_hosts")] == [None, 100]
    assert len(service.called("get_hosts")) == 1


@pytest.mark.parametrize("version, supported", [("1.10.0", True), ("1.6.4", False)])
def test_falconpy_version_is_compared_as_numbers(monkeypatch, api, parse, version, supported):
    monkeypatch.setattr(falconpy_utils, "_VERSION", version)
    service = api(query=("query_empty",), hosts=())

    if supported:
        parse()
        assert service.called("query_hosts")
    else:
        with pytest.raises(AnsibleError, match=r"Unsupported FalconPy version: 1\.6\.4\. Upgrade to 1\.6\.5 or higher\."):
            parse()
        assert service.calls == []


@pytest.mark.parametrize(
    "name, valid",
    [("test.falcon_discover.yml", True), ("test.falcon_discover.yaml", True), ("test.yml", False)],
)
def test_verify_file(tmp_path, name, valid):
    path = tmp_path / name
    path.write_text("plugin: %s\n" % PLUGIN)

    assert inventory_loader.get(PLUGIN).verify_file(str(path)) is valid
