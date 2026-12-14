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

from ansible_collections.crowdstrike.falcon.plugins.inventory import falcon_hosts
from ansible_collections.crowdstrike.falcon.plugins.plugin_utils import falconpy_utils

PLUGIN = "crowdstrike.falcon.falcon_hosts"
HOSTS = ["%032d" % n for n in (1, 2, 3, 4)]
CREDS = {"client_id": "fake-id", "client_secret": "fake-secret"}


@pytest.fixture(autouse=True)
def _no_env_credentials(monkeypatch):
    for name in ("FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_MEMBER_CID", "FALCON_CLOUD"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches the Hosts class with recorded responses."""

    def make(scroll=("scroll_page1", "scroll_page2", "scroll_empty"), details=("details_page1", "details_page2")):
        responses = {"query_devices_by_filter_scroll": [fixture("hosts/" + c) for c in scroll]}
        if details:
            responses["get_device_details"] = [fixture("hosts/" + c) for c in details]
        return falcon_api(falcon_hosts, responses, attr="Hosts")

    return make


@pytest.fixture
def parse(tmp_path):
    """Return a function that parses an inventory source with the given options."""

    def run(options=None, creds=True, cache=True, inventory=None):
        config = dict(plugin=PLUGIN, **(options or {}))
        if creds:
            config.update(CREDS)
        path = tmp_path / "test.falcon_hosts.yml"
        # JSON is valid YAML.
        path.write_text(json.dumps(config))
        plugin = inventory_loader.get(PLUGIN)
        inventory = inventory or InventoryData()
        plugin.parse(inventory, DataLoader(), str(path), cache=cache)
        return inventory, plugin

    return run


def test_adds_hosts_from_all_pages(api, parse):
    service = api()

    inventory, _plugin = parse({"filter": "platform_name:'Linux'"})

    # The fourth host has no hostname, so its external IP is used.
    assert sorted(inventory.hosts) == ["192.0.2.6", "host1", "host2", "host3"]
    assert [c["offset"] for c in service.called("query_devices_by_filter_scroll")] == [
        None, "opaque-token-1", "opaque-token-2",
    ]
    assert service.called("query_devices_by_filter_scroll")[0]["filter"] == "platform_name:'Linux'"
    assert service.called("get_device_details") == [{"ids": HOSTS[:2]}, {"ids": HOSTS[2:]}]


def test_host_variables_are_the_api_fields(api, parse):
    api()

    inventory, _plugin = parse()

    host_vars = inventory.get_host("host1").vars
    assert host_vars["device_id"] == HOSTS[0]
    assert host_vars["platform_name"] == "Linux"
    assert host_vars["local_ip"] == "192.0.2.3"


def test_hostnames_preference(api, parse):
    api()

    inventory, _plugin = parse({"hostnames": ["device_id"]})

    assert sorted(inventory.hosts) == HOSTS


def test_compose_and_groups(api, parse):
    api()

    inventory, _plugin = parse(
        {
            "compose": {"ansible_host": "external_ip"},
            "groups": {"servers": "product_type_desc == 'Server'"},
            "keyed_groups": [{"key": "platform_name", "prefix": "platform"}],
        }
    )

    assert inventory.get_host("host1").vars["ansible_host"] == "192.0.2.2"
    # The fourth record is a Kubernetes cluster, not a server.
    assert sorted(h.name for h in inventory.groups["servers"].get_hosts()) == ["host1", "host2", "host3"]
    assert [h.name for h in inventory.groups["platform_K8S"].get_hosts()] == ["192.0.2.6"]
    assert "platform_Linux" in inventory.groups


def test_no_hosts(api, parse):
    service = api(scroll=("scroll_empty",), details=())

    inventory, _plugin = parse()

    assert inventory.hosts == {}
    assert "get_device_details" not in [m for m, _kwargs in service.calls]


def test_cached_hosts_are_used(api, parse, tmp_path):
    options = {
        "cache": True,
        "cache_plugin": "ansible.builtin.jsonfile",
        "cache_connection": str(tmp_path / "cache"),
    }
    api()
    # A refresh (cache=False) gets the hosts from the API and stores them.
    _inventory, plugin = parse(options, cache=False)
    plugin.update_cache_if_changed()
    service = api(scroll=(), details=())

    inventory, _plugin = parse(options)

    assert sorted(inventory.hosts) == ["192.0.2.6", "host1", "host2", "host3"]
    assert service.calls == []


def test_credentials_from_environment(monkeypatch, api, parse):
    monkeypatch.setenv("FALCON_CLIENT_ID", "env-id")
    monkeypatch.setenv("FALCON_CLIENT_SECRET", "env-secret")
    service = api(scroll=("scroll_empty",), details=())
    created = []
    monkeypatch.setattr(falcon_hosts, "Hosts", lambda **kwargs: created.append(kwargs) or service)

    parse(creds=False)

    assert created == [{"client_id": "env-id", "client_secret": "env-secret", "base_url": "https://api.crowdstrike.com"}]


def test_cloud_from_environment(monkeypatch, api, parse):
    monkeypatch.setenv("FALCON_CLOUD", "eu-1")
    service = api(scroll=("scroll_empty",), details=())
    created = []
    monkeypatch.setattr(falcon_hosts, "Hosts", lambda **kwargs: created.append(kwargs) or service)

    parse()

    assert created[0]["base_url"] == "https://api.eu-1.crowdstrike.com"


def test_cloud_option_overrides_environment(monkeypatch, api, parse):
    monkeypatch.setenv("FALCON_CLOUD", "eu-1")
    service = api(scroll=("scroll_empty",), details=())
    created = []
    monkeypatch.setattr(falcon_hosts, "Hosts", lambda **kwargs: created.append(kwargs) or service)

    parse({"cloud": "us-2"})

    assert created[0]["base_url"] == "https://api.us-2.crowdstrike.com"


@pytest.mark.parametrize("cloud", sorted(falconpy_utils.CLOUD_URLS))
def test_each_cloud_is_sent_as_its_url(monkeypatch, api, parse, cloud):
    service = api(scroll=("scroll_empty",), details=())
    created = []
    monkeypatch.setattr(falcon_hosts, "Hosts", lambda **kwargs: created.append(kwargs) or service)

    parse({"cloud": cloud})

    assert created[0]["base_url"] == falconpy_utils.CLOUD_URLS[cloud]


@pytest.mark.parametrize(
    "options, creds, message",
    [
        ({}, False, "You must provide a client_id and client_secret"),
        ({"cloud": "mars-1"}, True, "Invalid cloud region: 'mars-1'"),
    ],
    ids=["no-credentials", "bad-cloud"],
)
def test_invalid_configuration_raises(api, parse, options, creds, message):
    service = api(scroll=(), details=())

    with pytest.raises(Exception, match=message):
        parse(options, creds=creds)
    assert service.calls == []


def test_api_error_raises_ansible_error(api, parse):
    api(scroll=("scroll_bad_filter",), details=())

    with pytest.raises(AnsibleError, match="Unable to query hosts: .*Invalid filter expression"):
        parse({"filter": "hostname:'"})


def without_method(response):
    response = copy.deepcopy(response)
    del response["method"]
    return response


def test_list_error_message_has_the_status_code(api, parse):
    api(scroll=("scroll_bad_filter",), details=())

    with pytest.raises(AnsibleError) as error:
        parse({"filter": "hostname:'"})

    assert str(error.value) == "Unable to query hosts: Invalid filter expression supplied (status code 400)"


@pytest.mark.parametrize(
    "body",
    [None, {}, {"errors": None}, {"errors": []}],
    ids=["no-body", "no-errors-key", "errors-null", "errors-empty"],
)
def test_list_error_without_messages_raises_with_the_status_code(falcon_api, fixture, parse, body):
    # The API always sends an errors list for a failed list call, so the
    # recorder cannot record a body without one. Change a copy of the
    # recorded error response to check that the plugin does not need it.
    response = without_method(fixture("hosts/scroll_bad_filter"))
    response["status_code"] = 500
    response["body"] = body
    falcon_api(falcon_hosts, {"query_devices_by_filter_scroll": [response]}, attr="Hosts")

    with pytest.raises(AnsibleError) as error:
        parse()

    assert str(error.value) == "Unable to query hosts (status code 500)"


def test_details_error_raises_with_status_code_and_message(api, parse):
    service = api(scroll=("scroll_page1",), details=("details_missing",))

    with pytest.raises(AnsibleError) as error:
        parse()

    assert str(error.value) == (
        "Unable to get host details: invalid device id [00000000000000000000000000000033] (status code 400)"
    )
    assert [m for m, _kwargs in service.calls] == ["query_devices_by_filter_scroll", "get_device_details"]


def test_details_with_null_resources_raises_the_error_not_a_type_error(falcon_api, fixture, parse):
    # The recorder cannot make the API return null resources with an error
    # status, so change a copy of the recorded details error.
    response = without_method(fixture("hosts/details_missing"))
    response["status_code"] = 500
    response["body"]["errors"] = None
    response["body"]["resources"] = None
    falcon_api(
        falcon_hosts,
        {
            "query_devices_by_filter_scroll": [fixture("hosts/scroll_page1")],
            "get_device_details": [response],
        },
        attr="Hosts",
    )

    with pytest.raises(AnsibleError) as error:
        parse()

    assert str(error.value) == "Unable to get host details (status code 500)"


def test_details_with_null_resources_and_ok_status_adds_no_hosts(falcon_api, fixture, parse):
    # No recorded fixture has a 200 details response with null resources:
    # change a copy of a recorded details response.
    response = without_method(fixture("hosts/details_page1"))
    response["body"]["resources"] = None
    falcon_api(
        falcon_hosts,
        {
            "query_devices_by_filter_scroll": [fixture("hosts/scroll_page1"), fixture("hosts/scroll_empty")],
            "get_device_details": [response],
        },
        attr="Hosts",
    )

    result = parse()

    assert result[0].hosts == {}


def test_pagination_ends_when_details_return_fewer_hosts_than_ids(falcon_api, fixture, parse):
    # The details call can return fewer hosts than ids. The scroll then never
    # reaches the total, so the loop must end on the empty page.
    one_host = without_method(fixture("hosts/details_page1"))
    one_host["body"]["resources"] = one_host["body"]["resources"][:1]
    service = falcon_api(
        falcon_hosts,
        {
            "query_devices_by_filter_scroll": [
                fixture("hosts/scroll_page1"),
                fixture("hosts/scroll_page2"),
                fixture("hosts/scroll_empty"),
            ],
            "get_device_details": [one_host],
        },
        attr="Hosts",
    )

    inventory, _plugin = parse()

    assert sorted(inventory.hosts) == ["host1"]
    assert [c["offset"] for c in service.called("query_devices_by_filter_scroll")] == [
        None, "opaque-token-1", "opaque-token-2",
    ]
    assert len(service.called("get_device_details")) == 2


@pytest.mark.parametrize("version, supported", [("1.10.0", True), ("1.6.4", False)])
def test_falconpy_version_is_compared_as_numbers(monkeypatch, api, parse, version, supported):
    monkeypatch.setattr(falconpy_utils, "_VERSION", version)
    service = api(scroll=("scroll_empty",), details=())

    if supported:
        parse()
        assert service.called("query_devices_by_filter_scroll")
    else:
        with pytest.raises(AnsibleError, match=r"Unsupported FalconPy version: 1\.6\.4\. Upgrade to 1\.6\.5 or higher\."):
            parse()
        assert service.calls == []


@pytest.mark.parametrize(
    "name, valid",
    [("test.falcon_hosts.yml", True), ("test.falcon_hosts.yaml", True), ("test.yml", False)],
)
def test_verify_file(tmp_path, name, valid):
    path = tmp_path / name
    path.write_text("plugin: %s\n" % PLUGIN)

    assert inventory_loader.get(PLUGIN).verify_file(str(path)) is valid
