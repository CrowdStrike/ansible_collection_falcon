# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import (
    network_containment_allowlist_rule_info as module,
)

FIXTURES = "network_containment_allowlist_rule/"
QUERY = "query_allowlist_rules"
GET = "get_allowlist_rules"

# The rules that record_network_containment_allowlist_rule() made, sorted by ID.
RANGE_ID = "containment|192.0.2.0/24"
RANGE6_ID = "containment|2001:db8::/32"
DNS_ID = "containment|dns|198.51.100.53"
NOSUB_ID = "containment|nosub.ansible-unit-fixture-ncal.example"
SUB_ID = "containment|sub.ansible-unit-fixture-ncal.example"
MISSING_ID = "containment|203.0.113.99/32"
# The order of the IDs in the recorded search.
QUERY_ORDER = [RANGE6_ID, RANGE_ID, NOSUB_ID, SUB_ID, DNS_ID]
SORTED_IDS = [RANGE_ID, RANGE6_ID, DNS_ID, NOSUB_ID, SUB_ID]


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


@pytest.fixture
def api(falcon_api, fixture):
    """Patch the module with responses; a string is a recorded fixture name."""

    def make(allow_unexpected=False, **responses):
        return falcon_api(
            module,
            {
                method: [fixture(FIXTURES + r) if isinstance(r, str) else r for r in items]
                for method, items in responses.items()
            },
            allow_unexpected=allow_unexpected,
        )

    return make


def recorded(fixture, case):
    return copy.deepcopy(fixture(FIXTURES + case))


def rules_of(fixture, case):
    return recorded(fixture, case)["body"]["resources"]


def with_view(rule):
    out = dict(rule)
    out["allow_subdomains"] = bool((rule.get("options") or {}).get("allow_subdomain", False))
    return out


def methods(service):
    return [call[0] for call in service.calls]


# Argument validation


@pytest.mark.parametrize(
    "params, msg",
    [
        ({"ids": [RANGE_ID, "  "]}, "Parameter 'ids' must not contain an empty ID"),
        ({"ids": ["192.0.2.0/24", RANGE_ID, "dns|x"]}, "Each ID must start with 'containment|': 192.0.2.0/24, dns|x"),
    ],
)
def test_validation_fails_before_any_call(api, run_module, params, msg):
    service = api()

    result = run_module(module, params)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.specs == []
    assert service.calls == []


def test_bad_type_choice_fails(api, run_module):
    service = api()

    result = run_module(module, {"type": "domain"})

    assert result["failed"] is True
    assert "value of type must be one of: ip_range, ip_dns, fqdn" in result["msg"]
    assert service.calls == []


def test_empty_ids_list_exits_without_auth(api, run_module):
    service = api()

    result = run_module(module, {"ids": []})

    assert result["changed"] is False
    assert result["network_containment_allowlist_rules"] == []
    # authenticate() was not called, so no token request either.
    assert service.specs == []
    assert service.calls == []


# List


@pytest.mark.parametrize("check_mode", [False, True])
def test_list_all_reads_every_rule_sorted_by_id(api, run_module, fixture, check_mode):
    service = api(query_allowlist_rules=["query_all"], get_allowlist_rules=["get_all"])

    result = run_module(module, {}, check_mode=check_mode)

    assert result["changed"] is False
    assert [r["id"] for r in result["network_containment_allowlist_rules"]] == SORTED_IDS
    expected = sorted((with_view(r) for r in rules_of(fixture, "get_all")), key=lambda r: r["id"])
    assert result["network_containment_allowlist_rules"] == expected
    by_id = {r["id"]: r for r in result["network_containment_allowlist_rules"]}
    assert by_id[SUB_ID]["allow_subdomains"] is True
    assert by_id[NOSUB_ID]["allow_subdomains"] is False
    assert by_id[RANGE_ID]["allow_subdomains"] is False
    assert "options" not in by_id[RANGE_ID]
    assert service.calls == [(QUERY, {}), (GET, {"ids": QUERY_ORDER})]


def test_list_empty_tenant_makes_no_get(api, run_module):
    service = api(query_allowlist_rules=["query_empty"])

    result = run_module(module, {})

    assert result["changed"] is False
    assert result["network_containment_allowlist_rules"] == []
    assert service.calls == [(QUERY, {})]


@pytest.mark.parametrize(
    "rule_type, ids",
    [
        ("ip_range", [RANGE_ID, RANGE6_ID]),
        ("ip_dns", [DNS_ID]),
        ("fqdn", [NOSUB_ID, SUB_ID]),
    ],
)
def test_type_filters_in_python(api, run_module, rule_type, ids):
    service = api(query_allowlist_rules=["query_all"], get_allowlist_rules=["get_all"])

    result = run_module(module, {"type": rule_type})

    assert [r["id"] for r in result["network_containment_allowlist_rules"]] == ids
    assert {r["type"] for r in result["network_containment_allowlist_rules"]} == {rule_type}
    # The API ignores a type filter, so the module sends none.
    assert service.calls == [(QUERY, {}), (GET, {"ids": QUERY_ORDER})]


def test_list_query_server_error_retries_then_fails(api, run_module, clock):
    error = {"status_code": 500, "body": {"errors": [{"code": 500, "message": "internal error"}], "resources": None}}
    service = api(query_allowlist_rules=[error])

    result = run_module(module, {})

    assert result["failed"] is True
    assert result["msg"] == "internal error"
    assert result["changed"] is False
    assert result["errors"] == [{"code": 500, "message": "internal error"}]
    assert service.calls == [(QUERY, {})] * 3
    assert clock.sleeps == [2, 4]


def test_list_exception_fails(api, run_module):
    service = api(query_allowlist_rules=[RuntimeError("connection reset")])

    result = run_module(module, {})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting network containment allowlist rules: connection reset"
    assert result["changed"] is False
    assert service.calls == [(QUERY, {})]


# IDs


def test_ids_found_strips_and_keeps_each_id_once(api, run_module, fixture):
    service = api(get_allowlist_rules=["get_ip_range"])

    result = run_module(module, {"ids": [" %s " % RANGE_ID, RANGE_ID]})

    assert result["changed"] is False
    assert result["network_containment_allowlist_rules"] == [with_view(rules_of(fixture, "get_ip_range")[0])]
    assert service.calls == [(GET, {"ids": [RANGE_ID]})]


def test_ids_fqdn_view_has_allow_subdomains(api, run_module):
    api(get_allowlist_rules=["get_fqdn_subdomains"])

    result = run_module(module, {"ids": [SUB_ID]})

    rule = result["network_containment_allowlist_rules"][0]
    assert rule["allow_subdomains"] is True
    assert rule["options"] == {"allow_subdomain": True}


def test_ids_missing_fails(api, run_module):
    service = api(get_allowlist_rules=["get_missing"])

    result = run_module(module, {"ids": [MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Network containment allowlist rule not found: %s" % MISSING_ID
    assert result["network_containment_allowlist_rules"] == []
    assert service.calls == [(GET, {"ids": [MISSING_ID]})]


def test_ids_found_and_missing_fails_with_the_found_rules(api, run_module, fixture):
    service = api(get_allowlist_rules=["get_found_missing"])

    result = run_module(module, {"ids": [RANGE_ID, MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Network containment allowlist rule not found: %s" % MISSING_ID
    assert result["network_containment_allowlist_rules"] == [with_view(rules_of(fixture, "get_found_missing")[0])]
    assert service.calls == [(GET, {"ids": [RANGE_ID, MISSING_ID]})]


def test_ids_missing_type_filter_still_reports_missing(api, run_module):
    api(get_allowlist_rules=["get_found_missing"])

    result = run_module(module, {"ids": [RANGE_ID, MISSING_ID], "type": "fqdn"})

    assert result["failed"] is True
    assert result["network_containment_allowlist_rules"] == []


def test_ids_are_read_in_chunks_of_100(api, run_module, fixture):
    """The tenant has too few rules for a get of more than 100 IDs.

    The test copies the recorded get of one rule and gives each chunk
    its own response.
    """
    ids = ["containment|192.0.2.%d/32" % n for n in range(101)]
    first = recorded(fixture, "get_ip_range")
    template = first["body"]["resources"][0]
    first["body"]["resources"] = [dict(template, id=i, rule=i.split("|", 1)[1]) for i in ids[:100]]
    second = recorded(fixture, "get_ip_range")
    second["body"]["resources"] = [dict(template, id=ids[100], rule=ids[100].split("|", 1)[1])]
    service = api(get_allowlist_rules=[first, second])

    result = run_module(module, {"ids": ids})

    assert result["changed"] is False
    assert len(result["network_containment_allowlist_rules"]) == 101
    assert service.calls == [(GET, {"ids": ids[:100]}), (GET, {"ids": ids[100:]})]


def test_ids_get_error_fails(api, run_module):
    """A get of a well-formed ID gives no error on demand; this uses a 403 shape."""
    error = {"status_code": 403, "body": {"errors": [{"code": 403, "message": "access denied, scope not permitted"}]}}
    service = api(get_allowlist_rules=[error])

    result = run_module(module, {"ids": [RANGE_ID]})

    assert result["failed"] is True
    assert result["msg"] == "access denied, scope not permitted"
    assert service.calls == [(GET, {"ids": [RANGE_ID]})]


def test_ids_get_unexpected_2xx_fails(api, run_module):
    """A 2xx other than 200 cannot be recorded; check_status refuses it."""
    service = api(get_allowlist_rules=[{"status_code": 207, "body": {"errors": [], "resources": []}}])

    result = run_module(module, {"ids": [RANGE_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Unexpected status 207 while getting network containment allowlist rules"
    assert methods(service) == [GET]
