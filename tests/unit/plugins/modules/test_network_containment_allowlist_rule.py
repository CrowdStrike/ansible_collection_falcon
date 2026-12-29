# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import (
    network_containment_allowlist_rule as module,
)

FIXTURES = "network_containment_allowlist_rule/"
GET = "get_allowlist_rules"
CREATE = "create_allowlist_rules"
UPDATE = "update_allowlist_rules"
DELETE = "delete_allowlist_rules"
QUERY = "query_allowlist_rules"

# The values that record_network_containment_allowlist_rule() used.
PREFIX = "ansible-unit-fixture-ncal-"
RANGE = "192.0.2.0/24"
RANGE_ID = "containment|" + RANGE
RANGE6 = "2001:db8::/32"
RANGE6_ID = "containment|" + RANGE6
DNS = "198.51.100.53"
DNS_ID = "containment|dns|" + DNS
SUB = "sub.ansible-unit-fixture-ncal.example"
SUB_ID = "containment|" + SUB
NOSUB = "nosub.ansible-unit-fixture-ncal.example"
NOSUB_ID = "containment|" + NOSUB
FQDN_WITHOUT_DNS_MSG = (
    "Adding FQDN containment rules without a DNS rule will create an incomplete containment policy. "
    "Be sure to add DNS rules before adding FQDN rules."
)
DELETE_LAST_DNS_MSG = (
    "By deleting the last DNS rule type, all FQDN containment rules would be disabled. "
    "Be sure to add a new DNS rule before deleting this or delete the remaining FQDN rules."
)
ERROR_PREFIX = "An error occurred while managing the network containment allowlist rule: "
DIFF_KEYS = ("id", "type", "rule", "label", "allow_subdomains")


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


@pytest.fixture
def api(falcon_api, fixture):
    """Patch the module with responses; a string is a recorded fixture name."""

    def make(**responses):
        return falcon_api(
            module,
            {
                method: [fixture(FIXTURES + r) if isinstance(r, str) else r for r in items]
                for method, items in responses.items()
            },
        )

    return make


def rule_of(fixture, case):
    return copy.deepcopy(fixture(FIXTURES + case))["body"]["resources"][0]


def with_view(rule):
    out = dict(rule)
    out["allow_subdomains"] = bool((rule.get("options") or {}).get("allow_subdomain", False))
    return out


def diff_of(rule):
    return {key: rule[key] for key in DIFF_KEYS if key in rule}


def create_body(rule_type, rule, label, allow=None):
    new = {"context": "containment", "type": rule_type, "rule": rule, "label": label}
    if rule_type == "fqdn":
        new["options"] = {"allow_subdomain": bool(allow)}
    return {"body": {"rules": [new]}}


def server_error(message="internal error"):
    return {"status_code": 500, "body": {"errors": [{"code": 500, "message": message}], "resources": None}}


# Argument validation


@pytest.mark.parametrize(
    "params, msg",
    [
        ({"type": "ip_range", "rule": "   ", "label": "x"}, "Parameter 'rule' must not be empty"),
        ({"type": "ip_range", "rule": RANGE, "label": "  "}, "Parameter 'label' must not be empty"),
        (
            {"type": "ip_range", "rule": RANGE, "label": "x", "allow_subdomains": True},
            "Parameter 'allow_subdomains' is only valid with type 'fqdn'",
        ),
        (
            {"type": "ip_dns", "rule": DNS, "state": "absent", "allow_subdomains": False},
            "Parameter 'allow_subdomains' is only valid with type 'fqdn'",
        ),
        ({"type": "ip_range", "rule": RANGE}, "state is present but all of the following are missing: label"),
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

    result = run_module(module, {"type": "domain", "rule": "x.example", "label": "x"})

    assert result["failed"] is True
    assert "value of type must be one of: ip_range, ip_dns, fqdn" in result["msg"]
    assert service.calls == []


# Create


@pytest.mark.parametrize(
    "rule_type, rule, label, allow, create_case, get_case, object_id",
    [
        ("ip_range", RANGE, PREFIX + "range", None, "create_ip_range", "get_ip_range", RANGE_ID),
        ("ip_range", RANGE6, PREFIX + "range6", None, "create_ip_range_v6", "get_all", RANGE6_ID),
        ("ip_dns", DNS, PREFIX + "dns", None, "create_ip_dns", "get_ip_dns", DNS_ID),
        ("fqdn", SUB, PREFIX + "sub", True, "create_fqdn_subdomains", "get_fqdn_subdomains", SUB_ID),
        ("fqdn", NOSUB, PREFIX + "nosub", False, "create_fqdn", "get_fqdn", NOSUB_ID),
        # allow_subdomains not set: a new fqdn rule does not allow subdomains.
        ("fqdn", NOSUB, PREFIX + "nosub", None, "create_fqdn", "get_fqdn", NOSUB_ID),
    ],
)
def test_create_missing_rule(api, run_module, fixture, rule_type, rule, label, allow, create_case, get_case, object_id):
    read_back = copy.deepcopy(fixture(FIXTURES + get_case))
    read_back["body"]["resources"] = [r for r in read_back["body"]["resources"] if r["id"] == object_id]
    service = api(get_allowlist_rules=["get_missing", read_back], create_allowlist_rules=[create_case])
    params = {"type": rule_type, "rule": " %s " % rule, "label": label}
    if allow is not None:
        params["allow_subdomains"] = allow

    result = run_module(module, params)

    assert result["changed"] is True
    assert result["network_containment_allowlist_rule"] == with_view(read_back["body"]["resources"][0])
    assert result["network_containment_allowlist_rule"]["allow_subdomains"] is bool(allow)
    assert service.calls == [
        (GET, {"ids": [object_id]}),
        (CREATE, create_body(rule_type, rule, label, allow)),
        (GET, {"ids": [object_id]}),
    ]


def all_ids(fixture):
    return fixture(FIXTURES + "query_all")["body"]["resources"]


def test_check_mode_create_reads_only_and_plans(api, run_module, fixture):
    service = api(get_allowlist_rules=["get_missing", "get_all"], query_allowlist_rules=["query_all"])

    result = run_module(
        module, {"type": "fqdn", "rule": SUB, "label": PREFIX + "sub", "allow_subdomains": True, "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    planned = {
        "id": SUB_ID, "type": "fqdn", "rule": SUB, "context": "containment", "label": PREFIX + "sub",
        "allow_subdomains": True, "options": {"allow_subdomain": True},
    }
    assert result["network_containment_allowlist_rule"] == planned
    assert result["diff"] == {"before": {}, "after": diff_of(planned)}
    # An fqdn create reads all rules to find an ip_dns rule; no write.
    assert service.calls == [(GET, {"ids": [SUB_ID]}), (QUERY, {}), (GET, {"ids": all_ids(fixture)})]


@pytest.mark.parametrize(
    "rule_type, rule, object_id",
    [
        ("ip_range", RANGE, RANGE_ID),
        ("fqdn", NOSUB, NOSUB_ID),
    ],
)
def test_check_mode_create_default_allow_subdomains(api, run_module, fixture, rule_type, rule, object_id):
    service = api(get_allowlist_rules=["get_missing", "get_all"], query_allowlist_rules=["query_all"])

    result = run_module(module, {"type": rule_type, "rule": rule, "label": "x"}, check_mode=True)

    # The read-back of a rule that does not allow subdomains has no options (get_fqdn, get_ip_range).
    planned = {"id": object_id, "type": rule_type, "rule": rule, "context": "containment", "label": "x",
               "allow_subdomains": False}
    assert result["changed"] is True
    assert result["network_containment_allowlist_rule"] == planned
    assert "diff" not in result
    expected = [(GET, {"ids": [object_id]})]
    if rule_type == "fqdn":
        expected += [(QUERY, {}), (GET, {"ids": all_ids(fixture)})]
    assert service.calls == expected


def test_check_mode_create_fqdn_without_dns_fails(api, run_module):
    """The tenant has no rule (query_empty): a real run gets create_fqdn_no_dns."""
    service = api(get_allowlist_rules=["get_missing"], query_allowlist_rules=["query_empty"])

    result = run_module(module, {"type": "fqdn", "rule": NOSUB, "label": "x"}, check_mode=True)

    assert result["failed"] is True
    assert result["msg"] == FQDN_WITHOUT_DNS_MSG
    assert result["changed"] is False
    assert service.calls == [(GET, {"ids": [NOSUB_ID]}), (QUERY, {})]


def test_check_mode_create_fqdn_with_dns_plans(api, run_module, fixture):
    service = api(get_allowlist_rules=["get_missing", "get_all"], query_allowlist_rules=["query_all"])

    result = run_module(module, {"type": "fqdn", "rule": "other.example", "label": "x"}, check_mode=True)

    assert result.get("failed") is not True
    assert result["changed"] is True
    assert service.calls == [
        (GET, {"ids": ["containment|other.example"]}), (QUERY, {}), (GET, {"ids": all_ids(fixture)}),
    ]


def test_create_diff_after_comes_from_read_back(api, run_module, fixture):
    api(get_allowlist_rules=["get_missing", "get_ip_range"], create_allowlist_rules=["create_ip_range"])

    result = run_module(module, {"type": "ip_range", "rule": RANGE, "label": PREFIX + "range", "_ansible_diff": True})

    assert result["diff"] == {"before": {}, "after": diff_of(with_view(rule_of(fixture, "get_ip_range")))}


# Idempotence


@pytest.mark.parametrize(
    "params, case",
    [
        ({"type": "ip_range", "rule": RANGE, "label": PREFIX + "range"}, "get_ip_range"),
        ({"type": "ip_dns", "rule": DNS, "label": PREFIX + "dns"}, "get_ip_dns"),
        ({"type": "fqdn", "rule": SUB, "label": PREFIX + "sub", "allow_subdomains": True}, "get_fqdn_subdomains"),
        # allow_subdomains not set: the value of the rule is not compared.
        ({"type": "fqdn", "rule": SUB, "label": PREFIX + "sub"}, "get_fqdn_subdomains"),
        ({"type": "fqdn", "rule": NOSUB, "label": PREFIX + "nosub", "allow_subdomains": False}, "get_fqdn"),
    ],
)
@pytest.mark.parametrize("check_mode", [False, True])
def test_present_same_makes_no_write(api, run_module, fixture, params, case, check_mode):
    service = api(get_allowlist_rules=[case])

    result = run_module(module, dict(params, _ansible_diff=True), check_mode=check_mode)

    current = with_view(rule_of(fixture, case))
    assert result["changed"] is False
    assert result["network_containment_allowlist_rule"] == current
    assert result["diff"] == {"before": diff_of(current), "after": diff_of(current)}
    assert service.calls == [(GET, {"ids": [current["id"]]})]


def test_get_ignores_a_rule_with_another_id(api, run_module, fixture):
    """The API matches IDs exactly; a rule of another ID in the response is not the rule."""
    other = copy.deepcopy(fixture(FIXTURES + "get_ip_range"))
    other["body"]["resources"][0]["id"] = RANGE6_ID
    service = api(get_allowlist_rules=[other], create_allowlist_rules=["create_ip_range"])

    result = run_module(module, {"type": "ip_range", "rule": RANGE, "label": "x"}, check_mode=True)

    assert result["changed"] is True
    assert service.calls == [(GET, {"ids": [RANGE_ID]})]


# Update the label


def test_update_label(api, run_module, fixture):
    service = api(
        get_allowlist_rules=["get_ip_range", "get_ip_range_updated"], update_allowlist_rules=["update_label"]
    )

    result = run_module(
        module, {"type": "ip_range", "rule": RANGE, "label": PREFIX + "range-new", "_ansible_diff": True}
    )

    updated = with_view(rule_of(fixture, "get_ip_range_updated"))
    assert result["changed"] is True
    assert result["network_containment_allowlist_rule"] == updated
    assert result["diff"] == {
        "before": diff_of(with_view(rule_of(fixture, "get_ip_range"))),
        "after": diff_of(updated),
    }
    assert service.calls == [
        (GET, {"ids": [RANGE_ID]}),
        (UPDATE, {"body": {"rules": [{"id": RANGE_ID, "label": PREFIX + "range-new"}]}}),
        (GET, {"ids": [RANGE_ID]}),
    ]


def test_check_mode_update_label(api, run_module, fixture):
    service = api(get_allowlist_rules=["get_ip_range"])

    result = run_module(module, {"type": "ip_range", "rule": RANGE, "label": "new", "_ansible_diff": True},
                        check_mode=True)

    current = with_view(rule_of(fixture, "get_ip_range"))
    assert result["changed"] is True
    assert result["network_containment_allowlist_rule"] == dict(current, label="new")
    assert result["diff"] == {"before": diff_of(current), "after": dict(diff_of(current), label="new")}
    assert service.calls == [(GET, {"ids": [RANGE_ID]})]


def test_no_diff_without_diff_mode(api, run_module):
    api(get_allowlist_rules=["get_ip_range", "get_ip_range_updated"], update_allowlist_rules=["update_label"])

    result = run_module(module, {"type": "ip_range", "rule": RANGE, "label": PREFIX + "range-new"})

    assert result["changed"] is True
    assert "diff" not in result


# Replace: allow_subdomains changes


def test_replace_deletes_and_creates(api, run_module, fixture):
    service = api(
        get_allowlist_rules=["get_fqdn_subdomains", "get_fqdn_replaced"],
        delete_allowlist_rules=["replace_delete"],
        create_allowlist_rules=["replace_create"],
    )

    result = run_module(
        module,
        {"type": "fqdn", "rule": SUB, "label": PREFIX + "sub", "allow_subdomains": False, "_ansible_diff": True},
    )

    replaced = with_view(rule_of(fixture, "get_fqdn_replaced"))
    assert result["changed"] is True
    assert result["network_containment_allowlist_rule"] == replaced
    assert replaced["allow_subdomains"] is False
    assert result["diff"] == {
        "before": diff_of(with_view(rule_of(fixture, "get_fqdn_subdomains"))),
        "after": diff_of(replaced),
    }
    assert service.calls == [
        (GET, {"ids": [SUB_ID]}),
        (DELETE, {"ids": [SUB_ID]}),
        (CREATE, create_body("fqdn", SUB, PREFIX + "sub", False)),
        (GET, {"ids": [SUB_ID]}),
    ]


def test_check_mode_replace_plans(api, run_module, fixture):
    service = api(get_allowlist_rules=["get_fqdn_subdomains"])

    result = run_module(module, {"type": "fqdn", "rule": SUB, "label": "new", "allow_subdomains": False},
                        check_mode=True)

    current = with_view(rule_of(fixture, "get_fqdn_subdomains"))
    assert result["changed"] is True
    # The read-back of the replaced rule has no options (get_fqdn_replaced).
    planned = dict(current, label="new", allow_subdomains=False)
    planned.pop("options")
    assert result["network_containment_allowlist_rule"] == planned
    assert service.calls == [(GET, {"ids": [SUB_ID]})]


@pytest.mark.parametrize(
    "create_response, msg",
    [
        ("create_duplicate", "Rule containment|192.0.2.0/24 already exists"),
        (server_error(), "internal error"),
        (RuntimeError("timed out"), ERROR_PREFIX + "timed out"),
    ],
)
def test_replace_create_failure_after_delete_is_changed(api, run_module, create_response, msg):
    """The create of a replace cannot fail on demand after its delete.

    The 409 is the recorded create_duplicate response; the 5xx and the
    exception are hand-built.
    """
    service = api(
        get_allowlist_rules=["get_fqdn_subdomains"],
        delete_allowlist_rules=["replace_delete"],
        create_allowlist_rules=[create_response],
    )

    result = run_module(module, {"type": "fqdn", "rule": SUB, "label": PREFIX + "sub", "allow_subdomains": False})

    assert result["failed"] is True
    assert result["msg"] == msg
    # The delete was applied, so the task changed the tenant.
    assert result["changed"] is True
    assert [call[0] for call in service.calls] == [GET, DELETE, CREATE]


def test_replace_delete_refused_is_not_changed(api, run_module):
    service = api(get_allowlist_rules=["get_fqdn_subdomains"], delete_allowlist_rules=["delete_last_dns"])

    result = run_module(module, {"type": "fqdn", "rule": SUB, "label": PREFIX + "sub", "allow_subdomains": False})

    assert result["failed"] is True
    assert result["changed"] is False
    assert [call[0] for call in service.calls] == [GET, DELETE]


def test_replace_delete_404_still_creates(api, run_module):
    """A 404 on the delete of a replace (a race) still creates the rule."""
    service = api(
        get_allowlist_rules=["get_fqdn_subdomains", "get_fqdn_replaced"],
        delete_allowlist_rules=["delete_missing"],
        create_allowlist_rules=["replace_create"],
    )

    result = run_module(module, {"type": "fqdn", "rule": SUB, "label": PREFIX + "sub", "allow_subdomains": False})

    assert result["changed"] is True
    assert [call[0] for call in service.calls] == [GET, DELETE, CREATE, GET]


def test_replace_delete_404_then_create_refused_is_not_changed(api, run_module):
    """The 404 delete applied nothing, so a refused create leaves changed false."""
    service = api(
        get_allowlist_rules=["get_fqdn_subdomains"],
        delete_allowlist_rules=["delete_missing"],
        create_allowlist_rules=["create_duplicate"],
    )

    result = run_module(module, {"type": "fqdn", "rule": SUB, "label": PREFIX + "sub", "allow_subdomains": False})

    assert result["failed"] is True
    # The recorded 409 names the rule of its recording, not SUB.
    assert result["msg"] == "Rule containment|192.0.2.0/24 already exists"
    assert result["changed"] is False
    assert service.calls == [
        (GET, {"ids": [SUB_ID]}),
        (DELETE, {"ids": [SUB_ID]}),
        (CREATE, create_body("fqdn", SUB, PREFIX + "sub", False)),
    ]


# Type mismatch: ip_range and fqdn rules share the containment|<rule> ID


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("extra", [{"label": "other"}, {"state": "absent"}], ids=["present", "absent"])
def test_existing_rule_of_other_type_fails_before_any_write(api, run_module, extra, check_mode):
    # get_fqdn is the fqdn rule NOSUB; the task asks for an ip_range rule of the same value.
    service = api(get_allowlist_rules=["get_fqdn"])

    result = run_module(module, dict({"type": "ip_range", "rule": NOSUB}, **extra), check_mode=check_mode)

    assert result["failed"] is True
    assert result["msg"] == f"Rule {NOSUB} already exists with type fqdn"
    assert result["changed"] is False
    assert service.calls == [(GET, {"ids": [NOSUB_ID]})]


# Absent


@pytest.mark.parametrize("check_mode", [False, True])
def test_absent_deletes_found_rule(api, run_module, fixture, check_mode):
    service = api(get_allowlist_rules=["get_all"], delete_allowlist_rules=["delete"])

    result = run_module(module, {"type": "ip_range", "rule": RANGE6, "state": "absent", "_ansible_diff": True},
                        check_mode=check_mode)

    current = [with_view(r) for r in fixture(FIXTURES + "get_all")["body"]["resources"] if r["id"] == RANGE6_ID][0]
    assert result["changed"] is True
    assert result["network_containment_allowlist_rule"] == {}
    assert result["diff"] == {"before": diff_of(current), "after": {}}
    expected = [(GET, {"ids": [RANGE6_ID]})]
    if not check_mode:
        expected.append((DELETE, {"ids": [RANGE6_ID]}))
    assert service.calls == expected


@pytest.mark.parametrize("check_mode", [False, True])
def test_absent_missing_makes_no_write(api, run_module, check_mode):
    service = api(get_allowlist_rules=["get_deleted"])

    result = run_module(module, {"type": "ip_range", "rule": RANGE6, "state": "absent", "_ansible_diff": True},
                        check_mode=check_mode)

    assert result["changed"] is False
    assert result["network_containment_allowlist_rule"] == {}
    assert "diff" not in result
    assert service.calls == [(GET, {"ids": [RANGE6_ID]})]


def test_absent_delete_404_is_not_changed(api, run_module):
    service = api(get_allowlist_rules=["get_all"], delete_allowlist_rules=["delete_missing"])

    result = run_module(module, {"type": "ip_range", "rule": RANGE6, "state": "absent", "_ansible_diff": True})

    assert result.get("failed") is not True
    assert result["changed"] is False
    assert "diff" not in result
    assert service.calls == [(GET, {"ids": [RANGE6_ID]}), (DELETE, {"ids": [RANGE6_ID]})]


def test_absent_last_dns_refused(api, run_module):
    service = api(get_allowlist_rules=["get_ip_dns"], delete_allowlist_rules=["delete_last_dns"])

    result = run_module(module, {"type": "ip_dns", "rule": DNS, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"].startswith("By deleting the last DNS rule type, all FQDN containment rules would be disabled.")
    assert result["changed"] is False
    assert service.calls == [(GET, {"ids": [DNS_ID]}), (DELETE, {"ids": [DNS_ID]})]


def test_check_mode_absent_last_dns_with_fqdn_fails(api, run_module, fixture):
    """get_all has one ip_dns rule and two fqdn rules: a real run gets delete_last_dns."""
    service = api(get_allowlist_rules=["get_ip_dns", "get_all"], query_allowlist_rules=["query_all"])

    result = run_module(module, {"type": "ip_dns", "rule": DNS, "state": "absent"}, check_mode=True)

    assert result["failed"] is True
    assert result["msg"] == DELETE_LAST_DNS_MSG
    assert result["changed"] is False
    assert service.calls == [(GET, {"ids": [DNS_ID]}), (QUERY, {}), (GET, {"ids": all_ids(fixture)})]


def test_check_mode_absent_dns_with_second_dns_plans(api, run_module, fixture):
    """No recording has two ip_dns rules; the second one is hand-built from get_ip_dns."""
    second = dict(rule_of(fixture, "get_ip_dns"), id="containment|dns|203.0.113.54", rule="203.0.113.54")
    query = copy.deepcopy(fixture(FIXTURES + "query_all"))
    query["body"]["resources"].append(second["id"])
    get_all = copy.deepcopy(fixture(FIXTURES + "get_all"))
    get_all["body"]["resources"].append(second)
    service = api(get_allowlist_rules=["get_ip_dns", get_all], query_allowlist_rules=[query])

    result = run_module(module, {"type": "ip_dns", "rule": DNS, "state": "absent"}, check_mode=True)

    assert result.get("failed") is not True
    assert result["changed"] is True
    assert service.calls == [
        (GET, {"ids": [DNS_ID]}), (QUERY, {}), (GET, {"ids": query["body"]["resources"]}),
    ]


# Write errors


@pytest.mark.parametrize(
    "params, response, msg",
    [
        ({"type": "ip_range", "rule": RANGE, "label": "x"}, "create_duplicate",
         "Rule containment|192.0.2.0/24 already exists"),
        ({"type": "ip_range", "rule": "192.0.2.256", "label": "x"}, "create_bad_value",
         "invalid IP / CIDR address provided: 192.0.2.256"),
        ({"type": "fqdn", "rule": NOSUB, "label": "x"}, "create_fqdn_no_dns",
         "Adding FQDN containment rules without a DNS rule will create an incomplete containment policy. "
         "Be sure to add DNS rules before adding FQDN rules."),
    ],
)
def test_create_refused_is_not_changed(api, run_module, params, response, msg):
    service = api(get_allowlist_rules=["get_missing"], create_allowlist_rules=[response])

    result = run_module(module, params)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert result["changed"] is False
    assert [call[0] for call in service.calls] == [GET, CREATE]


def test_update_missing_416_is_not_changed(api, run_module):
    service = api(get_allowlist_rules=["get_ip_range"], update_allowlist_rules=["update_missing"])

    result = run_module(module, {"type": "ip_range", "rule": RANGE, "label": "new"})

    assert result["failed"] is True
    assert result["msg"] == "some rules not found"
    assert result["changed"] is False
    assert result["errors"] == [{"code": 400, "message": "some rules not found"}]
    assert [call[0] for call in service.calls] == [GET, UPDATE]


@pytest.mark.parametrize(
    "method, params, case",
    [
        ("create_allowlist_rules", {"type": "ip_range", "rule": RANGE, "label": "x"}, "get_missing"),
        ("update_allowlist_rules", {"type": "ip_range", "rule": RANGE, "label": "new"}, "get_ip_range"),
        ("delete_allowlist_rules", {"type": "ip_range", "rule": RANGE, "state": "absent"}, "get_ip_range"),
    ],
)
@pytest.mark.parametrize(
    "response, msg",
    [
        (server_error(), "internal error"),
        # A 5xx with no errors: the status message.
        ({"status_code": 503, "body": {"errors": [], "resources": None}}, None),
        (RuntimeError("timed out"), ERROR_PREFIX + "timed out"),
        # A 2xx that the module does not expect.
        ({"status_code": 202, "body": {"errors": [], "resources": []}}, None),
    ],
)
def test_write_failure_is_changed_without_retry(api, run_module, method, params, case, response, msg):
    """The API gives no 5xx, exception or 202 on demand; these are hand-built."""
    service = api(**{GET: [case], method: [response]})

    result = run_module(module, params)

    if msg is None:
        action = {
            CREATE: "creating", UPDATE: "updating", DELETE: "deleting",
        }[method] + " the network containment allowlist rule"
        msg = "Unexpected status %s while %s" % (response["status_code"], action)
    assert result["failed"] is True
    assert result["msg"] == msg
    assert result["changed"] is True
    # A write is not retried after a 5xx.
    assert [call[0] for call in service.calls] == [GET, method]


def test_read_back_missing_fails_changed(api, run_module):
    service = api(get_allowlist_rules=["get_missing"], create_allowlist_rules=["create_ip_range"])

    result = run_module(module, {"type": "ip_range", "rule": RANGE, "label": "x"})

    assert result["failed"] is True
    assert result["msg"] == "The API returned no network containment allowlist rule %s after the write" % RANGE_ID
    assert result["changed"] is True
    assert [call[0] for call in service.calls] == [GET, CREATE, GET]


def test_first_get_server_error_retries_then_fails_unchanged(api, run_module, clock):
    service = api(get_allowlist_rules=[server_error()])

    result = run_module(module, {"type": "ip_range", "rule": RANGE, "label": "x"})

    assert result["failed"] is True
    assert result["msg"] == "internal error"
    assert result["changed"] is False
    assert service.calls == [(GET, {"ids": [RANGE_ID]})] * 3
    assert clock.sleeps == [2, 4]


def test_first_get_exception_fails_unchanged(api, run_module):
    service = api(get_allowlist_rules=[RuntimeError("connection reset")])

    result = run_module(module, {"type": "ip_range", "rule": RANGE, "label": "x"})

    assert result["failed"] is True
    assert result["msg"] == ERROR_PREFIX + "connection reset"
    assert result["changed"] is False
    assert service.calls == [(GET, {"ids": [RANGE_ID]})]
