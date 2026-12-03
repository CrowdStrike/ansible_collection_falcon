# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Tests for the *_policy_precedence modules.

Every test runs once for each module, with the recorded fixtures of its policy type.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy
import types

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import policy_precedence
from ansible_collections.crowdstrike.falcon.plugins.modules import prevention_policy_precedence
from ansible_collections.crowdstrike.falcon.plugins.modules import response_policy_precedence
from ansible_collections.crowdstrike.falcon.plugins.modules import sensor_update_policy_precedence


KINDS = {
    "prevention": types.SimpleNamespace(
        module=prevention_policy_precedence,
        fixture="prevention",
        search="query_combined_policies",
        service_class="PreventionPolicy",
        label="prevention policy",
    ),
    "sensor_update": types.SimpleNamespace(
        module=sensor_update_policy_precedence,
        fixture="sensor_update",
        search="query_combined_policies_v2",
        service_class="SensorUpdatePolicy",
        label="sensor update policy",
    ),
    "response": types.SimpleNamespace(
        module=response_policy_precedence,
        fixture="response",
        search="query_combined_policies",
        service_class="ResponsePolicies",
        label="response policy",
    ),
}
HEX_ID = "abcdef1234567890abcdef1234567890"
BAD_FILTER = "Invalid filter expression supplied"
SEARCH = {"filter": "platform_name:'Linux'", "sort": "precedence.asc", "offset": 0, "limit": 5000}


@pytest.fixture(params=sorted(KINDS))
def kind(request, fixture):
    """The module under test and the fixture names, IDs and messages of its policy type.

    The IDs come from the <type>_query fixture of record_precedence(), so a new
    recording that gives the policies other fake IDs needs no change here:
    others are the tenant's own policies, a and b the two fixture policies.
    """
    k = KINDS[request.param]
    ids = {}
    for item in fixture("precedence/%s_query" % k.fixture)["body"]["resources"]:
        ids[item["name"]] = item["id"]
    ids.pop(policy_precedence.DEFAULT_POLICY_NAME)
    names = sorted(name for name in ids if name.startswith("ansible-unit-fixture-prec-"))
    assert [name[-2:] for name in names] == ["-a", "-b"], names
    k.a, k.b = ids.pop(names[0]), ids.pop(names[1])
    k.others = list(ids.values())
    k.before = k.others + [k.a, k.b]
    k.after = k.others + [k.b, k.a]
    return k


def args(policy_ids, **kwargs):
    return dict({"platform_name": "Linux", "policy_ids": policy_ids}, **kwargs)


def set_kwargs(ids):
    return {"body": {"ids": ids, "platform_name": "Linux"}}


def count_msg(kind):
    """The message of the API when the set call does not list every policy."""
    count = len(kind.before)
    return "Did not provide all policies for platform Linux, expected %d but %d provided" % (count, count + 1)


def warning_texts(result):
    # ansible-core 2.19+ returns warnings as dicts, 2.20 nests the text.
    return [
        w if isinstance(w, str) else w.get("msg", w.get("event", {}).get("msg", ""))
        for w in result.get("warnings", [])
    ]


@pytest.fixture
def api(falcon_api, fixture, kind):
    """Return a function that patches authenticate() with recorded responses of kind.

    The modules log in through policy_precedence.execute(), so the patch is there. The keys "search" and "set" are the search and set methods. A string
    case is the name of a fixture of the policy type, without the type prefix.
    """
    names = {"search": kind.search, "set": "set_policies_precedence"}

    def make(**responses):
        return falcon_api(
            policy_precedence,
            {
                names.get(method, method): [
                    case if isinstance(case, (dict, Exception)) else fixture("precedence/%s_%s" % (kind.fixture, case))
                    for case in cases
                ]
                for method, cases in responses.items()
            },
        )

    return make


@pytest.fixture
def logins(monkeypatch, api):
    """Patch authenticate with a FakeService that has no responses, and return the list of its calls."""
    service = api()
    calls = []

    def authenticate(*args, **kwargs):
        calls.append(args)
        return service

    monkeypatch.setattr(policy_precedence, "authenticate", authenticate)
    return calls


def changing(api, after="query_after_set", set_case="set"):
    return api(search=["query", after], set=[set_case])


def search(kind, **kwargs):
    return (kind.search, dict(SEARCH, **kwargs))


def set_call(ids):
    return ("set_policies_precedence", set_kwargs(ids))


# Argument validation


@pytest.mark.parametrize(
    "extra, msg",
    [
        ({"platform_name": "linux"}, "value of platform_name must be one of: Windows, Mac, Linux, got: linux"),
        ({"enforcement": "exact"}, "value of enforcement must be one of: dynamic, strict, got: exact"),
        ({"policy_ids": None}, "missing required arguments: policy_ids"),
    ],
)
def test_bad_argument_fails_before_any_call(api, run_module, kind, extra, msg):
    service = api()
    module_args = {k: v for k, v in dict(args([kind.a]), **extra).items() if v is not None}

    result = run_module(kind.module, module_args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []


@pytest.mark.parametrize(
    "ids, msg",
    [
        ([], "Parameter 'policy_ids' must not be empty"),
        (["{a}", ""], "Parameter 'policy_ids' must not contain an empty ID"),
        (["{a}", "{b}", "{a}"], "Parameter 'policy_ids' has an ID more than once: {a}"),
        (["{a}", "  "], "Parameter 'policy_ids' must not contain an empty ID"),
        (["{a}", "{b}", " {a}\n"], "Parameter 'policy_ids' has an ID more than once: {a}"),
    ],
    ids=["empty_list", "empty_id", "duplicate", "blank_id", "padded_duplicate"],
)
def test_invalid_policy_ids_fail_before_authenticate(logins, run_module, kind, ids, msg):
    ids = [i.format(a=kind.a, b=kind.b) for i in ids]

    result = run_module(kind.module, args(ids))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == msg.format(a=kind.a)
    assert "errors" not in result
    assert logins == []


def test_missing_falconpy_fails_before_authenticate(logins, run_module, kind, monkeypatch):
    monkeypatch.setattr(policy_precedence, "HAS_FALCONPY", False)

    result = run_module(kind.module, args([kind.a]))

    assert result["failed"] is True
    assert "falconpy" in result["msg"]
    assert logins == []


# Set


def test_set_dynamic_ids_moved_first(api, run_module, kind):
    """The tenant's policies first, then B: the order of the query_after_set fixture."""
    service = changing(api)

    result = run_module(kind.module, args(kind.others + [kind.b]))

    assert result["changed"] is True
    assert result["precedence"] == kind.after
    assert result["previous_precedence"] == kind.before
    assert "diff" not in result
    assert "warnings" not in result
    assert service.calls == [search(kind), set_call(kind.after), search(kind)]


def test_set_start_order_restores_it(api, run_module, kind):
    service = api(search=["query_after_set", "query"], set=["restore"])

    result = run_module(kind.module, args(kind.before, enforcement="strict"))

    assert result["changed"] is True
    assert result["precedence"] == kind.before
    assert result["previous_precedence"] == kind.after
    assert service.calls == [search(kind), set_call(kind.before), search(kind)]


def test_set_upper_case_ids_sent_lower_case(api, run_module, fixture, kind):
    """The Sanitizer writes digit-only IDs, so the copies put in a hex ID with letters.

    The second copy is the read after the set, with the hex ID first.
    """
    query = copy.deepcopy(fixture("precedence/%s_query" % kind.fixture))
    for item in query["body"]["resources"]:
        if item["id"] == kind.b:
            item["id"] = HEX_ID
    after = copy.deepcopy(query)
    resources = after["body"]["resources"]
    moved = next(item for item in resources if item["id"] == HEX_ID)
    resources.remove(moved)
    resources.insert(0, moved)
    service = api(search=[query, after], set=["set"])

    result = run_module(kind.module, args([HEX_ID.upper()]))

    order = [HEX_ID] + kind.others + [kind.a]
    assert result["changed"] is True
    assert result["precedence"] == order
    assert warning_texts(result) == []
    assert service.calls == [search(kind), set_call(order), search(kind)]


# Idempotence


def test_set_two_pages_reads_both_without_write(api, run_module, fixture, kind):
    """The recorded pages, with a total of 2 so that the walk ends after the second page.

    The module asks for 5000 per page, so the tenant cannot give two pages of
    a short list; the recorder asked for pages of 1.
    """
    pages = []
    for case in ("query_page1", "query_page2"):
        page = copy.deepcopy(fixture("precedence/%s_%s" % (kind.fixture, case)))
        page["body"]["meta"]["pagination"]["total"] = 2
        pages.append(page)
    service = api(search=pages)

    result = run_module(kind.module, args([kind.others[0]]))

    assert result["changed"] is False
    assert result["precedence"] == kind.others[:2]
    assert service.calls == [search(kind), search(kind, offset=1)]


@pytest.mark.parametrize("enforcement", ["dynamic", "strict"])
def test_set_same_order_makes_no_write(api, run_module, kind, enforcement):
    service = api(search=["query"])
    ids = kind.others[:3] if enforcement == "dynamic" else kind.before

    result = run_module(kind.module, args(ids, enforcement=enforcement))

    assert result["changed"] is False
    assert result["precedence"] == kind.before
    assert result["previous_precedence"] == kind.before
    assert service.calls == [search(kind)]


# Check mode


def test_check_mode_new_order_predicts_change_without_write(api, run_module, kind):
    service = api(search=["query"])

    result = run_module(kind.module, args([kind.b, kind.a]), check_mode=True)

    assert result["changed"] is True
    assert result["precedence"] == [kind.b, kind.a] + kind.others
    assert result["previous_precedence"] == kind.before
    assert service.calls == [search(kind)]


def test_check_mode_same_order_reports_no_change(api, run_module, kind):
    service = api(search=["query"])

    result = run_module(kind.module, args([kind.others[0]]), check_mode=True)

    assert result["changed"] is False
    assert service.calls == [search(kind)]


# Diff


def test_diff_new_order_returns_before_and_read_back(api, run_module, kind):
    service = changing(api)

    result = run_module(kind.module, dict(args(kind.others + [kind.b]), _ansible_diff=True))

    assert result["diff"] == {"before": {"precedence": kind.before}, "after": {"precedence": kind.after}}
    assert "warnings" not in result
    assert service.calls == [search(kind), set_call(kind.after), search(kind)]


# Errors


def test_set_search_error_fails_unchanged(api, run_module, kind):
    service = api(search=["query_bad_filter"])

    result = run_module(kind.module, args([kind.b, kind.a]))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == BAD_FILTER
    assert result["errors"] == [{"code": 400, "message": BAD_FILTER}]
    assert service.calls == [search(kind)]


@pytest.mark.parametrize("set_case", ["set_missing", "set_default"])
def test_set_api_error_fails_unchanged(api, run_module, kind, set_case):
    service = changing(api, set_case=set_case)

    result = run_module(kind.module, args([kind.b, kind.a]))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == count_msg(kind)
    assert result["errors"] == [{"code": 400, "message": count_msg(kind)}]
    assert service.calls == [search(kind), set_call([kind.b, kind.a] + kind.others)]


def test_set_read_back_error_fails_changed(api, run_module, kind):
    """The read after a successful set fails, so the tenant changed.

    The tenant cannot fail only the second read, so the bad filter
    response stands in for it.
    """
    service = changing(api, after="query_bad_filter")

    result = run_module(kind.module, args([kind.b, kind.a]))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == BAD_FILTER
    assert result["errors"] == [{"code": 400, "message": BAD_FILTER}]
    assert service.calls == [search(kind), set_call([kind.b, kind.a] + kind.others), search(kind)]


def test_set_read_back_exception_fails_changed(api, run_module, kind):
    service = changing(api, after=RuntimeError("boom"))

    result = run_module(kind.module, args([kind.b, kind.a]))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "The %s precedence was set, but reading it again failed: boom" % kind.label
    assert "errors" not in result
    assert service.calls == [search(kind), set_call([kind.b, kind.a] + kind.others), search(kind)]


def test_set_read_back_differs_warns(api, run_module, kind):
    service = changing(api, after="query")

    result = run_module(kind.module, args([kind.b, kind.a]))

    assert result["changed"] is True
    assert result["precedence"] == kind.before
    assert warning_texts(result) == ["The %s precedence after the change is not the order that was set" % kind.label]
    assert service.calls == [search(kind), set_call([kind.b, kind.a] + kind.others), search(kind)]


def test_set_unexpected_exception_fails_unchanged(api, run_module, kind):
    service = api(search=[RuntimeError("boom")])

    result = run_module(kind.module, args([kind.a]))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "An error occurred while setting the %s precedence: boom" % kind.label
    assert service.calls == [search(kind)]


def test_set_exception_fails_changed(api, run_module, kind):
    """A set call that raises can come after the API applied the order, so the task reports a change."""
    service = api(search=["query"], set=[RuntimeError("reset")])

    result = run_module(kind.module, args([kind.b, kind.a]))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "The %s precedence may be set, but the set call failed: reset" % kind.label
    assert service.calls == [search(kind), set_call([kind.b, kind.a] + kind.others)]


def test_set_server_error_fails_changed(api, run_module, fixture, kind):
    """FalconPy returns a 500 for a timeout, which the tenant cannot give on purpose, so the copy."""
    response = copy.deepcopy(fixture("precedence/%s_set" % kind.fixture))
    response["status_code"] = 500
    response["body"]["errors"] = [{"code": 500, "message": "Read timed out"}]
    service = api(search=["query"], set=[response])

    result = run_module(kind.module, args([kind.b, kind.a]))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "The %s precedence may be set, but the set call failed: Read timed out" % kind.label
    assert result["errors"] == [{"code": 500, "message": "Read timed out"}]
    assert [call[0] for call in service.calls] == [kind.search, "set_policies_precedence"]


# Flight Control


def test_flight_control_reads_ccid_and_orders_own_policies(api, run_module, fixture, monkeypatch, kind):
    """A Flight Control search returns the policies of other CIDs. The test tenant cannot, so the copies.

    The copy gives the last policy of others to another CID. The CCID copy has
    the CID of the policy fixtures, since the Sanitizer gives them different fake CIDs.
    """
    query = copy.deepcopy(fixture("precedence/%s_query" % kind.fixture))
    own_cid = query["body"]["resources"][0]["cid"]
    for item in query["body"]["resources"]:
        if item["id"] == kind.others[-1]:
            item["cid"] = "fedcba0987654321fedcba0987654321"
    ccid = copy.deepcopy(fixture("sensor_download/ccid"))
    ccid["body"]["resources"] = ["%s-0F" % own_cid.upper()]
    order = [kind.b, kind.a] + kind.others[:-1]
    service = api(search=[query], set=["set"], get_sensor_installer_ccid=[ccid])
    classes = []

    def authenticate(module, cls):
        classes.append(cls.__name__)
        service.bind(cls)
        return service

    monkeypatch.setattr(policy_precedence, "authenticate", authenticate)

    result = run_module(kind.module, args([kind.b, kind.a]))

    assert result["changed"] is True
    assert result["previous_precedence"] == kind.others[:-1] + [kind.a, kind.b]
    assert service.calls == [
        search(kind),
        ("get_sensor_installer_ccid", {}),
        set_call(order),
        search(kind),
    ]
    # The Sensor download client is built only for the CCID call.
    assert classes == [kind.service_class, "SensorDownload"]
