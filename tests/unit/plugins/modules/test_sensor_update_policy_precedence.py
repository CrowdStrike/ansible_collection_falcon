# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.modules import sensor_update_policy_precedence

# The fake IDs that the Sanitizer gave the Linux policies of record_precedence():
# the tenant's own policies and the two fixture policies.
OTHERS = ["%032d" % n for n in range(15, 23)]
A = "00000000000000000000000000000023"
B = "00000000000000000000000000000024"
BEFORE = OTHERS + [A, B]
AFTER = OTHERS + [B, A]
HEX_ID = "abcdef1234567890abcdef1234567890"
BAD_FILTER = "Invalid filter expression supplied"
COUNT_MSG = "Did not provide all policies for platform Linux, expected 10 but 11 provided"
SEARCH = {"filter": "platform_name:'Linux'", "sort": "precedence.asc", "offset": 0, "limit": 5000}


def args(policy_ids, **kwargs):
    return dict({"platform_name": "Linux", "policy_ids": policy_ids}, **kwargs)


def set_kwargs(ids):
    return {"body": {"ids": ids, "platform_name": "Linux"}}


def warning_texts(result):
    # ansible-core 2.19+ returns warnings as dicts, 2.20 nests the text.
    return [
        w if isinstance(w, str) else w.get("msg", w.get("event", {}).get("msg", ""))
        for w in result.get("warnings", [])
    ]


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches sensor_update_policy_precedence with recorded responses."""

    def make(**responses):
        return falcon_api(
            sensor_update_policy_precedence,
            {
                method: [
                    case if isinstance(case, (dict, Exception)) else fixture("precedence/" + case)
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

    monkeypatch.setattr(sensor_update_policy_precedence, "authenticate", authenticate)
    return calls


def changing(api, after="sensor_update_query_after_set", set_case="sensor_update_set"):
    return api(
        query_combined_policies_v2=["sensor_update_query", after],
        set_policies_precedence=[set_case],
    )


# Argument validation


@pytest.mark.parametrize(
    "module_args, msg",
    [
        (args([A], platform_name="linux"), "value of platform_name must be one of: Windows, Mac, Linux, got: linux"),
        (args([A], enforcement="exact"), "value of enforcement must be one of: dynamic, strict, got: exact"),
        ({"platform_name": "Linux"}, "missing required arguments: policy_ids"),
    ],
)
def test_bad_argument_fails_before_any_call(api, run_module, module_args, msg):
    service = api()

    result = run_module(sensor_update_policy_precedence, module_args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []


@pytest.mark.parametrize(
    "ids, msg",
    [
        ([], "Parameter 'policy_ids' must not be empty"),
        ([A, ""], "Parameter 'policy_ids' must not contain an empty ID"),
        ([A, B, A], "Parameter 'policy_ids' has an ID more than once: %s" % A),
        ([A, "  "], "Parameter 'policy_ids' must not contain an empty ID"),
        ([A, B, " %s\n" % A], "Parameter 'policy_ids' has an ID more than once: %s" % A),
    ],
    ids=["empty_list", "empty_id", "duplicate", "blank_id", "padded_duplicate"],
)
def test_invalid_policy_ids_fail_before_authenticate(logins, run_module, ids, msg):
    result = run_module(sensor_update_policy_precedence, args(ids))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == msg
    assert "errors" not in result
    assert logins == []


def test_missing_falconpy_fails_before_authenticate(logins, run_module, monkeypatch):
    monkeypatch.setattr(sensor_update_policy_precedence, "HAS_FALCONPY", False)

    result = run_module(sensor_update_policy_precedence, args([A]))

    assert result["failed"] is True
    assert "falconpy" in result["msg"]
    assert logins == []


# Set


def test_set_dynamic_ids_moved_first(api, run_module):
    """The tenant's policies first, then B: the order of sensor_update_query_after_set."""
    service = changing(api)

    result = run_module(sensor_update_policy_precedence, args(OTHERS + [B]))

    assert result["changed"] is True
    assert result["precedence"] == AFTER
    assert result["previous_precedence"] == BEFORE
    assert "diff" not in result
    assert "warnings" not in result
    assert service.calls == [
        ("query_combined_policies_v2", SEARCH),
        ("set_policies_precedence", set_kwargs(AFTER)),
        ("query_combined_policies_v2", SEARCH),
    ]


def test_set_start_order_restores_it(api, run_module):
    service = api(
        query_combined_policies_v2=["sensor_update_query_after_set", "sensor_update_query"],
        set_policies_precedence=["sensor_update_restore"],
    )

    result = run_module(sensor_update_policy_precedence, args(BEFORE, enforcement="strict"))

    assert result["changed"] is True
    assert result["precedence"] == BEFORE
    assert result["previous_precedence"] == AFTER
    assert service.calls == [
        ("query_combined_policies_v2", SEARCH),
        ("set_policies_precedence", set_kwargs(BEFORE)),
        ("query_combined_policies_v2", SEARCH),
    ]


def test_set_upper_case_ids_sent_lower_case(api, run_module, fixture):
    """The Sanitizer writes digit-only IDs, so the copies put in a hex ID with letters.

    The second copy is the read after the set, with the hex ID first.
    """
    query = copy.deepcopy(fixture("precedence/sensor_update_query"))
    for item in query["body"]["resources"]:
        if item["id"] == B:
            item["id"] = HEX_ID
    after = copy.deepcopy(query)
    resources = after["body"]["resources"]
    moved = next(item for item in resources if item["id"] == HEX_ID)
    resources.remove(moved)
    resources.insert(0, moved)
    service = api(query_combined_policies_v2=[query, after], set_policies_precedence=["sensor_update_set"])

    result = run_module(sensor_update_policy_precedence, args([HEX_ID.upper()]))

    assert result["changed"] is True
    assert result["precedence"] == [HEX_ID] + OTHERS + [A]
    assert warning_texts(result) == []
    assert service.calls == [
        ("query_combined_policies_v2", SEARCH),
        ("set_policies_precedence", set_kwargs([HEX_ID] + OTHERS + [A])),
        ("query_combined_policies_v2", SEARCH),
    ]


# Idempotence


def test_set_two_pages_reads_both_without_write(api, run_module, fixture):
    """The recorded v2 pages, with a total of 2 so that the walk ends after the second page.

    The module asks for 5000 per page, so the tenant cannot give two pages of
    a short list; the recorder asked for pages of 1.
    """
    pages = []
    for case in ("sensor_update_query_page1", "sensor_update_query_page2"):
        page = copy.deepcopy(fixture("precedence/" + case))
        page["body"]["meta"]["pagination"]["total"] = 2
        pages.append(page)
    service = api(query_combined_policies_v2=pages)

    result = run_module(sensor_update_policy_precedence, args([OTHERS[0]]))

    assert result["changed"] is False
    assert result["precedence"] == OTHERS[:2]
    assert service.calls == [
        ("query_combined_policies_v2", SEARCH),
        ("query_combined_policies_v2", dict(SEARCH, offset=1)),
    ]


@pytest.mark.parametrize(
    "module_args",
    [args(OTHERS[:3]), args(BEFORE, enforcement="strict")],
    ids=["dynamic", "strict"],
)
def test_set_same_order_makes_no_write(api, run_module, module_args):
    service = api(query_combined_policies_v2=["sensor_update_query"])

    result = run_module(sensor_update_policy_precedence, module_args)

    assert result["changed"] is False
    assert result["precedence"] == BEFORE
    assert result["previous_precedence"] == BEFORE
    assert service.calls == [("query_combined_policies_v2", SEARCH)]


# Check mode


def test_check_mode_new_order_predicts_change_without_write(api, run_module):
    service = api(query_combined_policies_v2=["sensor_update_query"])

    result = run_module(sensor_update_policy_precedence, args([B, A]), check_mode=True)

    assert result["changed"] is True
    assert result["precedence"] == [B, A] + OTHERS
    assert result["previous_precedence"] == BEFORE
    assert service.calls == [("query_combined_policies_v2", SEARCH)]


def test_check_mode_same_order_reports_no_change(api, run_module):
    service = api(query_combined_policies_v2=["sensor_update_query"])

    result = run_module(sensor_update_policy_precedence, args([OTHERS[0]]), check_mode=True)

    assert result["changed"] is False
    assert service.calls == [("query_combined_policies_v2", SEARCH)]


# Diff


def test_diff_new_order_returns_before_and_read_back(api, run_module):
    service = changing(api)

    result = run_module(sensor_update_policy_precedence, dict(args(OTHERS + [B]), _ansible_diff=True))

    assert result["diff"] == {"before": {"precedence": BEFORE}, "after": {"precedence": AFTER}}
    assert "warnings" not in result
    assert service.calls == [
        ("query_combined_policies_v2", SEARCH),
        ("set_policies_precedence", set_kwargs(AFTER)),
        ("query_combined_policies_v2", SEARCH),
    ]


# Errors


def test_set_search_error_fails_unchanged(api, run_module):
    service = api(query_combined_policies_v2=["sensor_update_query_bad_filter"])

    result = run_module(sensor_update_policy_precedence, args([B, A]))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == BAD_FILTER
    assert result["errors"] == [{"code": 400, "message": BAD_FILTER}]
    assert service.calls == [("query_combined_policies_v2", SEARCH)]


@pytest.mark.parametrize("set_case", ["sensor_update_set_missing", "sensor_update_set_default"])
def test_set_api_error_fails_unchanged(api, run_module, set_case):
    service = changing(api, set_case=set_case)

    result = run_module(sensor_update_policy_precedence, args([B, A]))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == COUNT_MSG
    assert result["errors"] == [{"code": 400, "message": COUNT_MSG}]
    assert service.calls == [
        ("query_combined_policies_v2", SEARCH),
        ("set_policies_precedence", set_kwargs([B, A] + OTHERS)),
    ]


def test_set_read_back_error_fails_changed(api, run_module):
    """The read after a successful set fails, so the tenant changed.

    The tenant cannot fail only the second read, so the bad filter
    response stands in for it.
    """
    service = changing(api, after="sensor_update_query_bad_filter")

    result = run_module(sensor_update_policy_precedence, args([B, A]))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == BAD_FILTER
    assert result["errors"] == [{"code": 400, "message": BAD_FILTER}]
    assert service.calls == [
        ("query_combined_policies_v2", SEARCH),
        ("set_policies_precedence", set_kwargs([B, A] + OTHERS)),
        ("query_combined_policies_v2", SEARCH),
    ]


def test_set_read_back_exception_fails_changed(api, run_module):
    service = changing(api, after=RuntimeError("boom"))

    result = run_module(sensor_update_policy_precedence, args([B, A]))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "The sensor update policy precedence was set, but reading it again failed: boom"
    assert "errors" not in result
    assert service.calls == [
        ("query_combined_policies_v2", SEARCH),
        ("set_policies_precedence", set_kwargs([B, A] + OTHERS)),
        ("query_combined_policies_v2", SEARCH),
    ]


def test_set_read_back_differs_warns(api, run_module):
    service = changing(api, after="sensor_update_query")

    result = run_module(sensor_update_policy_precedence, args([B, A]))

    assert result["changed"] is True
    assert result["precedence"] == BEFORE
    assert warning_texts(result) == ["The sensor update policy precedence after the change is not the order that was set"]
    assert service.calls == [
        ("query_combined_policies_v2", SEARCH),
        ("set_policies_precedence", set_kwargs([B, A] + OTHERS)),
        ("query_combined_policies_v2", SEARCH),
    ]


def test_set_unexpected_exception_fails_unchanged(api, run_module):
    service = api(query_combined_policies_v2=[RuntimeError("boom")])

    result = run_module(sensor_update_policy_precedence, args([A]))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "An error occurred while setting the sensor update policy precedence: boom"
    assert service.calls == [("query_combined_policies_v2", SEARCH)]


def test_set_exception_fails_changed(api, run_module):
    """A set call that raises can come after the API applied the order, so the task reports a change."""
    service = api(query_combined_policies_v2=["sensor_update_query"], set_policies_precedence=[RuntimeError("reset")])

    result = run_module(sensor_update_policy_precedence, args([B, A]))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "The sensor update policy precedence may be set, but the set call failed: reset"
    assert service.calls == [
        ("query_combined_policies_v2", SEARCH),
        ("set_policies_precedence", set_kwargs([B, A] + OTHERS)),
    ]


def test_set_server_error_fails_changed(api, run_module, fixture):
    """FalconPy returns a 500 for a timeout, which the tenant cannot give on purpose, so the copy."""
    response = copy.deepcopy(fixture("precedence/sensor_update_set"))
    response["status_code"] = 500
    response["body"]["errors"] = [{"code": 500, "message": "Read timed out"}]
    service = api(query_combined_policies_v2=["sensor_update_query"], set_policies_precedence=[response])

    result = run_module(sensor_update_policy_precedence, args([B, A]))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "The sensor update policy precedence may be set, but the set call failed: Read timed out"
    assert result["errors"] == [{"code": 500, "message": "Read timed out"}]
    assert [call[0] for call in service.calls] == ["query_combined_policies_v2", "set_policies_precedence"]


# Flight Control


def test_flight_control_reads_ccid_and_orders_own_policies(api, run_module, fixture, monkeypatch):
    """A Flight Control search returns the policies of other CIDs. The test tenant cannot, so the copies.

    The copy gives the last policy of OTHERS to another CID. The CCID copy has
    the CID of the policy fixtures, since the Sanitizer gives them different fake CIDs.
    """
    query = copy.deepcopy(fixture("precedence/sensor_update_query"))
    own_cid = query["body"]["resources"][0]["cid"]
    for item in query["body"]["resources"]:
        if item["id"] == OTHERS[-1]:
            item["cid"] = "fedcba0987654321fedcba0987654321"
    ccid = copy.deepcopy(fixture("sensor_download/ccid"))
    ccid["body"]["resources"] = ["%s-0F" % own_cid.upper()]
    order = [B, A] + OTHERS[:-1]
    service = api(
        query_combined_policies_v2=[query],
        set_policies_precedence=["sensor_update_set"],
        get_sensor_installer_ccid=[ccid],
    )
    classes = []
    monkeypatch.setattr(sensor_update_policy_precedence, "authenticate", lambda module, cls: classes.append(cls.__name__) or service)

    result = run_module(sensor_update_policy_precedence, args([B, A]))

    assert result["changed"] is True
    assert result["previous_precedence"] == OTHERS[:-1] + [A, B]
    assert service.calls == [
        ("query_combined_policies_v2", SEARCH),
        ("get_sensor_installer_ccid", {}),
        ("set_policies_precedence", set_kwargs(order)),
        ("query_combined_policies_v2", SEARCH),
    ]
    # The Sensor download client is built only for the CCID call.
    assert classes == ["SensorUpdatePolicy", "SensorDownload"]
