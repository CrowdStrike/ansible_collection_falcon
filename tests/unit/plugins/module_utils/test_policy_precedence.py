# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy
import types

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import policy_precedence

LABEL = "prevention policy"
# The fake IDs that the Sanitizer gave the policies of record_precedence().
OTHERS = ["%032d" % n for n in (1, 3, 4, 5, 6, 7, 8, 9, 10, 11)]
A = "00000000000000000000000000000012"
B = "00000000000000000000000000000013"
DEFAULT = "00000000000000000000000000000014"
BEFORE = OTHERS + [A, B]
AFTER = OTHERS + [B, A]
HEX_ID = "abcdef1234567890abcdef1234567890"
BAD_FILTER = "Invalid filter expression supplied"


def search_kwargs(offset=0):
    return {"filter": "platform_name:'Linux'", "sort": "precedence.asc", "offset": offset, "limit": 5000}


def set_kwargs(ids):
    return {"body": {"ids": ids, "platform_name": "Linux"}}


class FakeModule(object):
    """The parts of AnsibleModule that run() uses."""

    def __init__(self, policy_ids, enforcement="dynamic", check_mode=False, diff=False):
        self.params = {"platform_name": "Linux", "policy_ids": policy_ids, "enforcement": enforcement}
        self.check_mode = check_mode
        self._diff = diff
        self.warnings = []

    def warn(self, msg):
        self.warnings.append(msg)


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that makes a FakeService with recorded responses.

    run() takes the methods of the FakeService as its search and set
    callables, so falcon_api patches a stand-in object, not a module.
    """

    def make(**responses):
        return falcon_api(
            types.SimpleNamespace(authenticate=None),
            {
                method: [
                    case if isinstance(case, (dict, Exception)) else fixture("precedence/" + case)
                    for case in cases
                ]
                for method, cases in responses.items()
            },
        )

    return make


def run(service, module):
    return policy_precedence.run(
        module,
        LABEL,
        service.query_combined_policies,
        service.set_policies_precedence,
        policy_precedence.validate(module.params["policy_ids"]),
    )


def hex_query(fixture):
    """Return prevention_query with a hex ID that has letters in place of A.

    The Sanitizer writes digit-only IDs, so .lower() cannot change them.
    """
    response = copy.deepcopy(fixture("precedence/prevention_query"))
    for item in response["body"]["resources"]:
        if item["id"] == A:
            item["id"] = HEX_ID
    return response


# capitalize() and find_duplicates()


@pytest.mark.parametrize("label, expected", [("prevention policy", "Prevention policy"), ("", "")])
def test_capitalize_label_first_letter_upper(label, expected):
    assert policy_precedence.capitalize(label) == expected


@pytest.mark.parametrize(
    "ids, expected",
    [
        (["a", "b"], []),
        (["b", "a", "b"], ["b"]),
        (["B", "a", "b", "A"], ["a", "b"]),
    ],
)
def test_find_duplicates_repeated_ids_sorted_lower(ids, expected):
    assert policy_precedence.find_duplicates(ids) == expected


# check_response()


@pytest.mark.parametrize("status", [200, 201])
def test_check_response_success_status_passes(fixture, status):
    """Each success status passes.

    The set call returns 200, so the tenant cannot give a 201; the copy
    of the recorded set response changes only the status.
    """
    response = copy.deepcopy(fixture("precedence/prevention_set"))
    response["status_code"] = status
    assert policy_precedence.check_response(response, "setting", LABEL) is None


def test_check_response_error_raises_api_message(fixture):
    response = fixture("precedence/prevention_query_bad_filter")
    with pytest.raises(policy_precedence.PrecedenceError) as error:
        policy_precedence.check_response(response, "reading", LABEL)
    assert str(error.value) == BAD_FILTER
    assert error.value.errors == [{"code": 400, "message": BAD_FILTER}]
    assert error.value.changed is False


@pytest.mark.parametrize("body", [None, {"errors": []}, {"errors": None}, {"errors": [{}]}])
def test_check_response_no_message_raises_status_text(body):
    """A 500 with no error message. The tenant cannot be made to return it."""
    with pytest.raises(policy_precedence.PrecedenceError) as error:
        policy_precedence.check_response({"status_code": 500, "body": body}, "reading", LABEL)
    assert str(error.value) == "Unexpected status 500 while reading the prevention policy precedence"
    assert error.value.errors == ((body or {}).get("errors") or None)


# read_policies()


def test_read_policies_one_page_returns_all(api, fixture):
    service = api(query_combined_policies=["prevention_query"])
    policies = policy_precedence.read_policies(service.query_combined_policies, "Linux", LABEL)
    assert [p["id"] for p in policies] == BEFORE + [DEFAULT]
    assert service.calls == [("query_combined_policies", search_kwargs())]


def two_pages(fixture):
    """Return the recorded limit=1 pages with total set to 2.

    The module asks for 5000 per page, so the tenant cannot give two pages
    of a short list; the copies end the walk after the second page.
    """
    pages = []
    for case in ("prevention_query_page1", "prevention_query_page2"):
        page = copy.deepcopy(fixture("precedence/" + case))
        page["body"]["meta"]["pagination"]["total"] = 2
        pages.append(page)
    return pages


def test_read_policies_two_pages_reads_both(api, fixture):
    service = api(query_combined_policies=two_pages(fixture))
    policies = policy_precedence.read_policies(service.query_combined_policies, "Linux", LABEL)
    assert [p["id"] for p in policies] == OTHERS[:2]
    assert service.calls == [
        ("query_combined_policies", search_kwargs(0)),
        ("query_combined_policies", search_kwargs(1)),
    ]


def test_read_policies_empty_page_stops_walk(api, fixture):
    """An empty page with a total that says more. The copy guards against a loop."""
    empty = copy.deepcopy(fixture("precedence/prevention_query_page2"))
    empty["body"]["resources"] = None
    service = api(query_combined_policies=["prevention_query_page1", empty])
    policies = policy_precedence.read_policies(service.query_combined_policies, "Linux", LABEL)
    assert [p["id"] for p in policies] == OTHERS[:1]
    assert service.calls == [
        ("query_combined_policies", search_kwargs(0)),
        ("query_combined_policies", search_kwargs(1)),
    ]


def test_read_policies_no_pagination_stops_walk(api, fixture):
    """A page with no meta. The API always sends it, so the copy removes it."""
    page = copy.deepcopy(fixture("precedence/prevention_query_page1"))
    del page["body"]["meta"]
    service = api(query_combined_policies=[page])
    policies = policy_precedence.read_policies(service.query_combined_policies, "Linux", LABEL)
    assert [p["id"] for p in policies] == OTHERS[:1]
    assert service.calls == [("query_combined_policies", search_kwargs(0))]


def test_read_policies_bad_filter_raises(api, fixture):
    service = api(query_combined_policies=["prevention_query_bad_filter"])
    with pytest.raises(policy_precedence.PrecedenceError, match="^%s$" % BAD_FILTER):
        policy_precedence.read_policies(service.query_combined_policies, "Linux", LABEL)
    assert service.calls == [("query_combined_policies", search_kwargs())]


# order_of() and plan_order()


def test_order_of_mixed_case_ids_split_and_lowered(fixture):
    response = hex_query(fixture)
    for item in response["body"]["resources"]:
        if item["id"] == HEX_ID:
            item["id"] = HEX_ID.upper()
    ids, defaults = policy_precedence.order_of(response["body"]["resources"])
    assert ids == OTHERS + [HEX_ID, B]
    assert defaults == {DEFAULT}


def test_plan_order_default_id_fails():
    with pytest.raises(policy_precedence.PrecedenceError) as error:
        policy_precedence.plan_order([DEFAULT, A], BEFORE, {DEFAULT}, "dynamic", label=LABEL, platform="Linux")
    assert str(error.value) == "The platform_default prevention policy cannot be ordered: %s" % DEFAULT


def test_plan_order_default_and_missing_reports_default():
    with pytest.raises(policy_precedence.PrecedenceError) as error:
        policy_precedence.plan_order([DEFAULT, "f" * 32], BEFORE, {DEFAULT}, "dynamic", label=LABEL, platform="Linux")
    assert str(error.value) == "The platform_default prevention policy cannot be ordered: %s" % DEFAULT


def test_plan_order_missing_id_fails():
    with pytest.raises(policy_precedence.PrecedenceError) as error:
        policy_precedence.plan_order([A, "f" * 32], BEFORE, {DEFAULT}, "dynamic", label=LABEL, platform="Linux")
    assert str(error.value) == "Prevention policy not found on Linux: %s" % ("f" * 32)


def test_plan_order_strict_incomplete_fails():
    with pytest.raises(policy_precedence.PrecedenceError) as error:
        policy_precedence.plan_order([B, A], BEFORE, {DEFAULT}, "strict", label=LABEL, platform="Linux")
    assert str(error.value) == (
        "With enforcement=strict, policy_ids must list every prevention policy on Linux. "
        "Missing: %s" % ", ".join(OTHERS)
    )


def test_plan_order_strict_full_list_returns_it():
    wanted = list(reversed(BEFORE))
    assert policy_precedence.plan_order(wanted, BEFORE, {DEFAULT}, "strict", label=LABEL, platform="Linux") == wanted


def test_plan_order_dynamic_partial_list_keeps_others():
    order = policy_precedence.plan_order([B, OTHERS[3]], BEFORE, {DEFAULT}, "dynamic", label=LABEL, platform="Linux")
    assert order == [B, OTHERS[3]] + [i for i in BEFORE if i not in (B, OTHERS[3])]


# validate()


@pytest.mark.parametrize(
    "ids, msg",
    [
        ([], "Parameter 'policy_ids' must not be empty"),
        ([A, ""], "Parameter 'policy_ids' must not contain an empty ID"),
        ([HEX_ID, B, HEX_ID.upper()], "Parameter 'policy_ids' has an ID more than once: %s" % HEX_ID),
    ],
)
def test_validate_bad_ids_fail(ids, msg):
    with pytest.raises(policy_precedence.PrecedenceError) as error:
        policy_precedence.validate(ids)
    assert str(error.value) == msg


def test_validate_upper_case_ids_lowered():
    assert policy_precedence.validate([HEX_ID.upper(), B]) == [HEX_ID, B]


# run()


def changing(api, after="prevention_query_after_set"):
    return api(
        query_combined_policies=["prevention_query", after],
        set_policies_precedence=["prevention_set"],
    )


# Set


def test_run_strict_full_list_sets_that_order(api):
    service = changing(api)

    result = run(service, FakeModule(AFTER, enforcement="strict"))

    assert result == {"changed": True, "precedence": AFTER, "previous_precedence": BEFORE}
    assert service.calls == [
        ("query_combined_policies", search_kwargs()),
        ("set_policies_precedence", set_kwargs(AFTER)),
        ("query_combined_policies", search_kwargs()),
    ]


# Check mode


def test_run_check_mode_diff_after_is_planned_order(api):
    service = api(query_combined_policies=["prevention_query"])

    result = run(service, FakeModule([B, A], check_mode=True, diff=True))

    assert result["diff"] == {"before": {"precedence": BEFORE}, "after": {"precedence": [B, A] + OTHERS}}
    assert service.calls == [("query_combined_policies", search_kwargs())]


# Errors


def test_run_missing_id_fails_before_write(api):
    service = api(query_combined_policies=["prevention_query"])

    with pytest.raises(policy_precedence.PrecedenceError) as error:
        run(service, FakeModule(["f" * 32]))

    assert str(error.value) == "Prevention policy not found on Linux: %s" % ("f" * 32)
    assert error.value.changed is False
    assert service.calls == [("query_combined_policies", search_kwargs())]


# Read back after the set


def test_run_read_back_exception_raises_changed_from_original(api):
    service = changing(api, after=RuntimeError("boom"))

    with pytest.raises(policy_precedence.PrecedenceError) as error:
        run(service, FakeModule([B, A]))

    assert str(error.value) == "The prevention policy precedence was set, but reading it again failed: boom"
    assert error.value.changed is True
    assert error.value.errors is None
    assert isinstance(error.value.__cause__, RuntimeError)
    assert service.calls == [
        ("query_combined_policies", search_kwargs()),
        ("set_policies_precedence", set_kwargs([B, A] + OTHERS)),
        ("query_combined_policies", search_kwargs()),
    ]
