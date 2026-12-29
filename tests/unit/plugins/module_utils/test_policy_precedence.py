# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy
import types

import pytest
from falconpy import PreventionPolicy, SensorDownload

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
# The CID that the Sanitizer gave the policies of record_precedence().
OWN_CID = "00000000000000000000000000000002"
OTHER_CID = "fedcba0987654321fedcba0987654321"
# In the Flight Control copies, the last two OTHERS and one more default are of OTHER_CID.
OTHER_CID_IDS = OTHERS[-2:]
OTHER_DEFAULT = "00000000000000000000000000000099"
OWN = [i for i in BEFORE if i not in OTHER_CID_IDS]
SCOPE_MSG = "access denied, scope not permitted"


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
            # run() gets the search and set methods of a policy class and
            # the CCID method of SensorDownload.
            spec=[PreventionPolicy, SensorDownload],
        )

    return make


def run(service, module):
    return policy_precedence.run(
        module,
        LABEL,
        service.query_combined_policies,
        service.set_policies_precedence,
        service.get_sensor_installer_ccid,
    )


def flight_control_query(fixture, order=None):
    """Return prevention_query as a Flight Control search returns it: with the policies of another CID.

    The test tenant is not in Flight Control, so the recorder cannot record
    it. The copy gives OTHER_CID_IDS and one more platform_default to
    OTHER_CID. With order, the own policies are in that order (a read after a
    set), and the policies of OTHER_CID stay after them.
    """
    response = copy.deepcopy(fixture("precedence/prevention_query"))
    resources = response["body"]["resources"]
    default = next(item for item in resources if item["name"] == policy_precedence.DEFAULT_POLICY_NAME)
    resources.append(dict(copy.deepcopy(default), id=OTHER_DEFAULT, cid=OTHER_CID))
    for item in resources:
        if item["id"] in OTHER_CID_IDS:
            item["cid"] = OTHER_CID
    if order:
        resources.sort(key=lambda item: order.index(item["id"]) if item["id"] in order else len(order))
    response["body"]["meta"]["pagination"]["total"] = len(resources)
    return response


def own_ccid(fixture, cid=OWN_CID):
    """Return the recorded CCID response with the CID of the policy fixtures.

    The Sanitizer gives the CCID and the policies different fake CIDs, so the
    copy puts in the upper-case CID of the policies, as the API sends it.
    """
    response = copy.deepcopy(fixture("sensor_download/ccid"))
    response["body"]["resources"] = ["%s-0F" % cid.upper()]
    return response


def ccid_denied(fixture):
    """Return a 403 CCID response. The recorder's API client has the Sensor download scope, so the copy."""
    response = copy.deepcopy(fixture("sensor_download/ccid"))
    response["status_code"] = 403
    response["body"]["resources"] = []
    response["body"]["errors"] = [{"code": 403, "message": SCOPE_MSG}]
    return response


def ccid_error(reason):
    """Return the message of read_own_cid() when the CCID read fails."""
    return (
        "Reading the CID of the API credentials failed: %s. "
        "This needs the Sensor download [READ] API scope." % reason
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


def test_order_of_cid_keeps_own_ids_and_all_defaults(fixture):
    resources = flight_control_query(fixture)["body"]["resources"]
    ids, defaults = policy_precedence.order_of(resources, OWN_CID)
    assert ids == OWN
    assert defaults == {DEFAULT, OTHER_DEFAULT}


def test_order_of_no_cid_keeps_every_id(fixture):
    ids, _defaults = policy_precedence.order_of(flight_control_query(fixture)["body"]["resources"])
    assert ids == BEFORE


# read_own_cid()


def test_read_own_cid_strips_checksum_and_lowers(fixture):
    assert policy_precedence.read_own_cid(lambda: own_ccid(fixture, HEX_ID)) == HEX_ID


@pytest.mark.parametrize("empty", [False, True], ids=["denied", "no_resources"])
def test_read_own_cid_error_raises_scope_hint(fixture, empty):
    response = ccid_denied(fixture)
    if empty:
        # A 200 with no CCID. The API always sends one, so the copy.
        response = own_ccid(fixture)
        response["body"]["resources"] = []
    with pytest.raises(policy_precedence.PrecedenceError) as error:
        policy_precedence.read_own_cid(lambda: response)
    reason = "unexpected status 200" if empty else SCOPE_MSG
    assert str(error.value) == ccid_error(reason)
    assert error.value.errors == (None if empty else [{"code": 403, "message": SCOPE_MSG}])
    assert error.value.changed is False


# find_own_cid()


def no_ccid():
    raise AssertionError("the CID of the credentials was read")


def recorder(response):
    """Return a fake search, or a fake CCID read, that keeps the kwargs of each call."""
    calls = []

    def call(**kwargs):
        calls.append(kwargs)
        return response

    return call, calls


def test_find_own_cid_one_cid_reads_no_ccid(fixture):
    # A CID without Flight Control, or a parent CID: the search with no filter has only its policies.
    search, calls = recorder(fixture("precedence/prevention_query"))

    assert policy_precedence.find_own_cid(search, no_ccid) == OWN_CID
    assert calls == [{"limit": 5000}]


def test_find_own_cid_two_cids_reads_the_ccid(fixture):
    # A child CID also sees the policies of the parent.
    search, calls = recorder(flight_control_query(fixture))
    ccid, ccid_calls = recorder(own_ccid(fixture))

    assert policy_precedence.find_own_cid(search, ccid) == OWN_CID
    assert calls == [{"limit": 5000}]
    assert ccid_calls == [{}]


def test_find_own_cid_incomplete_page_reads_the_ccid(fixture):
    response = copy.deepcopy(fixture("precedence/prevention_query"))
    response["body"]["meta"]["pagination"]["total"] += 1
    search, calls = recorder(response)
    ccid, ccid_calls = recorder(own_ccid(fixture, HEX_ID))

    assert policy_precedence.find_own_cid(search, ccid) == HEX_ID
    assert calls == [{"limit": 5000}]
    assert ccid_calls == [{}]


def test_find_own_cid_incomplete_page_ccid_denied_raises_neutral_message(fixture):
    # One CID on an incomplete page is not Flight Control, so the message must not name it.
    response = copy.deepcopy(fixture("precedence/prevention_query"))
    response["body"]["meta"]["pagination"]["total"] += 1
    search, calls = recorder(response)
    ccid, ccid_calls = recorder(ccid_denied(fixture))

    with pytest.raises(policy_precedence.PrecedenceError) as error:
        policy_precedence.find_own_cid(search, ccid)
    assert str(error.value) == ccid_error(SCOPE_MSG)
    assert error.value.errors == [{"code": 403, "message": SCOPE_MSG}]
    assert calls == [{"limit": 5000}]
    assert ccid_calls == [{}]


def test_find_own_cid_policy_without_cid_reads_the_ccid(fixture):
    response = copy.deepcopy(fixture("precedence/prevention_query"))
    del response["body"]["resources"][0]["cid"]
    search, calls = recorder(response)
    ccid, ccid_calls = recorder(own_ccid(fixture, HEX_ID))

    assert policy_precedence.find_own_cid(search, ccid) == HEX_ID
    assert calls == [{"limit": 5000}]
    assert ccid_calls == [{}]


def test_find_own_cid_search_error_raises(fixture):
    search, calls = recorder(fixture("precedence/prevention_query_bad_filter"))

    with pytest.raises(policy_precedence.PrecedenceError) as error:
        policy_precedence.find_own_cid(search, no_ccid)
    assert str(error.value) == BAD_FILTER
    assert calls == [{"limit": 5000}]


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
        ([A, " \n"], "Parameter 'policy_ids' must not contain an empty ID"),
        ([A, B, A + " "], "Parameter 'policy_ids' has an ID more than once: %s" % A),
    ],
    ids=["empty_list", "empty_id", "case_duplicate", "blank_id", "padded_duplicate"],
)
def test_validate_bad_ids_fail(ids, msg):
    with pytest.raises(policy_precedence.PrecedenceError) as error:
        policy_precedence.validate(ids)
    assert str(error.value) == msg


def test_validate_upper_case_ids_lowered():
    assert policy_precedence.validate([HEX_ID.upper(), B]) == [HEX_ID, B]


def test_validate_padded_ids_stripped():
    assert policy_precedence.validate([" " + HEX_ID.upper(), B + "\n"]) == [HEX_ID, B]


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


def test_run_raw_ids_validated_before_any_call(api):
    """run() checks its own input, so a caller that skips validate() cannot send a duplicate."""
    service = api()

    with pytest.raises(policy_precedence.PrecedenceError) as error:
        run(service, FakeModule([HEX_ID, HEX_ID.upper()]))

    assert str(error.value) == "Parameter 'policy_ids' has an ID more than once: %s" % HEX_ID
    assert service.calls == []


def test_run_padded_ids_sent_stripped(api):
    service = changing(api)

    result = run(service, FakeModule([" " + B, A + "\n"], enforcement="dynamic"))

    assert result["changed"] is True
    assert service.called("set_policies_precedence") == [set_kwargs([B, A] + OTHERS)]


# Flight Control


def test_run_flight_control_orders_only_own_policies(api, fixture):
    order = [B, A] + [i for i in OWN if i not in (A, B)]
    service = api(
        query_combined_policies=[flight_control_query(fixture), flight_control_query(fixture, order)],
        set_policies_precedence=["prevention_set"],
        get_sensor_installer_ccid=[own_ccid(fixture)],
    )

    result = run(service, FakeModule([B, A]))

    assert result == {"changed": True, "precedence": order, "previous_precedence": OWN}
    assert service.calls == [
        ("query_combined_policies", search_kwargs()),
        ("get_sensor_installer_ccid", {}),
        ("set_policies_precedence", set_kwargs(order)),
        ("query_combined_policies", search_kwargs()),
    ]


def test_run_flight_control_strict_own_list_passes(api, fixture):
    service = api(
        query_combined_policies=[flight_control_query(fixture)],
        get_sensor_installer_ccid=[own_ccid(fixture)],
    )

    result = run(service, FakeModule(OWN, enforcement="strict"))

    assert result == {"changed": False, "precedence": OWN, "previous_precedence": OWN}
    assert service.calls == [("query_combined_policies", search_kwargs()), ("get_sensor_installer_ccid", {})]


def test_run_flight_control_other_cid_id_not_found(api, fixture):
    service = api(
        query_combined_policies=[flight_control_query(fixture)],
        get_sensor_installer_ccid=[own_ccid(fixture)],
    )

    with pytest.raises(policy_precedence.PrecedenceError) as error:
        run(service, FakeModule([OTHER_CID_IDS[0]]))

    assert str(error.value) == "Prevention policy not found on Linux: %s" % OTHER_CID_IDS[0]
    assert error.value.changed is False


def test_run_flight_control_ccid_denied_fails_before_write(api, fixture):
    service = api(
        query_combined_policies=[flight_control_query(fixture)],
        get_sensor_installer_ccid=[ccid_denied(fixture)],
    )

    with pytest.raises(policy_precedence.PrecedenceError) as error:
        run(service, FakeModule([B, A]))

    assert str(error.value) == ccid_error(SCOPE_MSG)
    assert error.value.changed is False
    assert service.calls == [("query_combined_policies", search_kwargs()), ("get_sensor_installer_ccid", {})]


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


# The set call


def set_failed(fixture, status, message):
    """Return the recorded set response with another status.

    FalconPy returns a 500 with the exception text for a timeout or a dropped
    connection, which the tenant cannot be made to give on purpose.
    """
    response = copy.deepcopy(fixture("precedence/prevention_set"))
    response["status_code"] = status
    response["body"]["errors"] = [{"code": status, "message": message}]
    return response


def test_run_set_server_error_raises_changed(api, fixture):
    service = api(
        query_combined_policies=["prevention_query"],
        set_policies_precedence=[set_failed(fixture, 500, "Read timed out")],
    )

    with pytest.raises(policy_precedence.PrecedenceError) as error:
        run(service, FakeModule([B, A]))

    assert str(error.value) == "The prevention policy precedence may be set, but the set call failed: Read timed out"
    assert error.value.changed is True
    assert error.value.errors == [{"code": 500, "message": "Read timed out"}]
    assert service.calls == [
        ("query_combined_policies", search_kwargs()),
        ("set_policies_precedence", set_kwargs([B, A] + OTHERS)),
    ]


def test_run_set_exception_raises_changed(api):
    service = api(query_combined_policies=["prevention_query"], set_policies_precedence=[RuntimeError("reset")])

    with pytest.raises(policy_precedence.PrecedenceError) as error:
        run(service, FakeModule([B, A]))

    assert str(error.value) == "The prevention policy precedence may be set, but the set call failed: reset"
    assert error.value.changed is True
    assert isinstance(error.value.__cause__, RuntimeError)


def test_run_set_client_error_raises_unchanged(api):
    service = api(query_combined_policies=["prevention_query"], set_policies_precedence=["prevention_set_missing"])

    with pytest.raises(policy_precedence.PrecedenceError) as error:
        run(service, FakeModule([B, A]))

    assert str(error.value) == "Did not provide all policies for platform Linux, expected 12 but 13 provided"
    assert error.value.changed is False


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
