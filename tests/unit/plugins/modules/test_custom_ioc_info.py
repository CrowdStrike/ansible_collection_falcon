# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import custom_ioc_utils, falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import custom_ioc_info

# The values that record_custom_ioc() used for its throwaway IOCs.
PREFIX = "ansible-unit-fixture-ioc-"
MARKER = PREFIX + "src"
DOMAIN_A = PREFIX + "a.example"
# The fake IDs that the Sanitizer gave them.
A_ID = "%064d" % 1
SHA_ID = "%064d" % 2
V4_ID = "%064d" % 3
B_ID = "%064d" % 4
MD5_ID = "%064d" % 5
V6_ID = "%064d" % 6
DELETED_ID = "%064d" % 7
MISSING_ID = "f" * 64
SORTED_IDS = [V4_ID, V6_ID, DELETED_ID, MD5_ID, B_ID, A_ID, SHA_ID]
# An ID with hex letters, as the API returns them: lower case.
LETTERS_ID = "abcdef1234567890" * 4
METHOD = "indicator_combined_v1"
# Every first page has an after token, so the module always reads one more
# page. "page5" is the recorded empty last page of an after walk.
END = "page5"
END_AFTER = {"ids_one": "opaque-token-1", "ids_several": "opaque-token-1",
             "ids_mixed": "opaque-token-1", "ids_chunk1": "opaque-token-1", "ids_chunk2": "opaque-token-2",
             "all": "opaque-token-3", "sha256": "opaque-token-4", "ipv6": "opaque-token-5",
             "value_only": "opaque-token-1", "filter_join": "opaque-token-1", "sort": "opaque-token-6"}


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches custom_ioc_utils with recorded responses."""

    def make(*cases):
        return falcon_api(
            custom_ioc_utils,
            {METHOD: [c if isinstance(c, (dict, Exception)) else fixture("custom_ioc/" + c) for c in cases]},
        )

    return make


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The read retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


def call(**kwargs):
    return (METHOD, dict(kwargs, limit=500))


def calls_with_end(case, **kwargs):
    """The calls of a one-page search: the page, then the after page."""
    return [call(**kwargs), call(after=END_AFTER[case], **kwargs)]


def id_filter(*ids):
    return "id:[%s]" % ",".join("'%s'" % i for i in ids)


def ids_of(result):
    return [i["id"] for i in result["custom_iocs"]]


def with_id(fixture, case, object_id):
    """Return a recorded page whose one IOC has another ID.

    The fake IDs have only digits, so .lower() cannot change them. This copy
    gives the IOC an ID with hex letters, as the API stores it.
    """
    response = copy.deepcopy(fixture("custom_ioc/" + case))
    response["body"]["resources"][0]["id"] = object_id
    return response


# All IOCs


def test_no_options_reads_all(api, run_module):
    service = api("all", END)

    result = run_module(custom_ioc_info, {})

    assert result["changed"] is False
    assert sorted(ids_of(result)) == sorted(SORTED_IDS)
    assert "errors" not in result or result["errors"] == []
    assert service.calls == calls_with_end("all")


def test_empty_result(api, run_module):
    service = api("empty")

    result = run_module(custom_ioc_info, {"filter": "source:'%snone'" % PREFIX})

    assert result["custom_iocs"] == []
    # The empty page has no after, so there is only one call.
    assert service.calls == [call(filter="source:'%snone'" % PREFIX)]


# By ID


def test_ids_one_found(api, run_module):
    service = api("ids_one", END)

    result = run_module(custom_ioc_info, {"ids": [A_ID]})

    assert ids_of(result) == [A_ID]
    assert result["custom_iocs"][0]["value"] == DOMAIN_A
    assert service.calls == calls_with_end("ids_one", filter=id_filter(A_ID))


def test_ids_several_in_order_of_ids(api, run_module):
    service = api("ids_several", END)

    result = run_module(custom_ioc_info, {"ids": [SHA_ID, A_ID, V4_ID]})

    # The API returned them in another order (sha256, ipv4, domain).
    assert ids_of(result) == [SHA_ID, A_ID, V4_ID]
    assert service.calls == calls_with_end("ids_several", filter=id_filter(SHA_ID, A_ID, V4_ID))


def test_ids_missing_fails(api, run_module):
    service = api("ids_missing")

    result = run_module(custom_ioc_info, {"ids": [MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Custom IOC not found: %s" % MISSING_ID
    assert result["custom_iocs"] == []
    assert service.calls == [call(filter=id_filter(MISSING_ID))]


def test_ids_found_and_missing_fails_with_found(api, run_module):
    service = api("ids_mixed", END)

    result = run_module(custom_ioc_info, {"ids": [A_ID, MISSING_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Custom IOC not found: %s" % MISSING_ID
    assert ids_of(result) == [A_ID]
    assert service.calls == calls_with_end("ids_mixed", filter=id_filter(A_ID, MISSING_ID))


def test_ids_deleted_fails_as_not_found(api, run_module):
    service = api("ids_deleted")

    result = run_module(custom_ioc_info, {"ids": [DELETED_ID]})

    assert result["failed"] is True
    assert result["msg"] == "Custom IOC not found: %s" % DELETED_ID
    assert result["custom_iocs"] == []
    assert service.calls == [call(filter=id_filter(DELETED_ID))]


def test_ids_upper_case_sent_lower_case(api, fixture, run_module):
    service = api(with_id(fixture, "ids_one", LETTERS_ID), END)

    result = run_module(custom_ioc_info, {"ids": [" %s " % LETTERS_ID.upper()]})

    assert ids_of(result) == [LETTERS_ID]
    assert service.calls == calls_with_end("ids_one", filter=id_filter(LETTERS_ID))


def test_ids_repeated_sent_once(api, run_module):
    service = api("ids_one", END)

    result = run_module(custom_ioc_info, {"ids": [A_ID, A_ID]})

    assert ids_of(result) == [A_ID]
    assert service.calls == calls_with_end("ids_one", filter=id_filter(A_ID))


def test_ids_empty_list_makes_no_call_and_no_auth(run_module, monkeypatch):
    logins = []
    monkeypatch.setattr(custom_ioc_utils, "authenticate", lambda *args: logins.append(args))

    result = run_module(custom_ioc_info, {"ids": []})

    assert result["changed"] is False
    assert result["custom_iocs"] == []
    assert logins == []


def test_ids_blank_fails_before_any_call(api, run_module):
    service = api()

    result = run_module(custom_ioc_info, {"ids": [A_ID, "  "]})

    assert result["failed"] is True
    assert result["msg"] == "Parameter 'ids' must not contain an empty ID"
    assert service.calls == []


def test_ids_more_than_chunk_split_calls(api, run_module, monkeypatch):
    monkeypatch.setattr(custom_ioc_utils, "ID_CHUNK", 2)
    service = api("ids_chunk1", END, "ids_chunk2", END)

    result = run_module(custom_ioc_info, {"ids": [A_ID, B_ID, V4_ID]})

    assert ids_of(result) == [A_ID, B_ID, V4_ID]
    assert service.calls == (
        calls_with_end("ids_chunk1", filter=id_filter(A_ID, B_ID))
        + calls_with_end("ids_chunk2", filter=id_filter(V4_ID))
    )


# Type and value


def md5_page(fixture):
    """Return the sha256 page with the md5 IOC of the sort page in it.

    No search for an md5 value was recorded. The recorded md5 value has only
    digits, so this copy gives it hex letters, as an md5 hash can have.
    """
    response = copy.deepcopy(fixture("custom_ioc/sha256"))
    md5 = next(i for i in fixture("custom_ioc/sort")["body"]["resources"] if i["type"] == "md5")
    md5 = copy.deepcopy(md5)
    md5["value"] = "abcdef1234567890" * 2
    response["body"]["resources"] = [md5]
    return response


@pytest.mark.parametrize("ioc_type", ["sha256", "md5"])
def test_hash_upper_case_sent_lower_case(api, fixture, run_module, ioc_type):
    page = fixture("custom_ioc/sha256") if ioc_type == "sha256" else md5_page(fixture)
    value = page["body"]["resources"][0]["value"]
    service = api(page, END)

    result = run_module(custom_ioc_info, {"type": ioc_type, "value": value.upper()})

    assert value == value.lower() != value.upper()
    assert ids_of(result) == [SHA_ID if ioc_type == "sha256" else MD5_ID]
    assert service.calls == calls_with_end("sha256", filter="type:'%s'+value:'%s'" % (ioc_type, value))


def test_blank_value_fails_before_any_call(api, run_module, monkeypatch):
    logins = []
    monkeypatch.setattr(custom_ioc_utils, "authenticate", lambda *args: logins.append(args))

    result = run_module(custom_ioc_info, {"type": "domain", "value": "  "})

    assert result["failed"] is True
    assert result["msg"] == "Parameter 'value' must not be empty"
    assert logins == []


def test_type_without_value_filters_on_type_only(api, run_module):
    """No type-only search was recorded; the value_only page holds one domain IOC."""
    service = api("value_only", END)

    result = run_module(custom_ioc_info, {"type": "domain"})

    assert ids_of(result) == [A_ID]
    assert service.calls == calls_with_end("value_only", filter="type:'domain'")


def test_ipv6_long_form_sent_compressed(api, run_module):
    service = api("ipv6", END)

    result = run_module(custom_ioc_info, {"type": "ipv6", "value": "2001:DB8:0:0::21"})

    assert ids_of(result) == [V6_ID]
    assert service.calls == calls_with_end("ipv6", filter="type:'ipv6'+value:'2001:db8::21'")


def test_invalid_ipv6_fails_before_any_call(api, run_module):
    service = api()

    result = run_module(custom_ioc_info, {"type": "ipv6", "value": "2001:db8::zz"})

    assert result["failed"] is True
    assert result["msg"] == "Parameter 'value': '2001:db8::zz' is not a valid IPv6 address"
    assert service.calls == []


def test_value_without_type_only_stripped(api, run_module):
    service = api("value_only", END)

    result = run_module(custom_ioc_info, {"value": "  %s " % DOMAIN_A})

    assert ids_of(result) == [A_ID]
    assert service.calls == calls_with_end("value_only", filter="value:'%s'" % DOMAIN_A)


def test_value_guard_drops_other_value(api, fixture, run_module):
    """The API never returned another value; this copy adds one to test the guard."""
    response = copy.deepcopy(fixture("custom_ioc/value_only"))
    other = copy.deepcopy(fixture("custom_ioc/ids_chunk1")["body"]["resources"][0])
    response["body"]["resources"].append(other)
    service = api(response, END)

    result = run_module(custom_ioc_info, {"type": "domain", "value": DOMAIN_A})

    assert other["value"] != DOMAIN_A
    assert ids_of(result) == [A_ID]
    assert service.calls == calls_with_end("value_only", filter="type:'domain'+value:'%s'" % DOMAIN_A)


def test_type_value_and_filter_joined(api, run_module):
    service = api("filter_join", END)

    result = run_module(custom_ioc_info, {"type": "domain", "value": DOMAIN_A, "filter": "action:'detect'"})

    assert ids_of(result) == [A_ID]
    assert service.calls == calls_with_end(
        "filter_join", filter="type:'domain'+value:'%s'+(action:'detect')" % DOMAIN_A
    )


def test_sort_passed_through(api, run_module):
    service = api("sort", END)

    result = run_module(custom_ioc_info, {"filter": "source:'%s'" % MARKER, "sort": "value.asc"})

    assert ids_of(result) == SORTED_IDS
    assert service.calls == calls_with_end("sort", filter="source:'%s'" % MARKER, sort="value.asc")


# Pages


def page_call(after=None):
    kwargs = {"filter": "source:'%s'" % MARKER, "sort": "value.asc", "limit": 2}
    if after:
        kwargs["after"] = after
    return (METHOD, kwargs)


def test_after_pages_read_to_the_end(api, run_module, monkeypatch):
    monkeypatch.setattr(custom_ioc_utils, "PAGE_SIZE", 2)
    service = api("page1", "page2", "page3", "page4", "page5")

    result = run_module(custom_ioc_info, {"filter": "source:'%s'" % MARKER, "sort": "value.asc"})

    assert ids_of(result) == SORTED_IDS
    assert service.calls == [
        page_call(), page_call("opaque-token-7"), page_call("opaque-token-8"),
        page_call("opaque-token-9"), page_call("opaque-token-6"),
    ]
    assert all("offset" not in kwargs for _m, kwargs in service.calls)


def test_repeated_id_across_pages_kept_once(api, fixture, run_module, monkeypatch):
    """The API did not repeat an IOC across pages; this copy repeats one to test the dedup."""
    monkeypatch.setattr(custom_ioc_utils, "PAGE_SIZE", 2)
    page2 = copy.deepcopy(fixture("custom_ioc/page2"))
    page2["body"]["resources"].insert(0, copy.deepcopy(fixture("custom_ioc/page1")["body"]["resources"][0]))
    service = api("page1", page2, "page3", "page4", "page5")

    result = run_module(custom_ioc_info, {"filter": "source:'%s'" % MARKER, "sort": "value.asc"})

    assert ids_of(result) == SORTED_IDS
    assert service.calls == [
        page_call(), page_call("opaque-token-7"), page_call("opaque-token-8"),
        page_call("opaque-token-9"), page_call("opaque-token-6"),
    ]


@pytest.mark.parametrize("repeat_ids, repeat_after", [(True, True), (True, False), (False, True)])
def test_page_with_no_progress_stops(api, fixture, run_module, monkeypatch, repeat_ids, repeat_after):
    """The API never sent a page with no progress; this copy makes one to test the loop guard.

    The second page repeats the IDs of page1, the after token that was just
    sent, or both. The module must stop there and not call again. The third
    response is an error, so a missing guard fails the test, not hangs it.
    """
    monkeypatch.setattr(custom_ioc_utils, "PAGE_SIZE", 2)
    page1 = fixture("custom_ioc/page1")
    stuck = copy.deepcopy(fixture("custom_ioc/page1" if repeat_ids else "custom_ioc/page2"))
    stuck["body"]["meta"]["pagination"]["after"] = (
        page1["body"]["meta"]["pagination"]["after"] if repeat_after else "opaque-token-8"
    )
    service = api(page1, stuck, Exception("called again"))

    result = run_module(custom_ioc_info, {"filter": "source:'%s'" % MARKER, "sort": "value.asc"})

    assert result.get("failed") is not True
    assert service.calls == [page_call(), page_call("opaque-token-7")]


# The helper


class FakeModule(object):
    """The parts of AnsibleModule that get_by_ids uses."""

    def fail_json(self, **kwargs):
        raise AssertionError(kwargs)


def test_get_by_ids_cleans_its_own_ids(api, fixture):
    """A caller can pass raw IDs: the helper strips, lowers and dedups them itself."""
    service = api(with_id(fixture, "ids_one", LETTERS_ID), END)
    method = custom_ioc_utils.authenticate(None, custom_ioc_info.IOC).indicator_combined_v1
    result = {"custom_iocs": []}

    custom_ioc_utils.get_by_ids(
        FakeModule(), result, method, [" %s " % LETTERS_ID.upper(), LETTERS_ID, LETTERS_ID.upper()]
    )

    assert ids_of(result) == [LETTERS_ID]
    assert service.calls == calls_with_end("ids_one", filter=id_filter(LETTERS_ID))


# Errors


def test_bad_filter_fails_with_api_message(api, run_module):
    service = api("bad_filter")

    result = run_module(custom_ioc_info, {"filter": "value:'x"})

    assert result["failed"] is True
    assert result["msg"] == "check fql filter"
    assert result["errors"] == [{"code": 400, "message": "check fql filter"}]
    assert result["custom_iocs"] == []
    assert service.calls == [call(filter="value:'x")]


def test_429_is_retried(api, fixture, run_module, clock):
    """The API does not give a 429 on request; this copies a recorded page with status 429."""
    limited = copy.deepcopy(fixture("custom_ioc/ids_one"))
    limited["status_code"] = 429
    limited["body"]["resources"] = []
    limited["body"]["errors"] = [{"code": 429, "message": "API rate limit exceeded."}]
    limited["headers"] = {}
    service = api(limited, "ids_one", END)

    result = run_module(custom_ioc_info, {"ids": [A_ID]})

    assert not result.get("failed"), result.get("msg")
    assert ids_of(result) == [A_ID]
    assert service.calls == [call(filter=id_filter(A_ID))] + calls_with_end("ids_one", filter=id_filter(A_ID))
    assert clock.sleeps == [falconpy_utils.RATE_LIMIT_DEFAULT_WAIT]


def test_200_with_errors_fails(api, fixture, run_module):
    """The tenant does not give a 200 with errors on request; this copies a recorded page."""
    response = copy.deepcopy(fixture("custom_ioc/ids_one"))
    response["body"]["errors"] = [{"code": 500, "message": "partial result"}]
    service = api(response)

    result = run_module(custom_ioc_info, {"ids": [A_ID]})

    assert result["failed"] is True
    assert result["msg"] == "partial result"
    assert result["custom_iocs"] == []
    assert service.calls == [call(filter=id_filter(A_ID))]


def test_exception_fails_with_message(api, run_module):
    service = api(Exception("connection reset"))

    result = run_module(custom_ioc_info, {})

    assert result["failed"] is True
    assert result["msg"] == "An error occurred while getting custom IOCs: connection reset"
    assert service.calls == [call()]


@pytest.mark.parametrize("other", [{"type": "md5"}, {"value": "x"}, {"filter": "x"}, {"sort": "value.asc"}])
def test_ids_mutually_exclusive(api, run_module, other):
    service = api()

    result = run_module(custom_ioc_info, dict(other, ids=[A_ID]))

    assert result["failed"] is True
    assert result["msg"] == "parameters are mutually exclusive: ids|%s" % list(other)[0]
    assert service.calls == []
