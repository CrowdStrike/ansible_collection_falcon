# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for the shared helpers in module_utils/falconpy_utils.py."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from falconpy import CorrelationRules, HostGroup

from ansible.module_utils.basic import missing_required_lib

from ansible_collections.crowdstrike.falcon.plugins.module_utils import falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import ENV_CONFIG_SPEC

# The fake names that the Sanitizer kept in the host_group fixtures.
NAME_A = "ansible-unit-fixture-a"
NAME_B = "ansible-unit-fixture-b"
NAME_C = "ansible-unit-fixture-c"


class Failed(Exception):
    """Raised by FakeModule.fail_json, as AnsibleModule.fail_json exits."""

    def __init__(self, kwargs):
        super(Failed, self).__init__(kwargs.get("msg"))
        self.kwargs = kwargs


class FakeModule(object):
    """The parts of AnsibleModule that the helpers use."""

    def __init__(self, **params):
        self.params = params

    def fail_json(self, **kwargs):
        raise Failed(kwargs)


@pytest.fixture
def api(falcon_api):
    """Return a function that makes a FakeService for a FalconPy class.

    The service comes from the patched authenticate(), which gives the
    class to the FakeService, as it does for a module.
    """

    def make(responses, service_class=HostGroup):
        falcon_api(falconpy_utils, responses)
        return falconpy_utils.authenticate(FakeModule(), service_class)

    return make


@pytest.fixture
def clock(fake_clock):
    """Put a FakeClock in falconpy_utils, so that a retry does not wait."""
    return fake_clock(falconpy_utils)


def with_status(response, status_code, errors=None, headers=None):
    """Return a copy of a recorded response with another status.

    The API does not give a 429 or a 5xx on request, so these tests change
    the status of a recorded response.
    """
    response = copy.deepcopy(response)
    response["status_code"] = status_code
    response["body"]["errors"] = errors
    if headers is not None:
        response["headers"] = headers
    return response


def next_of(responses):
    """Return a method that gives the responses one after the other."""
    return lambda: responses.pop(0)


# handle_return_errors

@pytest.mark.parametrize("status_code", [200, 201, 202, 207])
def test_handle_return_errors_passes_a_2xx_with_no_errors(fixture, status_code):
    result = {}
    response = with_status(fixture("host_group/query_by_name"), status_code, errors=[])

    falconpy_utils.handle_return_errors(FakeModule(), result, response)

    assert result == {"errors": []}


def test_handle_return_errors_fails_with_the_first_message(fixture):
    with pytest.raises(Failed) as error:
        falconpy_utils.handle_return_errors(FakeModule(), {}, fixture("host_group/query_bad_filter"))

    assert error.value.kwargs["msg"].startswith("Invalid filter")
    assert error.value.kwargs["errors"] == fixture("host_group/query_bad_filter")["body"]["errors"]


def test_handle_return_errors_fails_on_a_200_with_errors(fixture):
    # The correlation rule API reports a missing ID as a 200 with a 404 error.
    with pytest.raises(Failed) as error:
        falconpy_utils.handle_return_errors(FakeModule(), {}, fixture("correlation_rule/get_missing"))

    assert error.value.kwargs["msg"] == "rule not found"


@pytest.mark.parametrize("errors", [None, []], ids=["errors-null", "errors-empty"])
def test_handle_return_errors_fails_on_an_error_status_with_no_errors(fixture, errors):
    response = with_status(fixture("host_group/query_by_name"), 500, errors=errors)

    with pytest.raises(Failed) as error:
        falconpy_utils.handle_return_errors(FakeModule(), {}, response, "getting host groups")

    assert error.value.kwargs["msg"] == "Unexpected status 500 while getting host groups"


def test_handle_return_errors_message_without_action(fixture):
    response = with_status(fixture("host_group/query_by_name"), 503, errors=None)

    with pytest.raises(Failed) as error:
        falconpy_utils.handle_return_errors(FakeModule(), {}, response)

    assert error.value.kwargs["msg"] == "Unexpected status 503 from the Falcon API"


@pytest.mark.parametrize(
    "entry", [{"code": 500}, {"code": 500, "message": ""}, "a plain string"],
    ids=["no-message", "empty-message", "not-a-dict"],
)
def test_handle_return_errors_error_without_message(fixture, entry):
    response = with_status(fixture("host_group/query_by_name"), 500, errors=[entry])

    with pytest.raises(Failed) as error:
        falconpy_utils.handle_return_errors(FakeModule(), {}, response)

    expected = "a plain string" if entry == "a plain string" else "An unknown error occurred."
    assert error.value.kwargs["msg"] == expected


def test_handle_return_errors_body_that_is_not_a_dict():
    # A download call returns bytes on success.
    falconpy_utils.handle_return_errors(FakeModule(), {}, {"status_code": 200, "body": b"data"})


# check_status

def test_check_status_fails_on_a_2xx_that_the_caller_does_not_expect(fixture):
    response = with_status(fixture("host_group/query_by_name"), 202, errors=[])

    with pytest.raises(Failed) as error:
        falconpy_utils.check_status(FakeModule(), {}, response, "getting the group", ok_statuses=(200,))

    assert error.value.kwargs["msg"] == "Unexpected status 202 while getting the group"


def test_check_status_passes_an_expected_status(fixture):
    falconpy_utils.check_status(FakeModule(), {}, fixture("host_group/create_static"), "creating")


# escape_fql_value

def test_escape_fql_value():
    assert falconpy_utils.escape_fql_value("O'Brien \\ x") == "O\\'Brien \\\\ x"


# call_with_retries

def test_retries_after_429_and_waits_for_retry_after(fixture, clock):
    # The API sends the header as an epoch time.
    clock.now = 1764770000.0
    ok = fixture("host_group/query_by_name")
    limited = with_status(ok, 429, errors=[{"code": 429, "message": "API rate limit exceeded."}],
                          headers={"X-Ratelimit-RetryAfter": str(int(clock.now) + 7)})
    responses = [limited, ok]

    assert falconpy_utils.call_with_retries(next_of(responses)) is ok
    assert clock.sleeps == [7]


def test_429_wait_is_capped_and_has_a_default(fixture, clock):
    clock.now = 1764770000.0
    ok = fixture("host_group/query_by_name")
    far = with_status(ok, 429, headers={"x-ratelimit-retryafter": str(int(clock.now) + 3600)})
    no_header = with_status(ok, 429, headers={})
    responses = [far, no_header, ok]

    falconpy_utils.call_with_retries(next_of(responses))

    assert clock.sleeps == [falconpy_utils.RATE_LIMIT_MAX_WAIT, falconpy_utils.RATE_LIMIT_DEFAULT_WAIT]


def test_429_wait_in_seconds(fixture, clock):
    ok = fixture("host_group/query_by_name")
    responses = [with_status(ok, 429, headers={"X-Ratelimit-RetryAfter": "3"}), ok]

    falconpy_utils.call_with_retries(next_of(responses))

    assert clock.sleeps == [3]


def test_429_retries_are_bounded(fixture, clock):
    limited = with_status(fixture("host_group/query_by_name"), 429, headers={})
    calls = []

    def call():
        calls.append(1)
        return limited

    assert falconpy_utils.call_with_retries(call)["status_code"] == 429
    assert len(calls) == falconpy_utils.RATE_LIMIT_RETRIES + 1


def test_read_is_retried_after_a_5xx(fixture, clock):
    ok = fixture("host_group/query_by_name")
    responses = [with_status(ok, 502), with_status(ok, 500), ok]

    assert falconpy_utils.call_with_retries(next_of(responses)) is ok
    assert clock.sleeps == [2, 4]


def test_5xx_retries_are_bounded(fixture, clock):
    failed = with_status(fixture("host_group/query_by_name"), 500)
    calls = []

    def call():
        calls.append(1)
        return failed

    assert falconpy_utils.call_with_retries(call)["status_code"] == 500
    assert len(calls) == falconpy_utils.SERVER_ERROR_RETRIES + 1


def test_write_is_not_retried_after_a_5xx(fixture, clock):
    failed = with_status(fixture("host_group/create_static"), 500)
    calls = []

    def call():
        calls.append(1)
        return failed

    falconpy_utils.call_with_retries(call, retry_server_errors=False)

    assert len(calls) == 1
    assert clock.sleeps == []


def test_4xx_is_not_retried(fixture, clock):
    calls = []

    def call():
        calls.append(1)
        return fixture("host_group/query_bad_filter")

    falconpy_utils.call_with_retries(call)

    assert len(calls) == 1


# fetch_all_pages

def test_fetch_all_pages_reads_until_the_total(api, fixture):
    service = api({
        "query_combined_host_groups": [fixture("host_group/query_page1"), fixture("host_group/query_page2")],
    })

    items, total = falconpy_utils.fetch_all_pages(
        FakeModule(), {}, service.query_combined_host_groups, {"filter": "x"}, 2, action="searching"
    )

    assert [i["name"] for i in items] == [NAME_A, NAME_B, NAME_C]
    assert total == 3
    # The next offset is the count of results, not the offset in the response.
    assert service.called("query_combined_host_groups") == [
        {"filter": "x", "limit": 2, "offset": 0},
        {"filter": "x", "limit": 2, "offset": 2},
    ]


def test_fetch_all_pages_stops_at_an_empty_page(api, fixture):
    service = api({"query_combined_host_groups": [fixture("host_group/query_by_name_missing")]})

    items, total = falconpy_utils.fetch_all_pages(
        FakeModule(), {}, service.query_combined_host_groups, {}, 2, action="searching"
    )

    assert items == []
    assert total == 0


def test_fetch_all_pages_without_a_total_stops_at_a_short_page(api, fixture):
    page1 = fixture("host_group/query_page1")
    page2 = fixture("host_group/query_page2")
    for page in (page1, page2):
        del page["body"]["meta"]["pagination"]
    service = api({"query_combined_host_groups": [page1, page2]})

    items, total = falconpy_utils.fetch_all_pages(
        FakeModule(), {}, service.query_combined_host_groups, {}, 2, action="searching"
    )

    assert len(items) == 3
    assert total == 3
    assert len(service.called("query_combined_host_groups")) == 2


def test_fetch_all_pages_keeps_each_id_once(api, fixture):
    # The NG-SIEM connector API returns the same connector on two pages.
    page1 = fixture("host_group/query_page1")
    page2 = fixture("host_group/query_page2")
    page2["body"]["resources"].append(copy.deepcopy(page1["body"]["resources"][0]))
    page2["body"]["meta"]["pagination"]["total"] = 4
    empty = fixture("host_group/query_by_name_missing")
    service = api({"query_combined_host_groups": [page1, page2, empty]})

    items, dummy = falconpy_utils.fetch_all_pages(
        FakeModule(), {}, service.query_combined_host_groups, {}, 2, action="searching"
    )

    assert [i["name"] for i in items] == [NAME_A, NAME_B, NAME_C]


def test_fetch_all_pages_fails_on_a_second_page_error(api, fixture, clock):
    failed = with_status(fixture("host_group/query_page2"), 500, errors=[])
    service = api({
        "query_combined_host_groups": [fixture("host_group/query_page1"), failed],
    })

    with pytest.raises(Failed) as error:
        falconpy_utils.fetch_all_pages(
            FakeModule(), {}, service.query_combined_host_groups, {}, 2, action="searching for host groups"
        )

    assert error.value.kwargs["msg"] == "Unexpected status 500 while searching for host groups"
    # One call for page 1, then page 2 and its retries.
    assert len(service.called("query_combined_host_groups")) == 2 + falconpy_utils.SERVER_ERROR_RETRIES


def test_fetch_all_pages_retries_a_429(api, fixture, clock):
    ok = fixture("host_group/query_by_name")
    service = api({
        "query_combined_host_groups": [with_status(ok, 429, headers={}), ok],
    })

    items, dummy = falconpy_utils.fetch_all_pages(
        FakeModule(), {}, service.query_combined_host_groups, {}, 100, action="searching"
    )

    assert len(items) == 1
    assert clock.sleeps == [falconpy_utils.RATE_LIMIT_DEFAULT_WAIT]


# find_by_exact_name

def test_find_by_exact_name_returns_the_exact_match(api, fixture):
    service = api({
        "query_combined_host_groups": [fixture("host_group/query_page1"), fixture("host_group/query_page2")],
    })

    found = falconpy_utils.find_by_exact_name(
        FakeModule(), {}, service.query_combined_host_groups, "f", NAME_C, label="host group", page_size=2
    )

    assert found["name"] == NAME_C


def test_find_by_exact_name_case(api, fixture):
    service = api({"query_combined_host_groups": [fixture("host_group/query_by_name")]})
    name = fixture("host_group/query_by_name")["body"]["resources"][0]["name"]

    assert falconpy_utils.find_by_exact_name(
        FakeModule(), {}, service.query_combined_host_groups, "f", name.upper(), label="host group"
    ) is None
    assert falconpy_utils.find_by_exact_name(
        FakeModule(), {}, service.query_combined_host_groups, "f", name.upper(), label="host group", casefold=True
    )["name"] == name


def test_find_by_exact_name_none_when_missing(api, fixture):
    service = api({"query_combined_host_groups": [fixture("host_group/query_by_name_missing")]})

    assert falconpy_utils.find_by_exact_name(
        FakeModule(), {}, service.query_combined_host_groups, "f", NAME_A, label="host group"
    ) is None


def test_find_by_exact_name_fails_on_two_matches(api, fixture):
    page = fixture("host_group/query_by_name")
    page["body"]["resources"].append(copy.deepcopy(page["body"]["resources"][0]))
    page["body"]["resources"][1]["id"] = "f" * 32
    page["body"]["meta"]["pagination"]["total"] = 2
    name = page["body"]["resources"][0]["name"]
    service = api({"query_combined_host_groups": [page]})

    with pytest.raises(Failed) as error:
        falconpy_utils.find_by_exact_name(
            FakeModule(), {}, service.query_combined_host_groups, "f", name, label="host group"
        )

    assert error.value.kwargs["msg"] == "More than one host group is named '%s'" % name


def test_find_by_exact_name_match_filter(api, fixture):
    service = api({"query_combined_host_groups": [fixture("host_group/query_by_name")]})
    name = fixture("host_group/query_by_name")["body"]["resources"][0]["name"]

    assert falconpy_utils.find_by_exact_name(
        FakeModule(), {}, service.query_combined_host_groups, "f", name, label="host group",
        match=lambda item: False,
    ) is None


@pytest.mark.parametrize("errors", [None, []], ids=["errors-null", "errors-empty"])
def test_find_by_exact_name_fails_instead_of_none_on_an_error(api, fixture, clock, errors):
    # Before, a failed search looked like a missing object, and the module
    # created a second object with the same name.
    failed = with_status(fixture("host_group/query_by_name_missing"), 500, errors=errors)
    service = api({"query_combined_host_groups": [failed]})

    with pytest.raises(Failed) as error:
        falconpy_utils.find_by_exact_name(
            FakeModule(), {}, service.query_combined_host_groups, "f", NAME_A, label="host group"
        )

    assert error.value.kwargs["msg"] == "Unexpected status 500 while searching for the host group"


def test_fetch_all_pages_fails_on_a_200_page_with_errors(api, fixture):
    page = with_status(fixture("host_group/query_page1"), 200, errors=[{"code": 500, "message": "partial result"}])
    service = api({"query_combined_host_groups": [page]})

    with pytest.raises(Failed) as error:
        falconpy_utils.fetch_all_pages(
            FakeModule(), {}, service.query_combined_host_groups, {}, 2, action="searching"
        )

    assert error.value.kwargs["msg"] == "partial result"


# get_one_by_id

def test_get_one_by_id_returns_the_object(api, fixture):
    service = api({"get_host_groups": [fixture("host_group/get_one")]})

    found = falconpy_utils.get_one_by_id(FakeModule(), {}, service.get_host_groups, "host group", ids=["x"])

    assert found == fixture("host_group/get_one")["body"]["resources"][0]


@pytest.mark.parametrize("name", ["host_group/get_missing", "correlation_rule/get_missing"],
                         ids=["404-status", "200-with-404-error"])
def test_get_one_by_id_none_when_missing(api, fixture, name):
    method = fixture(name)["method"]
    service_class = CorrelationRules if name.startswith("correlation_rule") else HostGroup
    service = api({method: [fixture(name)]}, service_class)

    assert falconpy_utils.get_one_by_id(FakeModule(), {}, getattr(service, method), "x", ids=["x"]) is None


def test_get_one_by_id_fails_on_another_error(api, fixture, clock):
    failed = with_status(fixture("host_group/get_one"), 500, errors=[{"code": 500, "message": "boom"}])
    service = api({"get_host_groups": [failed]})

    with pytest.raises(Failed) as error:
        falconpy_utils.get_one_by_id(FakeModule(), {}, service.get_host_groups, "host group", ids=["x"])

    assert error.value.kwargs["msg"] == "boom"


def test_get_one_by_id_fails_on_a_200_with_another_error(api, fixture):
    # A 200 with a 404 error is a missing ID; any other error is a failure.
    response = with_status(fixture("correlation_rule/get_missing"), 200,
                           errors=[{"code": 500, "message": "internal error"}])
    response["body"]["resources"] = []
    service = api({"get_rules": [response]}, CorrelationRules)

    with pytest.raises(Failed) as error:
        falconpy_utils.get_one_by_id(FakeModule(), {}, service.get_rules, "rule", ids=["x"])

    assert error.value.kwargs["msg"] == "internal error"


# search_info

def test_search_info_reads_all_pages_when_limit_and_offset_are_not_set(api, fixture):
    service = api({
        "query_combined_host_groups": [fixture("host_group/query_page1"), fixture("host_group/query_page2")],
    })

    items, pagination = falconpy_utils.search_info(
        FakeModule(limit=None, offset=None), {}, service.query_combined_host_groups, {}, 2, action="searching"
    )

    assert len(items) == 3
    # limit is the page size that was used for every page.
    assert pagination == {"offset": 0, "limit": 2, "total": 3}


@pytest.mark.parametrize(
    "limit, offset, sent",
    [(2, None, {"limit": 2, "offset": 0}), (None, 2, {"limit": 100, "offset": 2}), (2, 2, {"limit": 2, "offset": 2})],
)
def test_search_info_reads_one_page_when_limit_or_offset_is_set(api, fixture, limit, offset, sent):
    service = api({"query_combined_host_groups": [fixture("host_group/query_page1")]})

    items, pagination = falconpy_utils.search_info(
        FakeModule(limit=limit, offset=offset), {}, service.query_combined_host_groups, {"sort": "s"}, 500,
        action="searching",
    )

    assert len(items) == 2
    assert pagination == dict(sent, total=3)
    assert service.called("query_combined_host_groups") == [dict(sent, sort="s")]


# get_paginated_results_info

def test_get_paginated_results_info_sends_offset_none_first(api, fixture):
    service = api({
        "query_combined_host_groups": [fixture("host_group/query_page1"), fixture("host_group/query_page2")],
    })

    result = falconpy_utils.get_paginated_results_info(
        FakeModule(), {"filter": "x"}, 2, service.query_combined_host_groups, "host_groups"
    )

    assert [i["name"] for i in result["host_groups"]] == [NAME_A, NAME_B, NAME_C]
    assert [call["offset"] for call in service.called("query_combined_host_groups")] == [None, 2]


def test_get_paginated_results_info_missing_pagination_does_not_raise(api, fixture):
    page = fixture("host_group/query_page2")
    del page["body"]["meta"]["pagination"]
    service = api({"query_combined_host_groups": [page]})

    result = falconpy_utils.get_paginated_results_info(
        FakeModule(), {}, 500, service.query_combined_host_groups, "host_groups"
    )

    assert len(result["host_groups"]) == 1


def test_get_paginated_results_info_fails_on_an_error_with_no_errors(api, fixture, clock):
    failed = with_status(fixture("host_group/query_page1"), 500, errors=None)
    service = api({"query_combined_host_groups": [failed]})

    with pytest.raises(Failed) as error:
        falconpy_utils.get_paginated_results_info(
            FakeModule(), {}, 2, service.query_combined_host_groups, "host_groups"
        )

    assert error.value.kwargs["msg"] == "Unexpected status 500 while getting host groups"


# environ_configuration and check_falconpy_version

def test_user_agent_is_put_before_the_default():
    config = falconpy_utils.environ_configuration(FakeModule(user_agent="me/1", cloud="us-2", ext_headers=None))

    assert config["user_agent"].startswith("me/1 crowdstrike-ansible/")
    assert config["base_url"] == "https://api.us-2.crowdstrike.com"
    assert "ext_headers" not in config


# Each value of the cloud option and its API URL. FalconPy before 1.6.5 sends
# us-3 to https://us-3, so the collection gives FalconPy the full URL.
CLOUDS = [
    ("us-1", "https://api.crowdstrike.com"),
    ("us-2", "https://api.us-2.crowdstrike.com"),
    ("us-3", "https://api.us-3.crowdstrike.com"),
    ("eu-1", "https://api.eu-1.crowdstrike.com"),
    ("us-gov-1", "https://api.laggar.gcw.crowdstrike.com"),
    ("us-gov-2", "https://api.us-gov-2.crowdstrike.mil"),
]


def test_cloud_urls_cover_every_cloud_choice():
    assert sorted(falconpy_utils.CLOUD_URLS) == sorted(ENV_CONFIG_SPEC["cloud"]["choices"])
    assert sorted(falconpy_utils.CLOUD_URLS.items()) == sorted(CLOUDS)


def test_cloud_urls_match_the_event_source_regions():
    # The event source needs aiohttp; skip only this test without it.
    pytest.importorskip("aiohttp")
    from ansible_collections.crowdstrike.falcon.extensions.eda.plugins.event_source import eventstream  # pylint: disable=import-outside-toplevel

    assert falconpy_utils.CLOUD_URLS == eventstream.REGIONS


@pytest.mark.parametrize("cloud, url", CLOUDS)
def test_environ_configuration_sends_the_cloud_url(cloud, url):
    config = falconpy_utils.environ_configuration(FakeModule(user_agent=None, cloud=cloud, ext_headers=None))

    assert config["base_url"] == url


@pytest.mark.parametrize("cloud, url", CLOUDS)
def test_authenticate_with_a_token_sends_the_cloud_url(monkeypatch, cloud, url):
    created = []
    module = FakeModule(auth={"access_token": "token", "cloud": cloud})

    falconpy_utils.authenticate(module, lambda **kwargs: created.append(kwargs))

    assert created == [{"access_token": "token", "base_url": url}]


@pytest.mark.parametrize("cloud, url", CLOUDS)
def test_get_cloud_from_url_maps_each_url_back(cloud, url):
    assert falconpy_utils.get_cloud_from_url(FakeModule(), url) == cloud


def test_cloud_base_url_keeps_a_value_that_is_not_a_cloud_name():
    assert falconpy_utils.cloud_base_url("https://api.example.com") == "https://api.example.com"


def test_check_falconpy_version_compares_numbers(monkeypatch):
    monkeypatch.setattr(falconpy_utils, "_VERSION", "1.10.0")
    falconpy_utils.check_falconpy_version(FakeModule())

    monkeypatch.setattr(falconpy_utils, "_VERSION", "1.6.5")
    with pytest.raises(Failed) as error:
        falconpy_utils.check_falconpy_version(FakeModule())
    assert error.value.kwargs["msg"] == "Unsupported FalconPy version: 1.6.5. Upgrade to 1.6.6 or higher."


def test_check_falconpy_version_accepts_the_minimum(monkeypatch):
    monkeypatch.setattr(falconpy_utils, "_VERSION", "1.6.6")

    falconpy_utils.check_falconpy_version(FakeModule())


def test_check_falconpy_version_checks_the_version_before_the_module_import(monkeypatch):
    monkeypatch.setattr(falconpy_utils, "_VERSION", "1.5.0")

    with pytest.raises(Failed) as error:
        falconpy_utils.check_falconpy_version(FakeModule(), False, "ImportError: CaseManagement")
    assert error.value.kwargs["msg"] == "Unsupported FalconPy version: 1.5.0. Upgrade to 1.6.6 or higher."


def test_check_falconpy_version_fails_when_falconpy_is_not_installed(monkeypatch):
    monkeypatch.setattr(falconpy_utils, "FALCONPY_IMPORT_ERROR", ImportError("No module named 'falconpy'"))

    with pytest.raises(Failed) as error:
        falconpy_utils.check_falconpy_version(FakeModule(), False, "Traceback: No module named 'falconpy'")
    assert error.value.kwargs == {
        "msg": missing_required_lib("falconpy"),
        "exception": "Traceback: No module named 'falconpy'",
    }


def test_check_falconpy_version_fails_on_a_failed_module_import(monkeypatch):
    monkeypatch.setattr(falconpy_utils, "_VERSION", "1.6.6")

    with pytest.raises(Failed) as error:
        falconpy_utils.check_falconpy_version(FakeModule(), False, "ImportError: falconpy")
    assert error.value.kwargs == {"msg": missing_required_lib("falconpy"), "exception": "ImportError: falconpy"}


@pytest.mark.parametrize(
    "value, expected",
    [
        ("ABCDEF1234567890ABCDEF1234567890", "abcdef1234567890abcdef1234567890"),
        ("  abcdef1234567890abcdef1234567890\n", "abcdef1234567890abcdef1234567890"),
        ("ABCDEF1234567890ABCDEF1234567890:1.2.0", "abcdef1234567890abcdef1234567890:1.2.0"),
        (" 1B2C3D4E-5F60-4A7B-8C9D-0E1F2A3B4C5D ", "1b2c3d4e-5f60-4a7b-8c9d-0e1f2a3b4c5d"),
        # Not a hex ID or a UUID: only the spaces go.
        ("1B2C3D4E-5F60-4A7B-8C9D", "1B2C3D4E-5F60-4A7B-8C9D"),
        ("ABCDEF1234567890ABCDEF123456789", "ABCDEF1234567890ABCDEF123456789"),
        ("Not-An-ID", "Not-An-ID"),
        (None, None),
    ],
)
def test_normalize_id(value, expected):
    assert falconpy_utils.normalize_id(value) == expected


def test_normalize_ids_keeps_the_order_and_drops_repeats():
    ids = ["BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", " aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "Case-1"]

    assert falconpy_utils.normalize_ids(ids) == [
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Case-1",
    ]
    assert falconpy_utils.normalize_ids([]) == []
    assert falconpy_utils.normalize_ids(None) is None
