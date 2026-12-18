# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import custom_ioc_utils, falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import custom_ioc

# The values that record_custom_ioc_crud() used for its throwaway IOCs.
PREFIX = "ansible-unit-fixture-ioc-"
SOURCE = PREFIX + "1797349068-src"
VALUE = PREFIX + "crud.example"
GLOBAL_VALUE = PREFIX + "global.test"
# The fake IDs that the Sanitizer gave them.
IOC_ID = "%064d" % 8
GLOBAL_ID = "%064d" % 9
OTHER_ID = "%064d" % 10
GROUP_1 = "%032d" % 1
GROUP_2 = "%032d" % 4
MISSING_ID = "f" * 64
# An ID with hex letters, as the API returns them: lower case.
LETTERS_ID = "abcdef1234567890" * 4

COMBINED = "indicator_combined_v1"
CREATE = "indicator_create_v1"
UPDATE = "indicator_update_v1"
DELETE = "indicator_delete_v1"
COMMENT = "Managed by the crowdstrike.falcon.custom_ioc module"
ERROR_PREFIX = "An error occurred while managing the custom IOC: "

# The after token of each recorded page that has one; the module reads one more page.
AFTER = {
    "crud_find_found": "opaque-token-10",
    "crud_find_id": "opaque-token-10",
    "crud_find_global": "opaque-token-11",
    "crud_find_expiring": "opaque-token-12",
}
TYPE_FILTER = "type:'domain'+value:'%s'" % VALUE
GLOBAL_FILTER = "type:'domain'+value:'%s'" % GLOBAL_VALUE
DIFF_KEYS = (
    "type", "value", "action", "mobile_action", "severity", "platforms", "tags",
    "description", "source", "expiration", "host_groups", "applied_globally",
)


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches custom_ioc_utils with responses.

    Each keyword is a FalconPy method and its list of responses; a string
    is the name of a recorded fixture of custom_ioc.
    """

    def make(**responses):
        return falcon_api(
            custom_ioc_utils,
            {
                method: [
                    fixture("custom_ioc/" + r) if isinstance(r, str) else r for r in items
                ]
                for method, items in responses.items()
            },
        )

    return make


def load(fixture, case):
    return copy.deepcopy(fixture("custom_ioc/" + case))


def resource(fixture, case):
    return load(fixture, case)["body"]["resources"][0]


def page_of(fixture, *items):
    """Return a recorded find page with other IOCs in it.

    The recorder reads no page in these states (an IOC with tags, an IOC
    after it left global, two matches), so the test copies the page of
    crud_find_found and puts in the IOCs of the recorded write responses.
    """
    page = load(fixture, "crud_find_found")
    page["body"]["resources"] = list(items)
    return page


def find_pages(case):
    """The responses of a find: the page, then the empty after page when it has one."""
    return [case, case + "_end"] if case in AFTER else [case]


def find_calls(case, flt):
    calls = [(COMBINED, {"filter": flt, "limit": 500})]
    if case in AFTER:
        calls.append((COMBINED, {"filter": flt, "limit": 500, "after": AFTER[case]}))
    return calls


def methods(service):
    return [call[0] for call in service.calls]


def view(ioc):
    """The diff view of an IOC: the diff keys that it has."""
    return {key: ioc[key] for key in DIFF_KEYS if key in ioc}


def body(indicator, comment=COMMENT):
    return {"body": {"comment": comment, "indicators": [indicator]}}


def args(**kwargs):
    return dict({"type": "domain", "value": VALUE}, **kwargs)


# Argument validation


@pytest.mark.parametrize(
    "params, msg",
    [
        ({"id": "   "}, "Parameter 'id' must not be empty"),
        ({"type": "domain", "value": "  "}, "Parameter 'value' must not be empty"),
        (
            {"type": "ipv6", "value": "2001:db8::zz"},
            "Parameter 'value': '2001:db8::zz' is not a valid IPv6 address",
        ),
        (
            args(host_groups=[]),
            "Parameter 'host_groups' must not be empty; use apply_globally to apply the IOC to all hosts",
        ),
        (args(host_groups=[GROUP_1, "  "]), "Parameter 'host_groups' must not contain an empty ID"),
        (
            args(host_groups=[" All "]),
            "Parameter 'host_groups' must not contain 'all'; use apply_globally to apply the IOC to all hosts",
        ),
        (
            args(host_groups=[GROUP_1], apply_globally=True),
            "Parameters 'apply_globally: true' and 'host_groups' are mutually exclusive",
        ),
        (
            args(expiration="not-a-time"),
            "Parameter 'expiration' must be an RFC 3339 time, for example 2027-01-01T00:00:00Z",
        ),
        # The API refuses a date with no time (400) only after the write.
        (
            args(expiration="2027-01-01"),
            "Parameter 'expiration' must be an RFC 3339 time, for example 2027-01-01T00:00:00Z",
        ),
        (
            args(expiration="2027-01-01T00:00:00"),
            "Parameter 'expiration' must be an RFC 3339 time, for example 2027-01-01T00:00:00Z",
        ),
    ],
)
def test_validation_fails_before_any_call(api, run_module, params, msg):
    service = api()

    result = run_module(custom_ioc, params)

    assert result["failed"] is True
    assert result["msg"] == msg
    # authenticate() was not called, so no token request either.
    assert service.specs == []
    assert service.calls == []


def test_filename_is_not_an_option(api, run_module):
    service = api()

    result = run_module(custom_ioc, args(filename="example.exe"))

    assert result["failed"] is True
    assert "Unsupported parameters" in result["msg"]
    assert "filename" in result["msg"]
    assert service.calls == []


@pytest.mark.parametrize(
    "params, text",
    [
        ({}, "one of the following is required: id, value"),
        ({"id": IOC_ID, "type": "domain", "value": VALUE}, "mutually exclusive"),
        ({"value": VALUE}, "parameters are required together: type, value"),
    ],
)
def test_argspec_rules(api, run_module, params, text):
    service = api()

    result = run_module(custom_ioc, params)

    assert result["failed"] is True
    assert text in result["msg"]
    assert service.calls == []


# Create


def test_create_on_group(api, run_module, fixture):
    service = api(**{COMBINED: ["crud_find_missing"], CREATE: ["crud_create_group"]})

    result = run_module(custom_ioc, args(
        action="detect", severity="low", platforms=["linux"], host_groups=[" %s " % GROUP_1],
        description="Fixture IOC", source=SOURCE, _ansible_diff=True,
    ))

    created = resource(fixture, "crud_create_group")
    assert result["changed"] is True
    assert result["custom_ioc"] == created
    assert result["diff"] == {"before": {}, "after": view(created)}
    assert service.calls == find_calls("crud_find_missing", TYPE_FILTER) + [
        (CREATE, body({
            "type": "domain", "value": VALUE, "action": "detect", "severity": "low",
            "platforms": ["linux"], "host_groups": [GROUP_1], "description": "Fixture IOC",
            "source": SOURCE,
        })),
    ]


def test_create_global_with_comment(api, run_module, fixture):
    service = api(**{COMBINED: ["crud_find_missing"], CREATE: ["crud_create_global"]})

    result = run_module(custom_ioc, {
        "type": "domain", "value": GLOBAL_VALUE, "action": "no_action", "platforms": ["windows"],
        "apply_globally": True, "source": SOURCE, "comment": "Fixture change",
    })

    assert result["changed"] is True
    assert result["custom_ioc"] == resource(fixture, "crud_create_global")
    assert "diff" not in result
    assert service.calls == find_calls("crud_find_missing", GLOBAL_FILTER) + [
        (CREATE, body({
            "type": "domain", "value": GLOBAL_VALUE, "action": "no_action", "platforms": ["windows"],
            "applied_globally": True, "source": SOURCE,
        }, comment="Fixture change")),
    ]
    # Never ignore_warnings (it overwrites an IOC with the same type and value) or retrodetects.
    assert list(service.called(CREATE)[0]) == ["body"]


def test_create_needs_platforms(api, run_module):
    service = api(**{COMBINED: ["crud_find_missing"]})

    result = run_module(custom_ioc, args(host_groups=[GROUP_1]))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "Creating a custom IOC needs 'platforms'"
    assert service.calls == find_calls("crud_find_missing", TYPE_FILTER)


def test_create_needs_groups(api, run_module):
    service = api(**{COMBINED: ["crud_find_missing"]})

    result = run_module(custom_ioc, args(platforms=["linux"]))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == custom_ioc_utils.CREATE_GROUPS_MSG
    assert service.calls == find_calls("crud_find_missing", TYPE_FILTER)


CREATE_REFUSED_ARGS = args(action="detect", platforms=["linux"], host_groups=[GROUP_1])
CREATE_REFUSED_BODY = body({
    "type": "domain", "value": VALUE, "action": "detect", "platforms": ["linux"], "host_groups": [GROUP_1],
})


def test_create_refused_uses_resource_message(api, run_module, fixture):
    service = api(**{COMBINED: ["crud_find_missing"], CREATE: ["crud_create_refused"]})

    result = run_module(custom_ioc, CREATE_REFUSED_ARGS)

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == (
        "severity: The 'severity' field cannot be empty for this 'action' and 'mobile_action' combination."
    )
    assert result["errors"] == load(fixture, "crud_create_refused")["body"]["errors"]
    assert service.calls == find_calls("crud_find_missing", TYPE_FILTER) + [(CREATE, CREATE_REFUSED_BODY)]


def test_create_refused_joins_resource_messages(api, run_module, fixture):
    """The recorded 400 has one message; a copy adds a second row to test the join."""
    refused = load(fixture, "crud_create_refused")
    refused["body"]["resources"].append({"value": "x", "message": "platforms: second problem"})
    refused["body"]["resources"].append({"value": "y"})
    api(**{COMBINED: ["crud_find_missing"], CREATE: [refused]})

    result = run_module(custom_ioc, CREATE_REFUSED_ARGS)

    assert result["msg"] == (
        "severity: The 'severity' field cannot be empty for this 'action' and 'mobile_action' combination."
        "; platforms: second problem"
    )


def server_error(fixture):
    """The tenant cannot give a 500 on purpose: a copy of the recorded 400 with status 500."""
    response = load(fixture, "crud_create_refused")
    response["status_code"] = 500
    response["body"]["resources"] = []
    response["body"]["errors"] = [{"code": 500, "message": "Internal error"}]
    return response


def test_create_server_error_not_retried(api, run_module, fixture, clock):
    service = api(**{COMBINED: ["crud_find_missing"], CREATE: [server_error(fixture), "crud_create_group"]})

    result = run_module(custom_ioc, CREATE_REFUSED_ARGS)

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "Internal error"
    assert service.called(CREATE) == [CREATE_REFUSED_BODY]
    assert clock.sleeps == []


def test_create_rate_limit_retried(api, run_module, fixture, clock):
    """The tenant does not rate limit on purpose: a copy of the 400 with status 429."""
    limited = server_error(fixture)
    limited["status_code"] = 429
    service = api(**{COMBINED: ["crud_find_missing"], CREATE: [limited, "crud_create_group"]})

    result = run_module(custom_ioc, CREATE_REFUSED_ARGS)

    assert result["changed"] is True
    assert result["custom_ioc"]["id"] == IOC_ID
    assert service.called(CREATE) == [CREATE_REFUSED_BODY, CREATE_REFUSED_BODY]
    assert len(clock.sleeps) == 1


def test_create_no_resource_fails_changed(api, run_module, fixture):
    """A copy of the recorded 201 with no resources: the API did not return the IOC."""
    empty = load(fixture, "crud_create_group")
    empty["body"]["resources"] = []
    api(**{COMBINED: ["crud_find_missing"], CREATE: [empty]})

    result = run_module(custom_ioc, CREATE_REFUSED_ARGS)

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "The API returned no custom IOC after the write"


def test_write_raises_keeps_changed(api, run_module):
    service = api(**{COMBINED: ["crud_find_missing"], CREATE: [Exception("read timed out")]})

    result = run_module(custom_ioc, CREATE_REFUSED_ARGS)

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == ERROR_PREFIX + "read timed out"
    assert service.called(CREATE) == [CREATE_REFUSED_BODY]


def test_read_raises_not_changed(api, run_module):
    service = api(**{COMBINED: [Exception("connection refused")]})

    result = run_module(custom_ioc, args(platforms=["linux"], host_groups=[GROUP_1]))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == ERROR_PREFIX + "connection refused"
    assert methods(service) == [COMBINED]


# Find


def test_find_by_id_strips_and_lowers(api, run_module, fixture):
    """The fake IDs have only digits; the copy gives the IOC an ID with hex letters."""
    found = load(fixture, "crud_find_id")
    found["body"]["resources"][0]["id"] = LETTERS_ID
    service = api(**{COMBINED: [found, "crud_find_id_end"], DELETE: ["crud_delete"]})

    result = run_module(custom_ioc, {"id": " %s " % LETTERS_ID.upper(), "state": "absent"})

    assert result["changed"] is True
    assert service.calls == find_calls("crud_find_id", "id:['%s']" % LETTERS_ID) + [
        (DELETE, {"ids": [LETTERS_ID], "comment": COMMENT}),
    ]


def test_find_by_id_updates(api, run_module, fixture):
    service = api(**{COMBINED: find_pages("crud_find_id"), UPDATE: ["crud_update_description"]})

    result = run_module(custom_ioc, {"id": IOC_ID, "description": "Fixture IOC changed"})

    assert result["changed"] is True
    assert result["custom_ioc"] == resource(fixture, "crud_update_description")
    assert service.calls == find_calls("crud_find_id", "id:['%s']" % IOC_ID) + [
        (UPDATE, body({"id": IOC_ID, "description": "Fixture IOC changed"})),
    ]


def test_present_missing_id_fails(api, run_module):
    service = api(**{COMBINED: ["crud_find_id_missing"]})

    result = run_module(custom_ioc, {"id": MISSING_ID, "description": "x"})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "Custom IOC not found: " + MISSING_ID
    assert service.calls == find_calls("crud_find_id_missing", "id:['%s']" % MISSING_ID)


def test_absent_missing_id_no_change(api, run_module):
    service = api(**{COMBINED: ["crud_find_id_missing"]})

    result = run_module(custom_ioc, {"id": MISSING_ID, "state": "absent"})

    assert result["changed"] is False
    assert "failed" not in result
    assert service.calls == find_calls("crud_find_id_missing", "id:['%s']" % MISSING_ID)


def test_find_more_than_one_fails(api, run_module, fixture):
    first = resource(fixture, "crud_find_found")
    second = dict(first, id=OTHER_ID)
    service = api(**{COMBINED: [page_of(fixture, first, second), "crud_find_found_end"]})

    result = run_module(custom_ioc, args(state="absent"))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "More than one custom IOC matches: %s, %s" % (IOC_ID, OTHER_ID)
    assert service.calls == find_calls("crud_find_found", TYPE_FILTER)


def test_find_keeps_only_exact_value(api, run_module, fixture):
    """A copy of the found page with the value in another case: the guard drops it."""
    other = dict(resource(fixture, "crud_find_found"), value=VALUE.upper())
    service = api(**{COMBINED: [page_of(fixture, other), "crud_find_found_end"]})

    result = run_module(custom_ioc, args(state="absent"))

    assert result["changed"] is False
    assert methods(service) == [COMBINED, COMBINED]


# Update


def tagged_page(fixture):
    return page_of(fixture, resource(fixture, "crud_update_tags"))


@pytest.mark.parametrize(
    "current, params, response, changes",
    [
        ("crud_find_found", {"description": "Fixture IOC changed"}, "crud_update_description",
         {"description": "Fixture IOC changed"}),
        ("crud_find_found", {"action": "no_action", "severity": "high"}, "crud_update_severity",
         {"action": "no_action", "severity": "high"}),
        ("crud_find_found", {"platforms": ["linux", "mac"]}, "crud_update_platforms",
         {"platforms": ["linux", "mac"]}),
        ("crud_find_found", {"tags": ["fixture-a", "fixture-b"]}, "crud_update_tags",
         {"tags": ["fixture-a", "fixture-b"]}),
        ("tagged", {"tags": []}, "crud_update_tags_clear", {"tags": []}),
        ("crud_find_found", {"expiration": "2027-06-01T00:00:00.500Z"}, "crud_update_expiration_set",
         {"expiration": "2027-06-01T00:00:00.500Z"}),
        # "" clears: the API takes only the zero time.
        ("crud_find_expiring", {"expiration": ""}, "crud_update_expiration_clear",
         {"expiration": "0001-01-01T00:00:00Z"}),
        # Without purge, the group is added to the current one.
        ("crud_find_found", {"host_groups": [GROUP_2.upper(), GROUP_1]}, "crud_update_groups",
         {"host_groups": [GROUP_1, GROUP_2]}),
    ],
)
def test_update_field(api, run_module, fixture, current, params, response, changes):
    pages = [tagged_page(fixture), "crud_find_found_end"] if current == "tagged" else find_pages(current)
    service = api(**{COMBINED: pages, UPDATE: [response]})

    result = run_module(custom_ioc, args(**params))

    assert result["changed"] is True
    assert result["custom_ioc"] == resource(fixture, response)
    assert service.calls == find_calls(
        "crud_find_found" if current == "tagged" else current, TYPE_FILTER
    ) + [(UPDATE, body(dict({"id": IOC_ID}, **changes)))]
    assert list(service.called(UPDATE)[0]) == ["body"]


@pytest.mark.parametrize(
    "current, params",
    [
        ("crud_find_found", {"description": "Fixture IOC"}),
        ("crud_find_found", {"action": "detect", "severity": "low", "mobile_action": "no_action"}),
        ("crud_find_found", {"source": SOURCE}),
        ("crud_find_found", {"platforms": ["linux"]}),
        # The API returns no tags key for an IOC without tags.
        ("crud_find_found", {"tags": []}),
        ("crud_find_found", {"expiration": ""}),
        ("crud_find_found", {"host_groups": [" %s " % GROUP_1]}),
        ("crud_find_found", {"host_groups": [GROUP_1], "purge_host_groups": True}),
        ("crud_find_found", {"apply_globally": False}),
        ("crud_find_expiring", {"platforms": ["mac", "linux"]}),
        # The API stores .500Z as .5Z.
        ("crud_find_expiring", {"expiration": "2027-06-01T00:00:00.500Z"}),
        ("crud_find_expiring", {"expiration": "2027-06-01T00:00:00.5Z"}),
        ("crud_find_expiring", {"expiration": "2027-06-01T02:00:00.5+02:00"}),
        ("tagged", {"tags": ["fixture-b", "fixture-a"]}),
    ],
)
def test_update_no_change(api, run_module, fixture, current, params):
    pages = [tagged_page(fixture), "crud_find_found_end"] if current == "tagged" else find_pages(current)
    service = api(**{COMBINED: pages})

    result = run_module(custom_ioc, args(**params))

    assert result["changed"] is False
    assert "failed" not in result
    assert methods(service) == [COMBINED, COMBINED]


def test_description_empty_on_global_without_description_no_change(api, run_module):
    service = api(**{COMBINED: find_pages("crud_find_global")})

    result = run_module(custom_ioc, {
        "type": "domain", "value": GLOBAL_VALUE, "description": "", "apply_globally": True,
    })

    assert result["changed"] is False
    assert service.calls == find_calls("crud_find_global", GLOBAL_FILTER)


def test_no_change_returns_current_and_diff(api, run_module, fixture):
    api(**{COMBINED: find_pages("crud_find_found")})

    result = run_module(custom_ioc, args(description="Fixture IOC", _ansible_diff=True))

    current = resource(fixture, "crud_find_found")
    assert result["custom_ioc"] == current
    assert result["diff"] == {"before": view(current), "after": view(current)}


def test_update_refused_fails_changed(api, run_module, fixture):
    """The recorder sends no refused update; the API gives the same rule and row as create (u6).

    A copy of the recorded create 400, marked as an update response.
    """
    refused = load(fixture, "crud_create_refused")
    refused["method"] = UPDATE
    service = api(**{COMBINED: find_pages("crud_find_found"), UPDATE: [refused]})

    result = run_module(custom_ioc, args(severity="informational"))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"].startswith("severity: ")
    assert service.calls[-1] == (UPDATE, body({"id": IOC_ID, "severity": "informational"}))


def test_severity_compare_ignores_case(api, run_module, fixture):
    """The API stores severity in lower case (c13); a copy with LOW tests the compare."""
    current = dict(resource(fixture, "crud_find_found"), severity="LOW")
    service = api(**{COMBINED: [page_of(fixture, current), "crud_find_found_end"]})

    result = run_module(custom_ioc, args(severity="low"))

    assert result["changed"] is False
    assert methods(service) == [COMBINED, COMBINED]


# Host groups and global


def test_groups_purge_check_mode(api, run_module, fixture):
    """No recorded replace to another group; check mode shows the planned list."""
    service = api(**{COMBINED: find_pages("crud_find_found")})

    result = run_module(
        custom_ioc, args(host_groups=[GROUP_2], purge_host_groups=True, _ansible_diff=True), check_mode=True
    )

    current = resource(fixture, "crud_find_found")
    assert result["changed"] is True
    assert result["custom_ioc"] == dict(current, host_groups=[GROUP_2], applied_globally=False)
    assert result["diff"] == {
        "before": view(current),
        "after": dict(view(current), host_groups=[GROUP_2]),
    }
    assert methods(service) == [COMBINED, COMBINED]


def test_to_global(api, run_module, fixture):
    """The recorder makes only one IOC global: it reads no page after the global IOC left global."""
    scoped = resource(fixture, "crud_from_global")
    service = api(**{COMBINED: [page_of(fixture, scoped), "crud_find_found_end"], UPDATE: ["crud_to_global"]})

    result = run_module(custom_ioc, {"type": "domain", "value": GLOBAL_VALUE, "apply_globally": True})

    assert result["changed"] is True
    assert result["custom_ioc"] == resource(fixture, "crud_to_global")
    assert result["custom_ioc"]["applied_globally"] is True
    assert service.calls == find_calls("crud_find_found", GLOBAL_FILTER) + [
        (UPDATE, body({"id": GLOBAL_ID, "applied_globally": True})),
    ]


def test_from_global(api, run_module, fixture):
    service = api(**{COMBINED: find_pages("crud_find_global"), UPDATE: ["crud_from_global"]})

    result = run_module(custom_ioc, {
        "type": "domain", "value": GLOBAL_VALUE, "apply_globally": False, "host_groups": [GROUP_1],
    })

    assert result["changed"] is True
    assert result["custom_ioc"] == resource(fixture, "crud_from_global")
    assert service.calls == find_calls("crud_find_global", GLOBAL_FILTER) + [
        (UPDATE, body({"id": GLOBAL_ID, "applied_globally": False, "host_groups": [GROUP_1]})),
    ]


@pytest.mark.parametrize(
    "params",
    [
        {"host_groups": [GROUP_1]},
        {"apply_globally": False},
        {"host_groups": [GROUP_1], "purge_host_groups": True},
    ],
)
def test_global_current_needs_both(api, run_module, params):
    service = api(**{COMBINED: find_pages("crud_find_global")})

    result = run_module(custom_ioc, dict({"type": "domain", "value": GLOBAL_VALUE}, **params))

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == custom_ioc_utils.GLOBAL_CURRENT_MSG
    assert service.calls == find_calls("crud_find_global", GLOBAL_FILTER)


def test_global_stays_global_without_group_options(api, run_module):
    service = api(**{COMBINED: find_pages("crud_find_global")})

    result = run_module(custom_ioc, {"type": "domain", "value": GLOBAL_VALUE, "platforms": ["windows"]})

    assert result["changed"] is False
    assert service.calls == find_calls("crud_find_global", GLOBAL_FILTER)


# Delete


def test_delete(api, run_module, fixture):
    service = api(**{COMBINED: find_pages("crud_find_found"), DELETE: ["crud_delete"]})

    result = run_module(custom_ioc, args(state="absent", _ansible_diff=True))

    assert result["changed"] is True
    assert result["diff"] == {"before": view(resource(fixture, "crud_find_found")), "after": {}}
    assert service.calls == find_calls("crud_find_found", TYPE_FILTER) + [
        (DELETE, {"ids": [IOC_ID], "comment": COMMENT}),
    ]


def test_delete_404_not_changed(api, run_module):
    """The IOC was deleted between the read and the delete."""
    service = api(**{COMBINED: find_pages("crud_find_found"), DELETE: ["crud_delete_missing"]})

    result = run_module(custom_ioc, args(state="absent", comment="Fixture change", _ansible_diff=True))

    assert result["changed"] is False
    assert "failed" not in result
    assert "diff" not in result
    assert service.called(DELETE) == [{"ids": [IOC_ID], "comment": "Fixture change"}]


def test_delete_server_error_fails_changed(api, run_module, fixture, clock):
    """A copy of the recorded 404 with status 500; a delete is not retried."""
    failed = load(fixture, "crud_delete_missing")
    failed["status_code"] = 500
    failed["body"]["errors"] = [{"code": 500, "message": "Internal error"}]
    service = api(**{COMBINED: find_pages("crud_find_found"), DELETE: [failed, "crud_delete"]})

    result = run_module(custom_ioc, args(state="absent"))

    assert result["failed"] is True
    assert result["changed"] is True
    assert result["msg"] == "Internal error"
    assert len(service.called(DELETE)) == 1
    assert clock.sleeps == []


def parent_page(fixture):
    """A copy of crud_find_found with from_parent: true.

    The test tenant has no Flight Control parent, so no recorded IOC comes
    from a parent CID.
    """
    return page_of(fixture, dict(resource(fixture, "crud_find_found"), from_parent=True))


PARENT_MSG = "The custom IOC %s comes from the parent CID; manage it in the parent CID" % IOC_ID


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    "params",
    [
        args(description="Fixture IOC changed"),
        args(state="absent"),
    ],
    ids=["update", "absent"],
)
def test_from_parent_fails_before_write(api, run_module, fixture, params, check_mode):
    service = api(**{COMBINED: [parent_page(fixture), "crud_find_found_end"]})

    result = run_module(custom_ioc, params, check_mode=check_mode)

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == PARENT_MSG
    assert methods(service) == [COMBINED, COMBINED]


def test_from_parent_no_change_not_failed(api, run_module, fixture):
    """With nothing to write, the module does not fail on a parent IOC."""
    api(**{COMBINED: [parent_page(fixture), "crud_find_found_end"]})

    result = run_module(custom_ioc, args(description="Fixture IOC"))

    assert result["changed"] is False
    assert "failed" not in result


def test_absent_not_found_no_change(api, run_module):
    service = api(**{COMBINED: ["crud_find_missing"]})

    result = run_module(custom_ioc, args(state="absent", _ansible_diff=True))

    assert result["changed"] is False
    assert "diff" not in result
    assert service.calls == find_calls("crud_find_missing", TYPE_FILTER)


# Check mode and diff mode


def test_check_mode_create(api, run_module):
    service = api(**{COMBINED: ["crud_find_missing"]})

    result = run_module(custom_ioc, args(
        action="detect", severity="low", platforms=["linux"], host_groups=[GROUP_1], _ansible_diff=True,
    ), check_mode=True)

    planned = {
        "type": "domain", "value": VALUE, "action": "detect", "severity": "low",
        "platforms": ["linux"], "host_groups": [GROUP_1], "applied_globally": False,
    }
    assert result["changed"] is True
    assert result["custom_ioc"] == planned
    assert result["diff"] == {"before": {}, "after": planned}
    assert service.calls == find_calls("crud_find_missing", TYPE_FILTER)


def test_check_mode_create_global(api, run_module, fixture):
    api(**{COMBINED: ["crud_find_missing"]})

    result = run_module(custom_ioc, args(platforms=["linux"], apply_globally=True), check_mode=True)

    assert result["custom_ioc"] == {
        "type": "domain", "value": VALUE, "platforms": ["linux"], "applied_globally": True,
    }
    # The API returns no host_groups key for a global IOC.
    assert "host_groups" not in resource(fixture, "crud_create_global")


def test_check_mode_update(api, run_module, fixture):
    service = api(**{COMBINED: find_pages("crud_find_expiring")})

    result = run_module(custom_ioc, args(
        description="", expiration="", _ansible_diff=True,
    ), check_mode=True)

    current = resource(fixture, "crud_find_expiring")
    planned = dict(current, description="", expiration=None)
    assert result["changed"] is True
    assert result["custom_ioc"] == planned
    assert result["diff"] == {
        "before": {
            "type": "domain", "value": VALUE, "action": "no_action", "mobile_action": "no_action",
            "severity": "high", "platforms": ["linux", "mac"], "tags": [], "description": "Fixture IOC changed",
            "source": SOURCE, "expiration": "2027-06-01T00:00:00.5Z", "host_groups": [GROUP_1],
            "applied_globally": False,
        },
        "after": {
            "type": "domain", "value": VALUE, "action": "no_action", "mobile_action": "no_action",
            "severity": "high", "platforms": ["linux", "mac"], "tags": [], "description": "",
            "source": SOURCE, "expiration": None, "host_groups": [GROUP_1],
            "applied_globally": False,
        },
    }
    assert methods(service) == [COMBINED, COMBINED]


def test_check_mode_to_global(api, run_module, fixture):
    api(**{COMBINED: find_pages("crud_find_found")})

    result = run_module(custom_ioc, args(apply_globally=True), check_mode=True)

    assert result["changed"] is True
    planned = dict(resource(fixture, "crud_find_found"), applied_globally=True)
    del planned["host_groups"]
    assert result["custom_ioc"] == planned
    assert "host_groups" not in resource(fixture, "crud_to_global")


@pytest.mark.parametrize("expiration", [
    "2027-06-01T00:00:00.500Z",
    " 2027-06-01T00:00:00.500Z ",
])
def test_check_mode_expiration_stored_form(api, run_module, fixture, expiration):
    # The plan shows the time as the API stores it (.500Z is stored .5Z).
    service = api(**{COMBINED: find_pages("crud_find_found")})

    result = run_module(custom_ioc, args(expiration=expiration), check_mode=True)

    stored = resource(fixture, "crud_update_expiration_set")["expiration"]
    assert result["changed"] is True
    assert result["custom_ioc"]["expiration"] == stored
    assert methods(service) == [COMBINED, COMBINED]


def test_update_expiration_is_stripped(api, run_module, fixture):
    service = api(**{COMBINED: find_pages("crud_find_found"), UPDATE: ["crud_update_expiration_set"]})

    run_module(custom_ioc, args(expiration=" 2027-06-01T00:00:00.500Z "))

    assert service.called(UPDATE)[0]["body"]["indicators"][0]["expiration"] == "2027-06-01T00:00:00.500Z"


def test_check_mode_delete(api, run_module, fixture):
    service = api(**{COMBINED: find_pages("crud_find_found")})

    result = run_module(custom_ioc, args(state="absent", _ansible_diff=True), check_mode=True)

    assert result["changed"] is True
    assert result["diff"] == {"before": view(resource(fixture, "crud_find_found")), "after": {}}
    assert service.calls == find_calls("crud_find_found", TYPE_FILTER)


def test_update_diff(api, run_module, fixture):
    api(**{COMBINED: find_pages("crud_find_found"), UPDATE: ["crud_update_description"]})

    result = run_module(custom_ioc, args(description="Fixture IOC changed", _ansible_diff=True))

    assert result["diff"] == {
        "before": view(resource(fixture, "crud_find_found")),
        "after": view(resource(fixture, "crud_update_description")),
    }


def test_no_diff_without_diff_mode(api, run_module):
    api(**{COMBINED: find_pages("crud_find_found"), UPDATE: ["crud_update_description"]})

    result = run_module(custom_ioc, args(description="Fixture IOC changed"))

    assert result["changed"] is True
    assert "diff" not in result


# parse_time


@pytest.mark.parametrize(
    "value, other",
    [
        ("2027-06-01T00:00:00.500Z", "2027-06-01T00:00:00.5Z"),
        ("2027-06-01T00:00:00Z", "2027-06-01T00:00:00.000000000Z"),
        ("2027-06-01T02:00:00+02:00", "2027-06-01T00:00:00z"),
        ("2027-06-01T00:00:00", "2027-06-01T00:00:00Z"),
    ],
)
def test_parse_time_same(value, other):
    assert custom_ioc_utils.parse_time(value) == custom_ioc_utils.parse_time(other)


def test_parse_time_empty_and_zero():
    assert custom_ioc_utils.parse_time("") is None
    assert custom_ioc_utils.parse_time(None) is None
    assert custom_ioc_utils.parse_time("0001-01-01T00:00:00Z") is None
    assert custom_ioc_utils.parse_time("2027-06-01T00:00:00.5Z") != custom_ioc_utils.parse_time(
        "2027-06-01T00:00:00.6Z"
    )
