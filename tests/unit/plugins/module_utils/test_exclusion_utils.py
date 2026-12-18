# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.crowdstrike.falcon.plugins.module_utils import exclusion_utils

HEX_ID = "abcdef1234567890abcdef1234567890"
OTHER_ID = "00000000000000000000000000000003"


def test_groups_body_global():
    assert exclusion_utils.groups_body(True, [HEX_ID]) == ["all"]


def test_groups_body_normalizes_ids():
    # The API stores an upper-case group ID as an empty group.
    ids = [" %s " % HEX_ID.upper(), OTHER_ID, HEX_ID]

    assert exclusion_utils.groups_body(False, ids) == [HEX_ID, OTHER_ID]


@pytest.mark.parametrize("group_ids", [[" "], [HEX_ID, ""], [" ALL "], ["all"]])
def test_groups_body_refuses_blank_and_all(group_ids):
    with pytest.raises(ValueError, match="must not be empty or 'all'"):
        exclusion_utils.groups_body(False, group_ids)


def test_current_host_groups_skips_blank_ids():
    current = {"groups": [{"id": ""}, {"id": " %s " % HEX_ID.upper()}, {"name": "no id"}]}

    assert exclusion_utils.current_host_groups(current) == [HEX_ID]


def test_current_host_groups_of_global_exclusion():
    assert exclusion_utils.current_host_groups({"groups": []}) == []
    assert exclusion_utils.current_host_groups({}) == []


def test_current_host_groups_reads_id_strings():
    # The IOA v2 API returns host_groups as ID strings, stored as sent.
    current = {"host_groups": [" %s " % HEX_ID.upper(), "", " ", OTHER_ID]}

    assert exclusion_utils.current_host_groups(current) == [HEX_ID, OTHER_ID]


@pytest.mark.parametrize("current", [{"host_groups": None}, {"host_groups": []}, {"applied_globally": True}])
def test_current_host_groups_of_global_ioa_exclusion(current):
    assert exclusion_utils.current_host_groups(current) == []


# deleted_after_search

FOUND_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"
GONE_ID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2"


def get_result(errors, status=404, found=(FOUND_ID,)):
    return {
        "status_code": status,
        "body": {"errors": errors, "resources": [{"id": i} for i in found]},
    }


@pytest.mark.parametrize(
    "result, requested, expected",
    [
        (get_result([{"code": 404, "message": "Not Found", "id": GONE_ID}]), [FOUND_ID, GONE_ID], True),
        (get_result([{"code": 404, "message": "No resource found with ID %s" % GONE_ID}]), [FOUND_ID, GONE_ID], True),
        (get_result([{"code": 404, "message": "Not Found"}], found=()), [GONE_ID], False),
        (get_result([{"code": 404, "message": "Not Found", "id": "c" * 32}]), [FOUND_ID, GONE_ID], False),
        (get_result([{"code": 404, "message": "No resource found with ID %s" % FOUND_ID}]), [FOUND_ID], False),
        (get_result([{"code": 404, "message": "Not Found", "id": FOUND_ID}]), [FOUND_ID], False),
        (get_result([{"code": 500, "message": "Not Found", "id": GONE_ID}], status=500), [FOUND_ID, GONE_ID], False),
        (get_result([{"code": 404, "message": "Not Found", "id": GONE_ID}], status=200), [FOUND_ID, GONE_ID], False),
        (get_result([]), [FOUND_ID, GONE_ID], False),
        (get_result(None), [FOUND_ID, GONE_ID], False),
        (get_result([{"code": 404, "message": "No resource found with ID %s" % GONE_ID}]), [FOUND_ID, GONE_ID.upper()], True),
    ],
    ids=[
        "id-key", "message", "bare-route-404", "id-not-requested", "message-id-found",
        "id-key-found", "status-500", "status-200", "no-errors", "null-errors", "upper-case-request",
    ],
)
def test_deleted_after_search(result, requested, expected):
    assert exclusion_utils.deleted_after_search(result, requested) is expected


# gone_before_delete


def delete_result(errors, status=404):
    return {"status_code": status, "body": {"errors": errors, "resources": []}}


@pytest.mark.parametrize(
    "result, deleted, expected",
    [
        (delete_result([{"code": 404, "message": "No resource found with ID %s" % GONE_ID}]), [GONE_ID], True),
        (delete_result([{"code": 404, "message": "Not Found", "id": GONE_ID}]), [GONE_ID], True),
        (delete_result([{"code": 404, "message": "Not Found"}]), [GONE_ID], False),
        (delete_result([{"code": 404, "message": "No resource found with ID %s" % FOUND_ID}]), [GONE_ID], False),
        (delete_result([{"code": 500, "message": "No resource found with ID %s" % GONE_ID}], status=500), [GONE_ID],
         False),
        (delete_result([]), [GONE_ID], False),
        (delete_result(None), [GONE_ID], False),
        (delete_result([{"code": 404, "message": "No resource found with ID %s" % GONE_ID}]), [GONE_ID.upper()], True),
    ],
    ids=["message", "id-key", "bare-route-404", "id-not-deleted", "status-500", "no-errors", "null-errors",
         "upper-case-id"],
)
def test_gone_before_delete(result, deleted, expected):
    assert exclusion_utils.gone_before_delete(result, deleted) is expected


# ExclusionApi page_size


def make_api(**kwargs):
    return exclusion_utils.ExclusionApi(search=None, get=None, create=None, update=None, delete=None, **kwargs)


def test_exclusion_api_page_size_default():
    assert make_api().page_size == exclusion_utils.MAX_LIMIT == 500


def test_exclusion_api_page_size_custom():
    assert make_api(page_size=100).page_size == 100


# in_search_order


def test_in_search_order_follows_the_ids():
    items = [{"id": OTHER_ID}, {"id": FOUND_ID}, {"id": GONE_ID}]

    assert exclusion_utils.in_search_order([GONE_ID, FOUND_ID, OTHER_ID], items) == [
        {"id": GONE_ID}, {"id": FOUND_ID}, {"id": OTHER_ID},
    ]


def test_in_search_order_puts_unknown_ids_last_in_their_order():
    items = [{"id": "c" * 32}, {"id": FOUND_ID}, {"name": "no id"}, {"id": GONE_ID}]

    assert exclusion_utils.in_search_order([GONE_ID, FOUND_ID], items) == [
        {"id": GONE_ID}, {"id": FOUND_ID}, {"id": "c" * 32}, {"name": "no id"},
    ]


def test_in_search_order_compares_in_lower_case():
    items = [{"id": FOUND_ID}, {"id": GONE_ID.upper()}]

    assert exclusion_utils.in_search_order([GONE_ID, FOUND_ID.upper()], items) == [
        {"id": GONE_ID.upper()}, {"id": FOUND_ID},
    ]


# ExclusionApi groups_fields and predicted_global


@pytest.mark.parametrize(
    "is_global, create, expected",
    [
        (True, True, {"applied_globally": True}),
        (True, False, {"applied_globally": True, "host_groups": []}),
        (False, True, {"host_groups": [HEX_ID, OTHER_ID]}),
        (False, False, {"host_groups": [HEX_ID, OTHER_ID], "applied_globally": False}),
    ],
    ids=["global-create", "global-update", "groups-create", "groups-update"],
)
def test_groups_fields_with_global_flag(is_global, create, expected):
    api = make_api(groups_key="host_groups", global_flag=True)

    assert api.groups_fields(is_global, [HEX_ID.upper(), OTHER_ID], create=create) == expected


@pytest.mark.parametrize("create", [True, False])
def test_groups_fields_default_uses_the_all_group(create):
    api = make_api()

    assert api.groups_fields(True, [], create=create) == {"groups": ["all"]}
    assert api.groups_fields(False, [HEX_ID], create=create) == {"groups": [HEX_ID]}


@pytest.mark.parametrize(
    "changes, expected",
    [
        ({"applied_globally": True, "host_groups": []}, True),
        ({"applied_globally": False, "host_groups": [HEX_ID]}, False),
        ({"host_groups": ["all"]}, None),
        ({"description": "x"}, None),
    ],
    ids=["global", "groups", "all-group-is-not-the-flag", "no-groups"],
)
def test_predicted_global_with_global_flag(changes, expected):
    assert make_api(groups_key="host_groups", global_flag=True).predicted_global(changes) is expected


@pytest.mark.parametrize(
    "changes, expected",
    [({"groups": ["all"]}, True), ({"groups": [HEX_ID]}, False), ({"applied_globally": True}, None)],
    ids=["all-group", "groups", "flag-ignored"],
)
def test_predicted_global_default(changes, expected):
    assert make_api().predicted_global(changes) is expected


# _error_id


@pytest.mark.parametrize(
    "err, expected",
    [
        ({"message": "unable to find exclusions with the provided IDs: [%s]" % HEX_ID.upper()}, HEX_ID),
        ({"message": "No resource found with ID %s" % HEX_ID}, HEX_ID),
        ({"message": "x", "id": " %s " % HEX_ID.upper()}, HEX_ID),
        ({"message": "[]"}, "[]"),
        ({"message": ""}, None),
        ({}, None),
    ],
    ids=["brackets", "bare", "id-key", "empty-brackets", "empty-message", "no-message"],
)
def test_error_id(err, expected):
    assert exclusion_utils._error_id(err) == expected  # pylint: disable=protected-access
