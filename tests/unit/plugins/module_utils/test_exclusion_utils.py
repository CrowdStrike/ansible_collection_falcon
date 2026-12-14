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
