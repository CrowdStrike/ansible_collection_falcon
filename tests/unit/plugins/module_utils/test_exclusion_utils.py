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
