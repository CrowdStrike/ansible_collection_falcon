# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Tests for the Sanitizer of tests/unit/record_fixtures.py, with no API call."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import importlib.util
import os

import pytest

RECORDER_PATH = os.path.join(os.path.dirname(__file__), "..", "record_fixtures.py")


@pytest.fixture
def sanitizer():
    """Load the recorder script as a module. It is not in plugins/, so it cannot be imported by name."""
    spec = importlib.util.spec_from_file_location("record_fixtures", RECORDER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.Sanitizer()


@pytest.mark.parametrize("key", ["created_by", "modified_by"])
def test_plain_user_name_becomes_fake_user(sanitizer, key):
    data = {"resources": [{key: "jdoe"}, {key: "JDoe"}, {key: "asmith"}]}

    assert sanitizer.clean(data) == {"resources": [{key: "user1"}, {key: "user1"}, {key: "user2"}]}


def test_other_user_values_keep_their_fake_forms(sanitizer):
    data = {
        "created_by": "api-client-id:0123456789abcdef0123456789abcdef",
        "modified_by": "jdoe@corp.example.org",
        "user_id": "abcdefabcdefabcdefabcdefabcdefab",
    }
    data["created_uuid"] = data["user_id"]

    cleaned = sanitizer.clean(
        [data, {"created_by": "abcdefabcdefabcdefabcdefabcdefab", "modified_by": ""}]
    )

    assert cleaned == [
        {
            # The client ID is faked as the first hex ID, then written as a name.
            "created_by": "api-client-id:fixture-client-1",
            "modified_by": "user1@example.com",
            "user_id": "00000000000000000000000000000002",
            "created_uuid": "00000000000000000000000000000002",
        },
        {"created_by": "00000000000000000000000000000002", "modified_by": ""},
    ]
    # No plain user name was faked.
    assert sanitizer.maps["user"] == {}


def test_user_name_under_other_key_is_unchanged(sanitizer):
    assert sanitizer.clean({"name": "jdoe"}) == {"name": "jdoe"}
