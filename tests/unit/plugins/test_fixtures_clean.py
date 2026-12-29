# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Check that the recorded fixtures contain no tenant data.

tests/unit/record_fixtures.py sanitizes every response before it writes it.
This test catches a fixture that was edited by hand or written another way.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import json
import os
import re

import pytest

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")

HEX32_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
UUID_RE = re.compile(
    r"(?<![0-9a-fA-F-])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9a-fA-F])"
)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
# A long opaque string (a base64 token, for example) can encode tenant IDs.
OPAQUE_RE = re.compile(r"[A-Za-z0-9+/_-]{40,}")
FAKE_HEX32_RE = re.compile(r"(?<![0-9a-fA-F])0{24}[0-9]{8}(?![0-9a-fA-F])")
# A SHA256 is a public content hash, for example of a sensor installer.
SHA256_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-f]{64}(?![0-9a-fA-F])")
# Secret scanners treat this as an API client ID, also with a fake ID.
CLIENT_ID_RE = re.compile(r"api-client-id:[0-9a-fA-F]{32}")
TOKEN_KEYS = ("access_token", "refresh_token", "uninstall_token", "ingest_token", "token")
# The fake forms that the recorder gives a created_by or modified_by value.
USER_KEYS = ("created_by", "modified_by")
FAKE_USER_RE = re.compile(r"|api-client-id:fixture-client-\d+|0{24}\d{8}|user\d+@example\.com|user\d+")


def fixture_files():
    for root, _dirs, files in os.walk(FIXTURES_DIR):
        for name in sorted(files):
            if name.endswith(".json"):
                yield os.path.relpath(os.path.join(root, name), FIXTURES_DIR)


def key_values(data, keys):
    if isinstance(data, dict):
        for key, value in data.items():
            if key in keys and isinstance(value, str):
                yield key, value
            else:
                yield from key_values(value, keys)
    elif isinstance(data, list):
        for value in data:
            yield from key_values(value, keys)


@pytest.mark.parametrize("path", list(fixture_files()))
def test_fixture_has_no_tenant_data(path):
    with open(os.path.join(FIXTURES_DIR, path)) as f:
        text = f.read()
    data = json.loads(text)

    real_ids = [v for v in HEX32_RE.findall(text) if not (v.isdigit() and int(v) < 10**8)]
    real_uuids = [v for v in UUID_RE.findall(text) if not v.startswith("00000000-0000-0000-0000-")]
    real_emails = [d for d in EMAIL_RE.findall(text) if d != "example.com"]
    tokens = [k for k, v in key_values(data, TOKEN_KEYS) if v not in ("", "REDACTED")]
    # A plain user name (the creator of a default policy, for example).
    users = [k for k, v in key_values(data, USER_KEYS) if not FAKE_USER_RE.fullmatch(v)]
    client_ids = CLIENT_ID_RE.findall(text)
    opaque = OPAQUE_RE.findall(SHA256_RE.sub("", FAKE_HEX32_RE.sub("", text)))

    assert real_ids == []
    assert real_uuids == []
    assert real_emails == []
    assert tokens == []
    assert users == []
    assert opaque == []
    assert client_ids == []
    assert "trace_id" not in text


def object_ids(data):
    if isinstance(data, dict):
        for key, value in data.items():
            if key == "id" and isinstance(value, str):
                yield value
            elif key == "resources" and isinstance(value, list):
                # A delete response lists the IDs as plain strings.
                yield from (item for item in value if isinstance(item, str))
                yield from object_ids(value)
            else:
                yield from object_ids(value)
    elif isinstance(data, list):
        for value in data:
            yield from object_ids(value)


@pytest.mark.parametrize("path", [p for p in fixture_files() if p.startswith("custom_ioc" + os.sep)])
def test_custom_ioc_ids_are_fake(path):
    # IOC IDs are 64 hex, which SHA256_RE lets through; the recorder fakes them as digits.
    with open(os.path.join(FIXTURES_DIR, path)) as f:
        data = json.load(f)

    real = [v for v in object_ids(data) if SHA256_RE.fullmatch(v) and not v.isdigit()]

    assert real == []
