# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

# 'uv run' reads this block and installs the dependencies (PEP 723).
# /// script
# requires-python = ">=3.12"
# dependencies = [
#     "crowdstrike-falconpy>=1.6.5",
#     "python-dotenv",
# ]
# ///

"""Record Falcon API responses as sanitized unit test fixtures.

The unit tests in tests/unit/plugins do not call the API. They replay the
responses that this script records from a real tenant. Run it again when a
plugin starts to use a new API call, or when FalconPy or the API changes.

The script calls FalconPy directly. For the services that can change state it
makes throwaway objects named 'ansible-unit-fixture-*' and deletes them when it
is done. It does not change hosts or other objects that it did not make.

The one exception is alert_write: the API cannot create alerts, so it changes
the two test alerts that FALCON_TEST_ALERT_IDS names (comma-separated
composite IDs, the same variable as the alert integration target) and puts
them back at the end. Each recording adds one comment, which cannot be removed.

The second exception is precedence: a policy precedence is a tenant-wide
setting, and the set call takes every policy of the platform. The recorder runs
only with FALCON_TEST_PRECEDENCE=1 (the same flag as the precedence integration
target), and it must run between tests/integration/precedence_guard.py
snapshot and restore. It moves only the two policies that it makes, and puts
the order of the start back at the end.

The third exception is install_token_settings_write: it changes the
tenant-wide installation token settings. The recorder runs only with
FALCON_TEST_INSTALL_TOKEN_SETTINGS=1 (the same flag as the
install_token_settings integration target). It puts back the settings of the
start in a finally block and checks them with a read.

Every response goes through the Sanitizer before it is written: IDs, emails,
IP and MAC addresses, host names and tokens are replaced. Then the script
checks that no credential and no original ID is left in the output. If one is
found, it writes no files.

Credentials are read from a .env file (via python-dotenv) or from the process
environment. Required: FALCON_CLIENT_ID and FALCON_CLIENT_SECRET. Optional:
FALCON_CLOUD and FALCON_MEMBER_CID.

Each service is sanitized on its own, so a fake ID such as
'00000000000000000000000000000001' is the first ID that its service saw. The
tests use these fake IDs, so check the tests of a service after you record it
again.

--only writes only the named cases and keeps the other files of the service.
It still makes every call of the service, so the Sanitizer sees the real IDs
in the same order and gives the same fake IDs. Before it writes, it compares
the fake values of each case that it does not write with the file of that
case. If an object has another fake ID than in its file (two objects that
the service saw first in one list changed places, for example), it writes no
files: then record the whole service. A list of objects with a unique name
and platform can come back in another order; that is not a difference.

'uv run' reads the script metadata at the top of this file and installs
FalconPy and python-dotenv in a temporary environment.

Usage:
    uv run tests/unit/record_fixtures.py [--env-file PATH] [--dry-run] [SERVICE ...]
    uv run tests/unit/record_fixtures.py [--env-file PATH] SERVICE --only CASE [CASE ...]
    uv run tests/unit/record_fixtures.py [--env-file PATH] --only SERVICE:CASE [SERVICE:CASE ...]
    uv run tests/unit/record_fixtures.py --list

--dry-run SERVICE lists the cases of a service. --cleanup deletes the fixture
objects that an interrupted run left behind.
"""

import argparse
import base64
import contextlib
import functools
import io
import ipaddress
import json
import os
import re
import sys
import time
from pathlib import Path

UNIT_DIR = Path(__file__).resolve().parent
COLLECTION_ROOT = UNIT_DIR.parent.parent
FIXTURES_DIR = UNIT_DIR / "plugins" / "fixtures"

REQUIRED_ENV = ("FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET")
# Values that must never appear in a fixture.
SECRET_ENV = ("FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_MEMBER_CID", "FALCON_CID")

PREFIX = "ansible-unit-fixture"
# The cases that case_info reads. The API cannot delete a case, so the
# recorder reads these existing test cases and creates none.
CASE_PREFIX = "ansible-dev-case-"

HEX32_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
# A custom IOC ID. Only the services in HEX64_ID_SERVICES fake it, because
# other services return public 64-hex values (sensor installer sha256 hashes).
HEX64_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
HEX64_ID_SERVICES = {"custom_ioc"}
UUID_RE = re.compile(
    r"(?<![0-9a-fA-F-])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9a-fA-F])"
)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
GROUPING_TAG_RE = re.compile(r"((?:Sensor|Falcon)GroupingTags/)[^,\"'\s]+")
# A Discover asset ID is '<cid>_<opaque ID>'. This matches after the CID is faked.
ASSET_ID_RE = re.compile(r"(?<=\d{32}_)[A-Za-z0-9_-]{20,}")
# 'api-client-id:<32 hex>' looks like an API client ID to secret scanners,
# also with a fake ID, so the fake ID is written as a name.
CLIENT_ID_RE = re.compile(r"api-client-id:0{24}(\d{8})")

TOKEN_KEYS = {
    "access_token",
    "refresh_token",
    "token",
    "uninstall_token",
    "ingest_token",
    "provisioning_token",
    "api_key",
    "client_secret",
}
HOST_KEYS = {
    "hostname",
    "computer_name",
    "machine_domain",
    "fqdn",
    "site_name",
    "ou",
    "serial_number",
    "instance_id",
    "service_provider_account_id",
    "pod_name",
    "pod_namespace",
    "pod_hostname",
}
URL_KEYS = {"ingest_url"}
# Opaque pagination tokens. A scroll offset encodes a device ID.
OPAQUE_KEYS = {"offset", "after", "next_token"}
DROP_KEYS = {"trace_id", "powered_by"}
# The values that the Sanitizer makes. --only compares them across runs.
FAKE_VALUE_RE = re.compile(
    r"0{24}\d{8}|00000000-0000-0000-0000-\d{12}|user\d+@example\.com|192\.0\.2\.\d+|2001:db8::[0-9a-f]+"
    r"|00-00-5e-00-53-[0-9a-f]{2}|opaque-token-\d+|\b(?:host|tag|asset)\d+\b"
)


def is_fake_hex32(value):
    """Return True for an ID that the Sanitizer made."""
    return value.isdigit() and int(value) < 10**8


def is_fake_uuid(value):
    """Return True for a UUID that the Sanitizer made."""
    return value.startswith("00000000-0000-0000-0000-")


class Sanitizer:
    """Replace tenant data in API responses with stable fake values.

    The same input value always gets the same fake value, also across
    fixture files, so the links between objects (a group ID in a host, for
    example) stay correct.
    """

    def __init__(self, hex64_ids=False):
        # hex64_ids: fake the 64-hex values of "id" keys, and the same values
        # anywhere else. Other 64-hex values (IOC sha256 values) stay.
        self.hex64_ids = hex64_ids
        self.maps = {
            "hex": {}, "uuid": {}, "email": {}, "host": {}, "ip": {}, "mac": {}, "tag": {},
            "asset": {}, "opaque": {}, "hex64": {},
        }

    def _fake(self, kind, value, make):
        table = self.maps[kind]
        key = value.lower()
        if key not in table:
            table[key] = make(len(table) + 1)
        return table[key]

    def _string(self, value):
        if self.maps["hex64"]:
            value = HEX64_RE.sub(
                lambda m: self.maps["hex64"].get(m.group(0).lower(), m.group(0)), value
            )
        value = HEX32_RE.sub(
            lambda m: m.group(0)
            if is_fake_hex32(m.group(0))
            else self._fake("hex", m.group(0), lambda n: "%032d" % n),
            value,
        )
        value = UUID_RE.sub(
            lambda m: m.group(0)
            if is_fake_uuid(m.group(0))
            else self._fake("uuid", m.group(0), lambda n: "00000000-0000-0000-0000-%012d" % n),
            value,
        )
        value = EMAIL_RE.sub(
            lambda m: m.group(0)
            if m.group(0).endswith("@example.com")
            else self._fake("email", m.group(0), lambda n: "user%d@example.com" % n),
            value,
        )
        value = CLIENT_ID_RE.sub(lambda m: "api-client-id:fixture-client-%d" % int(m.group(1)), value)
        value = ASSET_ID_RE.sub(
            lambda m: self._fake("asset", m.group(0), lambda n: "asset%d" % n),
            value,
        )
        return GROUPING_TAG_RE.sub(
            lambda m: m.group(1) + self._fake("tag", m.group(0), lambda n: "tag%d" % n),
            value,
        )

    def _ip(self, value):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return self._string(value)
        if address.version == 4:
            return self._fake("ip", value, lambda n: "192.0.2.%d" % (n % 254 + 1))
        return self._fake("ip", value, lambda n: "2001:db8::%x" % n)

    def _by_key(self, key, value):
        """Sanitize a string value with rules that depend on its key."""
        key = key.lower()
        if self.hex64_ids and key == "id" and HEX64_RE.fullmatch(value) and not value.isdigit():
            return self._fake("hex64", value, lambda n: "%064d" % n)
        if key in TOKEN_KEYS:
            return "REDACTED" if value else value
        if key in OPAQUE_KEYS and value:
            return self._fake("opaque", value, lambda n: "opaque-token-%d" % n)
        if key in URL_KEYS and value:
            # The host name can identify the tenant; keep only the path.
            return "https://ingest.example.com/" + value.split("://", 1)[-1].partition("/")[2]
        if key in HOST_KEYS:
            return self._fake("host", value, lambda n: "host%d" % n) if value else value
        if "mac_address" in key:
            return self._fake("mac", value, lambda n: "00-00-5e-00-53-%02x" % (n % 256))
        if key.endswith("_ip") or key.endswith("ip_address") or key.endswith("ip_addresses") or key == "ip":
            return self._ip(value)
        return self._string(value)

    def clean(self, data, key=""):
        """Return a sanitized copy of data."""
        if isinstance(data, dict):
            return {
                k: self.clean(v, k) for k, v in data.items() if k not in DROP_KEYS
            }
        if isinstance(data, list):
            return [self.clean(v, key) for v in data]
        if isinstance(data, str):
            return self._by_key(key, data)
        return data

    def leaks(self, text, secrets):
        """Return a description of each original value found in text."""
        lowered = text.lower()
        found = ["env:%s" % name for name, value in secrets.items() if value.lower() in lowered]
        for kind, table in self.maps.items():
            # Short host names such as 'ou' values can also be normal words.
            found += [
                "%s value #%d" % (kind, i)
                for i, original in enumerate(table, 1)
                if len(original) >= 6 and original in lowered
            ]
        return found


class Recorder:
    """Collect sanitized responses for one service."""

    def __init__(self, service, sanitizer, dry_run, wait=2700, cleanup_only=False):
        self.service = service
        self.sanitizer = sanitizer
        self.dry_run = dry_run
        self.wait = wait
        self.cleanup_only = cleanup_only
        # Only the rtr service uses it: the AID of a test host that the user owns.
        self.rtr_device_id = None
        self.files = {}
        # The case names in call order, also in a dry run.
        self.cases = []

    def save(self, case, method, response):
        """Sanitize a FalconPy response and keep it as fixtures/<service>/<case>.json."""
        print("  %s/%s <- %s (HTTP %s)" % (self.service, case, method, response.get("status_code")))
        # Keep every key except the headers. Most methods return their data in
        # 'body', but some (start_search) return a top-level 'resources'.
        data = {"method": method}
        data.update((k, v) for k, v in response.items() if k != "headers")
        self.files[case] = self.sanitizer.clean(data)
        return response

    def call(self, case, method, func, **kwargs):
        """Call func(**kwargs), save the response as case, and return it."""
        self.cases.append(case)
        if self.dry_run:
            print("  %s/%s <- %s(%s)" % (self.service, case, method, ", ".join(sorted(kwargs))))
            return {"status_code": 0, "body": {"resources": [], "errors": []}}
        return self.save(case, method, func(**kwargs))


def resources(response):
    """Return the resources list of a response, or an empty list."""
    return (response.get("body") or {}).get("resources") or []


def record_host_group(rec, creds):
    """Record the HostGroup calls used by host_group and host_group_info."""
    from falconpy import HostGroup

    falcon = HostGroup(**creds)
    names = ["%s-%s" % (PREFIX, suffix) for suffix in ("a", "b", "c")]
    name_filter = "name:[%s]" % ",".join("'%s'" % name for name in names)
    rule = "tags:'SensorGroupingTags/%s'" % PREFIX

    def cleanup():
        if rec.dry_run:
            return
        ids = [g["id"] for g in resources(falcon.query_combined_host_groups(filter=name_filter))]
        ids += [g["id"] for g in resources(falcon.query_combined_host_groups(filter="name:'%s-dynamic'" % PREFIX))]
        if ids:
            falcon.delete_host_groups(ids=ids)

    if rec.cleanup_only:
        cleanup()
        return

    cleanup()
    try:
        created = rec.call(
            "create_static", "create_host_groups", falcon.create_host_groups,
            name=names[0], group_type="static", description="Fixture group",
        )
        group_id = (resources(created) or [{"id": "0" * 32}])[0]["id"]
        for name in names[1:]:
            if not rec.dry_run:
                falcon.create_host_groups(name=name, group_type="static")
        rec.call(
            "create_dynamic", "create_host_groups", falcon.create_host_groups,
            name="%s-dynamic" % PREFIX, group_type="dynamic", assignment_rule=rule,
        )
        rec.call(
            "create_duplicate", "create_host_groups", falcon.create_host_groups,
            name=names[0], group_type="static",
        )
        rec.call("get_one", "get_host_groups", falcon.get_host_groups, ids=[group_id])
        rec.call(
            "query_by_name", "query_combined_host_groups", falcon.query_combined_host_groups,
            filter="name:'%s'" % names[0], limit=1,
        )
        rec.call(
            "query_by_name_missing", "query_combined_host_groups", falcon.query_combined_host_groups,
            filter="name:'%s-missing'" % PREFIX, limit=1,
        )
        # The host_group_info name search: the lowercase name, joined with
        # the user filter, with the largest page size.
        rec.call(
            "info_by_name", "query_combined_host_groups", falcon.query_combined_host_groups,
            filter="name:'%s'+(group_type:'static')" % names[0], limit=500, offset=0,
        )
        rec.call(
            "query_page1", "query_combined_host_groups", falcon.query_combined_host_groups,
            filter=name_filter, limit=2, offset=0, sort="name.asc",
        )
        rec.call(
            "query_page2", "query_combined_host_groups", falcon.query_combined_host_groups,
            filter=name_filter, limit=2, offset=2, sort="name.asc",
        )
        # 500 is the largest page size that the search API accepts.
        rec.call(
            "query_sort_desc", "query_combined_host_groups", falcon.query_combined_host_groups,
            filter=name_filter, limit=500, offset=0, sort="name.desc",
        )
        rec.call(
            "query_bad_filter", "query_combined_host_groups", falcon.query_combined_host_groups,
            filter="name:'", limit=1,
        )
        rec.call(
            "update_description", "update_host_groups", falcon.update_host_groups,
            id=group_id, description="Fixture group, updated",
        )
        rec.call("get_after_update", "get_host_groups", falcon.get_host_groups, ids=[group_id])
        rec.call(
            "members_empty", "query_combined_group_members", falcon.query_combined_group_members,
            id=group_id, limit=5000,
        )
        rec.call(
            "members_missing_group", "query_combined_group_members", falcon.query_combined_group_members,
            id="f" * 32, limit=5000,
        )
        rec.call(
            "add_hosts_missing_host", "perform_group_action", falcon.perform_group_action,
            action_name="add-hosts", ids=[group_id], filter='device_id:["%s"]' % ("f" * 32),
        )
        # The host IDs of a group: the hosts option reads them first.
        rec.call(
            "member_ids_empty", "query_group_members", falcon.query_group_members,
            id=group_id, limit=5000, offset=0,
        )
        rec.call(
            "member_ids_missing_group", "query_group_members", falcon.query_group_members,
            id="f" * 32, limit=5000, offset=0,
        )
        rec.call(
            "remove_hosts_missing_host", "perform_group_action", falcon.perform_group_action,
            action_name="remove-hosts", ids=[group_id], filter='device_id:["%s"]' % ("f" * 32),
        )
        rec.call("delete", "delete_host_groups", falcon.delete_host_groups, ids=[group_id])
        rec.call("get_missing", "get_host_groups", falcon.get_host_groups, ids=[group_id])
    finally:
        cleanup()


def record_sensor_update_policy(rec, creds):
    """Record the SensorUpdatePolicy calls used by the sensor update modules and the maintenance_token lookup."""
    from falconpy import HostGroup, SensorUpdatePolicy

    falcon = SensorUpdatePolicy(**creds)
    groups = HostGroup(**creds)
    group_name = "%s-sup-a" % PREFIX
    names = ["%s-%s" % (PREFIX, suffix) for suffix in ("a", "b", "c")]
    name_filter = "name.raw:[%s]+platform_name:'Linux'" % ",".join("'%s'" % name for name in names)
    scheduler = {
        "enabled": True,
        "timezone": "Etc/UTC",
        "schedules": [{"start": "08:00", "end": "14:00", "days": [1, 2, 3, 4, 5]}],
    }
    missing_id = "f" * 32

    def cleanup():
        if rec.dry_run:
            return
        for policy in resources(falcon.query_combined_policies_v2(filter=name_filter)):
            if policy.get("enabled"):
                falcon.perform_policies_action(action_name="disable", ids=[policy["id"]])
            falcon.delete_policies(ids=[policy["id"]])
        group_ids = [g["id"] for g in resources(groups.query_combined_host_groups(filter="name:'%s'" % group_name))]
        if group_ids:
            groups.delete_host_groups(ids=group_ids)

    if rec.cleanup_only:
        cleanup()
        return

    builds = rec.call(
        "builds_linux", "query_combined_builds", falcon.query_combined_builds,
        platform="linux", stage="prod",
    )
    build = (resources(builds) or [{"build": "00000|n|tagged|1"}])[0]["build"]

    kernels = rec.call(
        "kernels_page", "query_combined_kernels", falcon.query_combined_kernels, limit=2,
    )
    release = (resources(kernels) or [{"release": "0"}])[0]["release"]
    rec.call(
        "kernels_filtered", "query_combined_kernels", falcon.query_combined_kernels,
        filter="release:'%s'" % release, offset=None, limit=500,
    )
    rec.call(
        "kernels_bad_filter", "query_combined_kernels", falcon.query_combined_kernels,
        filter="release:'", offset=None, limit=500,
    )

    rec.call(
        "token_bulk", "reveal_uninstall_token", falcon.reveal_uninstall_token,
        audit_message="Ansible unit test fixture recording", device_id="MAINTENANCE",
    )
    rec.call(
        "token_missing_device", "reveal_uninstall_token", falcon.reveal_uninstall_token,
        audit_message="Ansible unit test fixture recording", device_id=missing_id,
    )

    def policy_body(name, **settings):
        policy = {"name": name, "platform_name": "Linux", "description": "Fixture policy"}
        if settings:
            policy["settings"] = settings
        return {"resources": [policy]}

    cleanup()
    try:
        created = rec.call(
            "create", "create_policies_v2", falcon.create_policies_v2,
            body=policy_body(names[0], build=build, uninstall_protection="DISABLED", scheduler=scheduler),
        )
        policy_id = (resources(created) or [{"id": "0" * 32}])[0]["id"]
        for name in names[1:]:
            if not rec.dry_run:
                falcon.create_policies_v2(body=policy_body(name))
        rec.call(
            "create_duplicate", "create_policies_v2", falcon.create_policies_v2,
            body=policy_body(names[0]),
        )
        rec.call("get_one", "get_policies_v2", falcon.get_policies_v2, ids=[policy_id])
        rec.call(
            "query_by_name", "query_combined_policies_v2", falcon.query_combined_policies_v2,
            filter="name.raw:'%s'+platform_name:'Linux'" % names[0], limit=1,
        )
        rec.call(
            "query_by_name_missing", "query_combined_policies_v2", falcon.query_combined_policies_v2,
            filter="name.raw:'%s-missing'+platform_name:'Linux'" % PREFIX, limit=1,
        )
        # The sensor_update_policy_info name search. name:~ also finds the
        # other fixture policies, and the module keeps the exact name.
        rec.call(
            "info_by_name", "query_combined_policies_v2", falcon.query_combined_policies_v2,
            filter="name:~'%s'+(platform_name:'Linux')" % names[0], offset=None, limit=5000,
        )
        rec.call(
            "get_partial", "get_policies_v2", falcon.get_policies_v2, ids=[policy_id, missing_id],
        )
        page1 = rec.call(
            "query_page1", "query_combined_policies_v2", falcon.query_combined_policies_v2,
            filter=name_filter, offset=None, limit=2,
        )
        next_offset = ((page1.get("body") or {}).get("meta") or {}).get("pagination", {}).get("offset", 2)
        rec.call(
            "query_page2", "query_combined_policies_v2", falcon.query_combined_policies_v2,
            filter=name_filter, offset=next_offset, limit=2,
        )
        rec.call(
            "query_bad_filter", "query_combined_policies_v2", falcon.query_combined_policies_v2,
            filter="name.raw:'", limit=1,
        )
        rec.call(
            "update_description", "update_policies_v2", falcon.update_policies_v2,
            body={"resources": [{"id": policy_id, "description": "Fixture policy, updated"}]},
        )
        rec.call("get_after_update", "get_policies_v2", falcon.get_policies_v2, ids=[policy_id])
        rec.call(
            "enable", "perform_policies_action", falcon.perform_policies_action,
            action_name="enable", ids=[policy_id],
        )
        rec.call("get_after_enable", "get_policies_v2", falcon.get_policies_v2, ids=[policy_id])
        rec.call(
            "add_host_group_missing", "perform_policies_action", falcon.perform_policies_action,
            action_name="add-host-group", ids=[policy_id],
            action_parameters=[{"name": "group_id", "value": missing_id}],
        )
        # host_groups: one new static group, found by name, added to and removed from the policy.
        group_id = "1" * 32
        if not rec.dry_run:
            group_id = resources(groups.create_host_groups(name=group_name, group_type="static"))[0]["id"]
        rec.call("hg_get_found", "get_host_groups", groups.get_host_groups, ids=[group_id])
        rec.call(
            "hg_search_by_name", "query_combined_host_groups", groups.query_combined_host_groups,
            filter="name:['%s']" % group_name, limit=500, offset=0,
        )
        rec.call(
            "add_host_group", "perform_policies_action", falcon.perform_policies_action,
            action_name="add-host-group", ids=[policy_id],
            action_parameters=[{"name": "group_id", "value": group_id}],
        )
        rec.call("get_with_group", "get_policies_v2", falcon.get_policies_v2, ids=[policy_id])
        rec.call(
            "remove_host_group", "perform_policies_action", falcon.perform_policies_action,
            action_name="remove-host-group", ids=[policy_id],
            action_parameters=[{"name": "group_id", "value": group_id}],
        )
        rec.call(
            "disable", "perform_policies_action", falcon.perform_policies_action,
            action_name="disable", ids=[policy_id],
        )
        rec.call("delete", "delete_policies", falcon.delete_policies, ids=[policy_id])
        rec.call("get_missing", "get_policies_v2", falcon.get_policies_v2, ids=[policy_id])
    finally:
        cleanup()


def drop_long_setting_ids(func):
    """Wrap a PreventionPolicy call so that settings with a long ID are left out.

    Some public setting IDs have 40 or more characters, and
    test_fixtures_clean.py treats such a string as an opaque token.
    """

    @functools.wraps(func)
    def call(**kwargs):
        response = func(**kwargs)
        for policy in resources(response):
            for category in policy.get("prevention_settings") or []:
                category["settings"] = [
                    s for s in category.get("settings") or [] if len(s.get("id") or "") < 40
                ]
        return response

    return call


def record_prevention_policy(rec, creds):
    """Record the PreventionPolicy calls used by prevention_policy and prevention_policy_info.

    The searches use the kwargs of the module: filter and sort only when set,
    offset=None and limit=5000. Each filter matches only the fixture policies.
    """
    from falconpy import HostGroup, PreventionPolicy

    falcon = PreventionPolicy(**creds)
    groups = HostGroup(**creds)
    shared = "%s-shared" % PREFIX
    mixed = "%s-Mixed-Case" % PREFIX
    created_names = [(shared, "Linux"), (shared, "Windows"), (mixed, "Linux")]
    missing_id = "f" * 32
    get_policies = drop_long_setting_ids(falcon.get_policies)

    def fixture_policies():
        found = resources(falcon.query_combined_policies(filter="name:~'%s'" % PREFIX, offset=None, limit=5000))
        return [p for p in found if p.get("name", "").casefold().startswith(PREFIX)]

    def cleanup():
        if rec.dry_run:
            return
        # The API creates the policies disabled, but the lifecycle below
        # enables one, so a run that stopped early can leave it enabled.
        found = fixture_policies()
        enabled = [p["id"] for p in found if p.get("enabled")]
        if enabled:
            # The API does not delete an enabled policy.
            falcon.perform_policies_action(action_name="disable", ids=enabled)
        ids = [p["id"] for p in found]
        if ids:
            falcon.delete_policies(ids=ids)
        left = fixture_policies()
        if left:
            sys.stderr.write("warning: %d prevention policy fixture(s) were not deleted\n" % len(left))
        group_ids = [g["id"] for g in resources(groups.query_combined_host_groups(filter="name:*'%s-pp-*'" % PREFIX))]
        if group_ids:
            groups.delete_host_groups(ids=group_ids)

    def search(case, **kwargs):
        return rec.call(
            case, "query_combined_policies", drop_long_setting_ids(falcon.query_combined_policies),
            offset=None, limit=5000, **kwargs,
        )

    if rec.cleanup_only:
        cleanup()
        return

    cleanup()
    try:
        ids = []
        for name, platform in created_names:
            if rec.dry_run:
                ids.append("0" * 32)
                continue
            response = falcon.create_policies(
                body={"resources": [{"name": name, "platform_name": platform, "description": "Fixture policy"}]}
            )
            ids.append(resources(response)[0]["id"])

        rec.call("get_one", "get_policies", get_policies, ids=[ids[0]])
        rec.call("get_several", "get_policies", get_policies, ids=[ids[0], ids[1]])
        rec.call("get_missing", "get_policies", get_policies, ids=[missing_id])
        rec.call("get_one_missing", "get_policies", get_policies, ids=[ids[0], missing_id])
        rec.call("get_short_id", "get_policies", get_policies, ids=["abcdefg"])

        # name: shared, on Linux and Windows.
        search("query_by_name", filter="name:~'%s'" % shared)
        # name: shared, filter: platform_name:'Windows'.
        search("query_by_name_platform", filter="name:~'%s'+(platform_name:'Windows')" % shared)
        # name: the mixed-case name in another case.
        search("query_by_name_mixed_case", filter="name:~'%s'" % mixed.upper())
        # name: the prefix, which is only a part of each fixture name.
        search("query_by_name_partial", filter="name:~'%s'" % PREFIX)
        # name: a value with a quote and a backslash, escaped as the module does.
        search("query_by_name_quote", filter="name:~'%s-it\\'s\\\\x'" % PREFIX)
        # name: shared, filter: a platform with no fixture policy.
        search("query_by_name_missing", filter="name:~'%s'+(platform_name:'Mac')" % shared)
        # filter and sort.
        search("query_sorted", filter="name:~'%s'" % PREFIX, sort="name.asc")
        search("query_bad_filter", filter="name:'")

        # prevention_policy: the lifecycle of one more policy, with the kwargs of the module.
        crud = "%s-crud" % PREFIX
        created = rec.call(
            "create", "create_policies", drop_long_setting_ids(falcon.create_policies),
            body={"resources": [{"name": crud, "platform_name": "Linux", "description": "Fixture policy"}]},
        )
        crud_id = "0" * 32 if rec.dry_run else resources(created)[0]["id"]
        rec.call(
            "query_by_exact_name", "query_combined_policies", drop_long_setting_ids(falcon.query_combined_policies),
            filter="name:~'%s'+platform_name:'Linux'" % crud, limit=5000,
        )
        rec.call(
            "query_by_exact_name_missing", "query_combined_policies",
            drop_long_setting_ids(falcon.query_combined_policies),
            filter="name:~'%s'+platform_name:'Mac'" % crud, limit=5000,
        )
        # A second policy with the name of the crud policy on the same platform.
        rec.call(
            "create_duplicate", "create_policies", drop_long_setting_ids(falcon.create_policies),
            body={"resources": [{"name": crud, "platform_name": "Linux"}]},
        )
        rec.call(
            "update_missing", "update_policies", drop_long_setting_ids(falcon.update_policies),
            body={"resources": [{"id": missing_id, "description": "x"}]},
        )
        rec.call(
            "update_description", "update_policies", drop_long_setting_ids(falcon.update_policies),
            body={"resources": [{"id": crud_id, "description": "Updated fixture policy"}]},
        )
        rec.call(
            "enable", "perform_policies_action", drop_long_setting_ids(falcon.perform_policies_action),
            action_name="enable", ids=[crud_id],
        )
        rec.call("get_enabled", "get_policies", get_policies, ids=[crud_id])
        rec.call("delete_enabled", "delete_policies", falcon.delete_policies, ids=[crud_id])
        rec.call(
            "disable", "perform_policies_action", drop_long_setting_ids(falcon.perform_policies_action),
            action_name="disable", ids=[crud_id],
        )
        rec.call("get_disabled", "get_policies", get_policies, ids=[crud_id])

        # prevention_policy host_groups: two new static groups, added to and removed from the crud policy.
        group_ids = ["1" * 32, "2" * 32]
        if not rec.dry_run:
            group_ids = [
                resources(groups.create_host_groups(name="%s-pp-%s" % (PREFIX, suffix), group_type="static"))[0]["id"]
                for suffix in ("a", "b")
            ]
        rec.call("hg_get_found", "get_host_groups", groups.get_host_groups, ids=group_ids)
        rec.call("hg_get_some_missing", "get_host_groups", groups.get_host_groups, ids=[group_ids[0], missing_id])
        rec.call("hg_get_all_missing", "get_host_groups", groups.get_host_groups, ids=[missing_id])
        rec.call("hg_get_bad_id", "get_host_groups", groups.get_host_groups, ids=["abcdefg"])
        # The host_groups name search: one group that exists and one that does not, in lowercase.
        rec.call(
            "hg_search_by_name", "query_combined_host_groups", groups.query_combined_host_groups,
            filter="name:['%s-pp-a','%s-pp-missing']" % (PREFIX, PREFIX), limit=500, offset=0,
        )
        action = drop_long_setting_ids(falcon.perform_policies_action)
        rec.call(
            "add_groups", "perform_policies_action", action, action_name="add-host-group", ids=[crud_id],
            action_parameters=[{"name": "group_id", "value": g} for g in group_ids],
        )
        rec.call("get_with_groups", "get_policies", get_policies, ids=[crud_id])
        rec.call(
            "remove_group", "perform_policies_action", action, action_name="remove-host-group", ids=[crud_id],
            action_parameters=[{"name": "group_id", "value": group_ids[0]}],
        )
        # Only IDs that the calls above saw, so the fake IDs of the cases below do not move.
        rec.call("get_after_remove", "get_policies", get_policies, ids=[crud_id])
        rec.call(
            "add_groups_missing_policy", "perform_policies_action", action, action_name="add-host-group",
            ids=[missing_id], action_parameters=[{"name": "group_id", "value": group_ids[0]}],
        )
        rec.call(
            "remove_groups_missing_policy", "perform_policies_action", action, action_name="remove-host-group",
            ids=[missing_id], action_parameters=[{"name": "group_id", "value": group_ids[0]}],
        )
        rec.call("delete", "delete_policies", falcon.delete_policies, ids=[crud_id])
    finally:
        cleanup()


def record_correlation_rule(rec, creds):
    """Record the CorrelationRules calls used by correlation_rule and correlation_rule_info.

    A new rule stays in the 'creating' status for some time, and the API
    refuses updates and deletes until it leaves that status. The reads and
    the in-transition errors are recorded first. Then the script waits up to
    --wait seconds before it records the update, publish and delete calls.
    """
    import time

    from falconpy import CorrelationRules, SensorDownload

    falcon = CorrelationRules(**creds)
    names = ["%s-%s" % (PREFIX, suffix) for suffix in ("a", "b", "c")]
    name_filter = "name:[%s]" % ",".join("'%s'" % name for name in names)
    search = {"filter": "#event_simpleName=ProcessRollup2", "lookback": "5m", "outcome": "detection"}
    operation = {"schedule": {"definition": "*/5 * * * *"}}
    transition = ("creating", "updating", "deleting")

    def wait_ready(rule_ids, timeout):
        """Wait until no rule in rule_ids is in a transition status. Return True when ready."""
        if rec.dry_run:
            return True
        deadline = time.time() + timeout
        while True:
            rules = resources(falcon.get_rules(ids=rule_ids))
            if all(r.get("status") not in transition for r in rules):
                return True
            if time.time() > deadline:
                return False
            print("  waiting for the rules to leave their transition status")
            time.sleep(30)

    def cleanup():
        if rec.dry_run:
            return
        rules = resources(falcon.get_rules_combined(filter=name_filter, limit=100))
        ready = [r["rule_id"] for r in rules if r.get("status") not in transition]
        if ready:
            falcon.delete_rules(ids=ready)
        if len(ready) < len(rules):
            sys.stderr.write(
                "warning: %d fixture rule(s) are still in a transition status and were not "
                "deleted. Run this script again later with --cleanup correlation_rule.\n"
                % (len(rules) - len(ready))
            )

    if rec.cleanup_only:
        cleanup()
        return

    ccid = rec.call(
        "ccid", "get_sensor_installer_ccid", SensorDownload(**creds).get_sensor_installer_ccid,
    )
    customer_id = (resources(ccid) or ["0" * 32 + "-00"])[0].split("-")[0].lower()

    def rule(name, **extra):
        params = dict(
            name=name, customer_id=customer_id, severity=30, status="inactive",
            search=search, operation=operation,
        )
        params.update(extra)
        return params

    cleanup()
    try:
        created = rec.call(
            "create", "create_rule", falcon.create_rule,
            **rule(names[0], description="Fixture rule")
        )
        rule_id = (resources(created) or [{"rule_id": "0" * 32}])[0]["rule_id"]
        all_ids = [rule_id]
        for name in names[1:]:
            if not rec.dry_run:
                all_ids += [r["rule_id"] for r in resources(falcon.create_rule(**rule(name)))]

        # Phase A: reads, and the errors for a rule in transition.
        rec.call("get_creating", "get_rules", falcon.get_rules, ids=[rule_id])
        rec.call(
            "query_by_name_creating", "get_rules_combined", falcon.get_rules_combined,
            filter="name:'%s'" % names[0], limit=1,
        )
        rec.call(
            "query_by_name_missing", "get_rules_combined", falcon.get_rules_combined,
            filter="name:'%s-missing'" % PREFIX, limit=1,
        )
        rec.call(
            "query_page1", "get_rules_combined", falcon.get_rules_combined,
            filter=name_filter, limit=2, offset=0,
        )
        rec.call(
            "query_page2", "get_rules_combined", falcon.get_rules_combined,
            filter=name_filter, limit=2, offset=2,
        )
        rec.call(
            "query_bad_filter", "get_rules_combined", falcon.get_rules_combined,
            filter="name:'", limit=1,
        )
        rec.call(
            "latest_versions", "get_latest_rule_versions", falcon.get_latest_rule_versions,
            rule_ids=[rule_id],
        )
        rec.call(
            "update_in_transition", "update_rule", falcon.update_rule,
            id=rule_id, customer_id=customer_id, description="Fixture rule, updated",
        )
        rec.call("delete_in_transition", "delete_rules", falcon.delete_rules, ids=[rule_id])

        # Phase B: calls that need the rule to leave its transition status.
        if not wait_ready(all_ids, rec.wait):
            sys.stderr.write(
                "warning: the rules did not leave their transition status in %ds; "
                "update, publish and delete were not recorded.\n" % rec.wait
            )
            return
        rec.call("get_one", "get_rules", falcon.get_rules, ids=[rule_id])
        rec.call(
            "query_by_name", "get_rules_combined", falcon.get_rules_combined,
            filter="name:'%s'" % names[0], limit=1,
        )
        rec.call(
            "update_description", "update_rule", falcon.update_rule,
            id=rule_id, customer_id=customer_id, description="Fixture rule, updated",
        )
        rec.call("get_after_update", "get_rules", falcon.get_rules, ids=[rule_id])
        versions = rec.call(
            "latest_versions_after_update", "get_latest_rule_versions",
            falcon.get_latest_rule_versions, rule_ids=[rule_id],
        )
        version_id = (resources(versions) or [{"id": "0" * 32}])[0]["id"]
        rec.call("publish", "publish_rule_version", falcon.publish_rule_version, id=version_id)
        if wait_ready([rule_id], rec.wait):
            rec.call("delete", "delete_rules", falcon.delete_rules, ids=[rule_id])
            rec.call("get_missing", "get_rules", falcon.get_rules, ids=[rule_id])
    finally:
        cleanup()


PARSER_YAML = """$schema: https://schemas.humio.com/parser/v0.3.0
name: {name}
fieldsToBeRemovedBeforeParsing: []
testCases: []
script: |-
  parseJson()
  | Cps.version := "1.0.0"
  | Vendor := "ansible"
  | ecs.version := "9.0.0"
  | event.dataset := "ansible.{dataset}"
  | event.kind := "event"
  | event.module := "ansible"
  | event.outcome := "success"
  | observer.type := "test"
tagFields:
  - Cps.version
  - Vendor
  - ecs.version
  - event.dataset
  - event.kind
  - event.module
  - event.outcome
  - observer.type
"""


def record_ngsiem(rec, creds):
    """Record the NGSIEM calls used by the ngsiem_* modules.

    Searches use only synthetic events from createEvents() and a query that
    finds nothing, so no real event data is recorded.
    """
    import time

    from falconpy import NGSIEM, APIHarnessV2

    falcon = NGSIEM(**creds)
    uber = APIHarnessV2(**creds)
    repo = "parsers-repository"
    parser_name = "%s-parser" % PREFIX
    clone_name = "%s-clone" % PREFIX
    ext_name = "%s-ext" % PREFIX
    connection_name = "%s-connection" % PREFIX
    hec_connector = "a1bfd0c4380f436790cb41afc2b95f38"

    def parser_id_of(response):
        data = (response.get("body") or {}).get("resources")
        # Same shapes as ngsiem_parser._extract_parser_id: a dict for clone,
        # and a list of dicts or of ID strings for the other calls.
        if isinstance(data, dict):
            return data.get("id")
        if data:
            return data[0].get("id") if isinstance(data[0], dict) else data[0]
        return None

    def cleanup():
        if rec.dry_run:
            return
        listed = falcon.list_parsers(repository=repo, filter="name:~'%s'" % PREFIX, limit=100)
        for parser in resources(listed):
            # The API adds a 'custom-' prefix to custom parser names.
            if PREFIX in parser.get("Name", ""):
                falcon.delete_parser(ids=parser["ID"], repository=repo)
        listed = falcon.list_data_connections(filter="name:'%s'" % connection_name, limit=10)
        for connection in resources(listed):
            falcon.delete_data_connection(ids=connection["id"])

    if rec.cleanup_only:
        cleanup()
        return

    cleanup()
    try:
        # Parsers
        created = rec.call(
            "parser_create", "create_parser_from_template", falcon.create_parser_from_template,
            repository=repo, name=parser_name,
            yaml_template=PARSER_YAML.format(name=parser_name, dataset="fixture"),
        )
        parser_id = parser_id_of(created) or "0" * 32
        rec.call(
            "parser_list_by_name", "list_parsers", falcon.list_parsers,
            repository=repo, filter="name:~'%s'" % parser_name, limit=500, offset=0,
        )
        rec.call(
            "parser_list_missing", "list_parsers", falcon.list_parsers,
            repository=repo, filter="name:~'%s-missing'" % PREFIX, limit=500, offset=0,
        )
        rec.call(
            "parser_list_bad_filter", "list_parsers", falcon.list_parsers,
            repository=repo, filter="name:~'", limit=500, offset=0,
        )
        rec.call(
            "parser_template", "get_parser_template", falcon.get_parser_template,
            ids=parser_id, repository=repo,
        )
        rec.call("parser_get", "get_parser", falcon.get_parser, ids=parser_id, repository=repo)
        # An update with the versioned ID returns 200 but changes nothing, so
        # the module sends the ID without the version.
        updated = rec.call(
            "parser_update", "update_parser_from_template", falcon.update_parser_from_template,
            ids=parser_id.split(":")[0], repository=repo,
            yaml_template=PARSER_YAML.format(name=parser_name, dataset="fixture.updated"),
        )
        parser_id = parser_id_of(updated) or parser_id
        rec.call(
            "parser_list_after_update", "list_parsers", falcon.list_parsers,
            repository=repo, filter="name:~'%s'" % parser_name, limit=500, offset=0,
        )
        rec.call(
            "parser_template_after_update", "get_parser_template", falcon.get_parser_template,
            ids=parser_id, repository=repo,
        )
        rec.call(
            "parser_get_after_update", "get_parser", falcon.get_parser, ids=parser_id, repository=repo,
        )
        clone = rec.call(
            "parser_clone", "clone_parser", falcon.clone_parser,
            source_id=parser_id, new_name=clone_name,
        )
        clone_id = parser_id_of(clone)
        rec.call(
            "parser_get_clone", "get_parser", falcon.get_parser, ids=clone_id, repository=repo,
        )
        base = resources(falcon.list_parsers(
            repository=repo, filter="name:~'microsoft-edge'", parser_type="ootb", limit=10,
        )) if not rec.dry_run else []
        base_id = next((p["ID"] for p in base if p.get("Name") == "microsoft-edge"), "0" * 32)
        # create_parser_extension refuses a base ID with a version suffix.
        rec.call(
            "parser_extension_versioned_base", "create_parser_extension", falcon.create_parser_extension,
            base_parser_id=base_id, extension_name=ext_name,
        )
        base_id = base_id.split(":")[0]
        extension = rec.call(
            "parser_extension", "create_parser_extension", falcon.create_parser_extension,
            base_parser_id=base_id, extension_name=ext_name,
        )
        ext_id = parser_id_of(extension) or "0" * 32
        rec.call(
            "parser_info_page", "list_parsers", falcon.list_parsers,
            repository=repo, filter="name:~'%s'" % PREFIX, parser_type="custom", limit=2, offset=0,
        )
        rec.call("parser_delete", "delete_parser", falcon.delete_parser, ids=parser_id, repository=repo)
        rec.call(
            "parser_delete_missing", "delete_parser", falcon.delete_parser, ids=parser_id, repository=repo,
        )
        rec.call("parser_get_missing", "get_parser", falcon.get_parser, ids=parser_id, repository=repo)

        # Data connectors and connections
        rec.call(
            "connectors_page", "list_data_connectors", falcon.list_data_connectors, limit=2, offset=0,
        )
        rec.call(
            "connectors_push", "list_data_connectors", falcon.list_data_connectors,
            filter="type:'PUSH'", limit=2, offset=0,
        )
        rec.call(
            "connectors_bad_filter", "list_data_connectors", falcon.list_data_connectors,
            filter="type:'", limit=2,
        )
        body = {
            "name": connection_name, "connector_id": hec_connector, "parser": "microsoft-edge",
            "vendor_name": "Ansible", "vendor_product_name": "UnitFixture",
        }
        created = rec.call(
            "connection_create", "create_data_connection", falcon.create_data_connection, body=body,
        )
        connection_id = (resources(created) or [{"id": "0" * 32}])[0]["id"]
        rec.call(
            "connection_get", "get_connection_by_id", falcon.get_connection_by_id, ids=[connection_id],
        )
        rec.call(
            "connection_list_by_name", "list_data_connections", falcon.list_data_connections,
            filter="name:'%s'" % connection_name, limit=500, offset=0,
        )
        rec.call(
            "connection_list_missing", "list_data_connections", falcon.list_data_connections,
            filter="name:'%s-missing'" % PREFIX, limit=500, offset=0,
        )
        rec.call(
            "connection_list_bad_filter", "list_data_connections", falcon.list_data_connections,
            filter="name:'", limit=1,
        )
        # The name filter is a substring match that ignores case. A second
        # connection with a longer name shows the results that the module
        # must not use.
        if not rec.dry_run:
            falcon.create_data_connection(body=dict(body, name=connection_name + "-renamed"))
        partial = connection_name[:-4]
        rec.call(
            "connection_list_near_match", "list_data_connections", falcon.list_data_connections,
            filter="name:'%s'" % partial, limit=500, offset=0,
        )
        rec.call(
            "connection_list_near_match_page1", "list_data_connections", falcon.list_data_connections,
            filter="name:'%s'" % partial, limit=1, offset=0,
        )
        rec.call(
            "connection_list_near_match_page2", "list_data_connections", falcon.list_data_connections,
            filter="name:'%s'" % partial, limit=1, offset=1,
        )
        rec.call(
            "connection_list_upper_case", "list_data_connections", falcon.list_data_connections,
            filter="name:'%s'" % connection_name.upper(), limit=500, offset=0,
        )
        rec.call(
            "connection_status_new", "get_provisioning_status", falcon.get_provisioning_status,
            ids=connection_id,
        )

        def get_token(case):
            return rec.call(
                case, "command:ExternalGetDataConnectionToken", uber.command,
                action="ExternalGetDataConnectionToken", ids=connection_id,
            )

        token = get_token("token_first")
        deadline = time.time() + 180
        while not rec.dry_run and token.get("status_code") == 202 and time.time() < deadline:
            time.sleep(5)
            token = get_token("token_ready")
        if rec.dry_run:
            # The loop above does not run in a dry run. List its case, so that --only accepts it.
            get_token("token_ready")
        get_token("token_again")
        rec.call(
            "connection_update", "update_data_connection", falcon.update_data_connection,
            parameters={"ids": connection_id}, body=dict(body, parser="microsoft-edge"),
        )
        status = rec.call(
            "connection_status", "get_provisioning_status", falcon.get_provisioning_status,
            ids=connection_id,
        )
        if rec.dry_run or (resources(status) or [{}])[0].get("status") in ("Active", "Error", "Idle"):
            rec.call(
                "connection_pause", "update_connection_status", falcon.update_connection_status,
                ids=connection_id, status="Pause",
            )
            rec.call(
                "connection_status_paused", "get_provisioning_status", falcon.get_provisioning_status,
                ids=connection_id,
            )
            rec.call(
                "connection_resume", "update_connection_status", falcon.update_connection_status,
                ids=connection_id, status="Resume",
            )
        rec.call(
            "connection_delete", "delete_data_connection", falcon.delete_data_connection,
            ids=connection_id,
        )
        rec.call(
            "connection_get_missing", "get_connection_by_id", falcon.get_connection_by_id,
            ids=[connection_id],
        )

        # Searches (synthetic events only)
        for case, query in (
            ("search", 'createEvents(["fixture=a", "fixture=b"]) | kvParse()'),
            ("search_empty", "#event_simpleName=AnsibleUnitFixtureNoSuchEvent | head(1)"),
        ):
            started = rec.call(
                case + "_start", "start_search", falcon.start_search,
                repository="search-all", query_string=query, start="1h",
            )
            job_id = (started.get("resources") or {}).get("id", "0")
            status = rec.call(
                case + "_status", "get_search_status", falcon.get_search_status,
                repository="search-all", search_id=job_id,
            )
            deadline = time.time() + 120
            while not rec.dry_run and not (status.get("body") or {}).get("done") and time.time() < deadline:
                time.sleep(5)
                status = rec.call(
                    case + "_done", "get_search_status", falcon.get_search_status,
                    repository="search-all", search_id=job_id,
                )
            if rec.dry_run:
                # The loop above does not run in a dry run. List its case, so that --only accepts it.
                rec.call(
                    case + "_done", "get_search_status", falcon.get_search_status,
                    repository="search-all", search_id=job_id,
                )
            # A fast search can be done on the first status call.
            rec.files.setdefault(case + "_done", rec.files.get(case + "_status"))
        rec.call(
            "search_bad_query", "start_search", falcon.start_search,
            repository="search-all", query_string="| | not a query (", start="1h",
        )

        # Extensions. These calls come last, so that the fake IDs of the
        # calls above do not change. The clone and the extension still exist.
        # The API names an extension '<base parser>-<name>'.
        rec.call("parser_get_base", "get_parser", falcon.get_parser, ids=base_id, repository=repo)
        rec.call(
            "parser_list_extension", "list_parsers", falcon.list_parsers,
            repository=repo, filter="name:~'%s'" % ext_name, limit=500, offset=0,
        )
        rec.call(
            "parser_list_base", "list_parsers", falcon.list_parsers,
            repository=repo, filter="name:~'microsoft-edge'", limit=500, offset=0,
        )
        rec.call("parser_get_extension", "get_parser", falcon.get_parser, ids=ext_id, repository=repo)
        rec.call(
            "parser_info_extension", "list_parsers", falcon.list_parsers,
            repository=repo, filter="name:~'%s'" % PREFIX, parser_type="extension", limit=100, offset=0,
        )
        # Two pages: the clone and the extension.
        rec.call(
            "parser_list_page1", "list_parsers", falcon.list_parsers,
            repository=repo, filter="name:~'%s'" % PREFIX, limit=1, offset=0,
        )
        rec.call(
            "parser_list_page2", "list_parsers", falcon.list_parsers,
            repository=repo, filter="name:~'%s'" % PREFIX, limit=1, offset=1,
        )
        rec.call(
            "parser_delete_extension", "delete_parser", falcon.delete_parser, ids=ext_id, repository=repo,
        )

        # Search status errors. These calls come after the extensions, so
        # that the fake IDs of the calls above do not change.
        rec.call(
            "search_status_missing", "get_search_status", falcon.get_search_status,
            repository="search-all", search_id="P000-AnsibleUnitFixtureNoSuchSearch",
        )
        # The API deletes a job that is stopped, so the next status call is an
        # error and never returns "cancelled": true.
        no_event_query = "#event_simpleName=AnsibleUnitFixtureNoSuchEvent | head(1)"
        started = rec.call(
            "search_stopped_start", "start_search", falcon.start_search,
            repository="search-all", query_string=no_event_query, start="1h",
        )
        stopped_id = (started.get("resources") or {}).get("id", "0")
        try:
            rec.call(
                "search_stopped_stop", "stop_search", falcon.stop_search,
                repository="search-all", id=stopped_id,
            )
            rec.call(
                "search_status_stopped", "get_search_status", falcon.get_search_status,
                repository="search-all", search_id=stopped_id,
            )
        finally:
            if not rec.dry_run:
                # A second stop of a job that is gone returns 404.
                falcon.stop_search(repository="search-all", id=stopped_id)
        # A query that starts and then fails while it runs: the lookup file does not exist.
        started = rec.call(
            "search_lookup_missing_start", "start_search", falcon.start_search,
            repository="search-all", start="1h",
            query_string=(
                'createEvents(["fixture=a"]) | kvParse() '
                '| match(file="ansible-unit-fixture-no-such-file.csv", field=fixture)'
            ),
        )
        lookup_id = (started.get("resources") or {}).get("id", "0")
        try:
            status = rec.call(
                "search_status_lookup_missing", "get_search_status", falcon.get_search_status,
                repository="search-all", search_id=lookup_id,
            )
            deadline = time.time() + 30
            while (
                not rec.dry_run and status.get("status_code") == 200
                and not (status.get("body") or {}).get("done") and time.time() < deadline
            ):
                time.sleep(2)
                status = rec.call(
                    "search_status_lookup_missing", "get_search_status", falcon.get_search_status,
                    repository="search-all", search_id=lookup_id,
                )
        finally:
            if not rec.dry_run:
                falcon.stop_search(repository="search-all", id=lookup_id)
    finally:
        cleanup()


# Host records have many fields that can identify a tenant (users, serial
# numbers, locations, policies). The host scenarios keep only these fields,
# and the Sanitizer then replaces their values.
HOST_FIELDS = (
    "device_id", "cid", "hostname", "platform_name", "os_version", "agent_version",
    "local_ip", "external_ip", "mac_address", "product_type_desc", "status",
    "first_seen", "last_seen", "tags", "groups", "reduced_functionality_mode",
)
DISCOVER_FIELDS = (
    "id", "cid", "aid", "hostname", "entity_type", "first_seen_timestamp",
    "last_seen_timestamp", "platform_name", "os_version", "kernel_version", "tags",
    "groups", "agent_version", "external_ip", "current_local_ip", "local_ip_addresses",
    "product_type_desc", "confidence",
)


def keep_fields(func, fields):
    """Wrap func so that each host record in its response keeps only fields."""

    def call(**kwargs):
        response = func(**kwargs)
        body = response.get("body") or {}
        if isinstance(body.get("resources"), list):
            body["resources"] = [
                {k: v for k, v in item.items() if k in fields} if isinstance(item, dict) else item
                for item in body["resources"]
            ]
        return response

    return call


def scroll_ids(rec, falcon, case, **kwargs):
    """Record one page of query_devices_by_filter_scroll and return it."""
    return rec.call(
        case, "query_devices_by_filter_scroll", falcon.query_devices_by_filter_scroll, **kwargs
    )


def record_hosts(rec, creds):
    """Record the Hosts calls used by host_info, host_contain, host_hide, host_ids and falcon_hosts.

    Read-only: the host actions are called only with a device ID that does
    not exist, so no real host is contained or hidden.
    """
    from falconpy import Hosts

    falcon = Hosts(**creds)
    missing_id = "f" * 32
    details = keep_fields(falcon.get_device_details, HOST_FIELDS)

    page1 = scroll_ids(rec, falcon, "scroll_page1", limit=2)
    offset = ((page1.get("body") or {}).get("meta") or {}).get("pagination", {}).get("offset")
    page2 = scroll_ids(rec, falcon, "scroll_page2", limit=2, offset=offset)
    scroll_ids(rec, falcon, "scroll_empty", filter="hostname:'%s-missing'" % PREFIX, limit=2)
    scroll_ids(rec, falcon, "scroll_bad_filter", filter="hostname:'", limit=2)
    rec.call("details_page1", "get_device_details", details, ids=resources(page1) or [missing_id])
    rec.call("details_page2", "get_device_details", details, ids=resources(page2) or [missing_id])
    rec.call("details_missing", "get_device_details", details, ids=[missing_id])
    for action in ("contain", "lift_containment", "hide_host", "unhide_host"):
        rec.call(
            "action_%s_missing" % action, "perform_action", falcon.perform_action,
            action_name=action, ids=[missing_id],
        )


def record_discover(rec, creds):
    """Record the Discover calls used by the falcon_discover inventory plugin."""
    from falconpy import Discover

    falcon = Discover(**creds)
    get_hosts = keep_fields(falcon.get_hosts, DISCOVER_FIELDS)

    page1 = rec.call("query_page1", "query_hosts", falcon.query_hosts, limit=2, offset=0)
    page2 = rec.call("query_page2", "query_hosts", falcon.query_hosts, limit=2, offset=2)
    rec.call(
        "query_empty", "query_hosts", falcon.query_hosts,
        filter="hostname:'%s-missing'" % PREFIX, limit=2,
    )
    rec.call("query_bad_filter", "query_hosts", falcon.query_hosts, filter="hostname:'", limit=2)
    # A dry run lists these cases too, so that --only accepts them.
    if resources(page1) or rec.dry_run:
        rec.call("hosts_page1", "get_hosts", get_hosts, ids=resources(page1))
    if resources(page2) or rec.dry_run:
        rec.call("hosts_page2", "get_hosts", get_hosts, ids=resources(page2))


def errors_only(func):
    """Wrap a download call so that a file is never saved.

    A download call returns the file as bytes and an error as a dict. Only
    the error dict is kept; for bytes the size is printed and the call
    returns an empty dict, which Recorder.save writes with no body.
    """

    def call(**kwargs):
        response = func(**kwargs)
        if isinstance(response, dict):
            return response
        print("    (not saved: %d bytes)" % len(response))
        return {"status_code": None, "body": {"note": "the API returned a file; it is not saved"}}

    return call


def record_auth(rec, creds):
    """Record the OAuth2 calls used by the auth module.

    The token that the scenario gets is revoked at the end.
    """
    from falconpy import OAuth2

    falcon = OAuth2(**creds)
    rec.call("login", "login", falcon.login)
    token = falcon.token_value if not rec.dry_run else ""
    rec.call("revoke", "revoke", falcon.revoke, token=token)
    rec.call("logout", "logout", falcon.logout)
    bad = OAuth2(
        client_id="%s-bad-id" % PREFIX, client_secret="%s-bad-secret" % PREFIX,
        base_url=creds.get("base_url", "us-1"),
    )
    rec.call("login_bad_credentials", "login", bad.login)


def record_sensor_download(rec, creds):
    """Record the SensorDownload calls used by cid_info, sensor_download and sensor_download_info.

    No installer is downloaded; only the error for a hash that does not exist.
    """
    from falconpy import SensorDownload

    falcon = SensorDownload(**creds)
    route = "/sensors/combined/installers/v2"
    missing_hash = "0" * 64

    rec.call("ccid", "get_sensor_installer_ccid", falcon.get_sensor_installer_ccid)
    installers = rec.call(
        "installers_linux", "override:GET " + route, functools.partial(falcon.override, "GET", route),
        parameters={"filter": "platform:'linux'+os:'Ubuntu'", "sort": "version|desc", "limit": 2},
    )
    # sensor_download_info reads every page: the next page and the last one.
    rec.call(
        "installers_linux_page2", "override:GET " + route, functools.partial(falcon.override, "GET", route),
        parameters={"filter": "platform:'linux'+os:'Ubuntu'", "sort": "version|desc", "limit": 2, "offset": 2},
    )
    rec.call(
        "installers_linux_last", "override:GET " + route, functools.partial(falcon.override, "GET", route),
        parameters={"filter": "platform:'linux'+os:'Ubuntu'", "sort": "version|desc", "limit": 2, "offset": 100000},
    )
    rec.call(
        "installers_bad_filter", "override:GET " + route, functools.partial(falcon.override, "GET", route),
        parameters={"filter": "platform:'"},
    )
    sha = (resources(installers) or [{"sha256": missing_hash}])[0]["sha256"]
    rec.call("installer_entity", "get_sensor_installer_entities", falcon.get_sensor_installer_entities, ids=[sha])
    rec.call(
        "installer_entity_missing", "get_sensor_installer_entities", falcon.get_sensor_installer_entities,
        ids=[missing_hash],
    )
    rec.call(
        "download_missing", "download_sensor_installer",
        errors_only(falcon.download_sensor_installer), id=missing_hash,
    )


def record_install_token_settings(rec, creds):
    """Record the InstallationTokens settings read used by install_token_settings_info.

    Read only: the settings are tenant wide, so this service makes no write.
    """
    from falconpy import InstallationTokens

    falcon = InstallationTokens(**creds)
    rec.call("read", "customer_settings_read", falcon.customer_settings_read)


def record_install_token_settings_write(rec, creds):
    """Record the InstallationTokens settings updates used by install_token_settings.

    The updates change tenant-wide settings, so the recorder runs only with
    FALCON_TEST_INSTALL_TOKEN_SETTINGS=1 (the same flag as the
    install_token_settings integration target). Run it only on a test tenant,
    between a snapshot and a restore of the settings. The finally block always
    sends the settings of the start again and checks them with a read.
    """
    from falconpy import InstallationTokens

    if not rec.dry_run and os.environ.get("FALCON_TEST_INSTALL_TOKEN_SETTINGS") != "1":
        raise SystemExit(
            "install_token_settings_write: set FALCON_TEST_INSTALL_TOKEN_SETTINGS=1 to record it. "
            "The recording changes the tenant-wide installation token settings, so run it only "
            "on a test tenant, between a snapshot and a restore of the settings"
        )
    # The service makes no objects, so --cleanup has nothing to delete.
    if rec.cleanup_only:
        return

    falcon = InstallationTokens(**creds)
    read = falcon.customer_settings_read
    update = falcon.customer_settings_update

    first = resources(rec.call("read_start", "customer_settings_read", read))
    if not first and not rec.dry_run:
        raise SystemExit("install_token_settings_write: could not read the settings, so nothing was changed")
    # A dry run gets no settings back, so it plans with sample values.
    start = dict(first[0]) if first else {"tokens_required": False, "max_active_tokens": 50}
    start_required = bool(start["tokens_required"])
    start_max = int(start["max_active_tokens"])
    # The module refuses values below 1, so move up from the lowest value.
    other_max = start_max - 1 if start_max > 1 else start_max + 1
    restore = {"tokens_required": start_required, "max_active_tokens": start_max}

    try:
        rec.call("update_max", "customer_settings_update", update, body={"max_active_tokens": other_max})
        rec.call("read_after_max", "customer_settings_read", read)
        # Flip the requirement back at once: while it is flipped, sensor installs
        # on the tenant can fail.
        rec.call("update_required", "customer_settings_update", update, body={"tokens_required": not start_required})
        rec.call("update_required_back", "customer_settings_update", update, body={"tokens_required": start_required})
        rec.call("read_after_required", "customer_settings_read", read)
        rec.call("update_over_limit", "customer_settings_update", update, body={"max_active_tokens": 2001})
        rec.call("read_after_over_limit", "customer_settings_read", read)
    finally:
        rec.call("update_restore", "customer_settings_update", update, body=dict(restore))
        final = resources(rec.call("read_restore", "customer_settings_read", read))
        if not rec.dry_run:
            got = final[0] if final else None
            if got is None or {k: got.get(k) for k in restore} != restore:
                raise SystemExit(
                    "install_token_settings_write: the settings were not restored: start %s, now %s"
                    % (restore, got)
                )


def fake_child_names(func):
    """Wrap a Flight Control call so that child CID names are fake.

    The name of a child CID is a customer name.
    """
    names = {}

    def call(**kwargs):
        response = func(**kwargs)
        for item in resources(response):
            if isinstance(item, dict) and item.get("name"):
                item["name"] = names.setdefault(item["name"], "child-cid-%d" % (len(names) + 1))
        return response

    return call


def record_flight_control(rec, creds):
    """Record the FlightControl calls used by fctl_child_cid_info and the fctl_child_cids lookup."""
    from falconpy import FlightControl

    falcon = FlightControl(**creds)
    route = "/mssp/entities/children/GET/v2"

    page1 = rec.call("children_page1", "query_children", falcon.query_children, limit=2)
    # The fctl_child_cids lookup passes the returned offset to the next call.
    offset = ((page1.get("body") or {}).get("meta") or {}).get("pagination", {}).get("offset")
    rec.call("children_page2", "query_children", falcon.query_children, limit=2, offset=offset)
    rec.call("children_bad_filter", "query_children", falcon.query_children, filter="cid:'", limit=2)
    rec.call(
        "children_get", "override:POST " + route,
        fake_child_names(functools.partial(falcon.override, "POST", route)), body={"ids": resources(page1) or ["0" * 32]},
    )
    rec.call(
        "children_get_missing", "override:POST " + route, functools.partial(falcon.override, "POST", route),
        body={"ids": ["0" * 32]},
    )


def fake_custom_roles(func):
    """Wrap a user role get so that custom roles have neutral names.

    The name and the description of a custom role are tenant data. Default
    roles keep theirs.
    """

    def call(**kwargs):
        response = func(**kwargs)
        for n, item in enumerate(resources(response), 1):
            if isinstance(item, dict) and item.get("type") != "default":
                item["display_name"] = "Custom role %d" % n
                item["description"] = "A custom role"
        return response

    return call


def record_user_role(rec, creds):
    """Record the UserManagement calls used by user_role_info. Read only."""
    from falconpy import UserManagement

    falcon = UserManagement(**creds)
    query = rec.call("query_all", "query_roles", falcon.query_roles)
    known = resources(query)
    # Default roles, then one custom role (a 32-hex ID) when the tenant has one.
    wanted = [i for i in ("falconhost_read_only", "help_desk") if i in known or rec.dry_run]
    wanted += [i for i in known if HEX32_RE.fullmatch(i)][:1]
    rec.call("get_several", "get_roles_mssp", fake_custom_roles(falcon.get_roles_mssp), ids=wanted)
    rec.call("get_missing", "get_roles_mssp", falcon.get_roles_mssp, ids=["f" * 32])


# Intel rule records also have descriptions and tags from CrowdStrike
# Intelligence reports. The fixtures keep only these fields.
INTEL_RULE_FIELDS = ("id", "name", "type", "created_date", "last_modified_date")


def record_intel(rec, creds):
    """Record the Intel calls used by intel_rule_info and intel_rule_download.

    No rule file is downloaded; only the errors for a rule that does not exist.
    """
    from falconpy import Intel

    falcon = Intel(**creds)
    page1 = rec.call(
        "rule_ids_page1", "query_rule_ids", falcon.query_rule_ids,
        type="yara-master", sort="created_date|desc", limit=2,
    )
    rec.call(
        "rule_ids_page2", "query_rule_ids", falcon.query_rule_ids,
        type="yara-master", sort="created_date|desc", limit=2, offset=2,
    )
    rec.call(
        "rule_ids_empty", "query_rule_ids", falcon.query_rule_ids,
        type="yara-master", name=["%s-missing" % PREFIX], limit=2,
    )
    rec.call("rule_ids_bad_type", "query_rule_ids", falcon.query_rule_ids, type="not-a-type", limit=2)
    rules = keep_fields(falcon.get_rule_entities, INTEL_RULE_FIELDS)
    rec.call("rules", "get_rule_entities", rules, ids=resources(page1) or [0])
    rec.call("rules_missing", "get_rule_entities", falcon.get_rule_entities, ids=[0])
    rec.call(
        "rule_file_missing", "get_rule_file", errors_only(falcon.get_rule_file), id=0, format="zip",
    )
    rec.call(
        "latest_rule_file_bad_type", "get_latest_rule_file",
        errors_only(falcon.get_latest_rule_file), type="not-a-type", format="zip",
    )


def record_hunting(rec, creds):
    """Record the CAOHunting errors used by hunting_rule_download. No archive is saved."""
    from falconpy import CAOHunting

    falcon = CAOHunting(**creds)
    export = errors_only(falcon.create_export_archive)
    rec.call(
        "export_bad_filter", "create_export_archive", export,
        language="yara", archive_type="zip", filter="name:'",
    )
    rec.call(
        "export_bad_language", "create_export_archive", export,
        language="not-a-language", archive_type="zip",
    )


def record_case(rec, creds):
    """Record the CaseManagement calls used by case_info.

    Read only: the API cannot delete a case, so this records the cases that
    exist and creates none. Every filter matches only the test cases, whose
    names start with CASE_PREFIX. The searches use the kwargs of the module:
    limit and offset, and filter, q and sort only when set.

    The tenant must have at least two cases whose names start with
    CASE_PREFIX, all of them closed, and at least one of them with a tag.
    Make them once with the Falcon console or the API and close them.
    """
    from falconpy import CaseManagement

    falcon = CaseManagement(**creds)
    prefix = "name:*'%s*'" % CASE_PREFIX

    def search(case, limit=100, offset=0, **kwargs):
        return rec.call(case, "query_case_ids", falcon.query_case_ids, limit=limit, offset=offset, **kwargs)

    if rec.cleanup_only:
        return

    if not rec.dry_run:
        # Check before any recording, so that no fixture is written.
        existing = resources(falcon.query_case_ids(limit=100, offset=0, filter=prefix))
        if len(existing) < 2:
            raise SystemExit(
                "case: found %d case(s) whose names start with %s, need at least 2. "
                "Make them with the Falcon console or the API and close them."
                % (len(existing), CASE_PREFIX)
            )

    found = search("query_by_prefix", filter=prefix)
    search("query_by_prefix_sorted", filter=prefix, sort="name.asc")
    search("query_closed", filter="%s+status:'closed'" % prefix)
    search("query_q", q=CASE_PREFIX)
    search("query_page_1", limit=1, offset=0, filter=prefix, sort="name.asc")
    search("query_page_2", limit=1, offset=1, filter=prefix, sort="name.asc")
    search("query_empty", filter="name:'ansible-dev-none-xyz'")
    search("query_bad_filter", filter="name:")
    search("query_bad_sort", filter=prefix, sort="nosuchfield.asc")

    def get_cases(**kwargs):
        # An alert ID has a hash of 64 characters, which test_fixtures_clean.py
        # treats as a token, so the alert records of the evidence are left out.
        response = falcon.get_cases(**kwargs)
        for case in resources(response):
            for part in ("evidence", "analysis_results"):
                alerts = (case.get(part) or {}).get("alerts")
                if alerts:
                    alerts["records"] = []
        return response

    ids = sorted(resources(found)) if not rec.dry_run else ["0" * 32, "1" * 32]
    rec.call("get_several", "get_cases", get_cases, body={"ids": ids})
    rec.call("get_missing", "get_cases", get_cases, body={"ids": ["f" * 32]})


# The fake alert ID that the case_write fixtures hold instead of the real one.
FAKE_ALERT_ID = "fixture-cid:cwpp:fixture-aid:fixture-alert-1"
# The environment variable with the ID of the one alert that case_write adds
# as evidence (an alert of the test tenant). The alert status is not changed.
CASE_ALERT_ENV = "FALCON_CASE_ALERT_ID"


def replace_strings(data, old, new):
    """Return a copy of data with old replaced by new in every string."""
    if isinstance(data, dict):
        return {k: replace_strings(v, old, new) for k, v in data.items()}
    if isinstance(data, list):
        return [replace_strings(v, old, new) for v in data]
    if isinstance(data, str):
        return data.replace(old, new)
    return data


def record_case_write(rec, creds):
    """Record the CaseManagement write calls used by case.

    The API cannot delete a case. This makes at most two cases with the same
    name, ansible-dev-case-unit-<timestamp>, and closes each of them in the
    finally path; closed cases stay in the tenant. It adds one existing
    alert as evidence and does not change the alert. It sets no real
    assignee, so no user gets an email.

    The alert ID holds the CID and a hash of 64 characters, which
    test_fixtures_clean.py treats as a token, so each response gets
    FAKE_ALERT_ID instead of the real ID before it is saved.
    """
    import time

    from falconpy import Alerts, CaseManagement

    falcon = CaseManagement(**creds)
    name = "ansible-dev-case-unit-%s" % time.strftime("%Y%m%d%H%M%S")
    name_filter = "name:'%s'" % name
    missing_id = "00000000-0000-0000-0000-000000000000"
    made = []
    closed = set()

    if rec.cleanup_only:
        return

    alert_id = "cwpp:alert"
    if not rec.dry_run:
        if not os.environ.get(CASE_ALERT_ENV):
            raise SystemExit("case_write: set %s to the ID of a test alert." % CASE_ALERT_ENV)
        alert_filter = "id:'%s'" % os.environ[CASE_ALERT_ENV]
        alert_ids = resources(Alerts(**creds).query_alerts_v2(filter=alert_filter))
        if len(alert_ids) != 1:
            raise SystemExit("case_write: found %d alert(s) for the evidence, need 1." % len(alert_ids))
        alert_id = alert_ids[0]
    alert_hash = alert_id.rsplit(":", 1)[-1]

    def fake_alert(func):
        def call(**kwargs):
            response = func(**kwargs)
            if rec.dry_run:
                return response
            response = replace_strings(response, alert_id, FAKE_ALERT_ID)
            return replace_strings(response, alert_hash, "fixture-alert-hash")
        return call

    def search(case):
        return rec.call(case, "query_case_ids", falcon.query_case_ids, filter=name_filter, limit=100, offset=0)

    def wait_for(count):
        # The name search does not see a new case for about 20 seconds.
        deadline = time.time() + 60
        while not rec.dry_run and time.time() < deadline:
            if len(resources(falcon.query_case_ids(filter=name_filter, limit=100))) >= count:
                return
            time.sleep(5)
        if not rec.dry_run:
            raise SystemExit("case_write: the name search did not find %d case(s) in 60 s." % count)

    def get(case, ids):
        return rec.call(case, "get_cases", fake_alert(falcon.get_cases), body={"ids": ids})

    def version(case_id):
        if rec.dry_run:
            return 1
        return resources(falcon.get_cases(body={"ids": [case_id]}))[0]["version"]

    def update(case, case_id, fields, expected=None):
        return rec.call(
            case, "update_case_fields", fake_alert(falcon.update_case_fields),
            body={
                "id": case_id,
                "expected_version": version(case_id) if expected is None else expected,
                "fields": fields,
            },
        )

    def new_id(response):
        found = resources(response)
        if found:
            made.append(found[0]["id"])
            return found[0]["id"]
        return "00000000-0000-0000-0000-00000000000%d" % (len(made) + 1)

    try:
        search("query_name_none")
        case_id = new_id(rec.call(
            "create", "create_case", fake_alert(falcon.create_case),
            body={
                "name": name, "description": "Unit fixture case", "severity": 30,
                "tags": ["ansible-dev-t1"], "evidence": {"alerts": [{"id": alert_id}]},
            },
        ))
        get("get_created", [case_id])
        wait_for(1)
        search("query_name_one")

        update("update_description", case_id, {"description": "Unit fixture case updated"})
        get("get_after_description", [case_id])
        update("update_several", case_id, {"status": "in_progress", "severity": 50})
        get("get_after_several", [case_id])
        rec.call(
            "add_tags", "add_case_tags", fake_alert(falcon.add_case_tags),
            body={"id": case_id, "tags": ["ansible-dev-t2"]},
        )
        get("get_after_add_tags", [case_id])
        rec.call(
            "delete_tag", "delete_case_tags", fake_alert(falcon.delete_case_tags), id=case_id, tag="ansible-dev-t1"
        )
        get("get_after_delete_tag", [case_id])
        update("update_unassign", case_id, {"remove_user_assignment": True})
        get("get_after_unassign", [case_id])
        update("update_conflict", case_id, {"severity": 60}, expected=version(case_id) + 5)
        update("update_missing", missing_id, {"severity": 60}, expected=1)
        update("update_bad_assignee", case_id, {"assigned_to_user_uuid": missing_id})
        get("get_missing", [missing_id])

        # The second case has the same name, no tags and no alerts.
        dup_id = new_id(rec.call(
            "create_plain", "create_case", fake_alert(falcon.create_case),
            body={"name": name, "description": "Unit fixture case", "severity": 30},
        ))
        get("get_plain", [dup_id])
        rec.call(
            "add_alerts", "add_case_alert_evidence", fake_alert(falcon.add_case_alert_evidence),
            body={"id": dup_id, "alerts": [{"id": alert_id}]},
        )
        get("get_after_add_alerts", [dup_id])
        wait_for(2)
        search("query_name_two")
        get("get_two", sorted([case_id, dup_id]))

        update("update_close", case_id, {"status": "closed"})
        closed.add(case_id)
        get("get_after_close", [case_id])
    finally:
        for made_id in made:
            if made_id not in closed:
                falcon.update_case_fields(
                    body={"id": made_id, "expected_version": version(made_id), "fields": {"status": "closed"}}
                )
        for made_id in made:
            print("  case_write: made case %s, status %s" % (
                made_id, resources(falcon.get_cases(body={"ids": [made_id]}))[0]["status"]))


ALERT_FIELDS = (
    "composite_id", "id", "cid", "product", "type", "status", "severity", "severity_name",
    "show_in_ui", "created_timestamp", "updated_timestamp",
)


def record_alerts(rec, creds):
    """Record the Alerts calls used by alert_info.

    Read-only. Each alert keeps only a few fields, so the fixtures stay small
    and hold no host or user data.
    """
    from falconpy import Alerts

    falcon = Alerts(**creds)
    combined = keep_fields(falcon.get_alerts_combined, ALERT_FIELDS)
    get_alerts = keep_fields(falcon.get_alerts_v2, ALERT_FIELDS)
    search = {"filter": "product:'epp'", "sort": "created_timestamp.asc"}

    page1 = rec.call("combined_page1", "get_alerts_combined", combined, limit=2, **search)
    after = (((page1.get("body") or {}).get("meta") or {}).get("pagination") or {}).get("after")
    page2 = rec.call("combined_page2", "get_alerts_combined", combined, limit=2, after=after, **search)
    ids = [a["composite_id"] for a in resources(page1) + resources(page2)] or ["x:ind:x:0"]
    rec.call(
        "combined_last", "get_alerts_combined", combined,
        filter="composite_id:'%s'" % ids[0], limit=2,
    )
    rec.call(
        "combined_empty", "get_alerts_combined", combined,
        filter="product:'%s-missing'" % PREFIX, limit=2,
    )
    rec.call("combined_bad_filter", "get_alerts_combined", combined, filter="status:", limit=2)
    cid = ids[0].split(":", 1)[0]
    missing_id = "%s:ind:%s:0-0-0" % (cid, "f" * 32)
    rec.call("get_several", "get_alerts_v2", get_alerts, composite_ids=ids[:3])
    rec.call("get_one_missing", "get_alerts_v2", get_alerts, composite_ids=[ids[0], missing_id])
    rec.call(
        "get_bad_cid", "get_alerts_v2", get_alerts,
        composite_ids=["%s:ind:%s:0-0-0" % ("f" * 32, "f" * 32)],
    )


ALERT_WRITE_FIELDS = (
    "composite_id", "status", "resolution", "tags", "assigned_to_uuid", "assigned_to_uid",
    "assigned_to_name", "show_in_ui", "comments",
)


def record_alert_write(rec, creds):
    """Record the Alerts calls used by alert.

    The API cannot create alerts, so this writes to the two test alerts in
    FALCON_TEST_ALERT_IDS (the same variable as the alert integration target),
    and puts back their status, tags, resolution, assignee and show_in_ui at
    the end. A comment cannot be removed, so the recorder adds one comment only.
    The assign cases reuse the assignee of an alert that is already assigned.
    """
    import datetime
    import uuid
    from falconpy import Alerts

    falcon = Alerts(**creds)

    def hide_names(func):
        # The assignee name is a person name, so the fixture keeps a fixed text.
        def call(**kwargs):
            response = func(**kwargs)
            for item in resources(response):
                if isinstance(item, dict) and item.get("assigned_to_name"):
                    item["assigned_to_name"] = "fixture-user"
            return response
        return call

    get_alerts = hide_names(keep_fields(falcon.get_alerts_v2, ALERT_WRITE_FIELDS))
    if rec.dry_run:
        ids = ["x:ind:x:1", "x:ind:x:2"]
    else:
        ids = sorted({i.strip() for i in os.environ.get("FALCON_TEST_ALERT_IDS", "").split(",") if i.strip()})
        if len(ids) != 2:
            raise SystemExit(
                "alert_write: set FALCON_TEST_ALERT_IDS to the composite IDs of 2 test alerts "
                "that the recording may change (found %d)" % len(ids)
            )
        found = resources(falcon.get_alerts_v2(composite_ids=ids))
        if len(found) != 2:
            raise SystemExit("alert_write: FALCON_TEST_ALERT_IDS must name 2 alerts that exist (found %d)" % len(found))
    if rec.cleanup_only:
        return

    def state():
        body = falcon.get_alerts_v2(composite_ids=ids)["body"]
        return {a["composite_id"]: {k: a.get(k) for k in ALERT_WRITE_FIELDS} for a in body.get("resources") or []}

    def summary(states):
        # Print no assignee name or email, only whether the alert has one.
        return [
            {"status": v["status"], "resolution": v["resolution"], "tags": v["tags"],
             "assigned": bool(v["assigned_to_uuid"] or v["assigned_to_name"]),
             "show_in_ui": v["show_in_ui"], "comments": len(v["comments"] or [])}
            for _key, v in sorted(states.items())
        ]

    def update(case, actions, target=None):
        return rec.call(case, "update_alerts_v3", falcon.update_alerts_v3,
                        composite_ids=target or ids, action_parameters=actions)

    def get(case, target=None):
        return rec.call(case, "get_alerts_v2", get_alerts, composite_ids=target or ids)

    before = {} if rec.dry_run else state()
    print("  before: %s" % summary(before))
    assignee = {}
    if not rec.dry_run:
        assigned = [
            a for a in resources(falcon.get_alerts_combined(filter="assigned_to_uuid:*'*'", limit=50))
            if a.get("assigned_to_uuid") and a.get("assigned_to_uid")
        ]
        if assigned:
            assignee = {"uuid": assigned[0]["assigned_to_uuid"], "uid": assigned[0]["assigned_to_uid"]}
    tag = "%s-tag" % PREFIX
    first = before.get(ids[0], {})
    status = "reopened" if first.get("status") == "in_progress" else "in_progress"
    cid = ids[0].split(":", 1)[0]
    missing_id = "%s:ind:%s:0-0-0" % (cid, "f" * 32)
    try:
        get("get_before")
        get("get_one_missing", target=[ids[0], missing_id])
        update("update_status", [{"name": "update_status", "value": status}])
        get("get_after_status")
        update("update_tags", [{"name": "add_tag", "value": "true_positive"}, {"name": "add_tag", "value": tag}])
        get("get_after_tags")
        update("update_resolution_change", [{"name": "add_tag", "value": "false_positive"}])
        get("get_after_resolution_change")
        update("update_remove_tags", [{"name": "remove_tag", "value": "false_positive"}, {"name": "remove_tag", "value": tag}])
        get("get_after_remove_tags")
        if assignee or rec.dry_run:
            update("update_assign_uuid", [{"name": "assign_to_uuid", "value": assignee.get("uuid", "x")}])
            get("get_after_assign_uuid")
            update("update_unassign", [{"name": "unassign", "value": ""}])
            get("get_after_unassign")
            update("update_assign_user_id", [{"name": "assign_to_user_id", "value": assignee.get("uid", "x")}])
            get("get_after_assign_user_id")
        flip = "true" if first.get("show_in_ui") is False else "false"
        update("update_show_in_ui", [{"name": "show_in_ui", "value": flip}])
        get("get_after_show_in_ui")
        # The dots keep the text under 40 characters of one run, which test_fixtures_clean.py rejects.
        text = "%s-comment-%s" % (PREFIX, datetime.datetime.now(datetime.timezone.utc).strftime("%Y.%m.%dT%H%M%SZ"))
        update("update_comment", [{"name": "append_comment", "value": text}], target=[ids[0]])
        update("update_unknown_uuid", [{"name": "assign_to_uuid", "value": str(uuid.uuid4())}])
    finally:
        if not rec.dry_run:
            now = state()
            for cid_, old in before.items():
                cur = now.get(cid_, {})
                actions = [{"name": "update_status", "value": old["status"]}]
                for t in set(cur.get("tags") or []) - set(old.get("tags") or []):
                    actions.append({"name": "remove_tag", "value": t})
                for t in set(old.get("tags") or []) - set(cur.get("tags") or []):
                    actions.append({"name": "add_tag", "value": t})
                if old.get("assigned_to_uuid"):
                    if cur.get("assigned_to_uuid") != old["assigned_to_uuid"]:
                        actions.append({"name": "assign_to_uuid", "value": old["assigned_to_uuid"]})
                elif any(cur.get(k) for k in ("assigned_to_uuid", "assigned_to_uid", "assigned_to_name")):
                    actions.append({"name": "unassign", "value": ""})
                actions.append({"name": "show_in_ui", "value": "true" if old.get("show_in_ui") else "false"})
                falcon.update_alerts_v3(composite_ids=[cid_], action_parameters=actions)
            after = state()
            same = all(
                {k: v for k, v in after[i].items() if k != "comments"} == {k: v for k, v in before[i].items() if k != "comments"}
                for i in before
            )
            print("  restored: %s" % same)
            print("  after: %s" % summary(after))


def record_response_policy(rec, creds):
    """Record the ResponsePolicies calls used by response_policy and response_policy_info.

    The searches use the kwargs of the module: filter and sort only when set,
    offset=None and limit=5000. Each filter matches only the fixture policies.
    """
    from falconpy import HostGroup, ResponsePolicies

    falcon = ResponsePolicies(**creds)
    groups = HostGroup(**creds)
    shared = "%s-shared" % PREFIX
    mixed = "%s-Mixed-Case" % PREFIX
    created_names = [(shared, "Linux"), (shared, "Windows"), (mixed, "Linux")]
    missing_id = "f" * 32

    def fixture_policies():
        # name:*'x*' finds nothing when the value has a "-", so use ~ and check the prefix here.
        found = resources(falcon.query_combined_policies(filter="name:~'%s'" % PREFIX, offset=None, limit=5000))
        return [p for p in found if p.get("name", "").casefold().startswith(PREFIX)]

    def cleanup():
        if rec.dry_run:
            return
        found = fixture_policies()
        enabled = [p["id"] for p in found if p.get("enabled")]
        if enabled:
            # The API does not delete an enabled policy.
            falcon.perform_policies_action(action_name="disable", ids=enabled)
        ids = [p["id"] for p in found]
        if ids:
            falcon.delete_policies(ids=ids)
        left = fixture_policies()
        if left:
            sys.stderr.write("warning: %d response policy fixture(s) were not deleted\n" % len(left))
        group_ids = [g["id"] for g in resources(groups.query_combined_host_groups(filter="name:*'%s-rp-*'" % PREFIX))]
        if group_ids:
            groups.delete_host_groups(ids=group_ids)

    def search(case, **kwargs):
        return rec.call(case, "query_combined_policies", falcon.query_combined_policies, offset=None, limit=5000, **kwargs)

    if rec.cleanup_only:
        cleanup()
        return

    cleanup()
    try:
        ids = []
        for name, platform in created_names:
            if rec.dry_run:
                ids.append("0" * 32)
                continue
            response = falcon.create_policies(
                body={"resources": [{"name": name, "platform_name": platform, "description": "Fixture policy"}]}
            )
            ids.append(resources(response)[0]["id"])

        rec.call("get_one", "get_policies", falcon.get_policies, ids=[ids[0]])
        rec.call("get_several", "get_policies", falcon.get_policies, ids=[ids[0], ids[1]])
        rec.call("get_missing", "get_policies", falcon.get_policies, ids=[missing_id])
        rec.call("get_one_missing", "get_policies", falcon.get_policies, ids=[ids[0], missing_id])
        rec.call("get_short_id", "get_policies", falcon.get_policies, ids=["abcdefg"])

        # name: shared, on Linux and Windows.
        search("query_by_name", filter="name:~'%s'" % shared)
        # name: shared, filter: platform_name:'Windows'.
        search("query_by_name_platform", filter="name:~'%s'+(platform_name:'Windows')" % shared)
        # name: the mixed-case name in another case.
        search("query_by_name_mixed_case", filter="name:~'%s'" % mixed.upper())
        # name: the prefix, which is only a part of each fixture name.
        search("query_by_name_partial", filter="name:~'%s'" % PREFIX)
        # name: a value with a quote and a backslash, escaped as the module does.
        search("query_by_name_quote", filter="name:~'%s-it\\'s\\\\x'" % PREFIX)
        # name: shared, filter: a platform with no fixture policy.
        search("query_by_name_missing", filter="name:~'%s'+(platform_name:'Mac')" % shared)
        # filter and sort.
        search("query_sorted", filter="name:~'%s'" % PREFIX, sort="name.asc")
        search("query_bad_filter", filter="name:'")

        # response_policy: the lifecycle of one more policy, with the kwargs of the module.
        crud = "%s-crud" % PREFIX

        def setting(setting_id):
            return [{"id": setting_id, "value": {"enabled": True}}]

        created = rec.call(
            "create", "create_policies", falcon.create_policies,
            body={"resources": [{
                "name": crud, "platform_name": "Linux", "description": "Fixture policy",
                "settings": setting("RealTimeFunctionality"),
            }]},
        )
        crud_id = "0" * 32 if rec.dry_run else resources(created)[0]["id"]
        created_windows = rec.call(
            "create_windows", "create_policies", falcon.create_policies,
            body={"resources": [{
                "name": crud, "platform_name": "Windows", "description": "Fixture policy",
                "settings": setting("FalconScripts"),
            }]},
        )
        windows_id = "0" * 32 if rec.dry_run else resources(created_windows)[0]["id"]
        rec.call("get_windows", "get_policies", falcon.get_policies, ids=[windows_id])
        rec.call(
            "query_by_exact_name", "query_combined_policies", falcon.query_combined_policies,
            filter="name:~'%s'+platform_name:'Linux'" % crud, limit=5000,
        )
        rec.call(
            "query_by_exact_name_missing", "query_combined_policies", falcon.query_combined_policies,
            filter="name:~'%s'+platform_name:'Mac'" % crud, limit=5000,
        )
        # A second policy with the name of the crud policy on the same platform.
        rec.call(
            "create_duplicate", "create_policies", falcon.create_policies,
            body={"resources": [{"name": crud, "platform_name": "Linux"}]},
        )
        rec.call(
            "update_missing", "update_policies", falcon.update_policies,
            body={"resources": [{"id": missing_id, "description": "x"}]},
        )
        rec.call(
            "update_description", "update_policies", falcon.update_policies,
            body={"resources": [{"id": crud_id, "description": "Updated fixture policy"}]},
        )
        rec.call(
            "update_settings", "update_policies", falcon.update_policies,
            body={"resources": [{"id": crud_id, "settings": setting("CustomScripts")}]},
        )
        rec.call(
            "update_both", "update_policies", falcon.update_policies,
            body={"resources": [{"id": crud_id, "description": "Fixture policy", "settings": setting("GetCommand")}]},
        )
        rec.call("get_updated", "get_policies", falcon.get_policies, ids=[crud_id])
        rec.call("enable", "perform_policies_action", falcon.perform_policies_action, action_name="enable", ids=[crud_id])
        rec.call("get_enabled", "get_policies", falcon.get_policies, ids=[crud_id])
        rec.call("delete_enabled", "delete_policies", falcon.delete_policies, ids=[crud_id])
        rec.call(
            "disable", "perform_policies_action", falcon.perform_policies_action, action_name="disable", ids=[crud_id]
        )
        rec.call("get_disabled", "get_policies", falcon.get_policies, ids=[crud_id])

        # response_policy host_groups: two new static groups, added to and removed from the crud policy.
        group_ids = ["1" * 32, "2" * 32]
        if not rec.dry_run:
            group_ids = [
                resources(groups.create_host_groups(name="%s-rp-%s" % (PREFIX, suffix), group_type="static"))[0]["id"]
                for suffix in ("a", "b")
            ]
        rec.call("hg_get_found", "get_host_groups", groups.get_host_groups, ids=group_ids)
        rec.call("hg_get_some_missing", "get_host_groups", groups.get_host_groups, ids=[group_ids[0], missing_id])
        rec.call("hg_get_all_missing", "get_host_groups", groups.get_host_groups, ids=[missing_id])
        rec.call("hg_get_bad_id", "get_host_groups", groups.get_host_groups, ids=["abcdefg"])
        # The host_groups name search: one group that exists and one that does not, in lowercase.
        rec.call(
            "hg_search_by_name", "query_combined_host_groups", groups.query_combined_host_groups,
            filter="name:['%s-rp-a','%s-rp-missing']" % (PREFIX, PREFIX), limit=500, offset=0,
        )
        rec.call(
            "add_groups", "perform_policies_action", falcon.perform_policies_action,
            action_name="add-host-group", ids=[crud_id],
            action_parameters=[{"name": "group_id", "value": g} for g in group_ids],
        )
        rec.call("get_with_groups", "get_policies", falcon.get_policies, ids=[crud_id])
        rec.call(
            "remove_group", "perform_policies_action", falcon.perform_policies_action,
            action_name="remove-host-group", ids=[crud_id],
            action_parameters=[{"name": "group_id", "value": group_ids[0]}],
        )
        rec.call("get_after_remove", "get_policies", falcon.get_policies, ids=[crud_id])
        rec.call(
            "add_groups_missing_policy", "perform_policies_action", falcon.perform_policies_action,
            action_name="add-host-group", ids=[missing_id],
            action_parameters=[{"name": "group_id", "value": group_ids[0]}],
        )
        rec.call("delete", "delete_policies", falcon.delete_policies, ids=[crud_id])
    finally:
        cleanup()


def record_ml_exclusion(rec, creds):
    """Record the MLExclusions calls used by ml_exclusion_info and ml_exclusion.

    The exclusions apply only to one static host group with no hosts, and
    their values are under a test-only folder. The searches use the kwargs of
    the module: filter and sort only when set, offset=None and limit=500.
    """
    from falconpy import HostGroup, MLExclusions

    falcon = MLExclusions(**creds)
    groups = HostGroup(**creds)
    folder = "/tmp/%s-mle" % PREFIX
    created = [
        ("%s/a/*" % folder, ["blocking"]),
        ("%s/B/*" % folder, ["blocking", "extraction"]),
        ("%s/c/**" % folder, ["extraction"]),
    ]
    missing_id = "f" * 32
    match_all = "value:*'*%s-mle*'" % PREFIX

    def fixture_ids():
        return (falcon.query_exclusions(filter=match_all, offset=None, limit=500).get("body") or {}).get(
            "resources"
        ) or []

    def cleanup():
        if rec.dry_run:
            return
        ids = fixture_ids()
        if ids:
            falcon.delete_exclusions(ids=ids, comment="Fixture cleanup")
        left = fixture_ids()
        if left:
            sys.stderr.write("warning: %d ML exclusion fixture(s) were not deleted\n" % len(left))
        group_ids = [g["id"] for g in resources(groups.query_combined_host_groups(filter="name:*'%s-mle-*'" % PREFIX))]
        if group_ids:
            groups.delete_host_groups(ids=group_ids)

    def search(case, **kwargs):
        return rec.call(case, "query_exclusions", falcon.query_exclusions, offset=None, limit=500, **kwargs)

    if rec.cleanup_only:
        cleanup()
        return

    cleanup()
    try:
        group_id = "1" * 32
        if not rec.dry_run:
            group_id = resources(groups.create_host_groups(name="%s-mle-hg" % PREFIX, group_type="static"))[0]["id"]
        ids = []
        for value, excluded_from in created:
            if rec.dry_run:
                ids.append("0" * 32)
                continue
            response = falcon.create_exclusions(body={
                "value": value, "excluded_from": excluded_from, "groups": [group_id],
                "comment": "Fixture exclusion",
            })
            ids.append(resources(response)[0]["id"])

        rec.call("get_one", "get_exclusions", falcon.get_exclusions, ids=[ids[0]])
        rec.call("get_several", "get_exclusions", falcon.get_exclusions, ids=list(ids))
        rec.call("get_missing", "get_exclusions", falcon.get_exclusions, ids=[missing_id])
        rec.call("get_one_missing", "get_exclusions", falcon.get_exclusions, ids=[ids[0], missing_id])

        # value: the a/* exclusion.
        search("query_by_value", filter="value:'%s'" % created[0][0])
        # value: a/*, filter: applied_globally:false, in the form of the module.
        search("query_by_value_filter", filter="value:'%s'+(applied_globally:false)" % created[0][0])
        # value: a folder with no fixture exclusion.
        search("query_by_value_missing", filter="value:'%s/none/*'" % folder)
        # filter and sort.
        sorted_ids = resources(search("query_filter_sorted", filter=match_all, sort="value.asc"))
        if rec.dry_run:
            sorted_ids = list(ids)
        rec.call("get_sorted", "get_exclusions", falcon.get_exclusions, ids=sorted_ids)
        search("query_bad_filter", filter="value:'")

        # A Windows value with a backslash and a quote, made after the other
        # cases so that their fake IDs do not move. The cleanup filter finds it:
        # the prefix text has no backslash.
        windows = "C:\\%s-mle\\it's\\*" % PREFIX
        if rec.dry_run:
            windows_id = "2" * 32
        else:
            windows_id = resources(falcon.create_exclusions(body={
                "value": windows, "excluded_from": ["blocking"], "groups": [group_id],
                "comment": "Fixture exclusion",
            }))[0]["id"]
        # value: the Windows value, escaped as the module does.
        search("query_by_value_windows", filter="value:'%s'" % windows.replace("\\", "\\\\").replace("'", "\\'"))
        rec.call("get_windows", "get_exclusions", falcon.get_exclusions, ids=[windows_id])
        # An exclusion deleted between the search and the get.
        rec.call("get_windows_deleted", "get_exclusions", falcon.get_exclusions, ids=[windows_id, missing_id])

        # ml_exclusion cases, after the info cases so that their fake IDs do
        # not move. Every create names a test group, except crud_create_global,
        # which crud_delete_global deletes in the same run.
        group2_id = "3" * 32
        if not rec.dry_run:
            group2_id = resources(groups.create_host_groups(name="%s-mle-hg2" % PREFIX, group_type="static"))[0]["id"]
        crud_value = "%s/crud/*" % folder
        crud_body = {"value": crud_value, "excluded_from": ["blocking"], "groups": [group_id], "comment": "Fixture"}
        created_crud = rec.call("crud_create", "create_exclusions", falcon.create_exclusions, body=crud_body)
        crud_id = "4" * 32 if rec.dry_run else resources(created_crud)[0]["id"]
        rec.call("crud_create_duplicate", "create_exclusions", falcon.create_exclusions, body=dict(crud_body))
        rec.call("crud_create_missing_group", "create_exclusions", falcon.create_exclusions, body={
            "value": "%s/nogroup/*" % folder, "excluded_from": ["blocking"], "groups": [missing_id],
        })

        def update(case, **fields):
            body = {"id": crud_id}
            body.update(fields)
            return rec.call(case, "update_exclusions", falcon.update_exclusions, body=body)

        update("crud_update_excluded_from", excluded_from=["blocking", "extraction"])
        update("crud_update_groups", groups=[group_id, group2_id])
        update("crud_update_groups_purge", groups=[group2_id])
        # Global only for the next case: crud_update_from_global sets a test group again.
        update("crud_update_global", groups=["all"])
        update("crud_update_from_global", groups=[group_id])
        crud2_value = "%s/crud2/*" % folder
        update("crud_update_value", value=crud2_value)
        # The value of the a/* exclusion of the info cases.
        update("crud_update_value_clash", value=created[0][0])
        rec.call("crud_update_missing", "update_exclusions", falcon.update_exclusions, body={
            "id": missing_id, "value": "%s/m/*" % folder,
        })
        rec.call("crud_get_after", "get_exclusions", falcon.get_exclusions, ids=[crud_id])
        # find_by_value() of the module sends only filter and limit.
        rec.call(
            "crud_query_by_value", "query_exclusions", falcon.query_exclusions,
            filter="value:'%s'" % crud2_value, limit=500,
        )
        rec.call("crud_delete", "delete_exclusions", falcon.delete_exclusions, ids=[crud_id], comment="Fixture delete")
        rec.call("crud_delete_missing", "delete_exclusions", falcon.delete_exclusions, ids=[missing_id])

        created_global = rec.call("crud_create_global", "create_exclusions", falcon.create_exclusions, body={
            "value": "%s/global/*" % folder, "excluded_from": ["blocking"], "groups": ["all"],
        })
        global_id = "5" * 32 if rec.dry_run else resources(created_global)[0]["id"]
        rec.call("crud_delete_global", "delete_exclusions", falcon.delete_exclusions, ids=[global_id])
    finally:
        cleanup()


def record_sensor_visibility_exclusion(rec, creds):
    """Record the SensorVisibilityExclusions calls of sensor_visibility_exclusion(_info).

    The exclusions apply only to one static host group with no hosts, and
    their values are under a test-only folder. The searches use the kwargs of
    the module: filter and sort only when set, offset=None and limit=500.
    """
    from falconpy import HostGroup, SensorVisibilityExclusions

    falcon = SensorVisibilityExclusions(**creds)
    groups = HostGroup(**creds)
    folder = "/tmp/%s-sve" % PREFIX
    created = ["%s/a/*" % folder, "%s/B/*" % folder, "%s/c/**" % folder]
    missing_id = "f" * 32
    match_all = "value:*'*%s-sve*'" % PREFIX

    def fixture_ids():
        return (falcon.query_exclusions(filter=match_all, offset=None, limit=500).get("body") or {}).get(
            "resources"
        ) or []

    def cleanup():
        if rec.dry_run:
            return
        ids = fixture_ids()
        if ids:
            falcon.delete_exclusions(ids=ids, comment="Fixture cleanup")
        left = fixture_ids()
        if left:
            sys.stderr.write("warning: %d sensor visibility exclusion fixture(s) were not deleted\n" % len(left))
        group_ids = [g["id"] for g in resources(groups.query_combined_host_groups(filter="name:*'%s-sve-*'" % PREFIX))]
        if group_ids:
            groups.delete_host_groups(ids=group_ids)

    def search(case, **kwargs):
        return rec.call(case, "query_exclusions", falcon.query_exclusions, offset=None, limit=500, **kwargs)

    def create(value, group_id):
        return resources(falcon.create_exclusions(body={
            "value": value, "groups": [group_id], "comment": "Fixture exclusion",
        }))[0]["id"]

    if rec.cleanup_only:
        cleanup()
        return

    cleanup()
    try:
        group_id = "1" * 32
        if not rec.dry_run:
            group_id = resources(groups.create_host_groups(name="%s-sve-hg" % PREFIX, group_type="static"))[0]["id"]
        ids = []
        for value in created:
            ids.append("0" * 32 if rec.dry_run else create(value, group_id))

        rec.call("get_one", "get_exclusions", falcon.get_exclusions, ids=[ids[0]])
        rec.call("get_several", "get_exclusions", falcon.get_exclusions, ids=list(ids))
        rec.call("get_missing", "get_exclusions", falcon.get_exclusions, ids=[missing_id])
        rec.call("get_one_missing", "get_exclusions", falcon.get_exclusions, ids=[ids[0], missing_id])

        # value: the a/* exclusion.
        search("query_by_value", filter="value:'%s'" % created[0])
        # value: a/*, filter: applied_globally:false, in the form of the module.
        search("query_by_value_filter", filter="value:'%s'+(applied_globally:false)" % created[0])
        # value: a folder with no fixture exclusion.
        search("query_by_value_missing", filter="value:'%s/none/*'" % folder)
        # filter and sort.
        sorted_ids = resources(search("query_filter_sorted", filter=match_all, sort="value.asc"))
        if rec.dry_run:
            sorted_ids = list(ids)
        rec.call("get_sorted", "get_exclusions", falcon.get_exclusions, ids=sorted_ids)
        search("query_bad_filter", filter="value:'")

        # A Windows value with a backslash and a quote, made after the other
        # cases so that their fake IDs do not move. The cleanup filter finds it:
        # the prefix text has no backslash.
        windows = "C:\\%s-sve\\it's\\*" % PREFIX
        windows_id = "2" * 32 if rec.dry_run else create(windows, group_id)
        # value: the Windows value, escaped as the module does.
        search("query_by_value_windows", filter="value:'%s'" % windows.replace("\\", "\\\\").replace("'", "\\'"))
        rec.call("get_windows", "get_exclusions", falcon.get_exclusions, ids=[windows_id])
        # An exclusion deleted between the search and the get.
        rec.call("get_windows_deleted", "get_exclusions", falcon.get_exclusions, ids=[windows_id, missing_id])

        # sensor_visibility_exclusion cases, after the info cases so that their
        # fake IDs do not move. Every create names a test group, except
        # crud_create_global, which crud_delete_global deletes in the next call.
        group2_id = "3" * 32
        if not rec.dry_run:
            group2_id = resources(groups.create_host_groups(name="%s-sve-hg2" % PREFIX, group_type="static"))[0]["id"]
        crud_value = "%s/crud/*" % folder
        crud_body = {"value": crud_value, "groups": [group_id], "comment": "Fixture"}
        created_crud = rec.call("crud_create", "create_exclusions", falcon.create_exclusions, body=crud_body)
        crud_id = "4" * 32 if rec.dry_run else resources(created_crud)[0]["id"]
        rec.call("crud_create_duplicate", "create_exclusions", falcon.create_exclusions, body=dict(crud_body))
        rec.call("crud_create_missing_group", "create_exclusions", falcon.create_exclusions, body={
            "value": "%s/nogroup/*" % folder, "groups": [missing_id],
        })
        rec.call("crud_create_descendant", "create_exclusions", falcon.create_exclusions, body={
            "value": "%s/desc/*" % folder, "groups": [group_id], "is_descendant_process": True,
        })

        def update(case, **fields):
            body = {"id": crud_id}
            body.update(fields)
            return rec.call(case, "update_exclusions", falcon.update_exclusions, body=body)

        crud2_value = "%s/crud2/*" % folder
        update("crud_update_value", value=crud2_value)
        update("crud_update_descendant_on", is_descendant_process=True)
        # The exclusion with the flag on: the current state of the no-change and flag-off cases.
        rec.call("crud_get_descendant", "get_exclusions", falcon.get_exclusions, ids=[crud_id])
        update("crud_update_descendant_off", is_descendant_process=False)
        update("crud_update_groups", groups=[group_id, group2_id])
        update("crud_update_groups_purge", groups=[group2_id])
        # Global only for the next case: crud_update_from_global sets a test group again.
        update("crud_update_global", groups=["all"])
        update("crud_update_from_global", groups=[group_id])
        # The value of the a/* exclusion of the info cases.
        update("crud_update_value_clash", value=created[0])
        rec.call("crud_update_missing", "update_exclusions", falcon.update_exclusions, body={
            "id": missing_id, "value": "%s/m/*" % folder,
        })
        rec.call("crud_get_after", "get_exclusions", falcon.get_exclusions, ids=[crud_id])
        # find_by_value() of the module sends only filter and limit.
        rec.call(
            "crud_query_by_value", "query_exclusions", falcon.query_exclusions,
            filter="value:'%s'" % crud2_value, limit=500,
        )
        rec.call("crud_delete", "delete_exclusions", falcon.delete_exclusions, ids=[crud_id], comment="Fixture delete")
        rec.call("crud_delete_missing", "delete_exclusions", falcon.delete_exclusions, ids=[missing_id])

        created_global = rec.call("crud_create_global", "create_exclusions", falcon.create_exclusions, body={
            "value": "%s/global/*" % folder, "groups": ["all"],
        })
        global_id = "5" * 32 if rec.dry_run else resources(created_global)[0]["id"]
        rec.call("crud_delete_global", "delete_exclusions", falcon.delete_exclusions, ids=[global_id])
    finally:
        cleanup()


def record_ioa_exclusion(rec, creds):
    """Record the IOAExclusions v2 calls of ioa_exclusion_info and ioa_exclusion.

    The exclusions apply only to static host groups with no hosts, and
    their regexes match only test-only paths and command lines. The searches
    use the kwargs of the module: filter and sort only when set, offset=None
    and limit=500.
    """
    from falconpy import HostGroup, IOAExclusions

    falcon = IOAExclusions(**creds)
    groups = HostGroup(**creds)
    prefix = "%s-ioae" % PREFIX
    group_name = "%s-hg" % prefix
    group2_name = "%s-hg2" % prefix
    missing_id = "f" * 32
    # The ~ filter matches all the words of the prefix, in any case and order.
    match_all = "name:~'%s'" % prefix

    def fixture_ids():
        # The ~ search can find tenant exclusions with the same words, so it
        # only gives candidates; keep the names that start with the prefix.
        candidates = resources(falcon.query_ss_exclusions(filter=match_all, offset=None, limit=500))
        if not candidates:
            return []
        found = resources(falcon.get_ss_exclusion_rules_v2(ids=candidates))
        return [item["id"] for item in found if (item.get("name") or "").startswith(prefix + "-")]

    def group_ids():
        return [
            g["id"]
            for name in (group_name, group2_name)
            for g in resources(groups.query_combined_host_groups(filter="name:'%s'" % name))
        ]

    def cleanup():
        if rec.dry_run:
            return
        # The exclusions name the group, so delete them first.
        ids = fixture_ids()
        if ids:
            falcon.delete_ss_exclusions(ids=ids, comment="Fixture cleanup")
        left = fixture_ids()
        if left:
            sys.stderr.write("warning: %d IOA exclusion fixture(s) were not deleted\n" % len(left))
        found = group_ids()
        if found:
            groups.delete_host_groups(ids=found)
        if group_ids():
            sys.stderr.write("warning: the IOA exclusion fixture host group was not deleted\n")

    def search(case, **kwargs):
        return rec.call(case, "query_ss_exclusions", falcon.query_ss_exclusions, offset=None, limit=500, **kwargs)

    def get(case, ids):
        return rec.call(case, "get_ss_exclusion_rules_v2", falcon.get_ss_exclusion_rules_v2, ids=ids)

    def create(name, part, group_id, **extra):
        body = {
            "name": name,
            "pattern_id": "30113",
            "ifn_regex": ".*/tmp/%s/%s" % (prefix, part),
            "cl_regex": ".*%s-%s.*" % (prefix, part),
            "host_groups": [group_id],
            "comment": "Fixture exclusion",
        }
        body.update(extra)
        return resources(falcon.create_ss_exclusions(body={"exclusions": [body]}))[0]["id"]

    if rec.cleanup_only:
        cleanup()
        return

    cleanup()
    try:
        group_id = "1" * 32
        if not rec.dry_run:
            group_id = resources(groups.create_host_groups(name=group_name, group_type="static"))[0]["id"]
        specs = [
            ("%s-alpha" % prefix, "a", {"description": "Fixture description"}),
            # The same words as the next name, in another case and order.
            ("%s-Beta-Gamma" % prefix, "b", {}),
            ("%s-gamma-beta" % prefix, "c", {}),
            # Two exclusions with the same name.
            ("%s-same" % prefix, "d1", {}),
            ("%s-same" % prefix, "d2", {}),
            ("%s-parents" % prefix, "e", {
                # Short parts: a string of 40 or more characters fails test_fixtures_clean.py.
                "parent_ifn_regex": ".*/tmp/%s/ep" % prefix,
                "parent_cl_regex": ".*%s-ep.*" % prefix,
                "grandparent_ifn_regex": ".*/tmp/%s/eg" % prefix,
                "grandparent_cl_regex": ".*%s-eg.*" % prefix,
            }),
        ]
        ids = []
        for name, part, extra in specs:
            ids.append("0" * 32 if rec.dry_run else create(name, part, group_id, **extra))
        alpha_id, beta_id, gamma_id, same1_id, same2_id, parents_id = ids

        get("get_one", [alpha_id])
        get("get_several", [alpha_id, beta_id, parents_id])
        get("get_missing", [missing_id])
        get("get_one_missing", [alpha_id, missing_id])
        # The module sends lower case IDs; this shows what the API does with upper case.
        get("get_upper", [alpha_id.upper()])

        # No filter: every exclusion of the tenant; only the IDs are kept.
        search("query_all")
        search("query_by_name", filter="name:~'%s-alpha'" % prefix)
        found = resources(search("query_by_name_words", filter="name:~'%s-Beta-Gamma'" % prefix))
        get("get_name_words", found if not rec.dry_run else [beta_id, gamma_id])
        found = resources(search("query_by_name_same", filter="name:~'%s-same'" % prefix))
        get("get_name_same", found if not rec.dry_run else [same1_id, same2_id])
        search("query_by_pattern", filter="pattern_id:'30113'")
        search(
            "query_name_pattern_filter",
            filter="name:~'%s-alpha'+pattern_id:'30113'+(description:~'fixture')" % prefix,
        )
        found = resources(search("query_sorted_asc", filter=match_all, sort="name.asc"))
        get("get_sorted_asc", found if not rec.dry_run else list(ids))
        found = resources(search("query_sorted_desc", filter=match_all, sort="name.desc"))
        get("get_sorted_desc", found if not rec.dry_run else list(ids))
        search("query_empty", filter="name:~'%s-none'" % prefix)
        search("query_bad_filter", filter="name:'x")
        # An exclusion deleted between the search and the get.
        get("get_deleted", [parents_id, missing_id])

        # ioa_exclusion cases, after the info cases so that their fake IDs do
        # not move. Every create names a test group, except crud_create_global,
        # which crud_delete_global deletes in the next call. Short parts keep
        # each regex under 40 characters.
        group2_id = "3" * 32
        if not rec.dry_run:
            group2_id = resources(groups.create_host_groups(name=group2_name, group_type="static"))[0]["id"]
        crud_name = "%s-crud-c" % prefix

        def crud_body(name, part, host_groups, **extra):
            body = {
                "name": name,
                "pattern_id": "30113",
                "ifn_regex": ".*/tmp/%s/%s" % (prefix, part),
                "cl_regex": ".*%s-%s.*" % (prefix, part),
                "host_groups": host_groups,
            }
            body.update(extra)
            return {"exclusions": [body]}

        def crud_create(case, *args, **extra):
            return rec.call(case, "create_ss_exclusions", falcon.create_ss_exclusions, body=crud_body(*args, **extra))

        created_crud = crud_create(
            "crud_create", crud_name, "c", [group_id], description="Fixture description", comment="Fixture",
        )
        crud_id = "4" * 32 if rec.dry_run else resources(created_crud)[0]["id"]
        crud_create("crud_create_bad_pattern", "%s-crud-p" % prefix, "p", [group_id], pattern_id="99999999")
        crud_create("crud_create_missing_group", "%s-crud-m" % prefix, "m", [missing_id])
        # find_by_name() of the module reads every page: offset=None, then the count read.
        rec.call(
            "crud_query_by_name", "query_ss_exclusions", falcon.query_ss_exclusions,
            filter="name:~'%s'" % crud_name, offset=None, limit=500,
        )
        get("crud_get", [crud_id])

        def update(case, **fields):
            body = {"id": crud_id}
            body.update(fields)
            return rec.call(case, "update_ss_exclusions", falcon.update_ss_exclusions, body={"exclusions": [body]})

        ancestors = {
            "parent_ifn_regex": ".*/tmp/%s/cp" % prefix,
            "parent_cl_regex": ".*%s-cp.*" % prefix,
            "grandparent_ifn_regex": ".*/tmp/%s/cg" % prefix,
            "grandparent_cl_regex": ".*%s-cg.*" % prefix,
        }
        update("crud_update_description", description="Updated description")
        update("crud_update_description_clear", description="")
        update("crud_update_ancestors", **ancestors)
        update("crud_update_ancestors_clear", **{field: "" for field in ancestors})
        update("crud_update_groups", host_groups=[group_id, group2_id])
        update("crud_update_groups_purge", host_groups=[group2_id])
        # Global only for the next case: crud_update_from_global sets a test group again.
        update("crud_update_global", host_groups=["all"])
        update("crud_update_from_global", host_groups=[group_id])
        update("crud_update_pattern", pattern_id="30220")
        update("crud_update_name", name="%s-crud-r" % prefix, comment="Fixture rename")
        # After the other updates, so that their responses keep the first regexes.
        update("crud_update_regex", ifn_regex=".*/tmp/%s/cr" % prefix, cl_regex=".*%s-cr.*" % prefix)
        rec.call("crud_update_missing", "update_ss_exclusions", falcon.update_ss_exclusions, body={
            "exclusions": [{"id": missing_id, "description": "Missing"}],
        })
        get("crud_get_after", [crud_id])
        rec.call(
            "crud_delete", "delete_ss_exclusions", falcon.delete_ss_exclusions, ids=[crud_id], comment="Fixture delete",
        )
        rec.call("crud_delete_missing", "delete_ss_exclusions", falcon.delete_ss_exclusions, ids=[missing_id])

        created_global = crud_create("crud_create_global", "%s-crud-g" % prefix, "g", ["all"])
        global_id = "5" * 32 if rec.dry_run else resources(created_global)[0]["id"]
        rec.call("crud_delete_global", "delete_ss_exclusions", falcon.delete_ss_exclusions, ids=[global_id])

        # Two exclusions with the same name: the find of the module fails.
        same_name = "%s-crud-s" % prefix
        crud_create("crud_create_same", same_name, "s1", [group_id])
        crud_create("crud_create_same2", same_name, "s2", [group_id])
        found = resources(rec.call(
            "crud_query_by_name_same", "query_ss_exclusions", falcon.query_ss_exclusions,
            filter="name:~'%s'" % same_name, offset=None, limit=500,
        ))
        get("crud_get_name_same", found if not rec.dry_run else ["6" * 32, "7" * 32])
    finally:
        cleanup()


def record_certificate_exclusion(rec, creds):
    """Record the CertificateBasedExclusions calls of certificate_exclusion_info and certificate_exclusion.

    The exclusions apply only to static host groups with no hosts, and their
    certificates are fake. The searches use the kwargs of the module: filter
    and sort only when set, offset=None and limit=100.
    """
    import hashlib

    from falconpy import CertificateBasedExclusions, HostGroup

    falcon = CertificateBasedExclusions(**creds)
    groups = HostGroup(**creds)
    prefix = "%s-cbe" % PREFIX
    group_name = "%s-hg" % prefix
    group2_name = "%s-hg2" % prefix
    missing_id = "f" * 32
    match_all = "name:*'%s-*'" % prefix

    def fixture_ids():
        # A wildcard can match tenant exclusions, so keep only the names that
        # start with the prefix.
        candidates = resources(falcon.query_certificates(filter=match_all, offset=None, limit=100))
        if not candidates:
            return []
        found = resources(falcon.get_exclusions(ids=candidates))
        return [item["id"] for item in found if (item.get("name") or "").startswith(prefix + "-")]

    def group_ids():
        return [
            g["id"]
            for name in (group_name, group2_name)
            for g in resources(groups.query_combined_host_groups(filter="name:'%s'" % name))
        ]

    def cleanup():
        if rec.dry_run:
            return
        # The exclusions name the groups, so delete them first.
        ids = fixture_ids()
        if ids:
            falcon.delete_exclusions(ids=ids, comment="Fixture cleanup")
        left = fixture_ids()
        if left:
            sys.stderr.write("warning: %d certificate exclusion fixture(s) were not deleted\n" % len(left))
        found = group_ids()
        if found:
            groups.delete_host_groups(ids=found)
        if group_ids():
            sys.stderr.write("warning: a certificate exclusion fixture host group was not deleted\n")

    def search(case, **kwargs):
        return rec.call(case, "query_certificates", falcon.query_certificates, offset=None, limit=100, **kwargs)

    def without_thumbprints(method):
        # A string of 40 or more characters fails test_fixtures_clean.py.
        def call(**kwargs):
            response = method(**kwargs)
            for item in response.get("body", {}).get("resources") or []:
                (item.get("certificate") or {}).pop("thumbprint", None)
            return response

        return call

    get_without_thumbprints = without_thumbprints(falcon.get_exclusions)

    def get(case, ids):
        return rec.call(case, "get_exclusions", get_without_thumbprints, ids=ids)

    def create(name, part, group_id, **extra):
        digest = hashlib.sha1(part.encode("utf-8")).hexdigest()
        body = {
            "name": name,
            "status": "enabled",
            "host_groups": [group_id],
            "certificate": {
                "issuer": "CN=%s-ca" % prefix,
                "subject": "CN=%s-%s" % (prefix, part),
                "serial": digest[:16],
                # The API takes only a 40 character SHA1; get() drops it from the fixtures.
                "thumbprint": digest,
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_to": "2027-01-01T00:00:00Z",
            },
        }
        body.update(extra)
        response = falcon.create_exclusions(body={"exclusions": [body]})
        created = resources(response)
        if not created:
            raise RuntimeError("create %s: HTTP %s %s" % (
                part, response.get("status_code"), response.get("body", {}).get("errors"),
            ))
        return created[0]["id"]

    if rec.cleanup_only:
        cleanup()
        return

    cleanup()
    try:
        group_id = "1" * 32
        if not rec.dry_run:
            group_id = resources(groups.create_host_groups(name=group_name, group_type="static"))[0]["id"]
        special = "%s-it's\\x" % prefix
        specs = [
            ("%s-alpha" % prefix, "a", {"description": "Fixture description", "comment": "Fixture comment"}),
            # The same name as the next one in another case.
            ("%s-Beta" % prefix, "b1", {"status": "disabled"}),
            ("%s-beta" % prefix, "b2", {}),
            # Two exclusions with the same name.
            ("%s-same" % prefix, "d1", {}),
            ("%s-same" % prefix, "d2", {}),
            (special, "s", {}),
        ]
        ids = []
        for name, part, extra in specs:
            ids.append("0" * 32 if rec.dry_run else create(name, part, group_id, **extra))
        alpha_id, upper_beta_id, beta_id, same1_id, same2_id, special_id = ids

        get("get_one", [alpha_id])
        get("get_several", [alpha_id, beta_id, special_id])
        get("get_missing", [missing_id])
        get("get_one_missing", [alpha_id, missing_id])
        # The module sends lower case IDs; this shows what the API does with upper case.
        get("get_upper", [alpha_id.upper()])

        # No filter: every exclusion of the tenant; only the IDs are kept.
        search("query_all")
        search("query_by_name", filter="name:'%s-alpha'" % prefix)
        # The exact filter is case-sensitive: -Beta does not match.
        search("query_by_name_case", filter="name:'%s-beta'" % prefix)
        found = resources(search("query_by_name_same", filter="name:'%s-same'" % prefix))
        get("get_name_same", found if not rec.dry_run else [same1_id, same2_id])
        # The escape_fql_value form of the name: a backslash before ' and before \.
        escaped = special.replace("\\", "\\\\").replace("'", "\\'")
        found = resources(search("query_by_name_special", filter="name:'%s'" % escaped))
        get("get_name_special", found if not rec.dry_run else [special_id])
        search("query_name_filter", filter="name:'%s-alpha'+(status:'enabled')" % prefix)
        search("query_status_disabled", filter="%s+status:'disabled'" % match_all)
        found = resources(search("query_sorted_asc", filter=match_all, sort="name.asc"))
        get("get_sorted_asc", found if not rec.dry_run else list(ids))
        found = resources(search("query_sorted_desc", filter=match_all, sort="name.desc"))
        get("get_sorted_desc", found if not rec.dry_run else list(ids))
        search("query_empty", filter="name:'%s-none'" % prefix)
        search("query_bad_filter", filter="name:'x")
        # An exclusion deleted between the search and the get.
        get("get_deleted", [upper_beta_id, missing_id])

        # certificate_exclusion cases, after the info cases so that their fake
        # IDs do not move. Every create names a test group, except
        # crud_create_global, which crud_delete_global deletes in the next call.
        group2_id = "3" * 32
        if not rec.dry_run:
            group2_id = resources(groups.create_host_groups(name=group2_name, group_type="static"))[0]["id"]
        crud_name = "%s-crud-c" % prefix

        def certificate(part):
            digest = hashlib.sha1(part.encode("utf-8")).hexdigest()
            return {
                "issuer": "CN=%s-ca" % prefix,
                "subject": "CN=%s-%s" % (prefix, part),
                "serial": digest[:16],
                "thumbprint": digest,
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_to": "2027-01-01T00:00:00Z",
            }

        create_call = without_thumbprints(falcon.create_exclusions)
        update_call = without_thumbprints(falcon.update_exclusions)
        delete_call = without_thumbprints(falcon.delete_exclusions)

        def crud_create(case, name, part, **extra):
            body = {"name": name, "status": "enabled", "certificate": certificate(part)}
            body.update(extra)
            return rec.call(case, "create_exclusions", create_call, body={"exclusions": [body]})

        def crud_search(case, name):
            # find_by_key() of the module: one page of an exact filter.
            return rec.call(
                case, "query_certificates", falcon.query_certificates, filter="name:'%s'" % name, limit=100,
            )

        created_crud = crud_create(
            "crud_create", crud_name, "c", host_groups=[group_id],
            description="Fixture description", comment="Fixture",
        )
        crud_id = "4" * 32 if rec.dry_run else resources(created_crud)[0]["id"]
        crud_create("crud_create_missing_group", "%s-crud-m" % prefix, "m", host_groups=[missing_id])
        bad = certificate("p")
        bad["thumbprint"] = "abc123"
        rec.call("crud_create_bad_thumbprint", "create_exclusions", create_call, body={"exclusions": [{
            "name": "%s-crud-p" % prefix, "status": "enabled", "certificate": bad, "host_groups": [group_id],
        }]})
        crud_search("crud_query_by_name", crud_name)
        get("crud_get", [crud_id])

        def update(case, object_id=None, **fields):
            body = {"id": object_id or crud_id}
            body.update(fields)
            return rec.call(case, "update_exclusions", update_call, body={"exclusions": [body]})

        update("crud_update_description", description="Updated description")
        update("crud_update_description_clear", description="")
        update("crud_update_status", status="disabled")
        update("crud_update_name", name="%s-crud-r" % prefix, comment="Fixture rename")
        new_certificate = certificate("cr")
        new_certificate.update(
            issuer="CN=%s-ca2" % prefix, valid_from="2026-02-01T00:00:00Z", valid_to="2027-02-01T00:00:00Z",
        )
        update("crud_update_certificate", certificate=new_certificate)
        update("crud_update_groups", host_groups=[group_id, group2_id])
        update("crud_update_groups_purge", host_groups=[group2_id])
        # Global only for the next case: crud_update_from_global sets a test group again.
        update("crud_update_global", applied_globally=True, host_groups=[])
        update("crud_update_from_global", applied_globally=False, host_groups=[group_id])
        update("crud_update_missing", object_id=missing_id, description="Missing")
        # A host group deleted after the exclusion named it: what does the API
        # answer when an update sends its ID back?
        if not rec.dry_run:
            groups.delete_host_groups(ids=[group2_id])
        update("crud_update_stale_group", host_groups=[group_id, group2_id])
        get("crud_get_after", [crud_id])
        rec.call("crud_delete", "delete_exclusions", delete_call, ids=[crud_id], comment="Fixture delete")
        rec.call("crud_delete_missing", "delete_exclusions", delete_call, ids=[crud_id])

        created_global = crud_create("crud_create_global", "%s-crud-g" % prefix, "g", applied_globally=True)
        global_id = "5" * 32 if rec.dry_run else resources(created_global)[0]["id"]
        rec.call("crud_delete_global", "delete_exclusions", delete_call, ids=[global_id])

        # Two exclusions with the same name: the find of the module fails.
        same_name = "%s-crud-s" % prefix
        crud_create("crud_create_same", same_name, "s1", host_groups=[group_id])
        crud_create("crud_create_same2", same_name, "s2", host_groups=[group_id])
        found = resources(crud_search("crud_query_by_name_same", same_name))
        get("crud_get_name_same", found if not rec.dry_run else ["6" * 32, "7" * 32])
    finally:
        cleanup()


RTR_SESSION_FIELDS = ("session_id", "created_at", "pwd", "offline_queued", "existing_aid_sessions")
# A fixed rc marker, so that the tests can parse the recorded stdout.
RTR_MARKER = "__ANSIBLE_RTR_RC_0123456789abcdef__="
RTR_DIR = "/tmp/%s-dir" % PREFIX
RTR_PUT_NAME = "%s-put" % PREFIX


def load_rtr_utils():
    """Load plugins/plugin_utils/rtr.py by path; it needs only the standard library."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "rtr_utils", COLLECTION_ROOT / "plugins" / "plugin_utils" / "rtr.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def until_complete(admin, limit=120):
    """Wrap check_admin_command_status so that it polls until the command is complete.

    It follows sequence_id as the plugin does and returns the last response.
    """
    import time

    def call(cloud_request_id, sequence_id):
        deadline = time.time() + limit
        while True:
            response = admin.check_admin_command_status(cloud_request_id=cloud_request_id, sequence_id=sequence_id)
            part = (resources(response) or [{}])[0]
            if response.get("status_code") != 200 or part.get("complete") or time.time() > deadline:
                return response
            if part.get("sequence_id") not in (None, sequence_id):
                sequence_id = part["sequence_id"]
                continue
            time.sleep(0.5)

    return call


def record_rtr(rec, creds):
    """Record the RTR calls used by the rtr connection plugin.

    This is the only recorder that runs commands on a host. It runs only on the
    host that --rtr-device-id names, uses only PREFIX names and /tmp/PREFIX-*
    paths, runs harmless commands (echo, printf, sleep, mkdir, rm of its own
    files), and deletes its put-file and files at the end.
    """
    import time

    from falconpy import Hosts, RealTimeResponse, RealTimeResponseAdmin

    device_id = rec.rtr_device_id
    if not device_id:
        print("  rtr: needs --rtr-device-id <AID of a test host that you own>; no host calls are made.")
        if not rec.dry_run:
            return
    rtr_utils = load_rtr_utils()
    # A dry run makes no service objects; rec.call() does not call func then.
    rtr = admin = hosts = None
    if not rec.dry_run:
        rtr = RealTimeResponse(**creds)
        admin = RealTimeResponseAdmin(auth_object=rtr.auth_object)
        hosts = Hosts(auth_object=rtr.auth_object)
    session = {"id": ""}
    poll = until_complete(admin) if admin else None
    init = keep_fields(rtr.init_session, RTR_SESSION_FIELDS) if rtr else None
    if not rec.dry_run:
        # The Linux fixtures MUST NOT come from a Windows host; record_rtr_windows records that one.
        if rtr_platform(rtr, device_id) == "Windows":
            print("  rtr: %s is a Windows host; record it with the rtr_windows service. Nothing recorded." % device_id)
            return

    def submit(base_command, command_string):
        """Submit a command that is not saved, and return its cloud_request_id."""
        if rec.dry_run:
            print("  rtr/(not saved) <- execute_admin_command(%s)" % base_command)
            return "0" * 32
        response = admin.execute_admin_command(
            base_command=base_command, command_string=command_string,
            session_id=session["id"], persist=False,
        )
        return (resources(response) or [{}])[0].get("cloud_request_id", "")

    def run(base_command, command_string):
        """Run a command that is not saved and wait for it."""
        crid = submit(base_command, command_string)
        if not rec.dry_run:
            poll(cloud_request_id=crid, sequence_id=0)

    def raw(body):
        return "runscript -Raw=```" + rtr_utils.wrap_script(body, RTR_MARKER) + "``` -Timeout=30"

    def put_file_ids():
        listed = admin.list_put_files(filter="name:'%s'" % RTR_PUT_NAME)
        return resources(listed)

    def cleanup():
        if rec.dry_run:
            return
        if not session["id"]:
            opened = rtr.init_session(device_id=device_id, queue_offline=False)
            session["id"] = (resources(opened) or [{}])[0].get("session_id", "")
        run("cd", "cd /")
        run("runscript", raw("rm -f %s/*; rmdir %s 2>/dev/null; true" % (RTR_DIR, RTR_DIR)))
        ids = put_file_ids()
        if ids:
            admin.delete_put_files(ids=ids)

    if rec.cleanup_only:
        cleanup()
        return

    cleanup()
    try:
        # Sessions
        opened = rec.call("init_session", "init_session", init, device_id=device_id, queue_offline=False)
        session["id"] = (resources(opened) or [{"session_id": ""}])[0].get("session_id", session["id"])
        rec.call("init_session_missing", "init_session", init, device_id="f" * 32, queue_offline=False)

        # runscript: one complete result with stdout, stderr and the rc marker
        body = "mkdir -p %s && echo out && echo err >&2 && exit 3" % RTR_DIR
        submitted = rec.call(
            "runscript_submit", "execute_admin_command", admin.execute_admin_command if admin else None,
            base_command="runscript", command_string=raw(body), session_id=session["id"], persist=False,
        )
        crid = (resources(submitted) or [{"cloud_request_id": "0" * 32}])[0]["cloud_request_id"]
        rec.call(
            "runscript_complete", "check_admin_command_status", poll, cloud_request_id=crid, sequence_id=0,
        )

        # runscript: output in parts. Each first response of a kind is saved in order.
        crid = submit("runscript", raw("echo first; sleep 3; echo second"))
        seq = 0
        saved = set()
        deadline = time.time() + 120
        while not rec.dry_run and time.time() < deadline:
            response = admin.check_admin_command_status(cloud_request_id=crid, sequence_id=seq)
            part = (resources(response) or [{}])[0]
            if part.get("complete"):
                rec.cases.append("parts_complete")
                rec.save("parts_complete", "check_admin_command_status", response)
                break
            if part.get("sequence_id") not in (None, seq):
                if "parts_next" not in saved:
                    saved.add("parts_next")
                    rec.cases.append("parts_next")
                    rec.save("parts_next", "check_admin_command_status", response)
                seq = part["sequence_id"]
                continue
            if "parts_waiting" not in saved:
                saved.add("parts_waiting")
                rec.cases.append("parts_waiting")
                rec.save("parts_waiting", "check_admin_command_status", response)
            time.sleep(0.5)
        if rec.dry_run:
            # The loop above does not run in a dry run. List its cases, so that --only accepts them.
            for case in ("parts_waiting", "parts_next", "parts_complete"):
                rec.call(case, "check_admin_command_status", None, cloud_request_id=crid, sequence_id=seq)

        # runscript: the RTR timeout of the script
        crid = submit("runscript", "runscript -Raw=```sleep 5``` -Timeout=2")
        rec.call("timeout_complete", "check_admin_command_status", poll, cloud_request_id=crid, sequence_id=0)

        # A stray backtick is refused before anything runs.
        rec.call(
            "runscript_backtick", "execute_admin_command", admin.execute_admin_command if admin else None,
            base_command="runscript", command_string="runscript -Raw=```echo a``` `",
            session_id=session["id"], persist=False,
        )

        # Put-files
        content = b"ansible unit fixture\n"
        rec.call(
            "create_put_files", "create_put_files", admin.create_put_files if admin else None,
            files=[("file", (RTR_PUT_NAME, content, "application/octet-stream"))], name=RTR_PUT_NAME,
            description="Ansible crowdstrike.falcon.rtr transfer",
            comments_for_audit_log="Ansible crowdstrike.falcon.rtr put_file",
        )
        listed = rec.call(
            "list_put_files", "list_put_files", admin.list_put_files if admin else None,
            filter="name:'%s'" % RTR_PUT_NAME,
        )
        rec.call(
            "list_put_files_missing", "list_put_files", admin.list_put_files if admin else None,
            filter="name:'%s-missing'" % PREFIX,
        )

        # cd and put
        for case, path in (("cd_missing", "/tmp/%s-missing" % PREFIX), ("cd_dir", RTR_DIR)):
            crid = submit("cd", "cd %s" % path)
            rec.call(case + "_complete", "check_admin_command_status", poll, cloud_request_id=crid, sequence_id=0)
        for case in ("put", "put_exists"):
            crid = submit("put", "put %s" % RTR_PUT_NAME)
            rec.call(case + "_complete", "check_admin_command_status", poll, cloud_request_id=crid, sequence_id=0)
        crid = submit("cd", "cd /")
        rec.call("cd_root_complete", "check_admin_command_status", poll, cloud_request_id=crid, sequence_id=0)

        rec.call(
            "delete_put_files", "delete_put_files", admin.delete_put_files if admin else None,
            ids=resources(listed) or ["0" * 32],
        )

        # Hosts: the name lookup of the plugin. The host name comes from the API.
        details = keep_fields(hosts.get_device_details, HOST_FIELDS) if hosts else None
        found = rec.call("device_details", "get_device_details", details, ids=[device_id])
        hostname = (resources(found) or [{"hostname": "%s-host" % PREFIX}])[0].get("hostname") or ""
        rec.call(
            "query_by_name", "query_devices_by_filter", hosts.query_devices_by_filter if hosts else None,
            filter="hostname:'%s'" % hostname, limit=100,
        )
        rec.call(
            "query_by_name_missing", "query_devices_by_filter", hosts.query_devices_by_filter if hosts else None,
            filter="hostname:'%s-missing'" % PREFIX, limit=100,
        )
        # Added after the cases above, so that their fake IDs stay the same.
        rec.call(
            "query_by_name_bad_filter", "query_devices_by_filter", hosts.query_devices_by_filter if hosts else None,
            filter="hostname:'", limit=100,
        )
        rec.call("device_details_missing", "get_device_details", details, ids=["f" * 32])
        rec.call(
            "status_missing", "check_admin_command_status",
            admin.check_admin_command_status if admin else None,
            cloud_request_id="ffffffff-ffff-ffff-ffff-ffffffffffff", sequence_id=0,
        )

        # fetch: the scripts of RTRSession.fetch on a 5 byte file
        src = "%s/fetch" % RTR_DIR
        run("runscript", raw("mkdir -p %s && printf hello > %s" % (RTR_DIR, src)))
        fetch_scripts = (
            ("fetch_missing", "test -f /tmp/%s-missing || exit 1\nwc -c < /tmp/%s-missing" % (PREFIX, PREFIX)),
            ("fetch_size", "test -f %s || exit 1\nwc -c < %s" % (src, src)),
            ("fetch_read", "test -f %s || exit 1\nbase64 < %s | tr -d '\\n'" % (src, src)),
        ) + tuple(
            (
                "fetch_part%d" % part,
                "test -f %s || exit 1\ndd if=%s bs=1048576 skip=%d count=1 2>/dev/null | base64 | tr -d '\\n'"
                % (src, src, part),
            )
            for part in (1,)
        )
        for case, body in fetch_scripts:
            crid = submit("runscript", raw(body))
            rec.call(case + "_complete", "check_admin_command_status", poll, cloud_request_id=crid, sequence_id=0)
    finally:
        cleanup()
    rec.call("delete_session", "delete_session", rtr.delete_session if rtr else None, session_id=session["id"])


def rtr_platform(rtr, device_id):
    """Return the platform that init_session reports for the host, or None."""
    opened = rtr.init_session(device_id=device_id, queue_offline=False)
    return (resources(opened) or [{}])[0].get("platform")


RTR_WIN_SESSION_FIELDS = RTR_SESSION_FIELDS + ("platform",)
RTR_WIN_DIR = "C:\\Windows\\Temp\\%s-dir" % PREFIX
RTR_WIN_PUT_NAME = "%s-win-put" % PREFIX


def record_rtr_windows(rec, creds):
    """Record the RTR calls of the rtr connection plugin on a Windows host.

    It runs only on the host that --rtr-device-id names, and only when
    init_session reports the platform Windows. The scripts come from the
    PowerShell builders of plugins/plugin_utils/rtr.py, so the recorded output
    is what the plugin parses. It runs harmless commands (Write-Output, exit
    codes, New-Item and Remove-Item of its own files), uses only PREFIX names
    and C:\\Windows\\Temp\\PREFIX-* paths, and deletes its put-file and files
    at the end.
    """
    from falconpy import RealTimeResponse, RealTimeResponseAdmin

    device_id = rec.rtr_device_id
    if not device_id:
        print("  rtr_windows: needs --rtr-device-id <AID of a Windows test host that you own>; no host calls are made.")
        if not rec.dry_run:
            return
    rtr_utils = load_rtr_utils()
    rtr = admin = None
    if not rec.dry_run:
        rtr = RealTimeResponse(**creds)
        admin = RealTimeResponseAdmin(auth_object=rtr.auth_object)
        platform = rtr_platform(rtr, device_id)
        if platform != "Windows":
            print("  rtr_windows: %s is not a Windows host (platform %s). Nothing recorded." % (device_id, platform))
            return
    session = {"id": ""}
    poll = until_complete(admin) if admin else None
    init = keep_fields(rtr.init_session, RTR_WIN_SESSION_FIELDS) if rtr else None

    def submit(base_command, command_string):
        """Submit a command that is not saved, and return its cloud_request_id."""
        if rec.dry_run:
            print("  rtr_windows/(not saved) <- execute_admin_command(%s)" % base_command)
            return "0" * 32
        response = admin.execute_admin_command(
            base_command=base_command, command_string=command_string,
            session_id=session["id"], persist=False,
        )
        return (resources(response) or [{}])[0].get("cloud_request_id", "")

    def run(base_command, command_string):
        """Run a command that is not saved and wait for it."""
        crid = submit(base_command, command_string)
        if not rec.dry_run:
            poll(cloud_request_id=crid, sequence_id=0)

    def runscript(script):
        return "runscript -Raw=```" + script + "``` -Timeout=30"

    def wrapped(body):
        """A body wrapped as RTRSession.run_with_rc wraps it on Windows."""
        return runscript(rtr_utils.ps_wrap(body, RTR_MARKER))

    def record(case, base_command, command_string):
        crid = submit(base_command, command_string)
        rec.call(case + "_complete", "check_admin_command_status", poll, cloud_request_id=crid, sequence_id=0)

    def put_file_ids():
        listed = admin.list_put_files(filter="name:'%s'" % RTR_WIN_PUT_NAME)
        return resources(listed)

    def cleanup():
        if rec.dry_run:
            return
        if not session["id"]:
            opened = rtr.init_session(device_id=device_id, queue_offline=False)
            session["id"] = (resources(opened) or [{}])[0].get("session_id", "")
        run("cd", "cd C:\\")
        run("runscript", wrapped(
            "if (Test-Path -LiteralPath (%s)) { Remove-Item -LiteralPath (%s) -Recurse -Force }"
            % (rtr_utils.ps_text(RTR_WIN_DIR), rtr_utils.ps_text(RTR_WIN_DIR))
        ))
        ids = put_file_ids()
        if ids:
            admin.delete_put_files(ids=ids)

    if rec.cleanup_only:
        cleanup()
        return

    cleanup()
    try:
        opened = rec.call("init_session", "init_session", init, device_id=device_id, queue_offline=False)
        session["id"] = (resources(opened) or [{"session_id": ""}])[0].get("session_id", session["id"])

        # exec_command with no stdin: rc 3, stdout and stderr apart
        # At exit the child host writes a CLIXML progress record to stderr. Its base64
        # in the marker line is one long opaque string, so these commands end with
        # [Environment]::Exit, which skips that record.
        script = rtr_utils.ps_exec_script(
            "[Console]::Out.WriteLine('out'); [Console]::Error.WriteLine('err'); [Environment]::Exit(3)", RTR_MARKER
        )
        submitted = rec.call(
            "runscript_submit", "execute_admin_command", admin.execute_admin_command if admin else None,
            base_command="runscript", command_string=runscript(script), session_id=session["id"], persist=False,
        )
        crid = (resources(submitted) or [{"cloud_request_id": "0" * 32}])[0]["cloud_request_id"]
        rec.call("exec_complete", "check_admin_command_status", poll, cloud_request_id=crid, sequence_id=0)

        stdin_cmd = "[Console]::Out.WriteLine('in=' + (@($input) -join ',')); [Environment]::Exit(0)"
        record("exec_inline", "runscript", runscript(rtr_utils.ps_exec_script(stdin_cmd, RTR_MARKER, stdin_data=b"a\nb\n")))
        # The CLIXML stderr of a child that writes an error record. Its base64 in a
        # marker line is one long opaque string, so this script prints it as text.
        child = base64.b64encode((rtr_utils.PS_UTF8_PREFIX + "Write-Error 'boom'").encode("utf-16-le")).decode("ascii")
        record("clixml_text", "runscript", runscript(
            "$__psi = New-Object System.Diagnostics.ProcessStartInfo\n"
            "$__psi.FileName = Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\powershell.exe'\n"
            "$__psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand %s'\n"
            "$__psi.UseShellExecute = $false; $__psi.CreateNoWindow = $true\n"
            "$__psi.RedirectStandardInput = $true; $__psi.RedirectStandardError = $true\n"
            "$__p = [System.Diagnostics.Process]::Start($__psi); $__p.StandardInput.Close()\n"
            "$__e = $__p.StandardError.ReadToEnd(); $__p.WaitForExit()\n"
            "Write-Output $__e" % child
        ))
        record("win_temp", "runscript", wrapped("$__o = [IO.Path]::GetFullPath($env:TEMP)"))

        # An error record that escapes a plain runscript: RTR drops the stdout before it.
        record("runscript_error", "runscript", runscript("Write-Output out\nWrite-Error err"))
        # The RTR timeout of the script
        record("timeout", "runscript", "runscript -Raw=```Start-Sleep 25``` -Timeout=10")

        # Put-files
        content = b"a\nb\n"
        rec.call(
            "create_put_files", "create_put_files", admin.create_put_files if admin else None,
            files=[("file", (RTR_WIN_PUT_NAME, content, "application/octet-stream"))], name=RTR_WIN_PUT_NAME,
            description="Ansible crowdstrike.falcon.rtr transfer",
            comments_for_audit_log="Ansible crowdstrike.falcon.rtr put_file",
        )
        listed = rec.call(
            "list_put_files", "list_put_files", admin.list_put_files if admin else None,
            filter="name:'%s'" % RTR_WIN_PUT_NAME,
        )

        # cd, the stage folder, put, cd C:\
        record("cd_missing", "cd", "cd C:\\Windows\\Temp\\%s-missing" % PREFIX)
        record("mkdir", "runscript", wrapped(
            "$null = New-Item -ItemType Directory -Force -Path (%s)" % rtr_utils.ps_text(RTR_WIN_DIR)
        ))
        record("cd_dir", "cd", "cd %s" % RTR_WIN_DIR)
        record("put", "put", "put %s" % RTR_WIN_PUT_NAME)
        record("put_exists", "put", "put %s" % RTR_WIN_PUT_NAME)
        record("cd_root", "cd", "cd C:\\")

        rec.call(
            "delete_put_files", "delete_put_files", admin.delete_put_files if admin else None,
            ids=resources(listed) or ["0" * 32],
        )

        # exec_command with stdin from the put-file; the script removes the file.
        stdin_path = RTR_WIN_DIR + "\\" + RTR_WIN_PUT_NAME
        record("exec_file", "runscript", runscript(rtr_utils.ps_exec_script(stdin_cmd, RTR_MARKER, stdin_path=stdin_path)))

        # put_inline, the move of an upload, and fetch: the bodies of RTRSession on Windows
        inline = RTR_WIN_DIR + "\\inline"
        src = RTR_WIN_DIR + "\\fetch"
        record("put_inline", "runscript", wrapped(
            "$__p = %s\n" % rtr_utils.ps_text(inline)
            + "[IO.File]::WriteAllBytes($__p + '.rtrtmp', [Convert]::FromBase64String('%s'))\n" % rtr_utils.b64(b"hello")
            + "Move-Item -LiteralPath ($__p + '.rtrtmp') -Destination $__p -Force"
        ))
        record("move", "runscript", wrapped(
            "Move-Item -LiteralPath (%s) -Destination (%s) -Force" % (rtr_utils.ps_text(inline), rtr_utils.ps_text(src))
        ))

        def size_body(path):
            return (
                "$__p = %s\n" % rtr_utils.ps_text(path)
                + "if (-not (Test-Path -LiteralPath $__p -PathType Leaf)) { $__rc = 1 }"
                + " else { $__o = [string](Get-Item -LiteralPath $__p).Length }"
            )

        record("fetch_missing", "runscript", wrapped(size_body("C:\\Windows\\Temp\\%s-missing" % PREFIX)))
        record("fetch_size", "runscript", wrapped(size_body(src)))
        record("fetch_read", "runscript", wrapped(rtr_utils.ps_fetch_part_body(src, 0, 5)))
    finally:
        cleanup()
    rec.call("delete_session", "delete_session", rtr.delete_session if rtr else None, session_id=session["id"])


PRECEDENCE_FIELDS = ("id", "cid", "name", "platform_name", "enabled")


def fake_policy_names(func, names):
    """Wrap a policy search so that the names of the tenant's own policies are fake.

    A policy name that the tenant chose is tenant data. names maps each real
    name to its fake name, so one name gets the same fake name in every call.
    """

    def call(**kwargs):
        response = func(**kwargs)
        for item in resources(response):
            name = item.get("name") if isinstance(item, dict) else None
            if name and name != "platform_default" and not name.startswith(PREFIX):
                item["name"] = names.setdefault(name, "tenant-policy-%d" % (len(names) + 1))
        return response

    return call


def record_precedence(rec, creds):
    """Record the calls of the *_policy_precedence modules, on Linux.

    For each policy type the recorder makes two disabled policies with no host
    groups, so no host gets a new policy. Every set call keeps the tenant's own
    policies in their current relative order and moves only those two
    policies. cleanup() deletes them and sets the order of the start again.

    The set calls change a tenant-wide setting, so the recorder runs only
    with FALCON_TEST_PRECEDENCE=1 (the same flag as the precedence integration
    target). Run it between tests/integration/precedence_guard.py snapshot and
    restore.
    """
    from falconpy import PreventionPolicy, ResponsePolicies, SensorUpdatePolicy

    if not rec.dry_run and os.environ.get("FALCON_TEST_PRECEDENCE") != "1":
        raise SystemExit(
            "precedence: set FALCON_TEST_PRECEDENCE=1 to record it. The recording changes the "
            "tenant-wide policy precedence, so run it only on a test tenant, between "
            "tests/integration/precedence_guard.py snapshot and restore"
        )

    platform = "Linux"
    missing_id = "f" * 32
    # Each kind: (case prefix, service, search method, create method).
    kinds = [
        ("prevention", PreventionPolicy(**creds), "query_combined_policies", "create_policies"),
        ("sensor_update", SensorUpdatePolicy(**creds), "query_combined_policies_v2", "create_policies_v2"),
        ("response", ResponsePolicies(**creds), "query_combined_policies", "create_policies"),
    ]
    short = {"prevention": "pp", "sensor_update": "sup", "response": "rp"}
    search_kwargs = {"filter": "platform_name:'%s'" % platform, "sort": "precedence.asc", "offset": 0, "limit": 5000}
    fixture_prefix = "%s-prec-" % PREFIX
    # The order of each kind at the start, read before any change.
    original = {}
    # One map for the run, so a tenant policy keeps its fake name in every fixture.
    fake_names = {}

    def order(falcon, query):
        found = resources(getattr(falcon, query)(**search_kwargs))
        return [p["id"] for p in found if p.get("name") != "platform_default"]

    def fixture_policies(falcon, query):
        # name:*'x*' finds nothing when the value has a "-", so use ~ and check the prefix here.
        found = resources(getattr(falcon, query)(filter="name:~'%s'" % fixture_prefix, offset=0, limit=5000))
        return [p["id"] for p in found if (p.get("name") or "").startswith(fixture_prefix)]

    def cleanup():
        if rec.dry_run:
            return
        for kind, falcon, query, _create in kinds:
            ids = fixture_policies(falcon, query)
            if ids:
                falcon.perform_policies_action(action_name="disable", ids=ids)
                falcon.delete_policies(ids=ids)
            left = fixture_policies(falcon, query)
            if left:
                sys.stderr.write("warning: %d %s precedence fixture(s) were not deleted\n" % (len(left), kind))
            if kind in original:
                current = order(falcon, query)
                wanted = [i for i in original[kind] if i in current]
                wanted += [i for i in current if i not in wanted]
                if wanted and wanted != current:
                    falcon.set_policies_precedence(body={"ids": wanted, "platform_name": platform})
                if order(falcon, query) != original[kind]:
                    sys.stderr.write("warning: the %s precedence is not the order of the start\n" % kind)

    if rec.cleanup_only:
        cleanup()
        return

    cleanup()
    try:
        for kind, falcon, query, create in kinds:
            names = ["%s%s-a" % (fixture_prefix, short[kind]), "%s%s-b" % (fixture_prefix, short[kind])]
            if not rec.dry_run:
                original[kind] = order(falcon, query)
                for name in names:
                    made = getattr(falcon, create)(body={"resources": [{"name": name, "platform_name": platform}]})
                    if made.get("status_code") not in (200, 201):
                        # Without both fixture policies the set calls would record errors as successes.
                        raise SystemExit("error: could not create %s: %s" % (name, (made.get("body") or {}).get("errors")))
            search = fake_policy_names(keep_fields(getattr(falcon, query), PRECEDENCE_FIELDS), fake_names)
            before = rec.call("%s_query" % kind, query, search, **search_kwargs)
            rec.call("%s_query_page1" % kind, query, search, **dict(search_kwargs, limit=1))
            rec.call("%s_query_page2" % kind, query, search, **dict(search_kwargs, offset=1, limit=1))
            rec.call("%s_query_bad_filter" % kind, query, search, **dict(search_kwargs, filter="platform_name:'"))

            policies = resources(before)
            default_id = next((p["id"] for p in policies if p.get("name") == "platform_default"), "0" * 32)
            fixture = {p.get("name"): p["id"] for p in policies if p.get("name") in names}
            if not rec.dry_run and len(fixture) != 2:
                raise SystemExit("error: the %s search did not return both fixture policies" % kind)
            # A dry run makes no call, so it uses stand-in IDs.
            a, b = fixture.get(names[0], "1" * 32), fixture.get(names[1], "2" * 32)
            others = [p["id"] for p in policies if p.get("name") != "platform_default" and p["id"] not in (a, b)]
            # Only the two fixture policies move; the tenant's policies keep their relative order.
            current = others + [a, b]
            swapped = others + [b, a]

            setter = falcon.set_policies_precedence
            method = "set_policies_precedence"
            rec.call("%s_set" % kind, method, setter, body={"ids": swapped, "platform_name": platform})
            rec.call("%s_query_after_set" % kind, query, search, **search_kwargs)
            rec.call("%s_set_missing" % kind, method, setter, body={"ids": current + [missing_id], "platform_name": platform})
            rec.call("%s_set_default" % kind, method, setter, body={"ids": [default_id] + current, "platform_name": platform})
            rec.call("%s_restore" % kind, method, setter, body={"ids": current, "platform_name": platform})
    finally:
        cleanup()


def record_custom_ioc(rec, creds):
    """Record the IOC calls of custom_ioc_info.

    The IOCs apply only to one static host group with no hosts, and use
    reserved test values (example domains, documentation IP ranges, random
    hashes). Every search uses the kwargs of the module: filter and sort only
    when set, limit=500, and after from the second page on. The responses keep
    only the fixture IOCs, so no other IOC of the tenant is written.
    """
    import hashlib

    from falconpy import IOC, HostGroup

    falcon = IOC(**creds)
    groups = HostGroup(**creds)
    prefix = "%s-ioc-" % PREFIX
    marker = prefix + "src"
    group_name = prefix + "hg"
    cleanup_filter = "source:*'%s*'" % prefix
    missing_id = "f" * 64

    def own(response):
        # A search without a source filter also returns the other IOCs of the tenant.
        body = response.get("body") or {}
        if isinstance(body.get("resources"), list):
            body["resources"] = [
                item for item in body["resources"]
                if not isinstance(item, dict) or (item.get("source") or "").startswith(prefix)
            ]
            # Keep the counts of the page in step with the IOCs that are left,
            # so that the fixture holds no count of the other IOCs.
            pagination = (body.get("meta") or {}).get("pagination")
            if isinstance(pagination, dict):
                for key in ("total", "offset"):
                    if key in pagination:
                        pagination[key] = len(body["resources"])
        return response

    def combined(case, **kwargs):
        if rec.dry_run:
            return rec.call(case, "indicator_combined_v1", falcon.indicator_combined_v1, **kwargs)
        return rec.call(
            case, "indicator_combined_v1",
            lambda **kw: own(falcon.indicator_combined_v1(**kw)), **kwargs
        )

    def by_ids(case, ids):
        quoted = ",".join("'%s'" % i for i in ids)
        return combined(case, filter="id:[%s]" % quoted, limit=500)

    def fixture_ids():
        found = resources(falcon.indicator_combined_v1(filter=cleanup_filter, limit=500))
        return [i["id"] for i in found if (i.get("source") or "").startswith(prefix)]

    group2_name = prefix + "hg2"

    def group_ids():
        # The name filter can match other names; delete only the exact groups.
        found = []
        for name in (group_name, group2_name):
            found += [
                g["id"] for g in resources(groups.query_combined_host_groups(filter="name:'%s'" % name))
                if g.get("name") == name
            ]
        return found

    def cleanup():
        if rec.dry_run:
            return
        ids = fixture_ids()
        if ids:
            falcon.indicator_delete_v1(ids=ids, comment="Fixture cleanup")
        left = fixture_ids()
        if left:
            sys.stderr.write("warning: %d custom IOC fixture(s) were not deleted\n" % len(left))
        found = group_ids()
        if found:
            groups.delete_host_groups(ids=found)
        if group_ids():
            sys.stderr.write("warning: the custom IOC fixture host group was not deleted\n")

    if rec.cleanup_only:
        cleanup()
        return

    def random_hash(algorithm, first):
        # Keep the place of the hash in the value.asc sort of the recorded pages,
        # so that the fake IDs of the sort and page cases stay the same.
        while True:
            value = hashlib.new(algorithm, os.urandom(64)).hexdigest()  # nosec B324 - a random test IOC value
            if value[0] in first:
                return value.upper()

    sha256 = random_hash("sha256", "bcdef")
    md5 = random_hash("md5", "3456789")
    specs = [
        ("domain", prefix + "a.example", "detect", "informational", ["linux"]),
        ("domain", prefix + "B.test", "no_action", None, ["windows"]),
        ("ipv4", "198.51.100.21", "no_action", None, ["linux"]),
        ("ipv4", "203.0.113.21", "no_action", None, ["linux"]),
        ("ipv6", "2001:DB8:0:0::21", "no_action", None, ["linux"]),
        ("sha256", sha256, "detect", "low", ["windows"]),
        ("md5", md5, "detect", "low", ["windows"]),
    ]

    cleanup()
    try:
        group_id = "1" * 32
        if not rec.dry_run:
            group_id = resources(groups.create_host_groups(name=group_name, group_type="static"))[0]["id"]
        ids = []
        for ioc_type, value, action, severity, platforms in specs:
            if rec.dry_run:
                ids.append("%064d" % (len(ids) + 1))
                continue
            indicator = {
                "type": ioc_type,
                "value": value,
                "action": action,
                "platforms": platforms,
                "host_groups": [group_id],
                "applied_globally": False,
                "source": marker,
                "description": "%s fixture IOC" % prefix,
            }
            if severity:
                indicator["severity"] = severity
            created = falcon.indicator_create_v1(body={"comment": "Fixture IOC", "indicators": [indicator]})
            item = resources(created)[0]
            if ioc_type == "md5":
                # The stored form of an md5 value, before the Sanitizer fakes it.
                print("md5 sent %s stored %s" % (value, item.get("value")))
            ids.append(item["id"])
        a_id, b_id, v4_id, deleted_id, v6_id, sha_id, md5_id = ids

        by_ids("ids_one", [a_id])
        by_ids("ids_several", [sha_id, a_id, v4_id])
        by_ids("ids_missing", [missing_id])
        by_ids("ids_mixed", [a_id, missing_id])
        by_ids("ids_chunk1", [a_id, b_id])
        by_ids("ids_chunk2", [v4_id])

        combined("all", limit=500)
        combined("empty", filter="source:'%snone'" % prefix, limit=500)
        combined("sha256", filter="type:'sha256'+value:'%s'" % sha256.lower(), limit=500)
        combined("ipv6", filter="type:'ipv6'+value:'2001:db8::21'", limit=500)
        combined("value_only", filter="value:'%sa.example'" % prefix, limit=500)
        combined(
            "filter_join",
            filter="type:'domain'+value:'%sa.example'+(action:'detect')" % prefix, limit=500,
        )
        combined("sort", filter="source:'%s'" % marker, sort="value.asc", limit=500)
        # Small pages: the test patches PAGE_SIZE to 2.
        after = None
        for page in range(1, 6):
            kwargs = {"filter": "source:'%s'" % marker, "sort": "value.asc", "limit": 2}
            if after:
                kwargs["after"] = after
            response = combined("page%d" % page, **kwargs)
            after = ((response.get("body") or {}).get("meta") or {}).get("pagination", {}).get("after")
            if rec.dry_run or not resources(response) or not after:
                break
        combined("bad_filter", filter="value:'x", limit=500)

        # A deleted IOC: the id filter hides it.
        if not rec.dry_run:
            falcon.indicator_delete_v1(ids=[deleted_id], comment="Fixture deleted case")
        by_ids("ids_deleted", [deleted_id])
        del md5_id, v6_id

        record_custom_ioc_crud(rec, (falcon, groups), group_id, combined)
    finally:
        cleanup()


def record_custom_ioc_crud(rec, clients, group_id, combined):
    """Record the calls of custom_ioc: create, find, update and delete.

    The IOCs use detect or no_action, and apply to the empty fixture host
    groups. The one global IOC uses no_action, and the cleanup deletes it.
    The bodies are the bodies that the module sends.
    """
    falcon, groups = clients
    prefix = "%s-ioc-" % PREFIX
    group2_name = prefix + "hg2"
    comment = "Managed by the crowdstrike.falcon.custom_ioc module"
    marker = "%s%d-src" % (prefix, int(time.time()))
    group_value = prefix + "crud.example"
    global_value = prefix + "global.test"
    missing_id = "f" * 64

    def write(case, method, **indicator):
        return rec.call(
            case, method, getattr(falcon, method),
            body={"comment": comment, "indicators": [indicator]},
        )

    def find(case, flt):
        response = combined(case, filter=flt, limit=500)
        after = ((response.get("body") or {}).get("meta") or {}).get("pagination", {}).get("after")
        if after or rec.dry_run:
            # The module reads the next page when a page has an after token.
            combined(case + "_end", filter=flt, limit=500, after=after or "x")
        return response

    def first_id(response, fallback):
        found = resources(response)
        return found[0]["id"] if found and isinstance(found[0], dict) else fallback

    group2_id = "2" * 32
    if not rec.dry_run:
        group2_id = resources(groups.create_host_groups(name=group2_name, group_type="static"))[0]["id"]

    created = write(
        "crud_create_group", "indicator_create_v1",
        type="domain", value=group_value, action="detect", source=marker,
        description="Fixture IOC", severity="low", platforms=["linux"], host_groups=[group_id],
    )
    ioc_id = first_id(created, "%064d" % 8)
    find("crud_find_found", "type:'domain'+value:'%s'" % group_value)
    find("crud_find_id", "id:['%s']" % ioc_id)

    created = write(
        "crud_create_global", "indicator_create_v1",
        type="domain", value=global_value, action="no_action", source=marker,
        platforms=["windows"], applied_globally=True,
    )
    global_id = first_id(created, "%064d" % 9)
    find("crud_find_global", "type:'domain'+value:'%s'" % global_value)

    write(
        "crud_create_refused", "indicator_create_v1",
        type="domain", value=prefix + "refused.example", action="detect", source=marker,
        platforms=["linux"], host_groups=[group_id],
    )

    write("crud_update_description", "indicator_update_v1", id=ioc_id, description="Fixture IOC changed")
    write("crud_update_severity", "indicator_update_v1", id=ioc_id, action="no_action", severity="high")
    write("crud_update_platforms", "indicator_update_v1", id=ioc_id, platforms=["linux", "mac"])
    write("crud_update_tags", "indicator_update_v1", id=ioc_id, tags=["fixture-a", "fixture-b"])
    write("crud_update_tags_clear", "indicator_update_v1", id=ioc_id, tags=[])
    write("crud_update_expiration_set", "indicator_update_v1", id=ioc_id, expiration="2027-06-01T00:00:00.500Z")
    find("crud_find_expiring", "type:'domain'+value:'%s'" % group_value)
    write("crud_update_expiration_clear", "indicator_update_v1", id=ioc_id, expiration="0001-01-01T00:00:00Z")
    write("crud_update_groups", "indicator_update_v1", id=ioc_id, host_groups=[group_id, group2_id])
    # The global IOC leaves global and comes back, so only one IOC is ever global.
    write(
        "crud_from_global", "indicator_update_v1",
        id=global_id, applied_globally=False, host_groups=[group_id],
    )
    write("crud_to_global", "indicator_update_v1", id=global_id, applied_globally=True)

    find("crud_find_missing", "type:'domain'+value:'%s'" % (prefix + "none.example"))
    find("crud_find_id_missing", "id:['%s']" % missing_id)

    rec.call("crud_delete", "indicator_delete_v1", falcon.indicator_delete_v1, ids=[ioc_id], comment=comment)
    rec.call(
        "crud_delete_missing", "indicator_delete_v1", falcon.indicator_delete_v1, ids=[missing_id], comment=comment
    )


def fake_person_names(func, names):
    """Wrap a user get so that the first and last names of each user are fake.

    The names are of real people. names maps a UUID to its fake names, so a
    user keeps the same names in every fixture.
    """

    def call(**kwargs):
        response = func(**kwargs)
        for item in resources(response):
            if isinstance(item, dict) and item.get("uuid"):
                n = names.setdefault(item["uuid"], len(names) + 1)
                if "first_name" in item:
                    item["first_name"] = "First%d" % n
                if "last_name" in item:
                    item["last_name"] = "Last%d" % n
        return response

    return call


def record_user(rec, creds):
    """Record the UserManagement read calls of user_info.

    Every search uses the kwargs of the module: limit and offset always, and
    limit=500 when the module reads all pages. No object is made.
    """
    from falconpy import UserManagement

    falcon = UserManagement(**creds)
    names = {}
    get = fake_person_names(falcon.retrieve_users, names)
    # A UUID that no user has.
    missing = "00000000-0000-0000-0000-000000000000"

    full = rec.call("query_all", "query_users", falcon.query_users, limit=500, offset=0)
    uuids = [i for i in resources(full) if isinstance(i, str)]
    rec.call("query_page", "query_users", falcon.query_users, limit=2, offset=0)
    rec.call(
        "query_filter_sort", "query_users", falcon.query_users,
        filter="status:'active'", sort="uid.asc", limit=500, offset=0,
    )
    rec.call("query_offset_only", "query_users", falcon.query_users, limit=100, offset=0)
    rec.call(
        "query_none", "query_users", falcon.query_users,
        filter="uid:'ansible-unit-fixture-nobody@example.com'", limit=500, offset=0,
    )
    rec.call(
        "query_bad_filter", "query_users", falcon.query_users,
        filter="nosuchfield:'x'", limit=500, offset=0,
    )

    users = resources(rec.call("get_all", "retrieve_users", get, ids=uuids or [missing]))
    rec.call("get_several", "retrieve_users", get, ids=uuids[:3] or [missing])
    rec.call("get_found_missing", "retrieve_users", get, ids=uuids[:1] + [missing])
    rec.call("get_missing", "retrieve_users", get, ids=[missing])

    # The email of one existing user; the Sanitizer fakes it in the files.
    email = next((u["uid"] for u in users if isinstance(u, dict) and u.get("uid")), "user@example.com")
    found = rec.call(
        "query_by_email", "query_users", falcon.query_users,
        filter="uid:'%s'" % email.lower(), limit=500, offset=0,
    )
    rec.call("get_by_email", "retrieve_users", get, ids=resources(found)[:1] or [missing])

    record_user_crud(rec, falcon, names)


# The email of the test mailbox; the tenant's domain allowlist must accept its domain.
USER_EMAIL_ENV = "FALCON_TEST_USER_EMAIL"
USER_PREFIX = "+ansible-unit-fixture-user-"


def fixture_user_email(base, stamp, tag, prefix=USER_PREFIX):
    """Return base with <prefix><stamp>-<tag> put before the @."""
    local, _sep, domain = base.partition("@")
    return "%s%s%s-%s@%s" % (local, prefix, stamp, tag, domain)


def record_user_crud(rec, falcon, names):
    """Record the UserManagement write calls of the user module.

    The users get the email of USER_EMAIL_ENV with a +ansible-unit-fixture-user-
    tag, and the names Ansible/Unit. Without USER_EMAIL_ENV no user is made.
    """
    base = os.environ.get(USER_EMAIL_ENV, "").strip()
    if rec.dry_run and not base:
        base = "name@example.com"
    if not base or "@" not in base:
        print("  user: %s is not set; the create, update and delete calls are skipped." % USER_EMAIL_ENV)
        return

    stamp = time.strftime("%Y%m%d%H%M%S")
    email = fixture_user_email(base, stamp, "a").lower()
    _local, _sep, domain = base.partition("@")
    # USER_PREFIX is in this address too, so the cleanup filter finds it.
    bad_domain = "x%s%s-bad@example.com" % (USER_PREFIX, stamp)
    if domain.lower() == "example.com":
        bad_domain = "x%s%s-bad@invalid.test" % (USER_PREFIX, stamp)
    get = fake_person_names(falcon.retrieve_users, names)
    create = fake_person_names(falcon.create_user_mssp, names)
    update = fake_person_names(falcon.update_user_mssp, names)
    made = []

    def keep(response):
        # A create that should fail but made a user still gets cleaned up.
        made.extend(u["uuid"] for u in resources(response) if isinstance(u, dict) and u.get("uuid"))

    def search(case):
        return rec.call(
            case, "query_users", falcon.query_users,
            filter="uid:'%s'" % email, limit=500, offset=0,
        )

    try:
        search("query_new_missing")
        created = rec.call(
            "create", "create_user_mssp", create,
            body={"uid": email, "first_name": "Ansible", "last_name": "Unit"},
        )
        uuid = next((u.get("uuid") for u in resources(created) if isinstance(u, dict)), None)
        if uuid:
            made.append(uuid)
        elif not rec.dry_run:
            raise RuntimeError("create_user_mssp returned no user: %s" % created.get("status_code"))
        uuid = uuid or "00000000-0000-0000-0000-000000000000"
        if not rec.dry_run and uuid not in test_user_uuids(falcon):
            raise SystemExit(
                "user: the cleanup filter uid:*'*%s*' does not find the new user; "
                "no cleanup is possible, so the recording stops" % USER_PREFIX
            )
        search("query_new_found")
        rec.call("get_created", "retrieve_users", get, ids=[uuid])
        keep(rec.call(
            "create_duplicate", "create_user_mssp", create,
            body={"uid": email, "first_name": "Ansible", "last_name": "Unit"},
        ))
        keep(rec.call(
            "create_bad_domain", "create_user_mssp", create,
            body={"uid": bad_domain, "first_name": "Ansible", "last_name": "Unit"},
        ))
        rec.call(
            "update_both", "update_user_mssp", update,
            user_uuid=uuid, body={"first_name": "Ansible2", "last_name": "Unit2"},
        )
        rec.call("get_updated_both", "retrieve_users", get, ids=[uuid])
        rec.call(
            "update_one", "update_user_mssp", update,
            user_uuid=uuid, body={"first_name": "Ansible3", "last_name": "Unit2"},
        )
        rec.call("get_updated_one", "retrieve_users", get, ids=[uuid])
        # The API needs both names on update.
        rec.call(
            "update_missing_last_name", "update_user_mssp", update,
            user_uuid=uuid, body={"first_name": "Ansible4"},
        )
        rec.call(
            "delete_bad_uuid", "delete_user_mssp", falcon.delete_user_mssp,
            user_uuid="00000000-0000-0000-0000-000000000000",
        )
        deleted = rec.call("delete", "delete_user_mssp", falcon.delete_user_mssp, user_uuid=uuid)
        if deleted.get("status_code") == 200 and uuid in made:
            made.remove(uuid)
        rec.call("delete_missing", "delete_user_mssp", falcon.delete_user_mssp, user_uuid=uuid)
    finally:
        cleanup_test_users(rec, falcon, made)


def test_user_uuids(falcon, prefix=USER_PREFIX):
    """Return the UUIDs of every user whose email has prefix."""
    return [
        u.lower() for u in resources(
            falcon.query_users(filter="uid:*'*%s*'" % prefix, limit=500, offset=0)
        ) if isinstance(u, str)
    ]


def cleanup_test_users(rec, falcon, uuids, prefix=USER_PREFIX, problems=None):
    """Delete the users that the recording made, and check that none is left.

    Raises SystemExit(1) when a delete fails, a test user with prefix is
    left, or problems (from an earlier cleanup step) is not empty.
    """
    if rec.dry_run:
        return
    problems = list(problems or [])
    for uuid in uuids:
        status = falcon.delete_user_mssp(user_uuid=uuid)["status_code"]
        print("  user cleanup: delete of a made user returned %s" % status)
        if status not in (200, 404):
            problems.append("delete returned %s" % status)
    for uuid in uuids:
        status = falcon.retrieve_users(ids=[uuid])["status_code"]
        print("  user cleanup: get of a made user returned %s (expect 404)" % status)
        if status != 404:
            problems.append("get after delete returned %s" % status)
    left = test_user_uuids(falcon, prefix)
    print("  user cleanup: %d test users left (expect 0)" % len(left))
    if left:
        problems.append("%d test users left" % len(left))
    if problems:
        print("  user cleanup failed: %s" % "; ".join(problems))
        raise SystemExit(1)


def record_ioa_rule_group(rec, creds):
    """Record the calls of ioa_rule_group_info.

    The fixture rule groups are Linux groups with no rules. They stay
    disabled and are never assigned to a policy. Every search uses the
    kwargs of the module: filter and sort only when set, and limit and
    offset. The responses keep only the fixture groups, so no other rule
    group of the tenant is written.
    """
    from falconpy import CustomIOA

    falcon = CustomIOA(**creds)
    prefix = "%s-iorg-" % PREFIX
    # The info searches keep the word match of their fixtures. name:~ also finds
    # look-alike names, so the cleanup uses the case-sensitive prefix match.
    info_filter = "name:~'%s'" % prefix.rstrip("-")
    cleanup_filter = "name:*'%s*'" % prefix
    comment = "Fixture rule group"
    missing_id = "f" * 32

    def mine(group):
        return not isinstance(group, dict) or (group.get("name") or "").startswith(prefix)

    def own(response):
        # A search without a name filter also returns the other groups of the tenant.
        body = response.get("body") or {}
        if isinstance(body.get("resources"), list):
            kept = [g for g in body["resources"] if mine(g)]
            pagination = (body.get("meta") or {}).get("pagination")
            if len(kept) != len(body["resources"]) and isinstance(pagination, dict):
                # Keep no count of the other groups in the fixture.
                for key in ("total", "offset"):
                    if key in pagination:
                        pagination[key] = len(kept)
            body["resources"] = kept
        return response

    def search(case, **kwargs):
        if rec.dry_run:
            return rec.call(case, "query_rule_groups_full", falcon.query_rule_groups_full, **kwargs)
        return rec.call(
            case, "query_rule_groups_full", lambda **kw: own(falcon.query_rule_groups_full(**kw)), **kwargs
        )

    def get(case, ids):
        if rec.dry_run:
            return rec.call(case, "get_rule_groups", falcon.get_rule_groups, ids=ids)
        return rec.call(case, "get_rule_groups", lambda **kw: own(falcon.get_rule_groups(**kw)), ids=ids)

    def fixture_ids():
        found = resources(falcon.query_rule_groups_full(filter=cleanup_filter, limit=500))
        return [g["id"] for g in found if mine(g)]

    def cleanup():
        if rec.dry_run:
            return
        ids = fixture_ids()
        if ids:
            falcon.delete_rule_groups(ids=ids, comment="Fixture cleanup")
        left = fixture_ids()
        print("ioa_rule_group cleanup: %d fixture group(s) left" % len(left))
        if left:
            sys.stderr.write("warning: %d IOA rule group fixture(s) were not deleted\n" % len(left))

    if rec.cleanup_only:
        cleanup()
        return

    # a and a2 have the same name; A differs from it only in case.
    specs = [("a", "a"), ("a2", "a"), ("A", "A"), ("del", "del")]
    cleanup()
    try:
        ids = {}
        for key, suffix in specs:
            if rec.dry_run:
                ids[key] = "%032d" % (len(ids) + 1)
                continue
            created = falcon.create_rule_group(
                name=prefix + suffix, platform="linux",
                description="%s fixture group" % prefix, comment=comment,
            )
            ids[key] = resources(created)[0]["id"]

        get("ids_one", [ids["a"]])
        get("ids_two", [ids["A"], ids["a"]])
        get("ids_mixed", [ids["a"], missing_id])
        get("ids_missing", [missing_id])

        # A deleted group: get returns it with deleted: true, the search hides it.
        if not rec.dry_run:
            falcon.delete_rule_groups(ids=[ids["del"]], comment="Fixture deleted case")
        get("ids_deleted", [ids["del"]])

        search("all", limit=500, offset=0)
        search("platform", filter="platform:'linux'", limit=500, offset=0)
        search("name", filter="name:'%sa'" % prefix, limit=500, offset=0)
        search(
            "name_platform_filter",
            filter="name:'%sa'+platform:'linux'+(enabled:false)" % prefix, limit=500, offset=0,
        )
        search("prefix", filter=info_filter, limit=500, offset=0)
        search("platform_filter", filter="platform:'linux'+(%s)" % info_filter, limit=500, offset=0)
        search("sort", filter=info_filter, sort="name.asc", limit=500, offset=0)
        search("one_page", filter=info_filter, sort="name.asc", limit=1, offset=1)
        # Small pages: the test patches MAX_LIMIT to 2.
        search("page1", filter=info_filter, sort="name.asc", limit=2, offset=0)
        search("page2", filter=info_filter, sort="name.asc", limit=2, offset=2)
        search("empty", filter="name:'%snone'" % prefix, limit=500, offset=0)
        search("bad_filter", filter="x:'y'", limit=500, offset=0)
        # No get_rule_groups call returns an error (bad, empty or 2000 IDs all give 200), so the
        # tests copy the error status of this other get of the service.
        rec.call("rules_error", "get_rules", falcon.get_rules, ids=["not-an-id"])
    finally:
        cleanup()


def record_ioa_rule_group_crud(rec, creds):
    """Record the write calls of ioa_rule_group, with the bodies that the module sends.

    The groups are Linux groups that stay disabled and are never assigned to
    a policy. The rules use Monitor, severity informational or low, and
    regexes on the fixture prefix or on 192.0.2.0/24. One rule is enabled,
    inside the disabled group. The responses keep only the fixture groups.
    """
    from falconpy import CustomIOA

    falcon = CustomIOA(**creds)
    prefix = "%s-iorg-crud-" % PREFIX
    cleanup_filter = "name:*'%s*'" % prefix
    comment = "Managed by the crowdstrike.falcon.ioa_rule_group module"
    regex = ".*%s.*" % prefix.rstrip("-")
    name = prefix + "g"
    dup_name = prefix + "dup"
    set_name = prefix + "set"

    def mine(group):
        return not isinstance(group, dict) or (group.get("name") or "").startswith(prefix)

    def own(response):
        body = response.get("body") or {}
        if isinstance(body.get("resources"), list):
            body["resources"] = [g for g in body["resources"] if mine(g)]
        return response

    def call(case, method, **kwargs):
        func = getattr(falcon, method)
        if rec.dry_run or method in ("create_rule", "delete_rules", "delete_rule_groups", "get_rule_types"):
            # These return a rule of a fixture group, no group, or rule types.
            return rec.call(case, method, func, **kwargs)
        return rec.call(case, method, lambda **kw: own(func(**kw)), **kwargs)

    def first(response, key, fallback):
        found = resources(response)
        return found[0][key] if found and isinstance(found[0], dict) and key in found[0] else fallback

    def get(case, group_id):
        return call(case, "get_rule_groups", ids=[group_id])

    def version(group_id):
        return 1 if rec.dry_run else resources(falcon.get_rule_groups(ids=[group_id]))[0]["version"]

    def image(include=regex):
        return {"name": "ImageFilename", "label": "Image Filename", "type": "excludable",
                "values": [{"label": "include", "value": include}]}

    def rule_body(group_id, rule_name, ruletype_id, field_values, severity="informational"):
        return {
            "rulegroup_id": group_id, "ruletype_id": ruletype_id, "disposition_id": 10, "name": rule_name,
            "description": "", "pattern_severity": severity, "field_values": field_values, "comment": comment,
        }

    def rule_update(instance_id, ver, rule_name, field_values, severity="informational", enabled=False):
        return {
            "instance_id": instance_id, "rulegroup_version": ver, "name": rule_name, "description": "",
            "disposition_id": 10, "pattern_severity": severity, "enabled": enabled, "field_values": field_values,
        }

    def rules_body(group_id, ver, updates):
        return {"rulegroup_id": group_id, "rulegroup_version": ver, "comment": comment, "rule_updates": updates}

    def fixture_ids(flt):
        found = resources(falcon.query_rule_groups_full(filter=flt, limit=500))
        return [g["id"] for g in found if (g.get("name") or "").startswith("%s-iorg-" % PREFIX)]

    def cleanup():
        if rec.dry_run:
            return
        ids = fixture_ids(cleanup_filter)
        if ids:
            falcon.delete_rule_groups(ids=ids, comment="Fixture cleanup")
        left = fixture_ids("name:*'%s-iorg-*'" % PREFIX)
        print("ioa_rule_group_crud cleanup: %d fixture group(s) left" % len(left))
        if left:
            sys.stderr.write("warning: %d IOA rule group fixture(s) were not deleted\n" % len(left))

    if rec.cleanup_only:
        cleanup()
        return

    network_fields = [
        {"name": "ConnectionType", "label": "Connection Type", "type": "set",
         "values": [{"label": "TCP", "value": "TCP"}]},
        image(),
        {"name": "RemoteIPAddress", "label": "Remote IP Address", "type": "excludable",
         "values": [{"label": "include", "value": r"192\.0\.2\.10"}]},
    ]
    cleanup()
    try:
        name_filter = "name:'%s'+platform:'linux'" % name
        call("crud_find_missing", "query_rule_groups_full", filter=name_filter, limit=500, offset=0)
        created = call(
            "crud_create_group", "create_rule_group",
            body={"name": name, "platform": "linux", "description": "Fixture CRUD group", "comment": comment},
        )
        gid = first(created, "id", "%032d" % 1)
        proc = call("crud_create_rule_process", "create_rule", body=rule_body(gid, "proc", "12", [image()]))
        proc_id = first(proc, "instance_id", "1")
        net = call("crud_create_rule_network", "create_rule", body=rule_body(gid, "net", "17", network_fields))
        net_id = first(net, "instance_id", "2")
        get("crud_get_after_creates", gid)
        call(
            "crud_update_group", "update_rule_group",
            body={"id": gid, "name": name, "description": "Fixture CRUD group changed", "enabled": False,
                  "comment": comment, "rulegroup_version": version(gid)},
        )
        ver = version(gid)
        call("crud_update_rules", "update_rules_v2",
             body=rules_body(gid, ver, [rule_update(proc_id, ver, "proc", [image()], severity="low")]))
        enabled = call("crud_create_rule_enabled", "create_rule", body=rule_body(gid, "on", "12", [image()]))
        on_id = first(enabled, "instance_id", "3")
        ver = version(gid)
        call("crud_update_rules_enable", "update_rules_v2",
             body=rules_body(gid, ver, [rule_update(on_id, ver, "on", [image()], enabled=True)]))
        get("crud_get_after_updates", gid)
        call("crud_find_found", "query_rule_groups_full", filter=name_filter, limit=500, offset=0)

        # Errors: a stale version, a missing rule, a wrong platform type, a rule with only defaults.
        call(
            "crud_update_group_stale", "update_rule_group",
            body={"id": gid, "name": name, "description": "Fixture CRUD group changed", "enabled": False,
                  "comment": comment, "rulegroup_version": 1},
        )
        call("crud_update_rules_stale", "update_rules_v2",
             body=rules_body(gid, 1, [rule_update(proc_id, 1, "proc", [image()])]))
        ver = version(gid)
        call("crud_update_rules_missing", "update_rules_v2",
             body=rules_body(gid, ver, [rule_update("999999", ver, "proc", [image()])]))
        call("crud_create_rule_wrong_type", "create_rule", body=rule_body(gid, "win", "1", [image()]))
        call("crud_create_rule_defaults", "create_rule", body=rule_body(gid, "dflt", "12", [image(".*")]))

        call("crud_delete_rules", "delete_rules", rule_group_id=gid, ids=[net_id], comment=comment)
        get("crud_get_after_delete_rules", gid)

        # Two live rules with the same name.
        created = call(
            "crud_create_group_dup", "create_rule_group",
            body={"name": dup_name, "platform": "linux", "description": "", "comment": comment},
        )
        dup_id = first(created, "id", "%032d" % 2)
        call("crud_create_rule_dup1", "create_rule", body=rule_body(dup_id, "same", "12", [image()]))
        call("crud_create_rule_dup2", "create_rule", body=rule_body(dup_id, "same", "12", [image()]))
        get("crud_get_dup", dup_id)

        # Set fields: the rule types give the API label of each value; an unset set field is values: [].
        types = call("crud_rule_types", "get_rule_types", ids=["13", "17"])
        labels = {}
        for rule_type in resources(types):
            for field in rule_type.get("fields") or []:
                if field.get("type") == "set":
                    labels[field["name"]] = {o["value"]: o["label"] for o in field.get("options") or []}

        def set_field(api_name, label, values):
            return {"name": api_name, "label": label, "type": "set",
                    "values": [{"label": labels.get(api_name, {}).get(v, v), "value": v} for v in values]}

        def excl(api_name, label, include):
            return {"name": api_name, "label": label, "type": "excludable",
                    "values": [{"label": "include", "value": include}]}

        created = call(
            "crud_create_group_set", "create_rule_group",
            body={"name": set_name, "platform": "linux", "description": "", "comment": comment},
        )
        set_id = first(created, "id", "%032d" % 3)
        file_path = excl("FilePath", "File Path", ".*/%s-file" % prefix.rstrip("-"))
        ip = excl("RemoteIPAddress", "Remote IP Address", r"192\.0\.2\.11")
        call("crud_create_rule_file_types", "create_rule",
             body=rule_body(set_id, "ftype", "13", [set_field("FileType", "File Type", ["ELF", "PE"]), file_path]))
        call("crud_create_rule_file_noset", "create_rule", body=rule_body(set_id, "fnoset", "13", [file_path]))
        call("crud_create_rule_icmp", "create_rule",
             body=rule_body(set_id, "icmp", "17", [set_field("ConnectionType", "Connection Type", ["ICMP"]), ip]))
        call("crud_create_rule_net_noset", "create_rule", body=rule_body(set_id, "nnoset", "17", [ip]))
        get("crud_get_set_rules", set_id)

        call("crud_delete_group", "delete_rule_groups", ids=[gid], comment=comment)
        get("crud_get_deleted", gid)
    finally:
        cleanup()


UG_PREFIX = PREFIX + "-ug-"
UG_USER_PREFIX = "+" + UG_PREFIX
UG_DESCRIPTION = "Unit fixture group"


def fake_group_text(func, stamped, names):
    """Wrap a user group call so that no group name or description is tenant data.

    The test names lose their time stamp (stamped is '<UG_PREFIX><stamp>-'),
    also in error messages. A name or description of a group that the
    tenant made gets a fake value; names maps each real value to it.
    """

    def call(**kwargs):
        response = replace_strings(func(**kwargs), stamped, UG_PREFIX)
        for item in resources(response):
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            ours = isinstance(name, str) and name.startswith(UG_PREFIX)
            if isinstance(name, str) and not ours:
                item["name"] = names.setdefault(name, "tenant-group-%d" % (len(names) + 1))
            description = item.get("description")
            if description and not (ours and description.startswith(UG_DESCRIPTION)):
                item["description"] = names.setdefault(
                    "description:" + description, "tenant-description-%d" % (len(names) + 1)
                )
        return response

    return call


def tenant_cid(creds):
    """Return the CID of the credentials in lower case (the user create body needs it)."""
    from falconpy import SensorDownload

    found = resources(SensorDownload(**creds).get_sensor_installer_ccid())
    cid = found[0].split("-")[0].strip().lower() if found else ""
    if not cid:
        raise SystemExit("user_group: could not read the tenant CID")
    return cid


def require_flight_control(falcon):
    """Stop before any write when the credentials cannot read Flight Control user groups."""
    if falcon.query_user_groups(limit=1).get("status_code") != 200:
        raise SystemExit(
            "user_group: these credentials cannot reach Flight Control user groups "
            "(needs a Flight Control parent CID)"
        )


def record_user_group(rec, creds):
    """Record the FlightControl user group calls of user_group_info and user_group.

    The recorder makes two users (FALCON_TEST_USER_EMAIL with a
    +ansible-unit-fixture-ug- tag) and two groups named
    ansible-unit-fixture-ug-*, and deletes them at the end. It does not
    change any other group or user. Only a Flight Control parent has user
    groups, so the recorder runs only with FALCON_TEST_FLIGHT_CONTROL=1.
    """
    from falconpy import FlightControl, UserManagement

    if not rec.dry_run and os.environ.get("FALCON_TEST_FLIGHT_CONTROL") != "1":
        raise SystemExit(
            "user_group: set FALCON_TEST_FLIGHT_CONTROL=1 to record it. Only a Flight Control "
            "parent tenant has user groups."
        )
    base = os.environ.get(USER_EMAIL_ENV, "").strip()
    if rec.dry_run and not base:
        base = "name@example.com"
    if not rec.dry_run and (not base or "@" not in base):
        raise SystemExit("user_group: set %s to the test mailbox to record it" % USER_EMAIL_ENV)

    falcon = FlightControl(**creds)
    if not rec.dry_run:
        require_flight_control(falcon)
    cid = "0" * 32 if rec.dry_run else tenant_cid(creds)
    users = UserManagement(**creds)
    stamp = time.strftime("%Y%m%d%H%M%S")
    stamped = "%s%s-" % (UG_PREFIX, stamp)
    names = {}
    # A well-formed UUID that is no user of the tenant.
    unknown_uuid = "00000000-0000-4000-8000-000000000000"
    missing_id = "f" * 32
    made_users = []

    def wrap(method):
        return fake_group_text(getattr(falcon, method), stamped, names)

    def call(case, method, **kwargs):
        return rec.call(case, method, wrap(method), **kwargs)

    def query(case, **kwargs):
        return call(case, "query_user_groups", **dict(kwargs, limit=500, offset=0))

    def members_body(group_id, uuids):
        return {"resources": [{"user_group_id": group_id, "user_uuids": uuids}]}

    def test_groups():
        """Return {id: user_uuids} of every group whose name has UG_PREFIX (no wildcard search exists)."""
        ids = resources(falcon.query_user_groups(limit=500, offset=0))
        found = {}
        for start in range(0, len(ids), 100):
            for group in resources(falcon.get_user_groups_by_id(ids=ids[start:start + 100])):
                if (group.get("name") or "").startswith(UG_PREFIX):
                    found[group["user_group_id"]] = []
        test_ids = list(found)
        for start in range(0, len(test_ids), 100):
            for item in resources(falcon.get_user_group_members_by_id(ids=test_ids[start:start + 100])):
                found[item["user_group_id"]] = item.get("user_uuids") or []
        return found

    def cleanup():
        if rec.dry_run:
            return
        problems = []
        for group_id, uuids in test_groups().items():
            if uuids:
                status = falcon.delete_user_group_members(body=members_body(group_id, uuids))["status_code"]
                print("  user_group cleanup: member remove returned %s" % status)
            status = falcon.delete_user_groups(user_group_ids=[group_id])["status_code"]
            print("  user_group cleanup: group delete returned %s" % status)
        left = test_groups()
        print("  user_group cleanup: %d test groups left (expect 0)" % len(left))
        if left:
            problems.append("%d test groups left" % len(left))
        cleanup_test_users(
            rec, users, list(dict.fromkeys(made_users + test_user_uuids(users, UG_USER_PREFIX))),
            UG_USER_PREFIX, problems,
        )

    if rec.cleanup_only:
        cleanup()
        return

    try:
        if not rec.dry_run:
            for tag in ("a", "b"):
                made = users.create_user_mssp(body={
                    "uid": fixture_user_email(base, stamp, tag, UG_USER_PREFIX).lower(),
                    "first_name": "Ansible", "last_name": "Unit", "cid": cid,
                })
                uuid = next((u.get("uuid") for u in resources(made) if isinstance(u, dict)), None)
                if not uuid:
                    raise SystemExit("user_group: create_user_mssp returned %s" % made.get("status_code"))
                made_users.append(uuid)
            if sorted(u.lower() for u in made_users) != sorted(test_user_uuids(users, UG_USER_PREFIX)):
                raise SystemExit("user_group: the user cleanup filter does not find both new users")
        u1, u2 = (made_users + ["00000000-0000-0000-0000-00000000000%d" % n for n in (1, 2)])[:2]
        name_a, name_a2, name_b = stamped + "a", stamped + "a2", stamped + "b"

        query("query_name_missing", name=name_a)
        created = call(
            "create", "create_user_groups",
            body={"resources": [{"name": name_a, "description": UG_DESCRIPTION + " A"}]},
        )
        group_a = next((g.get("user_group_id") for g in resources(created)), None) or "1" * 32
        created_b = call("create_no_description", "create_user_groups", body={"resources": [{"name": name_b}]})
        group_b = next((g.get("user_group_id") for g in resources(created_b)), None) or "2" * 32
        if not rec.dry_run and len(test_groups()) != 2:
            raise SystemExit("user_group: the cleanup does not find both new groups; the recording stops")
        call(
            "create_duplicate", "create_user_groups",
            body={"resources": [{"name": name_a, "description": UG_DESCRIPTION + " A"}]},
        )

        query("query_by_name", name=name_a)
        all_ids = resources(query("query_all"))
        query("query_sort", sort="name.desc")
        call("get_all", "get_user_groups_by_id", ids=all_ids or [group_a])
        call("members_all", "get_user_group_members_by_id", ids=all_ids or [group_a])

        call("get_created", "get_user_groups_by_id", ids=[group_a])
        call("members_empty", "get_user_group_members_by_id", ids=[group_a])
        call("get_missing", "get_user_groups_by_id", ids=[missing_id])
        call("get_found_missing", "get_user_groups_by_id", ids=[group_a, missing_id])
        call("get_upper", "get_user_groups_by_id", ids=[group_a.upper()])

        call("add_members", "add_user_group_members", body=members_body(group_a, [u1, u2]))
        call("add_again", "add_user_group_members", body=members_body(group_a, [u1]))
        call("add_unknown", "add_user_group_members", body=members_body(group_a, [unknown_uuid]))
        call("get_several", "get_user_groups_by_id", ids=[group_a, group_b])
        call("members_found", "get_user_group_members_by_id", ids=[group_a])
        call("members_mixed", "get_user_group_members_by_id", ids=[group_a, group_b])

        update_body = {"user_group_id": group_a, "name": name_a2, "description": UG_DESCRIPTION + " A2"}
        call("update", "update_user_groups", body={"resources": [update_body]})
        call("get_updated", "get_user_groups_by_id", ids=[group_a])
        call(
            "update_existing_name", "update_user_groups",
            body={"resources": [{"user_group_id": group_b, "name": name_a2, "description": ""}]},
        )

        call("remove_members", "delete_user_group_members", body=members_body(group_a, [u2]))
        call("remove_non_member", "delete_user_group_members", body=members_body(group_a, [u2]))
        call("members_after_remove", "get_user_group_members_by_id", ids=[group_a])
        call("delete_with_members", "delete_user_groups", user_group_ids=[group_a])
        call("remove_all", "delete_user_group_members", body=members_body(group_a, [u1]))
        call("delete", "delete_user_groups", user_group_ids=[group_a])
        call("delete_again", "delete_user_groups", user_group_ids=[group_a])
        call("get_deleted", "get_user_groups_by_id", ids=[group_a])
    finally:
        cleanup()
    # The Sanitizer does not know the group names, so check them here.
    text = json.dumps(rec.files).lower()
    real = [value for value in names if len(value) >= 3 and value.split(":", 1)[-1].lower() in text]
    if real:
        raise SystemExit("user_group: %d tenant group name(s) or description(s) left in the fixtures" % len(real))


SCENARIOS = {
    "alert_write": record_alert_write,
    "alerts": record_alerts,
    "auth": record_auth,
    "case": record_case,
    "case_write": record_case_write,
    "correlation_rule": record_correlation_rule,
    "discover": record_discover,
    "flight_control": record_flight_control,
    "host_group": record_host_group,
    "hosts": record_hosts,
    "hunting": record_hunting,
    "install_token_settings": record_install_token_settings,
    "install_token_settings_write": record_install_token_settings_write,
    "intel": record_intel,
    "ml_exclusion": record_ml_exclusion,
    "ngsiem": record_ngsiem,
    "precedence": record_precedence,
    "prevention_policy": record_prevention_policy,
    "response_policy": record_response_policy,
    "rtr": record_rtr,
    "rtr_windows": record_rtr_windows,
    "sensor_download": record_sensor_download,
    "sensor_update_policy": record_sensor_update_policy,
    "sensor_visibility_exclusion": record_sensor_visibility_exclusion,
    "ioa_exclusion": record_ioa_exclusion,
    "certificate_exclusion": record_certificate_exclusion,
    "custom_ioc": record_custom_ioc,
    "user_role": record_user_role,
    "user": record_user,
    "ioa_rule_group": record_ioa_rule_group,
    "ioa_rule_group_crud": record_ioa_rule_group_crud,
    "user_group": record_user_group,
}


def load_env(env_file):
    """Load env_file into the environment, if it exists. Existing variables win."""
    if not env_file.is_file():
        return
    try:
        from dotenv import load_dotenv
    except ImportError:
        sys.stderr.write("note: python-dotenv is not installed; using the existing environment.\n")
        return
    load_dotenv(dotenv_path=env_file, override=False)


def parse_only(names, services):
    """Return {service: set of cases} for the --only names, or raise ValueError.

    A name is SERVICE:CASE, or only CASE when the command names one service.
    The cases of each service come from a dry run, so a wrong name fails
    before any API call.
    """
    selected = {}
    for name in names:
        service, _sep, case = name.rpartition(":")
        if not service:
            if len(services) != 1:
                raise ValueError("--only %s: name one service, or use SERVICE:CASE" % name)
            service = services[0]
        if service not in SCENARIOS:
            raise ValueError("--only %s: unknown service %s" % (name, service))
        if services and service not in services:
            raise ValueError("--only %s: %s is not one of the services to record" % (name, service))
        selected.setdefault(service, set()).add(case)
    unselected = [s for s in services if s not in selected]
    if unselected:
        raise ValueError("--only names no case of: %s" % ", ".join(unselected))
    for service, cases in sorted(selected.items()):
        rec = Recorder(service, Sanitizer(hex64_ids=service in HEX64_ID_SERVICES), dry_run=True)
        with contextlib.redirect_stdout(io.StringIO()):
            SCENARIOS[service](rec, {})
        unknown = sorted(cases - set(rec.cases))
        if unknown:
            raise ValueError(
                "--only: %s does not record %s. Run --dry-run %s to list its cases."
                % (service, ", ".join(unknown), service)
            )
    return selected


def identity(item):
    """Return the name and platform of an API object, or None if it has no name."""
    if not isinstance(item, dict):
        return None
    name = item.get("name") or item.get("Name")
    return (name, str(item.get("platform_name"))) if isinstance(name, str) else None


def fake_values(data):
    """Return the fake values in data, to compare two recordings of a case.

    An object with a fake value also adds its name, so that two objects
    that changed places in a list are found, also when the list is the
    first place where the service saw their IDs. A list of objects with a
    unique name and platform is compared in any order, because the API
    does not always return such a list in the same order. Each object
    still keeps its own fake values.
    """
    if isinstance(data, dict):
        found = [v for _k, value in sorted(data.items()) for v in fake_values(value)]
        name = data.get("name") or data.get("Name")
        if found and isinstance(name, str):
            found.insert(0, "name=" + name)
        return found
    if isinstance(data, list):
        items = [fake_values(value) for value in data]
        keys = [identity(value) for value in data]
        if None not in keys and len(set(keys)) == len(keys):
            items = [found for _key, found in sorted(zip(keys, items))]
        return [v for found in items for v in found]
    if isinstance(data, str):
        return FAKE_VALUE_RE.findall(data)
    return []


def order_problems(rec, cases):
    """Return the cases not in cases whose fake values differ from their fixture file.

    The Sanitizer gives fake values in the order in which it sees the real
    values. If a case that is not written now has other fake values than its
    file, the order changed since the files were recorded, and the new files
    would not agree with the old ones.
    """
    problems = []
    for case, data in rec.files.items():
        path = FIXTURES_DIR / rec.service / (case + ".json")
        if case in cases or data is None or not path.is_file():
            continue
        if fake_values(data) != fake_values(json.loads(path.read_text())):
            problems.append("%s/%s" % (rec.service, case))
    return problems


def main():
    """Parse arguments, run the requested scenarios, and write the fixtures."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("services", nargs="*", help="Services to record. Default: all.")
    parser.add_argument("--env-file", type=Path, default=COLLECTION_ROOT / ".env")
    parser.add_argument("--dry-run", action="store_true", help="List the calls; do not call the API.")
    parser.add_argument("--list", action="store_true", help="List the services and exit.")
    parser.add_argument(
        "--wait", type=int, default=2700,
        help="Seconds to wait for objects that the API is still provisioning (default: 2700).",
    )
    parser.add_argument(
        "--cleanup", action="store_true",
        help="Only delete the fixture objects that an earlier run left behind.",
    )
    parser.add_argument(
        "--only", nargs="+", metavar="CASE",
        help="Write only these cases (SERVICE:CASE, or CASE with one service). "
        "Every call of the service still runs, so the fake IDs stay the same.",
    )
    parser.add_argument(
        "--rtr-device-id", metavar="AID",
        help="Device ID of a test host that you own. The rtr service runs commands only on this host, "
        "and records nothing without it.",
    )
    args = parser.parse_args()

    if args.list:
        print("\n".join(sorted(SCENARIOS)))
        return 0

    services = args.services or sorted(SCENARIOS)
    unknown = [s for s in services if s not in SCENARIOS]
    if unknown:
        sys.stderr.write("error: unknown service(s): %s\n" % ", ".join(unknown))
        return 1

    only = None
    if args.only:
        if args.cleanup:
            sys.stderr.write("error: --only cannot be used with --cleanup\n")
            return 1
        try:
            only = parse_only(args.only, args.services)
        except ValueError as error:
            sys.stderr.write("error: %s\n" % error)
            return 1
        services = args.services or sorted(only)

    creds = {}
    secrets = {}
    if not args.dry_run:
        load_env(args.env_file)
        missing = [var for var in REQUIRED_ENV if not os.environ.get(var)]
        if missing:
            sys.stderr.write("error: missing environment variable(s): %s\n" % ", ".join(missing))
            return 1
        creds = {
            "client_id": os.environ["FALCON_CLIENT_ID"],
            "client_secret": os.environ["FALCON_CLIENT_SECRET"],
            "base_url": os.environ.get("FALCON_CLOUD") or "us-1",
        }
        if os.environ.get("FALCON_MEMBER_CID"):
            creds["member_cid"] = os.environ["FALCON_MEMBER_CID"]
        secrets = {name: os.environ[name] for name in SECRET_ENV if len(os.environ.get(name, "")) >= 6}

    recorders = []
    for service in services:
        print("Recording %s" % service)
        # Each service gets its own Sanitizer, so its fake IDs do not depend
        # on the other services that are recorded in the same run.
        rec = Recorder(
            service, Sanitizer(hex64_ids=service in HEX64_ID_SERVICES), args.dry_run, args.wait, args.cleanup
        )
        rec.rtr_device_id = args.rtr_device_id
        SCENARIOS[service](rec, creds)
        recorders.append(rec)

    if args.dry_run or args.cleanup:
        return 0

    if only:
        problems = []
        for rec in recorders:
            # A case that depends on a live response (a paused connection,
            # for example) is not always recorded.
            missing = sorted(case for case in only[rec.service] if rec.files.get(case) is None)
            problems += ["%s/%s was not recorded" % (rec.service, case) for case in missing]
            problems += ["%s has other fake values than its file" % name for name in order_problems(rec, only[rec.service])]
        if problems:
            sys.stderr.write(
                "error: --only cannot keep the other files of the service; no files written. "
                "Record the whole service instead:\n"
            )
            sys.stderr.write("".join("  %s\n" % p for p in problems))
            return 1
        for rec in recorders:
            rec.files = {case: data for case, data in rec.files.items() if case in only[rec.service]}

    # Check every file before any file is written.
    outputs = {}
    problems = []
    for rec in recorders:
        for case, data in rec.files.items():
            text = json.dumps(data, indent=2, sort_keys=True) + "\n"
            # Check against the values that every service saw.
            leaks = sorted({found for other in recorders for found in other.sanitizer.leaks(text, secrets)})
            if leaks:
                problems.append("%s/%s: %s" % (rec.service, case, ", ".join(leaks)))
            outputs[FIXTURES_DIR / rec.service / (case + ".json")] = text
    if problems:
        sys.stderr.write("error: tenant data found after sanitizing; no files written:\n")
        sys.stderr.write("".join("  %s\n" % p for p in problems))
        return 1

    for path, text in sorted(outputs.items()):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    print("Wrote %d fixture file(s) to %s" % (len(outputs), FIXTURES_DIR))
    return 0


if __name__ == "__main__":
    sys.exit(main())
