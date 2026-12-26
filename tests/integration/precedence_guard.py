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

"""Snapshot, restore and verify the policy precedence and default prevention settings of a Falcon tenant.

Precedence is a tenant-wide setting, so every live test of a precedence
module (the fixture recorder and the integration targets) runs between a
snapshot and a restore. The snapshot also keeps the prevention settings of
the platform_default prevention policies of the CID, which the
prevention_policy target changes with FALCON_TEST_DEFAULT_POLICY=1, and the
restore sends back each setting that differs. This script does not import the collection, so a bug
in a module cannot also break the restore.

It deletes only the policies of the CID of the credentials that are not in
the snapshot and whose name starts with the --prefix (case-sensitive). The
prefix must be 'ansible-int-' or 'ansible-unit-fixture-' and more after it.

Credentials are read from a .env file (or --env-file) or from the
environment: FALCON_CLIENT_ID and FALCON_CLIENT_SECRET, optional FALCON_CLOUD
and FALCON_MEMBER_CID. The API client needs the Prevention policies, Sensor
update policies and Response policies [READ, WRITE] scopes and the Sensor
download [READ] scope.

Exit codes: 0 success, 1 the tenant differs from the snapshot or an API call
failed, 2 a safety check refused to go on or the credentials are missing.

Usage:
    uv run tests/integration/precedence_guard.py whoami
    uv run tests/integration/precedence_guard.py snapshot --out /tmp/x/snapshot.json
    uv run tests/integration/precedence_guard.py restore --snapshot F --prefix ansible-int-prec-
    uv run tests/integration/precedence_guard.py verify --snapshot F --prefix ansible-int-prec-
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

COLLECTION_ROOT = Path(__file__).resolve().parent.parent.parent
PLATFORMS = ("Windows", "Mac", "Linux")
DEFAULT_NAME = "platform_default"
PAGE_LIMIT = 5000
# The test prefixes of tests/README.md, with a part after them, so that a short
# prefix such as 'ansible-' cannot match a real policy.
PREFIX_RE = re.compile(r"^ansible-(int|unit-fixture)-[a-z0-9]")


def die(msg):
    """Stop with exit code 2: a safety check refused to go on."""
    # sys.exit("text") exits 1, and verify uses 1 for "the tenant differs".
    print(msg, file=sys.stderr)
    sys.exit(2)


def services(creds):
    """Return (kind, service, search_method_name) for each policy type."""
    from falconpy import PreventionPolicy, ResponsePolicies, SensorUpdatePolicy  # pylint: disable=import-outside-toplevel

    return [
        ("prevention", PreventionPolicy(**creds), "query_combined_policies"),
        ("sensor_update", SensorUpdatePolicy(**creds), "query_combined_policies_v2"),
        ("response", ResponsePolicies(**creds), "query_combined_policies"),
    ]


def load_creds(env_file):
    """Read the credentials from .env or the environment."""
    path = Path(env_file) if env_file else COLLECTION_ROOT / ".env"
    if path.is_file():
        from dotenv import load_dotenv  # pylint: disable=import-outside-toplevel

        load_dotenv(dotenv_path=path, override=False)
    elif env_file:
        die("env file not found: %s" % env_file)
    missing = [v for v in ("FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET") if not os.environ.get(v)]
    if missing:
        die("error: missing environment variable(s): %s" % ", ".join(missing))
    creds = {
        "client_id": os.environ["FALCON_CLIENT_ID"],
        "client_secret": os.environ["FALCON_CLIENT_SECRET"],
        "base_url": os.environ.get("FALCON_CLOUD") or "us-1",
    }
    if os.environ.get("FALCON_MEMBER_CID"):
        creds["member_cid"] = os.environ["FALCON_MEMBER_CID"]
    return creds


def errors_of(response):
    """Return the API errors of a FalconPy response."""
    return (response.get("body") or {}).get("errors")


def read_cid(creds):
    """Return (lowercase 32-character CID, API base URL) of the credentials."""
    from falconpy import SensorDownload  # pylint: disable=import-outside-toplevel

    service = SensorDownload(**creds)
    response = service.get_sensor_installer_ccid()
    if response["status_code"] != 200:
        sys.exit("error: cannot read the CID (needs Sensor download [READ]): %s" % errors_of(response))
    # The CCID is '<cid>-<checksum>'.
    cid = response["body"]["resources"][0].rsplit("-", 1)[0].lower()
    # FalconPy moves to the cloud that the token API names, so read the URL after the call.
    return cid, service.base_url


def own_cid(creds):
    """Return the lowercase 32-character CID of the credentials."""
    return read_cid(creds)[0]


def read_all(service, method, platform):
    """Return every policy of the platform in precedence order."""
    policies = []
    while True:
        response = getattr(service, method)(
            filter="platform_name:'%s'" % platform, sort="precedence.asc", offset=len(policies), limit=PAGE_LIMIT
        )
        if response["status_code"] != 200:
            sys.exit(
                "error: %s.%s search failed on %s: %s" % (type(service).__name__, method, platform, errors_of(response))
            )
        body = response["body"]
        page = body.get("resources") or []
        policies.extend(page)
        total = ((body.get("meta") or {}).get("pagination") or {}).get("total", 0)
        # Stop on an empty page too, so a wrong total cannot loop forever.
        if not page or len(policies) >= total:
            return policies


def own_order(policies, cid):
    """Return the IDs of the CID's own non-default policies, in order."""
    return [p["id"] for p in policies if p.get("name") != DEFAULT_NAME and (p.get("cid") or "").lower() == cid]


# The keys of a stored prevention setting value that an update sends back.
SETTING_KEYS = ("enabled", "detection", "prevention")


def default_settings(policies, cid):
    """Return {policy ID: {setting ID: value}} of the CID's own platform_default prevention policies.

    The prevention_policy target changes a setting of a default policy, so
    the snapshot keeps every setting of each one, with only the keys that an
    update sends.
    """
    found = {}
    for p in policies:
        if p.get("name") != DEFAULT_NAME or (p.get("cid") or "").lower() != cid:
            continue
        found[p["id"]] = {
            s["id"]: {k: v for k, v in (s.get("value") or {}).items() if k in SETTING_KEYS}
            for category in p.get("prevention_settings") or []
            for s in category.get("settings") or []
        }
    return found


def settings_diff(expected, policies, cid):
    """Return {policy ID: [settings to send]} for the default policies whose settings differ from expected."""
    current = {}
    for key, (_service, found) in policies.items():
        if key.startswith("prevention:"):
            current.update(default_settings(found, cid))
    diff = {}
    for policy_id, settings in expected.items():
        if policy_id not in current:
            print("warning: default prevention policy %s no longer exists" % policy_id)
            continue
        # Send only IDs the policy still has; an unknown ID on a default policy is untested.
        for setting_id in sorted(set(settings) - set(current[policy_id])):
            print("warning: default prevention policy %s no longer has setting %s" % (policy_id, setting_id))
        changed = [
            {"id": setting_id, "value": value}
            for setting_id, value in sorted(settings.items())
            if setting_id in current[policy_id] and current[policy_id][setting_id] != value
        ]
        if changed:
            diff[policy_id] = changed
    return diff


def find_test_policies(policies, snapshot_ids, prefix, cid):
    """Return the policies that the test made: of the CID, not in the snapshot, name starts with prefix.

    The snapshot has only the CID's own policies, so a policy of another CID
    (Flight Control) is never a test policy, even when its name matches.
    """
    return [
        p
        for p in policies
        if (p.get("cid") or "").lower() == cid
        and p["id"] not in snapshot_ids
        and (p.get("name") or "").startswith(prefix)
    ]


def current_state(creds):
    """Return {key: (service, policies)} for the 9 policy type and platform pairs."""
    state = {}
    for kind, service, method in services(creds):
        for platform in PLATFORMS:
            state["%s:%s" % (kind, platform)] = (service, read_all(service, method, platform))
    return state


def cmd_whoami(creds, _args):
    """Print the CID and the cloud of the credentials."""
    cid, base_url = read_cid(creds)
    print("CID: %s" % cid)
    print("API: %s" % base_url)
    return 0


def cmd_snapshot(creds, args):
    """Save the precedence order of every policy type and platform."""
    out = Path(args.out)
    if out.exists():
        die("refusing to overwrite %s" % out)
    cid = own_cid(creds)
    state = current_state(creds)
    orders = {key: own_order(policies, cid) for key, (_service, policies) in state.items()}
    settings = {}
    for key, (_service, policies) in state.items():
        if key.startswith("prevention:"):
            settings.update(default_settings(policies, cid))
    # Policy IDs are tenant data: keep the file private to the user.
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"cid": cid, "orders": orders, "default_settings": settings}, f, indent=2)
    print(
        "Saved %d precedence orders and the settings of %d default prevention policies to %s"
        % (len(orders), len(settings), out)
    )
    return 0


def load_snapshot(creds, args):
    """Read the snapshot and check that it is for the CID of the credentials."""
    try:
        snapshot = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        die("cannot read the snapshot %s: %s" % (args.snapshot, error))
    cid = own_cid(creds)
    if snapshot.get("cid") != cid:
        die("snapshot is for another CID")
    return snapshot, cid


def existing(expected, policies):
    """Return expected without the IDs that no longer exist, and warn for each."""
    ids = {p["id"] for p in policies}
    for policy_id in expected:
        if policy_id not in ids:
            print("warning: %s no longer exists" % policy_id)
    return [i for i in expected if i in ids]


def cmd_restore(creds, args):
    """Delete the test policies and put back the snapshot order."""
    snapshot, cid = load_snapshot(creds, args)
    snapshot_ids = {i for ids in snapshot["orders"].values() for i in ids}
    failed = False
    state = current_state(creds)
    for key, (service, policies) in state.items():
        leftovers = [p["id"] for p in find_test_policies(policies, snapshot_ids, args.prefix, cid)]
        if leftovers:
            # The API does not delete an enabled policy.
            service.perform_policies_action(action_name="disable", ids=leftovers)
            response = service.delete_policies(ids=leftovers)
            if response["status_code"] != 200:
                print("error: %s: delete failed: %s" % (key, errors_of(response)))
                failed = True
                continue
            print("%s: deleted %d test policies" % (key, len(leftovers)))
        policies = [p for p in policies if p["id"] not in leftovers]
        expected = existing(snapshot["orders"][key], policies)
        current = own_order(policies, cid)
        wanted = expected + [i for i in current if i not in expected]
        if wanted and wanted != current:
            platform = key.split(":", 1)[1]
            response = service.set_policies_precedence(body={"ids": wanted, "platform_name": platform})
            if response["status_code"] != 200:
                print("error: %s: restore failed: %s" % (key, errors_of(response)))
                failed = True
                continue
            print("%s: precedence restored" % key)
    # A snapshot of an older guard has no settings.
    prevention = state["prevention:Mac"][0]
    for policy_id, changed in settings_diff(snapshot.get("default_settings") or {}, state, cid).items():
        response = prevention.update_policies(body={"resources": [{"id": policy_id, "settings": changed}]})
        if response["status_code"] != 200:
            print("error: default prevention policy %s: settings restore failed: %s" % (policy_id, errors_of(response)))
            failed = True
            continue
        print("default prevention policy %s: %d settings restored" % (policy_id, len(changed)))
    return 1 if failed else 0


def cmd_verify(creds, args):
    """Compare the tenant with the snapshot and list any test policy left."""
    snapshot, cid = load_snapshot(creds, args)
    snapshot_ids = {i for ids in snapshot["orders"].values() for i in ids}
    problems, leftovers = 0, 0
    state = current_state(creds)
    for key, (_service, policies) in state.items():
        for p in find_test_policies(policies, snapshot_ids, args.prefix, cid):
            print("LEFTOVER %s: %s %s" % (key, p["id"], p.get("name")))
            leftovers += 1
        expected = existing(snapshot["orders"][key], policies)
        wanted = set(expected)
        # Compare only the relative order of the snapshot IDs: a policy that
        # someone else makes during the test does not fail the check.
        actual = [i for i in own_order(policies, cid) if i in wanted]
        if actual != expected:
            print("DIFF %s:\n  expected %s\n  actual   %s" % (key, expected, actual))
            problems += 1
    expected_settings = snapshot.get("default_settings") or {}
    for policy_id, changed in settings_diff(expected_settings, state, cid).items():
        print("DIFF default prevention policy %s: settings %s" % (policy_id, ", ".join(s["id"] for s in changed)))
        problems += 1
    if problems or leftovers:
        return 1
    print(
        "OK: %d precedence orders and the settings of %d default prevention policies match the snapshot, "
        "0 test policies left" % (len(snapshot["orders"]), len(expected_settings))
    )
    return 0


def main(argv=None):
    """Parse the arguments (sys.argv when argv is None) and run the command."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--env-file", help="read the credentials from this file instead of .env")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("whoami", help="print the CID and cloud of the credentials")
    snap = sub.add_parser(
        "snapshot", help="save the precedence order of every policy type and platform, and the default prevention settings"
    )
    snap.add_argument("--out", required=True)
    for name, text in (("restore", "delete test policies and put back the order"), ("verify", "compare with the snapshot")):
        p = sub.add_parser(name, help=text)
        p.add_argument("--snapshot", required=True)
        p.add_argument(
            "--prefix",
            required=True,
            help="name prefix of the test policies: 'ansible-int-' or 'ansible-unit-fixture-' and more",
        )
    args = parser.parse_args(argv)
    if args.command in ("restore", "verify") and not PREFIX_RE.match(args.prefix):
        # Fail before any API call, so a typo or a short prefix cannot delete a real policy.
        die("prefix must be 'ansible-int-' or 'ansible-unit-fixture-' and more, for example ansible-int-prec-")
    creds = load_creds(args.env_file)
    handler = {"whoami": cmd_whoami, "snapshot": cmd_snapshot, "restore": cmd_restore, "verify": cmd_verify}
    return handler[args.command](creds, args)


if __name__ == "__main__":
    sys.exit(main())
