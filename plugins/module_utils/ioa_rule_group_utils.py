# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared code of the custom IOA rule group modules.

A get by ID returns 200 with the missing IDs left out, and also returns
deleted groups (deleted: true), so the modules find the missing IDs
themselves.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import time

from ansible_collections.crowdstrike.falcon.plugins.module_utils.diff_utils import (
    diff_view,
    set_diff,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    call_with_retries,
    check_status,
    escape_fql_value,
    fetch_all_pages,
    find_by_exact_name,
    handle_return_errors,
    same_name,
)

# The option value -> the value that the API stores (lower case).
PLATFORMS = {
    "Windows": "windows",
    "Mac": "mac",
    "Linux": "linux",
}

# The largest page size of a search.
MAX_LIMIT = 500
# The IDs of one get by IDs. The IDs go in the URL, so keep it short.
ID_CHUNK = 100
# The waits (seconds) before each search for a group that a create made
# although it returned a 5xx. A new group can be missing from a search for a few seconds.
CREATE_RECOVERY_WAITS = (2, 4, 8)


def clean_ids(ids):
    """Return the stripped, lowercased IDs, each once, in order, without empty IDs.

    The API stores the IDs in lower case and does not find the upper-case form.
    """
    return list(dict.fromkeys(i.strip().lower() for i in ids if i.strip()))


def get_by_ids(module, result, falcon, ids):
    """Put the rule groups of the IDs in result, in the order of ids, and fail on a missing ID.

    A group with deleted: true counts as missing.

    Args:
        module: The AnsibleModule instance.
        result: The module result. The groups go in result["ioa_rule_groups"].
        falcon: The FalconPy CustomIOA object.
        ids: The rule group IDs.
    """
    if any(not i.strip() for i in ids):
        module.fail_json(msg="Parameter 'ids' must not contain an empty ID", **result)
    ids = clean_ids(ids)
    action = "getting IOA rule groups"
    found = {}
    for start in range(0, len(ids), ID_CHUNK):
        chunk = ids[start:start + ID_CHUNK]
        api_result = call_with_retries(falcon.get_rule_groups, ids=chunk)
        check_status(module, result, api_result, action, ok_statuses=(200,))
        handle_return_errors(module, result, api_result, action)
        for group in (api_result.get("body") or {}).get("resources") or []:
            if isinstance(group, dict) and not group.get("deleted"):
                found[group.get("id")] = group
        result["ioa_rule_groups"] = [found[i] for i in ids if i in found]

    missing = [i for i in ids if i not in found]
    if missing:
        module.fail_json(msg=f"IOA rule group not found: {', '.join(missing)}", **result)


# The CRUD module: rule types, actions, fields, compare and writes.

DEFAULT_COMMENT = "Managed by the crowdstrike.falcon.ioa_rule_group module"
CONFLICT_MSG = "The IOA rule group changed during the run, run the task again"

# The rule type IDs of each platform (the API has one ID per platform and type).
RULE_TYPES = {
    "Windows": {"Process Creation": "1", "File Creation": "2", "Network Connection": "9", "Domain Name": "11"},
    "Mac": {"Process Creation": "5", "File Creation": "6", "Network Connection": "10", "Domain Name": "16"},
    "Linux": {"Process Creation": "12", "File Creation": "13", "Network Connection": "17", "Domain Name": "15"},
}
TYPE_NAMES = sorted(RULE_TYPES["Linux"])
ACTIONS = {"Monitor": 10, "Detect": 20, "Kill Process": 30, "Block Execution": 30}
SEVERITIES = ["critical", "high", "medium", "low", "informational"]

# Option key -> (API field name, label, field type).
FIELDS = {
    "image_filename": ("ImageFilename", "Image Filename", "excludable"),
    "command_line": ("CommandLine", "Command Line", "excludable"),
    "parent_image_filename": ("ParentImageFilename", "Parent Image Filename", "excludable"),
    "parent_command_line": ("ParentCommandLine", "Parent Command Line", "excludable"),
    "grandparent_image_filename": ("GrandparentImageFilename", "Grandparent Image Filename", "excludable"),
    "grandparent_command_line": ("GrandparentCommandLine", "Grandparent Command Line", "excludable"),
    "file_path": ("FilePath", "File Path", "excludable"),
    "remote_ip_address": ("RemoteIPAddress", "Remote IP Address", "excludable"),
    "remote_port": ("RemotePort", "Remote TCP/UDP Port", "excludable"),
    "domain_name": ("DomainName", "Domain Name", "excludable"),
    "file_type": ("FileType", "File Type", "set"),
    "connection_type": ("ConnectionType", "Connection Type", "set"),
}
API_FIELDS = {api: key for key, (api, dummy, dummy2) in FIELDS.items()}
PROCESS_FIELDS = (
    "image_filename", "command_line", "parent_image_filename", "parent_command_line",
    "grandparent_image_filename", "grandparent_command_line",
)
TYPE_FIELDS = {
    "Process Creation": PROCESS_FIELDS,
    "File Creation": PROCESS_FIELDS + ("file_path", "file_type"),
    "Network Connection": PROCESS_FIELDS + ("remote_ip_address", "remote_port", "connection_type"),
    "Domain Name": PROCESS_FIELDS + ("domain_name",),
}
DIFF_FIELDS = {"name": "name", "platform": "platform", "description": "description", "enabled": "enabled"}


def kill_action(platform, rule_type):
    """Return the name of action 30 for the platform and rule type."""
    if platform in ("Windows", "Mac") and rule_type == "Process Creation":
        return "Block Execution"
    return "Kill Process"


def platform_option(stored):
    """Return the option value of a stored (lower case) platform."""
    for option, value in PLATFORMS.items():
        if value == (stored or "").lower():
            return option
    return stored


def validate_rules(module):
    """Check the rules before any API call: names, field keys and the regex rule."""
    rules = module.params["rules"]
    if rules is None:
        return
    seen = set()
    for rule in rules:
        rule["name"] = rule["name"].strip()
        if not rule["name"]:
            module.fail_json(msg="A rule in 'rules' has an empty name")
        if rule["name"] in seen:
            module.fail_json(msg=f"The rule name '{rule['name']}' is in 'rules' more than once")
        seen.add(rule["name"])
        fields = {key: value for key, value in (rule["fields"] or {}).items() if value is not None}
        wrong = sorted(set(fields) - set(TYPE_FIELDS[rule["type"]]))
        if wrong:
            module.fail_json(
                msg=f"Rule '{rule['name']}': the rule type '{rule['type']}' has no field {', '.join(wrong)}; "
                f"its fields are {', '.join(TYPE_FIELDS[rule['type']])}"
            )
        if not any(
            (value if FIELDS[key][2] == "set" else value["include"] != ".*") for key, value in fields.items()
        ):
            module.fail_json(
                msg=f"Rule '{rule['name']}': set an include regex other than '.*' on at least one field, "
                "or a file_type or connection_type value (the API refuses a rule without one)"
            )


def validate_actions(module, platform, result=None):
    """Fail on an action that the rule type of the platform does not have."""
    for rule in module.params["rules"] or []:
        if rule["action"] in ("Kill Process", "Block Execution"):
            allowed = kill_action(platform, rule["type"])
            if rule["action"] != allowed:
                module.fail_json(
                    msg=f"Rule '{rule['name']}': the action of a {platform} {rule['type']} rule is "
                    f"'{allowed}', not '{rule['action']}'",
                    **(result or {}),
                )


def field_key(include, exclude):
    """Return the compare key of an excludable field, or None for a default field."""
    if include in (None, ".*") and not exclude:
        return None
    return (include or ".*", exclude or "")


def live_fields(rule):
    """Return {api name: compare value} of the field_values of a live rule.

    The API returns every field of the type, the unset ones with '.*'.
    """
    fields = {}
    for field in rule.get("field_values") or []:
        values = field.get("values") or []
        if field.get("type") == "set":
            value = tuple(sorted(str(item.get("value")) for item in values))
            if value:
                fields[field.get("name")] = value
            continue
        include = next((v.get("value") for v in values if v.get("label") == "include"), None)
        exclude = next((v.get("value") for v in values if v.get("label") == "exclude"), None)
        value = field_key(include, exclude)
        if value is not None:
            fields[field.get("name")] = value
    return fields


def wanted_fields(rule):
    """Return {api name: compare value} of the fields of a wanted rule."""
    fields = {}
    for key, value in (rule["fields"] or {}).items():
        if value is None:
            continue
        api_name, dummy, kind = FIELDS[key]
        if kind == "set":
            # A value that is in the list twice counts once, as in the API.
            value = tuple(sorted(set(value)))
            if value:
                fields[api_name] = value
            continue
        value = field_key(value["include"], value.get("exclude"))
        if value is not None:
            fields[api_name] = value
    return fields


def field_values(rule, labels):
    """Return the field_values of a write body for a wanted rule.

    labels is {API field name: {value: API label}} of the set fields (set_labels()).
    """
    body = []
    for api_name, value in sorted(wanted_fields(rule).items()):
        key = API_FIELDS[api_name]
        dummy, label, kind = FIELDS[key]
        if kind == "set":
            # The API refuses a set item without its own label (ICMP is 'ICMP (Ping)').
            values = [{"label": labels[api_name][item], "value": item} for item in value]
        else:
            values = [{"label": "include", "value": value[0]}]
            if value[1]:
                values.append({"label": "exclude", "value": value[1]})
        body.append({"name": api_name, "label": label, "type": kind, "values": values})
    return body


def user_fields(fields):
    """Return compare fields in the option form, for the diff."""
    view = {}
    for api_name, value in fields.items():
        key = API_FIELDS.get(api_name, api_name)
        if isinstance(value, tuple) and FIELDS.get(key, ("", "", ""))[2] == "set":
            view[key] = list(value)
        else:
            view[key] = {"include": value[0], "exclude": value[1]}
    return view


def type_name(platform, ruletype_id):
    """Return the rule type name of a rule type ID of the platform."""
    for name, type_id in RULE_TYPES.get(platform, {}).items():
        if type_id == str(ruletype_id):
            return name
    return None


def live_rule_view(platform, rule):
    """Return a live rule in the option form."""
    rtype = type_name(platform, rule.get("ruletype_id")) or rule.get("ruletype_name")
    action = {10: "Monitor", 20: "Detect", 30: kill_action(platform, rtype)}.get(
        rule.get("disposition_id"), rule.get("action_label")
    )
    return {
        "name": rule.get("name"),
        "type": rtype,
        "action": action,
        "severity": (rule.get("pattern_severity") or "").lower(),
        "description": rule.get("description") or "",
        "enabled": bool(rule.get("enabled")),
        "fields": user_fields(live_fields(rule)),
    }


def wanted_rule_view(rule):
    """Return a wanted rule in the option form."""
    return {
        "name": rule["name"],
        "type": rule["type"],
        "action": rule["action"],
        "severity": rule["severity"],
        "description": rule["description"] or "",
        "enabled": rule["enabled"],
        "fields": user_fields(wanted_fields(rule)),
    }


def live_rules(group):
    """Return the rules of a group that are not deleted."""
    return [rule for rule in (group or {}).get("rules") or [] if not rule.get("deleted")]


def group_view(group):
    """Return the group with only its live rules."""
    if group is None:
        return {}
    view = dict(group)
    view["rules"] = live_rules(group)
    return view


def diff_of(group, rules):
    """Return the diff view of a group and a list of rule views."""
    view = diff_view(group, DIFF_FIELDS)
    if group is not None or rules:
        view["rules"] = sorted(rules, key=lambda rule: rule["name"])
    return view


def read_group(module, result, falcon, group_id):
    """Return the group of the ID, or None when it is missing or deleted."""
    api_result = call_with_retries(falcon.get_rule_groups, ids=[group_id])
    check_status(module, result, api_result, "getting the IOA rule group", ok_statuses=(200,))
    handle_return_errors(module, result, api_result, "getting the IOA rule group")
    for group in (api_result.get("body") or {}).get("resources") or []:
        if isinstance(group, dict) and group.get("id") == group_id and not group.get("deleted"):
            return group
    return None


def name_filter(name, platform):
    """Return the FQL filter of a group name and a stored platform value."""
    return f"name:'{escape_fql_value(name)}'+platform:'{platform}'"


def find_group(module, result, falcon):
    """Return the current group by group_id, or by name and platform, or None."""
    params = module.params
    if params["group_id"] is not None:
        return read_group(module, result, falcon, params["group_id"])
    platform = PLATFORMS[params["platform"]]
    return find_by_exact_name(
        module, result, falcon.query_rule_groups_full, name_filter(params["name"], platform), params["name"],
        label="IOA rule group", page_size=MAX_LIMIT,
        match=lambda group: (group.get("platform") or "").lower() == platform,
    )


def plan_group(params, current):
    """Return the group fields that differ, as {field: wanted value}."""
    current = current or {}
    changes = {}
    if params["group_id"] is not None and params["name"] is not None and params["name"] != current.get("name"):
        changes["name"] = params["name"]
    if params["description"] is not None and params["description"] != (current.get("description") or ""):
        changes["description"] = params["description"]
    if params["enabled"] is not None and params["enabled"] != bool(current.get("enabled")):
        changes["enabled"] = params["enabled"]
    return changes


def rule_differs(platform, wanted, live):
    """Return True when a live rule differs from the wanted rule (not its type)."""
    want = wanted_rule_view(wanted)
    have = live_rule_view(platform, live)
    return any(want[key] != have[key] for key in ("action", "severity", "description", "enabled", "fields"))


def set_labels(module, result, falcon, platform, rules):
    """Return {API field name: {value: API label}} of the set fields of the rules, and fail on a wrong value.

    Reads the rule types only when a rule has a set field value.
    """
    needed = {}
    for rule in rules:
        if any(FIELDS[API_FIELDS[name]][2] == "set" for name in wanted_fields(rule)):
            needed[RULE_TYPES[platform][rule["type"]]] = True
    if not needed:
        return {}
    api_result = call_with_retries(falcon.get_rule_types, ids=sorted(needed))
    check_status(module, result, api_result, "getting the IOA rule types", ok_statuses=(200,))
    handle_return_errors(module, result, api_result, "getting the IOA rule types")
    options = {}
    for rule_type in (api_result.get("body") or {}).get("resources") or []:
        if not isinstance(rule_type, dict) or str(rule_type.get("id")) not in needed:
            continue
        for field in rule_type.get("fields") or []:
            if field.get("type") == "set":
                options[field.get("name")] = {
                    str(item.get("value")): item.get("label") for item in field.get("options") or []
                }
    for rule in rules:
        for api_name, value in wanted_fields(rule).items():
            key = API_FIELDS[api_name]
            if FIELDS[key][2] != "set":
                continue
            for item in value:
                if item not in options.get(api_name, {}):
                    module.fail_json(
                        msg=f"Rule '{rule['name']}': '{item}' is not a valid {key} for a {platform} {rule['type']} rule",
                        **result,
                    )
    return options


def plan_rules(module, result, platform, current):
    """Return (delete IDs, rules to create, (rule, instance ID) to update)."""
    params = module.params
    if params["rules"] is None:
        return [], [], []
    by_name = {}
    for rule in live_rules(current):
        by_name.setdefault(rule.get("name"), []).append(rule)
    wanted_names = {rule["name"] for rule in params["rules"]}
    deletes, creates, updates = [], [], []
    for rule in params["rules"]:
        found = by_name.get(rule["name"], [])
        if len(found) > 1:
            module.fail_json(msg=f"More than one rule of the IOA rule group is named '{rule['name']}'", **result)
        if not found:
            creates.append(rule)
        elif str(found[0].get("ruletype_id")) != RULE_TYPES[platform][rule["type"]]:
            # The API ignores a type change in an update.
            deletes.append(found[0]["instance_id"])
            creates.append(rule)
        elif rule_differs(platform, rule, found[0]):
            updates.append((rule, found[0]["instance_id"]))
    if params["purge_rules"]:
        for name, rules in by_name.items():
            if name not in wanted_names:
                deletes.extend(rule["instance_id"] for rule in rules)
    return deletes, creates, updates


def planned_rules(platform, current, plan):
    """Return the rule views after the plan (check mode and the diff)."""
    deletes, creates, updates = plan
    updated = {instance_id: rule for rule, instance_id in updates}
    views = []
    for rule in live_rules(current):
        if rule.get("instance_id") in deletes:
            continue
        if rule.get("instance_id") in updated:
            views.append(wanted_rule_view(updated[rule["instance_id"]]))
        else:
            views.append(live_rule_view(platform, rule))
    views.extend(wanted_rule_view(rule) for rule in creates)
    return views


class GroupWriter:
    """Send the writes of one group, with the version of the last response."""

    def __init__(self, module, result, falcon, comment):
        self.module = module
        self.result = result
        self.falcon = falcon
        self.comment = comment
        self.group = None
        self.labels = {}

    def call(self, method, action, ok_statuses, recover=None, **kwargs):
        """Send a write and return the response; fail on an error or a version conflict.

        After a 5xx, recover() can return True when it found the result of the
        write; then the return value is None.
        """
        earlier = self.result["changed"]
        # A write can apply the change before a timeout or a 5xx.
        self.result["changed"] = True
        api_result = call_with_retries(method, retry_server_errors=False, **kwargs)
        status_code = api_result.get("status_code")
        if recover is not None and isinstance(status_code, int) and 500 <= status_code < 600 and recover():
            return None
        if status_code == 409:
            # The API refused the write (rule group version mismatch).
            self.result["changed"] = earlier
            self.result["errors"] = (api_result.get("body") or {}).get("errors")
            self.module.fail_json(msg=CONFLICT_MSG, **self.result)
        check_status(self.module, self.result, api_result, action, ok_statuses=ok_statuses)
        handle_return_errors(self.module, self.result, api_result, action)
        return api_result

    def take_group(self, api_result):
        """Keep the group of a response, or read it again when the response has none."""
        resources = (api_result.get("body") or {}).get("resources") or []
        if resources and isinstance(resources[0], dict) and "version" in resources[0] and "rules" in resources[0]:
            self.group = resources[0]
        else:
            self.reread()

    def reread(self):
        """Read the group again."""
        group = read_group(self.module, self.result, self.falcon, self.group["id"])
        if group is None:
            self.module.fail_json(msg=f"IOA rule group not found: {self.group['id']}", **self.result)
        self.group = group

    def create_group(self, params, known_ids=()):
        """Create the group.

        known_ids are the IDs of the groups with the name that the search
        before the create found (none, for a create).
        """
        body = {
            "name": params["name"],
            "platform": PLATFORMS[params["platform"]],
            "description": params["description"] or "",
            "comment": self.comment,
        }
        api_result = self.call(
            self.falcon.create_rule_group, "creating the IOA rule group", (200, 201),
            recover=lambda: self.recover_group(params, known_ids), body=body,
        )
        if api_result is None:
            return
        resources = (api_result.get("body") or {}).get("resources") or []
        if not resources or not isinstance(resources[0], dict) or not resources[0].get("id"):
            self.module.fail_json(msg="The API returned no IOA rule group after the create", **self.result)
        self.group = resources[0]

    def recover_group(self, params, known_ids):
        """Return True and keep the group when a create that returned a 5xx made one new group.

        The API can return a 5xx on a create and still create the group. The
        search waits for it, as a new group can be missing from a search for
        a few seconds. known_ids are the IDs that the search before the create
        found (none for a create).
        """
        platform = PLATFORMS[params["platform"]]
        args = {"filter": name_filter(params["name"], platform)}
        for wait in CREATE_RECOVERY_WAITS:
            time.sleep(wait)
            groups, dummy = fetch_all_pages(
                self.module, self.result, self.falcon.query_rule_groups_full, args, MAX_LIMIT,
                action="searching for the IOA rule group",
            )
            new = [
                group for group in groups
                if isinstance(group, dict)
                and same_name(group.get("name"), params["name"])
                and (group.get("platform") or "").lower() == platform
                and group.get("id") not in known_ids
            ]
            if len(new) > 1:
                return False
            if new:
                group = read_group(self.module, self.result, self.falcon, new[0]["id"])
                if group is None:
                    return False
                self.group = group
                self.module.warn(
                    "The API returned an error on the create, but it created the rule group "
                    f"{group['id']}; the module continued with it"
                )
                return True
        return False

    def update_group(self, changes):
        """Update the group with the full body that the API needs."""
        body = {
            "id": self.group["id"],
            "name": changes.get("name", self.group.get("name")),
            "description": changes.get("description", self.group.get("description") or ""),
            "enabled": changes.get("enabled", bool(self.group.get("enabled"))),
            "comment": self.comment,
            "rulegroup_version": self.group.get("version"),
        }
        api_result = self.call(self.falcon.update_rule_group, "updating the IOA rule group", (200,), body=body)
        self.take_group(api_result)

    def delete_rules(self, ids):
        """Delete rules of the group, then read the group again for its version."""
        self.call(
            self.falcon.delete_rules, "deleting IOA rules", (200,),
            rule_group_id=self.group["id"], ids=ids, comment=self.comment,
        )
        self.reread()

    def create_rule(self, platform, rule):
        """Create a rule and return its instance ID."""
        body = {
            "rulegroup_id": self.group["id"],
            "ruletype_id": RULE_TYPES[platform][rule["type"]],
            "disposition_id": ACTIONS[rule["action"]],
            "name": rule["name"],
            "description": rule["description"] or "",
            "pattern_severity": rule["severity"],
            "field_values": field_values(rule, self.labels),
            "comment": self.comment,
        }
        api_result = self.call(self.falcon.create_rule, "creating an IOA rule", (200, 201), body=body)
        resources = (api_result.get("body") or {}).get("resources") or []
        # Each rule create bumps the group version by 1.
        self.group = dict(self.group, version=(self.group.get("version") or 0) + 1)
        if resources and isinstance(resources[0], dict) and resources[0].get("instance_id"):
            return resources[0]["instance_id"]
        self.reread()
        return None

    def update_rules(self, updates):
        """Update rules with all their wanted fields, in one call."""
        version = self.group.get("version")
        rule_updates = [
            {
                "instance_id": instance_id,
                "rulegroup_version": version,
                "name": rule["name"],
                "description": rule["description"] or "",
                "disposition_id": ACTIONS[rule["action"]],
                "pattern_severity": rule["severity"],
                "enabled": rule["enabled"],
                "field_values": field_values(rule, self.labels),
            }
            for rule, instance_id in updates
        ]
        body = {
            "rulegroup_id": self.group["id"],
            "rulegroup_version": version,
            "comment": self.comment,
            "rule_updates": rule_updates,
        }
        api_result = self.call(self.falcon.update_rules_v2, "updating IOA rules", (200,), body=body)
        # The response holds the group, not the rules.
        self.take_group(api_result)


def apply_plan(writer, module, platform, group_changes, plan):
    """Send the writes in order: group, rule deletes, creates, updates, then an enable."""
    deletes, creates, updates = plan
    updates = list(updates)
    enable_last = group_changes.get("enabled") is True
    if group_changes and not enable_last:
        writer.update_group(group_changes)
    if deletes:
        writer.delete_rules(deletes)
    for rule in creates:
        instance_id = writer.create_rule(platform, rule)
        if rule["enabled"]:
            # A new rule is disabled.
            if instance_id is None:
                instance_id = next(
                    r["instance_id"] for r in reversed(live_rules(writer.group)) if r.get("name") == rule["name"]
                )
            updates.append((rule, instance_id))
    if updates:
        writer.update_rules(updates)
    if group_changes and enable_last:
        writer.update_group(group_changes)
    if module.params["rules"] is not None or group_changes:
        writer.reread()


def present(module, result, falcon, current):
    """Create or update the group and its rules."""
    params = module.params
    if current is None and params["group_id"] is not None:
        module.fail_json(msg=f"IOA rule group not found: {params['group_id']}", **result)
    if current is not None:
        platform = platform_option(current.get("platform"))
        if params["platform"] is not None and params["platform"] != platform:
            module.fail_json(
                msg=f"The platform of the IOA rule group is {platform}; the platform of a rule group cannot change",
                **result,
            )
    else:
        platform = params["platform"]
    validate_actions(module, platform, result)

    group_changes = plan_group(params, current)
    if current is None:
        # The create sets the name, the platform and the description; a new group is disabled.
        group_changes = {"enabled": True} if params["enabled"] else {}
    plan = plan_rules(module, result, platform, current)
    # Read calls, also in check mode: the labels of the set fields, and a wrong value fails here.
    labels = set_labels(module, result, falcon, platform, plan[1] + [rule for rule, dummy in plan[2]])
    rules_before = [live_rule_view(platform, rule) for rule in live_rules(current)]
    before = diff_of(current, rules_before) if current is not None else {}

    if current is not None and not group_changes and not any(plan):
        result["ioa_rule_group"] = group_view(current)
        set_diff(module, result, before, before)
        return

    if module.check_mode:
        result["changed"] = True
        result["ioa_rule_group"] = group_view(current)
        planned = dict(current or {}, platform=PLATFORMS[platform])
        planned.update(group_changes)
        if current is None:
            planned.update(name=params["name"], description=params["description"] or "",
                           enabled=bool(params["enabled"]))
        set_diff(module, result, before, diff_of(planned, planned_rules(platform, current, plan)))
        return

    writer = GroupWriter(module, result, falcon, params["comment"] or DEFAULT_COMMENT)
    if current is None:
        # The search before the create found no group with the name and platform.
        writer.create_group(params, known_ids=())
    else:
        writer.group = current
    writer.labels = labels
    apply_plan(writer, module, platform, group_changes, plan)
    if current is None and params["rules"] is None and not group_changes:
        writer.reread()
    result["changed"] = True
    result["ioa_rule_group"] = group_view(writer.group)
    after_rules = [live_rule_view(platform, rule) for rule in live_rules(writer.group)]
    set_diff(module, result, before, diff_of(writer.group, after_rules))


def absent(module, result, falcon, current):
    """Delete the group when it exists."""
    if current is None:
        return
    result["changed"] = True
    platform = platform_option(current.get("platform"))
    before = diff_of(current, [live_rule_view(platform, rule) for rule in live_rules(current)])
    if not module.check_mode:
        writer = GroupWriter(module, result, falcon, module.params["comment"] or DEFAULT_COMMENT)
        writer.call(
            falcon.delete_rule_groups, "deleting the IOA rule group", (200,),
            ids=[current["id"]], comment=writer.comment,
        )
    set_diff(module, result, before, {})


def validate(module):
    """Validate and normalize the options before any API call."""
    params = module.params
    if params["group_id"] is not None:
        params["group_id"] = params["group_id"].strip().lower()
        if not params["group_id"]:
            module.fail_json(msg="Parameter 'group_id' must not be empty")
    if params["name"] is not None:
        params["name"] = params["name"].strip()
        if not params["name"]:
            module.fail_json(msg="Parameter 'name' must not be empty")
    if params["group_id"] is None and params["platform"] is None:
        module.fail_json(msg="Parameter 'platform' is required to find a rule group by 'name'")
    if params["purge_rules"] and params["rules"] is None:
        module.fail_json(msg="Parameter 'purge_rules' needs 'rules'")
    if params["state"] == "present":
        validate_rules(module)
        if params["platform"] is not None:
            validate_actions(module, params["platform"])


def execute(module, service_class):
    """Run the ioa_rule_group module and exit with its result."""
    validate(module)
    result = {"changed": False, "ioa_rule_group": {}}
    falcon = authenticate(module, service_class)
    try:
        current = find_group(module, result, falcon)
        if module.params["state"] == "absent":
            absent(module, result, falcon, current)
        else:
            present(module, result, falcon, current)
    except Exception as e:  # pylint: disable=broad-exception-caught
        # A write can apply the change before a timeout, so keep changed.
        module.fail_json(msg=f"An error occurred while managing the IOA rule group: {e}", **result)
    module.exit_json(**result)
