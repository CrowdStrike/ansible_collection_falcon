# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared code of the exclusion modules.

The ML and sensor visibility exclusion APIs have the same calls, the same
host group rules and the same search. Each module gives an ExclusionKind with
its labels and the hooks for its own fields, and calls execute() or
execute_info() with its FalconPy class.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.diff_utils import (
    set_diff,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    call_with_retries,
    check_falconpy_version,
    check_status as shared_check_status,
    escape_fql_value,
    fetch_all_pages,
    handle_return_errors,
)

# The search returns nothing, with no error, above 500. Also used as the
# number of IDs in each get call.
MAX_LIMIT = 500

SORT_CHOICES = [
    "value.asc",
    "value.desc",
    "created_on.asc",
    "created_on.desc",
    "last_modified.asc",
    "last_modified.desc",
]

# The API makes an exclusion global when this value is in its groups.
GLOBAL_GROUP = "all"

EMPTY_GROUPS_MSG = (
    "Parameter 'host_groups' must name at least one host group; "
    "use apply_globally to apply the exclusion to all hosts"
)

GLOBAL_CURRENT_MSG = (
    "The exclusion is global; set apply_globally: false and "
    "purge_host_groups: true to apply it to host groups"
)


class ExclusionKind(object):
    """The labels and the field hooks of one exclusion type.

    label is the singular name ("ML exclusion"), article_label the name with
    its article ("an ML exclusion"), and id_param the name of the ID option.
    The result key is the label in snake case. The hooks
    get the module (and the current exclusion) and handle the fields that
    only this type has:

    validate(module): fail on bad values of the type fields (state=present).
    create_fields(module): return the type fields of the create body. It can
        fail when a field that a create needs is missing.
    changed_fields(module, current): return the type fields that differ.
    diff_fields(item): return the type fields of the diff view of item.
    """

    def __init__(self, label, article_label, id_param, *,  # pylint: disable=too-many-arguments
                 validate, create_fields, changed_fields, diff_fields):
        self.label = label
        self.article_label = article_label
        self.id_param = id_param
        self.result_key = label.lower().replace(" ", "_")
        self.validate = validate
        self.create_fields = create_fields
        self.changed_fields = changed_fields
        self.diff_fields = diff_fields

    @property
    def title(self):
        """Return the label with an upper-case first letter."""
        return self.label[:1].upper() + self.label[1:]

    @property
    def create_groups_msg(self):
        """Return the failure message for a create with no host groups."""
        return f"Creating {self.article_label} needs 'host_groups' or 'apply_globally: true'"


def check_status(module, result, query_result, ok_codes, action):
    """Fail on an unexpected status, and on API errors in a success."""
    shared_check_status(module, result, query_result, action, ok_statuses=ok_codes)
    handle_return_errors(module, result, query_result, action)


def deleted_after_search(query_result):
    """Return True for a get_exclusions 404 where each error names a missing ID.

    The API then puts the exclusions that still exist in resources.
    """
    errors = query_result["body"].get("errors") or []
    return query_result["status_code"] == 404 and bool(errors) and all(
        err.get("code") == 404 and err.get("id") for err in errors
    )


def gone_before_delete(delete_result):
    """Return True for a delete 404 where each error is a 404 (no such ID)."""
    errors = delete_result["body"].get("errors") or []
    return delete_result["status_code"] == 404 and bool(errors) and all(
        err.get("code") == 404 for err in errors
    )


def _normalize_ids(group_ids):
    """Return the stripped, lowercased IDs, each once, in order."""
    return list(dict.fromkeys(group_id.strip().lower() for group_id in group_ids))


def validate_host_groups(module):
    """Fail on host_groups values that need no API call to refuse."""
    params = module.params
    host_groups = params["host_groups"]
    if host_groups is None:
        return
    if not host_groups:
        module.fail_json(msg=EMPTY_GROUPS_MSG)
    if any(not group_id.strip() for group_id in host_groups):
        module.fail_json(msg="Parameter 'host_groups' must not contain an empty ID")
    if any(group_id.strip().lower() == GLOBAL_GROUP for group_id in host_groups):
        module.fail_json(
            msg="Parameter 'host_groups' must not contain 'all'; "
            "use apply_globally to apply the exclusion to all hosts"
        )
    if params["apply_globally"]:
        module.fail_json(
            msg="Parameters 'apply_globally: true' and 'host_groups' are mutually exclusive"
        )


def wanted_host_groups(params):
    """Return the stripped, lowercased host group IDs, each once, in order."""
    host_groups = params["host_groups"]
    if host_groups is None:
        return None
    return _normalize_ids(host_groups)


def current_host_groups(current):
    """Return the lowercased host group IDs of the current exclusion."""
    return [
        group["id"].strip().lower()
        for group in current.get("groups") or []
        if (group.get("id") or "").strip()
    ]


def groups_body(is_global, group_ids):
    """Return the groups list that the API takes.

    Raise ValueError for a blank ID or "all": the API stores a blank ID as an
    empty group and makes the exclusion global on "all".
    """
    if is_global:
        return [GLOBAL_GROUP]
    ids = _normalize_ids(group_ids)
    if any(not group_id or group_id == GLOBAL_GROUP for group_id in ids):
        raise ValueError("host group IDs must not be empty or 'all'")
    return ids


def resolve_groups(module, current, create_msg):
    """Return (global, group IDs) that the user wants, or None for no change.

    create_msg is the failure message for a create with no host groups.
    """
    # Refuse "all", blank IDs and apply_globally with host_groups here too, so
    # that no caller can send them by skipping its own validation.
    validate_host_groups(module)
    params = module.params
    apply_globally = params["apply_globally"]
    host_groups = wanted_host_groups(params)

    if apply_globally:
        return True, []

    if current is None:
        if host_groups is None:
            module.fail_json(
                msg=create_msg,
                changed=False,
            )
        return False, host_groups

    current_global = bool(current.get("applied_globally"))
    if host_groups is None:
        if apply_globally is False and current_global:
            module.fail_json(msg=GLOBAL_CURRENT_MSG, changed=False)
        return None

    # Leaving global needs apply_globally: false and purge (a user decision).
    if current_global and (apply_globally is not False or not params["purge_host_groups"]):
        module.fail_json(msg=GLOBAL_CURRENT_MSG, changed=False)

    if params["purge_host_groups"]:
        return False, host_groups

    current_ids = current_host_groups(current)
    return False, current_ids + [gid for gid in host_groups if gid not in current_ids]


# The exclusion modules


def argspec(kind, type_args):
    """Return the argument spec of an exclusion module with its type options."""
    args = falconpy_arg_spec()
    args.update(
        state={"type": "str", "choices": ["present", "absent"], "default": "present"},
        value={"type": "str", "required": False},
    )
    args[kind.id_param] = {"type": "str", "required": False}
    args.update(type_args)
    args.update(
        host_groups={"type": "list", "elements": "str", "required": False},
        purge_host_groups={"type": "bool", "default": False},
        apply_globally={"type": "bool", "required": False},
        comment={"type": "str", "required": False},
    )
    return args


class _Exclusions(object):
    """The calls of one run of an exclusion module."""

    def __init__(self, module, kind, falcon):
        self.module = module
        self.kind = kind
        self.falcon = falcon
        self.action = f"managing the {kind.label}"

    def check(self, result, query_result, ok_codes):
        """Fail on an API error or an unexpected status of a call."""
        check_status(self.module, result, query_result, ok_codes, self.action)

    def get_by_id(self, object_id):
        """Return the exclusion with this ID, or None when the API returns 404."""
        query_result = call_with_retries(self.falcon.get_exclusions, ids=[object_id])
        if query_result["status_code"] == 404:
            return None
        self.check({"changed": False}, query_result, (200,))
        # Use only the exclusion with this ID; a delete must not get another one.
        for item in query_result["body"].get("resources") or []:
            if (item.get("id") or "").lower() == object_id:
                return item
        return None

    def find_by_value(self, value):
        """Return the exclusion with exactly this value, or None."""
        query_result = call_with_retries(
            self.falcon.query_exclusions, filter=f"value:'{escape_fql_value(value)}'", limit=MAX_LIMIT
        )
        self.check({"changed": False}, query_result, (200,))
        ids = query_result["body"].get("resources") or []
        if not ids:
            return None

        get_result = call_with_retries(self.falcon.get_exclusions, ids=ids)
        # An exclusion deleted after the search gives 404 with its ID, and the
        # others in resources. Keep the others.
        if not deleted_after_search(get_result):
            self.check({"changed": False}, get_result, (200,))
        # The value filter is exact already; keep only exact values as a guard.
        matches = [
            item
            for item in get_result["body"].get("resources") or []
            if item.get("value") == value
        ]
        if len(matches) > 1:
            self.module.fail_json(
                msg=f"More than one {self.kind.label} has the value {value}", changed=False
            )

        return matches[0] if matches else None

    def diff_view(self, item):
        """Return the compared fields of an exclusion for the diff."""
        if not item:
            return {}
        view = {
            "value": item.get("value"),
            "host_groups": sorted(current_host_groups(item)),
            "applied_globally": bool(item.get("applied_globally")),
        }
        view.update(self.kind.diff_fields(item))
        return view

    def changed_fields(self, current):
        """Return the update body fields that differ from the current exclusion."""
        params = self.module.params
        changes = {}

        if (
            params[self.kind.id_param]
            and params["value"] is not None
            and params["value"] != current.get("value")
        ):
            changes["value"] = params["value"]

        changes.update(self.kind.changed_fields(self.module, current))

        groups = resolve_groups(self.module, current, self.kind.create_groups_msg)
        if groups is not None:
            is_global, group_ids = groups
            current_global = bool(current.get("applied_globally"))
            if is_global != current_global or (
                not is_global and set(group_ids) != set(current_host_groups(current))
            ):
                # The API replaces the whole list, so send the full wanted list.
                changes["groups"] = groups_body(is_global, group_ids)

        return changes

    def predicted_view(self, current, changes):
        """Return the diff view of the exclusion after the changes."""
        after = self.diff_view(current)
        if "value" in changes:
            after["value"] = changes["value"]
        after.update(
            (key, value) for key, value in self.kind.diff_fields(changes).items() if key in changes
        )
        if "groups" in changes:
            is_global = changes["groups"] == [GLOBAL_GROUP]
            after["applied_globally"] = is_global
            after["host_groups"] = [] if is_global else sorted(changes["groups"])
        return after

    def write(self, result, method, ok_codes, **kwargs):
        """Send a write call; every failure from here on reports changed=true."""
        # execute() reads result["changed"] on an exception: a write that
        # raised can still have reached the API.
        result["changed"] = True
        write_result = method(**kwargs)
        self.check(result, write_result, ok_codes)
        return write_result

    def create(self, result):
        """Create the exclusion."""
        params = self.module.params
        type_fields = self.kind.create_fields(self.module)
        is_global, group_ids = resolve_groups(self.module, None, self.kind.create_groups_msg)
        body = dict(value=params["value"], **type_fields)
        body["groups"] = groups_body(is_global, group_ids)
        if params["comment"] is not None:
            body["comment"] = params["comment"]

        after = dict(value=body["value"], **type_fields)
        after["applied_globally"] = is_global
        after["groups"] = [{"id": group_id} for group_id in group_ids]
        result["changed"] = True
        set_diff(self.module, result, {}, self.diff_view(after))
        if self.module.check_mode:
            result[self.kind.result_key] = after
            return

        create_result = self.write(result, self.falcon.create_exclusions, (200, 201), body=body)
        result[self.kind.result_key] = (create_result["body"].get("resources") or [None])[0]

    def present(self, result, current):
        """Create the exclusion, or update the values that differ."""
        if current is None:
            self.create(result)
            return

        changes = self.changed_fields(current)
        result[self.kind.result_key] = current
        if not changes:
            return

        result["changed"] = True
        set_diff(self.module, result, self.diff_view(current), self.predicted_view(current, changes))
        if self.module.check_mode:
            return

        body = dict(id=current["id"], **changes)
        if self.module.params["comment"] is not None:
            body["comment"] = self.module.params["comment"]
        update_result = self.write(result, self.falcon.update_exclusions, (200,), body=body)
        result[self.kind.result_key] = (update_result["body"].get("resources") or [None])[0]

    def absent(self, result, current):
        """Delete the exclusion when it exists."""
        if current is None:
            return

        result["changed"] = True
        set_diff(self.module, result, self.diff_view(current), {})
        if self.module.check_mode:
            return

        kwargs = {"ids": [current["id"]]}
        if self.module.params["comment"] is not None:
            kwargs["comment"] = self.module.params["comment"]
        delete_result = self.falcon.delete_exclusions(**kwargs)
        if gone_before_delete(delete_result):
            # Another run, or the deletion of its last host group, deleted the
            # exclusion after the read. It is absent, so this run changed nothing.
            result["changed"] = False
            result.pop("diff", None)
            return
        self.check(result, delete_result, (200,))


def validate_params(module, kind):
    """Validate the arguments of an exclusion module that need no API call."""
    params = module.params

    if params["value"] is not None and not params["value"].strip():
        module.fail_json(msg="Parameter 'value' must not be empty")

    object_id = params[kind.id_param]
    if object_id is not None and not object_id.strip():
        module.fail_json(msg=f"Parameter '{kind.id_param}' must not be empty")

    # A delete does not use the other options, so do not refuse their values.
    if params["state"] == "absent":
        return

    kind.validate(module)
    validate_host_groups(module)


def execute(module, kind, service_class):
    """Run an exclusion module and exit with its result."""
    check_falconpy_version(module)
    validate_params(module, kind)

    result = dict(changed=False)
    falcon = authenticate(module, service_class)
    run = _Exclusions(module, kind, falcon)

    try:
        object_id = module.params[kind.id_param]
        if object_id:
            object_id = object_id.strip().lower()
            current = run.get_by_id(object_id)
            if current is None and module.params["state"] == "present":
                module.fail_json(msg=f"{kind.title} not found: {object_id}", **result)
        else:
            current = run.find_by_value(module.params["value"])

        if module.params["state"] == "present":
            run.present(result, current)
        else:
            run.absent(result, current)

    except Exception as e:
        # result["changed"] is true once write() sent a call.
        module.fail_json(
            msg=f"An error occurred while managing the {kind.label}: {str(e)}",
            **result,
        )

    module.exit_json(**result)


# The exclusion info modules


def info_argspec():
    """Return the argument spec of an exclusion info module."""
    args = falconpy_arg_spec()
    args.update(
        ids={"type": "list", "elements": "str", "required": False},
        value={"type": "str", "required": False},
        filter={"type": "str", "required": False},
        sort={"type": "str", "choices": SORT_CHOICES, "required": False},
    )
    return args


INFO_MUTUALLY_EXCLUSIVE = [
    ("ids", "value"),
    ("ids", "filter"),
    ("ids", "sort"),
]


def validate_info(module):
    """Validate the arguments of an exclusion info module before any API call."""
    ids = module.params["ids"]
    if ids is not None and any(not object_id.strip() for object_id in ids):
        module.fail_json(msg="Parameter 'ids' must not contain an empty ID")

    if module.params["value"] is not None and not module.params["value"]:
        module.fail_json(msg="Parameter 'value' must not be empty")


def build_filter(module):
    """Build the FQL filter from the value and filter options."""
    value = module.params["value"]
    user_filter = module.params["filter"]

    if value is None:
        return user_filter

    value_filter = f"value:'{escape_fql_value(value)}'"
    if user_filter:
        # The parentheses keep a "," (OR) in the user filter under the "+" (AND).
        return f"{value_filter}+({user_filter})"

    return value_filter


class _ExclusionsInfo(object):
    """The calls of one run of an exclusion info module."""

    def __init__(self, module, label, plural, falcon):
        self.module = module
        self.title = label[:1].upper() + label[1:]
        self.action = f"getting {plural}"
        self.falcon = falcon
        self.key = label.lower().replace(" ", "_") + "s"

    def fail_unexpected_status(self, query_result, result):
        """Fail on a non-200 status, also when the API gives no errors."""
        shared_check_status(self.module, result, query_result, self.action, ok_statuses=(200,))

    def get_by_ids(self, ids, result):
        """Get exclusions by ID into result, and fail when an ID does not exist."""
        errors = []
        missing = []

        for start in range(0, len(ids), MAX_LIMIT):
            query_result = call_with_retries(self.falcon.get_exclusions, ids=ids[start:start + MAX_LIMIT])
            body = query_result["body"]
            # A missing ID gives 404, and the exclusions that exist are in resources.
            result[self.key].extend(body.get("resources") or [])

            chunk_errors = body.get("errors") or []
            chunk_missing = [
                err.get("id") for err in chunk_errors if err.get("code") == 404 and err.get("id")
            ]
            if chunk_missing:
                errors.extend(chunk_errors)
                missing.extend(chunk_missing)
                continue

            self.fail_unexpected_status(query_result, result)

        if missing:
            result["errors"] = errors
            self.module.fail_json(
                msg=f"{self.title} not found: {', '.join(missing)}",
                **result,
            )

    def search(self, result):
        """Search for exclusions, read every page, then get the objects into result."""
        args = {}
        fql = build_filter(self.module)
        if fql:
            args["filter"] = fql
        if self.module.params["sort"]:
            args["sort"] = self.module.params["sort"]

        # A 429 or a 5xx on a page is retried first, then the module fails.
        ids, dummy = fetch_all_pages(
            self.module, result, self.falcon.query_exclusions, args, MAX_LIMIT,
            action=self.action, id_key=None, first_offset=None,
        )

        # The get call keeps the order of the IDs, so the sort of the search stays.
        for start in range(0, len(ids), MAX_LIMIT):
            query_result = call_with_retries(self.falcon.get_exclusions, ids=ids[start:start + MAX_LIMIT])
            body = query_result["body"]
            # An exclusion deleted after the search gives 404 with its ID, and
            # the others in resources. Keep the others.
            if not deleted_after_search(query_result):
                self.fail_unexpected_status(query_result, result)
            result[self.key].extend(body.get("resources") or [])

        value = self.module.params["value"]
        if value is not None:
            # The value filter is exact already; keep only exact values as a guard.
            result[self.key] = [item for item in result[self.key] if item.get("value") == value]


def execute_info(module, label, plural, service_class):
    """Run an exclusion info module and exit with its result.

    label is the singular name of the type ("ML exclusion"), plural its plural
    name. The result key is the label in snake case with an "s".
    """
    check_falconpy_version(module)
    validate_info(module)

    falcon = None
    run = _ExclusionsInfo(module, label, plural, falcon)
    result = {"changed": False, run.key: []}

    ids = module.params["ids"]
    # An empty list from a playbook means "no IDs", not "all exclusions".
    # Exit before authenticate(), so that it makes no token request.
    if ids is not None and not ids:
        module.exit_json(**result)

    run.falcon = authenticate(module, service_class)

    try:
        if ids is not None:
            # The API IDs are lower case, and repeated IDs come back repeated,
            # so send each ID once, stripped, in lower case and in order.
            run.get_by_ids(list(dict.fromkeys(i.strip().lower() for i in ids)), result)
        else:
            run.search(result)

    except Exception as e:
        # result has the exclusions that were found before the error.
        module.fail_json(
            msg=f"An error occurred while getting {plural}: {str(e)}",
            **result,
        )

    module.exit_json(**result)
