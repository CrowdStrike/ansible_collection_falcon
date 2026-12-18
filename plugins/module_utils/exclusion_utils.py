# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared code of the exclusion modules.

The ML, sensor visibility, IOA and certificate based exclusion APIs have
the same host group rules and the same find, compare, write and delete flow. Each module gives an
ExclusionKind with its labels, its API (ExclusionApi), its identity option
(Identity) and the hooks for its own fields, and calls execute() or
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
    check_status as shared_check_status,
    escape_fql_value,
    fetch_all_pages,
    handle_return_errors,
)

# The ML, sensor visibility and IOA searches return nothing, with no error,
# above 500. The default page size, and number of IDs in each get call.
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


class ExclusionApi(object):
    """The FalconPy methods and the body shape of one exclusion API.

    Each method argument is a function that gets the FalconPy object and
    returns its method.
    wrap_body puts a write body in {"exclusions": [body]}. groups_key is the
    key of the host group IDs in the write body. groups_view returns the
    groups of a predicted exclusion as the API returns them. page_size is the
    search limit and the number of IDs in each get call (the largest value
    that the API takes). With global_flag, a write sets ``applied_globally``
    to make the exclusion global, instead of the "all" group.
    """

    def __init__(self, *, search, get, create, update, delete,  # pylint: disable=too-many-arguments
                 wrap_body=False, groups_key="groups", groups_view=None, page_size=MAX_LIMIT,
                 global_flag=False):
        self.search = search
        self.get = get
        self.create = create
        self.update = update
        self.delete = delete
        self.wrap_body = wrap_body
        self.groups_key = groups_key
        self.groups_view = groups_view or (lambda ids: [{"id": group_id} for group_id in ids])
        self.page_size = page_size
        self.global_flag = global_flag

    def body(self, item):
        """Return the write body that the API takes for one exclusion."""
        return {"exclusions": [item]} if self.wrap_body else item

    def groups_fields(self, is_global, group_ids, create=False):
        """Return the write body fields that set the global state and the host groups.

        Without global_flag, the groups list holds "all" for a global
        exclusion. With global_flag, a global exclusion gets
        ``applied_globally: true`` and no groups, and an update to host groups
        sends ``applied_globally: false`` with them. A create with host groups
        sends only the groups, because the API refuses the flag with groups there.
        """
        if not self.global_flag:
            return {self.groups_key: groups_body(is_global, group_ids)}
        if is_global:
            # A create takes the flag alone; an update also clears the groups,
            # because the flag alone keeps them.
            fields = {"applied_globally": True}
            if not create:
                fields[self.groups_key] = []
            return fields
        fields = {self.groups_key: groups_body(False, group_ids)}
        if not create:
            fields["applied_globally"] = False
        return fields

    def predicted_global(self, changes):
        """Return the global state that the changes set, or None when they keep it."""
        if self.global_flag:
            if "applied_globally" not in changes:
                return None
            return bool(changes["applied_globally"])
        if self.groups_key not in changes:
            return None
        return changes[self.groups_key] == [GLOBAL_GROUP]


# The v1 API of the ML and sensor visibility exclusions.
V1_API = ExclusionApi(
    search=lambda falcon: falcon.query_exclusions,
    get=lambda falcon: falcon.get_exclusions,
    create=lambda falcon: falcon.create_exclusions,
    update=lambda falcon: falcon.update_exclusions,
    delete=lambda falcon: falcon.delete_exclusions,
)


class Identity(object):
    """The option that finds an exclusion when no ID is given.

    operator is the FQL operator of the search ("" for an exact match, "~"
    for a word match). With all_pages, the module reads every page of the
    search, because a word match can return many exclusions; an exact match
    returns at most one page. duplicate_hint is put after the message when
    more than one exclusion has the value.
    """

    def __init__(self, option, operator="", *, all_pages=False, duplicate_hint=""):
        self.option = option
        self.operator = operator
        self.all_pages = all_pages
        self.duplicate_hint = duplicate_hint

    def fql(self, value):
        """Return the FQL filter of the search for value."""
        return f"{self.option}:{self.operator}'{escape_fql_value(value)}'"


VALUE_IDENTITY = Identity("value")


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
    prepare(module): optional; validate and normalize the type options for
        every state, before any API call.

    api is the ExclusionApi (the v1 API by default) and identity the
    Identity (the exact value by default).
    """

    def __init__(self, label, article_label, id_param, *,  # pylint: disable=too-many-arguments
                 validate, create_fields, changed_fields, diff_fields,
                 prepare=None, api=None, identity=None):
        self.label = label
        self.article_label = article_label
        self.id_param = id_param
        self.result_key = label.lower().replace(" ", "_")
        self.validate = validate
        self.create_fields = create_fields
        self.changed_fields = changed_fields
        self.diff_fields = diff_fields
        self.prepare = prepare
        self.api = api or V1_API
        self.identity = identity or VALUE_IDENTITY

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


def _error_id(err):
    """Return the lowercased ID that a 404 error names, or None.

    The ID is the ``id`` key, or the last word of the message, bare or in
    brackets (``"... the provided IDs: [<id>]"``).
    """
    if err.get("id"):
        return str(err["id"]).strip().lower()
    words = str(err.get("message") or "").split()
    if not words:
        return None
    word = words[-1]
    if len(word) > 2 and word.startswith("[") and word.endswith("]"):
        word = word[1:-1]
    return word.lower()


def deleted_after_search(query_result, requested_ids):
    """Return True for a get 404 where each error names a requested ID that is missing.

    The API then puts the exclusions that still exist in resources. An error
    names the ID in one of two forms: an ``id`` key (``{"code": 404, "id": ...}``),
    or, when it has no ``id`` key, the ID as the last word of the message
    (``"No resource found with ID <id>"``). A 404 with any other error, such
    as a route or service 404, is not a deleted exclusion.
    """
    if query_result["status_code"] != 404:
        return False
    body = query_result["body"]
    errors = body.get("errors") or []
    if not errors:
        return False
    requested = {str(object_id).strip().lower() for object_id in requested_ids}
    found = {
        str(item.get("id") or "").lower() for item in body.get("resources") or []
    }
    missing = requested - found
    return all(
        err.get("code") == 404 and _error_id(err) in missing for err in errors
    )


def gone_before_delete(delete_result, deleted_ids):
    """Return True for a delete 404 where each error names one of the deleted IDs.

    An error names the ID with an ``id`` key, or as the last word of the
    message (``"No resource found with ID <id>"``), also in brackets
    (``"unable to find exclusions with the provided IDs: [<id>]"``). A 404 with no errors, or
    with an error that names no deleted ID (a route or service 404), is not
    a deleted exclusion.
    """
    if delete_result["status_code"] != 404:
        return False
    errors = delete_result["body"].get("errors") or []
    if not errors:
        return False
    deleted = {str(object_id).strip().lower() for object_id in deleted_ids}
    return all(
        err.get("code") == 404 and _error_id(err) in deleted for err in errors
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
    """Return the lowercased host group IDs of the current exclusion.

    The ML and sensor visibility APIs return ``groups`` as objects with an
    ``id``; the IOA v2 API returns ``host_groups`` as ID strings.
    """
    ids = [
        str(group.get("id") or "")
        for group in current.get("groups") or []
    ]
    ids.extend(str(group_id or "") for group_id in current.get("host_groups") or [])
    return [group_id.strip().lower() for group_id in ids if group_id.strip()]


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
    )
    args[kind.identity.option] = {"type": "str", "required": False}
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
        self.api = kind.api
        self.action = f"managing the {kind.label}"

    def check(self, result, query_result, ok_codes):
        """Fail on an API error or an unexpected status of a call."""
        check_status(self.module, result, query_result, ok_codes, self.action)

    def get_by_id(self, object_id):
        """Return the exclusion with this ID, or None when it does not exist."""
        query_result = call_with_retries(self.api.get(self.falcon), ids=[object_id])
        # Only a 404 that names this ID means "missing"; a route 404 fails.
        if deleted_after_search(query_result, [object_id]):
            return None
        self.check({"changed": False}, query_result, (200,))
        # Use only the exclusion with this ID; a delete must not get another one.
        for item in query_result["body"].get("resources") or []:
            if (item.get("id") or "").lower() == object_id:
                return item
        return None

    def find_by_key(self, value):
        """Return the exclusion whose identity option is exactly value, or None."""
        identity = self.kind.identity
        search = self.api.search(self.falcon)
        if identity.all_pages:
            # A word match can return many exclusions, so read every page.
            ids, dummy = fetch_all_pages(
                self.module, {"changed": False}, search, {"filter": identity.fql(value)}, self.api.page_size,
                action=self.action, id_key=None, first_offset=None,
            )
            # An ID can come back on two pages when exclusions change during
            # the reads; one exclusion must not count as two.
            ids = list(dict.fromkeys(ids))
        else:
            query_result = call_with_retries(search, filter=identity.fql(value), limit=self.api.page_size)
            self.check({"changed": False}, query_result, (200,))
            ids = query_result["body"].get("resources") or []

        matches = []
        page_size = self.api.page_size
        for start in range(0, len(ids), page_size):
            chunk = ids[start:start + page_size]
            get_result = call_with_retries(self.api.get(self.falcon), ids=chunk)
            # An exclusion deleted after the search gives 404 with its ID, and
            # the others in resources. Keep the others.
            if not deleted_after_search(get_result, chunk):
                self.check({"changed": False}, get_result, (200,))
            # The search can match other values (another case, other words);
            # keep only exact values.
            matches.extend(
                item
                for item in get_result["body"].get("resources") or []
                if item.get(identity.option) == value
            )
        if len(matches) > 1:
            self.module.fail_json(
                msg=f"More than one {self.kind.label} has the {identity.option} {value}{identity.duplicate_hint}",
                changed=False,
            )

        return matches[0] if matches else None

    def diff_view(self, item):
        """Return the compared fields of an exclusion for the diff."""
        if not item:
            return {}
        option = self.kind.identity.option
        view = {
            option: item.get(option),
            "host_groups": sorted(current_host_groups(item)),
            "applied_globally": bool(item.get("applied_globally")),
        }
        view.update(self.kind.diff_fields(item))
        return view

    def changed_fields(self, current):
        """Return the update body fields that differ from the current exclusion."""
        params = self.module.params
        option = self.kind.identity.option
        changes = {}

        if (
            params[self.kind.id_param]
            and params[option] is not None
            and params[option] != current.get(option)
        ):
            changes[option] = params[option]

        changes.update(self.kind.changed_fields(self.module, current))

        groups = resolve_groups(self.module, current, self.kind.create_groups_msg)
        if groups is not None:
            is_global, group_ids = groups
            current_global = bool(current.get("applied_globally"))
            current_groups = set(current_host_groups(current))
            if is_global:
                # A flag-only update keeps the groups; clear them for a clean global.
                differs = not current_global or bool(self.api.global_flag and current_groups)
            else:
                differs = current_global or set(group_ids) != current_groups
            if differs:
                # The API replaces the whole list, so send the full wanted list.
                changes.update(self.api.groups_fields(is_global, group_ids))

        return changes

    def predicted_view(self, current, changes):
        """Return the diff view of the exclusion after the changes."""
        option = self.kind.identity.option
        after = self.diff_view(current)
        if option in changes:
            after[option] = changes[option]
        # The type fields of the current exclusion with the changed values; a
        # diff key can come from an API field of another name (status: enabled).
        after.update(self.kind.diff_fields(dict(current, **changes)))
        is_global = self.api.predicted_global(changes)
        if is_global is not None:
            after["applied_globally"] = is_global
            after["host_groups"] = [] if is_global else sorted(changes[self.api.groups_key])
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
        option = self.kind.identity.option
        is_global, group_ids = resolve_groups(self.module, None, self.kind.create_groups_msg)
        body = {option: params[option]}
        body.update(type_fields)
        body.update(self.api.groups_fields(is_global, group_ids, create=True))
        if params["comment"] is not None:
            body["comment"] = params["comment"]

        after = {option: body[option]}
        after.update(type_fields)
        after["applied_globally"] = is_global
        after[self.api.groups_key] = self.api.groups_view(group_ids)
        result["changed"] = True
        set_diff(self.module, result, {}, self.diff_view(after))
        if self.module.check_mode:
            result[self.kind.result_key] = after
            return

        create_result = self.write(result, self.api.create(self.falcon), (200, 201), body=self.api.body(body))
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
        update_result = self.write(result, self.api.update(self.falcon), (200,), body=self.api.body(body))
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
        delete_result = self.api.delete(self.falcon)(**kwargs)
        if gone_before_delete(delete_result, kwargs["ids"]):
            # Another run, or the deletion of its last host group, deleted the
            # exclusion after the read. It is absent, so this run changed nothing.
            result["changed"] = False
            result.pop("diff", None)
            return
        self.check(result, delete_result, (200,))


def validate_params(module, kind):
    """Validate the arguments of an exclusion module that need no API call."""
    params = module.params
    option = kind.identity.option

    if params[option] is not None and not params[option].strip():
        module.fail_json(msg=f"Parameter '{option}' must not be empty")

    object_id = params[kind.id_param]
    if object_id is not None and not object_id.strip():
        module.fail_json(msg=f"Parameter '{kind.id_param}' must not be empty")

    if kind.prepare:
        kind.prepare(module)

    # A delete does not use the other options, so do not refuse their values.
    if params["state"] == "absent":
        return

    kind.validate(module)
    validate_host_groups(module)


def execute(module, kind, service_class):
    """Run an exclusion module and exit with its result."""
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
            current = run.find_by_key(module.params[kind.identity.option])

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


def exact_filter(key):
    """Return a make_filter hook for an exact match on the key option and field."""

    def make_filter(module):
        """Build the FQL filter from the key and filter options."""
        value = module.params[key]
        user_filter = module.params["filter"]

        if value is None:
            return user_filter

        key_filter = f"{key}:'{escape_fql_value(value)}'"
        if user_filter:
            # The parentheses keep a "," (OR) in the user filter under the "+" (AND).
            return f"{key_filter}+({user_filter})"

        return key_filter

    return make_filter


def exact_matches(key):
    """Return a post_filter hook that keeps the items whose key field is exactly the key option."""

    def post_filter(module, items):
        """Return the items whose key field is exactly the key option."""
        value = module.params[key]
        if value is None:
            return items
        # The filter is exact already; keep only exact values as a guard.
        return [item for item in items if item.get(key) == value]

    return post_filter


build_filter = exact_filter("value")
exact_values = exact_matches("value")


class ExclusionInfoKind(object):
    """The options and the hooks of one exclusion info type.

    options are the search options other than ids, mutually_exclusive the
    option pairs that the module refuses, validate(module) the check of the
    options before any API call, make_filter(module) the FQL filter of the
    search (or None), and post_filter(module, items) the found exclusions
    to keep. The defaults are those of the ML and sensor visibility APIs.
    """

    def __init__(self, *, options=None, mutually_exclusive=None,  # pylint: disable=too-many-arguments
                 validate=None, make_filter=None, post_filter=None, api=None):
        self.options = options if options is not None else {
            "value": {"type": "str", "required": False},
            "filter": {"type": "str", "required": False},
            "sort": {"type": "str", "choices": SORT_CHOICES, "required": False},
        }
        self.mutually_exclusive = mutually_exclusive or INFO_MUTUALLY_EXCLUSIVE
        self.validate = validate or validate_info
        self.make_filter = make_filter or build_filter
        self.post_filter = post_filter or exact_values
        self.api = api or V1_API


V1_INFO = ExclusionInfoKind()


def info_argspec(kind=None):
    """Return the argument spec of an exclusion info module."""
    kind = kind or V1_INFO
    args = falconpy_arg_spec()
    args["ids"] = {"type": "list", "elements": "str", "required": False}
    args.update(kind.options)
    return args


class _ExclusionsInfo(object):
    """The calls of one run of an exclusion info module."""

    def __init__(self, module, label, plural, kind):
        self.module = module
        self.kind = kind
        self.title = label[:1].upper() + label[1:]
        self.action = f"getting {plural}"
        self.falcon = None
        self.key = label.lower().replace(" ", "_") + "s"

    def fail_unexpected_status(self, query_result, result):
        """Fail on a non-200 status, also when the API gives no errors."""
        shared_check_status(self.module, result, query_result, self.action, ok_statuses=(200,))

    def get_by_ids(self, ids, result):
        """Get exclusions by ID into result, and fail when an ID does not exist."""
        errors = []
        page_size = self.kind.api.page_size

        for start in range(0, len(ids), page_size):
            chunk = ids[start:start + page_size]
            query_result = call_with_retries(self.kind.api.get(self.falcon), ids=chunk)
            body = query_result["body"]
            # A missing ID gives 404, and the exclusions that exist are in resources.
            result[self.key].extend(body.get("resources") or [])

            # Each 404 error names a missing ID; any other 404 fails.
            if deleted_after_search(query_result, chunk):
                errors.extend(body.get("errors") or [])
                continue

            self.fail_unexpected_status(query_result, result)

        # Some get calls do not keep the order of the IDs, so put the objects
        # back in the order of the request, also in a failed result.
        result[self.key] = in_search_order(ids, result[self.key])

        # Some errors name the ID only in the message, so the missing IDs
        # are the requested IDs that no found exclusion has.
        found = {(item.get("id") or "").lower() for item in result[self.key]}
        missing = [object_id for object_id in ids if object_id not in found]
        if missing:
            result["errors"] = errors
            self.module.fail_json(
                msg=f"{self.title} not found: {', '.join(missing)}",
                **result,
            )

    def search(self, result):
        """Search for exclusions, read every page, then get the objects into result."""
        args = {}
        fql = self.kind.make_filter(self.module)
        if fql:
            args["filter"] = fql
        if self.module.params["sort"]:
            args["sort"] = self.module.params["sort"]

        page_size = self.kind.api.page_size
        # A 429 or a 5xx on a page is retried first, then the module fails.
        ids, dummy = fetch_all_pages(
            self.module, result, self.kind.api.search(self.falcon), args, page_size,
            action=self.action, id_key=None, first_offset=None,
        )
        # An ID can be on two pages when exclusions change between the reads.
        ids = list(dict.fromkeys(ids))

        for start in range(0, len(ids), page_size):
            chunk = ids[start:start + page_size]
            query_result = call_with_retries(self.kind.api.get(self.falcon), ids=chunk)
            body = query_result["body"]
            # An exclusion deleted after the search gives 404 with its ID, and
            # the others in resources. Keep the others.
            if not deleted_after_search(query_result, chunk):
                self.fail_unexpected_status(query_result, result)
            result[self.key].extend(body.get("resources") or [])

        # Some get calls do not keep the order of the IDs, so put the objects
        # back in the sort order of the search.
        result[self.key] = in_search_order(ids, result[self.key])
        result[self.key] = self.kind.post_filter(self.module, result[self.key])


def in_search_order(ids, items):
    """Return items in the order of ids (compared in lower case).

    ids is the search result or the requested IDs. Items whose ID is not in ids come after the others, in their order.
    """
    position = {str(object_id).lower(): index for index, object_id in enumerate(ids)}
    last = len(position)
    return sorted(
        items,
        key=lambda item: position.get(str(item.get("id") or "").lower(), last),
    )


def execute_info(module, label, plural, service_class, kind=None):
    """Run an exclusion info module and exit with its result.

    label is the singular name of the type ("ML exclusion"), plural its plural
    name. The result key is the label in snake case with an "s". kind is the
    ExclusionInfoKind (the ML and sensor visibility one by default).
    """
    kind = kind or V1_INFO
    kind.validate(module)

    run = _ExclusionsInfo(module, label, plural, kind)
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
