#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: install_token

short_description: Manage Falcon installation tokens

version_added: "4.17.0"

description:
  - Create, update, revoke and delete Falcon installation tokens.
  - The same task creates the installation token when it is missing, updates it when
    it is different, and deletes it with I(state=absent).
  - By default, the module does not return the token value. See I(include_value).

options:
  state:
    description:
      - The desired state of the installation token.
      - With C(absent), the module ignores I(expires_timestamp) and I(revoked).
    type: str
    choices: ["present", "absent"]
    default: present
  name:
    description:
      - The name (the C(label)) of the installation token.
      - Without I(token_id), the module finds the installation token by this exact name,
        with regard to case. Names are not unique, so the module fails when more than one
        installation token has this name. Then use I(token_id).
      - With I(token_id), the wanted name of that installation token.
      - Required to create an installation token.
      - The module strips leading and trailing spaces. The name must not be empty and
        can have up to 256 characters.
      - The API accepts letters, digits, C(-), C(_) and spaces inside the name,
        and refuses other characters.
    type: str
  token_id:
    description:
      - The ID of an existing installation token.
      - The ID is compared without regard to case.
      - With I(state=present), the module fails when the installation token does not exist.
    type: str
  expires_timestamp:
    description:
      - The time when the installation token expires, as an RFC 3339 time with a time and a zone,
        for example C(2027-01-01T00:00:00Z).
      - The API stores the time in UTC to the second.
      - An empty string means that the installation token does not expire.
      - When not set, a new installation token does not expire, and the module keeps the
        time of an existing installation token.
      - The API refuses a time in the past for a new installation token. For an existing
        installation token, a time in the past makes it expire.
    type: str
  revoked:
    description:
      - Whether the installation token is revoked.
      - C(true) revokes the installation token. C(false) makes a revoked installation token valid again.
      - When not set, the module keeps the status of the installation token.
    type: bool
  include_value:
    description:
      - Return the C(value) of the installation token.
      - The value is a secret. Anyone who has it can install a sensor in your Falcon tenant.
        When you set this option to C(true), set the task keyword C(no_log) to C(true),
        so that Ansible does not show the value in its output and logs.
      - When C(false), the module removes the value from the result.
      - In check mode, the module does not return the value.
    type: bool
    default: false

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

seealso:
  - module: crowdstrike.falcon.install_token_info
    description: Get information about Falcon installation tokens.
  - name: Installation Tokens API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/installation-tokens

requirements:
  - Installation Tokens [B(READ), B(WRITE)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Create an installation token that expires
  crowdstrike.falcon.install_token:
    name: ansible-int-example
    expires_timestamp: "2027-01-01T00:00:00Z"

- name: Make the installation token never expire
  crowdstrike.falcon.install_token:
    name: ansible-int-example
    expires_timestamp: ""

- name: Revoke an installation token by ID
  crowdstrike.falcon.install_token:
    token_id: "12345678901234567890abcdef123456"
    revoked: true

- name: Rename an installation token
  crowdstrike.falcon.install_token:
    token_id: "12345678901234567890abcdef123456"
    name: ansible-int-example-new

- name: Create an installation token and get its value
  crowdstrike.falcon.install_token:
    name: ansible-int-example
    include_value: true
  no_log: true
  register: token

- name: Use the installation token to configure the sensor
  ansible.builtin.include_role:
    name: crowdstrike.falcon.falcon_configure
  vars:
    falcon_provisioning_token: "{{ token.install_token.value }}"
  no_log: true

- name: Delete an installation token
  crowdstrike.falcon.install_token:
    name: ansible-int-example
    state: absent
"""

RETURN = r"""
install_token:
  description:
    - The installation token after the change.
    - In check mode, the current installation token with the planned changes. For a new
      installation token in check mode, the planned values, without C(id).
    - An empty dict after I(state=absent).
  type: dict
  returned: success
  contains:
    id:
      description: The ID of the installation token.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    label:
      description: The name of the installation token.
      type: str
      returned: success
      sample: "ansible-int-example"
    type:
      description: The type of the installation token.
      type: str
      returned: success
      sample: "customer_managed"
    status:
      description: The status of the installation token, C(valid), C(revoked) or C(expired).
      type: str
      returned: success
      sample: "valid"
    value:
      description:
        - The installation token value. This is a secret.
      type: str
      returned: when I(include_value=true) and not in check mode
      sample: "EXAMPLE1"
    created_timestamp:
      description: The time when the installation token was created.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00Z"
    expires_timestamp:
      description: The time when the installation token expires, or null when it does not expire.
      type: str
      returned: success
      sample: "2027-01-01T00:00:00Z"
    revoked_timestamp:
      description:
        - The time when the installation token was revoked, or null.
        - In check mode, null when the module makes a revoked installation token valid again.
      type: str
      returned: success, but not in check mode when the module creates or revokes the installation token
      sample: null
    last_used_timestamp:
      description: The time when the installation token was last used, or null.
      type: str
      returned: success
      sample: null
"""

import datetime
import re
import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    call_with_retries,
    check_falconpy_version,
    check_status,
    handle_return_errors,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.diff_utils import (
    diff_view,
    set_diff,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.install_token_utils import (
    find_by_name,
    read_tokens,
    without_value,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import InstallationTokens

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

INSTALL_TOKEN_ARGS = {
    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
    "name": {"type": "str", "required": False},
    # A token ID is not the secret token value, so Ansible must not hide it.
    "token_id": {"type": "str", "required": False, "no_log": False},
    "expires_timestamp": {"type": "str", "required": False},
    "revoked": {"type": "bool", "required": False},
    "include_value": {"type": "bool", "default": False},
}

MAX_NAME_LENGTH = 256
# The API refuses a date with no time, so the module needs a time and a zone.
RFC3339_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|z|[+-]\d{2}:\d{2})")
# The form in which the API stores a time.
STORED_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
# The diff keys and the token fields that they show. revoked comes from the status.
DIFF_FIELDS = {"name": "label", "expires_timestamp": "expires_timestamp"}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(INSTALL_TOKEN_ARGS)

    return args


def parse_time(value):
    """Return an RFC 3339 time as an aware UTC datetime to the second, or None for no time."""
    if not value:
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    # The API stores the time to the second, so the fraction is dropped.
    text = re.sub(r"^(.*T\d{2}:\d{2}:\d{2})\.\d+", r"\1", text)
    parsed = datetime.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc).replace(microsecond=0)


def utc_now():
    """Return the current time in UTC (a function so that tests can patch it)."""
    return datetime.datetime.now(datetime.timezone.utc)


def is_past(value):
    """Return whether a stored time is set and not later than now."""
    parsed = parse_time(value)
    return parsed is not None and parsed <= utc_now()


def stored_time(value):
    """Return the time in the form that the API stores it, or None for no time."""
    parsed = parse_time(value)
    return parsed.strftime(STORED_TIME_FORMAT) if parsed else None


def validate(module):
    """Validate and normalize the options before any API call."""
    params = module.params
    if params["token_id"] is not None:
        params["token_id"] = params["token_id"].strip().lower()
        if not params["token_id"]:
            module.fail_json(msg="Parameter 'token_id' must not be empty")

    if params["name"] is not None:
        params["name"] = params["name"].strip()
        if not params["name"]:
            module.fail_json(msg="Parameter 'name' must not be empty")
        if len(params["name"]) > MAX_NAME_LENGTH:
            module.fail_json(
                msg=f"Parameter 'name' must have {MAX_NAME_LENGTH} characters or fewer"
            )

    if params["expires_timestamp"] is not None:
        params["expires_timestamp"] = params["expires_timestamp"].strip()
    # state=absent ignores the time, so a bad value must not block the delete.
    if params["expires_timestamp"] and params["state"] != "absent":
        valid = RFC3339_RE.fullmatch(params["expires_timestamp"]) is not None
        if valid:
            try:
                parse_time(params["expires_timestamp"])
            except ValueError:
                valid = False
        if not valid:
            module.fail_json(
                msg="Parameter 'expires_timestamp' must be an RFC 3339 time with a time and a zone, "
                "for example 2027-01-01T00:00:00Z"
            )


def is_revoked(token):
    """Return whether the token is revoked."""
    return (token or {}).get("status") == "revoked"


def token_view(token):
    """Return the diff view of a token, without its value."""
    if not token:
        return {}
    view = diff_view(token, DIFF_FIELDS)
    view["revoked"] = is_revoked(token)
    return view


def find(module, result, falcon):
    """Return the current token (with its value), or None when it does not exist."""
    params = module.params
    if params["token_id"]:
        tokens, dummy = read_tokens(module, result, falcon, [params["token_id"]], include_value=True)
        return tokens[0] if tokens else None

    tokens = find_by_name(module, result, falcon, params["name"], include_value=True)
    if len(tokens) > 1:
        module.fail_json(
            msg=f"More than one installation token is named '{params['name']}'. Use token_id.",
            **result,
        )
    return tokens[0] if tokens else None


def plan_changes(module, current):
    """Return the body of the update: only the fields that differ from the current token."""
    params = module.params
    changes = {}
    if params["name"] is not None and params["name"] != current.get("label"):
        changes["label"] = params["name"]
    if params["expires_timestamp"] is not None:
        wanted = parse_time(params["expires_timestamp"])
        if wanted != parse_time(current.get("expires_timestamp")):
            changes["expires_timestamp"] = stored_time(params["expires_timestamp"])
    if params["revoked"] is not None and params["revoked"] != is_revoked(current):
        changes["revoked"] = params["revoked"]
    return changes


def planned_token(current, changes):
    """Return the token as the API would store it after the changes (check mode)."""
    planned = without_value(current or {})
    for key in ("label", "expires_timestamp"):
        if key in changes:
            planned[key] = changes[key]
    if changes.get("revoked") is False:
        # The API clears the revoke time when it makes the token valid again.
        planned["revoked_timestamp"] = None
    elif changes.get("revoked"):
        # The API sets the revoke time, and check mode cannot know it.
        planned.pop("revoked_timestamp", None)
    revoked = changes["revoked"] if "revoked" in changes else is_revoked(current)
    if revoked:
        planned["status"] = "revoked"
    elif is_past(planned.get("expires_timestamp")):
        planned["status"] = "expired"
    else:
        planned["status"] = "valid"
    return planned


def written_token(module, result, api_result, action):
    """Return the token of a write response, or fail."""
    check_status(module, result, api_result, action, ok_statuses=(200, 201))
    handle_return_errors(module, result, api_result, action)
    resources = (api_result.get("body") or {}).get("resources") or []
    if not resources or not isinstance(resources[0], dict):
        module.fail_json(msg=f"The API returned no installation token while {action}", **result)
    return resources[0]


def update(module, result, falcon, token_id, body):
    """Send one update with the changed fields and return the updated token."""
    api_result = call_with_retries(
        falcon.tokens_update, retry_server_errors=False, ids=[token_id], body=body
    )
    return written_token(module, result, api_result, "updating the installation token")


def result_token(module, token):
    """Return the token for the result, without its value unless the user asks for it."""
    if module.params["include_value"]:
        return dict(token)
    return without_value(token)


def present(module, result, falcon, current):
    """Create or update the token."""
    params = module.params
    if current is None and params["token_id"]:
        module.fail_json(msg=f"Installation token not found: {params['token_id']}", **result)

    if current is None:
        changes = {"label": params["name"], "expires_timestamp": stored_time(params["expires_timestamp"])}
        if params["revoked"]:
            changes["revoked"] = True
        # The API refuses a create with a past expiry; an update with a past expiry is accepted.
        if is_past(changes["expires_timestamp"]):
            module.fail_json(
                msg="Parameter 'expires_timestamp' must be in the future to create an installation token",
                **result,
            )
        result["changed"] = True
        if module.check_mode:
            planned = planned_token({"type": "customer_managed", "status": "valid"}, changes)
            result["install_token"] = planned
            set_diff(module, result, {}, token_view(planned))
            return
        body = {
            "label": changes["label"],
            "expires_timestamp": changes["expires_timestamp"],
            "type": "customer_managed",
        }
        api_result = call_with_retries(falcon.tokens_create, retry_server_errors=False, body=body)
        token = written_token(module, result, api_result, "creating the installation token")
        if params["revoked"]:
            token = update(module, result, falcon, token["id"], {"revoked": True})
        result["install_token"] = result_token(module, token)
        set_diff(module, result, {}, token_view(token))
        return

    changes = plan_changes(module, current)
    if not changes:
        # In check mode, the module does not return the value.
        if module.check_mode:
            result["install_token"] = without_value(current)
        else:
            result["install_token"] = result_token(module, current)
        view = token_view(current)
        set_diff(module, result, view, view)
        return

    result["changed"] = True
    if module.check_mode:
        token = planned_token(current, changes)
        result["install_token"] = token
    else:
        token = update(module, result, falcon, current["id"], changes)
        result["install_token"] = result_token(module, token)
    set_diff(module, result, token_view(current), token_view(token))


def absent(module, result, falcon, current):
    """Delete the token when it exists."""
    if current is None:
        return
    result["changed"] = True
    if not module.check_mode:
        api_result = call_with_retries(
            falcon.tokens_delete, retry_server_errors=False, ids=[current["id"]]
        )
        errors = (api_result.get("body") or {}).get("errors") or []
        if api_result["status_code"] == 200 and errors and all(
            isinstance(err, dict) and err.get("code") == 404 for err in errors
        ):
            # Deleted between the read and the delete.
            result["changed"] = False
        else:
            check_status(module, result, api_result, "deleting the installation token", ok_statuses=(200,))
            handle_return_errors(module, result, api_result, "deleting the installation token")
    if result["changed"]:
        set_diff(module, result, token_view(current), {})


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        required_one_of=[("name", "token_id")],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    validate(module)

    result = {"changed": False, "install_token": {}}
    falcon = authenticate(module, InstallationTokens)

    try:
        current = find(module, result, falcon)
        if module.params["state"] == "absent":
            absent(module, result, falcon, current)
        else:
            present(module, result, falcon, current)
    except Exception as e:  # pylint: disable=broad-exception-caught
        # A write can apply the change before a timeout, so keep changed.
        module.fail_json(
            msg=f"An error occurred while managing the installation token: {e}", **result
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
