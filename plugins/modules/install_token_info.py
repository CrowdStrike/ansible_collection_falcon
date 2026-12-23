#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: install_token_info

short_description: Get information about Falcon installation tokens

version_added: "4.17.0"

description:
  - Returns details of Falcon installation tokens.
  - Gets installation tokens by ID, by name, or searches for them with an FQL filter.
  - With no option, returns every installation token.
  - By default, the module does not return the token values. See I(include_value).

options:
  token_ids:
    description:
      - The IDs of the installation tokens to get.
      - The IDs are compared without regard to case. Each ID is sent once.
      - An empty list returns no installation tokens.
      - The module fails when an ID does not exist.
        Then the failed result has the installation tokens that were found in RV(install_tokens).
      - Mutually exclusive with I(name), I(filter), I(sort), I(limit) and I(offset).
    type: list
    elements: str
  name:
    description:
      - The exact name (the C(label)) of the installation tokens to get.
      - The name is compared with regard to case.
      - Names are not unique, so this can return more than one installation token.
        Returns no installation token when no token has this name.
      - Can be combined with I(filter) and I(sort).
      - Mutually exclusive with I(token_ids), I(limit) and I(offset).
    type: str
  filter:
    description:
      - The FQL filter to search for installation tokens.
      - C(label:'ansible-example') matches one name exactly, with regard to case.
      - C(label:*'ansible-*') matches names with a C(*) wildcard, with regard to case.
        The C(~) operator does not work on C(label).
      - C(status:'valid'), C(status:'revoked') and C(status:'expired') match the status of the tokens,
        and C(status:['valid','revoked']) matches any status of the list.
      - C(created_timestamp:>'2026-01-01T00:00:00Z') and C(expires_timestamp:>'2026-01-01T00:00:00Z')
        match a time. The time must be a full RFC 3339 time.
      - A filter on a field that the API does not know fails with an error.
      - With I(name), the module joins the name and the filter with C(+) (AND).
      - Mutually exclusive with I(token_ids).
    type: str
  sort:
    description:
      - The property and direction to sort the results by.
      - C(label) sorts without regard to case.
      - Mutually exclusive with I(token_ids).
    type: str
    choices:
      - label.asc
      - label.desc
      - created_timestamp.asc
      - created_timestamp.desc
      - expires_timestamp.asc
      - expires_timestamp.desc
      - type.asc
      - type.desc
  limit:
    description:
      - The maximum number of installation tokens to return in one page.
      - Must be between 1 and 1000.
      - When neither I(limit) nor I(offset) is set, the module returns all the
        installation tokens that match. When one of them is set, the module returns
        only that page, with C(100) as the default limit and C(0) as the default offset.
      - Mutually exclusive with I(token_ids) and I(name).
    type: int
  offset:
    description:
      - The number of installation tokens to skip before the first one returned.
      - Mutually exclusive with I(token_ids) and I(name).
    type: int
  include_value:
    description:
      - Return the C(value) of each installation token.
      - The value is a secret. Anyone who has it can install a sensor in your Falcon tenant.
        When you set this option to C(true), set the task keyword C(no_log) to C(true),
        so that Ansible does not show the value in its output and logs.
      - When the task fails, its result also has the values of the installation tokens that were found.
      - When C(false), the module removes the value from every token.
    type: bool
    default: false

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.read_only

seealso:
  - module: crowdstrike.falcon.install_token
    description: Create, update and delete Falcon installation tokens.
  - name: Installation Tokens API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/installation-tokens

requirements:
  - Installation Tokens [B(READ)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Get all installation tokens
  crowdstrike.falcon.install_token_info:

- name: Get installation tokens by ID
  crowdstrike.falcon.install_token_info:
    token_ids:
      - "12345678901234567890abcdef123456"
      - "abcdef12345678901234567890abcdef"

- name: Get the installation tokens with a name
  crowdstrike.falcon.install_token_info:
    name: ansible-int-example

- name: Get the valid installation tokens, newest first
  crowdstrike.falcon.install_token_info:
    filter: "status:'valid'"
    sort: created_timestamp.desc

- name: Get an installation token with its value
  crowdstrike.falcon.install_token_info:
    name: ansible-int-example
    include_value: true
  no_log: true
  register: token_info
"""

RETURN = r"""
install_tokens:
  description:
    - The installation tokens that match the IDs, the name or the filter.
    - For I(token_ids), in the order of the request. For a search, in the order of the search.
    - An empty list when nothing matches.
  type: list
  elements: dict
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
      returned: when I(include_value=true)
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
      description: The time when the installation token was revoked, or null.
      type: str
      returned: success
      sample: null
    last_used_timestamp:
      description: The time when the installation token was last used, or null.
      type: str
      returned: success
      sample: null
meta:
  description: Metadata about the query results.
  type: dict
  returned: success
  contains:
    pagination:
      description:
        - Pagination information.
        - For I(token_ids) and I(name), the limit and the total are the number of installation tokens returned.
      type: dict
      returned: success
      contains:
        offset:
          description: The starting index used for this query.
          type: int
          returned: success
          sample: 0
        limit:
          description: The limit used for this query.
          type: int
          returned: success
          sample: 100
        total:
          description: The total number of installation tokens that match the query.
          type: int
          returned: success
          sample: 4
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
    normalize_ids,
    search_info,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.install_token_utils import (
    MAX_LIMIT,
    SEARCH_ACTION,
    find_by_name,
    read_tokens,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import InstallationTokens

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

SORT_CHOICES = [
    f"{prop}.{direction}"
    for prop in ("label", "created_timestamp", "expires_timestamp", "type")
    for direction in ("asc", "desc")
]

INSTALL_TOKEN_INFO_ARGS = {
    # A token ID is not the secret token value, so Ansible must not hide it.
    "token_ids": {"type": "list", "elements": "str", "required": False, "no_log": False},
    "name": {"type": "str", "required": False},
    "filter": {"type": "str", "required": False},
    "sort": {"type": "str", "choices": SORT_CHOICES, "required": False},
    "limit": {"type": "int", "required": False},
    "offset": {"type": "int", "required": False},
    "include_value": {"type": "bool", "default": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(INSTALL_TOKEN_INFO_ARGS)

    return args


def validate_params(module):
    """Validate module parameters before any API call."""
    ids = module.params["token_ids"]
    if ids is not None and any(not token_id.strip() for token_id in ids):
        module.fail_json(msg="Parameter 'token_ids' must not contain an empty ID")

    name = module.params["name"]
    if name is not None and not name.strip():
        module.fail_json(msg="Parameter 'name' must not be empty")

    limit = module.params["limit"]
    if limit is not None and (limit < 1 or limit > MAX_LIMIT):
        module.fail_json(msg=f"Parameter 'limit' must be between 1 and {MAX_LIMIT}")

    offset = module.params["offset"]
    if offset is not None and offset < 0:
        module.fail_json(msg="Parameter 'offset' must be 0 or greater")


def get_by_ids(module, result, falcon, token_ids):
    """Put the tokens of the IDs in result, in request order, and fail on a missing ID."""
    tokens, missing = read_tokens(
        module, result, falcon, token_ids, include_value=module.params["include_value"]
    )
    result["install_tokens"] = tokens
    result["meta"] = {
        "pagination": {"offset": 0, "limit": len(tokens), "total": len(tokens)}
    }
    if missing:
        module.fail_json(msg=f"Installation token not found: {', '.join(missing)}", **result)


def search(module, result, falcon):
    """Put the tokens that match the name, filter and sort options in result."""
    include_value = module.params["include_value"]
    name = module.params["name"]
    if name is not None:
        tokens = find_by_name(
            module, result, falcon, name, module.params["filter"],
            include_value=include_value, sort=module.params["sort"],
        )
        pagination = {"offset": 0, "limit": len(tokens), "total": len(tokens)}
    else:
        args = {}
        if module.params["sort"]:
            args["sort"] = module.params["sort"]
        if module.params["filter"]:
            args["filter"] = module.params["filter"]
        token_ids, pagination = search_info(
            module, result, falcon.tokens_query, args, MAX_LIMIT,
            action=SEARCH_ACTION, id_key=None,
        )
        # A token deleted after the search is missing from the read. This is not a failure.
        tokens, dummy = read_tokens(module, result, falcon, token_ids, include_value=include_value)

    result["install_tokens"] = tokens
    result["meta"] = {"pagination": pagination}


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        mutually_exclusive=[
            ("token_ids", "name"),
            ("token_ids", "filter"),
            ("token_ids", "sort"),
            ("token_ids", "limit"),
            ("token_ids", "offset"),
            ("name", "limit"),
            ("name", "offset"),
        ],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    validate_params(module)

    result = dict(
        changed=False,
        install_tokens=[],
        meta={"pagination": {"offset": 0, "limit": 0, "total": 0}},
    )

    ids = module.params["token_ids"]
    # An empty list from a playbook means "no tokens", not "all tokens".
    # Exit before authenticate(), so that it makes no token request.
    if ids is not None and not ids:
        module.exit_json(**result)

    falcon = authenticate(module, InstallationTokens)

    try:
        if ids is not None:
            # normalize_ids strips each ID and puts it in lower case, as the API stores it.
            get_by_ids(module, result, falcon, normalize_ids(ids))
        else:
            search(module, result, falcon)

    except Exception as e:
        module.fail_json(
            msg=f"An error occurred while getting installation tokens: {e}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
