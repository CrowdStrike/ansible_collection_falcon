# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared read code of the installation token modules.

The read API returns the token value (the secret that lets a host install
a sensor) on every read, so the modules remove it unless the user asks for
it. A missing ID gives a 200 with a 404 error for the ID, and the read
does not keep the order of the request.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    call_with_retries,
    check_status,
    escape_fql_value,
    fetch_all_pages,
    handle_return_errors,
    name_and_filter,
    normalize_ids,
)

# The largest page size of the search. The API uses 1000 for a larger limit.
MAX_LIMIT = 1000
# IDs in one read call.
READ_CHUNK = 500
# The key of the secret in a token.
VALUE_KEY = "value"
# The action text of the search, for the failure messages.
SEARCH_ACTION = "searching for installation tokens"


def without_value(token):
    """Return a copy of the token without its value."""
    return {key: val for key, val in token.items() if key != VALUE_KEY}


def read_tokens(module, result, falcon, token_ids, include_value=False):
    """Return (tokens, missing IDs) for token_ids, with the tokens in the order of token_ids.

    A missing ID is an ID that the read did not return; the module does not
    depend on the error text. A 404 error is the error of a missing ID, so it
    does not fail the read. Any other error fails the module. An empty list
    makes no call: the API gives a 500 for it.

    Args:
        module: The AnsibleModule instance.
        result: The module result, for the failure output.
        falcon: The InstallationTokens service.
        token_ids: The IDs to read. Each one is stripped and put in lower case.
        include_value: Keep the token value in each token.

    Returns:
        A tuple of the list of tokens and the list of missing IDs.
    """
    token_ids = normalize_ids(token_ids) or []
    by_id = {}
    for start in range(0, len(token_ids), READ_CHUNK):
        chunk = token_ids[start:start + READ_CHUNK]
        api_result = call_with_retries(falcon.tokens_read, ids=chunk)
        check_status(module, result, api_result, "getting installation tokens", ok_statuses=(200,))
        body = api_result.get("body") or {}
        errors = body.get("errors") or []
        other_errors = [
            err for err in errors if not (isinstance(err, dict) and err.get("code") == 404)
        ]
        if other_errors:
            handle_return_errors(
                module, result, {"body": {"errors": other_errors}}, "getting installation tokens"
            )
        for token in body.get("resources") or []:
            token_id = (token.get("id") or "").strip().lower()
            by_id[token_id] = token if include_value else without_value(token)

    tokens = [by_id[token_id] for token_id in token_ids if token_id in by_id]
    missing = [token_id for token_id in token_ids if token_id not in by_id]
    return tokens, missing


def find_by_name(module, result, falcon, name, user_filter=None, *,  # pylint: disable=too-many-arguments
                 include_value=False, sort=None):
    """Return the tokens whose name (the label) is exactly name, in the order of the search.

    The search reads all pages of a label filter, joined with the filter of
    the user. Names are not unique, so this can return more than one token.
    The name is stripped, and the compare is case-sensitive.

    Args:
        module: The AnsibleModule instance.
        result: The module result, for the failure output.
        falcon: The InstallationTokens service.
        name: The name to find.
        user_filter: An FQL filter to join with the name filter, or None.
        include_value: Keep the token value in each token.
        sort: The sort of the search, or None.

    Returns:
        The list of tokens with this name.
    """
    name = name.strip()
    args = {"filter": name_and_filter(f"label:'{escape_fql_value(name)}'", user_filter)}
    if sort:
        args["sort"] = sort
    token_ids, dummy = fetch_all_pages(
        module, result, falcon.tokens_query, args, MAX_LIMIT,
        action=SEARCH_ACTION, id_key=None,
    )
    # A token deleted after the search is missing from the read. This is not a failure.
    tokens, dummy = read_tokens(module, result, falcon, token_ids, include_value=include_value)
    # The label filter is exact, so this is a guard: keep only the exact name.
    return [token for token in tokens if token.get("label") == name]
