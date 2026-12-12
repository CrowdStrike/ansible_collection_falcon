#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2025, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: host_group_info

short_description: Get information about Falcon host groups

version_added: "4.10.0"

description:
  - Returns detailed information for one or more host groups.
  - Some of the details returned include group name, description, group type,
    assignment rules, creation and modification timestamps, and member counts.
  - Can retrieve specific host groups by ID or search for groups using FQL filters.
  - Optionally includes detailed member information for each group.

options:
  group_ids:
    description:
      - A list of host group IDs to get information about.
      - The IDs are compared without regard to case. Each ID is sent once.
      - If not provided, all accessible host groups will be returned (subject to filter and pagination).
      - Mutually exclusive with I(name) and I(filter).
      - The alias I(host_groups) is the name of this option before version 4.16.0.
    type: list
    elements: str
    required: false
    aliases:
      - host_groups
    version_added: "4.16.0"
  name:
    description:
      - The exact name of the host group to get, compared without regard to case.
      - The API does not allow two host groups whose names differ only in case,
        so the module returns one host group or none.
      - Can be combined with I(filter).
      - Mutually exclusive with I(group_ids), I(limit) and I(offset).
    type: str
    version_added: "4.16.0"
  filter:
    description:
      - FQL (Falcon Query Language) filter expression to limit results.
      - "Examples: C(name:*'production*'), C(group_type:'dynamic'), C(created_timestamp:>'2024-01-01T00:00:00Z')."
      - The Host Groups API compares a C(name) filter value with the lowercase form of
        the group name, so the value must be lowercase. C(name:'web servers') finds a
        group named C(Web Servers), but C(name:'Web Servers') finds nothing.
      - Mutually exclusive with I(group_ids).
    type: str
    required: false
  limit:
    description:
      - Maximum number of host groups to return in one page.
      - Must be between 1 and 500.
      - When neither I(limit) nor I(offset) is set, the module returns all the
        host groups that match. When one of them is set, the module returns only that
        page, with C(100) as the default limit and C(0) as the default offset.
    type: int
  offset:
    description:
      - Starting index for pagination.
      - Use with I(limit) to paginate through large result sets.
    type: int
  sort:
    description:
      - Property and direction to sort results by, in the form C(<property>.asc) or C(<property>.desc).
      - When not set, the API returns the groups sorted by name.
      - The API sorts C(name), C(created_by) and C(modified_by) by character code,
        so names that start with an uppercase letter come before names that start
        with a lowercase letter.
      - Many groups can have the same C(group_type), C(created_by) or C(modified_by)
        value. When you page through the results with I(offset), sort by C(name) or by
        a timestamp. With the other properties, a group can be returned on more than
        one page or on no page.
    type: str
    required: false
    choices:
      - name.asc
      - name.desc
      - created_by.asc
      - created_by.desc
      - created_timestamp.asc
      - created_timestamp.desc
      - group_type.asc
      - group_type.desc
      - modified_by.asc
      - modified_by.desc
      - modified_timestamp.asc
      - modified_timestamp.desc
  include_members:
    description:
      - Whether to include detailed member information for each host group.
      - When enabled, adds a C(members) list to each group with host details.
      - This may significantly increase response time and size for groups with many members.
    type: bool
    default: false

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.read_only

seealso:
  - module: crowdstrike.falcon.host_group
    description: Manage Falcon host groups.
  - name: Host Group API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/host-group

requirements:
  - Host Groups [B(READ)] API scope

author:
  - Carlos Matos (@carlosmmatos)
"""

EXAMPLES = r"""
- name: Get information about all host groups
  crowdstrike.falcon.host_group_info:

- name: Get information about specific host groups
  crowdstrike.falcon.host_group_info:
    group_ids:
      - "12345678901234567890abcdef123456"
      - "abcdef123456789012345678901234"

- name: Get a host group by its exact name
  crowdstrike.falcon.host_group_info:
    name: "Web Servers"

- name: Get a host group by name with an FQL filter (name filters must be lowercase)
  crowdstrike.falcon.host_group_info:
    filter: "name:'{{ group_name | lower }}'"

- name: Search for host groups by name pattern
  crowdstrike.falcon.host_group_info:
    filter: "name:*'production*'"
    limit: 50

- name: Get dynamic host groups created in the last 7 days, newest first
  crowdstrike.falcon.host_group_info:
    filter: "group_type:'dynamic'+created_timestamp:>'{{ '%Y-%m-%dT%H:%M:%SZ' | strftime(now().timestamp() - 604800, utc=true) }}'"
    sort: created_timestamp.desc

- name: Get host group information including member details
  crowdstrike.falcon.host_group_info:
    group_ids: ["12345678901234567890abcdef123456"]
    include_members: true

- name: Get one page of 100 host groups
  crowdstrike.falcon.host_group_info:
    limit: 100
    offset: 200
    sort: name.asc
"""

RETURN = r"""
host_groups:
  description:
    - A list of host groups that match the search criteria.
  type: list
  returned: success
  elements: dict
  contains:
    id:
      description: The unique identifier of the host group.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    name:
      description: The name of the host group.
      type: str
      returned: success
      sample: "Production Servers"
    description:
      description: The description of the host group.
      type: str
      returned: success
      sample: "All production server hosts"
    group_type:
      description: The type of host group (static, dynamic, or staticByID).
      type: str
      returned: success
      sample: "dynamic"
    assignment_rule:
      description:
        - The assignment rule of the group. For a dynamic group, it is the FQL filter that
          selects its hosts. For a static group, it lists the hosts of the group.
        - The API does not return this key for some groups.
      type: str
      returned: when the API returns it
      sample: "platform_name:'Linux'+tags:'production'"
    created_by:
      description: The user who created the host group.
      type: str
      returned: success
      sample: "user@example.com"
    created_timestamp:
      description: The timestamp when the host group was created.
      type: str
      returned: success
      sample: "2024-01-15T10:30:00.000000Z"
    modified_by:
      description: The user who last modified the host group.
      type: str
      returned: success
      sample: "admin@example.com"
    modified_timestamp:
      description: The timestamp when the host group was last modified.
      type: str
      returned: success
      sample: "2024-02-01T14:22:30.000000Z"
    members:
      description: List of host group members (only when include_members=true).
      type: list
      returned: when include_members=true
      elements: dict
      contains:
        device_id:
          description: The host ID (AID) of the member.
          type: str
          returned: success
          sample: "d78cd791785442a98ec75249d8c385dd"
        hostname:
          description: The hostname of the member host.
          type: str
          returned: success
          sample: "web-server-01"
        platform_name:
          description: The platform of the member host.
          type: str
          returned: success
          sample: "Linux"
        last_seen:
          description: When the member host was last seen.
          type: str
          returned: success
          sample: "2024-02-01T15:45:00Z"
meta:
  description: Metadata about the query results.
  type: dict
  returned: success
  contains:
    query_time:
      description: Time taken to execute the query in seconds.
      type: float
      returned: success
      sample: 0.123
    pagination:
      description: Pagination information.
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
          description: Total number of host groups matching the query.
          type: int
          returned: success
          sample: 1247
"""

import traceback
import time

from ansible.module_utils.basic import AnsibleModule, missing_required_lib
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
    escape_fql_value,
    fetch_all_pages,
    handle_return_errors,
    normalize_id_params,
    search_info,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import HostGroup

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The API accepts only these values and returns 400 for any other value,
# including a "-<property>" prefix or a property with no direction.
SORT_CHOICES = [
    "%s.%s" % (prop, direction)
    for prop in (
        "name",
        "created_by",
        "created_timestamp",
        "group_type",
        "modified_by",
        "modified_timestamp",
    )
    for direction in ("asc", "desc")
]

# The search API returns 400 for a page size over 500.
MAX_LIMIT = 500
# The member API returns 400 for a page size over 5000.
MEMBERS_LIMIT = 5000

HOST_GROUP_INFO_ARGS = {
    "group_ids": {"type": "list", "elements": "str", "required": False, "aliases": ["host_groups"]},
    "name": {"type": "str", "required": False},
    "filter": {"type": "str", "required": False},
    "limit": {"type": "int", "required": False},
    "offset": {"type": "int", "required": False},
    "sort": {"type": "str", "required": False, "choices": SORT_CHOICES},
    "include_members": {"type": "bool", "default": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(HOST_GROUP_INFO_ARGS)

    return args


def validate_params(module):
    """Validate module parameters."""
    if module.params.get("group_ids") and module.params.get("filter"):
        module.fail_json(
            msg="Parameters 'group_ids' and 'filter' are mutually exclusive"
        )

    if module.params["name"] is not None and not module.params["name"].strip():
        module.fail_json(msg="Parameter 'name' must not be empty")

    # Validate limit range
    limit = module.params["limit"]
    if limit is not None and (limit < 1 or limit > MAX_LIMIT):
        module.fail_json(msg=f"Parameter 'limit' must be between 1 and {MAX_LIMIT}")

    # Validate offset
    offset = module.params["offset"]
    if offset is not None and offset < 0:
        module.fail_json(msg="Parameter 'offset' must be 0 or greater")


def get_host_groups_by_ids(falcon, host_group_ids):
    """Retrieve host groups by their IDs."""
    return falcon.get_host_groups(ids=host_group_ids)


def search_host_groups(falcon, module, result):
    """Search for host groups, all pages unless limit or offset is set."""
    params = {}

    if module.params.get("filter"):
        params["filter"] = module.params["filter"]

    if module.params.get("sort"):
        params["sort"] = module.params["sort"]

    name = module.params.get("name")
    name_fql = None
    if name is not None:
        name = name.strip()
        # The API matches a name filter only with the lowercase form of the
        # name. Group names cannot hold a quote or a backslash.
        name_fql = f"name:'{escape_fql_value(name.lower())}'"

    return search_info(
        module, result, falcon.query_combined_host_groups, params, MAX_LIMIT,
        action="searching for host groups",
        name=name, name_fql=name_fql, casefold=True,
    )


def get_group_members(falcon, module, result, group_id):
    """Return all the members of a host group, from every page."""
    members, dummy = fetch_all_pages(
        module,
        result,
        falcon.query_combined_group_members,
        {"id": group_id},
        MEMBERS_LIMIT,
        action=f"getting the members of host group {group_id}",
        id_key="device_id",
    )
    return members


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        mutually_exclusive=[
            ("group_ids", "name"),
            ("name", "limit"),
            ("name", "offset"),
        ],
    )

    if not HAS_FALCONPY:
        module.fail_json(
            msg=missing_required_lib("falconpy"), exception=FALCONPY_IMPORT_ERROR
        )

    check_falconpy_version(module)
    normalize_id_params(module, "group_ids")
    validate_params(module)

    start_time = time.time()
    host_groups = []
    falcon = authenticate(module, HostGroup)

    result = dict(
        changed=False,
        host_groups=[],
        meta={},
    )

    try:
        # Determine which API method to use
        if module.params.get("group_ids"):
            # Get specific host groups by ID
            query_result = get_host_groups_by_ids(
                falcon, module.params["group_ids"]
            )

            if query_result["status_code"] == 200:
                host_groups = query_result["body"]["resources"] or []

                # Set pagination info for ID-based queries
                result["meta"] = {
                    "query_time": time.time() - start_time,
                    "pagination": {
                        "offset": 0,
                        "limit": len(host_groups),
                        "total": len(host_groups),
                    },
                }
        else:
            # Search for host groups using filters
            query_result = None
            host_groups, pagination = search_host_groups(falcon, module, result)
            result["meta"] = {
                "query_time": time.time() - start_time,
                "pagination": pagination,
            }

        # Add member information if requested. A failed member read fails
        # the module, so that a group never looks empty by mistake.
        if module.params["include_members"] and host_groups:
            for group in host_groups:
                group["members"] = get_group_members(falcon, module, result, group["id"])

        result["host_groups"] = host_groups

        if query_result is not None:
            handle_return_errors(module, result, query_result, "getting host groups")

    except Exception as e:
        module.fail_json(
            msg=f"An error occurred while retrieving host group information: {str(e)}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
