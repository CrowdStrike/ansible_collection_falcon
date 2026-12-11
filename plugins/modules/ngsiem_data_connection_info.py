#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2025, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: ngsiem_data_connection_info

short_description: Get information about NG-SIEM data connections

version_added: "4.13.0"

description:
  - Returns detailed information for one or more NG-SIEM data connections.
  - Some of the details returned include connection name, vendor, parser, status,
    source type, and ingest URL.
  - Can retrieve specific connections by ID or search for connections using FQL filters.
  - Optionally enriches each result with its current provisioning status.

options:
  connection_ids:
    description:
      - A list of data connection IDs to get information about.
      - The IDs are compared without regard to case. Each ID is sent once.
      - If not provided, connections will be returned based on filter and pagination settings.
      - Cannot be used together with I(filter) or I(name).
    type: list
    elements: str
    required: false
  name:
    description:
      - The exact name of the data connection to get, compared without regard to case.
      - The API does not allow two data connections whose names differ only in case,
        so the module returns one data connection or none.
      - Can be combined with I(filter).
      - Mutually exclusive with I(connection_ids), I(limit) and I(offset).
    type: str
    version_added: "4.16.0"
  filter:
    description:
      - FQL (Falcon Query Language) filter expression to limit results.
      - "Supported fields: C(name), C(id), C(vendor_name), C(vendor_product_name),
        C(status), C(type)."
      - "C(status) accepts: C(Pending), C(Active), C(Disconnected), C(Error), C(Idle), C(Paused)."
      - "C(type) accepts: C(PUSH), C(PULL)."
      - "Examples: C(name:'*edge*'), C(status:'Active'), C(type:'PUSH')."
      - Cannot be used together with I(connection_ids).
    type: str
    required: false
  limit:
    description:
      - Maximum number of data connections to return.
      - Must be between 1 and 500.
      - When neither I(limit) nor I(offset) is set, the module returns all the
        data connections that match. When one of them is set, the module returns only that
        page, with C(100) as the default limit and C(0) as the default offset.
    type: int
  offset:
    description:
      - Starting index for pagination.
      - Use with I(limit) to paginate through large result sets.
    type: int
  sort:
    description:
      - Property to sort results by.
      - "B(Note:) Only C(name.asc) is supported by the API. Other sort values are rejected."
    type: str
    required: false
  include_status:
    description:
      - Whether to enrich each connection with its current provisioning status.
      - When enabled, adds a C(provisioning_status) field to each connection.
      - This requires an additional API call per connection.
    type: bool
    default: false

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.read_only

seealso:
  - module: crowdstrike.falcon.ngsiem_data_connection
    description: Manage NG-SIEM data connections.
  - module: crowdstrike.falcon.ngsiem_data_connector_info
    description: Get information about the NG-SIEM data connectors.
  - name: NGSIEM API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/ngsiem

requirements:
  - NGSIEM Data Connections [B(READ)] API scope
  - CrowdStrike FalconPy >= 1.6.1

author:
  - Carlos Matos (@carlosmmatos)
"""

EXAMPLES = r"""
- name: Get all data connections
  crowdstrike.falcon.ngsiem_data_connection_info:

- name: Get specific data connections by ID
  crowdstrike.falcon.ngsiem_data_connection_info:
    connection_ids:
      - "abcdef1234567890abcdef1234567890"
      - "1234567890abcdef1234567890abcdef"

- name: Search connections by name pattern
  crowdstrike.falcon.ngsiem_data_connection_info:
    filter: "name:'*edge*'"
    limit: 50

- name: Filter connections by status
  crowdstrike.falcon.ngsiem_data_connection_info:
    filter: "status:'Active'"
    sort: "name.asc"

- name: Filter PUSH connections and include provisioning status
  crowdstrike.falcon.ngsiem_data_connection_info:
    filter: "type:'PUSH'"
    include_status: true
"""

RETURN = r"""
data_connections:
  description:
    - A list of data connections that match the search criteria.
  type: list
  returned: success
  elements: dict
  contains:
    id:
      description: The unique identifier of the data connection.
      type: str
      returned: success
      sample: "abcdef1234567890abcdef1234567890"
    name:
      description: The name of the data connection.
      type: str
      returned: success
      sample: "Edge browser logs"
    vendor_name:
      description: The vendor name associated with the connection.
      type: str
      returned: success
      sample: "Microsoft"
    vendor_product_name:
      description: The vendor product name associated with the connection.
      type: str
      returned: success
      sample: "Edge"
    parser_name:
      description: The parser applied to the connection's data.
      type: str
      returned: success
      sample: "microsoft-edge"
    status:
      description: The current status of the connection.
      type: str
      returned: success
      sample: "Active"
    source_type:
      description: The source type of the connection.
      type: str
      returned: success
    last_ingested_volume_one_day:
      description: The volume ingested in the last day.
      type: int
      returned: success
    ingest_url:
      description: The URL to push logs to (PUSH connections only, after provisioning).
      type: str
      returned: when available
    provisioning_status:
      description: The current provisioning status (only when include_status=true).
      type: dict
      returned: when include_status=true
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
          description: Total number of data connections matching the query.
          type: int
          returned: success
          sample: 42
"""

import traceback
import time

from ansible.module_utils.basic import AnsibleModule, missing_required_lib
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    call_with_retries,
    check_falconpy_version,
    escape_fql_value,
    handle_return_errors,
    normalize_id_params,
    search_info,
    text_before_special,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import NGSIEM

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The NGSIEM data connection methods first appear in FalconPy 1.6.1.
MINIMUM_FALCONPY_VERSION = "1.6.1"

NGSIEM_DATA_CONNECTION_INFO_ARGS = {
    "connection_ids": {"type": "list", "elements": "str", "required": False},
    "name": {"type": "str", "required": False},
    "filter": {"type": "str", "required": False},
    "limit": {"type": "int", "required": False},
    "offset": {"type": "int", "required": False},
    "sort": {"type": "str", "required": False},
    "include_status": {"type": "bool", "default": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(NGSIEM_DATA_CONNECTION_INFO_ARGS)

    return args


def validate_params(module):
    """Validate module parameters."""
    if module.params.get("connection_ids") and module.params.get("filter"):
        module.fail_json(
            msg="Parameters 'connection_ids' and 'filter' are mutually exclusive"
        )

    if module.params["name"] is not None and not module.params["name"].strip():
        module.fail_json(msg="Parameter 'name' must not be empty")

    limit = module.params["limit"]
    if limit is not None and (limit < 1 or limit > 500):
        module.fail_json(msg="Parameter 'limit' must be between 1 and 500")

    offset = module.params["offset"]
    if offset is not None and offset < 0:
        module.fail_json(msg="Parameter 'offset' must be 0 or greater")


def get_connections_by_ids(falcon, connection_ids):
    """Retrieve data connections by their IDs."""
    return falcon.get_connection_by_id(ids=connection_ids)


def search_connections(falcon, module, result):
    """Search for data connections, all pages unless limit or offset is set."""
    params = {
    }

    if module.params.get("filter"):
        params["filter"] = module.params["filter"]

    if module.params.get("sort"):
        params["sort"] = module.params["sort"]

    name = module.params.get("name")
    name_fql = None
    if name is not None:
        name = name.strip()
        # name:'x' is a substring match that ignores case. It finds no
        # connection whose name holds a quote or a backslash, so search with
        # the part of the name before them. A name that starts with one of
        # them gets no name filter, and the names are compared in Python.
        value = text_before_special(name)
        if value:
            name_fql = f"name:'{escape_fql_value(value)}'"

    return search_info(
        module, result, falcon.list_data_connections, params, 500,
        action="searching for data connections",
        name=name, name_fql=name_fql, casefold=True,
    )


def enrich_status(falcon, module, result, connections):
    """Add provisioning status to each connection.

    A failed status read fails the module, so that an API error does not
    look like a connection with no status.
    """
    for connection in connections:
        status_result = call_with_retries(falcon.get_provisioning_status, ids=connection["id"])
        handle_return_errors(
            module, result, status_result,
            f"getting the provisioning status of data connection {connection['id']}",
        )
        resources = status_result["body"].get("resources") or [{}]
        connection["provisioning_status"] = resources[0]


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        mutually_exclusive=[
            ("connection_ids", "name"),
            ("name", "limit"),
            ("name", "offset"),
        ],
    )

    if not HAS_FALCONPY:
        module.fail_json(
            msg=missing_required_lib("falconpy"), exception=FALCONPY_IMPORT_ERROR
        )

    check_falconpy_version(module, minimum_version=MINIMUM_FALCONPY_VERSION)
    normalize_id_params(module, "connection_ids")
    validate_params(module)

    start_time = time.time()
    data_connections = []
    falcon = authenticate(module, NGSIEM)

    result = dict(
        changed=False,
        data_connections=[],
        meta={},
    )

    try:
        if module.params.get("connection_ids"):
            query_result = get_connections_by_ids(falcon, module.params["connection_ids"])

            if query_result["status_code"] == 200:
                data_connections = query_result["body"]["resources"] or []

                result["meta"] = {
                    "query_time": time.time() - start_time,
                    "pagination": {
                        "offset": 0,
                        "limit": len(data_connections),
                        "total": len(data_connections),
                    },
                }
        else:
            query_result = None
            data_connections, pagination = search_connections(falcon, module, result)
            result["meta"] = {
                "query_time": time.time() - start_time,
                "pagination": pagination,
            }

        if module.params["include_status"] and data_connections:
            enrich_status(falcon, module, result, data_connections)

        result["data_connections"] = data_connections

        if query_result is not None:
            handle_return_errors(module, result, query_result, "getting data connections")

    except Exception as e:
        module.fail_json(
            msg=f"An error occurred while retrieving data connection information: {str(e)}",
            **result,
        )

    module.exit_json(**result)


if __name__ == "__main__":
    main()
