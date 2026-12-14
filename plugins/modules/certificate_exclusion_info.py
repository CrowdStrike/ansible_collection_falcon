#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: certificate_exclusion_info

short_description: Get information about Falcon certificate based exclusions

version_added: "4.17.0"

description:
  - Returns details of Falcon certificate based exclusions.
  - Gets certificate based exclusions by ID, by name, or searches for them with an FQL filter.
  - With no option, returns every certificate based exclusion.

options:
  ids:
    description:
      - The IDs of the certificate based exclusions to get.
      - An empty list returns no certificate based exclusions.
      - The module fails when an ID does not exist.
        Then the failed result has the exclusions that were found in RV(certificate_exclusions).
      - The IDs are compared without regard to case.
      - Mutually exclusive with I(name), I(filter) and I(sort).
    type: list
    elements: str
  name:
    description:
      - The exact name of the certificate based exclusions to get.
      - The match is exact, case-sensitive, and includes spaces.
      - Names are not unique, so more than one certificate based exclusion can be returned.
      - Can be combined with I(filter).
      - Mutually exclusive with I(ids).
    type: str
  filter:
    description:
      - The FQL filter to search for certificate based exclusions.
      - C(name:'<name>') matches the name exactly and is case-sensitive.
      - C(name:*'<prefix>*') matches names that start with the text, case-sensitive.
      - C(status:'enabled') or C(status:'disabled') matches the status.
      - C(host_groups:'<host group ID>') matches the exclusions that apply to that host group.
        Give the ID in lower case.
      - C(applied_globally:true) matches the exclusions that apply to all hosts.
      - C(certificate.thumbprint:'<thumbprint>') matches the thumbprint exactly and is case-sensitive.
        The API stores the thumbprint in the case that was sent.
      - C(certificate.serial:'<serial>') and C(certificate.issuer:'<issuer>') match the serial number
        and the issuer of the certificate exactly.
      - C(created_on:>'2024-01-01T00:00:00Z') matches the creation time,
        and C(modified_on:>'2024-01-01T00:00:00Z') the last change.
      - Join conditions with C(+) (AND), for example C(name:*'example*'+status:'disabled').
      - A filter on a field that the API does not know returns no results, not an error.
      - Mutually exclusive with I(ids).
    type: str
  sort:
    description:
      - The property and direction to sort the results by.
      - C(name) sorts in byte order, so upper case letters come before lower case letters.
      - Mutually exclusive with I(ids).
    type: str
    choices:
      - name.asc
      - name.desc
      - created_by.asc
      - created_by.desc
      - created_on.asc
      - created_on.desc
      - modified_by.asc
      - modified_by.desc
      - modified_on.asc
      - modified_on.desc

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.read_only

seealso:
  - module: crowdstrike.falcon.certificate_exclusion
    description: Manage Falcon certificate based exclusions.
  - module: crowdstrike.falcon.host_group_info
    description: Get information about the host groups that exclusions apply to.
  - module: crowdstrike.falcon.ml_exclusion_info
    description: Get information about Falcon machine learning exclusions.
  - name: Certificate Based Exclusions API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/certificate-based-exclusions

requirements:
  - Machine Learning Exclusions [B(READ)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Get all certificate based exclusions
  crowdstrike.falcon.certificate_exclusion_info:

- name: Get certificate based exclusions by ID
  crowdstrike.falcon.certificate_exclusion_info:
    ids:
      - "12345678901234567890abcdef123456"

- name: Get the certificate based exclusions with a name
  crowdstrike.falcon.certificate_exclusion_info:
    name: "ansible-dev-certificate-exclusion"

- name: Get the disabled certificate based exclusions, sorted by name
  crowdstrike.falcon.certificate_exclusion_info:
    filter: "status:'disabled'"
    sort: name.asc

- name: Get the certificate based exclusions of a certificate thumbprint
  crowdstrike.falcon.certificate_exclusion_info:
    filter: "certificate.thumbprint:'0123456789abcdef0123456789abcdef01234567'"
"""

RETURN = r"""
certificate_exclusions:
  description:
    - The certificate based exclusions that match the IDs, the name or the filter.
    - An empty list when nothing matches.
  type: list
  elements: dict
  returned: success
  contains:
    id:
      description: The ID of the exclusion.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    cid:
      description: The customer ID that the exclusion belongs to.
      type: str
      returned: success
      sample: "abcdef1234567890abcdef1234567890"
    name:
      description: The name of the exclusion.
      type: str
      returned: success
      sample: "ansible-dev-certificate-exclusion"
    description:
      description: The description of the exclusion.
      type: str
      returned: when the API returns it
      sample: "Example certificate based exclusion"
    status:
      description: Whether the exclusion is C(enabled) or C(disabled).
      type: str
      returned: success
      sample: "enabled"
    comment:
      description: The comment of the last change of the exclusion.
      type: str
      returned: when the API returns it
      sample: "Example comment"
    applied_globally:
      description:
        - Whether the exclusion applies to all hosts.
        - The API does not return this key for some exclusions.
      type: bool
      returned: when the API returns it
      sample: false
    host_groups:
      description:
        - The IDs of the host groups that the exclusion applies to.
        - An empty list for exclusions that apply to all hosts.
      type: list
      elements: str
      returned: success
      sample:
        - "abcdef1234567890abcdef1234567890"
    certificate:
      description: The certificate that the exclusion matches.
      type: dict
      returned: success
      contains:
        issuer:
          description: The issuer of the certificate.
          type: str
          returned: success
          sample: "CN=Example CA"
        subject:
          description: The subject of the certificate.
          type: str
          returned: success
          sample: "CN=Example Subject"
        serial:
          description: The serial number of the certificate.
          type: str
          returned: success
          sample: "0123456789abcdef"
        thumbprint:
          description: The thumbprint of the certificate.
          type: str
          returned: success
          sample: "0123456789abcdef0123456789abcdef01234567"
        valid_from:
          description: The start of the validity period of the certificate.
          type: str
          returned: success
          sample: "2026-01-01T00:00:00Z"
        valid_to:
          description: The end of the validity period of the certificate.
          type: str
          returned: success
          sample: "2027-01-01T00:00:00Z"
    created_by:
      description: The ID of the user who created the exclusion.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    created_on:
      description: The time when the exclusion was created.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000000Z"
    modified_by:
      description: The ID of the user who last changed the exclusion.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    modified_on:
      description: The time when the exclusion was last changed.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000000Z"
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    check_falconpy_version,
    escape_fql_value,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.exclusion_utils import (
    ExclusionApi,
    ExclusionInfoKind,
    execute_info,
    info_argspec,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import CertificateBasedExclusions

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

SORT_CHOICES = [
    "name.asc",
    "name.desc",
    "created_by.asc",
    "created_by.desc",
    "created_on.asc",
    "created_on.desc",
    "modified_by.asc",
    "modified_by.desc",
    "modified_on.asc",
    "modified_on.desc",
]

CERTIFICATE_EXCLUSION_INFO_ARGS = {
    "name": {"type": "str", "required": False},
    "filter": {"type": "str", "required": False},
    "sort": {"type": "str", "choices": SORT_CHOICES, "required": False},
}

# The info module reads only; the write methods are not used. The API takes
# at most 100 as the search limit and as the number of IDs in a get call.
CERTIFICATE_API = ExclusionApi(
    search=lambda falcon: falcon.query_certificates,
    get=lambda falcon: falcon.get_exclusions,
    create=None,
    update=None,
    delete=None,
    page_size=100,
)


def validate(module):
    """Validate module parameters before any API call."""
    ids = module.params["ids"]
    if ids is not None and any(not object_id.strip() for object_id in ids):
        module.fail_json(msg="Parameter 'ids' must not contain an empty ID")
    # execute_info strips, lowercases and dedupes the IDs.

    # The API keeps spaces in a name, so the name is not stripped.
    name = module.params["name"]
    if name is not None and not name.strip():
        module.fail_json(msg="Parameter 'name' must not be empty")


def build_filter(module):
    """Build the FQL filter from the name and filter options."""
    name = module.params["name"]
    user_filter = module.params["filter"]

    if name is None:
        return user_filter

    name_filter = f"name:'{escape_fql_value(name)}'"
    if user_filter:
        # The parentheses keep a "," (OR) in the user filter under the "+" (AND).
        return f"{name_filter}+({user_filter})"

    return name_filter


def exact_names(module, items):
    """Return the items whose name is exactly the name option."""
    name = module.params["name"]
    if name is None:
        return items
    # The name filter is exact already; keep only exact names as a guard.
    return [item for item in items if item.get("name") == name]


INFO_KIND = ExclusionInfoKind(
    options=CERTIFICATE_EXCLUSION_INFO_ARGS,
    mutually_exclusive=[
        ("ids", "name"),
        ("ids", "filter"),
        ("ids", "sort"),
    ],
    validate=validate,
    make_filter=build_filter,
    post_filter=exact_names,
    api=CERTIFICATE_API,
)


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=info_argspec(INFO_KIND),
        supports_check_mode=True,
        mutually_exclusive=INFO_KIND.mutually_exclusive,
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    execute_info(
        module,
        "certificate exclusion",
        "certificate based exclusions",
        CertificateBasedExclusions,
        INFO_KIND,
    )


if __name__ == "__main__":
    main()
