#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: certificate_exclusion

short_description: Manage Falcon certificate based exclusions

version_added: "4.17.0"

description:
  - Create, update and delete Falcon certificate based exclusions.
  - The same task creates the exclusion when it is missing, updates it when
    it is different, and deletes it with I(state=absent).
  - The module finds an existing exclusion by I(certificate_exclusion_id), or else by I(name).
  - The module sends an update only when a value is different.

options:
  state:
    description:
      - The desired state of the certificate based exclusion.
      - With I(state=absent), the module uses only I(name) or I(certificate_exclusion_id), and
        I(comment). It does not check the other options.
      - With I(state=absent), an exclusion that is deleted by another process after the module
        reads it is not a change.
    type: str
    choices: ["present", "absent"]
    default: present
  name:
    description:
      - The name of the exclusion.
      - When I(certificate_exclusion_id) is not set, the module finds the exclusion by this name.
        The match is exact, case-sensitive, and includes spaces.
      - Names are not unique. When more than one certificate based exclusion has the name, the
        module fails; use I(certificate_exclusion_id) to choose one.
      - When I(certificate_exclusion_id) is set, this is the new name of the exclusion.
      - Required to create an exclusion. Must not be empty.
      - At least one of I(name) and I(certificate_exclusion_id) is required.
    type: str
  certificate_exclusion_id:
    description:
      - The ID of an existing certificate based exclusion.
      - The ID is compared without regard to case.
      - With I(state=present), the module fails when the ID does not exist.
        With I(state=absent), a missing ID is not a change.
    type: str
  enabled:
    description:
      - Whether the exclusion is enabled.
      - A new exclusion is enabled when this is not set.
      - When not set, the module does not change it on an existing exclusion.
    type: bool
  description:
    description:
      - The description of the exclusion.
      - An empty string clears it.
      - When not set, the module does not change it.
    type: str
  certificate:
    description:
      - The certificate that the exclusion matches.
      - Required to create an exclusion.
      - The API needs all six values, so each one is required when I(certificate) is set.
      - When a value is different, the module sends all six values as they are given.
      - When not set, the module does not change the certificate.
    type: dict
    suboptions:
      issuer:
        description:
          - The issuer of the certificate, for example C(CN=Example CA).
          - The value is compared exactly.
        type: str
        required: true
      subject:
        description:
          - The subject of the certificate, for example C(CN=Example Subject).
          - The value is compared exactly.
        type: str
        required: true
      serial:
        description:
          - The serial number of the certificate.
          - The value is compared exactly.
        type: str
        required: true
      thumbprint:
        description:
          - The SHA1 thumbprint of the certificate, 40 hexadecimal characters.
          - The value is compared without regard to case. The API stores the case that is sent.
        type: str
        required: true
      valid_from:
        description:
          - The start of the validity period of the certificate, as an ISO 8601 date and time
            with a time zone, for example C(2026-01-01T00:00:00Z).
          - The value is compared as a point in time, so C(2026-01-01T00:00:00.500Z) and
            C(2026-01-01T00:00:00.5Z) are the same.
        type: str
        required: true
      valid_to:
        description:
          - The end of the validity period of the certificate, in the same form as I(certificate.valid_from).
        type: str
        required: true
  host_groups:
    description:
      - The IDs of the host groups that the exclusion applies to.
      - The IDs are compared without regard to case. An ID that is in the list more than once
        counts once.
      - The module adds these host groups to the current host groups, unless
        I(purge_host_groups=true).
      - Must name at least one host group. Use I(apply_globally) to apply the exclusion to all hosts.
        The value C(all) is refused for the same reason.
      - To create an exclusion, set I(host_groups) or I(apply_globally=true).
      - The API fails when a host group does not exist.
      - Mutually exclusive with I(apply_globally=true).
      - When not set, the module does not change the host groups.
      - Deleting a host group does not delete the exclusion. The exclusion keeps the ID of the
        deleted host group, and the API then fails an update that adds host groups without
        I(purge_host_groups=true). To remove the ID, set I(host_groups) to the wanted host groups
        with I(purge_host_groups=true).
    type: list
    elements: str
  purge_host_groups:
    description:
      - If I(purge_host_groups=true) and I(host_groups) is set, the exclusion applies to
        exactly the host groups in I(host_groups).
      - If I(host_groups) is not set, the module does not change the host groups, even if
        I(purge_host_groups=true).
      - To change a global exclusion to host groups, set I(apply_globally=false),
        I(host_groups) and I(purge_host_groups=true).
    type: bool
    default: false
  apply_globally:
    description:
      - If C(true), the exclusion applies to all hosts. The module sends C(applied_globally=true)
        and no host groups.
      - If C(false), the exclusion applies to the host groups in I(host_groups).
        A global exclusion then needs I(host_groups) and I(purge_host_groups=true).
      - When not set, the module does not change it.
    type: bool
  comment:
    description:
      - A comment for the audit log of the change.
      - The module sends it on a create, an update and a delete.
        An update is sent only when another value is different.
      - The module does not compare the comment.
    type: str

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

seealso:
  - module: crowdstrike.falcon.certificate_exclusion_info
    description: Get information about Falcon certificate based exclusions.
  - module: crowdstrike.falcon.host_group_info
    description: Get information about the host groups that exclusions apply to.
  - module: crowdstrike.falcon.ml_exclusion
    description: Manage Falcon machine learning exclusions.
  - name: Certificate Based Exclusions API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/certificate-based-exclusions

requirements:
  - Machine Learning Exclusions [B(READ), B(WRITE)] API scope

author:
  - Gabe Alford (@redhatrises)
"""

EXAMPLES = r"""
- name: Create a certificate based exclusion on host groups
  crowdstrike.falcon.certificate_exclusion:
    name: "ansible-dev-certificate-exclusion"
    description: "Example certificate based exclusion"
    certificate:
      issuer: "CN=Example CA"
      subject: "CN=Example Subject"
      serial: "0123456789abcdef"
      thumbprint: "0123456789abcdef0123456789abcdef01234567"
      valid_from: "2026-01-01T00:00:00Z"
      valid_to: "2027-01-01T00:00:00Z"
    host_groups:
      - "abcdef1234567890abcdef1234567890"
    comment: "Managed by Ansible"

- name: Disable the exclusion
  crowdstrike.falcon.certificate_exclusion:
    name: "ansible-dev-certificate-exclusion"
    enabled: false

- name: Apply the exclusion to exactly these host groups
  crowdstrike.falcon.certificate_exclusion:
    name: "ansible-dev-certificate-exclusion"
    host_groups:
      - "abcdef1234567890abcdef1234567890"
      - "1234567890abcdef1234567890abcdef"
    purge_host_groups: true

- name: Apply the exclusion to all hosts
  crowdstrike.falcon.certificate_exclusion:
    name: "ansible-dev-certificate-exclusion"
    apply_globally: true

- name: Rename an exclusion by ID
  crowdstrike.falcon.certificate_exclusion:
    certificate_exclusion_id: "12345678901234567890abcdef123456"
    name: "ansible-dev-certificate-exclusion-renamed"

- name: Delete the exclusion by name
  crowdstrike.falcon.certificate_exclusion:
    name: "ansible-dev-certificate-exclusion"
    state: absent

- name: Delete an exclusion by ID
  crowdstrike.falcon.certificate_exclusion:
    certificate_exclusion_id: "12345678901234567890abcdef123456"
    state: absent
"""

RETURN = r"""
certificate_exclusion:
  description:
    - The certificate based exclusion after the change, from the API response.
    - In check mode, the current exclusion, or the wanted values when it does not exist.
  type: dict
  returned: when state=present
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
      sample: "Managed by Ansible"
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
        - An empty list, null or not returned for exclusions that apply to all hosts.
      type: list
      elements: str
      returned: when the API returns it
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

import re
import traceback
from datetime import datetime

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    check_falconpy_version,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.exclusion_utils import (
    ExclusionApi,
    ExclusionKind,
    Identity,
    argspec,
    execute,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import CertificateBasedExclusions

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# Required on create; the API refuses a create without each one.
CREATE_REQUIRED = ("name", "certificate")

CERTIFICATE_FIELDS = ("issuer", "subject", "serial", "thumbprint", "valid_from", "valid_to")
EXACT_FIELDS = ("issuer", "subject", "serial")
DATE_FIELDS = ("valid_from", "valid_to")

# The API takes only a SHA1 thumbprint.
THUMBPRINT_PATTERN = re.compile(r"[0-9A-Fa-f]{40}")

# The fractional seconds of a date, before the offset or the end.
FRACTION_PATTERN = re.compile(r"(\.\d+)(?=Z|[+-]\d{2}:?\d{2}|$)")

CERTIFICATE_EXCLUSION_ARGS = {
    "enabled": {"type": "bool", "required": False},
    "description": {"type": "str", "required": False},
    "certificate": {
        "type": "dict",
        "required": False,
        "options": {field: {"type": "str", "required": True} for field in CERTIFICATE_FIELDS},
    },
}

# The API takes a list of exclusions in each write, returns host groups as ID
# strings, takes at most 100 IDs or results per read, and makes an exclusion
# global with applied_globally (it refuses the "all" group).
CERTIFICATE_API = ExclusionApi(
    search=lambda falcon: falcon.query_certificates,
    get=lambda falcon: falcon.get_exclusions,
    create=lambda falcon: falcon.create_exclusions,
    update=lambda falcon: falcon.update_exclusions,
    delete=lambda falcon: falcon.delete_exclusions,
    wrap_body=True,
    groups_key="host_groups",
    groups_view=list,
    page_size=100,
    global_flag=True,
)


def parse_date(value):
    """Return the time zone aware datetime of value, or None when it is not one."""
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def validate(module):
    """Refuse certificate values that the API refuses (state=present only)."""
    certificate = module.params["certificate"]
    if certificate is None:
        return

    empty = [field for field in CERTIFICATE_FIELDS if not certificate[field].strip()]
    if empty:
        module.fail_json(
            msg=f"Parameter 'certificate' must not have empty values: {', '.join(empty)}"
        )

    if not THUMBPRINT_PATTERN.fullmatch(certificate["thumbprint"]):
        module.fail_json(
            msg="Parameter 'certificate.thumbprint' must be a SHA1 thumbprint of 40 hexadecimal characters"
        )

    for field in DATE_FIELDS:
        if parse_date(certificate[field]) is None:
            module.fail_json(
                msg=f"Parameter 'certificate.{field}' must be an ISO 8601 date and time with a time zone, "
                "for example 2026-01-01T00:00:00Z"
            )


def wanted_certificate(module):
    """Return the certificate of the write body, as the user wrote it."""
    certificate = module.params["certificate"]
    return {field: certificate[field] for field in CERTIFICATE_FIELDS}


def create_fields(module):
    """Return the type fields of the create body, or fail when one is missing."""
    params = module.params
    missing = [param for param in CREATE_REQUIRED if params[param] is None]
    if missing:
        module.fail_json(
            msg=f"Creating a certificate exclusion needs these parameters: {', '.join(missing)}",
            changed=False,
        )

    enabled = params["enabled"] if params["enabled"] is not None else True
    fields = {
        "status": "enabled" if enabled else "disabled",
        "certificate": wanted_certificate(module),
    }
    if params["description"]:
        fields["description"] = params["description"]
    return fields


def certificate_differs(wanted, current):
    """Return True when the wanted certificate differs from the current one."""
    current = current or {}
    for field in EXACT_FIELDS:
        if wanted[field] != current.get(field):
            return True
    # The API stores the case that was sent.
    if wanted["thumbprint"].casefold() != str(current.get("thumbprint") or "").casefold():
        return True
    for field in DATE_FIELDS:
        # The API stores the date in the form that was sent, without the
        # trailing zeros of a fraction; an unparseable stored value differs.
        stored = parse_date(current.get(field)) if current.get(field) else None
        if stored is None or stored != parse_date(wanted[field]):
            return True
    return False


def changed_fields(module, current):
    """Return the type fields that differ from the current exclusion."""
    params = module.params
    changes = {}

    if params["enabled"] is not None:
        status = "enabled" if params["enabled"] else "disabled"
        if (current.get("status") == "enabled") != params["enabled"]:
            changes["status"] = status

    if params["description"] is not None and params["description"] != (current.get("description") or ""):
        changes["description"] = params["description"]

    if params["certificate"] is not None:
        wanted = wanted_certificate(module)
        # The API needs all six values in an update, so send them all.
        if certificate_differs(wanted, current.get("certificate")):
            changes["certificate"] = wanted

    return changes


def stored_date(value):
    """Return value in the form that the API stores it.

    The API drops the trailing zeros of the fractional seconds and keeps the
    rest (the offset too), so 00:00:00.500Z is stored as 00:00:00.5Z.
    """
    if not isinstance(value, str):
        return value
    return FRACTION_PATTERN.sub(lambda match: match.group(1).rstrip("0").rstrip("."), value)


def diff_fields(item):
    """Return the type fields for the diff, in the stored form."""
    certificate = item.get("certificate") or {}
    view = {field: certificate.get(field) for field in CERTIFICATE_FIELDS}
    for field in DATE_FIELDS:
        view[field] = stored_date(view[field])
    return {
        "enabled": item.get("status") == "enabled",
        "description": item.get("description") or "",
        "certificate": view,
    }


# The API keeps spaces in a name, so the name is not stripped; the engine
# refuses a blank name and normalizes the ID.
KIND = ExclusionKind(
    "certificate exclusion",
    "a certificate exclusion",
    "certificate_exclusion_id",
    validate=validate,
    create_fields=create_fields,
    changed_fields=changed_fields,
    diff_fields=diff_fields,
    api=CERTIFICATE_API,
    # Names are not unique; the exact filter returns at most one page.
    identity=Identity("name", duplicate_hint="; use certificate_exclusion_id"),
)


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(KIND, CERTIFICATE_EXCLUSION_ARGS),
        supports_check_mode=True,
        required_one_of=[("name", "certificate_exclusion_id")],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)
    execute(module, KIND, CertificateBasedExclusions)


if __name__ == "__main__":
    main()
