#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2025, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: sensor_update_policy

short_description: Manage Falcon sensor update policies

version_added: "4.10.0"

description:
  - Create, update, delete, and manage Falcon sensor update policies.
  - Control sensor version updates, uninstall protection, and update schedules.
  - Manage host group assignments for sensor update policies.
  - Provides idempotent operations that only make changes when necessary.

options:
  state:
    description:
      - The desired state of the sensor update policy.
      - C(present) ensures the sensor update policy exists with the specified configuration.
      - C(absent) ensures the sensor update policy does not exist.
    type: str
    choices: ["present", "absent"]
    default: present
  name:
    description:
      - The name of the sensor update policy.
      - B(Preferred method) for idempotent operations - works for create, update, and delete.
      - When used with I(platform_name), provides true Ansible idempotency across the entire policy lifecycle.
      - Cannot be used to rename existing policies.
      - C(platform_default) with I(platform_name) selects the default policy of that platform.
        The module never creates it, and fails when it is not found. See the notes.
      - The name C(platform_default) is reserved for the default policies. The module fails before any
        change when I(policy_id) is the ID of another policy and I(name=platform_default), also with
        I(state=absent).
    type: str
    required: false
  policy_id:
    description:
      - The ID of an existing sensor update policy.
      - The ID is compared without regard to case.
      - Alternative to I(name) + I(platform_name) for identifying existing policies.
      - Use it when the policy ID is already known.
      - The alias I(sensor_update_policy) is the name of this option before version 4.16.0.
    type: str
    required: false
    aliases:
      - sensor_update_policy
    version_added: "4.16.0"
  description:
    description:
      - A description for the sensor update policy.
      - Only used when I(state=present).
    type: str
    required: false
  platform_name:
    description:
      - The operating system platform for the policy.
      - Required when using I(name) for policy identification (create, update, or delete).
      - Cannot be changed after policy creation.
    type: str
    choices: ["Windows", "Mac", "Linux"]
    required: false
  build:
    description:
      - The sensor version setting for the policy.
      - Can be a specific sensor build string or version number from the builds API.
      - "Use sensor_update_builds_info module to get available build values for your tenant."
      - "Build format examples: C(20008|n-1|tagged|1), C(19320|Auto), C(17804)."
      - "For sensor updates disabled, omit this parameter entirely."
      - "B(Note): Simple values like C(n-1), C(tagged) are not supported by the API."
      - On a Linux policy, this is the build for x86_64 hosts. Use I(build_arm64) for arm64 hosts.
    type: str
    required: false
  build_arm64:
    description:
      - The sensor version setting for the arm64 hosts of a Linux policy.
      - Valid only with I(platform_name=Linux) or a Linux policy. The module fails for another platform.
      - "Build format examples: C(19609|n-1|tagged|12), C(19609)."
      - The tagged builds are different for each architecture. Use the
        M(crowdstrike.falcon.sensor_update_builds_info) module with C(platform=linuxarm64) to get the
        arm64 build values of your tenant.
      - An empty string turns the sensor updates of the arm64 hosts off.
      - When not set, the module does not change the arm64 build of the policy.
    type: str
    required: false
    version_added: "4.17.0"
  uninstall_protection:
    description:
      - The uninstall protection setting for hosts with this policy.
      - C(ENABLED) protects the sensor from unauthorized uninstallation.
      - C(DISABLED) allows end users to uninstall the sensor.
      - C(MAINTENANCE_MODE) turns on bulk maintenance mode for the hosts with this policy.
    type: str
    choices: ["ENABLED", "DISABLED", "MAINTENANCE_MODE"]
    required: false
  scheduler:
    description:
      - Time blocks during which to prohibit sensor cloud updates.
      - Dictionary containing scheduler configuration.
      - "Keys: C(enabled) (bool), C(timezone) (str), C(schedules) (list)."
      - Each schedule contains C(start), C(end), and C(days) (0=Sunday, 6=Saturday).
    type: dict
    required: false
  host_groups:
    description:
      - The host groups to assign the policy to.
      - Each item is a host group ID or a host group name. An item that is not a 32-character
        hex ID is a name. The module finds each name by its exact name, compared without regard
        to case, and fails when a name is not found.
      - The IDs are compared without regard to case. An item that is in the list more than once
        counts once.
      - Without I(host_group_action), the module adds the host groups that the policy does not
        have yet. With I(purge_host_groups=true), it also removes the host groups of the policy
        that are not in the list.
      - With I(host_group_action), the module adds or removes the host groups in the list.
      - The module adds or removes only the host groups that need a change, so a second run
        reports no change.
      - The module fails before any change when a host group to add does not exist.
      - When not set, the module does not change the host groups of the policy.
      - Ignored with I(state=absent).
    type: list
    elements: str
    required: false
  purge_host_groups:
    description:
      - If I(purge_host_groups=true) and I(host_groups) is set, the module removes the host groups
        of the policy that are not in I(host_groups).
      - If I(host_groups) is not set, the module does not change the host groups, even if
        I(purge_host_groups=true).
      - With I(host_groups=[]) and I(purge_host_groups=true), the module removes all the host groups
        of the policy.
      - Mutually exclusive with I(host_group_action).
    type: bool
    default: false
    version_added: "4.16.0"
  host_group_action:
    description:
      - The action to perform with the host groups specified in I(host_groups).
      - C(add) assigns host groups to the policy. Without this option, I(host_groups) also adds
        the host groups.
      - C(remove) unassigns host groups from the policy.
      - Requires I(host_groups) to be specified, with at least one host group.
      - Mutually exclusive with I(purge_host_groups).
    type: str
    choices: ["add", "remove"]
    required: false
  enabled:
    description:
      - Whether the policy should be enabled.
      - Policies must be enabled to affect hosts.
      - New policies are disabled by default.
      - A C(platform_default) policy is always enabled. The module fails with I(enabled=false) for it.
    type: bool
    required: false

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

seealso:
  - module: crowdstrike.falcon.sensor_update_policy_info
    description: Get information about Falcon sensor update policies.
  - module: crowdstrike.falcon.sensor_update_policy_precedence
    description: Set the precedence of Falcon sensor update policies.
  - module: crowdstrike.falcon.sensor_update_builds_info
    description: Get the available sensor build versions.
  - module: crowdstrike.falcon.host_group
    description: Manage Falcon host groups.
  - module: crowdstrike.falcon.host_group_info
    description: Get information about Falcon host groups.
  - name: Sensor Update Policy API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/sensor-update-policy

notes:
  - B(Idempotency:) This module is idempotent and will only make changes when the
    current state differs from the desired state.
  - B(Preferred Pattern:) Use I(name) + I(platform_name) for true Ansible idempotency.
    The same task definition can handle create, update, and delete operations by changing only the I(state) parameter.
  - B(Alternative Pattern:) Use the I(policy_id) option for direct policy identification
    when the policy ID is already known.
  - B(Platform Types:) The platform type cannot be changed after creation. To change
    a policy's platform, delete the existing policy and create a new one.
  - B(Policy Deletion:) Policies must be disabled before they can be deleted.
    The module handles this automatically.
  - B(Host Group Management:) Host group changes are made after the policy is created or updated.
  - B(Default Policy:) Each platform has a default policy named C(platform_default). It applies to
    every host that has no other sensor update policy, so test a change on another policy first.
    Find it with I(name=platform_default) and I(platform_name), or with I(policy_id).
    The module can change its description, I(build), I(build_arm64), I(uninstall_protection) and
    I(scheduler). It fails before any change when the task deletes, renames or disables the default
    policy, or assigns host groups to it.
  - B(Flight Control:) A name search can return policies of other CIDs. The module uses only the
    policies of the CID of the credentials, so it never changes or deletes a policy of another CID.
    When only another CID has the name, the module creates the policy in its own CID.

requirements:
  - Sensor update policies [B(READ), B(WRITE)] API scope
  - Host Groups [B(READ)] API scope, only when I(host_groups) adds host groups or has host group names
  - Sensor download [B(READ)] API scope, only when a policy search with no filter returns the policies of more
    than one CID, for example with I(member_cid) (Flight Control), to read the CID of the credentials

author:
  - Carlos Matos (@carlosmmatos)
"""

EXAMPLES = r"""
# PREFERRED IDEMPOTENT PATTERNS (using name + platform_name)

- name: Create a Windows sensor update policy (idempotent)
  crowdstrike.falcon.sensor_update_policy:
    name: "Windows Production Policy"
    platform_name: Windows
    description: "Windows hosts production sensor policy"
    build: "20008|n-1|tagged|1"
    uninstall_protection: ENABLED
    state: present

- name: Update the same policy (same task definition, just different values)
  crowdstrike.falcon.sensor_update_policy:
    name: "Windows Production Policy"
    platform_name: Windows
    description: "UPDATED: Windows hosts production sensor policy"
    build: "19320|Auto"
    uninstall_protection: ENABLED
    enabled: true
    state: present

- name: Delete the same policy (same task definition, just state=absent)
  crowdstrike.falcon.sensor_update_policy:
    name: "Windows Production Policy"
    platform_name: Windows
    state: absent

- name: Create a Linux policy with scheduler (idempotent)
  crowdstrike.falcon.sensor_update_policy:
    name: "Linux Maintenance Policy"
    platform_name: Linux
    description: "Linux hosts with maintenance windows"
    build: "18202|n-1|tagged|5"
    scheduler:
      enabled: true
      timezone: "America/Chicago"
      schedules:
        - start: "08:00"
          end: "14:00"
          days: [1, 2, 3, 4, 5]  # Weekdays
    state: present

- name: Set the x86_64 and arm64 sensor builds of a Linux policy
  crowdstrike.falcon.sensor_update_policy:
    name: "Linux Production Policy"
    platform_name: Linux
    build: "19609|n-1|tagged|5"
    build_arm64: "19609|n-1|tagged|12"
    state: present

- name: Create policy with sensor updates disabled (omit build parameter)
  crowdstrike.falcon.sensor_update_policy:
    name: "No Updates Policy"
    platform_name: "Mac"
    description: "Mac hosts with updates disabled"
    uninstall_protection: ENABLED
    # Omit 'build' parameter to disable sensor updates
    state: present

# DEFAULT POLICY (platform_default)
# The default policy of a platform applies to every host with no other policy.

- name: Set the sensor builds and the update schedule of the default Linux policy
  crowdstrike.falcon.sensor_update_policy:
    name: platform_default
    platform_name: Linux
    build: "19609|n-1|tagged|5"
    build_arm64: "19609|n-1|tagged|12"
    scheduler:
      enabled: true
      timezone: "Etc/UTC"
      schedules:
        - start: "22:00"
          end: "23:59"
          days: [1, 2, 3, 4, 5]

# ALTERNATIVE PATTERNS (using policy_id)
# These examples show the alternative approach using policy IDs
# when the ID is already known.

- name: Update an existing policy by ID
  crowdstrike.falcon.sensor_update_policy:
    policy_id: "12345678901234567890abcdef123456"
    description: "Updated description for production policy"

- name: Enable a sensor update policy by ID
  crowdstrike.falcon.sensor_update_policy:
    policy_id: "12345678901234567890abcdef123456"
    enabled: true

- name: Delete a sensor update policy by ID
  crowdstrike.falcon.sensor_update_policy:
    policy_id: "12345678901234567890abcdef123456"
    state: absent

# HOST GROUP MANAGEMENT
# Host group operations work with both identification patterns

- name: Assign the policy to host groups, by ID or by name
  crowdstrike.falcon.sensor_update_policy:
    name: "Windows Production Policy"
    platform_name: Windows
    host_groups:
      - "d78cd791785442a98ec75249d8c385dd"
      - "Web Servers"

- name: Set the exact host groups of the policy and remove the others
  crowdstrike.falcon.sensor_update_policy:
    name: "Windows Production Policy"
    platform_name: Windows
    host_groups:
      - "Web Servers"
    purge_host_groups: true

- name: Remove host groups from a policy (using ID)
  crowdstrike.falcon.sensor_update_policy:
    policy_id: "12345678901234567890abcdef123456"
    host_groups:
      - "d78cd791785442a98ec75249d8c385dd"
    host_group_action: remove
"""

RETURN = r"""
sensor_update_policy:
  description:
    - Information about the sensor update policy that was created, updated, or managed.
  type: dict
  returned: when state=present
  contains:
    id:
      description: The unique identifier of the sensor update policy.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    name:
      description: The name of the sensor update policy.
      type: str
      returned: success
      sample: "Windows Production Policy"
    description:
      description: The description of the sensor update policy.
      type: str
      returned: success
      sample: "Windows hosts production sensor policy"
    platform_name:
      description: The operating system platform the policy applies to.
      type: str
      returned: success
      sample: "Windows"
    enabled:
      description: Whether the policy is enabled.
      type: bool
      returned: success
      sample: true
    settings:
      description: The policy settings configuration.
      type: dict
      returned: success
      contains:
        build:
          description: The sensor version setting.
          type: str
          returned: success
          sample: "n-1"
        uninstall_protection:
          description: The uninstall protection setting.
          type: str
          returned: success
          sample: "ENABLED"
        scheduler:
          description: The update scheduler configuration.
          type: dict
          returned: when configured
          sample: {"enabled": true, "timezone": "America/Chicago"}
        variants:
          description:
            - The builds for other architectures of the policy. A Linux policy has one item with
              the platform C(LinuxArm64) when its arm64 build is set.
          type: list
          elements: dict
          returned: when the policy has one
          contains:
            platform:
              description: The architecture of the build.
              type: str
              returned: success
              sample: "LinuxArm64"
            build:
              description: The sensor version setting for this architecture.
              type: str
              returned: success
              sample: "19609|n-1|tagged|12"
            sensor_version:
              description: The sensor version of the build.
              type: str
              returned: success
            stage:
              description: The release stage of the build.
              type: str
              returned: success
              sample: "prod"
            is_lts_build:
              description: Whether the build is a long-term support build.
              type: bool
              returned: success
              sample: false
            is_future_ltv:
              description: The C(is_future_ltv) flag of the build, as the API returns it.
              type: bool
              returned: success
              sample: false
    groups:
      description: The host groups assigned to the policy.
      type: list
      elements: dict
      returned: success
      sample: []
    created_by:
      description: The user who created the policy.
      type: str
      returned: success
      sample: "user@example.com"
    created_timestamp:
      description: The timestamp when the policy was created.
      type: str
      returned: success
      sample: "2025-01-01T00:00:00Z"
    modified_by:
      description: The user who last modified the policy.
      type: str
      returned: success
      sample: "user@example.com"
    modified_timestamp:
      description: The timestamp when the policy was last modified.
      type: str
      returned: success
      sample: "2025-01-01T00:00:00Z"
host_group_results:
  description:
    - Results of host group add/remove operations.
  type: dict
  returned: when host_groups changes the host groups of the policy
  contains:
    successful_groups:
      description: List of host group IDs that were added or removed.
      type: list
      elements: str
      returned: success
      sample: ["d78cd791785442a98ec75249d8c385dd"]
    failed_groups:
      description: List of errors for host groups that failed to be processed.
      type: list
      elements: dict
      returned: when there are failures
      sample: [{"code": 404, "message": "Host group not found"}]
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    check_falconpy_version,
    escape_fql_value,
    fetch_all_pages,
    get_one_by_id,
    handle_return_errors,
    normalize_id_params,
    same_name,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.diff_utils import (
    diff_view,
    set_diff,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.host_group_utils import (
    check_host_groups,
    membership_changes,
    resolve_host_groups,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.policy_precedence import (
    DEFAULT_POLICY_NAME,
    PAGE_LIMIT,
    PrecedenceError,
    cid_of,
    read_own_cid,
)

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import HostGroup, SensorDownload, SensorUpdatePolicy

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()


LABEL = "sensor update policy"

# The diff keys. The settings keys are under "settings" in the API object.
DIFF_FIELDS = ("name", "platform_name", "description", "enabled")
DIFF_SETTINGS = ("build", "uninstall_protection", "scheduler")
# The platform value of the arm64 build in settings.variants. The API compares it with case.
ARM64_PLATFORM = "LinuxArm64"


def current_arm64(policy):
    """Return the arm64 build of a policy, or "" when it has none (variants is null)."""
    for variant in ((policy or {}).get("settings") or {}).get("variants") or []:
        if variant.get("platform") == ARM64_PLATFORM:
            return variant.get("build") or ""
    return ""


def is_default(policy):
    """Return True when the policy is the platform_default policy of its platform."""
    return bool(policy) and policy.get("name") == DEFAULT_POLICY_NAME


def policy_view(module, policy, overrides=None):
    """Return the fields of a policy that the diff shows."""
    flat = None
    if policy is not None:
        flat = {key: policy[key] for key in DIFF_FIELDS if key in policy}
        flat.update((policy.get("settings") or {}).items())
        if module.params.get("host_groups") is not None and module.params["state"] == "present":
            flat["groups"] = sorted(current_group_ids(policy))
        if module.params.get("build_arm64") is not None and module.params["state"] == "present":
            flat["build_arm64"] = current_arm64(policy)
    fields = {key: key for key in DIFF_FIELDS + DIFF_SETTINGS + ("build_arm64", "groups")}
    return diff_view(flat, fields, overrides)


def current_group_ids(policy):
    """Return the set of host group IDs that the policy is assigned to, in lower case."""
    return {(group.get("id") or "").lower() for group in (policy or {}).get("groups") or []}


def group_changes(module, policy):
    """Return the sorted host group IDs to add and to remove."""
    return membership_changes(
        module.params.get("host_groups"),
        current_group_ids(policy),
        action=module.params.get("host_group_action"),
        purge=module.params.get("purge_host_groups"),
    )


def planned_view(module, policy, changes):
    """Return the diff view of the policy after the planned changes.

    changes is the tuple of the host group IDs to add and to remove.
    """
    params = module.params
    overrides = {key: params.get(key) for key in ("description", "enabled", "build_arm64") + DIFF_SETTINGS}
    overrides["name"] = params.get("name") or None
    if policy is None:
        overrides["platform_name"] = params.get("platform_name")
        # create_sensor_update_policy() sends only the values that are not empty.
        for key in ("description", "build_arm64") + DIFF_SETTINGS:
            overrides[key] = params.get(key) or None
    if params.get("host_groups") is not None:
        to_add, to_remove = changes
        overrides["groups"] = sorted((current_group_ids(policy) - set(to_remove)) | set(to_add))
    return policy_view(module, policy, overrides)


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(
        dict(
            state=dict(type="str", choices=["present", "absent"], default="present"),
            name=dict(type="str", required=False),
            policy_id=dict(type="str", required=False, aliases=["sensor_update_policy"]),
            description=dict(type="str", required=False),
            platform_name=dict(type="str", choices=["Windows", "Mac", "Linux"], required=False),
            build=dict(type="str", required=False),
            build_arm64=dict(type="str", required=False),
            uninstall_protection=dict(type="str", choices=["ENABLED", "DISABLED", "MAINTENANCE_MODE"], required=False),
            scheduler=dict(type="dict", required=False),
            host_groups=dict(type="list", elements="str", required=False),
            purge_host_groups=dict(type="bool", default=False),
            host_group_action=dict(type="str", choices=["add", "remove"], required=False),
            enabled=dict(type="bool", required=False),
        )
    )
    return args


def validate_parameters(module):
    """Validate module parameters based on the desired state and actions."""
    state = module.params["state"]
    name = module.params.get("name")
    policy_id = module.params.get("policy_id")
    platform_name = module.params.get("platform_name")
    host_groups = module.params.get("host_groups")
    host_group_action = module.params.get("host_group_action")

    # Validate required parameters for different states
    if state == "present":
        if not policy_id and not name:
            module.fail_json(msg="Either 'name' (for new policies) or 'policy_id' (for existing policies) is required when state=present")
        # If creating a new policy (name provided but no policy_id), platform_name is required
        if name and not policy_id and not platform_name:
            module.fail_json(msg="Parameter 'platform_name' is required when creating a new policy with 'name'")
    elif state == "absent":
        if not policy_id and not name:
            module.fail_json(msg="Either 'policy_id' (for ID-based deletion) or 'name' (for name-based deletion) is required when state=absent")
        if name and not policy_id and not platform_name:
            module.fail_json(msg="Parameter 'platform_name' is required when using 'name' for deletion")

    # Validate host group action parameters
    if host_group_action and not host_groups:
        module.fail_json(msg="Parameter 'host_groups' is required when 'host_group_action' is specified")

    if host_groups is not None and not all(host_groups):
        module.fail_json(msg="Parameter 'host_groups' must not contain an empty ID")

    if platform_name:
        check_arm64_platform(module, {}, platform_name)

    # Only purge_host_groups=true conflicts: false is the default.
    if host_group_action and module.params.get("purge_host_groups"):
        module.fail_json(msg="Parameters are mutually exclusive: purge_host_groups, host_group_action")


def get_existing_policy(falcon, module, result, policy_id):
    """Get an existing sensor update policy by ID, or None when it does not exist."""
    return get_one_by_id(module, result, falcon.get_policies_v2, "sensor update policy", ids=[policy_id])


def credentials_cid(falcon, module, result):
    """Return the CID of the credentials in lower case.

    A search with no filter returns the policies of the own CID only, or with
    member_cid also those of the parent. Every CID has its own platform_default
    policies, so a search with one CID gives the own CID. Only a search with
    more than one CID reads the CCID, which needs the Sensor download scope.
    """
    items, dummy = fetch_all_pages(
        module, result, falcon.query_combined_policies_v2, {}, PAGE_LIMIT, action=f"reading the CID of the {LABEL}",
    )
    cids = {cid_of(policy) for policy in items}
    if len(cids) == 1:
        return cids.pop()
    try:
        return read_own_cid(lambda: authenticate(module, SensorDownload).get_sensor_installer_ccid())
    except PrecedenceError as error:
        failed = dict(result)
        if error.errors:
            failed["errors"] = error.errors
        return module.fail_json(msg=str(error), **failed)


def find_policy_by_name(falcon, module, result, name, platform_name=None):
    """Find a sensor update policy by name and optionally platform.

    The API filter name.raw:'x' is an exact, case-sensitive match. A policy
    name cannot hold a quote or a backslash (the API rejects it), but the
    escape keeps the filter valid for such a name.

    Under Flight Control the search also returns the policies of other CIDs
    (each CID has its own platform_default policy), and the API refuses a
    cid filter. So only the matches of the CID of the credentials are kept.
    """
    filter_expr = f"name.raw:'{escape_fql_value(name)}'"
    if platform_name:
        filter_expr += f"+platform_name:'{platform_name}'"

    items, dummy = fetch_all_pages(
        module,
        result,
        falcon.query_combined_policies_v2,
        {"filter": filter_expr},
        500,
        action=f"searching for the {LABEL}",
    )
    matches = [
        policy for policy in items
        if same_name(policy.get("name"), name)
        and (not platform_name or policy.get("platform_name") == platform_name)
    ]
    if matches:
        # Also for one match: a name that only a child CID has must not select the child's policy.
        own_cid = credentials_cid(falcon, module, result)
        matches = [policy for policy in matches if cid_of(policy) == own_cid]
    if len(matches) > 1:
        module.fail_json(msg=f"More than one {LABEL} is named '{name}'", **result)
    return matches[0] if matches else None


def find_policy(falcon, module, result):
    """Return the policy found by policy_id or by name and its ID, or (None, None) when no policy has the name."""
    policy_id = module.params.get("policy_id")
    if policy_id:
        policy = get_existing_policy(falcon, module, result, policy_id)
        if not policy:
            module.fail_json(msg=f"Sensor update policy with ID '{policy_id}' not found")
        return policy, policy_id
    policy = find_policy_by_name(falcon, module, result, module.params["name"], module.params.get("platform_name"))
    return policy, policy["id"] if policy else None


def create_sensor_update_policy(falcon, module):
    """Create a new sensor update policy."""
    policy_data = {
        "name": module.params["name"],
        "platform_name": module.params["platform_name"],
    }

    if module.params.get("description"):
        policy_data["description"] = module.params["description"]

    # Build settings object
    settings = {}
    if module.params.get("build"):
        settings["build"] = module.params["build"]
    if module.params.get("uninstall_protection"):
        settings["uninstall_protection"] = module.params["uninstall_protection"]
    if module.params.get("scheduler"):
        settings["scheduler"] = module.params["scheduler"]
    if module.params.get("build_arm64"):
        settings["variants"] = [{"platform": ARM64_PLATFORM, "build": module.params["build_arm64"]}]

    if settings:
        policy_data["settings"] = settings

    body = {"resources": [policy_data]}
    return falcon.create_policies_v2(body=body)


def planned_update(current_policy, module):
    """Return the fields of the update that differ from the current policy.

    The API keeps the fields that an update does not send. The name is sent
    only when it changes: the API refuses any name in an update of a
    platform_default policy, also its own name.
    """
    params = module.params
    current_settings = current_policy.get("settings") or {}
    policy_data = {}
    if params.get("name") and current_policy.get("name") != params["name"]:
        policy_data["name"] = params["name"]
    if params.get("description") is not None and current_policy.get("description") != params["description"]:
        policy_data["description"] = params["description"]

    settings = {}
    for key in DIFF_SETTINGS:
        # The API replaces the scheduler as a whole, so it is sent as given.
        if params.get(key) is not None and current_settings.get(key) != params[key]:
            settings[key] = params[key]
    if params.get("build_arm64") is not None and current_arm64(current_policy) != params["build_arm64"]:
        # An empty build turns the arm64 sensor updates off (the API then stores variants: null).
        settings["variants"] = [{"platform": ARM64_PLATFORM, "build": params["build_arm64"]}]
    if settings:
        policy_data["settings"] = settings
    return policy_data


def update_sensor_update_policy(falcon, policy_id, policy_data):
    """Update an existing sensor update policy with the fields that change."""
    body = {"resources": [dict({"id": policy_id}, **policy_data)]}
    return falcon.update_policies_v2(body=body)


def delete_sensor_update_policy(falcon, policy_id):
    """Delete a sensor update policy."""
    return falcon.delete_policies(ids=[policy_id])


def enable_disable_policy(falcon, policy_id, enable=True):
    """Enable or disable a sensor update policy."""
    action_name = "enable" if enable else "disable"
    return falcon.perform_policies_action(action_name=action_name, ids=[policy_id])


def change_groups(falcon, module, result, policy_id, changes):
    """Remove, then add host groups of a policy, with one call for each action.

    changes is the tuple of the sorted host group IDs to add and to remove.
    Returns the host_group_results value.
    """
    to_add, to_remove = changes
    successful_groups = []
    failed_groups = []
    for action, group_ids in (("remove", to_remove), ("add", to_add)):
        if not group_ids:
            continue
        # Set before the call: a call that fails or raises can still change the policy.
        result["changed"] = True
        api_result = falcon.perform_policies_action(
            action_name=f"{action}-host-group",
            ids=[policy_id],
            action_parameters=[{"name": "group_id", "value": group_id} for group_id in group_ids],
        )
        if api_result["status_code"] != 200:
            handle_return_errors(module, result, api_result)
        successful_groups.extend(group_ids)
        for error in api_result["body"].get("errors") or []:
            failed_groups.append({"code": error.get("code", 0), "message": error.get("message", "Unknown error")})
    return {"successful_groups": successful_groups, "failed_groups": failed_groups}


def check_arm64_platform(module, result, platform_name):
    """Fail when build_arm64 is set for a policy of a platform other than Linux."""
    if module.params.get("build_arm64") is not None and platform_name != "Linux":
        module.fail_json(msg=f"Parameter 'build_arm64' is only valid for Linux policies, not '{platform_name}'", **result)


def check_reserved_name(module, result, current_policy):
    """Fail when name=platform_default is given with the policy_id of another policy."""
    if current_policy and not is_default(current_policy) and module.params.get("name") == DEFAULT_POLICY_NAME:
        module.fail_json(msg=f"The name {DEFAULT_POLICY_NAME} is reserved for the default policy of each platform", **result)


def check_policy_rules(module, result, current_policy):
    """Fail before any write call for a change that the API does not allow.

    current_policy is the policy found by ID or by name, or None.
    """
    params = module.params
    name = params.get("name") or ""
    if current_policy is None:
        if name == DEFAULT_POLICY_NAME:
            platform = params.get("platform_name")
            module.fail_json(msg=f"No {DEFAULT_POLICY_NAME} {LABEL} was found for platform '{platform}'", **result)
        return
    check_reserved_name(module, result, current_policy)
    if is_default(current_policy):
        if name and name != DEFAULT_POLICY_NAME:
            module.fail_json(msg=f"The {DEFAULT_POLICY_NAME} {LABEL} cannot be renamed", **result)
        if params.get("host_groups"):
            module.fail_json(msg=f"Host groups cannot be assigned to the {DEFAULT_POLICY_NAME} {LABEL}", **result)
        if params.get("enabled") is False:
            module.fail_json(msg=f"The {DEFAULT_POLICY_NAME} {LABEL} cannot be disabled", **result)
    check_arm64_platform(module, result, current_policy.get("platform_name"))


def policy_needs_enable_disable(current_policy, module):
    """Check if the policy needs to be enabled or disabled."""
    # A platform_default policy is always enabled, and the API refuses to enable it.
    if module.params.get("enabled") is None or current_policy is None or is_default(current_policy):
        return False, None

    current_enabled = current_policy.get("enabled", False)
    desired_enabled = module.params["enabled"]

    if current_enabled != desired_enabled:
        return True, desired_enabled

    return False, None


def main():
    """Main module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        required_if=[
            # Platform name is required when creating new policy
            ("state", "present", ("name", "policy_id"), True),
        ],
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)

    normalize_id_params(module, "policy_id", "host_groups")
    # Strip the name once: the rules, the search filter, the update and the diff all use it.
    if module.params.get("name") is not None:
        module.params["name"] = module.params["name"].strip()
    validate_parameters(module)

    state = module.params["state"]
    name = module.params.get("name")
    platform_name = module.params.get("platform_name")

    # Authenticate and create service instance
    falcon = authenticate(module, SensorUpdatePolicy)

    result = {"changed": False}

    try:
        if state == "present":
            module.params["host_groups"] = resolve_host_groups(
                module, result, lambda: authenticate(module, HostGroup), module.params["host_groups"]
            )
            current_policy, policy_id = find_policy(falcon, module, result)

            check_policy_rules(module, result, current_policy)
            changes = group_changes(module, current_policy)
            # The add action returns 200 for a missing group and adds nothing.
            check_host_groups(module, result, lambda: authenticate(module, HostGroup), changes[0], LABEL)
            diff_before = policy_view(module, current_policy)
            diff_after = planned_view(module, current_policy, changes)

            # Determine if we need to create or update
            if current_policy is None:
                # Create new policy
                if not name:
                    module.fail_json(msg="Parameter 'name' is required when creating a new policy")

                if module.check_mode:
                    result["changed"] = True
                    result["sensor_update_policy"] = {
                        "name": name,
                        "platform_name": platform_name,
                        "description": module.params.get("description", ""),
                    }
                else:
                    # Set before each write call: a call that fails or raises can still change the policy.
                    result["changed"] = True
                    create_result = create_sensor_update_policy(falcon, module)
                    if create_result["status_code"] != 200:
                        handle_return_errors(module, result, create_result)

                    if create_result["body"]["resources"]:
                        policy_id = create_result["body"]["resources"][0]["id"]
                        current_policy = get_existing_policy(falcon, module, result, policy_id)
            else:
                # Update existing policy if needed
                policy_data = planned_update(current_policy, module)
                if policy_data:
                    if module.check_mode:
                        result["changed"] = True
                    else:
                        result["changed"] = True
                        update_result = update_sensor_update_policy(falcon, policy_id, policy_data)
                        if update_result["status_code"] != 200:
                            handle_return_errors(module, result, update_result)
                        current_policy = get_existing_policy(falcon, module, result, policy_id)

            # Handle enable/disable if needed
            needs_enable_disable, should_enable = policy_needs_enable_disable(current_policy, module)
            if needs_enable_disable:
                if module.check_mode:
                    result["changed"] = True
                else:
                    result["changed"] = True
                    enable_result = enable_disable_policy(falcon, policy_id, should_enable)
                    if enable_result["status_code"] != 200:
                        handle_return_errors(module, result, enable_result)
                    current_policy = get_existing_policy(falcon, module, result, policy_id)

            # Add and remove only the host groups that need a change
            if changes[0] or changes[1]:
                if module.check_mode:
                    result["changed"] = True
                    result["host_group_results"] = {
                        "successful_groups": changes[1] + changes[0],
                        "failed_groups": [],
                    }
                else:
                    result["host_group_results"] = change_groups(falcon, module, result, policy_id, changes)

            if result["changed"]:
                set_diff(module, result, diff_before, diff_after)

            # Get final policy state
            if not module.check_mode and current_policy:
                current_policy = get_existing_policy(falcon, module, result, policy_id)

            if current_policy:
                result["sensor_update_policy"] = current_policy

        elif state == "absent":
            # Delete policy - support both ID and name-based lookup
            current_policy, policy_id = find_policy(falcon, module, result)

            check_reserved_name(module, result, current_policy)
            if is_default(current_policy):
                module.fail_json(msg=f"The {DEFAULT_POLICY_NAME} {LABEL} cannot be deleted", **result)

            if current_policy:
                set_diff(module, result, policy_view(module, current_policy), {})
                if module.check_mode:
                    result["changed"] = True
                else:
                    result["changed"] = True
                    # Disable policy first if enabled
                    if current_policy.get("enabled", False):
                        disable_result = enable_disable_policy(falcon, policy_id, False)
                        if disable_result["status_code"] != 200:
                            handle_return_errors(module, result, disable_result)

                    # Delete the policy
                    delete_result = delete_sensor_update_policy(falcon, policy_id)
                    if delete_result["status_code"] != 200:
                        handle_return_errors(module, result, delete_result)

    except Exception as e:
        module.fail_json(msg=f"Unexpected error: {str(e)}", exception=traceback.format_exc(), **result)

    module.exit_json(**result)


if __name__ == "__main__":
    main()
