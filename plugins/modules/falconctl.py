#!/usr/bin/python
# -*- coding: utf-8 -*-

# Ansible module to configure CrowdStrike Falcon Sensor on Linux systems.
# Copyright: (c) 2021, CrowdStrike Inc.
#
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: falconctl

author:
  - Gabriel Alford (@redhatrises)
  - Carlos Matos (@carlosmmatos)

short_description: Configure CrowdStrike Falcon Sensor

version_added: "3.2.0"

description:
  - Configures CrowdStrike Falcon Sensor on Linux systems

options:
  state:
    description:
      - Ensures that requested parameters are removed (absent) or added (present) to the Falcon sensor.
    type: str
    required: yes
    choices: [ absent, present ]
  cid:
    description:
      - CrowdStrike Falcon Customer ID (CID).
    type: str
  provisioning_token:
    description:
      - Installation tokens prevent unauthorized hosts from being accidentally or maliciously added to your customer ID (CID).
      - Optional security measure for your CID.
      - This parameter requires supplying a C(cid).
    type: str
  aid:
    description:
      - Whether or not you would like to delete the associated Agent ID.
      - Useful when preparing a host as a master image for cloning or virtualization.
      - This applies only to C(state=absent).
    type: bool
  apd:
    description:
      - Whether to enable or disable the Falcon sensor to use a proxy.
      - To enable the proxy, set to C('false').
      - "Valid Options are: C('true'|'false'|'')"
    type: str
  aph:
    description:
      - Specifies the application proxy host to use for Falcon sensor proxy configuration.
    type: str
  app:
    description:
      - Specifies the application proxy port to use for Falcon sensor proxy configuration.
    type: str
  trace:
    description:
      - Configure the appropriate trace level.
    type: str
    choices: [ none, err, warn, info, debug ]
  feature:
    description:
      - Configure the Falcon sensor feature flags.
    type: list
    elements: str
    choices: [ none, enableLog, disableLogBuffer ]
  message_log:
    description:
      - Whether or not you would like to log messages to disk.
      - "Valid Options are: C('true'|'false'|'')"
      - This option is deprecated and will be removed in version 5.0.0 of this collection.
      - Linux sensors 7.21 and later do not support C(--message-log). On these sensors,
        the module skips the option with a warning.
    type: str
  billing:
    description:
      - Specify the (Pay-As-You-Go) billing model for Cloud Workloads.
      - Falcon for Cloud Workloads (Pay-As-You-Go) is a billing model for your hosts that run in
        Amazon Web Services (AWS), Google Cloud Platform (GCP), and Microsoft Azure.
      - For ephemeral workloads in these cloud environments, you pay only for the hours that hosts
        are active each month C(metered), rather than a full annual contract price per sensor C(default).
      - "Valid Options are: C('metered'|'default'|'')"
    type: str
  tags:
    description:
      - Sensor grouping tags are optional, user-defined identifiers you can use to group and filter hosts.
      - To assign multiple tags, separate tags with commas.
      - Tags can include alphanumerics and these characters C(/), C(-), C(_), C(.), and C(@).
      - I(The combined length of all tags for a host, including comma separators, cannot exceed 256 characters).
      - Replaces all existing tags. Use C(tags_list) to add or remove individual tags.
      - Mutually exclusive with C(tags_list).
    type: str
  tags_list:
    description:
      - A list of sensor grouping tags to ensure are present or absent, without affecting other existing tags.
      - With C(state=present), the listed tags are added to the existing tags.
      - With C(state=absent), only the listed tags are removed from the existing tags.
        If no tags remain, the sensor's tags are cleared.
      - Each tag can include alphanumerics and these characters C(/), C(-), C(_), C(.), and C(@).
      - Tags are case-sensitive. For example, C(web) and C(WEB) are two different tags.
      - I(The combined length of all resulting tags, including comma separators, cannot exceed 256 characters).
      - The tag change runs as a separate C(falconctl) call after any other options in the same task.
        If that call fails, the other options have already been applied.
      - Mutually exclusive with C(tags).
    type: list
    elements: str
    version_added: "4.15.0"
  exclusive:
    description:
      - Whether to remove all sensor tags not listed in C(tags_list).
      - Only valid with C(state=present). Requires C(tags_list).
      - Setting C(exclusive=true) with an empty C(tags_list) clears all sensor tags.
    type: bool
    default: false
    version_added: "4.15.0"
  backend:
    description:
      - Configure the backend for the Falcon sensor. This was introduced to support the BPF backend.
      - C(backend) is only available in sensor versions that support the C(--backend) option (>6.46.0).
      - "Valid Options are: C('auto'|'bpf'|'kernel')"
    type: str
  cloud:
    description:
      - Specify the cloud region for the Falcon sensor to connect to.
      - C(cloud) is only available in sensor versions 7.28.0 and above with unified installer support.
      - This parameter helps the sensor connect to the correct cloud region and can resolve AID generation timeouts.
      - "Valid Options are: C('us-1'|'us-2'|'us-3'|'eu-1'|'us-gov-1'|'us-gov-2')"
    type: str
    choices: ['us-1', 'us-2', 'us-3', 'eu-1', 'us-gov-1', 'us-gov-2']
  maintenance_token:
    description:
      - Maintenance token required for sensor operations when uninstall and maintenance protection is enabled.
      - Required for sensor versions 7.20+ when protection is armed.
      - Used to disable protection before uninstall, upgrade, or configuration changes.
    type: str

extends_documentation_fragment:
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes

attributes:
  check_mode:
    support: full
  diff_mode:
    support: full
  platform:
    platforms: linux

seealso:
  - module: crowdstrike.falcon.falconctl_info
    description: Get the values of the Falcon sensor options on Linux.
  - module: crowdstrike.falcon.cid_info
    description: Get CID with checksum.
"""

EXAMPLES = r"""
- name: Set CrowdStrike Falcon CID
  crowdstrike.falcon.falconctl:
    state: present
    cid: 1234567890ABCDEF1234567890ABCDEF-12

- name: Set CrowdStrike Falcon CID with Provisioning Token
  crowdstrike.falcon.falconctl:
    state: present
    cid: 1234567890ABCDEF1234567890ABCDEF-12
    provisioning_token: 12345678

- name: Set CrowdStrike Falcon CID with Cloud Region (Sensor v7.28+)
  crowdstrike.falcon.falconctl:
    state: present
    cid: 1234567890ABCDEF1234567890ABCDEF-12
    cloud: us-2

- name: Delete CrowdStrike Falcon CID
  crowdstrike.falcon.falconctl:
    state: absent
    cid: ""

- name: Delete Agent ID to Prep Master Image
  crowdstrike.falcon.falconctl:
    state: absent
    aid: true

- name: Configure Falcon Sensor Proxy
  crowdstrike.falcon.falconctl:
    state: present
    apd: false
    aph: example.com
    app: 8080

- name: Set the sensor tags to exactly tag1 and tag2
  crowdstrike.falcon.falconctl:
    state: present
    exclusive: true
    tags_list:
      - tag1
      - tag2

- name: Add tag3 while keeping any existing sensor tags
  crowdstrike.falcon.falconctl:
    state: present
    tags_list:
      - tag3

- name: Remove a legacy tag while keeping the other sensor tags
  crowdstrike.falcon.falconctl:
    state: absent
    tags_list:
      - tagLegacy
"""

import platform
import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconctl_utils import (
    FALCONCTL_GET_OPTIONS,
    first_output_line,
    get_options,
    resolve_tags,
    tags_equal,
)

# Module-only parameters that are never passed to falconctl directly
MODULE_PARAMS = ["state", "tags_list", "exclusive"]

VALID_PARAMS = {
    "s": [
        "cid",
        "apd",
        "aph",
        "app",
        "trace",
        "feature",
        "message_log",
        "billing",
        "tags",
        "provisioning_token",
        "backend",
        "cloud",
        "maintenance_token",
    ],
    "d": [
        "cid",
        "aid",
        "apd",
        "aph",
        "app",
        "trace",
        "billing",
        "tags",
        "provisioning_token",
        "backend",
        "cloud",
    ],
}


class FalconCtl(object):
    """Falonctl Class for running falconctl -s or -d"""

    def __init__(self, module):
        self.module = module
        self.params = self.module.params

        self.cs_path = "/opt/CrowdStrike"
        self.falconctl = self.module.get_bin_path(
            "falconctl", required=True, opt_dirs=[self.cs_path]
        )
        self.states = {"present": "s", "absent": "d"}
        self.valid_params = VALID_PARAMS
        self.state = self.params["state"]

        self.current_tags = None
        self.resolved_tags = None
        # True while self.current_tags can stand in for the 'before' tags read
        self.cached_tags = False
        if self.params["exclusive"] and self.params["tags_list"] is None:
            self.module.fail_json(msg="exclusive requires tags_list")
        if self.params["tags_list"] is not None:
            self.validate_tags_list(self.params)
            self.current_tags = get_options(self.module, ["tags"])["tags"]
            self.cached_tags = True
            self.resolved_tags = resolve_tags(
                self.current_tags,
                self.params["tags_list"],
                self.state,
                self.params["exclusive"],
            )
            # Keep the sensor's ordering when the tag set is unchanged
            if tags_equal(self.current_tags, self.resolved_tags):
                self.resolved_tags = self.current_tags
            if self.resolved_tags and len(self.resolved_tags) > 256:
                self.module.fail_json(
                    msg="The combined length of all tags cannot exceed 256 characters, got %d"
                    % len(self.resolved_tags)
                )

        if self.state == "present":
            self.validate_params(self.params)

    @classmethod
    def __list_to_string(cls, value):
        """Converts parameters passed as lists to strings"""
        if isinstance(value, list):
            # Make a copy and return it
            new_value = value[:]
            return ",".join(new_value)
        return value

    def __run_command(self, cmd):
        rc, stdout, stderr = self.module.run_command(cmd, use_unsafe_shell=False)

        # List of error keywords to check
        error_keywords = ["ERROR", "not a valid", "unrecognized"]

        # Check if any error keyword is found in stderr. falconctl can print
        # these with a zero exit code, so the keywords are checked for any rc.
        if any(keyword in stderr for keyword in error_keywords):
            error_msg = stderr.splitlines()[0]

            # Handle unrecognized option gracefully (generic for any parameter),
            # whatever exit code falconctl returned for it.
            if "unrecognized option" in error_msg:
                # Extract parameter name using regex (re module already imported)
                match = re.search(r"unrecognized option '(--[^'=\s]+)", error_msg)
                param_name = match.group(1) if match else "unknown parameter"

                # Get hostname for context (fallback chain for reliability)
                hostname = (
                    platform.node() or
                    'unknown-host'
                )
                # Use %-formatting, not f-strings: this module runs on the
                # managed node, which may be Python 2.7 (ansible-core 2.16
                # still supports 2.7 targets, e.g. RHEL 7).
                warning_msg = (
                    "Host %s: Parameter %s was skipped - not supported by this sensor version. "
                    "Consider upgrading your sensor for full parameter support."
                    % (hostname, param_name)
                )
                self.module.warn(warning_msg)
                return  # Continue execution instead of failing
            else:
                # All other error types still fail as before
                self.module.fail_json(msg="ERROR: %s" % error_msg)

        # A non-zero exit code is a failure even when stderr has no keyword.
        # Deleting an option that is not set (for example the AID of a master
        # image) is not a failure: the option is already gone.
        if rc != 0 and "-d" in cmd and "not set" in stderr + stdout:
            return
        if rc != 0:
            self.module.fail_json(
                msg="falconctl failed with exit code %s: %s"
                % (rc, first_output_line(stdout, stderr))
            )

    @classmethod
    def __validate_regex(cls, string, regex, flags=re.IGNORECASE):
        """Validate whether option matches specified format"""
        return re.match(regex, string, flags=flags)

    def add_args(self, state):
        """Add correct falconctl args for valid states"""
        fstate = self.states[state]
        args = [self.falconctl, "-%s" % fstate, "-f"]

        for k in self.params:
            if k in MODULE_PARAMS:
                continue
            if self.params[k] or self.params[k] == "":
                if k in self.valid_params[fstate]:
                    key = k.replace("_", "-")
                    if state == "present":
                        args.append(
                            "--%s=%s" % (key, self.__list_to_string(self.params[k]))
                        )
                    else:
                        args.append("--%s" % (key))
                else:
                    self.module.fail_json(
                        msg=(
                            "Cannot use '%s' with state '%s'. Valid options for "
                            "state '%s' are: %s."
                            % (k, state, state, ", ".join(VALID_PARAMS[fstate]))
                        )
                    )
        return args

    def tags_args(self):
        """Return falconctl args that apply the resolved tags_list, if needed"""
        if self.params["tags_list"] is None:
            return None
        if self.resolved_tags == self.current_tags:
            return None
        # falconctl has no per-tag add/remove, so set the full resolved
        # string, or clear the tags when none remain.
        if self.resolved_tags:
            return [self.falconctl, "-s", "-f", "--tags=%s" % self.resolved_tags]
        return [self.falconctl, "-d", "-f", "--tags"]

    def sanitize_opt(self, key, value):
        """
        Returns a sanitized representation of the Falcon Sensor option.

        There are edge cases dealing with some of the available GET options
        that need to be addressed prior to utilizing stdout.
        """
        # Deal with CID
        if key == "cid":
            # Get the 32 chars in lowercase
            return value.lower()[:32]
        # Deal with message_log
        if key == "message_log":
            return value.lower()
        # Deal with apd
        if key == "apd":
            return value.upper()
        # Deal with list evaluations
        if isinstance(value, list):
            if key == "feature":
                if "none" in value and len(value) > 1:
                    # remove none from list by making copy, to keep orig intact
                    new_list = value[:]
                    new_list.remove("none")
                    return self.__list_to_string(new_list)
            return self.__list_to_string(value)

        # return value
        return value

    def check_mode(self, before):
        """Ansible check_mode with falconctl return values with pretty formatting"""
        values = {}
        # Use before to validate keys
        if self.state == "present":
            values.update({k: self.sanitize_opt(k, self.params[k]) for k in before})
        else:
            values.update({k: None for k in before})

        if self.params["tags_list"] is not None and "tags" in values:
            values["tags"] = self.resolved_tags

        return values

    def execute(self):
        """Run the falconctl command"""
        cmd = self.add_args(self.params["state"])
        tags_cmd = self.tags_args()
        if not self.module.check_mode:
            # Skip a bare 'falconctl -s/-d -f' when only tags_list was given
            if len(cmd) > 3 or self.params["tags_list"] is None:
                self.__run_command(cmd)
            if tags_cmd:
                self.__run_command(tags_cmd)

    def get_values(self):
        """Return falconctl -g options for diff mode"""
        values = []

        for k in self.params:
            if self.params[k]:
                if k in FALCONCTL_GET_OPTIONS:
                    values.append(k)

        # The first call (the 'before' state) can reuse the tags read in __init__
        use_cached_tags = self.cached_tags
        self.cached_tags = False
        if (
            self.params["tags_list"] is not None
            and not use_cached_tags
            and "tags" not in values
        ):
            values.append("tags")

        # get current values; skip the call when only the cached tags are
        # needed, because get_options([]) returns every option
        result = (
            {}
            if use_cached_tags and not values
            else get_options(self.module, values)
        )
        if use_cached_tags:
            result["tags"] = self.current_tags
        return result

    def validate_tags_list(self, params):
        """Ensure tags_list and exclusive are valid"""
        if params["exclusive"] and self.state != "present":
            self.module.fail_json(msg="exclusive can only be used with state 'present'")

        for tag in params["tags_list"]:
            if not self.__validate_regex(tag, r"^[a-zA-Z0-9\/\-_\.@]+$"):
                self.module.fail_json(
                    msg="Each tag in tags_list must be one of: all alphanumerics, '/', '-', '_', '.', and '@', got %s"
                    % (tag)
                )

    def validate_params(self, params):
        """Ensure parameters are valid"""

        if params["provisioning_token"]:
            # Ensure cid is also passed
            if not params["cid"]:
                self.module.fail_json(msg="provisioning_token requires cid!")

            valid_token = self.__validate_regex(
                params["provisioning_token"], "^[0-9a-fA-F]{8}$"
            )
            if not valid_token:
                self.module.fail_json(
                    msg="Invalid provisioning token: '%s'"
                    % (params["provisioning_token"])
                )

        if params["cid"]:
            valid_cid = self.__validate_regex(
                params["cid"], "^[0-9a-fA-F]{32}-[0-9a-fA-F]{2}$"
            )
            if not valid_cid:
                self.module.fail_json(
                    msg="Invalid CrowdStrike CID: '%s'" % (params["cid"])
                )

        if params["tags"]:
            valid_tags = self.__validate_regex(params["tags"], r"^[a-zA-Z0-9\/\-_\,\.@]+$")
            if not valid_tags:
                self.module.fail_json(
                    msg="Value of tags must be one of: all alphanumerics, '/', '-', '_', '.', '@', and ',', got %s"
                    % (params["tags"])
                )

        self.check_param("apd", ["true", "false", ""], True)
        self.check_param("message_log", ["true", "false", ""], True)
        self.check_param("billing", ["default", "metered", ""])
        self.check_param("backend", ["auto", "bpf", "kernel"], True)

    def check_param(self, param, options, to_lower=False):
        """Validate single parameter"""
        if self.params[param]:
            parameter = self.params[param].lower() if to_lower else self.params[param]

            if parameter not in options:
                str_options = "|".join(map("'{0}'".format, options))
                self.module.fail_json(
                    msg="Value of %s must be one of: %s, got %s"
                    % (param, str_options, parameter)
                )


def main():  # pylint: disable=missing-function-docstring
    module_args = dict(
        state=dict(required=True, choices=["absent", "present"], type="str"),
        cid=dict(required=False, type="str"),
        provisioning_token=dict(required=False, no_log=True, type="str"),
        aid=dict(required=False, type="bool"),
        apd=dict(required=False, type="str"),
        aph=dict(required=False, type="str"),
        app=dict(required=False, type="str"),
        trace=dict(
            required=False, choices=["none", "err", "warn", "info", "debug"], type="str"
        ),
        feature=dict(
            required=False,
            choices=["none", "enableLog", "disableLogBuffer"],
            type="list",
            elements="str",
        ),
        message_log=dict(
            required=False,
            type="str",
            removed_in_version="5.0.0",
            removed_from_collection="crowdstrike.falcon",
        ),
        billing=dict(required=False, type="str"),
        tags=dict(required=False, type="str"),
        tags_list=dict(required=False, type="list", elements="str"),
        exclusive=dict(required=False, type="bool", default=False),
        backend=dict(required=False, type="str"),
        cloud=dict(
            required=False,
            choices=["us-1", "us-2", "us-3", "eu-1", "us-gov-1", "us-gov-2"],
            type="str",
        ),
        maintenance_token=dict(required=False, no_log=True, type="str"),
    )

    module = AnsibleModule(
        argument_spec=module_args,
        mutually_exclusive=[["tags", "tags_list"]],
        supports_check_mode=True,
    )

    # Instantiate class
    falcon = FalconCtl(module)

    result = dict(changed=False)

    before = falcon.get_values()

    # Perform action set/delete
    falcon.execute()

    # After
    if not module.check_mode:
        after = falcon.get_values()
    else:
        # after = {"rc": 0, "stdout": module.params}
        after = falcon.check_mode(before)

    if before != after:
        result["changed"] = True
        result["diff"] = dict(before=before, after=after)

    module.exit_json(**result)


if __name__ == "__main__":
    main()
