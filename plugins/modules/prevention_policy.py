#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

# The option docs list the prevention settings of every platform.
# pylint: disable=too-many-lines

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: prevention_policy

short_description: Manage Falcon prevention policies

version_added: "4.15.0"

description:
  - Create, update, enable, disable and delete Falcon prevention policies.
  - The same task creates the prevention policy when it is missing, updates it when
    it is different, and deletes it with I(state=absent).
  - The module finds a policy by I(policy_id), or by I(name) and I(platform_name).
  - The module also sets the prevention settings and the IOA rule groups of the policy.
  - Each platform has one default policy, named C(platform_default). Find it with I(name=platform_default)
    and its I(platform_name), or with its I(policy_id). The module can change its description, its
    prevention settings and its IOA rule groups. It fails before any change when the task would delete
    the default policy, disable it or assign host groups to it, and it never creates a policy named
    C(platform_default).

options:
  state:
    description:
      - The desired state of the prevention policy.
      - With I(state=absent), the module disables an enabled policy before it deletes it,
        because the API does not delete an enabled policy.
    type: str
    choices: ["present", "absent"]
    default: present
  name:
    description:
      - The name of the prevention policy.
      - The module finds an existing policy by this exact name on the platform in I(platform_name),
        without regard to case.
      - The module finds only the policies of the CID of the credentials. In Flight Control, a policy
        of another CID with this name is not a match. Use I(policy_id) to manage the policy of another CID.
      - The module does not change the name of an existing policy. A name that differs
        only in case finds the same policy.
      - Requires I(platform_name).
      - Mutually exclusive with I(policy_id).
    type: str
  policy_id:
    description:
      - The ID of an existing prevention policy.
      - The ID is compared without regard to case.
      - With I(state=present), the module fails when the ID does not exist.
      - Mutually exclusive with I(name) and I(platform_name).
    type: str
  platform_name:
    description:
      - The platform of the prevention policy. The value is case-sensitive.
      - A name is unique only for each platform, so the module uses the platform to find
        the policy by I(name).
      - The platform of an existing policy cannot change.
      - Required with I(name).
    type: str
    choices: ["Windows", "Windows_Legacy", "Linux", "Mac"]
  description:
    description:
      - The description of the prevention policy.
      - An empty string clears the description.
      - When not set, the module does not change the description.
    type: str
  enabled:
    description:
      - Whether the prevention policy is enabled.
      - A new policy is disabled unless this is C(true).
      - When not set, the module does not change it.
    type: bool
  host_groups:
    description:
      - The host groups to assign the prevention policy to.
      - Each item is a host group ID or a host group name. An item that is not a 32-character
        hex ID is a name. The module finds each name by its exact name, compared without regard
        to case, and fails when a name is not found.
      - The IDs are compared without regard to case. An ID that is in the list more than once
        counts once.
      - The module fails before any change when a host group to add does not exist.
      - When not set, the module does not change the host groups of the policy.
      - Ignored with I(state=absent).
    type: list
    elements: str
  purge_host_groups:
    description:
      - If I(purge_host_groups=true) and I(host_groups) is set, the module removes the host groups
        of the policy that are not in I(host_groups).
      - If I(host_groups) is not set, the module does not change the host groups, even if
        I(purge_host_groups=true).
      - With I(host_groups=[]) and I(purge_host_groups=true), the module removes all the host groups
        of the policy.
    type: bool
    default: false
  prevention_settings:
    description:
      - The prevention settings to set, as a dict of setting name to value.
      - The names are the setting names of the platform of the policy, listed below. The module
        fails before any change, also in check mode, when a name is not a setting of the platform.
      - A C(toggle) setting takes C(true) or C(false).
      - A C(slider) setting takes a dict with C(detection), C(prevention) or both. Each is a level, one of
        C(DISABLED), C(CAUTIOUS), C(MODERATE), C(AGGRESSIVE) and C(EXTRA_AGGRESSIVE), without regard to case.
        A key that is not set keeps its current level.
      - A C(detection_slider) setting takes a dict with C(detection) only.
      - The prevention level of a slider cannot be more restrictive than its detection level. The module
        checks this with the current level of the key that is not set, and fails before any change.
      - The API checks the other rules between the settings.
      - Only the listed settings change. The module sends a setting only when it differs from the
        stored value.
      - When not set, the module does not change the prevention settings.
      - A setting that the API adds later is not in the lists below and cannot be set by this module yet.
      - Some clouds and subscriptions do not have every setting in the lists. The module fails before any change
        when an existing policy does not have a setting, and fails after the write, with C(changed=true),
        when the API did not apply a value that it sent.
      - The settings of C(Windows) policies, each as name (API ID, kind), are C(additional_user_mode_data)
        (C(AdditionalUserModeData), toggle), C(advanced_remediation) (C(AutomatedRemediation), toggle),
        C(adware_and_pup) (C(AdwarePUP), slider), C(application_exploitation_activity)
        (C(ApplicationExploitationActivity), toggle), C(backup_deletion) (C(BackupDeletion), toggle),
        C(bios_deep_visibility) (C(FirmwareAnalysisExtraction), toggle),
        C(boot_configuration_database_protection) (C(BootConfigurationDatabaseProtection), toggle),
        C(chopper_webshell) (C(ChopperWebshell), toggle), C(cloud_adware_pup_user_initiated)
        (C(CloudMLSliderForPupAdwareCloudEndUserScans), slider), C(cloud_anti_malware) (C(CloudAntiMalware),
        slider), C(cloud_anti_malware_microsoft_office_files) (C(CloudAntiMalwareForMicrosoftOfficeFiles),
        slider), C(cloud_anti_malware_user_initiated) (C(OnSensorMLSliderForCloudEndUserScans), slider),
        C(cloud_based_anomalous_process_execution) (C(CloudBasedAnomalousProcessExecution),
        detection_slider), C(code_injection) (C(ProcessHollowing), toggle), C(credential_dumping)
        (C(CredentialDumping), toggle), C(cryptowall) (C(Cryptowall), toggle), C(custom_blocking)
        (C(CustomBlacklisting), toggle), C(detect_non_executables_on_write) (C(DetectPackageOnWrite),
        toggle), C(detect_on_write) (C(DetectOnWrite), toggle), C(drive_by_download) (C(DriveByDownload),
        toggle), C(driver_load_prevention) (C(SuspiciousKernelDrivers), toggle), C(engine_full_visibility)
        (C(EngineProtectionV2), toggle), C(enhanced_dll_load_visibility) (C(DLLLoadVisibility), toggle),
        C(enhanced_exploitation_visibility) (C(EnhancedExploitationVisibility), toggle),
        C(enhanced_ml_for_larger_files) (C(ML Large File Handling), toggle), C(extended_user_mode_data)
        (C(ExtendedUserModeDataSlider), slider), C(file_encryption) (C(FileEncryption), toggle),
        C(file_system_access) (C(FileSystemAccess), toggle), C(file_system_containment)
        (C(FileSystemContainmentEnabled), toggle), C(force_aslr) (C(ForceASLR), toggle), C(force_dep)
        (C(ForceDEP), toggle), C(hardware_enhanced_exploit_detection) (C(HardwareEnhancedExploitDetection),
        toggle), C(heap_spray_preallocation) (C(HeapSprayPreallocation), toggle), C(http_detections)
        (C(HTTPDetections), toggle), C(intelligence_sourced_threats) (C(IntelPrevention), toggle),
        C(interpreter_only) (C(InterpreterProtection), toggle), C(javascript_via_rundll32)
        (C(JavaScriptViaRundll32), toggle), C(locky) (C(Locky), toggle), C(memory_scanning) (C(MemoryScan),
        toggle), C(memory_scanning_scan_with_cpu) (C(CPUMemoryScan), toggle),
        C(microsoft_office_file_suspicious_macro_removal) (C(MicrosoftOfficeFileSuspiciousMacroRemoval),
        toggle), C(notify_end_users) (C(EndUserNotifications), toggle), C(null_page_allocation)
        (C(NullPageAllocation), toggle), C(on_write_script_file_visibility) (C(OnWriteScriptFileVisibility),
        toggle), C(on_write_suspicious_file_content_visibility) (C(OnWriteSuspiciousFileContentVisibility),
        toggle), C(prevent_suspicious_processes) (C(PreventSuspiciousProcesses), toggle),
        C(quarantine_and_security_center_registration) (C(NextGenAV), toggle),
        C(quarantine_non_executables_on_write) (C(QuarantinePackageOnWrite), toggle),
        C(quarantine_on_removable_media) (C(NextGenAVQuarantineOnRemovableMedia), toggle),
        C(quarantine_on_write) (C(QuarantineOnWrite), toggle), C(redact_http_detection_details)
        (C(RedactHTTPDetectionDetails), toggle), C(retrospective_detections) (C(RetrospectiveDetections),
        toggle), C(script_based_execution_monitoring) (C(ScriptBasedExecutionMonitoring), toggle),
        C(seh_overwrite_protection) (C(SEHOverwriteProtection), toggle), C(sensor_anti_malware)
        (C(OnSensorMLSlider), slider), C(sensor_anti_malware_user_initiated)
        (C(OnSensorMLSliderForSensorEndUserScans), slider), C(sensor_tampering_protection)
        (C(SensorTamperingProtection), toggle), C(suspicious_file_analysis) (C(SuspiciousFileAnalysis),
        toggle), C(suspicious_registry_operations) (C(SuspiciousRegistryOperations), toggle),
        C(suspicious_scripts_and_commands) (C(MaliciousPowershell), toggle),
        C(terminate_non_executables_on_write) (C(TerminateNonExecutablesOnWrite), toggle),
        C(upload_unknown_detection_related_executables) (C(UnknownDetectionRelatedExecutables), toggle),
        C(upload_unknown_executables) (C(UnknownExecutables), toggle), C(usb_insertion_triggered_scan)
        (C(USBInsertionTriggeredScan), toggle), C(volume_shadow_copy_audit) (C(VolumeShadowCopyAudit),
        toggle), C(volume_shadow_copy_protect) (C(VolumeShadowCopyProtect), toggle),
        C(vulnerable_driver_protection) (C(VulnerableDriverProtection), toggle),
        C(windows_logon_bypass_sticky_keys) (C(WindowsLogonBypassStickyKeys), toggle), C(wsl2_visibility)
        (C(WSL2Visibility), toggle).
      - The settings of C(Linux) policies, each as name (API ID, kind), are C(cloud_anti_malware)
        (C(CloudAntiMalware), slider), C(cloud_data_protection_visibility)
        (C(CloudDataProtectionVisibility), toggle), C(custom_blocking) (C(CustomBlacklisting), toggle),
        C(dbus_visibility) (C(DBusVisibility), toggle), C(detect_non_executables_on_write)
        (C(DetectPackageOnWrite), toggle), C(drift_prevention) (C(DriftPrevention), toggle),
        C(email_protocol_visibility) (C(EmailProtocolVisibility), toggle),
        C(enhance_environment_variable_visibility) (C(EnhanceEnvironmentVariableVisibility), toggle),
        C(enhance_php_visibility) (C(EnhancePHPVisibility), toggle), C(enhance_systemd_visibility)
        (C(EnhanceSystemdVisibility), toggle), C(extended_command_line_visibility)
        (C(ExtendedCommandLineVisibility), toggle), C(filesystem_visibility) (C(FilesystemVisibility),
        toggle), C(ftp_visibility) (C(FTPVisibility), toggle), C(http_visibility) (C(HTTPVisibility),
        toggle), C(memory_visibility) (C(MemoryVisibility), toggle), C(network_visibility)
        (C(NetworkVisibility), toggle), C(on_write_script_file_visibility) (C(OnWriteScriptFileVisibility),
        toggle), C(php_script_optimization) (C(PHPScriptOptimization), toggle),
        C(prevent_suspicious_processes) (C(PreventSuspiciousProcesses), toggle), C(quarantine)
        (C(NextGenAV), toggle), C(quarantine_non_executables_on_write) (C(QuarantinePackageOnWrite),
        toggle), C(retrospective_detections) (C(RetrospectiveDetections), toggle),
        C(script_based_execution_monitoring) (C(ScriptBasedExecutionMonitoring), toggle),
        C(sensor_anti_malware) (C(OnSensorMLSlider), slider), C(sensor_tampering_protection)
        (C(SensorTamperingProtection), toggle), C(ssh_visibility) (C(SSHVisibility), toggle),
        C(suspicious_file_analysis) (C(SuspiciousFileAnalysis), toggle),
        C(terminate_non_executables_on_write) (C(TerminateNonExecutablesOnWrite), toggle), C(tls_visibility)
        (C(TLSVisibility), toggle), C(upload_unknown_detection_related_executables)
        (C(UnknownDetectionRelatedExecutables), toggle), C(upload_unknown_executables)
        (C(UnknownExecutables), toggle).
      - The settings of C(Mac) policies, each as name (API ID, kind), are C(chopper_webshell)
        (C(ChopperWebshell), toggle), C(cloud_adware_and_pup) (C(AdwarePUP), slider),
        C(cloud_adware_pup_user_initiated) (C(CloudMLSliderForPupAdwareCloudEndUserScans), slider),
        C(cloud_anti_malware) (C(CloudAntiMalware), slider), C(cloud_anti_malware_user_initiated)
        (C(OnSensorMLSliderForCloudEndUserScans), slider), C(custom_blocking) (C(CustomBlacklisting),
        toggle), C(detect_non_executables_on_write) (C(DetectPackageOnWrite), toggle), C(detect_on_write)
        (C(DetectOnWrite), toggle), C(empyre_backdoor) (C(EmpyreBackdoor), toggle),
        C(enhanced_ml_for_larger_files) (C(ML Large File Handling), toggle), C(enhanced_network_visibility)
        (C(EnhancedNetworkVisibilityMac), toggle), C(hash_collector) (C(HashCollector), toggle),
        C(intelligence_sourced_threats) (C(IntelPrevention), toggle), C(kc_password_decoded)
        (C(KcPasswordDecoded), toggle), C(notify_end_users) (C(EndUserNotifications), toggle),
        C(prevent_suspicious_processes) (C(PreventSuspiciousProcesses), toggle), C(quarantine)
        (C(NextGenAV), toggle), C(quarantine_non_executables_on_write) (C(QuarantinePackageOnWrite),
        toggle), C(quarantine_on_write) (C(QuarantineOnWrite), toggle), C(retrospective_detections)
        (C(RetrospectiveDetections), toggle), C(script_based_execution_monitoring)
        (C(ScriptBasedExecutionMonitoring), toggle), C(sensor_adware_and_pup) (C(OnSensorMLAdwarePUPSlider),
        slider), C(sensor_adware_pup_user_initiated) (C(OnSensorMLSliderForPupAdwareCloudEndUserScans),
        slider), C(sensor_anti_malware) (C(OnSensorMLSlider), slider), C(sensor_anti_malware_user_initiated)
        (C(OnSensorMLSliderForSensorEndUserScans), slider), C(sensor_tampering_protection)
        (C(SensorTamperingProtection), toggle), C(suspicious_file_analysis) (C(SuspiciousFileAnalysis),
        toggle), C(terminate_non_executables_on_write) (C(TerminateNonExecutablesOnWrite), toggle),
        C(upload_unknown_detection_related_executables) (C(UnknownDetectionRelatedExecutables), toggle),
        C(upload_unknown_executables) (C(UnknownExecutables), toggle), C(usb_insertion_triggered_scan)
        (C(USBInsertionTriggeredScan), toggle), C(xpcom_shell) (C(XPCOMShell), toggle).
      - The settings of C(Windows_Legacy) policies, each as name (API ID, kind), are C(detection_enabled)
        (C(DetectionEnabled), toggle), C(disable_sensor) (C(DisableSensor), toggle), C(prevention_enabled)
        (C(PreventionEnabled), toggle).
    type: dict
    version_added: "4.17.0"
  ioa_rule_groups:
    description:
      - The custom IOA rule groups to assign to the prevention policy.
      - Each item is a rule group ID or a rule group name. An item that is not a 32-character hex ID is
        a name. The module finds each name by its exact name, with case, on the platform of the policy,
        and fails when a name is not found or more than one group has the name.
      - The IDs are compared without regard to case. An ID that is in the list more than once counts once.
      - The module fails before any change when a rule group to add does not exist, is deleted, or is
        of another platform.
      - C(Windows_Legacy) policies cannot have IOA rule groups.
      - When not set, the module does not change the IOA rule groups of the policy.
      - Ignored with I(state=absent).
    type: list
    elements: str
    version_added: "4.17.0"
  purge_ioa_rule_groups:
    description:
      - If I(purge_ioa_rule_groups=true) and I(ioa_rule_groups) is set, the module removes the IOA rule
        groups of the policy that are not in I(ioa_rule_groups).
      - If I(ioa_rule_groups) is not set, the module does not change the IOA rule groups, even if
        I(purge_ioa_rule_groups=true).
      - With I(ioa_rule_groups=[]) and I(purge_ioa_rule_groups=true), the module removes all the IOA rule
        groups of the policy.
    type: bool
    default: false
    version_added: "4.17.0"

extends_documentation_fragment:
  - crowdstrike.falcon.credentials
  - crowdstrike.falcon.credentials.auth
  - ansible.builtin.action_common_attributes
  - crowdstrike.falcon.attributes.state

seealso:
  - module: crowdstrike.falcon.prevention_policy_info
    description: Get information about Falcon prevention policies.
  - module: crowdstrike.falcon.host_group
    description: Manage Falcon host groups.
  - module: crowdstrike.falcon.host_group_info
    description: Get information about Falcon host groups.
  - module: crowdstrike.falcon.prevention_policy_precedence
    description: Set the precedence of Falcon prevention policies.
  - module: crowdstrike.falcon.ioa_rule_group
    description: Manage Falcon custom IOA rule groups.
  - module: crowdstrike.falcon.ioa_rule_group_info
    description: Get information about Falcon custom IOA rule groups.
  - name: Prevention Policy API reference
    description: The CrowdStrike API operations that this module uses.
    link: https://developer.crowdstrike.com/api-reference/collections/prevention-policy

requirements:
  - Prevention policies [B(READ), B(WRITE)] API scope
  - Host Groups [B(READ)] API scope, only when I(host_groups) adds host groups or has host group names
  - Custom IOA rules [B(READ)] API scope, only when I(ioa_rule_groups) is set
  - Sensor download [B(READ)] API scope, only when I(name) finds a policy and the CID is a Flight Control child CID or has more than 5000 prevention policies

author:
  - Carlos Matos (@carlosmmatos)
"""

EXAMPLES = r"""
- name: Create an enabled Windows prevention policy
  crowdstrike.falcon.prevention_policy:
    name: "Example prevention policy"
    platform_name: Windows
    description: "Managed by Ansible"
    enabled: true

- name: Update the description of the policy
  crowdstrike.falcon.prevention_policy:
    name: "Example prevention policy"
    platform_name: Windows
    description: "Updated by Ansible"

- name: Disable the policy
  crowdstrike.falcon.prevention_policy:
    name: "Example prevention policy"
    platform_name: Windows
    enabled: false

- name: Assign the policy to two host groups
  crowdstrike.falcon.prevention_policy:
    name: "Example prevention policy"
    platform_name: Windows
    host_groups:
      - "abcdef1234567890abcdef1234567890"
      - "1234567890abcdef1234567890abcdef"

- name: Assign the policy to host groups by name
  crowdstrike.falcon.prevention_policy:
    name: "Example prevention policy"
    platform_name: Windows
    host_groups:
      - "Web Servers"
      - "Database Servers"

- name: Set the exact host groups of the policy and remove the others
  crowdstrike.falcon.prevention_policy:
    name: "Example prevention policy"
    platform_name: Windows
    host_groups:
      - "abcdef1234567890abcdef1234567890"
    purge_host_groups: true

- name: Set two prevention settings of a Linux policy by name
  crowdstrike.falcon.prevention_policy:
    name: "Example Linux prevention policy"
    platform_name: Linux
    prevention_settings:
      upload_unknown_executables: true
      sensor_anti_malware:
        detection: MODERATE
        prevention: CAUTIOUS

- name: Assign an IOA rule group by name and remove the other IOA rule groups
  crowdstrike.falcon.prevention_policy:
    name: "Example Linux prevention policy"
    platform_name: Linux
    ioa_rule_groups:
      - "Example IOA rule group"
    purge_ioa_rule_groups: true

- name: Set one prevention setting of the Linux default policy
  crowdstrike.falcon.prevention_policy:
    name: platform_default
    platform_name: Linux
    prevention_settings:
      upload_unknown_executables: true

- name: Delete the policy by name and platform
  crowdstrike.falcon.prevention_policy:
    name: "Example prevention policy"
    platform_name: Windows
    state: absent

- name: Delete a prevention policy by ID
  crowdstrike.falcon.prevention_policy:
    policy_id: "12345678901234567890abcdef123456"
    state: absent
"""

RETURN = r"""
prevention_policy:
  description:
    - The prevention policy after the change, read again from the API.
    - In check mode, the current policy, or the wanted values when the policy does not exist.
      For a new policy, the planned prevention settings are in C(diff.after), not here.
  type: dict
  returned: when state=present
  contains:
    id:
      description: The ID of the prevention policy.
      type: str
      returned: success
      sample: "12345678901234567890abcdef123456"
    cid:
      description: The customer ID that the policy belongs to.
      type: str
      returned: success
      sample: "abcdef1234567890abcdef1234567890"
    name:
      description: The name of the prevention policy.
      type: str
      returned: success
      sample: "Example prevention policy"
    description:
      description: The description of the prevention policy. Can be empty.
      type: str
      returned: success
      sample: "Example description"
    platform_name:
      description: The platform of the prevention policy.
      type: str
      returned: success
      sample: "Windows"
    enabled:
      description: Whether the prevention policy is enabled.
      type: bool
      returned: success
      sample: true
    groups:
      description: The host groups that the policy is assigned to.
      type: list
      elements: dict
      returned: success
      contains:
        id:
          description: The ID of the host group.
          type: str
          returned: success
          sample: "abcdef1234567890abcdef1234567890"
        group_type:
          description: The type of the host group.
          type: str
          returned: success
          sample: "static"
        name:
          description: The name of the host group.
          type: str
          returned: success
          sample: "Example host group"
        description:
          description: The description of the host group.
          type: str
          returned: success
          sample: "Example host group description"
        assignment_rule:
          description: The assignment rule of the host group.
          type: str
          returned: success
          sample: "hostname:['example-host']"
        created_by:
          description: The user who created the host group.
          type: str
          returned: success
          sample: "user@example.com"
        created_timestamp:
          description: The time when the host group was created.
          type: str
          returned: success
          sample: "2026-01-01T00:00:00.000000000Z"
        modified_by:
          description: The user who last changed the host group.
          type: str
          returned: success
          sample: "user@example.com"
        modified_timestamp:
          description: The time when the host group was last changed.
          type: str
          returned: success
          sample: "2026-01-01T00:00:00.000000000Z"
    created_by:
      description: The user who created the prevention policy.
      type: str
      returned: success
      sample: "user@example.com"
    created_timestamp:
      description: The time when the prevention policy was created.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000000Z"
    modified_by:
      description: The user who last changed the prevention policy.
      type: str
      returned: success
      sample: "user@example.com"
    modified_timestamp:
      description: The time when the prevention policy was last changed.
      type: str
      returned: success
      sample: "2026-01-01T00:00:00.000000000Z"
    prevention_settings:
      description: The prevention settings of the policy, in categories.
      type: list
      elements: dict
      returned: success
      contains:
        name:
          description: The name of the settings category.
          type: str
          returned: success
          sample: "Example category"
        settings:
          description: The settings in the category.
          type: list
          elements: dict
          returned: success
          contains:
            id:
              description: The ID of the setting.
              type: str
              returned: success
              sample: "ExampleSetting"
            name:
              description: The name of the setting.
              type: str
              returned: success
              sample: "Example setting"
            type:
              description: The type of the setting.
              type: str
              returned: success
              sample: "toggle"
            description:
              description: The description of the setting.
              type: str
              returned: success
              sample: "Example setting description"
            value:
              description:
                - The value of the setting. The keys depend on the type of the setting.
                - A C(toggle) setting has C(enabled) and most have C(configured).
                  An C(mlslider) setting has C(detection) and most have C(prevention).
              type: dict
              returned: success
              sample: {"configured": true, "enabled": true}
    ioa_rule_groups:
      description: The custom IOA rule groups that are assigned to the policy.
      type: list
      elements: dict
      returned: success
      contains:
        id:
          description: The ID of the rule group.
          type: str
          returned: success
          sample: "abcdef1234567890abcdef1234567890"
        customer_id:
          description: The customer ID that the rule group belongs to.
          type: str
          returned: success
          sample: "abcdef1234567890abcdef1234567890"
        enabled:
          description: Whether the rule group is enabled.
          type: bool
          returned: success
          sample: true
        name:
          description: The name of the rule group.
          type: str
          returned: success
          sample: "Example rule group"
        description:
          description: The description of the rule group.
          type: str
          returned: success
          sample: "Example rule group description"
        platform:
          description: The platform of the rule group.
          type: str
          returned: success
          sample: "windows"
        deleted:
          description: Whether the rule group is deleted.
          type: bool
          returned: success
          sample: false
        rule_ids:
          description: The IDs of the rules in the rule group.
          type: list
          elements: str
          returned: success
          sample: ["1", "2"]
        comment:
          description: The comment of the last change to the rule group.
          type: str
          returned: success
          sample: "Example comment"
        version:
          description: The version of the rule group.
          type: int
          returned: success
          sample: 1
        created_by:
          description: The user who created the rule group.
          type: str
          returned: success
          sample: "user@example.com"
        created_timestamp:
          description: The time when the rule group was created.
          type: str
          returned: success
          sample: "2026-01-01T00:00:00.000000000Z"
        modified_by:
          description: The user who last changed the rule group.
          type: str
          returned: success
          sample: "user@example.com"
        modified_timestamp:
          description: The time when the rule group was last changed.
          type: str
          returned: success
          sample: "2026-01-01T00:00:00.000000000Z"
        committed_timestamp:
          description: The time when the last change to the rule group was committed.
          type: str
          returned: success
          sample: "2026-01-01T00:00:00.000000000Z"
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import (
    falconpy_arg_spec,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.host_group_utils import (
    check_host_groups as shared_check_host_groups,
    is_group_id,
    membership_changes,
    resolve_host_groups,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.falconpy_utils import (
    authenticate,
    call_with_retries,
    check_falconpy_version,
    check_status as shared_check_status,
    escape_fql_value,
    find_by_exact_name,
    handle_return_errors,
    normalize_id_params,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.ioa_rule_group_utils import (
    PLATFORMS as IOA_PLATFORMS,
    clean_ids,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.policy_precedence import (
    PrecedenceError,
    cid_of,
    find_own_cid,
)
from ansible_collections.crowdstrike.falcon.plugins.module_utils.prevention_policy_settings import (
    current_values,
    missing_on_policy,
    not_applied,
    plan_settings,
    validate_settings,
)

LABEL = "prevention policy"

FALCONPY_IMPORT_ERROR = None
try:
    from falconpy import CustomIOA, HostGroup, PreventionPolicy, SensorDownload

    HAS_FALCONPY = True
except ImportError:
    HAS_FALCONPY = False
    FALCONPY_IMPORT_ERROR = traceback.format_exc()

# The name filter also matches longer names, so ask for the largest page that
# the search accepts and keep the exact match.
NAME_SEARCH_LIMIT = 5000

# The name of the default policy of each platform.
DEFAULT_NAME = "platform_default"

# The largest page of an IOA rule group search, and the IDs of one get by IDs.
IOA_SEARCH_LIMIT = 500
IOA_ID_CHUNK = 100

# The fields in the diff.
DIFF_FIELDS = ("name", "platform_name", "description", "enabled")

PREVENTION_POLICY_ARGS = {
    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
    "name": {"type": "str", "required": False},
    "policy_id": {"type": "str", "required": False},
    "platform_name": {
        "type": "str",
        "choices": ["Windows", "Windows_Legacy", "Linux", "Mac"],
        "required": False,
    },
    "description": {"type": "str", "required": False},
    "enabled": {"type": "bool", "required": False},
    "host_groups": {"type": "list", "elements": "str", "required": False},
    "purge_host_groups": {"type": "bool", "default": False},
    "prevention_settings": {"type": "dict", "required": False},
    "ioa_rule_groups": {"type": "list", "elements": "str", "required": False},
    "purge_ioa_rule_groups": {"type": "bool", "default": False},
}


def argspec():
    """Define the module's argument spec."""
    args = falconpy_arg_spec()
    args.update(PREVENTION_POLICY_ARGS)

    return args


def validate_params(module):
    """Validate module parameters before any API call."""
    for key in ("name", "policy_id"):
        if module.params[key] is not None and not module.params[key]:
            module.fail_json(msg=f"Parameter '{key}' must not be empty")
    if module.params["host_groups"] is not None and not all(module.params["host_groups"]):
        module.fail_json(msg="Parameter 'host_groups' must not contain an empty ID")
    if module.params["ioa_rule_groups"] is not None:
        if not all(item.strip() for item in module.params["ioa_rule_groups"]):
            module.fail_json(msg="Parameter 'ioa_rule_groups' must not contain an empty ID")


def check_status(module, result, api_result, action):
    """Fail when the API call did not succeed."""
    shared_check_status(module, result, api_result, f"{action} the prevention policy")


def get_by_id(falcon, module, result, policy_id):
    """Return the policy with this ID, or None when the API returns 404."""
    api_result = falcon.get_policies(ids=[policy_id])
    if api_result["status_code"] == 404:
        return None
    check_status(module, result, api_result, "getting")
    return (api_result["body"].get("resources") or [None])[0]


def find_by_name(falcon, module, result, name, platform_name):
    """Return the policy with this name on this platform, or None."""
    fql = f"name:~'{escape_fql_value(name)}'+platform_name:'{platform_name}'"
    api_result = falcon.query_combined_policies(filter=fql, limit=NAME_SEARCH_LIMIT)
    check_status(module, result, api_result, "searching for")

    # name:~ also matches longer names and ignores case, so keep only the exact name on this platform.
    wanted = name.casefold()
    matches = [
        policy
        for policy in api_result["body"].get("resources") or []
        if (policy.get("name") or "").casefold() == wanted
        and policy.get("platform_name") == platform_name
    ]
    if matches:
        # A Flight Control search also returns the policies of other CIDs (a
        # parent sees child policies, a child sees parent policies), and the
        # API refuses a cid filter: keep only the policies of the credentials.
        try:
            own = find_own_cid(
                falcon.query_combined_policies,
                lambda: authenticate(module, SensorDownload).get_sensor_installer_ccid(),
            )
        except PrecedenceError as e:
            module.fail_json(msg=str(e), errors=e.errors, **result)
        matches = [policy for policy in matches if cid_of(policy) == own]
    if len(matches) > 1:
        module.fail_json(
            msg=f"More than one prevention policy is named '{name}' on {platform_name}",
            **result,
        )
    return matches[0] if matches else None


def current_group_ids(policy):
    """Return the set of host group IDs that the policy is assigned to."""
    return {(group.get("id") or "").lower() for group in policy.get("groups") or []}


def group_changes(module, policy):
    """Return the sorted host group IDs to add and to remove."""
    # normalize_id_params lowercased the IDs, and resolve_group_names gave the IDs of the names.
    return membership_changes(
        module.params["host_groups"],
        current_group_ids(policy) if policy else set(),
        purge=module.params["purge_host_groups"],
    )


def check_host_groups(module, result, group_ids):
    """Fail when a host group to add does not exist."""
    shared_check_host_groups(
        module, result, lambda: authenticate(module, HostGroup), group_ids, LABEL
    )


def resolve_group_names(module, result):
    """Replace the host group names in host_groups with their IDs."""
    module.params["host_groups"] = resolve_host_groups(
        module, result, lambda: authenticate(module, HostGroup), module.params["host_groups"]
    )


def change_groups(falcon, module, result, policy_id, changes, *,  # pylint: disable=too-many-arguments
                  kind="host-group", param="group_id"):
    """Remove, then add host groups or IOA rule groups of a policy, with one call for each action.

    changes maps the action ("remove" or "add") to the sorted group IDs. kind
    and param give the action name and the parameter name of the group type.
    """
    label = "host groups" if kind == "host-group" else "IOA rule groups"
    for action in ("remove", "add"):
        group_ids = changes.get(action)
        if not group_ids:
            continue
        api_result = falcon.perform_policies_action(
            action_name=f"{action}-{kind}",
            ids=[policy_id],
            action_parameters=[{"name": param, "value": group_id} for group_id in group_ids],
        )
        check_status(module, result, api_result, f"trying to {action} {label} of")


def change_ioa_groups(falcon, module, result, policy_id, changes):
    """Remove, then add IOA rule groups of a policy."""
    change_groups(falcon, module, result, policy_id, changes, kind="rule-group", param="rule_group_id")


def current_ioa_ids(policy):
    """Return the set of IOA rule group IDs that the policy has."""
    return {(group.get("id") or "").lower() for group in policy.get("ioa_rule_groups") or []}


def lazy_service(module, service_class):
    """Return a function that authenticates service_class on the first call only."""
    services = []

    def get():
        if not services:
            services.append(authenticate(module, service_class))
        return services[0]

    return get


def ioa_platform(module, result, platform):
    """Return the stored IOA platform value of a policy platform, or fail when it has none."""
    stored = IOA_PLATFORMS.get(platform)
    if stored is None:
        module.fail_json(msg=f"{platform} prevention policies cannot have IOA rule groups", **result)
    return stored


def resolve_ioa_groups(module, result, custom_ioa, platform):
    """Return the IOA rule group IDs of ioa_rule_groups, each once, in order, or None.

    An item that is a 32-character hex ID is an ID. Any other item is a name,
    found by its exact name on the platform of the policy.
    """
    items = module.params["ioa_rule_groups"]
    if items is None:
        return None
    if not items:
        return []
    stored_platform = ioa_platform(module, result, platform)
    ids = []
    missing = []
    for item in (item.strip() for item in items):
        if is_group_id(item):
            ids.extend(clean_ids([item]))
            continue
        fql = f"name:'{escape_fql_value(item)}'+platform:'{stored_platform}'"
        group = find_by_exact_name(
            module, result, custom_ioa().query_rule_groups_full, fql, item,
            label="IOA rule group", page_size=IOA_SEARCH_LIMIT,
            match=lambda group: (group.get("platform") or "").lower() == stored_platform
            and not group.get("deleted"),
        )
        if group is None:
            missing.append(item)
        else:
            ids.extend(clean_ids([group.get("id") or ""]))
    if missing:
        module.fail_json(msg=f"IOA rule groups not found: {', '.join(missing)}", **result)
    return list(dict.fromkeys(ids))


def check_ioa_groups(module, result, custom_ioa, platform, group_ids):
    """Fail when an IOA rule group to add does not exist, is deleted, or is of another platform.

    The add-rule-group action returns 200 for a missing group and adds
    nothing, so the IDs are read first.
    """
    if not group_ids:
        return
    stored_platform = ioa_platform(module, result, platform)
    action = "checking the IOA rule groups of the prevention policy"
    found = {}
    for start in range(0, len(group_ids), IOA_ID_CHUNK):
        api_result = call_with_retries(
            custom_ioa().get_rule_groups, ids=group_ids[start:start + IOA_ID_CHUNK]
        )
        shared_check_status(module, result, api_result, action, ok_statuses=(200,))
        handle_return_errors(module, result, api_result, action)
        for group in (api_result.get("body") or {}).get("resources") or []:
            if isinstance(group, dict) and not group.get("deleted"):
                found[(group.get("id") or "").lower()] = group
    missing = [group_id for group_id in group_ids if group_id not in found]
    if missing:
        module.fail_json(msg=f"IOA rule groups not found: {', '.join(missing)}", **result)
    other = [
        group_id for group_id in group_ids
        if (found[group_id].get("platform") or "").lower() != stored_platform
    ]
    if other:
        module.fail_json(msg=f"IOA rule groups of another platform: {', '.join(other)}", **result)


def plan_ioa_groups(module, result, custom_ioa, platform, policy):
    """Return the sorted IOA rule group IDs to add and to remove, after checking the IDs to add."""
    wanted = resolve_ioa_groups(module, result, custom_ioa, platform)
    to_add, to_remove = membership_changes(
        wanted,
        current_ioa_ids(policy) if policy else set(),
        purge=module.params["purge_ioa_rule_groups"],
    )
    check_ioa_groups(module, result, custom_ioa, platform, to_add)
    return to_add, to_remove


def plan_prevention_settings(module, result, platform, policy):
    """Return the settings to send and the before and after diff views, or fail.

    policy is None for a new policy: its current values are the new-policy values.
    """
    wanted = module.params["prevention_settings"]
    if wanted is None:
        return [], None, None
    try:
        checked = validate_settings(platform, wanted)
        if policy is not None:
            missing = missing_on_policy(platform, checked, policy)
            if missing:
                raise ValueError(
                    f"Prevention settings that this policy does not have: {', '.join(missing)}"
                )
        return plan_settings(platform, checked, current_values(platform, policy), send_all=policy is None)
    except ValueError as e:
        module.fail_json(msg=str(e), **result)
    return [], None, None


def check_settings_applied(module, result, platform, policy, sent):
    """Fail when a prevention setting that the module sent does not have its value after the write."""
    bad = not_applied(platform, sent, policy)
    if bad:
        module.fail_json(msg=f"The API did not apply these prevention settings: {', '.join(bad)}", **result)


def check_default_policy(module, result, current):
    """Fail before any write when the task asks for what the default policy does not allow."""
    if current is None or current.get("name") != DEFAULT_NAME:
        return
    params = module.params
    if params["state"] == "absent":
        module.fail_json(msg=f"The {DEFAULT_NAME} prevention policy cannot be deleted", **result)
    if params["enabled"] is False and current.get("enabled") is not False:
        module.fail_json(msg=f"The {DEFAULT_NAME} prevention policy cannot be disabled", **result)
    if params["host_groups"]:
        module.fail_json(msg=f"The {DEFAULT_NAME} prevention policy cannot have host groups", **result)


def check_ioa_added(module, result, policy, added):
    """Fail when an IOA rule group that the module added is not on the policy that it read again."""
    if not added:
        return
    missing = sorted(set(added) - current_ioa_ids(policy or {}))
    if missing:
        module.fail_json(msg=f"IOA rule groups were not added: {', '.join(missing)}", **result)


def diff_view(module, policy, group_ids=None, *, ioa_ids=None, settings=None):
    """Return the fields of a policy that the diff shows.

    group_ids and ioa_ids are the planned IDs (None: the IDs of the policy).
    settings is the {name: value} view of the user's prevention settings.
    """
    view = {key: policy.get(key) for key in DIFF_FIELDS if key in policy}
    if module.params["state"] != "present":
        return view
    if module.params["host_groups"] is not None:
        view["groups"] = sorted(current_group_ids(policy) if group_ids is None else group_ids)
    if module.params["ioa_rule_groups"] is not None:
        view["ioa_rule_groups"] = sorted(current_ioa_ids(policy) if ioa_ids is None else ioa_ids)
    if module.params["prevention_settings"] is not None and settings is not None:
        view["prevention_settings"] = settings
    return view


def set_enabled(falcon, module, result, policy_id, enabled):
    """Enable or disable a policy."""
    action = "enable" if enabled else "disable"
    api_result = falcon.perform_policies_action(action_name=action, ids=[policy_id])
    check_status(module, result, api_result, f"trying to {action}")


def create_policy(falcon, module, result, custom_ioa):
    """Create the policy with its settings, enable it when asked, and add its groups."""
    params = module.params
    platform = params["platform_name"]
    wanted = {"name": params["name"], "platform_name": platform}
    if params["description"] is not None:
        wanted["description"] = params["description"]
    # A new policy is disabled.
    after = dict(wanted, enabled=bool(params["enabled"]))
    to_send, dummy, settings_after = plan_prevention_settings(module, result, platform, None)
    to_add = group_changes(module, None)[0]

    # Check the groups first, so a missing ID fails before the policy exists.
    check_host_groups(module, result, to_add)
    ioa_add = plan_ioa_groups(module, result, custom_ioa, platform, None)[0]

    result["changed"] = True
    result["diff"] = {
        "before": {},
        "after": diff_view(module, after, to_add, ioa_ids=ioa_add, settings=settings_after),
    }
    if module.check_mode:
        if params["host_groups"] is not None:
            after["groups"] = [{"id": group_id} for group_id in to_add]
        if params["ioa_rule_groups"] is not None:
            after["ioa_rule_groups"] = [{"id": group_id} for group_id in ioa_add]
        result["prevention_policy"] = after
        return

    if to_send:
        # The settings apply in the create, so a new policy never runs with the defaults first.
        wanted["settings"] = to_send
    create_result = falcon.create_policies(body={"resources": [wanted]})
    check_status(module, result, create_result, "creating")
    new_id = create_result["body"]["resources"][0]["id"]

    if params["enabled"]:
        set_enabled(falcon, module, result, new_id, True)

    change_groups(falcon, module, result, new_id, {"add": to_add})
    change_ioa_groups(falcon, module, result, new_id, {"add": ioa_add})

    result["prevention_policy"] = get_by_id(falcon, module, result, new_id)
    check_settings_applied(module, result, platform, result["prevention_policy"], to_send)
    check_ioa_added(module, result, result["prevention_policy"], ioa_add)


def update_policy(falcon, module, result, current, custom_ioa):
    """Update the description, the settings, the enabled state and the groups when they differ."""
    params = module.params
    platform = current.get("platform_name")
    result["prevention_policy"] = current

    new_description = None
    if params["description"] is not None and (current.get("description") or "") != params["description"]:
        new_description = params["description"]

    new_enabled = None
    if params["enabled"] is not None and bool(current.get("enabled")) != params["enabled"]:
        new_enabled = params["enabled"]

    to_send, settings_before, settings_after = plan_prevention_settings(module, result, platform, current)
    to_add, to_remove = group_changes(module, current)
    ioa_add, ioa_remove = plan_ioa_groups(module, result, custom_ioa, platform, current)

    planned = (to_send, to_add, to_remove, ioa_add, ioa_remove)
    if new_description is None and new_enabled is None and not any(planned):
        return

    check_host_groups(module, result, to_add)

    after = diff_view(module, current, settings=settings_after)
    if new_description is not None:
        after["description"] = new_description
    if new_enabled is not None:
        after["enabled"] = new_enabled
    if "groups" in after:
        after["groups"] = sorted((set(after["groups"]) - set(to_remove)) | set(to_add))
    if "ioa_rule_groups" in after:
        after["ioa_rule_groups"] = sorted((set(after["ioa_rule_groups"]) - set(ioa_remove)) | set(ioa_add))

    result["changed"] = True
    result["diff"] = {"before": diff_view(module, current, settings=settings_before), "after": after}
    if module.check_mode:
        return

    if new_description is not None or to_send:
        # One update for both. The body never has the name: the API refuses
        # it for the default policy, also with the same name.
        resource = {"id": current["id"]}
        if new_description is not None:
            # An empty description clears it.
            resource["description"] = new_description
        if to_send:
            resource["settings"] = to_send
        update_result = falcon.update_policies(body={"resources": [resource]})
        check_status(module, result, update_result, "updating")

    if new_enabled is not None:
        set_enabled(falcon, module, result, current["id"], new_enabled)

    change_groups(falcon, module, result, current["id"], {"remove": to_remove, "add": to_add})
    change_ioa_groups(falcon, module, result, current["id"], {"remove": ioa_remove, "add": ioa_add})

    # Read again: the write responses can be incomplete.
    result["prevention_policy"] = get_by_id(falcon, module, result, current["id"])
    check_settings_applied(module, result, platform, result["prevention_policy"], to_send)
    check_ioa_added(module, result, result["prevention_policy"], ioa_add)


def delete_policy(falcon, module, result, current):
    """Delete the policy when it exists, after disabling it."""
    if current is None:
        return

    result["changed"] = True
    result["diff"] = {"before": diff_view(module, current), "after": {}}
    if module.check_mode:
        return

    # The API does not delete an enabled policy.
    if current.get("enabled"):
        set_enabled(falcon, module, result, current["id"], False)

    delete_result = falcon.delete_policies(ids=[current["id"]])
    check_status(module, result, delete_result, "deleting")


def main():
    """Entry point for module execution."""
    module = AnsibleModule(
        argument_spec=argspec(),
        supports_check_mode=True,
        mutually_exclusive=[("name", "policy_id"), ("platform_name", "policy_id")],
        required_one_of=[("name", "policy_id")],
        required_by={"name": "platform_name"},
    )

    check_falconpy_version(module, HAS_FALCONPY, FALCONPY_IMPORT_ERROR)

    normalize_id_params(module, "policy_id", "host_groups")
    validate_params(module)

    result = dict(changed=False)
    falcon = authenticate(module, PreventionPolicy)
    # CustomIOA is authenticated only when ioa_rule_groups needs a read.
    custom_ioa = lazy_service(module, CustomIOA)

    try:
        if module.params["state"] == "present":
            resolve_group_names(module, result)
        policy_id = module.params["policy_id"]
        if policy_id is not None:
            current = get_by_id(falcon, module, result, policy_id)
            if current is None and module.params["state"] == "present":
                module.fail_json(msg=f"Prevention policy not found: {policy_id}", **result)
        else:
            current = find_by_name(
                falcon, module, result, module.params["name"], module.params["platform_name"]
            )
            if (
                current is None and module.params["state"] == "present"
                and module.params["name"].casefold() == DEFAULT_NAME
            ):
                # Each platform has one default policy: never create another one.
                module.fail_json(
                    msg=f"The {DEFAULT_NAME} prevention policy of {module.params['platform_name']} was not found",
                    **result,
                )

        check_default_policy(module, result, current)

        if module.params["state"] == "present":
            if current is None:
                create_policy(falcon, module, result, custom_ioa)
            else:
                update_policy(falcon, module, result, current, custom_ioa)
        else:
            delete_policy(falcon, module, result, current)

    except Exception as e:
        module.fail_json(
            msg=f"An error occurred while managing the prevention policy: {str(e)}",
            **result,
        )

    if not module._diff:  # pylint: disable=protected-access
        result.pop("diff", None)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
