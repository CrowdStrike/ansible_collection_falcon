# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""The prevention settings of each platform, for the prevention_settings option of prevention_policy."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible.module_utils.parsing.convert_bool import boolean

# The option name -> (the API setting ID, the kind) for each platform. The
# kind is "toggle" (a bool), "slider" (detection and prevention levels) or
# "detection_slider" (a detection level only). The API answers 200 to an
# update with an ID that the platform does not have, so every name is checked
# against this table before a write.
SETTINGS = {
    "Windows": {
        "additional_user_mode_data": ("AdditionalUserModeData", "toggle"),
        "advanced_remediation": ("AutomatedRemediation", "toggle"),
        "adware_and_pup": ("AdwarePUP", "slider"),
        "application_exploitation_activity": ("ApplicationExploitationActivity", "toggle"),
        "backup_deletion": ("BackupDeletion", "toggle"),
        "bios_deep_visibility": ("FirmwareAnalysisExtraction", "toggle"),
        "boot_configuration_database_protection": ("BootConfigurationDatabaseProtection", "toggle"),
        "chopper_webshell": ("ChopperWebshell", "toggle"),
        "cloud_adware_pup_user_initiated": ("CloudMLSliderForPupAdwareCloudEndUserScans", "slider"),
        "cloud_anti_malware": ("CloudAntiMalware", "slider"),
        "cloud_anti_malware_microsoft_office_files": ("CloudAntiMalwareForMicrosoftOfficeFiles", "slider"),
        "cloud_anti_malware_user_initiated": ("OnSensorMLSliderForCloudEndUserScans", "slider"),
        "cloud_based_anomalous_process_execution": ("CloudBasedAnomalousProcessExecution", "detection_slider"),
        "code_injection": ("ProcessHollowing", "toggle"),
        "credential_dumping": ("CredentialDumping", "toggle"),
        "cryptowall": ("Cryptowall", "toggle"),
        "custom_blocking": ("CustomBlacklisting", "toggle"),
        "detect_non_executables_on_write": ("DetectPackageOnWrite", "toggle"),
        "detect_on_write": ("DetectOnWrite", "toggle"),
        "drive_by_download": ("DriveByDownload", "toggle"),
        "driver_load_prevention": ("SuspiciousKernelDrivers", "toggle"),
        "engine_full_visibility": ("EngineProtectionV2", "toggle"),
        "enhanced_dll_load_visibility": ("DLLLoadVisibility", "toggle"),
        "enhanced_exploitation_visibility": ("EnhancedExploitationVisibility", "toggle"),
        "enhanced_ml_for_larger_files": ("ML Large File Handling", "toggle"),
        "extended_user_mode_data": ("ExtendedUserModeDataSlider", "slider"),
        "file_encryption": ("FileEncryption", "toggle"),
        "file_system_access": ("FileSystemAccess", "toggle"),
        "file_system_containment": ("FileSystemContainmentEnabled", "toggle"),
        "force_aslr": ("ForceASLR", "toggle"),
        "force_dep": ("ForceDEP", "toggle"),
        "hardware_enhanced_exploit_detection": ("HardwareEnhancedExploitDetection", "toggle"),
        "heap_spray_preallocation": ("HeapSprayPreallocation", "toggle"),
        "http_detections": ("HTTPDetections", "toggle"),
        "intelligence_sourced_threats": ("IntelPrevention", "toggle"),
        "interpreter_only": ("InterpreterProtection", "toggle"),
        "javascript_via_rundll32": ("JavaScriptViaRundll32", "toggle"),
        "locky": ("Locky", "toggle"),
        "memory_scanning": ("MemoryScan", "toggle"),
        "memory_scanning_scan_with_cpu": ("CPUMemoryScan", "toggle"),
        "microsoft_office_file_suspicious_macro_removal": ("MicrosoftOfficeFileSuspiciousMacroRemoval", "toggle"),
        "notify_end_users": ("EndUserNotifications", "toggle"),
        "null_page_allocation": ("NullPageAllocation", "toggle"),
        "on_write_script_file_visibility": ("OnWriteScriptFileVisibility", "toggle"),
        "on_write_suspicious_file_content_visibility": ("OnWriteSuspiciousFileContentVisibility", "toggle"),
        "prevent_suspicious_processes": ("PreventSuspiciousProcesses", "toggle"),
        "quarantine_and_security_center_registration": ("NextGenAV", "toggle"),
        "quarantine_non_executables_on_write": ("QuarantinePackageOnWrite", "toggle"),
        "quarantine_on_removable_media": ("NextGenAVQuarantineOnRemovableMedia", "toggle"),
        "quarantine_on_write": ("QuarantineOnWrite", "toggle"),
        "redact_http_detection_details": ("RedactHTTPDetectionDetails", "toggle"),
        "retrospective_detections": ("RetrospectiveDetections", "toggle"),
        "script_based_execution_monitoring": ("ScriptBasedExecutionMonitoring", "toggle"),
        "seh_overwrite_protection": ("SEHOverwriteProtection", "toggle"),
        "sensor_anti_malware": ("OnSensorMLSlider", "slider"),
        "sensor_anti_malware_user_initiated": ("OnSensorMLSliderForSensorEndUserScans", "slider"),
        "sensor_tampering_protection": ("SensorTamperingProtection", "toggle"),
        "suspicious_file_analysis": ("SuspiciousFileAnalysis", "toggle"),
        "suspicious_registry_operations": ("SuspiciousRegistryOperations", "toggle"),
        "suspicious_scripts_and_commands": ("MaliciousPowershell", "toggle"),
        "terminate_non_executables_on_write": ("TerminateNonExecutablesOnWrite", "toggle"),
        "upload_unknown_detection_related_executables": ("UnknownDetectionRelatedExecutables", "toggle"),
        "upload_unknown_executables": ("UnknownExecutables", "toggle"),
        "usb_insertion_triggered_scan": ("USBInsertionTriggeredScan", "toggle"),
        "volume_shadow_copy_audit": ("VolumeShadowCopyAudit", "toggle"),
        "volume_shadow_copy_protect": ("VolumeShadowCopyProtect", "toggle"),
        "vulnerable_driver_protection": ("VulnerableDriverProtection", "toggle"),
        "windows_logon_bypass_sticky_keys": ("WindowsLogonBypassStickyKeys", "toggle"),
        "wsl2_visibility": ("WSL2Visibility", "toggle"),
    },
    "Linux": {
        "cloud_anti_malware": ("CloudAntiMalware", "slider"),
        "cloud_data_protection_visibility": ("CloudDataProtectionVisibility", "toggle"),
        "custom_blocking": ("CustomBlacklisting", "toggle"),
        "dbus_visibility": ("DBusVisibility", "toggle"),
        "detect_non_executables_on_write": ("DetectPackageOnWrite", "toggle"),
        "drift_prevention": ("DriftPrevention", "toggle"),
        "email_protocol_visibility": ("EmailProtocolVisibility", "toggle"),
        "enhance_environment_variable_visibility": ("EnhanceEnvironmentVariableVisibility", "toggle"),
        "enhance_php_visibility": ("EnhancePHPVisibility", "toggle"),
        "enhance_systemd_visibility": ("EnhanceSystemdVisibility", "toggle"),
        "extended_command_line_visibility": ("ExtendedCommandLineVisibility", "toggle"),
        "filesystem_visibility": ("FilesystemVisibility", "toggle"),
        "ftp_visibility": ("FTPVisibility", "toggle"),
        "http_visibility": ("HTTPVisibility", "toggle"),
        "memory_visibility": ("MemoryVisibility", "toggle"),
        "network_visibility": ("NetworkVisibility", "toggle"),
        "on_write_script_file_visibility": ("OnWriteScriptFileVisibility", "toggle"),
        "php_script_optimization": ("PHPScriptOptimization", "toggle"),
        "prevent_suspicious_processes": ("PreventSuspiciousProcesses", "toggle"),
        "quarantine": ("NextGenAV", "toggle"),
        "quarantine_non_executables_on_write": ("QuarantinePackageOnWrite", "toggle"),
        "retrospective_detections": ("RetrospectiveDetections", "toggle"),
        "script_based_execution_monitoring": ("ScriptBasedExecutionMonitoring", "toggle"),
        "sensor_anti_malware": ("OnSensorMLSlider", "slider"),
        "sensor_tampering_protection": ("SensorTamperingProtection", "toggle"),
        "ssh_visibility": ("SSHVisibility", "toggle"),
        "suspicious_file_analysis": ("SuspiciousFileAnalysis", "toggle"),
        "terminate_non_executables_on_write": ("TerminateNonExecutablesOnWrite", "toggle"),
        "tls_visibility": ("TLSVisibility", "toggle"),
        "upload_unknown_detection_related_executables": ("UnknownDetectionRelatedExecutables", "toggle"),
        "upload_unknown_executables": ("UnknownExecutables", "toggle"),
    },
    "Mac": {
        "chopper_webshell": ("ChopperWebshell", "toggle"),
        "cloud_adware_and_pup": ("AdwarePUP", "slider"),
        "cloud_adware_pup_user_initiated": ("CloudMLSliderForPupAdwareCloudEndUserScans", "slider"),
        "cloud_anti_malware": ("CloudAntiMalware", "slider"),
        "cloud_anti_malware_user_initiated": ("OnSensorMLSliderForCloudEndUserScans", "slider"),
        "custom_blocking": ("CustomBlacklisting", "toggle"),
        "detect_non_executables_on_write": ("DetectPackageOnWrite", "toggle"),
        "detect_on_write": ("DetectOnWrite", "toggle"),
        "empyre_backdoor": ("EmpyreBackdoor", "toggle"),
        "enhanced_ml_for_larger_files": ("ML Large File Handling", "toggle"),
        "enhanced_network_visibility": ("EnhancedNetworkVisibilityMac", "toggle"),
        "hash_collector": ("HashCollector", "toggle"),
        "intelligence_sourced_threats": ("IntelPrevention", "toggle"),
        "kc_password_decoded": ("KcPasswordDecoded", "toggle"),
        "notify_end_users": ("EndUserNotifications", "toggle"),
        "prevent_suspicious_processes": ("PreventSuspiciousProcesses", "toggle"),
        "quarantine": ("NextGenAV", "toggle"),
        "quarantine_non_executables_on_write": ("QuarantinePackageOnWrite", "toggle"),
        "quarantine_on_write": ("QuarantineOnWrite", "toggle"),
        "retrospective_detections": ("RetrospectiveDetections", "toggle"),
        "script_based_execution_monitoring": ("ScriptBasedExecutionMonitoring", "toggle"),
        "sensor_adware_and_pup": ("OnSensorMLAdwarePUPSlider", "slider"),
        "sensor_adware_pup_user_initiated": ("OnSensorMLSliderForPupAdwareCloudEndUserScans", "slider"),
        "sensor_anti_malware": ("OnSensorMLSlider", "slider"),
        "sensor_anti_malware_user_initiated": ("OnSensorMLSliderForSensorEndUserScans", "slider"),
        "sensor_tampering_protection": ("SensorTamperingProtection", "toggle"),
        "suspicious_file_analysis": ("SuspiciousFileAnalysis", "toggle"),
        "terminate_non_executables_on_write": ("TerminateNonExecutablesOnWrite", "toggle"),
        "upload_unknown_detection_related_executables": ("UnknownDetectionRelatedExecutables", "toggle"),
        "upload_unknown_executables": ("UnknownExecutables", "toggle"),
        "usb_insertion_triggered_scan": ("USBInsertionTriggeredScan", "toggle"),
        "xpcom_shell": ("XPCOMShell", "toggle"),
    },
    "Windows_Legacy": {
        "detection_enabled": ("DetectionEnabled", "toggle"),
        "disable_sensor": ("DisableSensor", "toggle"),
        "prevention_enabled": ("PreventionEnabled", "toggle"),
    },
}

# The slider levels, from the least to the most restrictive. The API refuses a
# prevention level that is more restrictive than the detection level.
LEVELS = ("DISABLED", "CAUTIOUS", "MODERATE", "AGGRESSIVE", "EXTRA_AGGRESSIVE")

SLIDER_KEYS = ("detection", "prevention")


def validate_settings(platform, wanted):
    """Return the wanted settings with checked values, as {name: value}.

    A toggle value becomes a bool. A slider value becomes a dict of the keys
    that the user set, with the levels in upper case.

    Args:
        platform: The platform of the policy, for example "Linux".
        wanted: The prevention_settings option.

    Returns:
        The checked settings, by name.

    Raises:
        ValueError: A name is not a setting of the platform, or a value has
            the wrong form. The message is for the user.
    """
    table = SETTINGS.get(platform, {})
    unknown = sorted(str(name) for name in wanted if name not in table)
    if unknown:
        # The API resets every setting of the policy for an update whose IDs are
        # all unknown, so no write may happen with an unknown name.
        raise ValueError(
            f"Unknown prevention settings for {platform}: {', '.join(unknown)}. "
            f"Valid settings: {', '.join(sorted(table))}"
        )
    checked = {}
    for name in sorted(wanted):
        kind = table[name][1]
        if kind == "toggle":
            checked[name] = toggle_value(name, wanted[name])
        else:
            checked[name] = slider_value(name, kind, wanted[name])
    return checked


def toggle_value(name, value):
    """Return the bool of a toggle value, or raise ValueError."""
    try:
        return boolean(value, strict=True)
    except (TypeError, ValueError):
        raise ValueError(f"Prevention setting '{name}' needs true or false") from None


def slider_value(name, kind, value):
    """Return the levels of a slider value in upper case, or raise ValueError."""
    if kind == "detection_slider" and isinstance(value, dict) and "prevention" in value:
        raise ValueError(f"Prevention setting '{name}' has only a detection level")
    bad = ValueError(f"Prevention setting '{name}' needs a dict with detection and prevention levels")
    if not isinstance(value, dict) or not value or set(value) - set(SLIDER_KEYS):
        raise bad
    levels = {}
    for key in SLIDER_KEYS:
        if key not in value:
            continue
        level = value[key]
        if not isinstance(level, str) or level.strip().upper() not in LEVELS:
            raise bad
        levels[key] = level.strip().upper()
    return levels


def stored_values(policy):
    """Return the stored setting values of a policy, as {API ID: value dict}."""
    values = {}
    for category in policy.get("prevention_settings") or []:
        for setting in (category or {}).get("settings") or []:
            if isinstance(setting, dict) and setting.get("id"):
                value = setting.get("value")
                values[setting["id"]] = value if isinstance(value, dict) else {}
    return values


def new_policy_values(platform):
    """Return the setting values of a new policy of the platform, as {API ID: value dict}."""
    values = {}
    for api_id, kind in SETTINGS.get(platform, {}).values():
        if kind == "toggle":
            values[api_id] = {"enabled": False}
        elif kind == "slider":
            values[api_id] = {"detection": "DISABLED", "prevention": "DISABLED"}
        else:
            values[api_id] = {"detection": "DISABLED"}
    return values


def current_values(platform, policy):
    """Return the current setting values: the stored ones, or a new policy's when policy is None."""
    if policy is None:
        return new_policy_values(platform)
    return stored_values(policy)


def missing_on_policy(platform, checked, policy):
    """Return the names whose API ID the policy does not have, sorted.

    The table comes from one cloud; another cloud or subscription can lack a
    setting, and an update with only such IDs resets every setting.
    """
    stored = stored_values(policy)
    return sorted(name for name in checked if SETTINGS[platform][name][0] not in stored)


def not_applied(platform, sent, policy):
    """Return the names of the sent settings whose value the policy does not have, sorted."""
    names = {api_id: name for name, (api_id, dummy) in SETTINGS.get(platform, {}).items()}
    stored = stored_values(policy or {})
    bad = []
    for setting in sent:
        value = stored.get(setting["id"], {})
        if any(value.get(key) != level for key, level in setting["value"].items()):
            bad.append(names.get(setting["id"], setting["id"]))
    return sorted(bad)


def setting_view(kind, value):
    """Return the diff view of a stored or planned value."""
    if kind == "toggle":
        return value.get("enabled")
    return {key: value[key] for key in SLIDER_KEYS if key in value}


def plan_settings(platform, checked, current, *, send_all=False):
    """Plan the settings to send.

    A toggle is sent when the stored enabled value is not the wanted bool (a
    missing value differs). A slider is sent when one of the keys that the
    user set differs, with only those keys: the API keeps the other one.

    Args:
        platform: The platform of the policy.
        checked: The result of validate_settings().
        current: The result of current_values().
        send_all: Send every checked setting, also when it equals the current
            value. A create uses it: the values of a new policy differ by
            platform (a new Windows policy has RedactHTTPDetectionDetails on).

    Returns:
        A tuple of the settings to send ([{"id", "value"}]) and the before
        and after diff views ({name: value}) of the user's settings.

    Raises:
        ValueError: A slider would have a prevention level that is more
            restrictive than its detection level. The API refuses it with
            the same words.
    """
    table = SETTINGS[platform]
    to_send, before, after = [], {}, {}
    for name in sorted(checked):
        api_id, kind = table[name]
        stored = current.get(api_id)
        stored = stored if isinstance(stored, dict) else {}
        wanted = checked[name]
        if kind == "toggle":
            before[name] = setting_view(kind, stored)
            after[name] = wanted
            if send_all or stored.get("enabled") is not wanted:
                to_send.append({"id": api_id, "value": {"enabled": wanted}})
            continue

        merged = dict(setting_view(kind, stored), **wanted)
        detection, prevention = merged.get("detection"), merged.get("prevention")
        if kind == "slider" and detection in LEVELS and prevention in LEVELS:
            if LEVELS.index(prevention) > LEVELS.index(detection):
                raise ValueError(
                    f"Prevention setting '{name}': {prevention} prevention is more restrictive "
                    f"than {detection} detection"
                )
        before[name] = setting_view(kind, stored)
        after[name] = merged
        if send_all or any(stored.get(key) != level for key, level in wanted.items()):
            to_send.append({"id": api_id, "value": dict(wanted)})
    return to_send, before, after
