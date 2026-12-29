===================================================
Ansible CrowdStrike Falcon Collection Release Notes
===================================================

.. contents:: Topics

v4.17.0
=======

Release Summary
---------------

| Release Date: 2026-12-29
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.17.0>`__

Minor Changes
-------------

- The collection now needs FalconPy ``1.6.5`` or later. All modules, lookup plugins, inventory plugins and the ``rtr`` connection plugin check this one minimum, and the modules no longer have their own minimum versions. ``requirements.txt`` now asks for ``crowdstrike-falconpy>=1.6.5`` instead of pinning ``1.6.4``.

Bugfixes
--------

- modules - a FalconPy that is older than the minimum now gets the message to upgrade. Before this fix, a module whose FalconPy class was missing in the installed version (for example ``case_info`` with FalconPy ``1.5.0``) said that FalconPy was not installed. When FalconPy is not installed at all, the modules now give the standard Ansible message for a missing Python library.
- modules, lookup and inventory plugins, rtr connection - send the full API URL of the ``cloud`` value to FalconPy. Before this fix, FalconPy ``1.6.4`` and older sent ``us-3`` to ``https://us-3``, and FalconPy ``1.5.0`` did the same for ``us-gov-2``, so every API call to those clouds failed.

New Modules
-----------

- crowdstrike.falcon.certificate_exclusion - Manage Falcon certificate based exclusions
- crowdstrike.falcon.certificate_exclusion_info - Get information about Falcon certificate based exclusions
- crowdstrike.falcon.custom_ioc - Manage Falcon custom IOCs
- crowdstrike.falcon.custom_ioc_info - Get information about Falcon custom IOCs
- crowdstrike.falcon.install_token_settings - Manage the Falcon installation token settings
- crowdstrike.falcon.install_token_settings_info - Get the Falcon installation token settings
- crowdstrike.falcon.ioa_rule_group - Manage Falcon custom IOA rule groups and their rules
- crowdstrike.falcon.ioa_rule_group_info - Get information about Falcon custom IOA rule groups
- crowdstrike.falcon.user - Manage Falcon users
- crowdstrike.falcon.user_info - Get information about Falcon users
- crowdstrike.falcon.user_role_info - Get information about Falcon user roles

v4.16.0
=======

Release Summary
---------------

| Release Date: 2026-12-14
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.16.0>`__

Minor Changes
-------------

- case - add the ``case_id`` option for the ID of the case. The old name ``id`` stays as an alias.
- case_info - add the ``case_ids`` option for the case IDs. The old name ``ids`` stays as an alias.
- collection - turn on the ``no-log-password`` ansible-lint rule in ``.ansible-lint``.
- correlation_rule - support diff mode. With ``--diff``, the module shows the compared rule fields before and after a create, update or delete.
- correlation_rule_info - add the ``name`` option to get the correlation rules with an exact, case-sensitive name. It can be combined with ``filter``.
- falcon_install - the default of ``falcon_install_tmp_dir`` is now empty. With an empty value, the role creates a new private directory (owned by root, mode ``0700``) on Linux and macOS hosts, and removes it after the install. Root now creates the directory and copies the installer files into it.
- falcon_install, falcon_configure, falcon_uninstall - add role argument specs (``meta/argument_specs.yml``). ansible-core now checks the role variables before the role runs, for example the ``falcon_install_method`` choices, and ``ansible-doc -t role`` shows the role options.
- falcon_install, falcon_configure, falcon_uninstall - set ``min_ansible_version`` in the role metadata to ``2.16``, the minimum version of the collection.
- host_group - add the ``group_id`` option for the ID of the host group. The old name ``host_group`` stays as an alias.
- host_group - add the ``purge_hosts`` option. ``hosts`` now works without ``host_action`` and adds the hosts that are not in the group yet. ``purge_hosts`` and ``host_action`` are mutually exclusive.
- host_group - read the hosts of the group first, and add and remove only the hosts that need a change, so a second run reports no change. Check mode and diff mode show the hosts of the group. ``action_results.successful_hosts`` now has the host IDs that the module sent. Before this change, it had the ID of the group. The module now fails when a host action fails, and reports ``changed`` when an earlier action of the same run worked. Before this change, the task passed with the API errors in ``action_results.failed_hosts``.
- host_group - support diff mode. With ``--diff``, the module shows the name, description, group type and assignment rule before and after a create, update or delete.
- host_group_info - add the ``group_ids`` option for the host group IDs. The old name ``host_groups`` stays as an alias.
- host_group_info - add the ``name`` option to get a host group by its exact name, compared without regard to case. It can be combined with ``filter``.
- host_group_info, correlation_rule_info, ngsiem_data_connection_info, ngsiem_data_connector_info, ngsiem_parser_info - return all the results that match when neither ``limit`` nor ``offset`` is set. Before this change, the modules returned only the first 100 results. When ``limit`` or ``offset`` is set, the modules return one page as before, with ``100`` as the default ``limit`` and ``0`` as the default ``offset``.
- ngsiem_data_connection - support diff mode. With ``--diff``, the module shows the name, parser, vendor fields and enabled state before and after a create, update, pause, resume or delete. The API does not return the other options, so the diff does not show them. In check mode, the diff of a create does not show the vendor fields, because some connectors store their own values.
- ngsiem_data_connection_info - add the ``name`` option to get a data connection by its exact name, compared without regard to case. It can be combined with ``filter``.
- ngsiem_parser - support diff mode. With ``--diff``, the module shows the parser name as the API stores it, and its script lines, tag fields and test cases before and after a create, update or delete.
- prevention_policy, response_policy, sensor_update_policy - ``host_groups`` accepts host group names. An item that is not a 32-character hex ID is a name. The module finds each name by its exact name, compared without regard to case, and fails when a name is not found. This needs the Host Groups READ API scope.
- sensor_update_policy - add and remove only the host groups that need a change, so a second run reports no change. Before this change, each run with ``host_group_action`` reported a change. The module now fails before any change when a host group to add does not exist.
- sensor_update_policy - add the ``policy_id`` option for the ID of the policy, the same name as in ``prevention_policy`` and ``response_policy``. The old name ``sensor_update_policy`` stays as an alias.
- sensor_update_policy - add the ``purge_host_groups`` option, the same as in ``prevention_policy``. ``host_groups`` now works without ``host_group_action`` and adds the host groups that the policy does not have yet. ``purge_host_groups`` and ``host_group_action`` are mutually exclusive.
- sensor_update_policy - support diff mode. With ``--diff``, the module shows the name, platform, description, enabled state, settings and host groups before and after a create, update or delete.
- sensor_update_policy_info - add the ``name`` option to get the policies with an exact name, compared without regard to case, and the ``policy_ids`` option to get policies by ID.

Security Fixes
--------------

- API modules - hide the value of the ``ext_headers`` option in the task output and logs, because a header can hold a token.
- ngsiem_data_connection - hide the value of the ``config`` option in the task output and logs, because it can hold credentials of the data source.

Bugfixes
--------

- API modules - fail when the Falcon API returns a status that is not ``2xx``, also when the response has no error message. Before this fix, some modules reported success for such a response. An error entry with no ``message`` key no longer stops the module with a ``KeyError``.
- API modules - retry a read call after the API answers with ``429`` (rate limit, with the wait from the ``X-Ratelimit-RetryAfter`` header, at most 30 seconds) or with ``500``, ``502``, ``503`` or ``504``. Each call is retried a few times only.
- auth - do not revoke the token in check mode with ``action=revoke``. Before this fix, check mode revoked the token. With ``action=generate``, check mode still gets a token, because later tasks need it.
- case - accept a ``case_id`` with spaces around it. Before, the API returned an error.
- case_info - remove spaces around each ID, and send each ID once also when the same ID is given in upper and lower case. Before, the module did not keep the order of an upper-case ID.
- cid_info - fail with a clear message when the API returns no CID. Before this fix, an empty result stopped with an ``IndexError`` traceback.
- collection - remove ``.gitignore`` from ``ignore-from-file`` in ``.yamllint``. The built collection does not include ``.gitignore``, so ansible-lint failed to load the yamllint configuration when it linted the collection artifact.
- collection - update the ``repository``, ``documentation``, ``homepage`` and ``issues`` URLs in ``galaxy.yml`` to the current ``ansible_collection_falcon`` repository name.
- collection - use full URLs for the links to ``tests/README.md`` in the README, so that the links work on Automation Hub.
- correlation_rule - fail when the search for the rule name fails, instead of creating a second rule with the same name. The module now escapes quotes and backslashes in the name filter, reads all the search results, and fails when two rules have the name.
- correlation_rule, sensor_update_policy, ngsiem_data_connection - fail when the module cannot read the object by ID, instead of reporting that it does not exist.
- eventstream - keep reading the other partitions when one partition fails with an error that can go away. Before this fix, the first such error stopped all partitions.
- eventstream - reconnect after the stream ends, the connection drops, or the API answers with ``404``, ``408``, ``409``, ``429`` or a ``5xx`` status, and continue after the last event that was read. Before this fix, the event source stopped without an error message. The wait before each reconnect starts at 1 second and doubles up to 60 seconds, and the ``X-Ratelimit-RetryAfter`` header of a rate limit response is honored.
- eventstream - skip a stream line that is not valid JSON or has no ``metadata.offset`` or ``metadata.eventType``, and log a warning. Before this fix, one malformed line stopped the event source.
- eventstream - stop with a clear error that has the HTTP status when authentication, the stream list or the stream connection fails with ``400``, ``401``, ``403`` or another client error status, and retry the statuses above. Before this fix, a failed request stopped the event source with an unclear error when the response body was not JSON.
- eventstream event source - after an expired stream session, continue the stream after the last event that the plugin read. Before this fix, the plugin sent the last event again. With ``latest=true``, it lost the events that the stream received while it reconnected.
- eventstream event source - close the HTTP session when authentication fails. Before this fix, aiohttp logged ``Unclosed client session`` and ``Unclosed connector``.
- eventstream event source - close the stream connection before the plugin gets a new stream session. Before this fix, a reconnect could fail with ``Partition 0 not found in stream resources``, because the API does not list a partition that has an open connection.
- eventstream event source - read all partitions of a stream at the same time. Before this fix, the plugin read only the first partition, because the connection to a partition stays open.
- eventstream event source - reject ``offset=0`` together with ``latest=true``. Before this fix, the plugin accepted this pair because ``0`` is false, and ignored ``offset``.
- eventstream event source - remove the ``RETURN`` documentation block and describe the event in ``description``. antsibull-docs 2.29 does not accept a ``RETURN`` block for EDA event sources.
- eventstream event source - send the collection version in the ``crowdstrike-ansible/eda/<version>`` user agent. Before this fix, the user agent always sent ``4.2.1``. A unit test now makes sure that this version is the same as the ``galaxy.yml`` version.
- eventstream event source - wait for the TLS connections to close when the plugin stops. Before this fix, Python could report an unclosed socket (``ResourceWarning``) when the rulebook stopped.
- falcon_configure - do not leave the macOS sensor unloaded. Before this fix, with ``falcon_maintenance_token`` set, the role unloaded the sensor on every run, but loaded it again only when the grouping tags changed. The role now gives the maintenance token to the grouping tags commands and to ``unload``, and runs ``load`` also when ``unload`` fails.
- falcon_configure - remove the ``AG`` registry value on Windows when ``falcon_remove_aid`` is ``true``. Before this fix, the role tried to delete a registry key named ``AG``, which does not exist, so clones of a master image kept the same Agent ID.
- falcon_configure - set and clear the Windows grouping tags without a PowerShell script. The tags go to ``CsSensorSettings.exe`` as one argument and the maintenance token goes in on stdin, so special characters in these values cannot change the command.
- falcon_discover inventory - raise an error with the status code and the first API error message when the asset details call fails, and when the asset query fails with no error message. Before this fix, a failed details call stopped with a ``TypeError`` or left hosts out of the inventory.
- falcon_hosts inventory - raise an error with the status code and the first API error message when the host details call fails, and when the host query fails with no error message. Before this fix, a failed details call stopped with a ``TypeError`` or left hosts out of the inventory.
- falcon_install - copy the RPM GPG key files also in check mode. Before this fix, check mode did not copy them, so the key import failed with ``Not a valid key``. It also creates a ``falcon_install_tmp_dir`` that does not exist in check mode. The role removes the files and the directory that it created after the run, as in a normal run.
- falcon_install - fail with a clear message when no sensor update policy has the name in ``falcon_sensor_update_policy_name``, or when the API returns no sensor installer. Before this fix, the role failed later with ``list object has no element 0``.
- falcon_install - on macOS, show a message when the package is older than the installed sensor and ``falcon_allow_downgrade`` is ``false``. The message names both versions. Before this change, the role kept the installed sensor with no message.
- falcon_install - upgrade the macOS sensor when the package is newer than the installed sensor, and downgrade it only with ``falcon_allow_downgrade``. Before this fix, the role did not install a package on a macOS host that had the sensor.
- falcon_install - use ``ansible_facts['os_family']`` instead of the ``ansible_os_family`` top-level fact, which shows a deprecation warning on ansible-core 2.22.
- falcon_install - when ``falcon_install_tmp_dir`` or ``falcon_windows_tmp_dir`` is a directory that existed before the run, keep it and remove only the files that the role put there. Before this fix, the role removed the whole directory and all its content.
- falcon_install, falcon_configure, falcon_uninstall - accept string values such as ``"false"`` for the bool variables, for example from ``-e`` or an AAP survey. Before this fix, ansible-core 2.19 and later failed with ``Conditionals must have a boolean result``, and the string ``"false"`` in ``falcon_option_set`` set the options instead of deleting them.
- falcon_uninstall - read the macOS Agent ID correctly when ``falcon_remove_host`` is ``true``. Before this fix, the role ran a shell pipe with the ``command`` module, which does not use a shell.
- falcon_uninstall - use ``falcon_maintenance_token`` on Windows. The role adds ``MAINTENANCE_TOKEN=<token>`` to the uninstall arguments unless ``falcon_windows_uninstall_args`` already has a token. Before this fix, only ``falcon_windows_uninstall_args`` could give the token.
- falcon_uninstall - with ``falcon_remove_host`` on macOS, fail with a clear message when the sensor reports an all-zero Agent ID. A sensor that is not registered with the CrowdStrike cloud reports this value. Before this fix, the role tried to hide a host with that ID.
- falconctl - fail when ``falconctl -s`` or ``falconctl -d`` exits with a non-zero code, with the first line of its output and the exit code in the message. Before this fix, the module reported success when the command failed without printing ``ERROR``, ``not a valid`` or ``unrecognized`` on stderr. An unrecognized option still only warns, and deleting an option that is not set (``falconctl -d`` with ``not set`` in its output) still passes.
- falconctl_info - show a warning with the exit code and the first line of output when ``falconctl -g`` fails for an option, instead of silently returning no value. An option that is not set, or that the sensor version does not have, still returns no value and no warning.
- host_group - fail when the search for the group name fails, instead of creating a second group with the same name. The module also fails when it cannot read a group by ID, instead of reporting that the group does not exist.
- host_group - support check mode. Before this fix, the module exited with ``changed=false`` before it read the group. Now it reads the group and reports the create, update, host action or delete that a real run would make.
- host_group, sensor_update_policy, correlation_rule, ngsiem_data_connection - accept an object ID in upper case or with spaces around it. sensor_update_policy also accepts the host group IDs in this form. Before, the API did not find such an ID, and the module failed with "not found".
- host_group_info - read all the members of each group when ``include_members`` is set, and fail when the member list cannot be read. Before this fix, the module returned at most 5000 members, and an empty list on any error.
- host_group_info, correlation_rule_info, ngsiem_data_connection_info, ngsiem_parser_info - accept IDs in upper case or with spaces, and send each ID once. Before, an upper-case ID was not found, and a repeated ID gave the object twice (or an error for data connections).
- ngsiem_data_connection - fail when the search for the connection name fails, instead of creating a second connection with the same name. The module now finds a connection whose name has a quote or a backslash.
- ngsiem_data_connection, ngsiem_data_connection_info, ngsiem_data_connector_info - require FalconPy 1.6.1 or later, the first version that has the NG-SIEM data connection methods. Before this fix, the modules accepted FalconPy 1.5.0 and failed later with an ``AttributeError``.
- ngsiem_data_connection_info - fail when ``include_status`` is set and the status of a connection cannot be read, instead of returning an empty status.
- ngsiem_data_connector_info - return each connector once. The API can return a connector on two pages.
- ngsiem_parser - accept a ``parser_id`` in upper case or with spaces around it. Before, the module did not find the parser.
- ngsiem_parser - in check mode, fail with the same message as a real run when the parser does not exist and none of ``parser_yaml``, ``clone_from`` or ``extension_of`` is given. Before this fix, check mode reported ``changed=true``.
- ngsiem_parser_info - fail when the definition of a parser cannot be read for a reason other than a missing parser, instead of returning the parser without its definition.
- prevention_policy, response_policy - remove spaces around the ID option and the host group IDs. Before, an ID with spaces failed.
- prevention_policy_info, response_policy_info - remove spaces around each ID.
- sensor_download_info - return all the installers that match. Before this fix, the module returned only the first 100 installers.
- sensor_update_policy - fail when the search for the policy name fails, instead of creating a second policy with the same name. The module now reads all the search results and fails when two policies have the name on the platform.

New Modules
-----------

- crowdstrike.falcon.ioa_exclusion - Manage Falcon IOA exclusions
- crowdstrike.falcon.ioa_exclusion_info - Get information about Falcon IOA exclusions
- crowdstrike.falcon.ml_exclusion - Manage Falcon machine learning exclusions
- crowdstrike.falcon.ml_exclusion_info - Get information about Falcon machine learning exclusions
- crowdstrike.falcon.prevention_policy_precedence - Set the precedence of Falcon prevention policies
- crowdstrike.falcon.response_policy_precedence - Set the precedence of Falcon Real Time Response policies
- crowdstrike.falcon.sensor_update_policy_precedence - Set the precedence of Falcon sensor update policies
- crowdstrike.falcon.sensor_visibility_exclusion - Manage Falcon sensor visibility exclusions
- crowdstrike.falcon.sensor_visibility_exclusion_info - Get information about Falcon sensor visibility exclusions

v4.15.0
=======

Release Summary
---------------

| Release Date: 2026-11-19
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.15.0>`__

Minor Changes
-------------

- falcon_configure - remove the ``falcon_cloud_autodiscover`` default. No task used this variable.
- falcon_configure - the ``falcon_cloud`` default is now ``us-1``, which matches the README and the ``falcon_install`` role. The old default ``api.crowdstrike.com`` had no effect because the ``falcon_install`` default always took precedence.
- falcon_configure, falcon_install, falcon_uninstall - remove the unused ``falcon_cloud_urls`` role variable, and document ``falcon_cloud`` as a cloud region name. The API modules accept only region names, not API URLs.
- falcon_uninstall - the ``falcon_cloud`` default is now ``us-1``, which matches the README and the ``falcon_install`` role. The old default ``api.crowdstrike.com`` had no effect because the ``falcon_install`` default always took precedence.
- falconctl module - Add ``tags_list`` and ``exclusive`` options to ensure individual sensor grouping tags are present or absent without replacing the other existing tags (https://github.com/CrowdStrike/ansible_collection_falcon/issues/661).
- ngsiem_parser_info - add ``extension`` to the choices of ``parser_type``.

Deprecated Features
-------------------

- falcon_configure - the ``falcon_message_log`` variable is deprecated and will be removed in version 5.0.0.
- falconctl - the ``message_log`` option is deprecated and will be removed in version 5.0.0. Linux sensors 7.21 and later do not support ``--message-log``, so the module skips the option with a warning on those sensors.
- falconctl_info - the ``message_log`` choice of ``name`` is deprecated and will be removed in version 5.0.0, together with the ``message_log`` key in the returned ``falconctl_info``. Linux sensors 7.21 and later do not support it and return ``null`` for it.

Bugfixes
--------

- Update the Python requirement in the module, lookup, inventory and event source documentation from 3.8 (3.6 for the event source) to 3.12, which is the minimum Python version of the collection.
- auth - fail with a clear message when the API base URL does not match a known cloud, instead of a ``KeyError``.
- correlation_rule - do not fail with ``publish=true`` when the latest rule version is already published. The API publishes the new version on create and update, so the module now skips the publish call for a published version instead of failing with ``409 version is already published``.
- correlation_rule - document that the API can set a rule to ``inactive`` when the rule leaves the ``creating`` or ``updating`` status, also when the rule was created or updated with ``status=active``.
- correlation_rule - give a clear error message when ``state=absent`` cannot delete a rule that is still in a transition status such as ``creating``. Before this fix, the module failed with the raw API message ``cannot delete unpublished version while rule is in transition state``.
- correlation_rule - support check mode. Before this fix, the module exited with ``changed=false`` before it read the rule. Now it reads the rule and reports the create, update or delete that a real run would make.
- falcon_configure - fix the macOS provisioning token task, which always failed because its ``failed_when`` used the result of the skipped CID task.
- falcon_configure - read the current Windows grouping tags correctly when the sensor stores the ``GroupingTags`` registry value as a string (``REG_SZ``) instead of binary. Before this fix, the role always set the tags again and could not clear them (https://github.com/CrowdStrike/ansible_collection_falcon/issues/726).
- falcon_configure - the Windows grouping tag tasks no longer show the maintenance token in task output when ``falcon_maintenance_token`` is set.
- falcon_hosts, falcon_discover inventory - compare the FalconPy version as numbers, so versions such as ``1.10.0`` are accepted.
- falcon_hosts, falcon_discover inventory - raise an ``AnsibleError`` when the API cannot query hosts, instead of ``SystemExit``.
- falcon_hosts, falcon_discover inventory - read the ``FALCON_CLOUD`` environment variable. Before, the ``cloud`` option default of ``us-1`` was always used when ``cloud`` was not set in the inventory file.
- falcon_install - ask for ``falcon_cid`` only on Windows with the ``url`` and ``file`` install methods. The Linux and macOS installs do not use the CID. On Linux and macOS, the role now shows a warning when ``falcon_cid`` is not set, because the sensor is not registered until the CID is set (for example with the ``falcon_configure`` role).
- falcon_install - retry the removal of the Windows temporary install directory, and show a warning instead of a failure when the directory cannot be removed. The installer package can stay locked for a short time after the install, so the delete failed with ``Access to the path ... is denied`` and stopped the play.
- falcon_install - the ``url`` install method no longer reports a change on every run. The role downloads the package into its temporary directory and removes that directory after the install, so the download is not a change. The package install task still reports a change when it installs or upgrades the sensor.
- falconctl - allow ``.`` and ``@`` in ``tags``, which Linux sensors accept.
- falconctl_info, falconctl - keep dots inside sensor grouping tags (for example ``v1.2``) instead of removing them.
- falconctl_info, falconctl - parse ``falconctl -g`` output by option name, so tag values that contain ``version``, ``aph``, or ``rfm-reason`` are returned without quotes or trailing dots.
- host_group - find an existing host group by ``name`` when the name has uppercase letters. The API name filter only matches the lowercase form of a name, so a second run with ``state=present`` tried to create the group again and failed with ``Duplicate group name``, and ``state=absent`` did not delete the group. The name match is not case-sensitive, because the API does not allow two groups whose names differ only in case.
- host_group_info - a search that matches no host groups no longer fails with ``object of type 'NoneType' has no len()``. The module now returns an empty ``host_groups`` list.
- host_group_info - document that a ``name`` value in ``filter`` must be lowercase. The API compares it with the lowercase form of the group name, so ``name:'web servers'`` finds a group named ``Web Servers``, but ``name:'Web Servers'`` finds nothing.
- host_group_info - document that a sort on ``group_type``, ``created_by`` or ``modified_by`` can repeat or skip groups across pages, because many groups have the same value. Sort by ``name`` or a timestamp to page through the results.
- host_group_info - fix the example that finds the dynamic groups created in the last 7 days. The API does not accept a timestamp in epoch seconds in a ``created_timestamp`` filter, so the example now uses an ISO 8601 timestamp.
- host_group_info - remove ``group_hash`` from the return values, because the API does not return it, and document that ``assignment_rule`` is not returned for every group.
- host_group_info - the ``limit`` option now accepts values from 1 to 500. The API rejects a page size over 500, but the module documented and accepted values up to 5000.
- host_group_info - the ``sort`` option now accepts only the values that the Host Groups API accepts, in the form ``<property>.asc`` or ``<property>.desc`` for ``name``, ``created_by``, ``created_timestamp``, ``group_type``, ``modified_by`` and ``modified_timestamp``. The documentation said to put ``-`` before a property for descending order, but the API rejects ``-created_timestamp`` and a property with no direction such as ``name``. An unsupported value now fails before the API call, with a list of the valid values. Use ``created_timestamp.desc`` instead of ``-created_timestamp``.
- host_group_info - with ``include_members=true``, a host group with no members now returns an empty ``members`` list instead of ``null``.
- host_ids, maintenance_token, fctl_child_cids lookups, falcon_hosts, falcon_discover inventory - the error message when FalconPy is not installed now says "plugin" instead of "lookup", because the inventory plugins also show it.
- host_info - check the API errors of each batch of 5000 hosts, not only the errors of the last batch.
- host_info - return an empty ``hosts`` list when ``hosts`` is empty, instead of failing with an ``UnboundLocalError`` traceback.
- intel_rule_info - read every page of rule IDs when ``limit`` is not set. Before this fix, the module read the first page again when there were more than 5000 rules, because the Intel API returns the offset of the request and not of the next page.
- kernel_support_info, sensor_update_policy_info - calculate the offset of the next page from the number of results read, instead of from the offset that the API returns.
- module_utils - the API modules, lookups and inventories now send the collection version in the ``crowdstrike-ansible/<version>`` user agent. Since version 4.3.0, the user agent sent ``4.2.1`` because the version in ``module_utils/version.py`` was not updated at each release. A unit test now makes sure that this version is the same as the ``galaxy.yml`` version.
- ngsiem_data_connection - check mode now reads the connection and reports the change that the module would make. Before, check mode stopped before the lookup and always reported no change.
- ngsiem_data_connection - find a connection by ``name`` only when its name is equal to ``name``. The API name filter also returns connections that only contain the name (for example ``foo-renamed`` or ``xfoo`` for ``foo``), and the module used the first result, so ``state=present`` could update and ``state=absent`` could delete a different connection. The comparison ignores case, because the API does not accept two connections whose names differ only in case.
- ngsiem_parser - apply YAML changes to an existing parser. The module sent the versioned parser ID to the update call, which the API accepts with a 200 response but does not apply, so the parser kept its old script and every run reported a change. The module now sends the ID without the version, and returns the new version of the parser.
- ngsiem_parser - find a parser by ``parser_id`` after an update. Each update gives the parser a new version and ID, so a ``parser_id`` with an earlier version, or without a version, now also finds the parser.
- ngsiem_parser - find an existing parser by the ``name`` it was created with. The API stores custom parsers as ``custom-<name>``, so a second run with the same ``name`` did not find the parser and tried to create it again.
- ngsiem_parser - find an extension by the ``name`` it was created with. The API stores an extension as ``<base parser>-<name>``, so a second run with the same ``extension_of`` failed with ``404 parser not found``, and ``state=absent`` with the name did not delete the extension.
- ngsiem_parser - read all pages of the parser list. Before this fix, the module read only the first 500 parsers, so it did not find a parser that was not on the first page.
- ngsiem_parser - return the full parser after an update. The update returns a parser ID that the API cannot find, so before this fix the module returned only that ID.
- ngsiem_search - document the ``cancelled`` and ``done`` return values as they work. ``cancelled`` is ``false`` and ``done`` is ``true`` when the module succeeds, and the return keys did not change. The ``timeout`` option now says that the module stops the search job and fails when the timeout is reached.
- ngsiem_search - fail with ``Search job <id> was cancelled`` when the search status has ``cancelled`` set to true. The API deletes a stopped search job, so the status call for a stopped job fails with the error described above. Before this fix, the module returned success with the message ``Search job was cancelled``.
- ngsiem_search - when the search status call fails, fail with the job ID, the HTTP status code and the error message of the API, for example ``No query with id=<id>`` for a search job that the API deleted, or the error of a query that fails while it runs. The module also returns the API errors in ``errors``. Before this fix, the module failed with only ``Failed to get search status``.

New Plugins
-----------

Connection
~~~~~~~~~~

- crowdstrike.falcon.rtr - run tasks on Falcon hosts through Real Time Response

New Modules
-----------

- crowdstrike.falcon.alert - Update Falcon alerts
- crowdstrike.falcon.alert_info - Get information about Falcon alerts
- crowdstrike.falcon.case - Manage Falcon cases
- crowdstrike.falcon.case_info - Get information about Falcon cases
- crowdstrike.falcon.prevention_policy - Manage Falcon prevention policies
- crowdstrike.falcon.prevention_policy_info - Get information about Falcon prevention policies
- crowdstrike.falcon.response_policy - Manage Falcon Real Time Response policies
- crowdstrike.falcon.response_policy_info - Get information about Falcon Real Time Response policies

v4.14.1
=======

Release Summary
---------------

| Release Date: 2026-10-06
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.14.1>`__

Bugfixes
--------

- falcon_configure role - Hide the installation token and maintenance token in the macOS ``falconctl`` tasks.
- falcon_install role - Hide the maintenance token in the macOS task and hide Windows install arguments when they contain ``MAINTENANCE_TOKEN`` or ``ProvToken``.
- falcon_uninstall role - Hide the maintenance token in the macOS task and hide Windows uninstall arguments when they contain ``MAINTENANCE_TOKEN``.
- falconctl module - Replace an f-string with %-formatting so the module loads on Python 2.7 managed nodes such as RHEL 7 (https://github.com/CrowdStrike/ansible_collection_falcon/issues/716)
- falconctl module - Set ``no_log`` on ``provisioning_token`` so the installation token is no longer written to system logs and task results. This was a regression in 4.6.0.

v4.14.0
=======

Release Summary
---------------

| Release Date: 2026-08-17
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.14.0>`__

Minor Changes
-------------

- Add support for the ``us-3`` cloud region across modules, plugins, and roles (api.us-3.crowdstrike.com).
- Add support for the ``us-gov-2`` cloud region across modules, plugins, and roles (api.us-gov-2.crowdstrike.mil).

Bugfixes
--------

- falconctl_info module - Fix ``IndexError: list index out of range`` when the ``backend`` option is queried on sensors where it is deprecated (e.g. 7.40+), which print a deprecation notice instead of an ``<option>=<value>`` line (https://github.com/CrowdStrike/ansible_collection_falcon/issues/709).

v4.13.0
=======

Release Summary
---------------

| Release Date: 2026-07-16
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.13.0>`__

Minor Changes
-------------

- Raised the enforced minimum FalconPy version from ``1.3.0`` to ``1.5.0`` across all modules, lookup plugins, and inventory plugins. Documentation now reflects a minimum of Python ``3.8`` and FalconPy ``1.5.0``.
- Version comparisons now use numeric tuple comparison instead of string comparison, fixing incorrect results for multi-digit versions (e.g. ``1.10.0``).
- ngsiem_data_connection - new module to create, update, delete, and pause/resume NG-SIEM data connections (https://github.com/CrowdStrike/ansible_collection_falcon/issues/704)
- ngsiem_data_connection_info - new module to get information about NG-SIEM data connections (https://github.com/CrowdStrike/ansible_collection_falcon/issues/704)
- ngsiem_data_connector_info - new module to get information about available NG-SIEM data connectors (https://github.com/CrowdStrike/ansible_collection_falcon/issues/704)
- ngsiem_parser - new module to create, update, clone, and delete NG-SIEM parsers (https://github.com/CrowdStrike/ansible_collection_falcon/issues/705)
- ngsiem_parser_info - new module to get information about NG-SIEM parsers (https://github.com/CrowdStrike/ansible_collection_falcon/issues/705)

Bugfixes
--------

- correlation_rule module - Use the ``rule_id`` field instead of ``id`` when updating, publishing, and deleting rules so operations on rules with multiple versions no longer fail with a "rule not found" error (https://github.com/CrowdStrike/ansible_collection_falcon/issues/701).
- correlation_rule_info module - Use the ``rule_id`` field when looking up latest rule versions so ``include_latest_version`` works for rules with multiple versions (https://github.com/CrowdStrike/ansible_collection_falcon/issues/701).

New Modules
-----------

- crowdstrike.falcon.ngsiem_data_connection - Manage NG\-SIEM data connections
- crowdstrike.falcon.ngsiem_data_connection_info - Get information about NG\-SIEM data connections
- crowdstrike.falcon.ngsiem_data_connector_info - Get information about available NG\-SIEM data connectors
- crowdstrike.falcon.ngsiem_parser - Manage NG\-SIEM parsers
- crowdstrike.falcon.ngsiem_parser_info - Get information about NG\-SIEM parsers

v4.12.0
=======

Release Summary
---------------

| Release Date: 2026-05-17
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.12.0>`__

Minor Changes
-------------

- correlation_rule module - New module to create, update, and delete NG-SIEM correlation rules (https://github.com/CrowdStrike/ansible_collection_falcon/issues/695).
- correlation_rule_info module - New module to query and retrieve NG-SIEM correlation rule information (https://github.com/CrowdStrike/ansible_collection_falcon/issues/695).

New Modules
-----------

- crowdstrike.falcon.correlation_rule - Manage NG\-SIEM correlation rules
- crowdstrike.falcon.correlation_rule_info - Get information about NG\-SIEM correlation rules

v4.11.2
=======

Release Summary
---------------

| Release Date: 2026-04-10
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.11.2>`__

Minor Changes
-------------

- The minimum supported version of ansible-core has been bumped from 2.15 to 2.16 and Python from 3.6 to 3.12.

Bugfixes
--------

- eventstream event source - Fix 401 Unauthorized on reconnect by re-establishing the full stream session instead of reusing stale session tokens.
- eventstream event source - Fix TypeError in stream cleanup by removing erroneous await on synchronous ``aiohttp.ClientResponse.close()`` call.
- eventstream event source - Fix token refresh never triggering on quiet streams by polling with a timeout instead of blocking indefinitely (https://github.com/CrowdStrike/ansible_collection_falcon/issues/691).
- eventstream event source - Reconnect instead of crashing when stream session refresh returns HTTP 404 (https://github.com/CrowdStrike/ansible_collection_falcon/issues/691).
- eventstream event source - Show clear error message instead of ``KeyError: 'resources'`` when API returns an error (e.g. wrong ``falcon_cloud`` region).
- host_contain module - Fix identical unsafe dictionary access that could cause ``KeyError`` on unexpected API responses (https://github.com/CrowdStrike/ansible_collection_falcon/issues/689).
- host_hide module - Fix intermittent ``KeyError`` when API response omits ``resources`` key during idempotent operations (https://github.com/CrowdStrike/ansible_collection_falcon/issues/689).

v4.11.1
=======

Release Summary
---------------

| Release Date: 2026-03-09
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.11.1>`__

Bugfixes
--------

- falcon_install role - Fix ``ansible_facts['machine']`` undefined error on Windows hosts when using Sensor Update Policy (https://github.com/CrowdStrike/ansible_collection_falcon/issues/680)
- falcon_install role - Fix incorrect falcon_os_version for Amazon Linux 2 arm64 by setting the API-expected value '2 - arm64' for aarch64 architecture (https://github.com/CrowdStrike/ansible_collection_falcon/issues/682).
- falcon_install role - Fix malformed API filter when ``falcon_sensor_version`` is passed via extra args (https://github.com/CrowdStrike/ansible_collection_falcon/issues/679)

v4.11.0
=======

Release Summary
---------------

| Release Date: 2026-01-29
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.11.0>`__

Minor Changes
-------------

- falcon_configure role - Add support for CsSensorSettings utility on Windows sensor 6.42+ to configure grouping tags post-installation (https://github.com/CrowdStrike/ansible_collection_falcon/issues/304)

Bugfixes
--------

- sensor_update_builds_info module - Sanitize sensor_version fields to remove LTS suffix that causes sensor download API failures (https://github.com/CrowdStrike/falcon-scripts/issues/460).
- sensor_update_policy_info module - Fix NoneType error when policy variants field is null (https://github.com/CrowdStrike/falcon-scripts/issues/460).
- sensor_update_policy_info module - Sanitize sensor_version fields to remove LTS suffix that causes sensor download API failures (https://github.com/CrowdStrike/falcon-scripts/issues/460).

v4.10.1
=======

Release Summary
---------------

| Release Date: 2026-01-20
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.10.1>`__

Minor Changes
-------------

- lookup plugins - Add us-gov-2 to valid cloud regions
- lookup plugins - Refactor shared authentication logic into plugin_utils/falconpy_utils.py for DRY compliance across host_ids, maintenance_token, and fctl_child_cids plugins

Bugfixes
--------

- falcon_install role - Fix type comparison error when falcon_sensor_version_decrement is passed as a string (https://github.com/CrowdStrike/ansible_collection_falcon/issues/655)
- host_contain module - Fix TypeError when calling handle_return_errors with wrong argument type (https://github.com/CrowdStrike/ansible_collection_falcon/issues/666).
- host_hide module - Fix TypeError when calling handle_return_errors with wrong argument type (https://github.com/CrowdStrike/ansible_collection_falcon/issues/666).
- lookup plugins - Add early authentication validation to provide clear error messages when OAuth credentials are invalid, instead of failing on subsequent API calls (https://github.com/CrowdStrike/ansible_collection_falcon/issues/664)

v4.10.0
=======

Release Summary
---------------

| Release Date: 2025-11-13
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.10.0>`__

Minor Changes
-------------

- falcon_configure role - Add maintenance token support for sensor configuration when protection is enabled
- falcon_install role - Add maintenance token support for upgrade/downgrade scenarios when protection is enabled
- falcon_install role - Fixes DEB system service management issue after package operation changes
- falcon_uninstall role - Add maintenance token support for sensor versions 7.20+ with uninstall and maintenance protection enabled
- falcon_uninstall role - Added shared check_sensor_installed.yml task for reusable sensor detection across roles
- falconctl - add ability to pass in maintenance token
- host_group module - Add new module to manage CRUD operations for Falcon host groups including create, update, delete, and host membership management (addresses
- host_group_info module - Add new module to retrieve information about Falcon host groups with filtering, pagination, and optional member details (addresses
- hunting_rule_download - Add new module for downloading CrowdStrike Falcon Hunting rule archives with advanced FQL filtering capabilities
- ngsiem_search module - Add new module to execute CQL searches against Next-Gen SIEM repositories for incident response and threat hunting (addresses
- sensor_update_policy module - Manage Falcon sensor update policies with CRUD operations (https://github.com/CrowdStrike/ansible_collection_falcon/issues/491)

Bugfixes
--------

- falcon_install role - Remove DEB-specific GPG key handling to fix Ubuntu 22.04 installation failures when falcon_gpg_key_check is true

New Modules
-----------

- crowdstrike.falcon.host_group - Manage Falcon host groups
- crowdstrike.falcon.host_group_info - Get information about Falcon host groups
- crowdstrike.falcon.hunting_rule_download - Download CrowdStrike Falcon Hunting rule archives
- crowdstrike.falcon.ngsiem_search - Execute searches against CrowdStrike Next-Gen SIEM repositories
- crowdstrike.falcon.sensor_update_policy - Manage Falcon sensor update policies

v4.9.1
======

Release Summary
---------------

| Release Date: 2025-10-29
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.9.1>`__

Bugfixes
--------

- modernizes the collection's code quality tooling and resolves all outstanding ansible-lint violations while establishing a more efficient development workflow (https://github.com/CrowdStrike/ansible_collection_falcon/pull/630)
- replace fail modules with assert modules for API authentication pre-requisite validations across all roles, consolidate duplicated API validation blocks, and improve user feedback with success messages (https://github.com/CrowdStrike/ansible_collection_falcon/pull/638).

v4.9.0
======

Release Summary
---------------

| Release Date: 2025-10-14
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.9.0>`__

Minor Changes
-------------

- Added 'falcon_sensor_cloud' variable to falcon_configure role to specify cloud region during sensor configuration (us-1, us-2, eu-1, us-gov-1, us-gov-2).
- Added support for the '--cloud' parameter in falconctl and falconctl_info modules for Falcon sensor v7.28+ unified installers to resolve AID generation timeout issues (https://github.com/CrowdStrike/ansible_collection_falcon/issues/625).
- Enhanced falconctl module with graceful handling of unrecognized parameters - now generates host-specific warnings instead of failing when older sensors don't support newer parameters.
- Improved multi-host deployment experience by adding hostname context to parameter compatibility warnings, enabling administrators to identify which specific hosts need sensor upgrades.

Bugfixes
--------

- Fixed assert statements and retry loops to handle null values properly in Ansible 12's stricter conditional validation.
- Fixed conditional evaluation compatibility with ansible-core >=2.19 (Ansible 12) by converting string-based conditionals to explicit boolean comparisons across all roles (https://github.com/CrowdStrike/ansible_collection_falcon/issues/620).
- Standardized conditional patterns to use consistent 'variable | default("", true) | length > 0' syntax for string variables and 'variable | bool' for boolean variables throughout the collection.

v4.8.1
======

Release Summary
---------------

| Release Date: 2025-08-08
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.8.1>`__

Bugfixes
--------

- falcon_install role - Fix falcon_os_version for Amazon Linux 2 by removing wildcards that caused compatibility issues with sensor installation.
- host_hide module - Raise errors back to Ansible when the status code returned from the API is a 403

v4.8.0
======

Release Summary
---------------

| Release Date: 2025-05-20
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.8.0>`__

Minor Changes
-------------

- intel_rule_download - added new module to download Intel Rules files (https://github.com/CrowdStrike/ansible_collection_falcon/issues/587)
- intel_rule_info - added new info module for Intel Rules files (https://github.com/CrowdStrike/ansible_collection_falcon/issues/587)

v4.7.3
======

Release Summary
---------------

| Release Date: 2025-04-21
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.7.3>`__

Minor Changes
-------------

- falcon_install - add Falcon Linux Sensor RPM signing GPG key, 2025 (https://github.com/CrowdStrike/ansible_collection_falcon/pull/599)

v4.7.2
======

Release Summary
---------------

| Release Date: 2024-12-13
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.7.2>`__

Bugfixes
--------

- falcon_configure - Fixed issue where the bool filter was incorrectly used with provisioning token when clause for master image prep (https://github.com/CrowdStrike/ansible_collection_falcon/pull/585)
- falcon_configure - fix issue where AID generation task would fail/timeout (https://github.com/CrowdStrike/ansible_collection_falcon/pull/586)
- falcon_install - fixes issue with premature localhost deletion of downloaded sensor (https://github.com/CrowdStrike/ansible_collection_falcon/pull/584)
- falcon_install - improves error message when using falcon_sensor_version_decrement but not enough historical sensors are available (https://github.com/CrowdStrike/ansible_collection_falcon/pull/588)
- falcon_uninstall - add missing when clause for removing host from UI (https://github.com/CrowdStrike/ansible_collection_falcon/pull/582)

v4.7.1
======

Release Summary
---------------

| Release Date: 2024-11-04
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.7.1>`__

Bugfixes
--------

- win_uninstall - add new windows sensor installer name to uninstall regex for Ansible to be able to uninstall the sensor from package cache (https://github.com/CrowdStrike/ansible_collection_falcon/pull/575)

v4.7.0
======

Release Summary
---------------

| Release Date: 2024-10-30
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.7.0>`__

Minor Changes
-------------

- sensor_download - adds the ability to lock files to prevent collision when downloading the sensor (https://github.com/CrowdStrike/ansible_collection_falcon/pull/569)

Bugfixes
--------

- falcon_configure - Fix truthy condition for falcon_cid and falcon_provisioning_token (https://github.com/CrowdStrike/ansible_collection_falcon/pull/565)
- falcon_install - fix issue with temp directories being random or non-existent (https://github.com/CrowdStrike/ansible_collection_falcon/pull/569)

v4.6.0
======

Release Summary
---------------

| Release Date: 2024-09-06
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.6.0>`__

Minor Changes
-------------

- Enhance the info modules with how pagination is handled and clean options (https://github.com/CrowdStrike/ansible_collection_falcon/pull/558)
- allow become clause for Windows tasks to be toggable in each role (https://github.com/CrowdStrike/ansible_collection_falcon/pull/561)
- eventsource - add support for starting stream from latest event (https://github.com/CrowdStrike/ansible_collection_falcon/pull/552)
- falcon_discover - Added ability to allow duplicate hosts in the same environment (https://github.com/CrowdStrike/ansible_collection_falcon/pull/551)
- kernel_support_info - Add support for paginating kernel support information (https://github.com/CrowdStrike/ansible_collection_falcon/pull/557)

Bugfixes
--------

- eventsource - fix issue with refreshinterval causing timeout (https://github.com/CrowdStrike/ansible_collection_falcon/pull/552)

v4.5.2
======

Release Summary
---------------

| Release Date: 2024-08-15
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.5.2>`__

Bugfixes
--------

- falcon_configure - fixed issue with master image and provisioning tokens (https://github.com/CrowdStrike/ansible_collection_falcon/pull/546)
- falconct_info - added support for querying provisioning tokens (https://github.com/CrowdStrike/ansible_collection_falcon/pull/546)

v4.5.1
======

Release Summary
---------------

| Release Date: 2024-06-28
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.5.1>`__

Bugfixes
--------

- falcon_install - fix failed gpg key installs for new sensors (https://github.com/CrowdStrike/ansible_collection_falcon/pull/537)
- falcon_install - fix filter to take advantage of new architectures field (https://github.com/CrowdStrike/ansible_collection_falcon/pull/521)
- falcon_uninstall - fix become clause for remove_host_pretasks.yml (https://github.com/CrowdStrike/ansible_collection_falcon/pull/532)
- sensor_download_info - fix offset and use override for v2 endpoint (https://github.com/CrowdStrike/ansible_collection_falcon/pull/520)

v4.5.0
======

Release Summary
---------------

| Release Date: 2024-05-16
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.5.0>`__

Minor Changes
-------------

- fctl_child_cid_info - Added new module to get information about Flight Control child CIDs (https://github.com/CrowdStrike/ansible_collection_falcon/pull/517)
- fctl_child_cids - new lookup filter plugin to fetch child cids (https://github.com/CrowdStrike/ansible_collection_falcon/pull/516)

New Plugins
-----------

Lookup
~~~~~~

- crowdstrike.falcon.fctl_child_cids - fetch Flight Control child CIDs

New Modules
-----------

- crowdstrike.falcon.fctl_child_cid_info - Retrieve details about Flight Control child CIDs

v4.4.0
======

Release Summary
---------------

| Release Date: 2024-05-06
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.4.0>`__

Minor Changes
-------------

- host_ids - adds a new lookup plugin for getting host IDs (https://github.com/CrowdStrike/ansible_collection_falcon/pull/503)
- host_info - adds new module for retrieving host details (https://github.com/CrowdStrike/ansible_collection_falcon/pull/504)
- kernel_support_info - adds new module for kernel support information (https://github.com/CrowdStrike/ansible_collection_falcon/pull/499)
- sensor_update_builds_info - adds new module for retrieving sensor build versions (https://github.com/CrowdStrike/ansible_collection_falcon/pull/500)

New Plugins
-----------

Lookup
~~~~~~

- crowdstrike.falcon.host_ids - fetch host IDs (AIDs)
- crowdstrike.falcon.maintenance_token - fetch maintenance token

New Modules
-----------

- crowdstrike.falcon.host_info - Get information about Falcon hosts
- crowdstrike.falcon.sensor_update_builds_info - Get a list of available sensor build versions

v4.3.2
======

Release Summary
---------------

| Release Date: 2024-04-09
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.3.2>`__

Bugfixes
--------

- falcon_install - allow permissions for sensor download task (https://github.com/CrowdStrike/ansible_collection_falcon/pull/497)

v4.3.1
======

Release Summary
---------------

| Release Date: 2024-04-08
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.3.1>`__

Bugfixes
--------

- falcon_configure - updated logic to remove aid during configuration stage (https://github.com/CrowdStrike/ansible_collection_falcon/pull/486)
- sensor_download - added the ability to set file permissions on downloaded files (https://github.com/CrowdStrike/ansible_collection_falcon/pull/485)

v4.3.0
======

Release Summary
---------------

| Release Date: 2024-03-27
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.3.0>`__

Minor Changes
-------------

- falcon_hosts - adds a new dynamic inventory for the Hosts service collection (https://github.com/CrowdStrike/ansible_collection_falcon/pull/470)

Bugfixes
--------

- falcon_hosts - added support for hostname preferences and fixed documentation (https://github.com/CrowdStrike/ansible_collection_falcon/pull/474)
- falcon_hosts - added support for parameter templating (https://github.com/CrowdStrike/ansible_collection_falcon/pull/475)
- host_hide - api action was limited to 100 hosts. Fix now allows for processing of more than 100 hosts. (https://github.com/CrowdStrike/ansible_collection_falcon/pull/473)

New Plugins
-----------

Inventory
~~~~~~~~~

- crowdstrike.falcon.falcon_hosts - CrowdStrike Falcon Hosts inventory source

v4.2.2
======

Release Summary
---------------

| Release Date: 2024-02-14
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.2.2>`__

Bugfixes
--------

- Remove superfluous parameter `required` from process.get_bin_path API usage.
- falcon_install - fix falcon_target_os value for SLES (https://github.com/CrowdStrike/ansible_collection_falcon/pull/449)

v4.2.1
======

Release Summary
---------------

| Release Date: 2023-12-08
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.2.1>`__

v4.2.0
======

Release Summary
---------------

| Release Date: 2023-10-19
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.2.0>`__

Minor Changes
-------------

- eventstream plugin - add user-agent string (https://github.com/CrowdStrike/ansible_collection_falcon/pull/426)

v4.1.3
======

Release Summary
---------------

| Release Date: 2023-09-22
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.1.3>`__

Bugfixes
--------

- falcon_configure - fix main task call to auth task (https://github.com/CrowdStrike/ansible_collection_falcon/pull/418)

v4.1.2
======

Release Summary
---------------

| Release Date: 2023-09-19
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.1.2>`__

Bugfixes
--------

- falconpy_utils - fix incorrect url for eu1 (https://github.com/CrowdStrike/ansible_collection_falcon/pull/415)

v4.1.1
======

Release Summary
---------------

| Release Date: 2023-09-17
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.1.1>`__

Bugfixes
--------

- falcon_discover - fixed missing parameter for compose to work properly (https://github.com/CrowdStrike/ansible_collection_falcon/pull/413)

v4.1.0
======

Release Summary
---------------

| Release Date: 2023-09-16
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.1.0>`__

Minor Changes
-------------

- host_contain - adds new module to manage host network containment state (https://github.com/CrowdStrike/ansible_collection_falcon/pull/411)

New Modules
-----------

- crowdstrike.falcon.host_contain - Network contain hosts in Falcon

v4.0.0
======

Release Summary
---------------

| Release Date: 2023-09-15
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/4.0.0>`__

Minor Changes
-------------

- auth - adds ``auth`` module to manage authentication with the Falcon API (https://github.com/CrowdStrike/ansible_collection_falcon/pull/384)
- cid_info - adds ``cid_info`` module to help retrieve CID with checksum (https://github.com/CrowdStrike/ansible_collection_falcon/pull/395)
- falcon_discover - adds a new dynamic inventory for the Discover service collection (https://github.com/CrowdStrike/ansible_collection_falcon/pull/400)
- falcon_install - replaces existing API functionality with new modules (https://github.com/CrowdStrike/ansible_collection_falcon/pull/396)
- host_hide - adds ``host_hide`` module to hide/unhide hosts from the Falcon console (https://github.com/CrowdStrike/ansible_collection_falcon/pull/399)
- sensor_download - adds ``sensor_download`` module to download sensor from the Falcon API (https://github.com/CrowdStrike/ansible_collection_falcon/pull/396)
- sensor_download_info - adds ``sensor_download_info`` module to retrieve sensor installers to download (https://github.com/CrowdStrike/ansible_collection_falcon/pull/396)
- sensor_policy_info - adds ``sensor_policy_info`` module to retrieve sensor policy information from the CrowdStrike Falcon API (https://github.com/CrowdStrike/ansible_collection_falcon/pull/251)

Breaking Changes / Porting Guide
--------------------------------

- falconpy - new collection requirements for authenticating with the CrowdStrike Falcon API now require the falconpy sdk. All existing roles within the collection have been ported over and should use the ``./requirements.txt`` file to get started. (https://github.com/CrowdStrike/ansible_collection_falcon/pull/384)

Bugfixes
--------

- cid_info - return the first element of the array (https://github.com/CrowdStrike/ansible_collection_falcon/pull/396)
- falcon_configure - add missing when clause for mac task (https://github.com/CrowdStrike/ansible_collection_falcon/pull/399)

New Plugins
-----------

Inventory
~~~~~~~~~

- crowdstrike.falcon.falcon_discover - CrowdStrike Falcon Discover inventory source

New Modules
-----------

- crowdstrike.falcon.auth - Manage authentication
- crowdstrike.falcon.cid_info - Get CID with checksum
- crowdstrike.falcon.host_hide - Hide/Unhide hosts from the Falcon console
- crowdstrike.falcon.sensor_download - Download Falcon Sensor Installer
- crowdstrike.falcon.sensor_download_info - Get information about Falcon Sensor Installers
- crowdstrike.falcon.sensor_update_policy_info - Get information about Falcon Update Sensor Policies

v3.3.3
======

Release Summary
---------------

| Release Date: 2023-09-14
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.3.3>`__

Bugfixes
--------

- update ansible meta information for certifiable requirements (https://github.com/CrowdStrike/ansible_collection_falcon/pull/405)

v3.3.2
======

Release Summary
---------------

| Release Date: 2023-09-11
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.3.2>`__

Minor Changes
-------------

- falcon_uninstall - Adds hide/remove host functionality (https://github.com/CrowdStrike/ansible_collection_falcon/pull/393)

Bugfixes
--------

- falcon_configure - add become clause to remove_aid tasks (https://github.com/CrowdStrike/ansible_collection_falcon/pull/392)

v3.3.1
======

Release Summary
---------------

| Release Date: 2023-08-17
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.3.1>`__

Bugfixes
--------

- eda - fix EDA partner requirements using tox (https://github.com/CrowdStrike/ansible_collection_falcon/pull/381)

v3.3.0
======

Release Summary
---------------

| Release Date: 2023-08-04
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.3.0>`__

Minor Changes
-------------

- evenstream-eda - Introducing new EvenStream EDA plugin (https://github.com/CrowdStrike/ansible_collection_falcon/pull/322)

Bugfixes
--------

- falcon_install - Fix Windows destination URL (https://github.com/CrowdStrike/ansible_collection_falcon/pull/375)

v3.2.36
=======

Release Summary
---------------

| Release Date: 2023-07-28
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.36>`__

Minor Changes
-------------

- falcon_install - add the ability to install from an URL for windows (https://github.com/CrowdStrike/ansible_collection_falcon/pull/363)
- falcon_install - removing kernel compat check due to prevelance of ebpf (https://github.com/CrowdStrike/ansible_collection_falcon/pull/367)

Bugfixes
--------

- falcon_install - use tmp path instead of hardcoding sensor name (https://github.com/CrowdStrike/ansible_collection_falcon/pull/368)

v3.2.35
=======

Release Summary
---------------

| Release Date: 2023-06-30
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.35>`__

Bugfixes
--------

- falcon_install - fix issue with expired gpg key (https://github.com/CrowdStrike/ansible_collection_falcon/pull/361)

v3.2.34
=======

Release Summary
---------------

| Release Date: 2023-05-10
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.34>`__

Bugfixes
--------

- falcon_install - fix bug with zypper downgrade (https://github.com/CrowdStrike/ansible_collection_falcon/pull/344)

v3.2.33
=======

Release Summary
---------------

| Release Date: 2023-04-24
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.33>`__

Minor Changes
-------------

- falcon_install - gives the user the option to downgrade the falcon sensor to a previous version (https://github.com/CrowdStrike/ansible_collection_falcon/pull/334)

v3.2.32
=======

Release Summary
---------------

| Release Date: 2023-03-30
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.32>`__

Bugfixes
--------

- falcon_install - fix issue with sorting of returned versions when using falcon_sensor_version_decrement (https://github.com/CrowdStrike/ansible_collection_falcon/pull/325)
- falcon_install - fix kernel compatibility query (https://github.com/CrowdStrike/ansible_collection_falcon/pull/332)

v3.2.31
=======

Release Summary
---------------

| Release Date: 2023-03-15
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.31>`__

Minor Changes
-------------

- falcon_configure - adds the ability to manage grouping tags for Mac OS (https://github.com/CrowdStrike/ansible_collection_falcon/pull/318)
- falcon_install - made the ability to toggle run_once options available to the user (https://github.com/CrowdStrike/ansible_collection_falcon/pull/320)
- falcon_install, falcon_configure, falcon_uninstall - Enhances the roles to better support Mac OS, to include changed_when and failed_when conditions (https://github.com/CrowdStrike/ansible_collection_falcon/pull/318/files)

Bugfixes
--------

- falcon_install - fixes a bug where falcon_os_arch was affecting the falcon_install module on Mac OS X (https://github.com/CrowdStrike/ansible_collection_falcon/pull/318)

v3.2.30
=======

Release Summary
---------------

| Release Date: 2023-03-06
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.30>`__

Bugfixes
--------

- falcon_install - fix win auth (https://github.com/CrowdStrike/ansible_collection_falcon/pull/316)

v3.2.29
=======

Release Summary
---------------

| Release Date: 2023-03-01
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.29>`__

Minor Changes
-------------

- falcon_configure, falcon_install - Extract authentication logic to be more OS specific (https://github.com/CrowdStrike/ansible_collection_falcon/pull/309)

v3.2.28
=======

Release Summary
---------------

| Release Date: 2023-02-16
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.28>`__

Minor Changes
-------------

- falcon_configure, falcon_install, falcon_uninstall - Updated to use ansible facts dictionary instead of the ansible_* naming convention (https://github.com/CrowdStrike/ansible_collection_falcon/pull/299)
- falcon_install - Fix delegate_to issue due to omit bug in Ansible 2.12 (https://github.com/CrowdStrike/ansible_collection_falcon/pull/306)

v3.2.27
=======

Release Summary
---------------

| Release Date: 2023-01-12
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.27>`__

Minor Changes
-------------

- falcon_configure - Add backend support for bpf (https://github.com/CrowdStrike/ansible_collection_falcon/pull/287)
- falcon_install - Fixed issue with delegation in Auth call (https://github.com/CrowdStrike/ansible_collection_falcon/pull/286)
- falconctl, falconctl_info - Add backend option support for bpf (https://github.com/CrowdStrike/ansible_collection_falcon/pull/287)

v3.2.26
=======

Release Summary
---------------

| Release Date: 2022-12-27
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.26>`__

Bugfixes
--------

- falcon_install - Fix issue with non-linux systems being affected by `falcon_os_arch` variable (https://github.com/CrowdStrike/ansible_collection_falcon/pull/284)

v3.2.25
=======

Release Summary
---------------

| Release Date: 2022-12-22
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.25>`__

Bugfixes
--------

- falcon_install - Fixed support for s390x that was causing issues for the other archs (https://github.com/CrowdStrike/ansible_collection_falcon/pull/281)

v3.2.24
=======

Release Summary
---------------

| Release Date: 2022-12-22
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.24>`__

Minor Changes
-------------

- falcon_install falcon_configure - Refactored API authentication for better useability (https://github.com/CrowdStrike/ansible_collection_falcon/pull/273)

Bugfixes
--------

- falcon_install - fix issue with sensor update policies and arch support (https://github.com/CrowdStrike/ansible_collection_falcon/pull/276)

v3.2.23
=======

Release Summary
---------------

| Release Date: 2022-10-10
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.23>`__

Minor Changes
-------------

- Updates made to conform with the latest ansible-lint rules (https://github.com/CrowdStrike/ansible_collection_falcon/pull/263)
- implement run_once playbook option to reduce API calls (https://github.com/CrowdStrike/ansible_collection_falcon/pull/261)

v3.2.22
=======

Release Summary
---------------

| Release Date: 2022-09-16
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.22>`__

Bugfixes
--------

- falcon_configure - fix issue with falcon_cloud variable not being set correctly (https://github.com/CrowdStrike/ansible_collection_falcon/issues/257)

v3.2.21
=======

Release Summary
---------------

| Release Date: 2022-09-06
| `Release Notes <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.21>`__

Minor Changes
-------------

- falcon_install - add the ability to install from a local file (https://github.com/CrowdStrike/ansible_collection_falcon/pull/242).

Bugfixes
--------

- falcon_configure - fix issue with aid removal for image prep failed (https://github.com/CrowdStrike/ansible_collection_falcon/issues/254)

v3.2.20
=======

Release Summary
---------------

| Release Date: 2022-08-23
| `Release Notes <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.19>`__

Bugfixes
--------

- falcon_install - fix-incorrect-arm64-assumptions (https://github.com/CrowdStrike/ansible_collection_falcon/issues/244)

v3.2.19
=======

Release Summary
---------------

| Release Date: 2022-08-09
| `Release Notes: <https://github.com/CrowdStrike/ansible_collection_falcon/releases/tag/3.2.19>`__

Minor Changes
-------------

- ansible_install - added optional credentials for package download
- falcon_install - Update target_os for RHEL family to support RHEL 9.
- falconctl - Fixed issue with APD and billing options being able to use empty string as proper argument.
- falconctl - extrapolated common param checks to function.

Bugfixes
--------

- falconctl - updated usage of string options and added validation for options.
