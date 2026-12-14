# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for the FalconPy helpers of the lookup, inventory and connection plugins."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible.errors import AnsibleError

from ansible_collections.crowdstrike.falcon.plugins.module_utils.common_args import ENV_CONFIG_SPEC
from ansible_collections.crowdstrike.falcon.plugins.plugin_utils import falconpy_utils

OPTIONS = {"client_id": "id", "client_secret": "secret"}


def options(**extra):
    values = dict(OPTIONS, **extra)
    return values.get


def test_valid_clouds_are_the_cloud_choices_of_the_modules():
    assert sorted(falconpy_utils.VALID_CLOUDS) == sorted(ENV_CONFIG_SPEC["cloud"]["choices"])


@pytest.mark.parametrize("cloud", sorted(falconpy_utils.CLOUD_URLS))
def test_each_cloud_is_sent_as_its_url(monkeypatch, cloud):
    monkeypatch.delenv("FALCON_CLOUD", raising=False)

    creds = falconpy_utils.get_falconpy_credentials(options(cloud=cloud))

    assert creds == dict(OPTIONS, base_url=falconpy_utils.CLOUD_URLS[cloud])


def test_cloud_from_the_environment_is_sent_as_its_url(monkeypatch):
    monkeypatch.setenv("FALCON_CLOUD", "us-3")

    creds = falconpy_utils.get_falconpy_credentials(options())

    assert creds["base_url"] == "https://api.us-3.crowdstrike.com"


def test_unknown_cloud_fails(monkeypatch):
    monkeypatch.delenv("FALCON_CLOUD", raising=False)

    with pytest.raises(AnsibleError, match="Invalid cloud region: 'mars-1'"):
        falconpy_utils.get_falconpy_credentials(options(cloud="mars-1"))


@pytest.mark.parametrize("version, supported", [("1.10.0", True), ("1.6.5", True), ("1.6.4", False)])
def test_check_falconpy_compares_the_version_with_the_minimum(monkeypatch, version, supported):
    monkeypatch.setattr(falconpy_utils, "_VERSION", version)

    if supported:
        falconpy_utils.check_falconpy("crowdstrike.falcon.host_ids")
    else:
        with pytest.raises(AnsibleError, match=r"^Unsupported FalconPy version: 1\.6\.4\. Upgrade to 1\.6\.5 or higher\.$"):
            falconpy_utils.check_falconpy("crowdstrike.falcon.host_ids")
