# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Check that the user agent version agrees with galaxy.yml.

falconpy_utils sends crowdstrike-ansible/<__version__> as the user agent, and
the eventstream event source sends crowdstrike-ansible/eda/<VERSION>.
A release that changes only galaxy.yml makes the user agent send an old version.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import ast
import os

import yaml

from ansible_collections.crowdstrike.falcon.plugins.module_utils.version import (
    __version__,
)

COLLECTION_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
EVENTSTREAM = os.path.join("extensions", "eda", "plugins", "event_source", "eventstream.py")


def _galaxy_version():
    with open(os.path.join(COLLECTION_ROOT, "galaxy.yml"), encoding="utf-8") as galaxy:
        return str(yaml.safe_load(galaxy)["version"])


def test_version_matches_galaxy_yml():
    galaxy_version = _galaxy_version()

    assert __version__ == galaxy_version, (
        "plugins/module_utils/version.py has __version__ = %r, but galaxy.yml has version %r. "
        "Set __version__ to the galaxy.yml version." % (__version__, galaxy_version)
    )


def test_eventstream_version_matches_galaxy_yml():
    # Read the constant without importing the plugin, which needs aiohttp.
    with open(os.path.join(COLLECTION_ROOT, EVENTSTREAM), encoding="utf-8") as source:
        tree = ast.parse(source.read())
    versions = [
        node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "VERSION" for target in node.targets)
    ]
    galaxy_version = _galaxy_version()

    assert versions == [galaxy_version], (
        "%s has VERSION = %r, but galaxy.yml has version %r. "
        "Set VERSION to the galaxy.yml version." % (EVENTSTREAM, versions, galaxy_version)
    )
