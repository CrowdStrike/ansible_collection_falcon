# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared diff mode helpers for the state modules.

A module gives the fields that its diff shows. diff_view() reads them from an
API object, and set_diff() puts the before and after views in the result only
when the task runs in diff mode.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type


def diff_view(obj, fields, overrides=None):
    """Return the fields of an API object that the diff shows.

    obj is the API object, or None for an object that does not exist.
    fields maps each diff key to the key of the API object. overrides gives
    the planned values (keyed by diff key); a None value is not planned.
    """
    if obj is None and not overrides:
        return {}
    obj = obj or {}
    view = {key: obj.get(api_key) for key, api_key in fields.items() if api_key in obj}
    for key, value in (overrides or {}).items():
        if value is not None:
            view[key] = value
    return view


def set_diff(module, result, before, after):
    """Put the before and after views in result, in diff mode only."""
    if module._diff:  # pylint: disable=protected-access
        result["diff"] = {"before": before, "after": after}
