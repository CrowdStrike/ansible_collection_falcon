# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared helpers for the ml_exclusion and ml_exclusion_info modules."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type


def escape_fql_value(value):
    """Escape a value for a single-quoted FQL string."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def deleted_after_search(query_result):
    """Return True for a get_exclusions 404 where each error names a missing ID.

    The API then puts the exclusions that still exist in resources.
    """
    errors = query_result["body"].get("errors") or []
    return query_result["status_code"] == 404 and bool(errors) and all(
        err.get("code") == 404 and err.get("id") for err in errors
    )
