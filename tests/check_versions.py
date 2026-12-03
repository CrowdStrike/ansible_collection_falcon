# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Check that the collection version is the same in each file that has it.

A release changes the version in galaxy.yml, in __version__ of
plugins/module_utils/version.py (the user agent of the modules) and in VERSION
of the eventstream event source (the user agent of the EDA plugin). This script
fails when they differ. With --tag, it also fails when galaxy.yml does not have
the version of that release tag.

Usage, from the collection root:

    python3 tests/check_versions.py
    python3 tests/check_versions.py --tag 4.15.0

It uses only the standard library, so CI can run it before it installs anything.
"""

import argparse
import ast
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GALAXY = "galaxy.yml"
PYTHON_FILES = (
    ("plugins/module_utils/version.py", "__version__"),
    ("extensions/eda/plugins/event_source/eventstream.py", "VERSION"),
)


def galaxy_version():
    """Return the top-level version of galaxy.yml, or None."""
    with open(os.path.join(ROOT, GALAXY), encoding="utf-8") as galaxy:
        for line in galaxy:
            match = re.match(r"""^version:\s*["']?([^"'\s#]+)""", line)
            if match:
                return match.group(1)
    return None


def python_constant(path, name):
    """Return the string values assigned to a module-level name."""
    with open(os.path.join(ROOT, path), encoding="utf-8") as source:
        tree = ast.parse(source.read(), filename=path)
    return [
        node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Constant)
        and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)
    ]


def main():
    """Print each version and return 1 when one differs from galaxy.yml."""
    parser = argparse.ArgumentParser(description="Check that the collection version is the same in each file.")
    parser.add_argument("--tag", help="release tag that galaxy.yml must match, for example 4.15.0")
    args = parser.parse_args()

    expected = galaxy_version()
    errors = []
    print("%s: version = %r" % (GALAXY, expected))
    if expected is None:
        errors.append("%s has no top-level version line." % GALAXY)

    for path, name in PYTHON_FILES:
        values = python_constant(path, name)
        print("%s: %s = %s" % (path, name, ", ".join(repr(v) for v in values) or "not found"))
        if values != [expected]:
            errors.append("%s must set %s = %r one time (found %r)." % (path, name, expected, values))

    if args.tag is not None and args.tag != expected:
        errors.append("The release tag is %r, but %s has version %r." % (args.tag, GALAXY, expected))

    for error in errors:
        print("ERROR: " + error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
