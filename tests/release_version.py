# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Set or check the collection version in each file that has it.

The version is in galaxy.yml, in __version__ of plugins/module_utils/version.py
(the user agent of the modules) and in VERSION of the eventstream event source
(the user agent of the EDA plugin). The installed collection has no galaxy.yml,
so the plugins keep their own copy.

Usage, from the collection root:

    python3 tests/release_version.py set 4.16.0
    python3 tests/release_version.py check
    python3 tests/release_version.py check --tag 4.16.0

It uses only the standard library.
"""

import argparse
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

# Each file and the pattern of its version line. Group 1 is the text before
# the version, group 2 the version, group 3 the text after it.
FILES = (
    ("galaxy.yml", r"""^(version:\s*["']?)([^"'\s#]+)(["']?)"""),
    ("plugins/module_utils/version.py", r"""^(__version__\s*=\s*["'])([^"']+)(["'])"""),
    ("extensions/eda/plugins/event_source/eventstream.py", r"""^(VERSION\s*=\s*["'])([^"']+)(["'])"""),
)
SEMVER = re.compile(r"^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$")


def read(path):
    """Return the text of a file in the collection."""
    with open(os.path.join(ROOT, path), encoding="utf-8") as source:
        return source.read()


def versions(path, pattern):
    """Return each version that the pattern finds in the file."""
    return [match.group(2) for match in re.finditer(pattern, read(path), re.MULTILINE)]


def set_version(version):
    """Write the version to each file. Return the exit code."""
    if not SEMVER.match(version):
        print("ERROR: %r is not a semantic version, for example 4.16.0." % version, file=sys.stderr)
        return 1
    for path, pattern in FILES:
        text, count = re.subn(pattern, r"\g<1>%s\g<3>" % version, read(path), flags=re.MULTILINE)
        if count != 1:
            print("ERROR: %s has %d version lines, expected 1." % (path, count), file=sys.stderr)
            return 1
        with open(os.path.join(ROOT, path), "w", encoding="utf-8") as target:
            target.write(text)
        print("%s: %s" % (path, version))
    return 0


def check(tag):
    """Print each version. Return 1 when they differ or do not match the tag."""
    found = {}
    for path, pattern in FILES:
        found[path] = versions(path, pattern)
        print("%s: %s" % (path, ", ".join(found[path]) or "not found"))
    expected = found[FILES[0][0]]
    errors = [path for path, values in found.items() if len(values) != 1 or values != expected]
    if errors:
        print("ERROR: the versions differ. Run: python3 tests/release_version.py set <version>", file=sys.stderr)
        return 1
    if tag is not None and [tag] != expected:
        print("ERROR: the tag is %r, but the version is %r." % (tag, expected[0]), file=sys.stderr)
        return 1
    return 0


def main():
    """Parse the arguments and run the subcommand."""
    parser = argparse.ArgumentParser(description="Set or check the collection version.")
    commands = parser.add_subparsers(dest="command", required=True)
    set_parser = commands.add_parser("set", help="write the version to each file")
    set_parser.add_argument("version", help="the new version, for example 4.16.0")
    check_parser = commands.add_parser("check", help="fail when the files have different versions")
    check_parser.add_argument("--tag", help="a release tag that the version must match")
    args = parser.parse_args()
    if args.command == "set":
        return set_version(args.version)
    return check(args.tag)


if __name__ == "__main__":
    sys.exit(main())
