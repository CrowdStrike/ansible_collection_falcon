# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Check that each plugin works on the oldest FalconPy that it declares.

A module declares its FalconPy floor with
check_falconpy_version(module, minimum_version=...), or gets the default of
that function. Lookup, inventory and connection plugins use
MINIMUM_FALCONPY_VERSION in plugin_utils/falconpy_utils.py. If a plugin calls
a method that is newer than its floor, users on the floor get an
AttributeError instead of the "Upgrade to ..." message.

Commands (run from the collection root):

  floors          Print a JSON list of the floors, for a CI matrix.
  tests VERSION   Print the unit test files of the plugins with that floor.
  check VERSION   With FalconPy VERSION installed, check each plugin with that
                  floor: every method that it calls on a FalconPy object, every
                  command() operation ID and every override() route must exist
                  in the installed FalconPy.

The unit tests of the "tests" command, run on the same FalconPy, are the
second half of the check: their strict FakeService rejects a method that the
installed FalconPy class does not have.

Every command also checks that the "FalconPy >= X" line in the
requirements of a plugin is the same as its floor in the code.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import argparse
import ast
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PLUGIN_DIRS = ("modules", "lookup", "inventory", "connection")
PACKAGE = "ansible_collections.crowdstrike.falcon.plugins."
TESTS_DIR = os.path.join(ROOT, "tests", "unit", "plugins")
# The names of the authenticate helpers that return a FalconPy object.
AUTH_FUNCS = ("authenticate", "_authenticate")
# Parameter names of the helpers that get a FalconPy object as an argument.
SERVICE_PARAMS = ("hosts", "rtr", "admin", "uber")
# Keyword arguments that give a helper the name of a FalconPy method.
METHOD_KEYWORDS = ("search",)
# Attributes of a FalconPy object that are not API methods.
INSTANCE_ATTRS = ("auth_object", "token_value", "base_url", "token_valid", "token_fail_reason")
DOC_FLOOR = re.compile(r"falconpy\s*>=\s*([0-9][0-9.]*)", re.IGNORECASE)


def version_tuple(version):
    return tuple(int(part) for part in version.split("."))


def parse(path):
    with open(path) as f:
        return ast.parse(f.read(), path)


def constants(tree):
    """Return the module-level NAME = "string" assignments."""
    found = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    found[target.id] = node.value.value
    return found


def default_floors():
    """Return the default floors of module_utils and plugin_utils."""
    tree = parse(os.path.join(ROOT, "plugins", "module_utils", "falconpy_utils.py"))
    module_floor = None
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "check_falconpy_version":
            names = [a.arg for a in node.args.args]
            defaults = node.args.defaults
            module_floor = defaults[names.index("minimum_version") - (len(names) - len(defaults))].value
    plugin_floor = constants(parse(os.path.join(ROOT, "plugins", "plugin_utils", "falconpy_utils.py")))[
        "MINIMUM_FALCONPY_VERSION"
    ]
    return module_floor, plugin_floor


class Source(object):
    """One Python file of the collection, with what the floor check needs."""

    def __init__(self, path):
        self.path = path
        self.rel = os.path.relpath(path, ROOT)
        self.tree = parse(path)
        self.consts = constants(self.tree)
        self.falconpy_classes = set()
        self.helpers = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                if node.module == "falconpy":
                    self.falconpy_classes.update(a.name for a in node.names)
                elif node.module.startswith(PACKAGE + "module_utils.") or node.module.startswith(
                    PACKAGE + "plugin_utils."
                ):
                    self.helpers.add(node.module[len(PACKAGE):].replace(".", "/") + ".py")

    def minimum_versions(self):
        """Return the minimum_version values of the check_falconpy_version() calls, or None for the default."""
        found = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "check_falconpy_version":
                value = None
                for kw in node.keywords:
                    if kw.arg == "minimum_version":
                        value = kw.value
                if value is None and len(node.args) > 1:
                    value = node.args[1]
                if value is None:
                    found.append(None)
                elif isinstance(value, ast.Constant):
                    found.append(value.value)
                else:
                    found.append(self.consts[value.id])
        return found

    def doc_floor(self):
        doc = self.consts.get("DOCUMENTATION", "")
        match = DOC_FLOOR.search(doc)
        return match.group(1) if match else None

    def falconpy_names(self):
        """Return the names that hold a FalconPy object in this file.

        A name holds one when it is 'falcon' or starts with 'falcon_', when it
        is assigned from authenticate(), self._authenticate() or a FalconPy
        class, when it is a function parameter in SERVICE_PARAMS, or when it
        is 'self.<attr>' and the code sets it from one of these names.
        """
        names = set(SERVICE_PARAMS)
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and self._makes_service(node.value):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        names.add(target.id)
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name) and self._is_name(node.value, names):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) and getattr(target.value, "id", None) == "self":
                        names.add("self." + target.attr)
        return names

    @staticmethod
    def _is_name(node, names):
        if isinstance(node, ast.Name):
            return node.id in names or node.id == "falcon" or node.id.startswith("falcon_")
        if isinstance(node, ast.Attribute) and getattr(node.value, "id", None) == "self":
            return "self." + node.attr in names
        return False

    def _makes_service(self, call):
        func = call.func
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
        return name in AUTH_FUNCS or name in self.falconpy_classes

    def service_calls(self):
        """Yield (line, method, arguments) for each call of a FalconPy method.

        A reference that is not a call, such as functools.partial(hosts.x),
        counts as a call with no arguments.
        """
        names = self.falconpy_names()
        calls = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                calls[id(node.func)] = [
                    a.value if isinstance(a, ast.Constant) else self.consts.get(a.id) if isinstance(a, ast.Name) else None
                    for a in node.args
                ]
        for node in ast.walk(self.tree):
            # A helper that gets the method name as a string, for example
            # policy_precedence.execute(..., search="query_combined_policies").
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg in METHOD_KEYWORDS and isinstance(kw.value, ast.Constant):
                        yield node.lineno, kw.value.value, []
            if not isinstance(node, ast.Attribute) or node.attr in INSTANCE_ATTRS:
                continue
            owner = node.value
            if self._is_name(owner, names) or (isinstance(owner, ast.Call) and self._makes_service(owner)):
                yield node.lineno, node.attr, calls.get(id(node), [])


def plugins():
    """Return {plugin path: (floor, Source list)} for each plugin that uses FalconPy."""
    module_default, plugin_default = default_floors()
    found = {}
    for kind in PLUGIN_DIRS:
        folder = os.path.join(ROOT, "plugins", kind)
        for name in sorted(os.listdir(folder)):
            if not name.endswith(".py") or name.startswith("_"):
                continue
            src = Source(os.path.join(folder, name))
            sources = [src] + [
                Source(os.path.join(ROOT, "plugins", h))
                for h in sorted(src.helpers)
                if os.path.exists(os.path.join(ROOT, "plugins", h))
            ]
            if not any(s.falconpy_classes for s in sources):
                continue
            versions = [v for s in sources for v in s.minimum_versions()]
            if kind == "modules":
                floors = [v or module_default for v in versions] or [module_default]
            else:
                floors = [plugin_default]
            found[src.rel] = (max(floors, key=version_tuple), sources)
    return found


def check_docs(found):
    errors = []
    for rel, (floor, sources) in sorted(found.items()):
        doc = sources[0].doc_floor()
        if doc and doc != floor:
            errors.append("%s: the documentation requires FalconPy >= %s, but the code checks for %s" % (rel, doc, floor))
    return errors


def test_floors(found):
    """Return {test file: floor}: the highest floor of the plugins that a test imports."""
    module_default, plugin_default = default_floors()
    default = min(module_default, plugin_default, key=version_tuple)
    by_module = {}
    for rel, (floor, _sources) in found.items():
        by_module[rel[len("plugins/"):-3].replace("/", ".")] = floor
    result = {}
    for folder, _dirs, files in os.walk(TESTS_DIR):
        for name in files:
            if not (name.startswith("test_") and name.endswith(".py")):
                continue
            path = os.path.join(folder, name)
            floors = [default]
            for node in ast.walk(parse(path)):
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith(PACKAGE):
                    package = node.module[len(PACKAGE):]
                    for alias in node.names:
                        floors.append(by_module.get(package + "." + alias.name, default))
            result[os.path.relpath(path, ROOT)] = max(floors, key=version_tuple)
    return result


def check_installed(found, version):
    """Check the calls of each plugin with this floor against the installed FalconPy."""
    import falconpy
    from falconpy._endpoint import api_endpoints
    from falconpy._version import _VERSION

    if _VERSION != version:
        return ["FalconPy %s is installed, not %s" % (_VERSION, version)]
    operations = {e[0] for e in api_endpoints}
    routes = {(e[1], e[2]) for e in api_endpoints}
    errors = []
    checked = 0
    for rel, (floor, sources) in sorted(found.items()):
        if floor != version:
            continue
        class_names = set().union(*(s.falconpy_classes for s in sources))
        classes = []
        for class_name in sorted(class_names):
            cls = getattr(falconpy, class_name, None)
            if cls is None:
                errors.append("%s: FalconPy %s has no class %s" % (rel, version, class_name))
            else:
                classes.append(cls)
        for src in sources:
            for line, method, args in src.service_calls():
                checked += 1
                where = "%s:%d (for %s)" % (src.rel, line, rel) if src is not sources[0] else "%s:%d" % (src.rel, line)
                if not any(callable(getattr(cls, method, None)) for cls in classes):
                    errors.append(
                        "%s: %s is not a method of %s in FalconPy %s"
                        % (where, method, "/".join(sorted(class_names)), version)
                    )
                elif method == "command" and args and args[0] not in operations:
                    errors.append("%s: FalconPy %s has no operation %s" % (where, version, args[0]))
                elif method == "override" and len(args) > 1 and (args[0].upper(), args[1]) not in routes:
                    errors.append("%s: FalconPy %s has no route %s %s" % (where, version, args[0], args[1]))
    print("checked %d FalconPy calls of the plugins with floor %s" % (checked, version), file=sys.stderr)
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", maxsplit=1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("floors")
    for name in ("tests", "check"):
        sub.add_parser(name).add_argument("version")
    args = parser.parse_args(argv)

    found = plugins()
    errors = check_docs(found)
    if args.command == "floors":
        print(json.dumps(sorted({floor for floor, _s in found.values()}, key=version_tuple)))
    elif args.command == "tests":
        print(" ".join(sorted(t for t, floor in test_floors(found).items() if floor == args.version)))
    else:
        errors += check_installed(found, args.version)
    for error in errors:
        print("ERROR: " + error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
