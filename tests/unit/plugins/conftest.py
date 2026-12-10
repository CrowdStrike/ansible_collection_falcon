# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared fixtures for unit tests of the plugins that call the Falcon API.

The tests do not call the API. A FakeService stands in for the FalconPy
service class and returns responses that tests/unit/record_fixtures.py
recorded from a real tenant and sanitized.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy
import inspect
import json
import os

import pytest

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")


def _load(name):
    with open(os.path.join(FIXTURES_DIR, name + ".json")) as f:
        return json.load(f)


class FakeAuthObject(object):
    token_valid = True


class FakeService(object):
    """A stand-in for a FalconPy service class.

    responses maps a method name to a list of responses. Each call returns
    the next response, and the last one repeats. A call to a method that is
    not in responses raises AssertionError and is kept in unexpected.

    Many plugins catch every exception and turn it into a failed result, so
    the AssertionError alone does not always fail the test. The
    _no_unexpected_api_calls fixture fails every test that has an unexpected
    call, unless the FakeService was made with allow_unexpected=True.

    A dict response with a "method" key (a recorded fixture) must come from
    the method under call. Any other response is also kept in unexpected
    and raises AssertionError.

    override() is keyed as "override:<METHOD> <route>" and command() as
    "command:<operation_id>".

    The FakeService is strict: a call to a method that the real FalconPy
    class does not have raises AssertionError and is kept in unexpected, so a
    misspelled method or a method from a newer FalconPy fails the test. The
    class comes from spec, or from the authenticate() call that returns the
    FakeService (see falcon_api). A plugin that builds more than one class
    through the same patched authenticate() gets one FakeService for all of
    them, so a method of any of those classes is accepted.
    """

    token_value = "fake-token"
    base_url = "https://api.crowdstrike.com"
    # Every FakeService made in the current test. The
    # _no_unexpected_api_calls fixture sets a new list for each test.
    instances = []

    def __init__(self, responses, allow_unexpected=False, spec=None):
        self._responses = {k: list(v) for k, v in responses.items()}
        self.calls = []
        self.unexpected = []
        self.allow_unexpected = allow_unexpected
        self.auth_object = FakeAuthObject()
        self.specs = []
        for cls in spec if isinstance(spec, (list, tuple)) else [spec] if spec else []:
            self.bind(cls)
        FakeService.instances.append(self)

    def bind(self, spec):
        """Add a FalconPy class whose methods this FakeService accepts."""
        if not is_falconpy_class(spec):
            raise TypeError("spec must be a FalconPy service class, not %r" % (spec,))
        if spec not in self.specs:
            self.specs.append(spec)

    def _check_method(self, name):
        """Return an error if no bound FalconPy class has the method name."""
        if not self.specs:
            return "FakeService has no FalconPy class for %s: pass spec= to falcon_api()" % name
        if any(callable(getattr(spec, name, None)) for spec in self.specs):
            return None
        return "%s is not a method of %s in the installed FalconPy" % (
            name,
            "/".join(spec.__name__ for spec in self.specs),
        )

    def _respond(self, name, kwargs, method=None):
        self.calls.append((name, kwargs))
        error = self._check_method(method or name)
        if error:
            self.unexpected.append((name, kwargs))
            raise AssertionError(error)
        if name not in self._responses:
            self.unexpected.append((name, kwargs))
            raise AssertionError("unexpected API call: %s" % name)
        queue = self._responses[name]
        response = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(response, (bytes, Exception)):
            if isinstance(response, Exception):
                raise response
            return response
        # A recorded fixture keeps the method it came from. A response from
        # another method can make a test pass for the wrong reason.
        recorded = response.get("method", name)
        if recorded != name:
            self.unexpected.append((name, kwargs))
            raise AssertionError(
                "response recorded from %s returned for %s" % (recorded, name)
            )
        # Plugins may change the response, so each call gets its own copy.
        result = {k: copy.deepcopy(v) for k, v in response.items() if k != "method"}
        result.setdefault("headers", {})
        return result

    def override(self, method, route, **kwargs):
        return self._respond("override:%s %s" % (method, route), kwargs, method="override")

    def command(self, operation_id, **kwargs):
        return self._respond("command:%s" % operation_id, kwargs, method="command")

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return lambda *args, **kwargs: self._respond(name, kwargs)

    def called(self, name):
        """Return the kwargs of every call to the named method."""
        return [kwargs for method, kwargs in self.calls if method == name]


def is_falconpy_class(obj):
    """Return True for a class from the falconpy package."""
    return inspect.isclass(obj) and (obj.__module__ or "").split(".")[0] == "falconpy"


class FakeClock(object):
    """A stand-in for the time module in a plugin that polls.

    sleep() moves the clock forward and does not wait.
    """

    def __init__(self):
        self.now = 1000.0
        self.sleeps = []

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture(autouse=True)
def _no_unexpected_api_calls(monkeypatch):
    """Fail the test if a FakeService got a call that the test did not give a response for."""
    services = []
    monkeypatch.setattr(FakeService, "instances", services)
    yield
    unexpected = [
        "%s(%s)" % (name, ", ".join(sorted(kwargs)))
        for service in services
        if not service.allow_unexpected
        for name, kwargs in service.unexpected
    ]
    if unexpected:
        pytest.fail("unexpected API call(s): %s" % "; ".join(unexpected), pytrace=False)


@pytest.fixture
def fake_clock(monkeypatch):
    """Return a function that puts a FakeClock in a plugin as its time module."""

    def make(plugin):
        clock = FakeClock()
        monkeypatch.setattr(plugin, "time", clock)
        return clock

    return make


@pytest.fixture
def fixture():
    """Return a function that loads a recorded response by name.

    fixture("host_group/get_one") reads fixtures/host_group/get_one.json.
    """
    return _load


@pytest.fixture
def falcon_api(monkeypatch):
    """Return a function that makes a FakeService and puts it in a plugin.

    falcon_api(plugin, responses) patches plugin.authenticate, which every
    module uses to build its FalconPy client. The patched authenticate()
    gives the FalconPy class of its call to the FakeService, so the
    FakeService accepts only the methods of that class. Pass attr to patch a
    different name, for example a service class that a plugin builds itself.
    When attr names a FalconPy class in the plugin, the FakeService uses that
    class. For any other attr, pass the FalconPy class, or a list of
    classes, as spec.

    Pass allow_unexpected=True only for a test that checks what a plugin
    does when a call raises, and say why in a comment.
    """

    def make(plugin, responses, attr="authenticate", allow_unexpected=False, spec=None):
        service = FakeService(responses, allow_unexpected=allow_unexpected, spec=spec)
        if attr == "authenticate":

            def authenticate(*args, **kwargs):
                # module_utils: authenticate(module, cls); plugin_utils: authenticate(cls, get_option)
                for arg in list(args) + list(kwargs.values()):
                    if is_falconpy_class(arg):
                        service.bind(arg)
                return service

            monkeypatch.setattr(plugin, attr, authenticate)
        else:
            current = getattr(plugin, attr, None)
            if spec is None and is_falconpy_class(current):
                service.bind(current)
            monkeypatch.setattr(
                plugin, attr, lambda *args, **kwargs: service, raising=False
            )
        return service

    return make
