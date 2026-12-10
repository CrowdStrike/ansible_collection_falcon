# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for the eventstream EDA event source.

A FakeSession takes the place of aiohttp.ClientSession. It answers each
request from a list of responses for the method and URL path, and keeps
every call. No request goes to the network.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import asyncio
import importlib.util
import json
import os
import sys
import types
from urllib.parse import parse_qs, urlsplit

import pytest

if sys.version_info < (3, 12):
    pytest.skip("the eventstream event source needs Python 3.12 or later", allow_module_level=True)

aiohttp = pytest.importorskip("aiohttp")

PLUGIN = os.path.join(
    os.path.dirname(__file__), "..", "..", "..", "..", "..", "..",
    "extensions", "eda", "plugins", "event_source", "eventstream.py",
)

API = "https://api.crowdstrike.com"
TOKEN_PATH = API + "/oauth2/token"
LIST_PATH = API + "/sensors/entities/datafeed/v2"
FEED = "https://firehose.example.com/sensors/entities/datafeed/v1/{partition}"
REFRESH = API + "/sensors/entities/datafeed-actions/v1/{partition}"

ARGS = {
    "falcon_client_id": "id",
    "falcon_client_secret": "secret",
    "stream_name": "eda",
}


def _load_plugin():
    # extensions/ is not a Python package, so load the plugin from its path.
    spec = importlib.util.spec_from_file_location("eventstream", os.path.abspath(PLUGIN))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


es = _load_plugin()


def resource(partition=0, token="session-token", interval=1800):
    """Return one stream resource as the stream list returns it."""
    return {
        "dataFeedURL": FEED.format(partition=partition) + "?appId=eda",
        "sessionToken": {"token": token, "expiration": "2026-12-01T00:30:00Z"},
        "refreshActiveSessionURL": REFRESH.format(partition=partition) + "?appId=eda&action_name=refresh_active_stream_session",
        "refreshActiveSessionInterval": interval,
    }


def event(offset, event_type="DetectionSummaryEvent", **data):
    return {
        "metadata": {
            "customerIDString": "0" * 32,
            "offset": offset,
            "eventType": event_type,
            "eventCreationTime": 1764547200000,
            "version": "1.0",
        },
        "event": data or {"Severity": 50},
    }


OPEN = object()  # A feed line that blocks, as an open stream with no new events does.


class FakeContent(object):
    def __init__(self, lines):
        self._lines = list(lines)

    async def readline(self):
        if not self._lines:
            return b""
        line = self._lines.pop(0)
        if line is OPEN:
            self._lines.insert(0, OPEN)
            await asyncio.Event().wait()
        if isinstance(line, dict):
            return (json.dumps(line) + "\r\n").encode()
        return line


class FakeResponse(object):
    def __init__(self, status=200, body=None, lines=(), headers=None):
        self.status = status
        self.headers = headers or {}
        self._body = body
        self.content = FakeContent(lines)
        self.closed = False

    async def json(self, **kwargs):
        return self._body

    def close(self):
        self.closed = True


def token_ok():
    return FakeResponse(body={"access_token": "api-token", "expires_in": 1799})


def stream_list(*resources):
    return FakeResponse(body={"meta": {}, "resources": list(resources)})


def feed(*lines):
    return FakeResponse(lines=lines)


class FakeRequest(object):
    """Awaitable and async context manager, as aiohttp request methods are."""

    def __init__(self, session, method, url, kwargs):
        self._response = session.respond(method, url, kwargs)

    def __await__(self):
        if isinstance(self._response, Exception):
            raise self._response
        yield from []
        return self._response

    async def __aenter__(self):
        if isinstance(self._response, Exception):
            raise self._response
        return self._response

    async def __aexit__(self, *exc):
        return False


class FakeSession(object):
    instances = []

    def __init__(self, routes, headers=None):
        self.routes = {key: list(value) for key, value in routes.items()}
        self.headers = headers or {}
        self.calls = []
        self.closed = False
        FakeSession.instances.append(self)

    def respond(self, method, url, kwargs):
        self.calls.append((method, url, kwargs))
        path = url.split("?")[0]
        queue = self.routes.get((method, path))
        if not queue:
            return AssertionError("unexpected request: %s %s" % (method, path))
        response = queue.pop(0) if len(queue) > 1 else queue[0]
        if kwargs.get("raise_for_status") and response.status >= 400:
            request_info = types.SimpleNamespace(real_url=url, url=url, method=method, headers={})
            return aiohttp.ClientResponseError(request_info, (), status=response.status)
        return response

    def get(self, url, **kwargs):
        return FakeRequest(self, "GET", url, kwargs)

    def post(self, url, **kwargs):
        return FakeRequest(self, "POST", url, kwargs)

    async def close(self):
        self.closed = True

    def urls(self, method, path):
        return [call[1] for call in self.calls if call[0] == method and call[1].split("?")[0] == path]


@pytest.fixture
def fake_session(monkeypatch):
    """Patch aiohttp.ClientSession. Call the fixture with the routes."""
    FakeSession.instances = []
    routes = {}

    def factory(headers=None):
        return FakeSession(routes, headers=headers)

    monkeypatch.setattr(es.aiohttp, "ClientSession", factory)
    monkeypatch.setattr(es, "_STREAM_POLL_INTERVAL", 0.01)
    monkeypatch.setattr(es, "_SESSION_CLOSE_DELAY", 0)
    monkeypatch.setattr(es, "_BACKOFF_INITIAL", 0.01)
    monkeypatch.setattr(es, "_BACKOFF_MAX", 0.02)

    def configure(new_routes):
        routes.clear()
        routes.update(new_routes)
        return FakeSession.instances

    return configure


def routes(*feeds, resources=None, refresh=None):
    """Routes for one stream list with one feed per partition."""
    resources = resources or [resource(p) for p in range(len(feeds))]
    result = {
        ("POST", TOKEN_PATH): [token_ok()],
        ("GET", LIST_PATH): [stream_list(*resources)],
    }
    for partition, responses in enumerate(feeds):
        result[("GET", FEED.format(partition=partition))] = list(responses)
    if refresh is not None:
        result[("POST", REFRESH.format(partition=0))] = list(refresh)
    return result


def query(url):
    return {key: value[0] for key, value in parse_qs(urlsplit(url).query).items()}


async def _drain(queue):
    items = []
    while not queue.empty():
        items.append(queue.get_nowait())
    return items


async def _run_until(args, count, until, timeout=5):
    """Run main() until the queue has count events and until() is true, then cancel it."""
    queue = asyncio.Queue()
    task = asyncio.create_task(es.main(queue, args))

    async def wait():
        while (queue.qsize() < count or not until()) and not task.done():
            await asyncio.sleep(0.01)

    await asyncio.wait_for(wait(), timeout)
    if not task.done():
        task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    return await _drain(queue)


def feed_requests():
    """Return how many feed connections the fake sessions opened."""
    return sum(
        1
        for session in FakeSession.instances
        for method, url, dummy in session.calls
        if method == "GET" and "/datafeed/v1/" in url
    )


def run(args, count=0, opened=0, until=None):
    """Run main().

    A stream does not end any more, so the run stops in one of three ways.
    With count, opened or until it stops when the queue has count events,
    the plugin opened that many feed connections, and until() is true. With
    none of them it runs until main() returns or raises.
    """
    if count or opened or until:
        def ready():
            return feed_requests() >= opened and (until is None or until())

        return asyncio.run(_run_until(args, count, ready))

    async def to_end():
        queue = asyncio.Queue()
        await asyncio.wait_for(es.main(queue, args), 5)
        return await _drain(queue)

    return asyncio.run(to_end())


def test_user_agent_has_collection_version(fake_session):
    sessions = fake_session(routes([feed(OPEN)]))
    run(ARGS, opened=1)
    assert sessions[0].headers == {"User-Agent": "crowdstrike-ansible/eda/" + es.VERSION}


def test_event_is_wrapped_in_falcon_key(fake_session):
    raw = event(7, Severity=70, ComputerName="host-1")
    sessions = fake_session(routes([feed(raw, b"\r\n", OPEN)]))

    events = run(ARGS, count=1)

    assert events == [{"falcon": raw}]
    assert sessions[0].closed


def test_include_event_types_is_a_server_side_filter(fake_session):
    sessions = fake_session(routes([feed(OPEN)]))

    run(dict(ARGS, include_event_types=["DetectionSummaryEvent", "AuthActivityAuditEvent"]), opened=1)

    (url,) = sessions[0].urls("GET", FEED.format(partition=0))
    assert query(url)["eventType"] == "DetectionSummaryEvent,AuthActivityAuditEvent"


def test_no_event_type_filter_by_default(fake_session):
    sessions = fake_session(routes([feed(OPEN)]))
    run(ARGS, opened=1)
    (url,) = sessions[0].urls("GET", FEED.format(partition=0))
    assert "eventType" not in query(url)


def test_exclude_event_types_is_a_client_side_filter(fake_session):
    kept = event(2, "DetectionSummaryEvent")
    sessions = fake_session(routes([feed(event(1, "AuthActivityAuditEvent"), kept, OPEN)]))

    events = run(dict(ARGS, exclude_event_types=["AuthActivityAuditEvent"]), count=1)

    assert events == [{"falcon": kept}]
    (url,) = sessions[0].urls("GET", FEED.format(partition=0))
    assert "eventType" not in query(url)


def test_offset_starts_the_stream_at_the_offset(fake_session):
    sessions = fake_session(routes([feed(OPEN)]))
    run(dict(ARGS, offset=100), opened=1)
    (url,) = sessions[0].urls("GET", FEED.format(partition=0))
    assert query(url) == {"appId": "eda", "offset": "100"}


def test_latest_starts_the_stream_at_the_newest_event(fake_session):
    sessions = fake_session(routes([feed(OPEN)]))
    run(dict(ARGS, latest=True), opened=1)
    (url,) = sessions[0].urls("GET", FEED.format(partition=0))
    assert query(url) == {"appId": "eda", "whence": "2"}


def test_default_starts_the_stream_at_offset_zero(fake_session):
    sessions = fake_session(routes([feed(OPEN)]))
    run(ARGS, opened=1)
    (url,) = sessions[0].urls("GET", FEED.format(partition=0))
    assert query(url) == {"appId": "eda", "offset": "0"}


@pytest.mark.parametrize("offset", [0, 5])
def test_offset_and_latest_are_mutually_exclusive(fake_session, offset):
    sessions = fake_session(routes([feed()]))

    with pytest.raises(ValueError, match="mutually exclusive"):
        run(dict(ARGS, offset=offset, latest=True))

    # The check runs before the HTTP session is made.
    assert sessions == []


def test_bad_falcon_cloud(fake_session):
    sessions = fake_session(routes([feed()]))

    with pytest.raises(ValueError, match="Invalid falcon_cloud: us-9"):
        run(dict(ARGS, falcon_cloud="us-9"))

    assert sessions == []


@pytest.mark.parametrize("cloud, url", [
    ("us-2", "https://api.us-2.crowdstrike.com"),
    ("eu-1", "https://api.eu-1.crowdstrike.com"),
])
def test_falcon_cloud_selects_the_api_url(fake_session, cloud, url):
    sessions = fake_session({("POST", url + "/oauth2/token"): [FakeResponse(body={"errors": []})]})

    with pytest.raises(ValueError):
        run(dict(ARGS, falcon_cloud=cloud))

    assert sessions[0].calls[0][1] == url + "/oauth2/token"


def test_failed_authentication_closes_the_session(fake_session):
    denied = FakeResponse(status=403, body={"errors": [{"code": 403, "message": "access denied, authorization failed"}]})
    sessions = fake_session({("POST", TOKEN_PATH): [denied]})

    with pytest.raises(ValueError, match="Failed to authenticate"):
        run(ARGS)

    assert sessions[0].closed


def test_stream_list_without_resources_closes_the_session(fake_session, caplog):
    sessions = fake_session({("POST", TOKEN_PATH): [token_ok()], ("GET", LIST_PATH): [FakeResponse(body={"errors": [{"message": "no scope"}]})]})

    assert run(ARGS) == []

    assert "no scope" in caplog.text
    assert sessions[0].closed


def test_failed_stream_list_closes_the_session(fake_session):
    failed = FakeResponse(status=403, body={"errors": [{"code": 403, "message": "access denied"}]})
    sessions = fake_session({("POST", TOKEN_PATH): [token_ok()], ("GET", LIST_PATH): [failed]})

    with pytest.raises(ValueError, match=r"Failed to list streams.*\(HTTP 403\): access denied"):
        run(ARGS)

    assert sessions[0].closed
    assert not sessions[0].urls("GET", FEED.format(partition=0))


def test_empty_stream_list_closes_the_session(fake_session):
    sessions = fake_session({("POST", TOKEN_PATH): [token_ok()], ("GET", LIST_PATH): [stream_list()]})
    assert run(ARGS) == []
    assert sessions[0].closed


def test_cancel_closes_the_stream_and_the_session(fake_session):
    response = feed(event(1), OPEN)
    sessions = fake_session(routes([response]))

    events = run(ARGS, count=1)

    assert len(events) == 1
    assert response.closed
    assert sessions[0].closed


def test_close_waits_for_the_connections_to_close(fake_session, monkeypatch):
    # aiohttp does not wait for TLS connections to close, so close() gives
    # them time before the event loop stops.
    sessions = fake_session({})
    monkeypatch.setattr(es, "_SESSION_CLOSE_DELAY", 0.25)
    sleeps = []

    async def fake_sleep(delay):
        sleeps.append((delay, sessions[0].closed))

    monkeypatch.setattr(es.asyncio, "sleep", fake_sleep)

    async def scenario():
        client = es.AIOFalconAPI("id", "secret")
        await client.close()

    asyncio.run(scenario())

    assert sleeps == [(0.25, True)]


def test_all_partitions_are_read_at_the_same_time(fake_session):
    # Each feed stays open after its events, as a live stream does.
    p0 = feed(event(10, partition="0"), OPEN)
    p1 = feed(event(20, partition="1"), event(21, partition="1"), OPEN)
    sessions = fake_session(routes([p0], [p1]))

    events = run(ARGS, count=3)

    assert sorted(e["falcon"]["metadata"]["offset"] for e in events) == [10, 20, 21]
    assert p0.closed and p1.closed
    assert sessions[0].closed


def test_each_partition_keeps_its_own_offset(fake_session):
    p0 = feed(event(10), OPEN)
    p1 = feed(event(20), event(21), OPEN)
    fake_session(routes([p0], [p1]))

    async def scenario():
        falcon = (await es._validate_and_setup_client(ARGS))[0]
        streams = await es._create_streams(falcon, "eda", None, latest=False, include_event_types=[])
        queue = asyncio.Queue()
        task = asyncio.create_task(es._process_events(streams, queue, 0, []))
        while queue.qsize() < 3:
            await asyncio.sleep(0.01)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        await es._cleanup_streams(streams, falcon)
        return {s.partition: s.offset for s in streams}

    assert asyncio.run(scenario()) == {"0": 11, "1": 22}


def test_fatal_error_in_one_partition_stops_all_partitions(fake_session, caplog):
    p0 = feed(event(10), OPEN)
    sessions = fake_session(routes([p0], [FakeResponse(status=403)]))

    with pytest.raises(es.FatalAPIError, match=r"Failed to open stream eda:1 \(HTTP 403\)"):
        run(ARGS)

    assert "Stopping the event source" in caplog.text
    assert p0.closed
    assert sessions[0].closed


def test_token_refresh_before_the_session_expires(fake_session):
    # An interval of 0 makes the session expire at once.
    sessions = fake_session(routes(
        [feed(event(1), OPEN)],
        resources=[resource(0, interval=0)],
        refresh=[FakeResponse(status=200)],
    ))

    events = run(ARGS, count=1, until=lambda: sessions[0].urls("POST", REFRESH.format(partition=0)))

    assert [e["falcon"]["metadata"]["offset"] for e in events] == [1]
    # The session stays expired, so the poll refreshes it again.
    refresh_url = sessions[0].urls("POST", REFRESH.format(partition=0))[0]
    kwargs = [c for c in sessions[0].calls if c[1] == refresh_url][0][2]
    assert kwargs["params"] == {"action_name": "refresh_active_stream_session", "appId": "eda"}
    assert kwargs["headers"]["Authorization"] == "Bearer api-token"
    # A refresh that works keeps the same connection.
    assert len(sessions[0].urls("GET", FEED.format(partition=0))) == 1
    assert len(sessions[0].urls("GET", LIST_PATH)) == 1


def test_token_refresh_on_poll_timeout(fake_session):
    sessions = fake_session(routes(
        [feed(OPEN)],
        resources=[resource(0, interval=0)],
        refresh=[FakeResponse(status=200)],
    ))

    async def scenario():
        task = asyncio.create_task(es.main(asyncio.Queue(), ARGS))
        while not sessions or not sessions[0].urls("POST", REFRESH.format(partition=0)):
            await asyncio.sleep(0.01)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    asyncio.run(asyncio.wait_for(scenario(), 5))
    assert sessions[0].closed


@pytest.mark.parametrize("latest", [False, True])
def test_reconnect_after_404_continues_after_the_last_event(fake_session, latest):
    first = feed(event(5), OPEN)
    second = feed(event(6), OPEN)
    resources = [resource(0, interval=0)]
    renewed = resource(0, token="session-token-2", interval=0)
    sessions = fake_session({
        ("POST", TOKEN_PATH): [token_ok()],
        ("GET", LIST_PATH): [stream_list(*resources), stream_list(renewed)],
        ("GET", FEED.format(partition=0)): [first, second],
        # The first refresh finds an expired session.
        ("POST", REFRESH.format(partition=0)): [FakeResponse(status=404), FakeResponse(status=200)],
    })

    events = run(dict(ARGS, latest=latest), count=2)

    # No event is sent twice, and no event is lost.
    assert [e["falcon"]["metadata"]["offset"] for e in events] == [5, 6]
    feed_calls = [c for c in sessions[0].calls if c[1].split("?")[0] == FEED.format(partition=0)]
    assert query(feed_calls[0][1]) == ({"appId": "eda", "whence": "2"} if latest else {"appId": "eda", "offset": "0"})
    assert query(feed_calls[1][1]) == {"appId": "eda", "offset": "6"}
    assert feed_calls[1][2]["headers"] == {"Authorization": "Token session-token-2"}
    # The old connection is closed before the new stream list, because the
    # API leaves out a partition that has an open connection.
    assert first.closed
    list_index = [i for i, c in enumerate(sessions[0].calls) if c[1].split("?")[0] == LIST_PATH][1]
    assert sessions[0].calls.index(feed_calls[1]) > list_index


def test_reconnect_finds_the_partition_by_its_number(fake_session):
    # A stream list can return the partitions in another order.
    p1_first = feed(event(20), OPEN)
    p1_second = feed(event(21), OPEN)
    resources = [resource(0), resource(1, interval=0)]
    sessions = fake_session({
        ("POST", TOKEN_PATH): [token_ok()],
        ("GET", LIST_PATH): [stream_list(*resources), stream_list(resource(1, token="p1-new", interval=0))],
        ("GET", FEED.format(partition=0)): [feed(OPEN)],
        ("GET", FEED.format(partition=1)): [p1_first, p1_second],
        ("POST", REFRESH.format(partition=1)): [FakeResponse(status=404), FakeResponse(status=200)],
    })

    events = run(ARGS, count=2)

    assert [e["falcon"]["metadata"]["offset"] for e in events] == [20, 21]
    feed_urls = sessions[0].urls("GET", FEED.format(partition=1))
    assert query(feed_urls[1])["offset"] == "21"


def test_reconnect_tries_again_when_the_partition_is_missing(fake_session, caplog):
    # The API can leave a partition out of the list for a moment.
    sessions = fake_session({
        ("POST", TOKEN_PATH): [token_ok()],
        ("GET", LIST_PATH): [stream_list(resource(0, interval=0)), stream_list(), stream_list(resource(0))],
        ("GET", FEED.format(partition=0)): [feed(event(1), OPEN), feed(event(2), OPEN)],
        ("POST", REFRESH.format(partition=0)): [FakeResponse(status=404)],
    })

    events = run(ARGS, count=2)

    assert [e["falcon"]["metadata"]["offset"] for e in events] == [1, 2]
    assert "Partition 0 not found in stream resources (got 0 partitions)" in caplog.text
    assert len(sessions[0].urls("GET", LIST_PATH)) == 3
    assert sessions[0].closed
