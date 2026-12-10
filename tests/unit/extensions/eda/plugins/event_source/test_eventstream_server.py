# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Reconnect tests for the eventstream EDA event source.

The plugin talks to a local aiohttp server that plays the Falcon API: the
token endpoint, the stream list, the refresh endpoint and the data feed of
each partition. Each endpoint answers from a script of steps, so a test can
close a feed, drop a connection, or answer with 429 or 502. No request goes
to the network, and the test needs no credentials.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import asyncio
import importlib.util
import json
import os
import sys
import time
from urllib.parse import parse_qs

import pytest

if sys.version_info < (3, 12):
    pytest.skip("the eventstream event source needs Python 3.12 or later", allow_module_level=True)

aiohttp = pytest.importorskip("aiohttp")

from aiohttp import web  # noqa: E402
from aiohttp.test_utils import TestServer  # noqa: E402

PLUGIN = os.path.join(
    os.path.dirname(__file__), "..", "..", "..", "..", "..", "..",
    "extensions", "eda", "plugins", "event_source", "eventstream.py",
)

ARGS = {
    "falcon_client_id": "id",
    "falcon_client_secret": "secret",
    "stream_name": "eda",
}


def _load_plugin():
    # extensions/ is not a Python package, so load the plugin from its path.
    spec = importlib.util.spec_from_file_location("eventstream_server", os.path.abspath(PLUGIN))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


es = _load_plugin()


def event(offset, event_type="DetectionSummaryEvent"):
    return {
        "metadata": {"offset": offset, "eventType": event_type, "version": "1.0"},
        "event": {"Severity": 50},
    }


class Step(object):
    """One answer of the fake feed or API endpoint."""

    def __init__(self, status=200, body=None, headers=None, lines=(), end="eof"):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.lines = list(lines)
        # How a feed ends after its lines: "eof" closes it cleanly, "drop"
        # cuts the connection in the middle of the stream, "hold" keeps it open.
        self.end = end


def hold(*lines):
    return Step(lines=lines, end="hold")


def eof(*lines):
    return Step(lines=lines, end="eof")


def drop(*lines):
    return Step(lines=lines, end="drop")


def http_error(status, body=None, headers=None):
    return Step(status=status, body=body, headers=headers)


class FakeFalcon(object):
    """A fake Falcon API. Each endpoint has a script. The last step repeats."""

    def __init__(self, partitions=1, token=None, listing=None, refresh=None, feeds=None):
        self.partitions = partitions
        self.token = token or [Step(body={"access_token": "api-token"})]
        self.listing = listing
        self.refresh = refresh or [Step()]
        self.feeds = feeds or {}
        self.calls = {"token": 0, "list": 0, "refresh": 0}
        self.feed_requests = []  # (partition, query, authorization header)
        self.feed_counter = {}
        self.sessions = 0

    @staticmethod
    def _next(script, index):
        return script[min(index, len(script) - 1)]

    @staticmethod
    def _json(step, default):
        return web.json_response(
            default if step.body is None else step.body,
            status=step.status,
            headers=step.headers,
        )

    async def token_handler(self, request):
        step = self._next(self.token, self.calls["token"])
        self.calls["token"] += 1
        return self._json(step, {})

    async def list_handler(self, request):
        index = self.calls["list"]
        self.calls["list"] += 1
        if self.listing:
            step = self._next(self.listing, index)
            if step.status != 200 or step.body is not None:
                if step.body == "html":
                    return web.Response(status=step.status, text="<html>Bad Gateway</html>",
                                        content_type="text/html", headers=step.headers)
                return self._json(step, {})
        self.sessions += 1
        base = "%s://%s" % (request.scheme, request.host)
        resources = [
            {
                "dataFeedURL": "%s/feed/%d?appId=eda" % (base, partition),
                "sessionToken": {"token": "session-%d" % self.sessions},
                "refreshActiveSessionURL": "%s/sensors/entities/datafeed-actions/v1/%d" % (base, partition),
                "refreshActiveSessionInterval": 1800,
            }
            for partition in range(self.partitions)
        ]
        return web.json_response({"resources": resources})

    async def refresh_handler(self, request):
        step = self._next(self.refresh, self.calls["refresh"])
        self.calls["refresh"] += 1
        return self._json(step, {})

    async def feed_handler(self, request):
        partition = int(request.match_info["partition"])
        index = self.feed_counter.get(partition, 0)
        self.feed_counter[partition] = index + 1
        query = {key: value[0] for key, value in parse_qs(request.query_string).items()}
        self.feed_requests.append((partition, query, request.headers.get("Authorization")))
        step = self._next(self.feeds.get(partition, [hold()]), index)
        if step.status != 200:
            return self._json(step, {})
        response = web.StreamResponse()
        await response.prepare(request)
        for line in step.lines:
            if isinstance(line, dict):
                line = json.dumps(line)
            await response.write(line.encode() + b"\r\n")
        if step.end == "hold":
            # Keep the connection open until the client goes away.
            await asyncio.Event().wait()
        elif step.end == "drop":
            # Closing the transport before the last chunk breaks the stream.
            request.transport.close()
        else:
            await response.write_eof()
        return response

    def app(self):
        app = web.Application()
        app.router.add_post("/oauth2/token", self.token_handler)
        app.router.add_get("/sensors/entities/datafeed/v2", self.list_handler)
        app.router.add_post("/sensors/entities/datafeed-actions/v1/{partition}", self.refresh_handler)
        app.router.add_get("/feed/{partition}", self.feed_handler)
        return app

    def offsets(self, partition):
        """The offset of each feed request of a partition."""
        return [query.get("offset") for part, query, dummy in self.feed_requests if part == partition]


@pytest.fixture(autouse=True)
def fast_backoff(monkeypatch):
    monkeypatch.setattr(es, "_BACKOFF_INITIAL", 0.01)
    monkeypatch.setattr(es, "_BACKOFF_MAX", 0.04)
    monkeypatch.setattr(es, "_SESSION_CLOSE_DELAY", 0)
    monkeypatch.setattr(es, "_STREAM_POLL_INTERVAL", 0.2)


@pytest.fixture
def play(monkeypatch):
    """Return run(falcon, until, args). It runs main() against the fake API.

    The run ends when until(events) is true, when main() ends, or after 10
    seconds. It returns (events, error). error is the exception that main()
    raised, or None when the run was cancelled.
    """

    def run(falcon, until=None, args=None):
        async def scenario():
            async with TestServer(falcon.app()) as server:
                base = "http://%s:%d" % (server.host, server.port)
                monkeypatch.setitem(es.REGIONS, "us-1", base)
                queue = asyncio.Queue()
                task = asyncio.create_task(es.main(queue, dict(ARGS, **(args or {}))))
                events = []
                deadline = time.monotonic() + 10
                while not task.done() and time.monotonic() < deadline:
                    while not queue.empty():
                        events.append(queue.get_nowait())
                    if until and until(events):
                        break
                    await asyncio.sleep(0.01)
                error = None
                if task.done():
                    error = task.exception()
                else:
                    task.cancel()
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
                while not queue.empty():
                    events.append(queue.get_nowait())
                assert time.monotonic() < deadline, "the run did not reach the expected state"
                return events, error

        return asyncio.run(scenario())

    return run


def offsets(events):
    return [e["falcon"]["metadata"]["offset"] for e in events]


def test_eof_reconnects_and_continues_from_the_saved_offset(play):
    falcon = FakeFalcon(feeds={0: [eof(event(5), event(6)), hold(event(7))]})

    events, error = play(falcon, until=lambda e: len(e) == 3)

    assert error is None
    assert offsets(events) == [5, 6, 7]
    # The first request starts at offset 0. The second starts after the last
    # event that the plugin read.
    assert falcon.offsets(0) == ["0", "7"]
    # The reconnect gets a new session token from a new stream list.
    assert falcon.calls["list"] == 2
    assert [auth for dummy_part, dummy_query, auth in falcon.feed_requests] == ["Token session-1", "Token session-2"]


def test_eof_reconnect_with_latest_continues_from_the_saved_offset(play):
    falcon = FakeFalcon(feeds={0: [eof(event(40)), hold(event(41))]})

    events, dummy = play(falcon, args={"latest": True}, until=lambda e: len(e) == 2)

    assert offsets(events) == [40, 41]
    assert [query for dummy_part, query, dummy_auth in falcon.feed_requests] == [
        {"appId": "eda", "whence": "2"},
        {"appId": "eda", "offset": "41"},
    ]


def test_connection_dropped_in_the_middle_of_the_stream(play, caplog):
    falcon = FakeFalcon(feeds={0: [drop(event(1)), hold(event(2))]})

    events, error = play(falcon, until=lambda e: len(e) == 2)

    assert error is None
    assert offsets(events) == [1, 2]
    assert falcon.offsets(0) == ["0", "2"]
    assert "lost its connection" in caplog.text


def test_bad_lines_are_skipped(play, caplog):
    falcon = FakeFalcon(feeds={0: [hold(
        event(1),
        "{this is not json",
        "[1, 2]",
        json.dumps({"event": {}}),
        json.dumps({"metadata": {"offset": "x", "eventType": "A"}}),
        json.dumps({"metadata": {"offset": 3}}),
        event(4),
    )]})

    events, error = play(falcon, until=lambda e: len(e) == 2)

    assert error is None
    assert offsets(events) == [1, 4]
    assert caplog.text.count("Skipping") == 5
    # One connection read all lines, so a bad line does not cause a reconnect.
    assert falcon.offsets(0) == ["0"]


def test_bad_line_does_not_change_the_offset(play):
    falcon = FakeFalcon(feeds={0: [eof(event(8), "{bad"), hold(event(9))]})

    events, dummy = play(falcon, until=lambda e: len(e) == 2)

    assert offsets(events) == [8, 9]
    assert falcon.offsets(0) == ["0", "9"]


def test_rate_limit_on_the_token_endpoint_is_retried(play, caplog):
    falcon = FakeFalcon(
        token=[
            http_error(429, {"errors": [{"message": "rate limit"}]}, {"X-Ratelimit-RetryAfter": "0"}),
            Step(body={"access_token": "api-token"}),
        ],
        feeds={0: [hold(event(1))]},
    )

    events, error = play(falcon, until=lambda e: len(e) == 1)

    assert error is None
    assert offsets(events) == [1]
    assert falcon.calls["token"] == 2
    assert "HTTP 429" in caplog.text


def test_html_error_page_on_the_stream_list_is_retried(play):
    falcon = FakeFalcon(
        listing=[Step(status=502, body="html"), Step(status=503, body="html"), Step()],
        feeds={0: [hold(event(1))]},
    )

    events, error = play(falcon, until=lambda e: len(e) == 1)

    assert error is None
    assert offsets(events) == [1]
    assert falcon.calls["list"] == 3


def test_rate_limit_on_reconnect_is_retried(play):
    # The token endpoint answers 429 for the reconnect after the first feed ends.
    falcon = FakeFalcon(
        token=[Step(body={"access_token": "t"}), Step(body={"access_token": "t"}),
               http_error(429), Step(body={"access_token": "t"})],
        feeds={0: [eof(event(1)), hold(event(2))]},
    )

    events, error = play(falcon, until=lambda e: len(e) == 2)

    assert error is None
    assert offsets(events) == [1, 2]
    assert falcon.offsets(0) == ["0", "2"]


def test_server_error_on_open_is_retried(play):
    falcon = FakeFalcon(feeds={0: [http_error(503), http_error(500), hold(event(1))]})

    events, error = play(falcon, until=lambda e: len(e) == 1)

    assert error is None
    assert offsets(events) == [1]
    assert falcon.offsets(0) == ["0", "0", "0"]


def test_refresh_failure_reconnects_and_continues(play, monkeypatch):
    falcon = FakeFalcon(
        refresh=[http_error(500), Step()],
        feeds={0: [hold(event(3)), hold(event(4))]},
    )

    # A session that is always due makes the plugin refresh on each poll.
    original_init = es.Stream.__init__

    def init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        self.token_expired = lambda: True

    monkeypatch.setattr(es.Stream, "__init__", init)

    events, error = play(falcon, until=lambda e: len(e) >= 2)

    assert error is None
    assert offsets(events)[:2] == [3, 4]
    # The failed refresh made the plugin list the streams again and reopen
    # the feed after the last event.
    assert falcon.calls["list"] >= 2
    assert falcon.offsets(0)[:2] == ["0", "4"]


def test_authentication_failure_stops_the_source(play, caplog):
    falcon = FakeFalcon(token=[http_error(401, {"errors": [{"code": 401, "message": "access denied, invalid bearer token"}]})])

    events, error = play(falcon)

    assert events == []
    assert isinstance(error, es.FatalAPIError)
    assert isinstance(error, ValueError)
    assert "HTTP 401" in str(error)
    assert "access denied, invalid bearer token" in str(error)
    assert "Check credentials/falcon_cloud" in str(error)
    # No retry: one request, and a logged error.
    assert falcon.calls["token"] == 1
    assert "Stopping the event source" in caplog.text


def test_authentication_failure_on_reconnect_stops_the_source(play):
    falcon = FakeFalcon(
        token=[Step(body={"access_token": "t"}), Step(body={"access_token": "t"}), http_error(401)],
        feeds={0: [eof(event(1)), eof()]},
    )

    events, error = play(falcon)

    assert offsets(events) == [1]
    assert isinstance(error, es.FatalAPIError)
    assert "HTTP 401" in str(error)
    assert falcon.calls["token"] == 3


def test_forbidden_on_the_stream_list_stops_the_source(play):
    falcon = FakeFalcon(listing=[http_error(403, {"errors": [{"message": "access denied"}]})])

    dummy, error = play(falcon)

    assert isinstance(error, es.FatalAPIError)
    assert "Failed to list streams" in str(error)
    assert "HTTP 403" in str(error)
    assert falcon.calls["list"] == 1


def test_forbidden_on_open_stops_the_source(play):
    falcon = FakeFalcon(feeds={0: [http_error(403)]})

    dummy, error = play(falcon)

    assert isinstance(error, es.FatalAPIError)
    assert "HTTP 403" in str(error)
    assert len(falcon.feed_requests) == 1


def test_startup_gives_up_after_a_few_attempts(play, monkeypatch):
    monkeypatch.setattr(es, "_STARTUP_ATTEMPTS", 3)
    falcon = FakeFalcon(token=[http_error(503)])

    dummy, error = play(falcon)

    assert isinstance(error, es.TransientAPIError)
    assert "HTTP 503" in str(error)
    assert falcon.calls["token"] == 3


def test_one_partition_failing_does_not_stop_the_other(play):
    falcon = FakeFalcon(
        partitions=2,
        feeds={
            0: [drop(event(1)), http_error(503), drop(event(2)), hold(event(3))],
            1: [hold(event(10), event(11), event(12))],
        },
    )

    events, error = play(falcon, until=lambda e: len(e) == 6)

    assert error is None
    by_partition = {
        "p0": [o for o in offsets(events) if o < 10],
        "p1": [o for o in offsets(events) if o >= 10],
    }
    assert by_partition == {"p0": [1, 2, 3], "p1": [10, 11, 12]}
    # Partition 1 kept its first connection, and each partition has its own offset.
    assert falcon.offsets(1) == ["0"]
    assert falcon.offsets(0) == ["0", "2", "2", "3"]


def test_fatal_error_in_one_partition_stops_the_other(play):
    falcon = FakeFalcon(
        partitions=2,
        token=[Step(body={"access_token": "t"}), Step(body={"access_token": "t"}), http_error(401)],
        feeds={0: [eof(event(1)), eof()], 1: [hold(event(10))]},
    )

    events, error = play(falcon)

    assert isinstance(error, es.FatalAPIError)
    assert 10 in offsets(events)


def test_malformed_stream_list_response_is_retried(play):
    falcon = FakeFalcon(
        listing=[Step(status=200, body=["not", "an", "object"]), Step()],
        feeds={0: [hold(event(1))]},
    )

    events, error = play(falcon, until=lambda e: len(e) == 1)

    assert error is None
    assert falcon.calls["list"] == 2


def test_backoff_doubles_up_to_the_maximum_and_resets_after_an_event(play, monkeypatch):
    sleeps = []
    real_sleep = asyncio.sleep

    async def record_sleep(delay, *args):
        # Ignore the short sleeps of the test loop.
        if delay >= 1:
            sleeps.append(delay)
        await real_sleep(0)

    monkeypatch.setattr(es.asyncio, "sleep", record_sleep)
    monkeypatch.setattr(es, "_BACKOFF_INITIAL", 1.0)
    monkeypatch.setattr(es, "_BACKOFF_MAX", 4.0)
    falcon = FakeFalcon(feeds={0: [
        eof(), eof(), eof(), eof(), eof(event(1)), eof(), hold(event(2)),
    ]})

    events, dummy = play(falcon, until=lambda e: len(e) == 2)

    assert offsets(events) == [1, 2]
    # 1, 2, 4 and the maximum 4 while the stream sends nothing. An event
    # starts the delay at 1 again.
    assert sleeps == [1.0, 2.0, 4.0, 4.0, 1.0, 2.0]


def test_rate_limit_retry_after_sets_the_wait(play, monkeypatch):
    sleeps = []
    real_sleep = asyncio.sleep

    async def record_sleep(delay, *args):
        if delay >= 1:
            sleeps.append(delay)
        await real_sleep(0)

    monkeypatch.setattr(es.asyncio, "sleep", record_sleep)
    falcon = FakeFalcon(
        token=[http_error(429, headers={"X-Ratelimit-RetryAfter": "7"}), Step(body={"access_token": "t"})],
        feeds={0: [hold(event(1))]},
    )

    events, dummy = play(falcon, until=lambda e: len(e) == 1)

    assert offsets(events) == [1]
    # The wait is the header value, not the short test backoff.
    assert sleeps == [7.0]


@pytest.mark.parametrize("headers, expected", [
    ({"X-Ratelimit-RetryAfter": "3"}, 3.0),
    ({"X-Ratelimit-RetryAfter": "100000"}, 120.0),
    ({"X-Ratelimit-RetryAfter": "-5"}, 0.0),
    ({"X-Ratelimit-RetryAfter": "soon"}, None),
    ({"Retry-After": "7"}, 7.0),
    ({}, None),
    (None, None),
])
def test_retry_after_seconds(headers, expected):
    assert es._retry_after(headers) == expected


def test_retry_after_unix_time():
    value = es._retry_after({"X-Ratelimit-RetryAfter": str(int(time.time()) + 30)})
    assert 28 <= value <= 30
    assert es._retry_after({"X-Ratelimit-RetryAfter": str(int(time.time()) + 100000)}) == 120.0
    assert es._retry_after({"X-Ratelimit-RetryAfter": str(int(time.time()) - 100)}) == 0.0


@pytest.mark.parametrize("status, transient", [
    (404, True), (408, True), (409, True), (429, True), (500, True), (502, True), (503, True), (599, True),
    (400, False), (401, False), (403, False), (405, False),
])
def test_transient_statuses(status, transient):
    assert es._is_transient_status(status) is transient
