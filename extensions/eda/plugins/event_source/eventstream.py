# Copyright (c) 2024, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)
"""CrowdStrike Falcon Event Stream API event source plugin."""

# pylint: disable=too-many-lines

import asyncio
import json
import logging
import re
import time
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping
from http import HTTPStatus
from typing import Any, NoReturn

import aiohttp

DOCUMENTATION = r"""
---
name: eventstream
short_description: Event source plugin for CrowdStrike Falcon Event Stream API
description:
    - This event source plugin connects to the CrowdStrike Falcon Event Stream API and forwards events to EDA
    - Each event has a C(falcon) key with two dicts. C(falcon.metadata) holds the event metadata, for example
      C(eventType) and C(offset). C(falcon.event) holds the event data.
    - In a rule condition, use C(event.falcon.metadata.eventType) or C(event.falcon.event.Severity), for example.
options:
    falcon_client_id:
        description: Client ID for CrowdStrike Falcon API authentication
        required: true
        type: str
    falcon_client_secret:
        description: Client secret for CrowdStrike Falcon API authentication
        required: true
        type: str
    falcon_cloud:
        description: CrowdStrike Falcon cloud region
        default: 'us-1'
        type: str
    stream_name:
        description: Label identifying the connection
        default: 'eda'
        type: str
    offset:
        description:
            - The offset to start streaming from. The stream sends the event at this offset first.
            - The plugin uses the same value for each partition of the stream. Offsets are counted for each
              partition, so set this option only for a stream with one partition.
        required: false
        type: int
    latest:
        description: Start stream at the latest event
        default: false
        type: bool
    delay:
        description: Delay between events in seconds
        default: 0
        type: float
    include_event_types:
        description: List of event types to include
        default: []
        type: list
        elements: str
    exclude_event_types:
        description: List of event types to exclude
        default: []
        type: list
        elements: str
"""

EXAMPLES = r"""
---
- name: Listen for CrowdStrike Falcon detection events
  hosts: localhost
  sources:
    - crowdstrike.falcon.eventstream:
        falcon_client_id: "{{ falcon_client_id }}"
        falcon_client_secret: "{{ falcon_client_secret }}"
        falcon_cloud: us-1
        stream_name: eda
        latest: true
        include_event_types:
          - EppDetectionSummaryEvent
"""

logger = logging.getLogger()

# Region Mapping
REGIONS: dict[str, str] = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "us-3": "https://api.us-3.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
    "us-gov-2": "https://api.us-gov-2.crowdstrike.mil",
}

# Keep this in sync with the version in galaxy.yml. The user agent uses it.
# tests/unit/plugins/module_utils/test_version.py fails if they differ.
VERSION = "4.15.0"

# Maximum seconds to wait for stream data before checking token expiry.
# Ensures timely token refresh even when no events or heartbeats arrive.
_STREAM_POLL_INTERVAL = 30

# Seconds to wait after the HTTP session closes, so that its TLS
# connections can close before the event loop stops.
_SESSION_CLOSE_DELAY = 0.25

# Reconnect delays after a failure, in seconds. The delay doubles up to the
# maximum, and starts again at the initial value after a line arrives.
_BACKOFF_INITIAL = 1.0
_BACKOFF_MAX = 60.0

# The longest wait that a rate limit response can ask for, in seconds.
_RETRY_AFTER_MAX = 120.0

# Attempts to list the streams at startup before the plugin gives up.
_STARTUP_ATTEMPTS = 5

# A retry-after value above this is a Unix time, not a number of seconds.
_EPOCH_MIN = 1_000_000_000


class TransientAPIError(Exception):
    """A failure that can go away, such as a rate limit or a server error."""

    def __init__(
        self: "TransientAPIError",
        message: str,
        retry_after: float | None = None,
    ) -> None:
        """Initialize a new TransientAPIError object.

        Parameters
        ----------
        message: str
            What failed.
        retry_after: float, optional
            Seconds that the API asked the client to wait.

        """
        super().__init__(message)
        self.retry_after = retry_after


class FatalAPIError(ValueError):
    """A failure that a retry does not fix, such as invalid credentials."""


# Errors that end a connection but not the plugin. OSError covers
# TimeoutError and ConnectionResetError.
_TRANSIENT_ERRORS = (TransientAPIError, aiohttp.ClientError, OSError)


def _is_transient_status(status: int) -> bool:
    """Tell whether a retry can fix an HTTP status.

    Parameters
    ----------
    status: int
        The HTTP status code.

    Returns
    -------
    bool
        True for a missing or expired session (404), a timeout (408), a
        conflict (409), a rate limit (429) or a server error (5xx). Invalid
        credentials, a missing scope and a bad request (401, 403, 400) and
        other client errors are not transient.

    """
    return status in (
        HTTPStatus.NOT_FOUND,
        HTTPStatus.REQUEST_TIMEOUT,
        HTTPStatus.CONFLICT,
        HTTPStatus.TOO_MANY_REQUESTS,
        *range(500, 600),
    )


def _retry_after(headers: Mapping[str, str] | None) -> float | None:
    """Read how long the API asks the client to wait.

    Parameters
    ----------
    headers: Mapping[str, str], optional
        The response headers. The value is seconds or a Unix time.

    Returns
    -------
    float | None
        Seconds to wait, at most _RETRY_AFTER_MAX, or None without a valid header.

    """
    if not headers:
        return None
    for name in ("X-Ratelimit-RetryAfter", "Retry-After"):
        try:
            seconds = float(headers[name])
        except (KeyError, TypeError, ValueError):
            continue
        if seconds > _EPOCH_MIN:
            seconds -= time.time()
        return min(max(seconds, 0.0), _RETRY_AFTER_MAX)
    return None


def _raise_api_error(
    status: int,
    message: str,
    hint: str,
    headers: Mapping[str, str] | None,
) -> NoReturn:
    """Raise the error for an HTTP status that the API returned.

    Parameters
    ----------
    status: int
        The HTTP status code.
    message: str
        What failed, with the status.
    hint: str
        Text that ends the message of a fatal error.
    headers: Mapping[str, str], optional
        The response headers.

    Raises
    ------
    TransientAPIError
        For a status that a retry can fix (404, 408, 409, 429 or 5xx).
    FatalAPIError
        For any other status.

    """
    if _is_transient_status(status):
        raise TransientAPIError(message, _retry_after(headers))
    msg = f"{message}. {hint}"
    raise FatalAPIError(msg)


def _error_details(body: object) -> str:
    """Join the messages of an API error response.

    Parameters
    ----------
    body: object
        The decoded JSON body of the response.

    Returns
    -------
    str
        The error messages, or an empty string.

    """
    if not isinstance(body, dict) or not isinstance(body.get("errors"), list):
        return ""
    return "; ".join(
        str(error.get("message", error)) if isinstance(error, dict) else str(error)
        for error in body["errors"]
    )


def _next_backoff(backoff: float) -> float:
    """Double a reconnect delay up to the maximum.

    Parameters
    ----------
    backoff: float
        The current delay in seconds.

    Returns
    -------
    float
        The next delay in seconds.

    """
    return min(backoff * 2, _BACKOFF_MAX)


def _partition_of(stream: dict) -> str:
    """Return the partition number of a stream resource.

    Parameters
    ----------
    stream: dict
        A stream resource from the stream list.

    Returns
    -------
    str
        The partition number from the refresh URL of the stream.

    """
    return re.findall(r"v1/(\d+)", stream["refreshActiveSessionURL"])[0]


class AIOFalconAPI:
    """An asynchronous API client for the CrowdStrike Falcon Event Stream API.

    This client uses the aiohttp library to make asynchronous HTTP requests to
    the Falcon API. It includes methods for authenticating to the API, listing
    available streams, and refreshing a stream.

    Attributes
    ----------
        BASE_URL (str): The base URL for the Falcon API.
        TOKEN_URL (str): The endpoint for obtaining an access token.
        LIST_STREAMS_URL (str): The endpoint for listing available streams.
        REFRESH_STREAM_URL (str): The endpoint for refreshing a stream.
        client_id (str): The client ID for authenticating to the Falcon API.
        client_secret (str): The client secret for authenticating to the Falcon API.
        base_url (str, optional): The base URL for the Falcon API. Defaults to BASE_URL.
        session (aiohttp.ClientSession): The aiohttp client session for making HTTP requests.

    Methods
    -------
        close: Close the aiohttp client session.
        authenticate: Authenticate to the Falcon API and return the access token.
        list_available_streams: List available streams from the Falcon API.
        refresh_stream: Refresh a stream from the Falcon API.

    """

    BASE_URL = "https://api.crowdstrike.com"
    TOKEN_URL = "/oauth2/token"  # noqa: S105
    LIST_STREAMS_URL = "/sensors/entities/datafeed/v2"
    REFRESH_STREAM_URL = "/sensors/entities/datafeed-actions/v1/{partition}"

    def __init__(
        self: "AIOFalconAPI",
        client_id: str,
        client_secret: str,
        base_url: str | None = None,
    ) -> None:
        """Initialize a new AIOFalconAPI object.

        Parameters
        ----------
        client_id: str
            The client ID for authenticating to the Falcon API.
        client_secret: str
            The client secret for authenticating to the Falcon API.
        base_url: str, optional
            The base URL for the Falcon API. Defaults to BASE_URL.

        """
        self.client_id = client_id
        self.client_secret = client_secret
        self.base_url = base_url or self.BASE_URL
        self.session = aiohttp.ClientSession(
            headers={
                "User-Agent": f"crowdstrike-ansible/eda/{VERSION}",
            },
        )

    async def close(self: "AIOFalconAPI") -> None:
        """Close the aiohttp session."""
        await self.session.close()
        # aiohttp does not wait for TLS connections to close. Give them time
        # before the event loop stops, or the sockets stay open.
        await asyncio.sleep(_SESSION_CLOSE_DELAY)

    async def authenticate(self: "AIOFalconAPI") -> str:
        """Authenticate to the CrowdStrike Falcon API and return the access token.

        This method sends a POST request to the Falcon API's authentication endpoint,
        passing the client ID and secret in the request body. If authentication is
        successful, it returns the access token provided by the API.

        Returns
        -------
        str
            The access token provided by the Falcon API.

        Raises
        ------
        FatalAPIError
            If the credentials are not valid, or the API refuses the request.
            A TransientAPIError is raised for a rate limit or a server error.

        """
        url = self.base_url + self.TOKEN_URL
        data = {"client_id": self.client_id, "client_secret": self.client_secret}
        failure = "Failed to authenticate to CrowdStrike Falcon API"
        hint = "Check credentials/falcon_cloud and try again."
        async with self.session.post(url, data=data) as resp:
            result = await self._read_json(resp, failure, hint)
        if not result.get("access_token"):
            msg = f"{failure}. {hint}"
            raise FatalAPIError(msg)
        return result["access_token"]

    @staticmethod
    async def _read_json(
        resp: aiohttp.ClientResponse,
        failure: str,
        hint: str,
    ) -> dict:
        """Check the HTTP status of a response and decode the JSON body.

        Parameters
        ----------
        resp: aiohttp.ClientResponse
            The response of the API.
        failure: str
            Text that starts the error message.
        hint: str
            Text that ends the error message of a fatal error.

        Returns
        -------
        dict
            The decoded JSON body.

        Raises
        ------
        TransientAPIError
            If the body is not JSON. A rate limit (429) or a server error (5xx)
            raises it as well, and 401, 403 or another error status raises a
            FatalAPIError.

        """
        try:
            body = await resp.json(content_type=None)
        except ValueError:
            # A proxy or gateway can answer with an HTML page.
            body = None
        details = _error_details(body)
        message = f"{failure} (HTTP {resp.status})" + (f": {details}" if details else "")
        if resp.status >= HTTPStatus.BAD_REQUEST:
            _raise_api_error(resp.status, message, hint, resp.headers)
        if not isinstance(body, dict):
            msg = f"{failure}: the response is not JSON (HTTP {resp.status})"
            raise TransientAPIError(msg)
        return body

    async def list_available_streams(
        self: "AIOFalconAPI",
        token: str,
        app_id: str,
    ) -> dict:
        """List available streams from Event Stream API.

        This method sends a GET request to the Falcon API's endpoint for listing
        available streams, passing the app_id as a parameter in the request.

        Parameters
        ----------
        token: str
            The access token for the Falcon API.
        app_id: str
            The ID of the app for which to list available streams.

        Returns
        -------
        dict
            The JSON response from the Falcon API, which includes details about
            the available streams.

        """
        params = {"appId": app_id}
        url = self.base_url + self.LIST_STREAMS_URL
        headers = {"Authorization": "Bearer " + token}
        async with self.session.get(url, headers=headers, params=params) as resp:
            return await self._read_json(
                resp,
                "Failed to list streams from CrowdStrike Falcon API",
                "Check the Event Streams read scope, falcon_cloud and credentials.",
            )

    async def refresh_stream(
        self: "AIOFalconAPI",
        token: str,
        partition: str,
        app_id: str,
    ) -> bool:
        """Refresh a stream from Event Stream API.

        This method sends a POST request to the Falcon API's endpoint for refreshing
        a stream, passing the action_name and app_id as parameters in the request.

        Parameters
        ----------
        token: str
            The access token for the Falcon API.
        partition: str
            The partition ID of the stream to refresh.
        app_id: str
            The ID of the app for which to refresh the stream.

        Returns
        -------
        bool
            True if the refresh was successful (i.e., the server responded with
            a status code of 200); False

        """
        ok_response = 200
        params = {
            "action_name": "refresh_active_stream_session",
            "appId": app_id,
        }
        url = self.base_url + self.REFRESH_STREAM_URL.format(partition=partition)
        headers = {
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        }
        async with self.session.post(url, headers=headers, params=params) as resp:
            if resp.status != ok_response:
                logger.warning(
                    "Failed to refresh stream session (HTTP %s)",
                    resp.status,
                )
            return resp.status == ok_response


class Stream:
    """Stream class for the CrowdStrike Falcon Event Stream API."""

    def __init__(  # pylint: disable=too-many-positional-arguments
        self: "Stream",
        client: AIOFalconAPI,
        stream_name: str,
        offset: int | None,
        *,
        latest: bool,
        include_event_types: list[str],
        stream: dict,
    ) -> None:
        """Initialize a new Stream object.

        Parameters
        ----------
        client: AIOFalconAPI
            An instance of the Falcon APIHarness client.
        stream_name: str
            A label identifying the connection.
        offset: int
            The offset to start streaming from.
        latest: bool
            Start stream at the latest event.
        include_event_types: List[str]
            A list of event types to filter on.
        stream: dict
            A dictionary containing the details of the stream.

        """
        logger.info("Initializing Stream: %s", stream_name)
        self.client: AIOFalconAPI = client
        self.session: aiohttp.ClientSession = client.session
        self.stream_name: str = stream_name
        self.data_feed: str = stream["dataFeedURL"]
        self.token: str = stream["sessionToken"]["token"]
        self.refresh_url: str = stream["refreshActiveSessionURL"]
        self.partition: str = _partition_of(stream)
        # The offset of the next event to read. The API sends the event at
        # the offset that the request gives, so a reopen starts after the
        # last event read.
        self.offset: int = offset or 0
        self.latest: bool = latest
        self.include_event_types: list[str] = include_event_types
        self.epoch: int = int(time.time())
        self.refresh_interval: int = int(stream["refreshActiveSessionInterval"])
        self.token_expired: Callable[[], bool] = lambda: (
            (self.refresh_interval) - 60
        ) + self.epoch < int(time.time())
        self.spigot: aiohttp.ClientResponse | None = None
        # Seconds to wait before the next reconnect.
        self.backoff: float = _BACKOFF_INITIAL

    def close_spigot(self: "Stream") -> None:
        """Close the stream connection, if one is open."""
        if self.spigot:
            self.spigot.close()

    async def refresh(self: "Stream") -> bool:
        """Refresh the stream and client token.

        This method authenticates the client, and if authentication is successful,
        it refreshes the active stream session.

        Returns
        -------
        bool
            True if the refresh was successful (i.e., the server responded with a
            status code of 200); False otherwise.

        """
        refreshed: bool = False

        token = await self.client.authenticate()
        refreshed_partition: bool = await self.client.refresh_stream(
            token,
            self.partition,
            self.stream_name,
        )

        if refreshed_partition:
            self.epoch = int(time.time())
            logger.info(
                "Successfully refreshed stream %s:%s",
                self.stream_name,
                self.partition,
            )
            refreshed = True

        return refreshed

    async def reconnect(self: "Stream") -> None:
        """Re-establish an expired stream session.

        Re-authenticates, fetches a fresh stream listing, updates
        session token / data-feed URL / refresh URL, and reopens the
        connection.  Called when a periodic refresh returns HTTP 404,
        indicating the server has expired the session.

        Raises
        ------
        TransientAPIError
            If the stream list does not have the partition. The API can take
            a moment to list a partition again after a connection closes.

        """
        # The API leaves a partition out of the stream list while a
        # connection to it is open, so close the old connection first.
        self.close_spigot()

        token = await self.client.authenticate()
        streams = await self.client.list_available_streams(
            token, self.stream_name,
        )

        resources = streams.get("resources") or []
        stream = next(
            (r for r in resources if _partition_of(r) == self.partition),
            None,
        )
        if stream is None:
            msg = (
                f"Partition {self.partition} not found in stream "
                f"resources (got {len(resources)} partitions)"
            )
            raise TransientAPIError(msg)

        self.data_feed = stream["dataFeedURL"]
        self.token = stream["sessionToken"]["token"]
        self.refresh_url = stream["refreshActiveSessionURL"]
        self.epoch = int(time.time())
        self.refresh_interval = int(stream["refreshActiveSessionInterval"])

        await self.open_stream()

    async def open_stream(self: "Stream") -> aiohttp.ClientResponse:
        """Open a long-lived async HTTP connection to the CrowdStrike Falcon Event Stream.

        Constructs the URL for the event stream using the data feed URL, offset, and
        event type filter. This URL is used to send a GET request to the server. The
        aiohttp.ClientSession is not managed within this function, so the caller must
        ensure that the session is properly closed after usage.

        Returns
        -------
        aiohttp.ClientResponse
            The server's response to the GET request, which is an open streaming
            connection.

        """
        event_type_filter = (
            ""
            if not self.include_event_types
            else f"&eventType={','.join(self.include_event_types)}"
        )
        offset_filter = "&whence=2" if self.latest else f"&offset={self.offset}"

        kwargs = {
            "url": f"{self.data_feed}{offset_filter}{event_type_filter}",
            "headers": {
                "Authorization": f"Token {self.token}",
            },
            "raise_for_status": True,
            "timeout": aiohttp.ClientTimeout(total=None),
        }

        try:
            self.spigot = await self.session.get(**kwargs)
        except aiohttp.ClientResponseError as error:
            msg = (
                f"Failed to open stream {self.stream_name}:{self.partition} "
                f"(HTTP {error.status})"
            )
            hint = "Check the Event Streams read scope and credentials."
            _raise_api_error(error.status, msg, hint, error.headers)
        logger.info(
            "Successfully opened stream %s:%s",
            self.stream_name,
            self.partition,
        )
        logger.debug("Stream URL: %s", kwargs["url"])
        return self.spigot

    async def _keep_alive(self: "Stream") -> None:
        """Refresh the session when it is near expiry, or reconnect if the refresh fails."""
        if self.token_expired():
            refresh = await self.refresh()
            if not refresh:
                logger.warning(
                    "Stream session expired, reconnecting...",
                )
                await self.reconnect()

    async def stream_events(
        self: "Stream",
        exclude_event_types: list[str],
    ) -> AsyncGenerator[dict[str, Any], None]:
        """Asynchronously generate events from the CrowdStrike Falcon Event Stream API.

        This method opens a stream to the Falcon API, iterates over the lines in the
        stream, and decodes and yields each event. It refreshes the session before it
        expires. When the connection ends or fails for a reason that can go away, it
        waits, gets a new stream session and continues after the last event it read.
        The delay doubles after each failure up to a maximum, and starts again after
        the stream sends an event.

        Parameters
        ----------
        exclude_event_types: list[str]
            A list of event types to be excluded from the stream.

        Yields
        ------
        dict[str, Any]
            A dictionary with the raw event from the Falcon API in the falcon key.

        """
        renew = False
        while True:
            try:
                if renew:
                    await self.reconnect()
                else:
                    await self.open_stream()
                async for event in self._read_events(exclude_event_types):
                    yield event
                reason = "the server closed the connection"
                delay = self.backoff
            except _TRANSIENT_ERRORS as error:
                reason = f"{type(error).__name__}: {error}" if str(error) else type(error).__name__
                delay = max(self.backoff, getattr(error, "retry_after", None) or 0)
            logger.warning(
                "Stream %s:%s lost its connection (%s). Reconnecting in %g seconds.",
                self.stream_name,
                self.partition,
                reason,
                delay,
            )
            self.close_spigot()
            self.backoff = _next_backoff(self.backoff)
            await asyncio.sleep(delay)
            renew = True

    async def _read_events(
        self: "Stream",
        exclude_event_types: list[str],
    ) -> AsyncGenerator[dict[str, Any], None]:
        """Read the open connection until the server closes it.

        Parameters
        ----------
        exclude_event_types: list[str]
            A list of event types to be excluded from the stream.

        Yields
        ------
        dict[str, Any]
            A dictionary with the raw event from the Falcon API in the falcon key.

        """
        # Poll for data with a timeout so token refresh is never starved
        while True:
            try:
                line = await asyncio.wait_for(
                    self.spigot.content.readline(),
                    timeout=_STREAM_POLL_INTERVAL,
                )
            except TimeoutError:
                # No data arrived — check if a token refresh is needed
                await self._keep_alive()
                continue

            # EOF — server closed the connection
            if not line:
                return

            decoded_line = line.decode(errors="replace").rstrip()
            if decoded_line:
                json_event = self._parse_event(decoded_line)
                if json_event is not None:
                    self.backoff = _BACKOFF_INITIAL
                    event_type = json_event["metadata"]["eventType"]
                    self.offset = json_event["metadata"]["offset"] + 1
                    # A reconnect must continue from the offset, not jump to
                    # the newest event and lose the events in between.
                    self.latest = False
                    if self.is_valid_event(event_type, exclude_event_types):
                        yield {"falcon": json_event}

            # Check after every received line as well
            await self._keep_alive()

    def _parse_event(self: "Stream", line: str) -> dict[str, Any] | None:
        """Decode a line of the stream.

        Parameters
        ----------
        line: str
            One line that the stream sent.

        Returns
        -------
        dict[str, Any] | None
            The event, or None if the line is not an event. The plugin logs a
            warning and skips such a line.

        """
        try:
            json_event = json.loads(line)
            metadata = json_event["metadata"]
            offset = metadata["offset"]
            event_type = metadata["eventType"]
        except (ValueError, KeyError, TypeError):
            logger.warning(
                "Skipping a line of stream %s:%s that is not an event: %.200s",
                self.stream_name,
                self.partition,
                line,
            )
            return None
        if not isinstance(offset, int) or not isinstance(event_type, str):
            logger.warning(
                "Skipping an event of stream %s:%s with an invalid offset or eventType: %.200s",
                self.stream_name,
                self.partition,
                line,
            )
            return None
        return json_event

    def is_valid_event(
        self: "Stream",
        event_type: str,
        exclude_event_types: list[str],
    ) -> bool:
        """Check if a given event type is valid or not.

        Parameters
        ----------
        event_type: str
            The type of the event to be checked.
        exclude_event_types: list[str]
            A list of event types to be excluded.

        Returns
        -------
        bool
            Returns True if the event_type is not in the exclude_event_types list,
            otherwise returns False.

        """
        return event_type not in exclude_event_types


async def _validate_and_setup_client(
    args: dict[str, Any],
) -> tuple[AIOFalconAPI, str, int | None, bool, float, list[str], list[str]]:
    """Validate arguments and setup falcon client.

    Parameters
    ----------
    args : dict[str, Any]
        The event_source arguments

    Returns
    -------
    tuple
        (falcon_client, stream_name, offset, latest, delay, include_event_types, exclude_event_types)

    Raises
    ------
    ValueError
        If a argument is invalid

    """
    falcon_client_id: str = str(args.get("falcon_client_id"))
    falcon_client_secret: str = str(args.get("falcon_client_secret"))
    falcon_cloud: str = str(args.get("falcon_cloud", "us-1"))
    stream_name: str = str(args.get("stream_name", "eda")).lower()
    offset: int | None = args.get("offset")
    latest: bool = bool(args.get("latest", False))
    delay: float = float(args.get("delay", 0))
    include_event_types: list[str] = list(args.get("include_event_types", []))
    exclude_event_types: list[str] = list(args.get("exclude_event_types", []))

    if falcon_cloud not in REGIONS:
        msg = f"Invalid falcon_cloud: {falcon_cloud}, must be one of {list(REGIONS.keys())}"
        raise ValueError(msg)

    # Offset and latest are mutually exclusive. offset 0 is a valid offset.
    if offset is not None and latest:
        msg = "'offset' and 'latest' are mutually exclusive parameters."
        raise ValueError(msg)

    falcon = AIOFalconAPI(
        client_id=falcon_client_id,
        client_secret=falcon_client_secret,
        base_url=REGIONS[falcon_cloud],
    )

    return (
        falcon,
        stream_name,
        offset,
        latest,
        delay,
        include_event_types,
        exclude_event_types,
    )


async def _retry_at_startup(operation: Callable[[], Awaitable[dict]]) -> dict:
    """Run an API call and retry it a few times if the failure can go away.

    Parameters
    ----------
    operation: Callable[[], Awaitable[dict]]
        The call to run.

    Returns
    -------
    dict
        The result of the call.

    """
    backoff = _BACKOFF_INITIAL
    for attempt in range(1, _STARTUP_ATTEMPTS):
        try:
            return await operation()
        except _TRANSIENT_ERRORS as error:
            delay = max(backoff, getattr(error, "retry_after", None) or 0)
            logger.warning(
                "Could not start the stream (%s). Trying again in %g seconds (attempt %d of %d).",
                error,
                delay,
                attempt,
                _STARTUP_ATTEMPTS,
            )
            await asyncio.sleep(delay)
            backoff = _next_backoff(backoff)
    # The last attempt raises its error.
    return await operation()


async def _create_streams(
    falcon: AIOFalconAPI,
    stream_name: str,
    offset: int | None,
    *,
    latest: bool,
    include_event_types: list[str],
) -> list[Stream] | None:
    """Create stream objects from available streams.

    Parameters
    ----------
    falcon : AIOFalconAPI
        The falcon API client
    stream_name : str
        Name of the stream
    offset : int | None
        Stream offset
    latest : bool
        Whether to use latest events
    include_event_types : list[str]
        Event types to include

    Returns
    -------
    list[Stream] | None
        List of stream objects, or None if no streams available

    """
    async def list_streams() -> dict:
        token = await falcon.authenticate()
        return await falcon.list_available_streams(token, stream_name)

    available_streams = await _retry_at_startup(list_streams)

    if "resources" not in available_streams:
        errors = available_streams.get("errors", [])
        error_details = "; ".join(
            e.get("message", str(e)) for e in errors
        ) if errors else "unknown error"
        logger.error(
            "Failed to list streams from CrowdStrike API: %s. "
            "Check your falcon_cloud region and credentials.",
            error_details,
        )
        return None

    if not available_streams["resources"]:
        logger.info(
            "Unable to open stream, no streams available. "
            "Ensure you are using a unique stream_name.",
        )
        return None

    if offset is not None and len(available_streams["resources"]) > 1:
        logger.warning(
            "The stream has %d partitions. Each partition starts at offset %d, "
            "but offsets are counted for each partition.",
            len(available_streams["resources"]),
            offset,
        )

    streams: list[Stream] = [
        Stream(
            falcon,
            stream_name,
            offset=offset,
            latest=latest,
            include_event_types=include_event_types,
            stream=stream,
        )
        for stream in available_streams["resources"]
    ]
    return streams


async def _forward_events(
    stream: Stream,
    queue: asyncio.Queue,
    delay: float,
    exclude_event_types: list[str],
) -> None:
    """Put the events of one stream partition on the queue.

    Parameters
    ----------
    stream : Stream
        The stream partition to read
    queue : asyncio.Queue
        The queue to send events to
    delay : float
        Delay between events
    exclude_event_types : list[str]
        Event types to exclude

    """
    async for event in stream.stream_events(exclude_event_types):
        await queue.put(event)
        await asyncio.sleep(delay)


async def _process_events(
    streams: list[Stream],
    queue: asyncio.Queue,
    delay: float,
    exclude_event_types: list[str],
) -> None:
    """Process events from streams.

    Each partition has its own task, because the connection of a partition
    stays open and sends events until the server closes it. A partition
    reconnects by itself after a failure that can go away, so the others keep
    running. The tasks end only when this task is cancelled, or when a
    partition has an error that a retry does not fix. That error stops all
    partitions and this function raises it.

    Parameters
    ----------
    streams : list[Stream]
        List of stream objects to process
    queue : asyncio.Queue
        The queue to send events to
    delay : float
        Delay between events
    exclude_event_types : list[str]
        Event types to exclude

    """
    tasks = [
        asyncio.create_task(
            _forward_events(stream, queue, delay, exclude_event_types),
            name=f"eventstream-{stream.stream_name}-{stream.partition}",
        )
        for stream in streams
    ]
    try:
        done = (await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION))[0]
    finally:
        # Stop the other partitions when one fails, or when this task is cancelled.
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    failed = [task for task in done if not task.cancelled() and task.exception()]
    for task in failed:
        error = task.exception()
        if not isinstance(error, FatalAPIError):
            logger.error("Uncaught Plugin Task Error.", exc_info=error)
    if failed:
        # result() raises the error of the first failed partition.
        failed[0].result()


async def _cleanup_streams(streams: list[Stream], falcon: AIOFalconAPI) -> None:
    """Clean up streams and falcon client.

    Parameters
    ----------
    streams : list[Stream]
        List of stream objects to clean up
    falcon : AIOFalconAPI
        Falcon API client to close

    """
    logger.info("Plugin Task Finished..cleaning up")
    # Close the stream and API session outside the loop
    for stream in streams:
        if stream.spigot:
            stream.spigot.close()
    await falcon.close()


# pylint: disable=too-many-locals
async def main(queue: asyncio.Queue, args: dict[str, Any]) -> None:
    """Entrypoint for the eventstream event_source plugin.

    Parameters
    ----------
    queue: asyncio.Queue
        The queue to send events to
    args: dict[str, Any]
        The event_source arguments

    Raises
    ------
    FatalAPIError
        If the credentials are not valid or the API refuses a request.

    """
    (
        falcon,
        stream_name,
        offset,
        latest,
        delay,
        include_event_types,
        exclude_event_types,
    ) = await _validate_and_setup_client(args)

    streams: list[Stream] = []
    # Close the HTTP session on every path, also when authentication fails.
    try:
        streams = await _create_streams(
            falcon,
            stream_name,
            offset,
            latest=latest,
            include_event_types=include_event_types,
        ) or []
        if streams:
            await _process_events(streams, queue, delay, exclude_event_types)
    except FatalAPIError:
        # A retry does not fix this error, so stop the source.
        logger.exception("Stopping the event source.")
        raise
    finally:
        await _cleanup_streams(streams, falcon)


if __name__ == "__main__":

    class MockQueue:
        """Mock Queue for testing purposes."""

        async def put(self: "MockQueue", event: dict) -> None:
            """Print the event.

            Parameters
            ----------
            event: dict
                The event to be printed.

            """
            print(event)  # noqa: T201

    mock_arguments = {}
    asyncio.run(main(MockQueue(), mock_arguments))
