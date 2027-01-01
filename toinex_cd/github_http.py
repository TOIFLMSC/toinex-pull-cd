"""Bounded, authenticated reads from GitHub REST and Actions artifact storage."""

from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from email.utils import parsedate_to_datetime
from http.client import HTTPResponse, HTTPSConnection, IncompleteRead
import json
from pathlib import Path
import random
import re
import socket
import ssl
from threading import Lock
import time
from typing import BinaryIO
from urllib.parse import unquote, urlsplit

from .bundle import MAX_BYTES
from .github_app import InstallationTokens


class GitHubError(RuntimeError):
    """Safe to log. Never includes request or response details."""


_API = "api.github.com"
_REPOSITORY = r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*"
_PATH = re.compile(r"/repos/" + _REPOSITORY + r"(?:[/?][!-~]*)?")
_STORAGE = re.compile(
    r"(?:results-receiver\.actions\.githubusercontent\.com"
    r"|productionresultssa[0-9]{1,3}\.blob\.core\.windows\.net)"
)
_JSON_LIMIT = 4 * 1024 * 1024
_CACHE_ENTRIES = 16
_ATTEMPTS = 3
_MAX_WAIT = 60
_Transport = Callable[[str, str, dict[str, str], float], AbstractContextManager[HTTPResponse]]


@contextmanager
def _https(
    host: str, path: str, headers: dict[str, str], timeout: float,
) -> Iterator[HTTPResponse]:
    connection = HTTPSConnection(host, timeout=timeout)
    connection.set_debuglevel(0)
    try:
        connection.request("GET", path, headers=headers)
        with connection.getresponse() as response:
            yield response
    finally:
        connection.close()


def _validate_path(path: str) -> None:
    if type(path) is not str or not _PATH.fullmatch(path):
        raise ValueError("Invalid repository request")
    if "#" in path or "\\" in path or re.search(r"%(?![0-9a-fA-F]{2})", path):
        raise ValueError("Invalid request target")
    for segment in path.partition("?")[0].split("/")[1:]:
        decoded = unquote(segment, errors="strict")
        if not decoded or decoded in (".", "..") or re.search(r"[/\\\x00-\x1f\x7f]", decoded):
            raise ValueError("Invalid request segment")


def _redirect(location: str) -> tuple[str, str]:
    if not re.fullmatch(r"https://[!-~]+", location) or "#" in location or "\\" in location:
        raise ValueError("Invalid artifact location")
    url = urlsplit(location)
    if not _STORAGE.fullmatch(url.netloc) or not url.path.startswith("/") or url.path.startswith("//"):
        raise ValueError("Untrusted artifact location")
    # Preserve the signed target byte for byte. Never reuse the API request.
    return url.netloc, location.removeprefix(f"https://{url.netloc}")


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return fields


def _json(raw: bytes) -> dict | list:
    if len(raw) > _JSON_LIMIT:
        raise ValueError("Oversized JSON")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if not isinstance(data, (dict, list)):
        raise ValueError("Expected a JSON object or array")
    return data


def _retry_deadline(value: str, now: float) -> float:
    if re.fullmatch(r"[0-9]{1,10}", value):
        return now + int(value)
    if len(value) > 128:
        raise ValueError("Invalid retry interval")
    date = parsedate_to_datetime(value)
    if date.tzinfo is None:
        raise ValueError("Missing retry timezone")
    return date.timestamp()


def _copy(response: HTTPResponse, target: BinaryIO, size: int) -> None:
    length = response.getheader("Content-Length")
    if length is not None and (not re.fullmatch(r"[0-9]+", length) or int(length) != size):
        raise ValueError("Unexpected content length")
    if response.getheader("Content-Encoding", "identity").lower() != "identity":
        raise ValueError("Unexpected content encoding")
    remaining = size
    while remaining:
        chunk = response.read(min(64 * 1024, remaining))
        if not chunk and length is not None:
            # Content-Length already matched the expected size. The connection ended early.
            raise IncompleteRead(b"", remaining)
        if not chunk or len(chunk) > remaining:
            raise ValueError("Unexpected artifact size")
        if target.write(chunk) != len(chunk):
            raise ValueError("Incomplete artifact write")
        remaining -= len(chunk)
    if response.read(1):
        raise ValueError("Oversized artifact")


class _Retry(Exception):
    pass


class GitHubHTTP:
    """One serialized REST client per installation and repository."""

    def __init__(
        self,
        tokens: InstallationTokens,
        *,
        transport: _Transport = _https,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        jitter: Callable[[], float] = random.random,
    ):
        self._tokens = tokens
        self._transport = transport
        self._clock = clock
        self._sleep = sleep
        self._jitter = jitter
        self._lock = Lock()
        self._cache: OrderedDict[str, tuple[str, bytes]] = OrderedDict()
        self._blocked_until = 0.0

    def get(self, path: str, *, fresh: bool = False) -> dict | list:
        with self._lock:
            try:
                _validate_path(path)
                if type(fresh) is not bool:
                    raise ValueError("Invalid fresh flag")
                if fresh:
                    self._cache.pop(path, None)
                data = self._request(path, fresh=fresh)
                if data is not None:
                    return data
            except Exception:
                if type(path) is str:
                    self._cache.pop(path, None)
        raise GitHubError("GitHub REST request failed")

    def download(self, repository: str, artifact_id: int, destination: Path, size: int) -> None:
        with self._lock:
            try:
                if type(repository) is not str or not re.fullmatch(_REPOSITORY, repository):
                    raise ValueError("Invalid repository")
                if type(artifact_id) is not int or artifact_id <= 0:
                    raise ValueError("Invalid artifact ID")
                if type(size) is not int or not 0 < size <= MAX_BYTES:
                    raise ValueError("Invalid artifact size")
                path = f"/repos/{repository}/actions/artifacts/{artifact_id}/zip"
                target = destination.open("xb")
                try:
                    with target:
                        self._request(path, target=target, size=size)
                except BaseException:
                    destination.unlink()
                    raise
                return
            except Exception:
                pass
        raise GitHubError("GitHub artifact download failed")

    def _request(
        self, path: str, *, fresh: bool = False, target: BinaryIO | None = None, size: int = 0,
    ) -> dict | list | None:
        refreshed = False
        wait_budget = _MAX_WAIT
        for attempt in range(_ATTEMPTS):
            if self._clock() < self._blocked_until:
                raise ValueError("Rate limit active")
            headers = {
                "Authorization": f"Bearer {self._tokens.token()}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2026-03-10",
                "User-Agent": "toinex-pull-cd",
            }
            cached = self._cache.get(path) if target is None and not fresh else None
            if cached is not None:
                headers["If-None-Match"] = cached[0]
            if target is not None and attempt:
                target.seek(0)
                target.truncate()
            try:
                with self._transport(_API, path, headers, 15) as response:
                    if response.status == 401:
                        self._tokens.invalidate()
                        self._cache.clear()
                        if refreshed:
                            raise ValueError("Authorization rejected")
                        refreshed = True
                        continue
                    redirect_delay = self._check_status(response, attempt)
                    if target is None:
                        return self._read_json(path, response, cached, fresh)
                    if response.status != 302:
                        raise ValueError("Expected artifact redirect")
                    host, location = _redirect(response.getheader("Location"))
                if redirect_delay:
                    wait_budget = self._wait(redirect_delay, wait_budget)
                with self._transport(host, location, {}, 30) as response:
                    self._check_status(response, attempt)
                    if response.status != 200:
                        raise ValueError("Unexpected artifact status")
                    _copy(response, target, size)
                    return None
            except ssl.SSLError:
                raise
            except (_Retry, IncompleteRead, TimeoutError, ConnectionError, socket.gaierror) as error:
                if isinstance(error, socket.gaierror) and error.errno != socket.EAI_AGAIN:
                    raise
                if attempt == _ATTEMPTS - 1:
                    raise
                delay = max(2**attempt + self._jitter(), self._blocked_until - self._clock())
                wait_budget = self._wait(delay, wait_budget)
        raise ValueError("Request attempts exhausted")

    def _wait(self, delay: float, budget: float) -> float:
        if delay > budget:
            raise ValueError("Wait budget exceeded")
        self._sleep(delay)
        return budget - delay

    def _check_status(self, response: HTTPResponse, attempt: int) -> float:
        status = response.status
        retry_after = response.getheader("Retry-After")
        remaining = response.getheader("X-RateLimit-Remaining")
        invalid = remaining is not None and not re.fullmatch(r"[0-9]{1,10}", remaining)
        exhausted = remaining is not None and not invalid and int(remaining) == 0
        transient = status in (403, 429, 500, 502, 503, 504)
        if not transient and not exhausted and not invalid and status != 302:
            return 0
        if status == 403 and not exhausted and not invalid and retry_after is None:
            if b"secondary rate limit" not in response.read(4096).lower():
                raise ValueError("Access denied")
        now = self._clock()
        until = now
        if retry_after is not None:
            try:
                until = _retry_deadline(retry_after, now)
            except (ValueError, OverflowError, OSError):
                invalid = True
        # A redirect's Retry-After applies to the storage request, independently
        # of the reset time for the authenticated API.
        redirect_delay = max(0, until - now) if status == 302 else 0
        if exhausted or invalid:
            reset = response.getheader("X-RateLimit-Reset")
            if reset is not None and re.fullmatch(r"[0-9]{1,10}", reset):
                until = max(until, int(reset) + 1)
            else:
                if reset is not None:
                    invalid = True
                if until <= now:
                    until = now + 60
        elif status in (403, 429) and retry_after is None:
            until = now + 60 * 2**attempt
        # A storage response can extend the API cooldown but cannot shorten it.
        self._blocked_until = max(self._blocked_until, until)
        if invalid:
            raise ValueError("Invalid rate limit headers")
        if transient:
            raise _Retry
        return redirect_delay

    def _read_json(
        self, path: str, response: HTTPResponse, cached: tuple[str, bytes] | None, fresh: bool,
    ) -> dict | list:
        etag = response.getheader("ETag")
        if response.status == 304:
            if cached is None or (etag is not None and etag != cached[0]):
                raise ValueError("Unmatched conditional response")
            self._cache.move_to_end(path)
            return _json(cached[1])
        if response.status != 200:
            raise ValueError("Unexpected REST status")
        raw = response.read(_JSON_LIMIT + 1)
        data = _json(raw)
        self._cache.pop(path, None)
        if not fresh and etag and re.fullmatch(r'(?:W/)?"[!#-~]*"', etag):
            self._cache[path] = (etag, raw)
            if len(self._cache) > _CACHE_ENTRIES:
                self._cache.popitem(last=False)
        return data
