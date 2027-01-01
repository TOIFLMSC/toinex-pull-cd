"""GitHub App authentication for a single trusted repository provider."""

import base64
from collections.abc import Callable
from datetime import datetime
from http.client import HTTPSConnection
import json
import math
import re
from threading import Lock
import time


class InstallationTokenError(RuntimeError):
    """Safe to report without including credentials or GitHub response bodies."""


class RS256Signer:
    """Read the current PEM from a trusted local source only when signing."""

    def __init__(self, load_pem: Callable[[], bytes]):
        self._load_pem = load_pem

    def __call__(self, message: bytes) -> bytes:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        key = serialization.load_pem_private_key(self._load_pem(), password=None)
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
            raise ValueError("Expected an RSA private key of at least 2048 bits")
        return key.sign(message, padding.PKCS1v15(), hashes.SHA256())


_MAX_RESPONSE = 256 * 1024
_REFRESH_MARGIN = 300
_Transport = Callable[[str, dict[str, str], bytes], tuple[int, bytes]]


def _post(path: str, headers: dict[str, str], body: bytes) -> tuple[int, bytes]:
    # A direct connection has no redirect handler or environment proxy.
    connection = HTTPSConnection("api.github.com", timeout=15)
    connection.set_debuglevel(0)
    try:
        connection.request("POST", path, body, headers)
        with connection.getresponse() as response:
            if response.status != 201:
                return response.status, b""
            return response.status, response.read(_MAX_RESPONSE + 1)
    finally:
        connection.close()


def _encode(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return fields


class InstallationTokens:
    """Keep one in-memory token per installation, repository and permission set."""

    def __init__(
        self,
        client_id: str,
        installation_id: int,
        repository_id: int,
        signer: Callable[[bytes], bytes],
        *,
        pull_requests: bool = False,
        clock: Callable[[], float] = time.time,
        transport: _Transport = _post,
    ):
        if type(client_id) is not str or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", client_id):
            raise ValueError("Invalid GitHub App client ID")
        for identifier in (installation_id, repository_id):
            if type(identifier) is not int or identifier <= 0:
                raise ValueError("Expected positive integer GitHub IDs")
        if type(pull_requests) is not bool:
            raise ValueError("pull_requests must be a boolean")

        self._client_id = client_id
        self._path = f"/app/installations/{installation_id}/access_tokens"
        self._repository_id = repository_id
        self._permissions = {"metadata": "read", "contents": "read", "actions": "read"}
        if pull_requests:
            self._permissions["pull_requests"] = "read"
        self._signer = signer
        self._clock = clock
        self._transport = transport
        self._lock = Lock()
        self._cached: tuple[str, float, float] | None = None

    def invalidate(self) -> None:
        """Discard the cached credential, including after a concurrent refresh."""
        with self._lock:
            self._cached = None

    def token(self) -> str:
        """Return a bearer credential to the trusted provider only."""
        with self._lock:
            try:
                now = self._clock()
                if self._cached is not None:
                    token, issued, refresh_at = self._cached
                    if issued <= now < refresh_at:
                        return token
                    self._cached = None
                self._cached = self._issue(now)
                return self._cached[0]
            except Exception:
                self._cached = None
        # Raise outside the handler so even __context__ cannot retain a secret.
        raise InstallationTokenError("GitHub App installation token unavailable")

    def _issue(self, now: float) -> tuple[str, float, float]:
        timestamp = math.floor(now)
        claims = {"iss": self._client_id, "iat": timestamp - 60, "exp": timestamp + 540}
        message = _encode(b'{"alg":"RS256","typ":"JWT"}') + b"." + _encode(
            json.dumps(claims, separators=(",", ":")).encode("ascii")
        )
        signature = self._signer(message)
        if type(signature) is not bytes or not signature:
            raise ValueError("Invalid signature")
        jwt = (message + b"." + _encode(signature)).decode("ascii")
        headers = {
            "Authorization": f"Bearer {jwt}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2026-03-10",
            "User-Agent": "toinex-pull-cd",
        }
        body = json.dumps({
            "repository_ids": [self._repository_id],
            "permissions": self._permissions,
        }).encode("ascii")
        status, raw = self._transport(self._path, headers, body)
        if status != 201 or len(raw) > _MAX_RESPONSE:
            raise ValueError("Token exchange failed")
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
        repositories = result["repositories"]
        if (
            result["permissions"] != self._permissions
            or result["repository_selection"] != "selected"
            or type(repositories) is not list
            or len(repositories) != 1
            or type(repositories[0]["id"]) is not int
            or repositories[0]["id"] != self._repository_id
        ):
            raise ValueError("Unexpected installation scope")
        token = result["token"]
        if not re.fullmatch(r"[A-Za-z0-9._~-]+", token):
            raise ValueError("Invalid bearer credential")
        expires = datetime.fromisoformat(result["expires_at"])
        if expires.tzinfo is None:
            raise ValueError("Missing expiration timezone")
        refresh_at = min(expires.timestamp(), now + 3600) - _REFRESH_MARGIN
        if not now <= self._clock() < refresh_at:
            raise ValueError("Insufficient token lifetime")
        return token, now, refresh_at
