"""Bounded GitHub.com REST transport and in-memory GitHub App authentication."""

import base64
from datetime import datetime
import http.client
import json
import re
import time

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

API_HOST = "api.github.com"
API_VERSION = "2026-03-10"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REQUESTS = 2_000
RUN_SECONDS = 12 * 60
NEXT_LINK = re.compile(r'(?:^|,)\s*<[^<>]+>\s*;\s*rel="next"\s*(?:,|$)')


class GitHubError(Exception):
    """An error whose message contains no GitHub response or credential data."""


class APIError(GitHubError):
    def __init__(self, status):
        super().__init__(f"GitHub returned HTTP {status}.")
        self.status = status


class InvalidResponse(GitHubError):
    """GitHub returned data that cannot be safely used."""


class InstallationUnavailable(GitHubError):
    """Stop using this installation while allowing other installations to run."""


class RunLimit(Exception):
    """Stop the run when another request would exceed a shared limit."""


def as_object(value):
    if not isinstance(value, dict):
        raise InvalidResponse("Unexpected GitHub response object.")
    return value


def as_list(value):
    if not isinstance(value, list):
        raise InvalidResponse("Unexpected GitHub response list.")
    return value


def positive_id(value):
    if type(value) is not int or not 0 < value < 2**63:
        raise GitHubError("Invalid GitHub identifier.")
    return value


def _wire_request(method, path, headers, payload, timeout):
    # Use a direct TLS connection to GitHub. Redirects and proxy environment
    # variables cannot change the destination of an authenticated request.
    connection = http.client.HTTPSConnection(API_HOST, timeout=timeout)
    try:
        connection.request(method, path, body=payload, headers=headers)
        with connection.getresponse() as response:
            limit = MAX_RESPONSE_BYTES if 200 <= response.status < 300 else 16 * 1024
            body = response.read(limit + 1)
            return response.status, response.headers, body
    finally:
        connection.close()


class GitHubAPI:
    def __init__(self, *, send=_wire_request, clock=time.monotonic, sleep=time.sleep,
                 wall_clock=time.time):
        self.send = send
        self.clock = clock
        self.sleep = sleep
        self.wall_clock = wall_clock
        self.deadline = clock() + RUN_SECONDS
        self.requests = 0
        self.next_request = self.next_write = clock()

    def _pause(self, seconds):
        if self.clock() + seconds >= self.deadline:
            raise RunLimit("GitHub scan time budget reached.")
        if seconds > 0:
            self.sleep(seconds)

    def _rate_delay(self, status, headers, body):
        if status not in (403, 429):
            return None
        remaining = headers.get("X-RateLimit-Remaining")
        retry_after = headers.get("Retry-After", "")
        reset = headers.get("X-RateLimit-Reset", "")
        if remaining == "0":
            delay = max(1, int(reset) - self.wall_clock() + 1) if reset.isdecimal() and len(reset) <= 12 else 60
            if retry_after.isdecimal() and len(retry_after) <= 12:
                delay = max(delay, int(retry_after))
            return delay
        if retry_after.isdecimal() and len(retry_after) <= 12:
            return max(1, int(retry_after))
        if status == 429 or any(term in body.lower() for term in
                                (b"secondary rate limit", b"abuse detection", b"rate limit exceeded")):
            return 60
        return None

    def request(self, method, path, token, body=None):
        if not path.startswith("/") or path.startswith("//"):
            raise GitHubError("Invalid GitHub API path.")
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "User-Agent": "ActionReady-Security",
            "X-GitHub-Api-Version": API_VERSION,
        }
        payload = json.dumps(body).encode("ascii") if body is not None else None
        for attempt in range(3):
            if self.requests >= MAX_REQUESTS:
                raise RunLimit("GitHub API request budget reached.")
            now = self.clock()
            earliest = self.next_request if method == "GET" else max(self.next_request, self.next_write)
            self._pause(max(0, earliest - now))
            now = self.clock()
            self.requests += 1
            self.next_request = now + 0.2
            if method != "GET":
                self.next_write = now + 1
            try:
                status, response_headers, data = self.send(
                    method, path, headers, payload, min(10, self.deadline - now),
                )
            except (OSError, http.client.HTTPException):
                if method not in ("GET", "PATCH") or attempt == 2:
                    raise GitHubError("GitHub API connection failed.") from None
                self._pause(2 ** attempt)
                continue
            if 200 <= status < 300:
                if len(data) > MAX_RESPONSE_BYTES:
                    raise InvalidResponse("GitHub response size limit reached.")
                try:
                    parsed = json.loads(data) if data else None
                except (ValueError, RecursionError):
                    raise InvalidResponse("Invalid GitHub JSON response.") from None
                return parsed, response_headers.get("Link", "")
            delay = self._rate_delay(status, response_headers, data)
            if delay is not None:
                delay *= 2 ** attempt
                if attempt == 2 or delay > 60:
                    raise RunLimit("GitHub rate limit reached. Try again after the reset.")
                self._pause(delay)
                continue
            # A timed-out or failed POST might already have written a check.
            if method in ("GET", "PATCH") and status in (408, 500, 502, 503, 504) and attempt < 2:
                self._pause(2 ** attempt)
                continue
            raise APIError(status)

    def pages(self, get, path, *, key=None, limit=20):
        separator = "&" if "?" in path else "?"
        for page in range(1, limit + 1):
            data, links = get(f"{path}{separator}per_page=100&page={page}")
            rows = as_list(as_object(data).get(key) if key else data)
            if len(rows) > 100:
                raise GitHubError("GitHub page exceeds the requested size.")
            yield from rows
            # All paginated endpoints here support numbered pages. Follow the
            # relation with a locally built URL, never the Link target.
            if not NEXT_LINK.search(links):
                return
        raise GitHubError("GitHub pagination limit reached.")


def _base64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


class AppAuth:
    def __init__(self, app_id, private_key, *, clock=time.time):
        self.app_id = positive_id(app_id)
        self.clock = clock
        if len(private_key) > 16 * 1024:
            raise GitHubError("GitHub App private key exceeds the input size limit.")
        try:
            self.key = serialization.load_pem_private_key(private_key.encode("ascii"), password=None)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise GitHubError("Expected an unencrypted GitHub App RSA private key.") from None
        if not isinstance(self.key, rsa.RSAPrivateKey) or not 2048 <= self.key.key_size <= 4096:
            raise GitHubError("Expected a GitHub App RSA key between 2048 and 4096 bits.")
        self._jwt = ""
        self._expires = 0

    def token(self):
        now = int(self.clock())
        if now >= self._expires - 60:
            self._expires = now + 480
            claims = {"iat": now - 60, "exp": self._expires, "iss": str(self.app_id)}
            unsigned = _base64url(b'{"alg":"RS256","typ":"JWT"}') + b"." + _base64url(
                json.dumps(claims, separators=(",", ":")).encode("ascii"),
            )
            signature = self.key.sign(unsigned, padding.PKCS1v15(), hashes.SHA256())
            self._jwt = (unsigned + b"." + _base64url(signature)).decode("ascii")
        return self._jwt


class Installation:
    def __init__(self, api, auth, installation_id, *, publish):
        self.api = api
        self.auth = auth
        self.id = positive_id(installation_id)
        self.permissions = {"contents": "read"}
        if publish:
            self.permissions["checks"] = "write"
        self._token = ""
        self._expires = 0

    def _exchange(self):
        data, _ = self.api.request(
            "POST", f"/app/installations/{self.id}/access_tokens", self.auth.token(),
            {"permissions": self.permissions},
        )
        data = as_object(data)
        token, expiry = data.get("token"), data.get("expires_at")
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_\-.]{1,4096}", token):
            raise GitHubError("Invalid installation token response.")
        try:
            timestamp = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError
            self._expires = timestamp.timestamp()
        except (AttributeError, ValueError, OverflowError):
            raise GitHubError("Invalid installation token expiry.") from None
        if not self.api.wall_clock() < self._expires <= self.api.wall_clock() + 3660:
            raise GitHubError("GitHub returned an installation token with an invalid lifetime.")
        self._token = token
        permissions = as_object(data.get("permissions"))
        effective = {key: value for key, value in permissions.items() if (key, value) != ("metadata", "read")}
        if effective != self.permissions:
            raise GitHubError("GitHub returned unexpected installation token permissions.")

    def _refresh(self):
        try:
            self.close()
            self._exchange()
        except GitHubError as exc:
            raise InstallationUnavailable(f"Installation token exchange failed. {exc}") from None

    def request(self, method, path, body=None):
        if not self._token or self.api.wall_clock() >= self._expires - 60:
            self._refresh()
        try:
            return self.api.request(method, path, self._token, body)
        except APIError as exc:
            if exc.status != 401:
                raise
        # GitHub rejected this credential. A single exchange can recover from
        # expiration or a permission change without reusing the old token.
        self._token = ""
        self._refresh()
        try:
            return self.api.request(method, path, self._token, body)
        except APIError as exc:
            if exc.status == 401:
                self._token = ""
                raise InstallationUnavailable("GitHub rejected a freshly exchanged installation token.") from None
            raise

    def get(self, path):
        return self.request("GET", path)

    def close(self):
        # Best effort. GitHub also expires installation tokens automatically.
        token, self._token = self._token, ""
        if token and self.api.wall_clock() < self._expires:
            try:
                self.api.request("DELETE", "/installation/token", token)
            except APIError as exc:
                if exc.status not in (401, 404):
                    raise
