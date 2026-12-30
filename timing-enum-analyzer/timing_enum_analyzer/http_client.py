"""
HTTP client responsible for sending a single login attempt and precisely
measuring the end-to-end response time.
"""

import re
import time
from dataclasses import dataclass
from typing import Optional

import httpx

from .config import TargetConfig


@dataclass
class LoginAttemptResult:
    username: str
    elapsed_ms: float
    status_code: int
    response_length: int
    error: Optional[str] = None


class LoginClient:
    def __init__(self, target: TargetConfig):
        self.target = target
        self._client = httpx.Client(
            verify=target.verify_tls,
            timeout=target.timeout,
            proxy=target.proxy,
            cookies=target.cookies,
            follow_redirects=True,
        )

    def close(self):
        self._client.close()

    def _fetch_csrf_token(self) -> Optional[str]:
        """Optionally fetch a CSRF token before the login attempt."""
        if not self.target.csrf_url or not self.target.csrf_regex:
            return None
        resp = self._client.get(self.target.csrf_url, headers=self.target.headers)
        match = re.search(self.target.csrf_regex, resp.text)
        return match.group(1) if match else None

    def attempt_login(self, username: str, password: Optional[str] = None) -> LoginAttemptResult:
        """
        Perform a single login attempt and measure the wall-clock time
        for the full round trip. Returns a LoginAttemptResult.
        """
        password = password if password is not None else self.target.fixed_password

        payload = {
            self.target.username_field: username,
            self.target.password_field: password,
            **self.target.extra_fields,
        }

        csrf_token = None
        try:
            csrf_token = self._fetch_csrf_token()
        except httpx.HTTPError as exc:
            return LoginAttemptResult(username, 0.0, 0, 0, error=f"csrf_fetch_failed: {exc}")

        if csrf_token and self.target.csrf_field:
            payload[self.target.csrf_field] = csrf_token

        start = time.perf_counter()
        try:
            if self.target.method.upper() == "GET":
                resp = self._client.get(self.target.url, params=payload, headers=self.target.headers)
            else:
                resp = self._client.post(self.target.url, data=payload, headers=self.target.headers)
        except httpx.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return LoginAttemptResult(username, elapsed_ms, 0, 0, error=str(exc))

        elapsed_ms = (time.perf_counter() - start) * 1000

        return LoginAttemptResult(
            username=username,
            elapsed_ms=elapsed_ms,
            status_code=resp.status_code,
            response_length=len(resp.content),
        )
