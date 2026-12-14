"""Minimal Microsoft Graph client: paging and throttling, nothing else."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from typing import Any

import requests

DEFAULT_ENDPOINT = "https://graph.microsoft.com"


class GraphError(RuntimeError):
    """Raised when Microsoft Graph returns an error the client cannot recover from."""


class GraphClient:
    """Read-only Graph v1.0 client.

    ``token_provider`` is called before each request and must return a bearer
    token string, so short-lived tokens are refreshed by the credential object.
    """

    def __init__(
        self,
        token_provider: Callable[[], str],
        endpoint: str = DEFAULT_ENDPOINT,
        session: requests.Session | None = None,
        max_retries: int = 5,
        timeout: float = 60.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._token_provider = token_provider
        self._base = endpoint.rstrip("/") + "/v1.0"
        self._session = session or requests.Session()
        self._max_retries = max_retries
        self._timeout = timeout
        self._sleep = sleep

    def _get(self, url: str) -> dict[str, Any]:
        for attempt in range(self._max_retries + 1):
            response = self._session.get(
                url,
                headers={
                    "Authorization": f"Bearer {self._token_provider()}",
                    "Accept": "application/json",
                },
                timeout=self._timeout,
            )
            if response.status_code in (429, 503, 504) and attempt < self._max_retries:
                retry_after = response.headers.get("Retry-After")
                try:
                    delay = float(retry_after) if retry_after else 2.0**attempt
                except ValueError:
                    delay = 2.0**attempt
                self._sleep(min(delay, 60.0))
                continue
            if response.status_code >= 400:
                message = _error_message(response)
                if response.status_code == 403:
                    message += (
                        " (the identity needs the Application.Read.All Graph permission; see README 'Permissions')"
                    )
                raise GraphError(f"GET {url} failed with HTTP {response.status_code}: {message}")
            return response.json()
        raise GraphError(f"GET {url} still throttled after {self._max_retries} retries")

    def get_all(self, path: str, params: dict[str, str] | None = None) -> Iterator[dict[str, Any]]:
        """Yield every item of a collection, following @odata.nextLink."""
        url = self._base + path
        if params:
            query = "&".join(f"{key}={value}" for key, value in params.items())
            url = f"{url}?{query}"
        while url:
            page = self._get(url)
            yield from page.get("value", [])
            url = page.get("@odata.nextLink")


def _error_message(response: requests.Response) -> str:
    try:
        error = response.json().get("error", {})
        return f"{error.get('code', 'unknown')}: {error.get('message', '')}".strip()
    except ValueError:
        return response.text[:200]
