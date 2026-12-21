#!/usr/bin/env python3
"""HTTP client for the TrendAI Vision One Public API v3.0 (read-only)."""

from __future__ import annotations

import email.utils
import logging
import time
from collections.abc import Iterator, Mapping
from typing import Any
from urllib.parse import urlsplit

import requests

LOGGER = logging.getLogger("agent_trendmicro_visionone")

REGIONS: Mapping[str, str] = {
    "us": "https://api.xdr.trendmicro.com",
    "germany": "https://api.eu.xdr.trendmicro.com",
    "singapore": "https://api.sg.xdr.trendmicro.com",
    "japan": "https://api.xdr.trendmicro.co.jp",
    "australia": "https://api.au.xdr.trendmicro.com",
    "india": "https://api.in.xdr.trendmicro.com",
    "uae": "https://api.mea.xdr.trendmicro.com",
    "uk": "https://api.uk.xdr.trendmicro.com",
    "canada": "https://api.ca.xdr.trendmicro.com",
    "south_africa": "https://api.za.xdr.trendmicro.com",
    "indonesia": "https://api.id.xdr.trendmicro.com",
}

MAX_RETRIES = 3
MAX_RETRY_WAIT = 30.0  # seconds, per single wait
MAX_PAGES = 2000
RETRY_STATUS = {429, 502, 503, 504}
NOT_AVAILABLE_STATUS = {403}
LICENSE_HINT_STATUS = {400, 403}
LICENSE_HINTS = ("licens", "credit", "not entitled", "subscription")


class ApiError(Exception):
    """A request failed (network, HTTP error, invalid JSON)."""


class AuthError(ApiError):
    """HTTP 401: the API key is invalid or expired. Fatal for the whole agent."""


class NotAvailableError(ApiError):
    """HTTP 403/404 or a license error: this data area is not available for the key."""


def _error_text(response: requests.Response) -> str:
    try:
        error = response.json().get("error", {})
        code = error.get("code", "")
        message = error.get("message", "")
        inner = (error.get("innererror") or {}).get("code", "")
        text = " ".join(part for part in (code, inner, message) if part)
    except (ValueError, AttributeError):
        text = response.text[:200]
    return f"HTTP {response.status_code}: {text}".strip()


def _retry_after(response: requests.Response, attempt: int) -> float:
    value = response.headers.get("Retry-After")
    wait: float | None = None
    if value:
        try:
            wait = float(value)
        except ValueError:
            try:
                parsed = email.utils.parsedate_to_datetime(value)
            except (TypeError, ValueError):
                parsed = None
            if parsed is not None:
                wait = parsed.timestamp() - time.time()
    if wait is None:
        wait = 2.0 * 2**attempt
    return max(0.0, min(wait, MAX_RETRY_WAIT))


class VisionOneClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 30.0,
        verify: bool = True,
        proxy: str | None = None,
        sleep=time.sleep,
    ) -> None:
        key = api_key.strip()
        if not key or any(ord(char) < 32 or ord(char) == 127 for char in key):
            raise ValueError("The API key is empty or contains control characters")
        self._key = key
        self.base_url = base_url.rstrip("/")
        self._origin = self._origin_of(self.base_url)
        self.timeout = timeout
        self._sleep = sleep
        self.request_count = 0
        self.session = requests.Session()
        self.session.verify = verify
        self.session.headers.update(
            {
                "Authorization": f"Bearer {self._key}",
                "Content-Type": "application/json;charset=utf-8",
                "Accept": "application/json",
                "User-Agent": "checkmk-agent_trendmicro_visionone",
            }
        )
        if proxy == "NO_PROXY":
            self.session.trust_env = False
            self.session.proxies = {}
        elif proxy:
            self.session.proxies = {"http": proxy, "https": proxy}

    def _redact(self, text: str) -> str:
        return text.replace(self._key, "****")

    @staticmethod
    def _origin_of(url: str) -> tuple[str, str]:
        parts = urlsplit(url)
        return parts.scheme.lower(), parts.netloc.lower()

    def _request(
        self,
        url: str,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> Any:
        for attempt in range(MAX_RETRIES + 1):
            self.request_count += 1
            try:
                response = self.session.get(
                    url, params=params, headers=headers, timeout=self.timeout
                )
            except requests.RequestException as exc:
                # Never include request headers (Authorization) in messages.
                raise ApiError(self._redact(f"{type(exc).__name__}: {exc}")) from None
            LOGGER.debug("GET %s -> %s", response.url, response.status_code)

            if response.status_code in RETRY_STATUS and attempt < MAX_RETRIES:
                wait = _retry_after(response, attempt)
                LOGGER.info("HTTP %s, retry in %.1fs", response.status_code, wait)
                self._sleep(wait)
                continue
            if response.status_code == 401:
                raise AuthError(self._redact(_error_text(response)))
            if response.status_code in NOT_AVAILABLE_STATUS:
                raise NotAvailableError(self._redact(_error_text(response)))
            if response.status_code >= 400:
                text = self._redact(_error_text(response))
                if response.status_code in LICENSE_HINT_STATUS and any(
                    hint in text.lower() for hint in LICENSE_HINTS
                ):
                    raise NotAvailableError(text)
                raise ApiError(text)
            try:
                return response.json()
            except ValueError:
                raise ApiError(f"Invalid JSON from {urlsplit(url).path}") from None
        raise ApiError("Too many retries")  # pragma: no cover

    def get(
        self, path: str, params: Mapping[str, Any] | None = None, filter_: str | None = None
    ) -> Any:
        headers = {"TMV1-Filter": filter_} if filter_ else None
        return self._request(f"{self.base_url}{path}", params, headers)

    def iter_pages(
        self, path: str, params: Mapping[str, Any] | None = None, filter_: str | None = None
    ) -> Iterator[Mapping[str, Any]]:
        """Yield every page, following nextLink (absolute URL) on the same origin only."""
        headers = {"TMV1-Filter": filter_} if filter_ else None
        url: str | None = f"{self.base_url}{path}"
        seen: set[str] = set()
        for _ in range(MAX_PAGES):
            if url is None:
                return
            page = self._request(url, params, headers)
            yield page
            next_link = page.get("nextLink") if isinstance(page, dict) else None
            if not next_link:
                return
            if next_link in seen:
                raise ApiError(f"Pagination loop for {path}")
            if self._origin_of(next_link) != self._origin:
                # Do not send the bearer token to a foreign host.
                raise ApiError(f"nextLink points to a foreign host: {urlsplit(next_link).netloc}")
            seen.add(next_link)
            url, params = next_link, None  # nextLink already carries all query parameters
        raise ApiError(f"More than {MAX_PAGES} pages for {path}")

    def get_items(
        self, path: str, params: Mapping[str, Any] | None = None, filter_: str | None = None
    ) -> list[Mapping[str, Any]]:
        items: list[Mapping[str, Any]] = []
        for page in self.iter_pages(path, params, filter_):
            items.extend(page.get("items") or [])
        return items
