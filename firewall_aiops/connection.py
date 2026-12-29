"""Connection management for firewalls (OPNsense + pfSense).

Thin httpx wrapper with per-target session reuse. Authentication is selected by
the target's :class:`~firewall_aiops.platform.Platform` descriptor:

  * **OPNsense** — the API *key* and *secret* are presented as HTTP Basic auth
    (``key:secret``); resource paths live under ``/api/...``.
  * **pfSense** — the API key is presented in an ``X-API-Key`` header; resource
    paths live under ``/api/v2/...``.

Ops modules never hard-code a path or a payload key: they ask
``conn.platform.path("rules")`` for the concrete URL and ``conn.platform.rows()``
to unwrap a list payload, so the same op works on both firewalls.

All non-2xx responses are translated centrally into ``FirewallApiError`` with a
teaching message — HTTP errors are translated at the connection layer rather
than leaking raw tracebacks. The httpx client is injectable for tests: pass
``client=`` a mock implementing ``request`` / ``close``.
"""

from __future__ import annotations

from typing import Any

import httpx

from firewall_aiops.config import AppConfig, TargetConfig, load_config

_TIMEOUT = 30.0


class FirewallApiError(Exception):
    """A firewall REST API call failed; carries a teaching message + status."""

    def __init__(self, message: str, *, status_code: int | None = None, path: str = "") -> None:
        self.status_code = status_code
        self.path = path
        super().__init__(message)


def _teaching_message(status: int, path: str, body: str, label: str) -> str:
    """Map a non-2xx status to an actionable, teaching error message."""
    snippet = body[:200].strip()
    if status in (401, 403):
        return (
            f"Authentication/authorization failed ({status}) on {label} {path}. "
            f"Check the API credentials (OPNsense: key+secret under System → "
            f"Access → Users → API keys; pfSense: an API key from the REST API "
            f"package) and that the key's account has access. {snippet}"
        )
    if status == 404:
        return (
            f"Resource not found (404) on {label} {path}. Either the id/name is "
            f"stale — list the parent collection first to get a current one — or "
            f"this build does not serve that endpoint at all (pfSense surfaces "
            f"come and go with the pfSense-pkg-RESTAPI version). A collection URL "
            f"with no id in it points at the second case. {snippet}"
        )
    if status == 400:
        return (
            f"Bad request (400) on {label} {path}. The firewall rejected the "
            f"request — check required fields and value formats. {snippet}"
        )
    if status in (500, 502, 503, 504):
        return (
            f"{label} server error ({status}) on {path}. The firewall may be "
            f"busy; retry shortly. {snippet}"
        )
    return f"{label} API error ({status}) on {path}. {snippet}"


class FirewallConnection:
    """A single authenticated session against one OPNsense or pfSense target."""

    def __init__(self, target: TargetConfig, client: Any | None = None) -> None:
        self._target = target
        self._client = client or httpx.Client(
            base_url=target.base_url,
            verify=target.verify_ssl,
            timeout=_TIMEOUT,
            auth=self._build_auth(target),
            headers=self._build_headers(target),
        )

    @staticmethod
    def _build_auth(target: TargetConfig) -> Any | None:
        """OPNsense uses HTTP Basic (key:secret); pfSense uses a header instead."""
        if target.platform_obj.uses_basic_auth:
            return httpx.BasicAuth(target.username, target.secret)
        return None

    @staticmethod
    def _build_headers(target: TargetConfig) -> dict[str, str]:
        # Only ``Accept`` is a safe default. Do NOT set a global
        # ``Content-Type: application/json``: OPNsense json-decodes the request
        # body whenever that header is present, so a bodyless GET (every read)
        # fails with ``400 "Invalid JSON syntax"`` against a real firewall.
        # httpx adds the correct Content-Type per-request when a call passes
        # ``json=`` (i.e. exactly the POST/PUT writes that carry a body).
        headers = {"Accept": "application/json"}
        platform = target.platform_obj
        if not platform.uses_basic_auth:
            headers[platform.api_key_header] = target.secret
        return headers

    @property
    def target(self) -> TargetConfig:
        return self._target

    @property
    def platform(self) -> Any:
        return self._target.platform_obj

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        label = self._target.platform_obj.label
        try:
            resp = self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise FirewallApiError(
                f"Could not reach {label} at {self._target.base_url} "
                f"({method} {path}): {exc}. Check host/port and reachability.",
                path=path,
            ) from exc
        if not (200 <= resp.status_code < 300):
            raise FirewallApiError(
                _teaching_message(resp.status_code, path, resp.text, label),
                status_code=resp.status_code,
                path=path,
            )
        read = method.upper() == "GET"
        if not resp.content and not read:
            return {}
        try:
            data = resp.json() if resp.content else None
        except (ValueError, RecursionError):
            if not read:
                raise httpx.RemoteProtocolError(
                    "Invalid write response. Verify the operation before retrying."
                ) from None
            raise FirewallApiError(
                "Invalid JSON response. Check the API endpoint and any proxy or login page.",
                status_code=resp.status_code, path=path,
            ) from None
        if data is None and read:
            raise FirewallApiError(
                "Expected JSON data, received an empty or null response.",
                status_code=resp.status_code, path=path,
            )
        return data

    def get(self, path: str, **kwargs: Any) -> Any:
        return self._request("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> Any:
        return self._request("POST", path, **kwargs)

    def put(self, path: str, **kwargs: Any) -> Any:
        return self._request("PUT", path, **kwargs)

    def patch(self, path: str, **kwargs: Any) -> Any:
        return self._request("PATCH", path, **kwargs)

    def delete(self, path: str, **kwargs: Any) -> Any:
        return self._request("DELETE", path, **kwargs)

    def close(self) -> None:
        self._client.close()


class ConnectionManager:
    """Manages connections to multiple firewall targets with session reuse."""

    def __init__(self, config: AppConfig) -> None:
        self._config = config
        self._connections: dict[str, FirewallConnection] = {}

    @classmethod
    def from_config(cls, config: AppConfig | None = None) -> ConnectionManager:
        cfg = config or load_config()
        return cls(cfg)

    def connect(self, target_name: str | None = None) -> FirewallConnection:
        target = (
            self._config.get_target(target_name)
            if target_name
            else self._config.default_target
        )
        cached = self._connections.get(target.name)
        if cached is not None:
            return cached
        conn = FirewallConnection(target)
        self._connections[target.name] = conn
        return conn

    def disconnect(self, target_name: str) -> None:
        conn = self._connections.pop(target_name, None)
        if conn is not None:
            conn.close()

    def disconnect_all(self) -> None:
        for name in list(self._connections):
            self.disconnect(name)

    def list_targets(self) -> list[str]:
        return [t.name for t in self._config.targets]

    def list_connected(self) -> list[str]:
        return list(self._connections.keys())
