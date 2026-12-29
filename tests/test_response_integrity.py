"""Exercise the public read path with real HTTPX response decoding."""

import httpx
import pytest

from firewall_aiops.config import TargetConfig
from firewall_aiops.connection import FirewallApiError, FirewallConnection

PATH = "/api/core/firmware/status"


def _connection(monkeypatch, response, method="GET", path=PATH):
    def handler(request):
        assert request.method == method and request.url.path.endswith(path)
        return response

    target = TargetConfig(name="lab", host="api.test", username="key")
    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://api.test")
    return FirewallConnection(target, client=client)


@pytest.mark.parametrize(
    "status, body",
    [
        (200, b""),
        (204, b""),
        (200, b"   "),
        (200, b"null"),
        (200, b"<html>private-marker</html>"),
        (200, b'{"items":['),
        (200, b"\xff"),
    ],
)
def test_invalid_read_is_not_an_empty_inventory(monkeypatch, status, body):
    conn = _connection(monkeypatch, httpx.Response(status, content=body))
    with pytest.raises(FirewallApiError) as raised:
        conn.get(PATH)
    assert raised.value.status_code == status
    assert raised.value.path == PATH
    assert "private-marker" not in str(raised.value)


def test_valid_json_still_passes_through(monkeypatch):
    payload = {"status": "ok"}
    conn = _connection(monkeypatch, httpx.Response(200, json=payload))
    assert conn.get(PATH) == payload


def test_empty_write_ack_and_unreadable_write_response(monkeypatch):
    from firewall_aiops.mcp_server._shared import tool_errors

    conn = _connection(monkeypatch, httpx.Response(204), "DELETE", "/resource/abc")
    assert conn.delete("/resource/abc") == {}

    # The write was sent. Losing the response is not confirmation either way.
    conn = _connection(
        monkeypatch,
        httpx.Response(200, text="<html>private-marker</html>"),
        "DELETE",
        "/resource/abc",
    )

    @tool_errors()
    def perform():
        return conn.delete("/resource/abc")

    outcome = perform()
    assert outcome["outcomeUnknown"] is True
    assert "private-marker" not in str(outcome)
