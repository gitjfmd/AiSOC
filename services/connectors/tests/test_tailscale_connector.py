"""Tests for the Tailscale configuration-audit connector.

The regression this pins is the endpoint and the event shape.

The connector used to call ``GET /tailnet/{tailnet}/audit``. There is no
such endpoint in the Tailscale API v2 — the OpenAPI spec at
``https://api.tailscale.com/api/v2?spec`` lists
``/tailnet/{tailnet}/logging/configuration`` (operationId
``listConfigurationAuditLogs``, scope ``logs:configuration:read``) and
nothing else for audit logs. Asking for ``/audit`` returns a bare
``404 page not found``, so every poll failed with
``tailscale.audit_failed body=404 page not found`` and the connector
produced zero events, forever, with ``health_status: healthy``.

The shape is the second half of it: the real endpoint reports an
UPPERCASE ``action`` (CREATE / UPDATE / DELETE / DISABLE / LOGIN /
APPROVE / REVOKE) and a ``target.type`` (OAUTH_ACCESS_TOKEN / NODE /
API_KEY / USER / POLICY). The severity sets were written against
lowercase ``acl:update`` / ``device:approve`` strings that never appear
in the response, so every event would have classified as "info" even
once the path was right.

Both were measured against api.tailscale.com on 2026-12-06: a 5-day
window returned 1886 events whose action tally was CREATE 1875, UPDATE
6, DELETE 1, DISABLE 1, LOGIN 1, APPROVE 1, REVOKE 1.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.connectors.tailscale import TailscaleConnector


def _log(
    *,
    action: str,
    target_type: str,
    target_name: str = "thing",
    target_id: str = "abc123CNTRL",
    actor: str = "alice@example.com",
    event_time: str = "2026-12-06T07:37:09.286173852Z",
) -> dict[str, Any]:
    """One configuration-audit-log entry, in the real API's shape."""
    return {
        "eventTime": event_time,
        "type": "CONFIG",
        "eventGroupID": "grp-123",
        "origin": "ADMIN_CONSOLE",
        "actor": {
            "id": "uVQboAiGLx11CNTRL",
            "type": "USER",
            "loginName": actor,
            "displayName": "alice",
        },
        "target": {"id": target_id, "name": target_name, "type": target_type},
        "action": action,
    }


def _connector() -> TailscaleConnector:
    return TailscaleConnector(
        tailnet="tail002895.ts.net",
        api_key="tskey-api-test",
    )


# ── the endpoint ─────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_fetch_alerts_calls_the_real_audit_endpoint() -> None:
    """The URL must be /logging/configuration with start + end.

    Both query parameters are REQUIRED by the API; ``startTime`` was the
    old (wrong) name and the old cursor parameter does not exist.
    """
    captured: dict[str, Any] = {}

    def handler(url: str, **kwargs: Any) -> httpx.Response:
        # The connector calls client.get(url, headers=..., params=...), so
        # the query arrives in the params kwarg, not in the URL.
        captured["url"] = url
        captured["params"] = dict(kwargs.get("params") or {})
        return httpx.Response(200, json={"version": "1.1", "tailnetId": "x", "logs": []})

    with patch.object(httpx.AsyncClient, "get", new=AsyncMock(side_effect=handler)):
        await _connector().fetch_alerts(since_seconds=300)

    url = captured["url"]
    assert "/tailnet/tail002895.ts.net/logging/configuration" in url
    assert "/audit" not in url
    assert "startTime" not in url
    assert "cursor" not in captured["params"]
    # Both bounds are required and must be RFC-3339.
    assert "start" in captured["params"]
    assert "end" in captured["params"]
    assert captured["params"]["start"].endswith("Z")
    assert captured["params"]["end"].endswith("Z")


@pytest.mark.asyncio
async def test_fetch_alerts_reads_the_logs_key() -> None:
    """The response carries the events under "logs", not "auditLogs"."""
    body = {"version": "1.1", "tailnetId": "x", "logs": [_log(action="APPROVE", target_type="NODE")]}

    with patch.object(httpx.AsyncClient, "get", new=AsyncMock(return_value=httpx.Response(200, json=body))):
        events = await _connector().fetch_alerts(since_seconds=300)

    assert len(events) == 1
    assert events[0]["event_type"] == "tailscale.approve"


@pytest.mark.asyncio
async def test_fetch_alerts_survives_a_404_without_raising() -> None:
    """A bad path must not raise — it logs and returns nothing."""
    with patch.object(
        httpx.AsyncClient,
        "get",
        new=AsyncMock(return_value=httpx.Response(404, text="404 page not found")),
    ):
        events = await _connector().fetch_alerts(since_seconds=300)
    assert events == []


@pytest.mark.asyncio
async def test_fetch_alerts_survives_a_403_without_raising() -> None:
    with patch.object(
        httpx.AsyncClient,
        "get",
        new=AsyncMock(return_value=httpx.Response(403, text="forbidden")),
    ):
        events = await _connector().fetch_alerts(since_seconds=300)
    assert events == []


# ── the shape / severity ──────────────────────────────────────────────


@pytest.mark.parametrize(
    ("action", "target_type", "want"),
    [
        # Credential revocation and policy deletion are the takeover tier.
        ("REVOKE", "OAUTH_ACCESS_TOKEN", "critical"),
        ("DELETE", "API_KEY", "critical"),
        ("DELETE", "POLICY", "critical"),
        ("DISABLE", "USER", "critical"),
        # Credential creation is how persistence gets established.
        ("CREATE", "OAUTH_ACCESS_TOKEN", "high"),
        ("UPDATE", "POLICY", "high"),
        ("APPROVE", "NODE", "high"),
        # Ordinary churn.
        ("UPDATE", "NODE", "medium"),
        ("LOGIN", "NODE", "medium"),
        ("CREATE", "OAUTH_ACCESS_TOKEN_UNUSED_TARGET", "info"),
    ],
)
def test_severity_uses_the_real_action_and_target_type(action: str, target_type: str, want: str) -> None:
    got = _connector().normalize(_log(action=action, target_type=target_type))
    assert got["severity"] == want


def test_normalize_reads_the_real_fields() -> None:
    """eventTime is the timestamp; eventGroupID is the stable vendor id."""
    ev = _connector().normalize(
        _log(action="UPDATE", target_type="POLICY", target_name="tailnet policy", event_time="2026-12-01T00:09:28.454777328Z")
    )
    assert ev["created_at"] == "2026-12-01T00:09:28.454777328Z"
    assert ev["external_id"] == "grp-123"
    assert ev["actor"] == "alice@example.com"
    assert ev["actor_email"] == "alice@example.com"
    assert "target_type=POLICY" in ev["description"]
    assert "ACL policy modified" in ev["description"]
    assert ev["title"] == "Tailscale: UPDATE POLICY"
    # The original event travels with the alert so nothing is lost.
    assert ev["raw_event"]["eventGroupID"] == "grp-123"


def test_normalize_does_not_explode_on_a_thin_event() -> None:
    ev = _connector().normalize({"action": "CREATE"})
    assert ev["severity"] == "info"
    assert ev["actor"] == "unknown"
    assert ev["created_at"] is None


def test_schema_declares_the_scope_the_api_actually_wants() -> None:
    """'audit:read' is not a scope Tailscale issues for this endpoint."""
    oauth = _connector().schema().oauth
    assert oauth is not None
    assert "logs:configuration:read" in oauth.scopes
    assert "audit:read" not in oauth.scopes
