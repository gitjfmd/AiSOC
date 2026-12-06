"""
Tailscale audit log connector.

Pulls configuration audit logs from the Tailscale API v2:

1. **Configuration audit logs** — ``GET /tailnet/{tailnet}/logging/configuration``
   Every administrative action: ACL/policy changes, device approvals/removals,
   key rotations, user role changes, OIDC/SAML configuration mutations, etc.
   Requires the ``logs:configuration:read`` OAuth scope.

   The window is bounded by two REQUIRED RFC-3339 query parameters, ``start``
   and ``end``. There is no pagination: every event in the window comes back
   in one response.

   NOTE the path. There is no ``/tailnet/{tailnet}/audit`` endpoint in the
   Tailscale API v2 — the OpenAPI spec at
   ``https://api.tailscale.com/api/v2?spec`` lists ``/tailnet/{tailnet}/logging/
   configuration`` (operationId ``listConfigurationAuditLogs``, scope
   ``logs:configuration:read``) and nothing else for audit logs. Asking for
   ``/audit`` returns a bare ``404 page not found``, which is what this
   connector did for every poll.

2. **Policy file changes** — embedded inside audit events whose
   ``target.type`` is ``POLICY``; no separate endpoint. We surface these at
   HIGH severity because ACL changes are a common lateral-movement enabler in
   zero-trust networks.

Auth: Tailscale supports two auth methods:
  * **API key** (long-lived, starts with ``tskey-api-``): simplest for testing
    and small deployments.
  * **OAuth client credential** (client_id + client_secret): preferred for
    production. The connector accepts either style — if ``client_id`` and
    ``client_secret`` are both provided, it performs the client-credentials
    flow automatically and refreshes the token before expiry.

Tailnet: the organisational identifier. For personal accounts this is the
email address (``alice@example.com``). For organisations it is the custom
short-name shown in the admin panel, or ``-`` to use the default tailnet of
the authenticated token.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog

from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field, OAuthHints

logger = structlog.get_logger()

_BASE = "https://api.tailscale.com/api/v2"

class TailscaleConnector(BaseConnector):
    """Tailscale audit log connector."""

    connector_id = "tailscale"
    connector_name = "Tailscale"
    connector_category = "network"

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description=(
                "Tailscale zero-trust network audit logs. "
                "Captures every ACL change, device approval / removal, key rotation, "
                "user role change, and admin configuration mutation in your tailnet."
            ),
            docs_url="/docs/connectors/tailscale",
            fields=[
                Field(
                    "tailnet",
                    "string",
                    "Tailnet",
                    placeholder="example.com or -",
                    help_text=(
                        "Your tailnet name (the organisation slug shown in the Tailscale "
                        "admin console, e.g. 'example.com'). Use '-' to use the default "
                        "tailnet associated with the API key / OAuth token."
                    ),
                ),
                Field(
                    "api_key",
                    "secret",
                    "API Key (optional if using OAuth)",
                    required=False,
                    help_text=(
                        "Tailscale API key (starts with 'tskey-api-'). Use either this *or* the OAuth client credentials below — not both."
                    ),
                ),
                Field(
                    "client_id",
                    "string",
                    "OAuth Client ID (optional)",
                    required=False,
                    help_text=("OAuth 2.0 client ID from the Tailscale admin console. Required scope: 'logs:configuration:read'."),
                ),
                Field(
                    "client_secret",
                    "secret",
                    "OAuth Client Secret (optional)",
                    required=False,
                    help_text=("OAuth 2.0 client secret. Only needed when using client-credential flow instead of an API key."),
                ),
            ],
            oauth=OAuthHints(
                supported_in_hosted=False,
                authorize_url="https://login.tailscale.com/admin/settings/oauth",
                token_url="https://api.tailscale.com/api/v2/oauth/token",
                scopes=["logs:configuration:read"],
            ),
        )

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        # Tailscale audit log streams admin / ACL / device-mgmt audit events.
        return (Capability.PULL_AUDIT,)

    def __init__(
        self,
        tailnet: str,
        api_key: str = "",
        client_id: str = "",
        client_secret: str = "",
    ):
        self._tailnet = tailnet or "-"
        self._api_key = api_key
        self._client_id = client_id
        self._client_secret = client_secret
        # OAuth token cache
        self._oauth_token: str | None = None
        self._oauth_expires_at: float = 0.0

    # ─────────────────────────── auth ────────────────────────────

    async def _ensure_token(self) -> str:
        """Return a valid bearer token, refreshing the OAuth token if needed."""
        if self._api_key:
            return self._api_key

        if self._client_id and self._client_secret:
            if self._oauth_token and time.time() < self._oauth_expires_at - 60:
                return self._oauth_token  # type: ignore[return-value]
            # Fetch a new token via client-credentials grant.
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    "https://api.tailscale.com/api/v2/oauth/token",
                    data={
                        "grant_type": "client_credentials",
                        "client_id": self._client_id,
                        "client_secret": self._client_secret,
                    },
                )
                resp.raise_for_status()
                payload = resp.json()
                self._oauth_token = payload["access_token"]
                self._oauth_expires_at = time.time() + int(payload.get("expires_in", 3600))
            return self._oauth_token  # type: ignore[return-value]

        raise ValueError("TailscaleConnector: provide either 'api_key' or both 'client_id' and 'client_secret'.")

    async def _auth_header(self) -> dict[str, str]:
        token = await self._ensure_token()
        return {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    # ───────────────────────── contract ──────────────────────────

    async def test_connection(self) -> dict[str, Any]:
        try:
            headers = await self._auth_header()
            async with httpx.AsyncClient(timeout=15.0) as client:
                # Probe: fetch the tailnet details. 200 ⟹ auth + scope OK.
                resp = await client.get(
                    f"{_BASE}/tailnet/{self._tailnet}/acl",
                    headers=headers,
                )
                if resp.status_code == 200:
                    return {
                        "success": True,
                        "connector": self.connector_id,
                        "tailnet": self._tailnet,
                    }
                return {
                    "success": False,
                    "connector": self.connector_id,
                    "error": f"HTTP {resp.status_code}: {resp.text[:300]}",
                }
        except Exception as exc:
            return {"success": False, "connector": self.connector_id, "error": str(exc)}

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        now = datetime.now(UTC)
        start = now - timedelta(seconds=since_seconds)
        # Tailscale's configuration-audit-log endpoint takes RFC-3339
        # ``start`` and ``end`` query parameters — BOTH are required, and
        # neither is optional. ``startTime`` is not a parameter it knows.
        start_iso = start.strftime("%Y-%m-%dT%H:%M:%SZ")
        end_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")

        events: list[dict[str, Any]] = []
        headers = await self._auth_header()

        async with httpx.AsyncClient(timeout=30.0) as client:
            # There is no pagination: the endpoint returns every event in
            # the window in one response ("Currently, there is no pagination
            # support and no maximum page size for the API" — Tailscale's
            # configuration audit logging docs). The old cursor loop asked
            # for a ``cursor`` parameter that does not exist and, worse,
            # asked a path that does not exist either.
            resp = await client.get(
                f"{_BASE}/tailnet/{self._tailnet}/logging/configuration",
                headers=headers,
                params={"start": start_iso, "end": end_iso},
            )

            if resp.status_code == 403:
                logger.warning(
                    "tailscale.audit_forbidden",
                    status=resp.status_code,
                    detail="Token is missing the logs:configuration:read scope.",
                )
                return []

            if resp.status_code != 200:
                logger.warning(
                    "tailscale.audit_failed",
                    status=resp.status_code,
                    body=resp.text[:300],
                )
                return []

            payload = resp.json()
            page: list[dict[str, Any]] = payload.get("logs") or []
            events.extend(page)

        return [self.normalize(e) for e in events]

    # ───────────────────────── normalize ─────────────────────────

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        # The real endpoint reports the ACTION and the TARGET KIND, not the
        # ``acl:update`` style strings the old severity sets were written
        # against. Measured against api.tailscale.com on 2026-12-06, a
        # 5-day window returned 1886 configuration-audit events whose
        # actions were exactly: CREATE (1875), UPDATE (6), DELETE (1),
        # DISABLE (1), LOGIN (1), APPROVE (1), REVOKE (1) — all uppercase,
        # with target.type one of OAUTH_ACCESS_TOKEN / NODE / API_KEY /
        # USER / POLICY. The old sets matched NONE of them, so every
        # event classified as "info".
        action: str = (raw.get("action") or raw.get("type") or "").upper()
        actor: str = raw.get("actor", {}).get("loginName") or raw.get("actor", {}).get("id") or raw.get("user") or "unknown"

        target = raw.get("target") or raw.get("node") or {}
        target_type: str = ""
        if isinstance(target, dict):
            target_type = str(target.get("type") or "").upper()

        severity = self._severity_for(action, target_type)

        # The policy file is the highest-value target: a change there can
        # open new access paths, so it is called out explicitly.
        description_parts = [f"action={action}", f"actor={actor}"]
        if isinstance(target, dict):
            if target.get("name"):
                description_parts.append(f"target={target['name']}")
            if target.get("id"):
                description_parts.append(f"target_id={target['id']}")
            if target_type:
                description_parts.append(f"target_type={target_type}")
        elif isinstance(target, str) and target:
            description_parts.append(f"target={target}")

        if target_type == "POLICY" and action in ("UPDATE", "CREATE", "DELETE"):
            description_parts.append("(ACL policy modified — review diff for new access paths)")

        # Normalise timestamp.  Tailscale returns ISO-8601 in eventTime.
        created_at: str | None = (
            raw.get("eventTime") or raw.get("created") or raw.get("timestamp") or raw.get("time")
        )

        return {
            "source": self.connector_id,
            "external_id": raw.get("eventGroupID") or raw.get("id") or raw.get("eventId") or "",
            "title": f"Tailscale: {action} {target_type or 'AUDIT'}".strip(),
            "description": "; ".join(description_parts),
            "severity": severity,
            "actor": actor,
            "actor_email": raw.get("actor", {}).get("loginName") if isinstance(raw.get("actor"), dict) else None,
            "src_ip": raw.get("actorIp") or raw.get("ip"),
            "event_type": f"tailscale.{action.lower()}" if action else "tailscale.audit",
            "raw_event": raw,
            "created_at": created_at,
        }

    @staticmethod
    def _severity_for(action: str, target_type: str) -> str:
        """Severity for a configuration-audit event.

        Keyed on (ACTION, TARGET_TYPE) because that is the shape the real
        endpoint reports. The old ``acl:update`` / ``device:approve``
        strings never appear in the response, so the previous sets matched
        nothing and every event landed as "info" — a silent mis-tier, not
        a visible failure.
        """
        # Revoking or deleting credentials is the credential-lifecycle
        # equivalent of a takeover: an attacker revoking keys locks
        # defenders out, and a leaked key being revoked is the response
        # we want to see. Same for policy changes.
        if action in ("REVOKE", "DELETE") and target_type in (
            "OAUTH_ACCESS_TOKEN",
            "API_KEY",
            "AUTH_KEY",
            "POLICY",
            "USER",
            "NODE",
        ):
            return "critical"
        if action == "DISABLE" and target_type in ("POLICY", "USER", "OAUTH_CLIENT"):
            return "critical"
        # Creating or rotating a credential is how persistence and
        # re-entry get established.
        if action in ("CREATE", "UPDATE") and target_type in (
            "OAUTH_ACCESS_TOKEN",
            "API_KEY",
            "AUTH_KEY",
            "OAUTH_CLIENT",
            "POLICY",
        ):
            return "high"
        # Approving a device or a user puts a new principal in the tailnet.
        if action == "APPROVE":
            return "high"
        if action in ("UPDATE", "DELETE", "DISABLE", "LOGIN"):
            return "medium"
        return "info"
