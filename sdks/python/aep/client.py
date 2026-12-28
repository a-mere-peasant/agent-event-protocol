from __future__ import annotations

import os
import time
import warnings
from typing import Any
from urllib.parse import quote

import httpx

from ._constants import DEFAULT_SERVER_URL
from ._http import (
    RetryConfig,
    compute_retry_delay,
    handle_response,
    is_retryable_exception,
    is_retryable_status,
    parse_retry_after,
)
from ._signature import sign_event
from .exceptions import AEPConnectionError


def _enc(segment: str) -> str:
    return quote(str(segment), safe="")


class AEPClient:
    """Synchronous AEP client backed by ``httpx``.

    Usage::

        with AEPClient(api_key="aep_...") as client:
            result = client.emit(event)

    Transient failures — connection/timeout errors, HTTP 429 and HTTP 5xx
    (honouring ``Retry-After`` on any retryable status) — are retried up to
    ``max_retries`` times with full-jitter exponential backoff. Retrying ``POST /events`` is safe:
    events carry a client-generated ``id`` and the server deduplicates on it.
    Set ``max_retries=0`` to disable retries.
    """

    def __init__(
        self,
        server_url: str | None = None,
        api_key: str | None = None,
        hmac_secret: str | None = None,
        timeout: float = 10.0,
        max_retries: int = 3,
        retry_backoff_base: float = 0.5,
        retry_backoff_max: float = 30.0,
    ) -> None:
        self._server_url = (
            server_url or os.environ.get("AEP_INGEST_URL") or DEFAULT_SERVER_URL
        ).rstrip("/")
        self._api_key = api_key or os.environ.get("AEP_API_KEY")
        self._hmac_secret = hmac_secret
        self._retry = RetryConfig(
            max_retries=max(0, max_retries),
            backoff_base=retry_backoff_base,
            backoff_max=retry_backoff_max,
        )
        self._http = httpx.Client(timeout=timeout)

    # ── context manager ───────────────────────────────────────────────────────

    def __enter__(self) -> AEPClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def __repr__(self) -> str:
        if self._api_key:
            visible = min(4, len(self._api_key) // 2)
            key_hint = f"{self._api_key[:visible]}***"
        else:
            key_hint = None
        return (
            f"AEPClient(server_url={self._server_url!r}, "
            f"api_key={key_hint!r}, "
            f"hmac_secret={'<set>' if self._hmac_secret else None})"
        )

    def __del__(self) -> None:
        if not self._http.is_closed:
            warnings.warn(
                "AEPClient was garbage-collected without being closed. "
                "Use 'with AEPClient() as client:' or call client.close() explicitly.",
                ResourceWarning,
                stacklevel=2,
            )
            try:
                self._http.close()
            except Exception:
                pass

    # ── emit ──────────────────────────────────────────────────────────────────

    def emit(self, event: dict[str, Any]) -> dict[str, Any]:
        """POST a single event to ``/events``. Auto-signs when ``hmac_secret`` is set."""
        if self._hmac_secret:
            event = sign_event(dict(event), self._hmac_secret)
        return self._post("/events", event)

    def emit_batch(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Emit multiple events sequentially."""
        return [self.emit(e) for e in events]

    # ── sessions ──────────────────────────────────────────────────────────────

    def get_sessions(
        self,
        *,
        limit: int = 50,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit}
        if cursor:
            params["cursor"] = cursor
        return self._get("/sessions", params=params)

    def get_session(self, session_id: str) -> dict[str, Any]:
        return self._get(f"/sessions/{_enc(session_id)}")

    def get_session_events(
        self,
        session_id: str,
        *,
        type: str | None = None,
        q: str | None = None,
        role: str | None = None,
        limit: int = 100,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit}
        if type:
            params["type"] = type
        if q:
            params["q"] = q
        if role:
            params["role"] = role
        if cursor:
            params["cursor"] = cursor
        return self._get(f"/sessions/{_enc(session_id)}/events", params=params)

    def get_session_tree(self, session_id: str) -> dict[str, Any]:
        return self._get(f"/sessions/{_enc(session_id)}/tree")

    def get_session_export(
        self,
        session_id: str,
        *,
        format: str = "json",
        type: str | None = None,
        q: str | None = None,
        role: str | None = None,
    ) -> dict[str, Any] | str:
        params: dict[str, Any] = {"format": format}
        if type:
            params["type"] = type
        if q:
            params["q"] = q
        if role:
            params["role"] = role
        resp_type = "text" if format.lower() == "csv" else "json"
        return self._get(
            f"/sessions/{_enc(session_id)}/export", params=params, response_type=resp_type
        )

    def get_audit_bundle(
        self, session_id: str, *, format: str = "json"
    ) -> dict[str, Any] | bytes:
        params = {"format": format} if format != "json" else None
        resp_type = "bytes" if format.lower() == "pdf" else "json"
        return self._get(
            f"/sessions/{_enc(session_id)}/audit-bundle", params=params, response_type=resp_type
        )

    # ── workflows ─────────────────────────────────────────────────────────────

    def get_workflows(
        self,
        *,
        limit: int = 50,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit}
        if cursor:
            params["cursor"] = cursor
        return self._get("/workflows", params=params)

    def get_workflow(self, trace_id: str) -> dict[str, Any]:
        return self._get(f"/workflows/{_enc(trace_id)}")

    def get_workflow_graph(self, trace_id: str) -> dict[str, Any]:
        return self._get(f"/workflows/{_enc(trace_id)}/graph")

    def get_workflow_audit_bundle(
        self, trace_id: str, *, format: str = "json"
    ) -> dict[str, Any] | bytes:
        params = {"format": format} if format != "json" else None
        resp_type = "bytes" if format.lower() == "pdf" else "json"
        return self._get(
            f"/workflows/{_enc(trace_id)}/audit-bundle", params=params, response_type=resp_type
        )

    # ── metrics, rejections & health ──────────────────────────────────────────

    def get_metrics(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if since:
            params["since"] = since
        if until:
            params["until"] = until
        return self._get("/metrics", params=params or None)

    def get_rejections(self, *, limit: int = 100) -> dict[str, Any]:
        return self._get("/rejections", params={"limit": limit})

    def health(self) -> dict[str, Any]:
        return self._get("/health")

    def ready(self) -> dict[str, Any]:
        return self._get("/ready")

    # ── analytics & custom queries ────────────────────────────────────────────

    def get_policy_blocked_analytics(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        format: str = "json",
    ) -> dict[str, Any] | str:
        params: dict[str, Any] = {}
        if since:
            params["since"] = since
        if until:
            params["until"] = until
        if format != "json":
            params["format"] = format
        resp_type = "text" if format.lower() == "csv" else "json"
        return self._get("/analytics/policy-blocked", params=params or None, response_type=resp_type)

    def get_performance_analytics(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if since:
            params["since"] = since
        if until:
            params["until"] = until
        return self._get("/analytics/performance", params=params or None)

    def get_anomalies(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        threshold: float | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if since:
            params["since"] = since
        if until:
            params["until"] = until
        if threshold is not None:
            params["threshold"] = threshold
        return self._get("/analytics/anomalies", params=params or None)

    def run_query(self, spec: dict[str, Any]) -> dict[str, Any]:
        return self._post("/analytics/query", spec)

    def create_saved_query(self, name: str, spec: dict[str, Any]) -> dict[str, Any]:
        return self._post("/analytics/saved-queries", {"name": name, "spec": spec})

    def list_saved_queries(self) -> dict[str, Any]:
        return self._get("/analytics/saved-queries")

    def get_saved_query(self, query_id: str) -> dict[str, Any]:
        return self._get(f"/analytics/saved-queries/{_enc(query_id)}")

    def run_saved_query(self, query_id: str) -> dict[str, Any]:
        return self._post(f"/analytics/saved-queries/{_enc(query_id)}/run", {})

    def delete_saved_query(self, query_id: str) -> Any:
        return self._delete(f"/analytics/saved-queries/{_enc(query_id)}")

    # ── webhooks ──────────────────────────────────────────────────────────────

    def create_webhook(
        self,
        target_url: str,
        event_types: list[str] | None = None,
        *,
        enabled: bool = True,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"target_url": target_url, "enabled": enabled}
        if event_types is not None:
            body["event_types"] = event_types
        return self._post("/webhooks", body)

    def list_webhooks(self) -> dict[str, Any]:
        return self._get("/webhooks")

    def get_webhook(self, webhook_id: str) -> dict[str, Any]:
        return self._get(f"/webhooks/{_enc(webhook_id)}")

    def update_webhook(
        self,
        webhook_id: str,
        *,
        target_url: str | None = None,
        event_types: list[str] | None = None,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if target_url is not None:
            body["target_url"] = target_url
        if event_types is not None:
            body["event_types"] = event_types
        if enabled is not None:
            body["enabled"] = enabled
        return self._patch(f"/webhooks/{_enc(webhook_id)}", body)

    def delete_webhook(self, webhook_id: str) -> Any:
        return self._delete(f"/webhooks/{_enc(webhook_id)}")

    def get_webhook_deliveries(
        self, webhook_id: str, *, limit: int = 50
    ) -> dict[str, Any]:
        return self._get(
            f"/webhooks/{_enc(webhook_id)}/deliveries", params={"limit": limit}
        )

    # ── compliance ────────────────────────────────────────────────────────────

    def get_compliance_report(
        self,
        framework: str,
        *,
        session: str | None = None,
        trace: str | None = None,
        since: str | None = None,
        until: str | None = None,
        format: str = "json",
    ) -> dict[str, Any] | bytes:
        params: dict[str, Any] = {"framework": framework}
        if session:
            params["session"] = session
        if trace:
            params["trace"] = trace
        if since:
            params["since"] = since
        if until:
            params["until"] = until
        if format != "json":
            params["format"] = format
        resp_type = "bytes" if format.lower() == "pdf" else "json"
        return self._get("/compliance/report", params=params, response_type=resp_type)

    # ── internals ─────────────────────────────────────────────────────────────

    def _headers(self) -> dict[str, str]:
        h = {"content-type": "application/json"}
        if self._api_key:
            h["Authorization"] = f"Bearer {self._api_key}"
        return h

    def _get(
        self, path: str, *, params: dict | None = None, response_type: str = "json"
    ) -> Any:
        return self._request("GET", path, params=params, response_type=response_type)

    def _post(self, path: str, body: dict) -> Any:
        return self._request("POST", path, json_body=body)

    def _patch(self, path: str, body: dict) -> Any:
        return self._request("PATCH", path, json_body=body)

    def _delete(self, path: str) -> Any:
        return self._request("DELETE", path)

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict | None = None,
        json_body: dict | None = None,
        response_type: str = "json",
    ) -> Any:
        url = self._server_url + path
        for attempt in range(self._retry.max_retries + 1):
            try:
                resp = self._http.request(
                    method, url, headers=self._headers(), params=params, json=json_body
                )
            except httpx.TransportError as exc:
                if is_retryable_exception(exc) and attempt < self._retry.max_retries:
                    time.sleep(compute_retry_delay(attempt, self._retry))
                    continue
                raise AEPConnectionError(
                    f"Cannot reach AEP server at {self._server_url}: {exc}"
                ) from exc
            if is_retryable_status(resp.status_code) and attempt < self._retry.max_retries:
                retry_after = parse_retry_after(resp.headers.get("Retry-After", "0"))
                time.sleep(compute_retry_delay(attempt, self._retry, retry_after=retry_after))
                continue
            return handle_response(resp, response_type=response_type)
        raise AssertionError("unreachable")  # loop always returns or raises


