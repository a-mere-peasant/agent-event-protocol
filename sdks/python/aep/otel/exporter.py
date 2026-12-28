"""OpenTelemetry SpanExporter for AEP.

Implements the OTEL SpanExporter interface to emit AEP events from OTEL spans,
preserving span.resource attributes and supporting batch chunking + force_flush.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Sequence
from typing import Any

from opentelemetry.sdk.trace.export import ReadableSpan, SpanExporter, SpanExportResult

from aep.client import AEPClient
from aep.otel.mapper import map_span_to_event

logger = logging.getLogger(__name__)


class AEPSpanExporter(SpanExporter):
    """Exports OTEL spans to AEP ingest API."""

    def __init__(
        self,
        server_url: str = "http://localhost:8787",
        api_key: str | None = None,
        batch_size: int = 100,
    ):
        self.server_url = server_url
        self.api_key = api_key
        self.batch_size = max(1, batch_size)
        self._client = AEPClient(server_url=server_url, api_key=api_key, max_retries=1)
        self._resource = None
        self._buffer: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def set_resource(self, resource: Any) -> None:
        """Set fallback resource attributes from the tracer provider."""
        self._resource = resource

    def _effective_resource(self, span: Any) -> dict[str, Any]:
        attrs: dict[str, Any] = {}
        span_res = getattr(span, "resource", None)
        if span_res is not None and hasattr(span_res, "attributes"):
            attrs.update(dict(span_res.attributes))
        if self._resource and hasattr(self._resource, "attributes"):
            attrs.update(dict(self._resource.attributes))
        return attrs

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        if not spans:
            return SpanExportResult.SUCCESS

        try:
            failed_spans = 0
            for span in spans:
                try:
                    resource_attrs = self._effective_resource(span)
                    inter, event = map_span_to_event(span, resource_attrs)
                    for ev in inter:
                        if ev:
                            self._client.emit(ev)
                    if event:
                        self._client.emit(event)
                except Exception as e:
                    failed_spans += 1
                    logger.warning(
                        "Failed to export span %s: %s",
                        span.name,
                        e,
                        exc_info=True,
                    )

            if failed_spans == len(spans):
                logger.error("All %d spans failed to export", len(spans))
                return SpanExportResult.FAILURE
            if failed_spans > 0:
                logger.warning(
                    "Exported %d/%d spans (failed: %d)",
                    len(spans) - failed_spans,
                    len(spans),
                    failed_spans,
                )
                return SpanExportResult.SUCCESS

            return SpanExportResult.SUCCESS

        except Exception:
            logger.exception("Unexpected error exporting spans")
            return SpanExportResult.FAILURE

    def shutdown(self) -> None:
        self.force_flush()
        if self._client:
            self._client.close()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        del timeout_millis
        with self._lock:
            pending = self._buffer[:]
            self._buffer.clear()
        if not pending:
            return True
        try:
            for i in range(0, len(pending), self.batch_size):
                for ev in pending[i : i + self.batch_size]:
                    self._client.emit(ev)
            return True
        except Exception:
            logger.exception("Failed flushing buffered spans")
            return False
