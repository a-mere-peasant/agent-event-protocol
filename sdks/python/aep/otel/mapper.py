"""Span-to-event mapping logic for OTEL -> AEP conversion.

Maps OpenTelemetry ReadableSpan to AEP events with deterministic `evt_<32hex>`
causation chains matching the AEP server, Node SDK, and Go SDK.
"""

from __future__ import annotations

import hashlib
from typing import Any

from aep._event import create_event
from aep._types import EventType


def deterministic_event_id(trace_id: str, span_id: str, phase: str) -> str:
    """Return canonical deterministic evt_<32hex> ID for (trace_id, span_id, phase)."""
    digest = hashlib.sha256(f"otel:{trace_id}:{span_id}:{phase}".encode()).hexdigest()
    return f"evt_{digest[:32]}"


def _resolve_service_name(span: Any, resource: Any | dict | None) -> str:
    if isinstance(resource, dict) and resource.get("service.name"):
        return str(resource["service.name"])
    if resource and hasattr(resource, "attributes") and resource.attributes.get("service.name"):
        return str(resource.attributes["service.name"])
    span_res = getattr(span, "resource", None)
    if span_res is not None and hasattr(span_res, "attributes"):
        svc = span_res.attributes.get("service.name")
        if svc:
            return str(svc)
    return "unknown"


def map_span_to_event(
    span: Any,
    resource: Any | dict,
    source_prefix: str = "agent://",
    emit_lifecycle: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Map an OTEL ReadableSpan to AEP event(s).

    Returns `(intermediate_events, final_event)`. When `emit_lifecycle=True`,
    `intermediate_events` carries the deterministic start event (and span
    events) so `final_event.causation_id` resolves directly to the start event.
    """
    span_name = span.name or "unknown"
    span_kind = span.kind.name if hasattr(span.kind, "name") else "INTERNAL"
    attributes = dict(span.attributes) if span.attributes else {}
    trace_id = _format_trace_id(span.context.trace_id)
    span_id = _format_span_id(getattr(span.context, "span_id", None)) or "0" * 16

    parent_span_id = None
    if span.parent and hasattr(span.parent, "span_id"):
        parent_span_id = _format_span_id(span.parent.span_id)

    service_name = _resolve_service_name(span, resource)
    source = f"{source_prefix}{service_name}"
    session_id = str(attributes.get("aep.session_id") or _derive_session_id(trace_id))

    start_id = deterministic_event_id(trace_id, span_id, "start")
    end_id = deterministic_event_id(trace_id, span_id, "end")
    parent_cause = (
        deterministic_event_id(trace_id, parent_span_id, "start") if parent_span_id else None
    )

    payload = _build_payload(attributes, span_name, span_kind)
    is_ok = span.status.is_ok if hasattr(span, "status") and hasattr(span.status, "is_ok") else True
    errored = not is_ok

    intermediate_events: list[dict[str, Any]] = []

    if _is_policy_blocked(span, attributes):
        payload["policy"] = str(attributes.get("aep.policy", "otel_policy"))
        payload["reason"] = str(
            attributes.get("aep.policy.reason")
            or (getattr(getattr(span, "status", None), "description", "") or span_name)
        )
        final_event = create_event(
            source=source,
            type=EventType.POLICY_BLOCKED,
            session_id=session_id,
            trace_id=trace_id,
            payload=payload,
            causation_id=parent_cause,
            subject=span_name,
        )
        final_event["id"] = start_id
    elif (mem_type := _memory_event_type(span_name, attributes)) is not None:
        final_event = create_event(
            source=source,
            type=mem_type,
            session_id=session_id,
            trace_id=trace_id,
            payload=payload,
            causation_id=parent_cause,
            subject=span_name,
        )
        final_event["id"] = start_id
    else:
        start_type = EventType.TASK_CREATED
        if _is_error_span(span):
            final_type = EventType.ERROR_RAISED
            final_payload = _build_error_payload(span, attributes)
        elif _is_handoff_span_with_attrs(span_name, attributes):
            start_type = EventType.HANDOFF_STARTED
            final_type = EventType.ERROR_RAISED if errored else EventType.HANDOFF_COMPLETED
            final_payload = _build_error_payload(span, attributes) if errored else payload
        elif _is_tool_span_with_attrs(span_name, span_kind, attributes):
            start_type = EventType.TOOL_CALLED
            final_type = EventType.ERROR_RAISED if errored else EventType.TOOL_RESULT
            final_payload = _build_error_payload(span, attributes) if errored else payload
        elif _is_task_span(span_name):
            final_type = EventType.TASK_FAILED if errored else EventType.TASK_COMPLETED
            final_payload = _build_error_payload(span, attributes) if errored else payload
        else:
            final_type = EventType.TASK_FAILED if errored else EventType.TASK_COMPLETED
            final_payload = _build_error_payload(span, attributes) if errored else payload

        if emit_lifecycle:
            start_event = create_event(
                source=source,
                type=start_type,
                session_id=session_id,
                trace_id=trace_id,
                payload=payload,
                causation_id=parent_cause,
                subject=span_name,
            )
            start_event["id"] = start_id
            intermediate_events.append(start_event)
            for idx, se in enumerate(getattr(span, "events", None) or []):
                se_name = getattr(se, "name", "event")
                se_type = EventType.ERROR_RAISED if se_name == "exception" else EventType.TASK_UPDATED
                mid_ev = create_event(
                    source=source,
                    type=se_type,
                    session_id=session_id,
                    trace_id=trace_id,
                    payload={"span_name": span_name, "event_name": se_name},
                    causation_id=start_id,
                    subject=se_name,
                )
                mid_ev["id"] = deterministic_event_id(trace_id, span_id, f"ev_{idx}")
                intermediate_events.append(mid_ev)
            final_cause: str | None = start_id
        else:
            final_cause = parent_cause

        final_event = create_event(
            source=source,
            type=final_type,
            session_id=session_id,
            trace_id=trace_id,
            payload=final_payload,
            causation_id=final_cause,
            subject=span_name,
        )
        final_event["id"] = end_id

    from aep._validator import validate_event

    try:
        validate_event(final_event)
    except Exception as e:
        raise ValueError(f"Generated invalid AEP event: {e}") from e

    return intermediate_events, final_event


def map_span_to_events(
    span: Any,
    resource: Any | dict | None = None,
    source_prefix: str = "agent://",
) -> list[dict[str, Any]]:
    """Return all lifecycle AEP events for a span as a flat ordered list."""
    inter, final = map_span_to_event(
        span, resource or {}, source_prefix=source_prefix, emit_lifecycle=True
    )
    return [*inter, final]


def _is_policy_blocked(span: Any, attributes: dict[str, Any]) -> bool:
    if attributes.get("aep.event.type") == "policy.blocked":
        return True
    if attributes.get("aep.policy.blocked") is True or attributes.get("policy.blocked") is True:
        return True
    desc = str(getattr(getattr(span, "status", None), "description", "") or "").lower()
    return "policy blocked" in desc or "guardrail blocked" in desc


def _memory_event_type(name: str, attributes: dict[str, Any]) -> EventType | None:
    if attributes.get("aep.event.type") == "memory.write":
        return EventType.MEMORY_WRITE
    if attributes.get("aep.event.type") == "memory.read":
        return EventType.MEMORY_READ
    lower = name.lower()
    op = str(attributes.get("gen_ai.operation.name", "")).lower()
    if lower.startswith("memory.write") or op == "memory_write" or attributes.get("memory.operation") == "write":
        return EventType.MEMORY_WRITE
    if (
        lower.startswith("memory.read")
        or op in ("memory_read", "retrieve")
        or attributes.get("memory.operation") == "read"
    ):
        return EventType.MEMORY_READ
    return None


def _is_task_span(name: str) -> bool:
    return "task" in name.lower()


def _is_tool_span(name: str, kind: str) -> bool:
    return "tool" in name.lower() and kind in ("CLIENT", "SERVER")


def _is_tool_span_with_attrs(name: str, kind: str, attributes: dict[str, Any]) -> bool:
    if _is_tool_span(name, kind):
        return True
    if attributes.get("gen_ai.operation.name") == "execute_tool":
        return True
    op_id = attributes.get("ai.operationId")
    if isinstance(op_id, str) and op_id.startswith("ai.toolCall"):
        return True
    return "gen_ai.tool.name" in attributes or "tool.name" in attributes


def _is_handoff_span(name: str) -> bool:
    return "handoff" in name.lower()


def _is_handoff_span_with_attrs(name: str, attributes: dict[str, Any]) -> bool:
    if _is_handoff_span(name):
        return True
    op = str(attributes.get("gen_ai.operation.name", "")).lower()
    if op in ("handoff", "delegate", "transfer"):
        return True
    lower = name.lower()
    return "delegate" in lower or "transfer" in lower


def _is_error_span(span: Any) -> bool:
    if not hasattr(span, "status"):
        return False
    status = span.status
    has_error_status = hasattr(status, "is_ok") and not status.is_ok
    has_error_name = "error" in span.name.lower() if span.name else False
    return has_error_status and has_error_name


def _build_payload(attributes: dict[str, Any], span_name: str, span_kind: str) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "span_name": span_name,
        "span_kind": span_kind,
    }
    gen_ai_attrs = {k: v for k, v in attributes.items() if k.startswith("gen_ai.")}
    if gen_ai_attrs:
        payload["gen_ai"] = gen_ai_attrs
    user_attrs = {k: v for k, v in attributes.items() if not k.startswith("gen_ai.")}
    if user_attrs:
        payload["attributes"] = user_attrs
    return payload


def _build_error_payload(span: Any, attributes: dict[str, Any]) -> dict[str, Any]:
    payload = _build_payload(
        attributes,
        span.name,
        span.kind.name if hasattr(span.kind, "name") else "INTERNAL",
    )
    if hasattr(span, "status") and hasattr(span.status, "description"):
        payload["error_description"] = span.status.description
    if hasattr(span, "events") and span.events:
        exception_events = [e for e in span.events if e.name == "exception"]
        if exception_events:
            exc_event = exception_events[0]
            if exc_event.attributes:
                payload["exception"] = dict(exc_event.attributes)
    return payload


def _format_trace_id(trace_id: int | str) -> str:
    if isinstance(trace_id, str):
        return trace_id
    return f"{trace_id:032x}"


def _format_span_id(span_id: int | str | None) -> str | None:
    if span_id is None:
        return None
    if isinstance(span_id, str):
        return span_id
    return f"{span_id:016x}"


def _derive_session_id(trace_id: str) -> str:
    return f"ses_{trace_id[:16]}"
