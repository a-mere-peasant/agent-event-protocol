"""Tests for upgraded Python OTel deterministic DAGs, 12-type GenAI mapping, and span.resource."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from aep.otel.exporter import AEPSpanExporter
from aep.otel.mapper import deterministic_event_id, map_span_to_events


def _fake_span(name, trace_id, span_id, parent_span_id=None, attrs=None, is_ok=True, svc="py-agent"):
    parent = SimpleNamespace(span_id=parent_span_id) if parent_span_id is not None else None
    return SimpleNamespace(
        name=name,
        kind=SimpleNamespace(name="INTERNAL"),
        context=SimpleNamespace(trace_id=trace_id, span_id=span_id),
        parent=parent,
        attributes=attrs or {},
        status=SimpleNamespace(is_ok=is_ok, description="" if is_ok else "boom"),
        resource=SimpleNamespace(attributes={"service.name": svc}),
        events=[],
    )


def test_deterministic_lifecycle_and_genai_internal_tool():
    tid = int("4bf92f3577b34da6a3ce929d0e0e4736", 16)
    sid = int("b7ad6b7169203331", 16)
    pid = int("00f067aa0ba902b7", 16)
    span = _fake_span(
        "ai.toolCall",
        tid,
        sid,
        parent_span_id=pid,
        attrs={"ai.operationId": "ai.toolCall", "gen_ai.tool.name": "search"},
        svc="planner-py",
    )
    events = map_span_to_events(span)
    assert [e["type"] for e in events] == ["tool.called", "tool.result"]
    assert events[0]["source"] == "agent://planner-py"
    assert events[0]["id"] == deterministic_event_id(f"{tid:032x}", f"{sid:016x}", "start")
    assert events[0]["causation_id"] == deterministic_event_id(f"{tid:032x}", f"{pid:016x}", "start")
    assert events[1]["causation_id"] == events[0]["id"]


def test_failed_non_task_span_maps_to_task_failed_and_policy_memory_supported():
    tid = 1
    assert [e["type"] for e in map_span_to_events(_fake_span("db_call", tid, 2, is_ok=False))] == [
        "task.created",
        "task.failed",
    ]
    assert [
        e["type"]
        for e in map_span_to_events(_fake_span("guard", tid, 3, attrs={"aep.policy.blocked": True}))
    ] == ["policy.blocked"]
    assert [e["type"] for e in map_span_to_events(_fake_span("memory.read", tid, 4))] == [
        "memory.read"
    ]
    assert [e["type"] for e in map_span_to_events(_fake_span("memory.write", tid, 5))] == [
        "memory.write"
    ]


def test_exporter_uses_span_resource():
    exporter = AEPSpanExporter(server_url="http://localhost:8787")
    exporter._client = MagicMock()
    span = _fake_span("task_run", 10, 20, svc="real-service")
    exporter.export([span])
    emitted = exporter._client.emit.call_args[0][0]
    assert emitted["source"] == "agent://real-service"
