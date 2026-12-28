package aepexporter

import (
	"testing"

	"github.com/surpradhan/agent-event-protocol/sdks/go/aep"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

var testTraceID = pcommon.TraceID([16]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef})

func TestClassification(t *testing.T) {
	cases := []struct {
		name string
		kind ptrace.SpanKind
		code ptrace.StatusCode
		want aep.EventType
	}{
		{"process_task", ptrace.SpanKindInternal, ptrace.StatusCodeUnset, aep.EventTypeTaskCompleted},
		{"process_task", ptrace.SpanKindInternal, ptrace.StatusCodeError, aep.EventTypeTaskFailed},
		{"tool_call", ptrace.SpanKindClient, ptrace.StatusCodeUnset, aep.EventTypeToolResult},
		{"tool_call", ptrace.SpanKindInternal, ptrace.StatusCodeUnset, aep.EventTypeTaskCompleted},
		{"handoff_to_agent", ptrace.SpanKindInternal, ptrace.StatusCodeUnset, aep.EventTypeHandoffCompleted},
		{"error_boom", ptrace.SpanKindInternal, ptrace.StatusCodeError, aep.EventTypeErrorRaised},
		{"random_span", ptrace.SpanKindInternal, ptrace.StatusCodeUnset, aep.EventTypeTaskCompleted},
	}
	for _, tc := range cases {
		t.Run(tc.name+"/"+tc.kind.String()+"/"+tc.code.String(), func(t *testing.T) {
			td := ptrace.NewTraces()
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("service.name", "svc")
			span := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			span.SetName(tc.name)
			span.SetKind(tc.kind)
			span.SetTraceID(testTraceID)
			span.Status().SetCode(tc.code)

			events := tracesToEvents(td, false)
			if len(events) != 1 {
				t.Fatalf("expected 1 event, got %d", len(events))
			}
			if events[0].Type != tc.want {
				t.Errorf("type = %q, want %q", events[0].Type, tc.want)
			}
		})
	}
}

func TestContextPreservedAndLifecycleDAG(t *testing.T) {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "test-agent")
	span := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetName("ai.toolCall")
	span.SetKind(ptrace.SpanKindInternal)
	span.SetTraceID(testTraceID)
	span.SetSpanID(pcommon.SpanID([8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}))
	span.SetParentSpanID(pcommon.SpanID([8]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11}))
	span.Attributes().PutStr("ai.operationId", "ai.toolCall")
	span.Attributes().PutStr("gen_ai.model", "gpt-4")
	span.Attributes().PutStr("custom", "v")

	events := tracesToEvents(td, true)
	if len(events) != 2 {
		t.Fatalf("expected 2 lifecycle events, got %d", len(events))
	}
	start, end := events[0], events[1]
	if start.Type != aep.EventTypeToolCalled || end.Type != aep.EventTypeToolResult {
		t.Fatalf("expected tool.called -> tool.result, got %s -> %s", start.Type, end.Type)
	}
	if start.Source != "agent://test-agent" {
		t.Errorf("source = %q, want agent://test-agent", start.Source)
	}
	wantParent := deterministicEventID(testTraceID.String(), "aabbccddeeff0011", "start")
	if start.CausationID == nil || *start.CausationID != wantParent {
		t.Errorf("start causation_id = %v, want %s", start.CausationID, wantParent)
	}
	if end.CausationID == nil || *end.CausationID != start.ID {
		t.Errorf("end causation_id = %v, want %s", end.CausationID, start.ID)
	}
}

func TestRootSpanHasNoCausation(t *testing.T) {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "svc")
	span := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetName("root_task")
	span.SetTraceID(testTraceID)

	events := tracesToEvents(td, false)
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].CausationID != nil {
		t.Errorf("root span should have nil causation_id, got %v", *events[0].CausationID)
	}
}

func TestServiceNameDefaultsToUnknown(t *testing.T) {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	span := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetName("task")
	span.SetTraceID(testTraceID)

	events := tracesToEvents(td, false)
	if len(events) != 1 || events[0].Source != "agent://unknown" {
		t.Fatalf("expected source agent://unknown, got %+v", events)
	}
}
