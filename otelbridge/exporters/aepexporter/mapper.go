package aepexporter

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/surpradhan/agent-event-protocol/sdks/go/aep"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

// deterministicEventID computes the canonical evt_<32hex> identifier matching
// the AEP server (src/otlp.js) and all SDKs so causation_id always resolves.
func deterministicEventID(traceID, spanID, phase string) string {
	sum := sha256.Sum256([]byte("otel:" + traceID + ":" + spanID + ":" + phase))
	return "evt_" + hex.EncodeToString(sum[:])[:32]
}

// tracesToEvents converts OTEL traces (Collector pdata form) into AEP events.
// When emitLifecycle is true, spans emit start/end lifecycle pairs across all
// 12 core AEP types so causation DAGs and latency analytics resolve cleanly.
func tracesToEvents(td ptrace.Traces, emitLifecycle bool) []*aep.Event {
	var events []*aep.Event

	resourceSpans := td.ResourceSpans()
	for i := 0; i < resourceSpans.Len(); i++ {
		rs := resourceSpans.At(i)
		serviceName := serviceNameOf(rs.Resource())

		scopeSpans := rs.ScopeSpans()
		for j := 0; j < scopeSpans.Len(); j++ {
			spans := scopeSpans.At(j).Spans()
			for k := 0; k < spans.Len(); k++ {
				mapped := spanToEvents(spans.At(k), serviceName, emitLifecycle)
				events = append(events, mapped...)
			}
		}
	}

	return events
}

func spanToEvents(span ptrace.Span, serviceName string, emitLifecycle bool) []*aep.Event {
	spanName := span.Name()
	spanKind := span.Kind().String()
	attrs := span.Attributes().AsRaw()
	traceID := span.TraceID().String()
	spanID := span.SpanID().String()

	source := fmt.Sprintf("agent://%s", serviceName)
	sessionID := deriveSessionID(traceID)
	if rawSess, ok := attrs["aep.session_id"].(string); ok && rawSess != "" {
		sessionID = rawSess
	}

	var parentCause *string
	if pid := span.ParentSpanID(); !pid.IsEmpty() {
		c := deterministicEventID(traceID, pid.String(), "start")
		parentCause = &c
	}

	startID := deterministicEventID(traceID, spanID, "start")
	endID := deterministicEventID(traceID, spanID, "end")
	payload := buildPayload(attrs, spanName, spanKind)
	errored := span.Status().Code() == ptrace.StatusCodeError

	makeEv := func(id string, evType aep.EventType, cause *string, p map[string]any, tsNanos pcommon.Timestamp) *aep.Event {
		ev, err := aep.CreateEvent(source, evType, sessionID, traceID, p, &aep.CreateEventOptions{
			Subject:     &spanName,
			CausationID: cause,
		})
		if err != nil {
			return nil
		}
		ev.ID = id
		if tsNanos > 0 {
			ev.Time = tsNanos.AsTime().UTC().Format("2006-01-02T15:04:05.000Z")
		}
		return ev
	}

	// Policy blocked
	if isPolicyBlocked(span, attrs) {
		payload["policy"] = stringAttr(attrs, "aep.policy", "otel_policy")
		payload["reason"] = stringAttr(attrs, "aep.policy.reason", span.Status().Message())
		if ev := makeEv(startID, aep.EventTypePolicyBlocked, parentCause, payload, span.StartTimestamp()); ev != nil {
			return []*aep.Event{ev}
		}
		return nil
	}

	// Memory operations
	if memType, ok := memoryEventType(spanName, attrs); ok {
		if ev := makeEv(startID, memType, parentCause, payload, span.StartTimestamp()); ev != nil {
			return []*aep.Event{ev}
		}
		return nil
	}

	startType := aep.EventTypeTaskCreated
	endType := aep.EventTypeTaskCompleted
	if errored {
		if isErrorSpan(span) {
			endType = aep.EventTypeErrorRaised
		} else {
			endType = aep.EventTypeTaskFailed
		}
	}

	switch {
	case isHandoffSpanWithAttrs(spanName, attrs):
		startType = aep.EventTypeHandoffStarted
		if errored {
			endType = aep.EventTypeErrorRaised
		} else {
			endType = aep.EventTypeHandoffCompleted
		}
	case isToolSpanWithAttrs(spanName, spanKind, attrs):
		startType = aep.EventTypeToolCalled
		if errored {
			endType = aep.EventTypeErrorRaised
		} else {
			endType = aep.EventTypeToolResult
		}
	}

	endPayload := payload
	if endType == aep.EventTypeErrorRaised || endType == aep.EventTypeTaskFailed {
		endPayload = buildErrorPayload(span, attrs)
	}

	if !emitLifecycle {
		if ev := makeEv(endID, endType, parentCause, endPayload, span.EndTimestamp()); ev != nil {
			return []*aep.Event{ev}
		}
		return nil
	}

	var out []*aep.Event
	if startEv := makeEv(startID, startType, parentCause, payload, span.StartTimestamp()); startEv != nil {
		out = append(out, startEv)
	}
	spanEvents := span.Events()
	for i := 0; i < spanEvents.Len(); i++ {
		se := spanEvents.At(i)
		evType := aep.EventTypeTaskUpdated
		if se.Name() == "exception" {
			evType = aep.EventTypeErrorRaised
		}
		midPayload := map[string]any{
			"span_name":  spanName,
			"event_name": se.Name(),
		}
		if se.Attributes().Len() > 0 {
			midPayload["attributes"] = se.Attributes().AsRaw()
		}
		midID := deterministicEventID(traceID, spanID, fmt.Sprintf("ev_%d", i))
		if midEv := makeEv(midID, evType, &startID, midPayload, se.Timestamp()); midEv != nil {
			out = append(out, midEv)
		}
	}
	if endEv := makeEv(endID, endType, &startID, endPayload, span.EndTimestamp()); endEv != nil {
		out = append(out, endEv)
	}
	return out
}

// logsToEvents converts OTel log records into AEP v0.2.0 events.
func logsToEvents(ld plog.Logs) []*aep.Event {
	var events []*aep.Event
	rls := ld.ResourceLogs()
	for i := 0; i < rls.Len(); i++ {
		rl := rls.At(i)
		serviceName := serviceNameOf(rl.Resource())
		source := fmt.Sprintf("agent://%s", serviceName)
		sls := rl.ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			recs := sls.At(j).LogRecords()
			for k := 0; k < recs.Len(); k++ {
				rec := recs.At(k)
				attrs := rec.Attributes().AsRaw()
				traceID := rec.TraceID().String()
				if rec.TraceID().IsEmpty() {
					traceID = fmt.Sprintf("log_%d_%d_%d", i, j, k)
				}
				spanID := rec.SpanID().String()
				evType := aep.EventTypeTaskUpdated
				if raw, ok := attrs["aep.event.type"].(string); ok && raw != "" {
					evType = aep.EventType(raw)
				} else if b, ok := attrs["aep.policy.blocked"].(bool); ok && b {
					evType = aep.EventTypePolicyBlocked
				} else if rec.SeverityNumber() >= plog.SeverityNumberError {
					evType = aep.EventTypeErrorRaised
				}
				msg := rec.Body().AsString()
				payload := map[string]any{
					"message":  msg,
					"severity": rec.SeverityText(),
				}
				if evType == aep.EventTypePolicyBlocked {
					payload["policy"] = stringAttr(attrs, "aep.policy", "otel_policy")
					payload["reason"] = stringAttr(attrs, "aep.policy.reason", msg)
				}
				if evType == aep.EventTypeErrorRaised {
					payload["error"] = msg
				}
				var cause *string
				if !rec.SpanID().IsEmpty() {
					c := deterministicEventID(traceID, spanID, "start")
					cause = &c
				}
				ev, err := aep.CreateEvent(source, evType, deriveSessionID(traceID), traceID, payload, &aep.CreateEventOptions{
					CausationID: cause,
				})
				if err != nil {
					continue
				}
				ev.ID = deterministicEventID(traceID, spanID, fmt.Sprintf("log_%d_%d_%d", i, j, k))
				if rec.Timestamp() > 0 {
					ev.Time = rec.Timestamp().AsTime().UTC().Format("2006-01-02T15:04:05.000Z")
				}
				events = append(events, ev)
			}
		}
	}
	return events
}

func stringAttr(attrs map[string]any, key, fallback string) string {
	if v, ok := attrs[key].(string); ok && v != "" {
		return v
	}
	return fallback
}

func isPolicyBlocked(span ptrace.Span, attrs map[string]any) bool {
	if attrs["aep.event.type"] == "policy.blocked" {
		return true
	}
	if b, ok := attrs["aep.policy.blocked"].(bool); ok && b {
		return true
	}
	if b, ok := attrs["policy.blocked"].(bool); ok && b {
		return true
	}
	msg := strings.ToLower(span.Status().Message())
	return strings.Contains(msg, "policy blocked") || strings.Contains(msg, "guardrail blocked")
}

func memoryEventType(name string, attrs map[string]any) (aep.EventType, bool) {
	if attrs["aep.event.type"] == string(aep.EventTypeMemoryWrite) {
		return aep.EventTypeMemoryWrite, true
	}
	if attrs["aep.event.type"] == string(aep.EventTypeMemoryRead) {
		return aep.EventTypeMemoryRead, true
	}
	lower := strings.ToLower(name)
	op := strings.ToLower(stringAttr(attrs, "gen_ai.operation.name", ""))
	if strings.HasPrefix(lower, "memory.write") || op == "memory_write" || attrs["memory.operation"] == "write" {
		return aep.EventTypeMemoryWrite, true
	}
	if strings.HasPrefix(lower, "memory.read") || op == "memory_read" || op == "retrieve" || attrs["memory.operation"] == "read" {
		return aep.EventTypeMemoryRead, true
	}
	return "", false
}

func serviceNameOf(res pcommon.Resource) string {
	if v, ok := res.Attributes().Get("service.name"); ok {
		if s := v.AsString(); s != "" {
			return s
		}
	}
	return "unknown"
}

func isTaskSpan(name string) bool {
	return strings.Contains(strings.ToLower(name), "task")
}

func isToolSpan(name, kind string) bool {
	k := strings.ToUpper(kind)
	return strings.Contains(strings.ToLower(name), "tool") &&
		(k == "CLIENT" || k == "SERVER")
}

func isToolSpanWithAttrs(name, kind string, attrs map[string]any) bool {
	if isToolSpan(name, kind) {
		return true
	}
	if attrs["gen_ai.operation.name"] == "execute_tool" {
		return true
	}
	if opID, ok := attrs["ai.operationId"].(string); ok && strings.HasPrefix(opID, "ai.toolCall") {
		return true
	}
	if _, ok := attrs["gen_ai.tool.name"]; ok {
		return true
	}
	if _, ok := attrs["tool.name"]; ok {
		return true
	}
	return attrs["aep.event.type"] == "tool.called" || attrs["aep.event.type"] == "tool.result"
}

func isHandoffSpan(name string) bool {
	return strings.Contains(strings.ToLower(name), "handoff")
}

func isHandoffSpanWithAttrs(name string, attrs map[string]any) bool {
	if isHandoffSpan(name) {
		return true
	}
	op := strings.ToLower(stringAttr(attrs, "gen_ai.operation.name", ""))
	if op == "handoff" || op == "delegate" || op == "transfer" {
		return true
	}
	lower := strings.ToLower(name)
	return strings.Contains(lower, "delegate") || strings.Contains(lower, "transfer") ||
		attrs["aep.event.type"] == "handoff.started" || attrs["aep.event.type"] == "handoff.completed"
}

func isErrorSpan(span ptrace.Span) bool {
	return span.Status().Code() == ptrace.StatusCodeError &&
		strings.Contains(strings.ToLower(span.Name()), "error")
}

func buildPayload(attrs map[string]any, spanName, spanKind string) map[string]any {
	payload := map[string]any{
		"span_name": spanName,
		"span_kind": spanKind,
	}

	genAI := map[string]any{}
	custom := map[string]any{}
	for k, v := range attrs {
		if strings.HasPrefix(k, "gen_ai.") {
			genAI[k] = v
		} else {
			custom[k] = v
		}
	}
	if len(genAI) > 0 {
		payload["gen_ai"] = genAI
	}
	if len(custom) > 0 {
		payload["attributes"] = custom
	}

	return payload
}

func buildErrorPayload(span ptrace.Span, attrs map[string]any) map[string]any {
	payload := buildPayload(attrs, span.Name(), span.Kind().String())

	if msg := span.Status().Message(); msg != "" {
		payload["error_description"] = msg
	}

	events := span.Events()
	for i := 0; i < events.Len(); i++ {
		ev := events.At(i)
		if ev.Name() == "exception" {
			payload["exception"] = ev.Attributes().AsRaw()
			break
		}
	}

	return payload
}

func deriveSessionID(traceID string) string {
	if len(traceID) < 16 {
		return fmt.Sprintf("ses_%s", traceID)
	}
	return fmt.Sprintf("ses_%s", traceID[:16])
}
