// Package otel provides OpenTelemetry integration for AEP.
// It includes span-to-event mapping and SpanExporters for sending spans to AEP.
package otel

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/surpradhan/agent-event-protocol/sdks/go/aep"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/trace"
)

// DeterministicEventID returns the canonical evt_<32hex> identifier matching
// the AEP server (src/otlp.js), Node SDK, and Python SDK so parent/child
// causation_id links always resolve to real stored events.
func DeterministicEventID(traceID, spanID, phase string) string {
	sum := sha256.Sum256([]byte("otel:" + traceID + ":" + spanID + ":" + phase))
	return "evt_" + hex.EncodeToString(sum[:])[:32]
}

// MapSpanToEvent converts an OTEL ReadOnlySpan to a single AEP event with
// deterministic event IDs, resource fallback, GenAI/Vercel AI SDK semantics,
// and error-status mapping.
func MapSpanToEvent(span trace.ReadOnlySpan, resource map[string]string) (*aep.Event, error) {
	events, err := mapSpan(span, resource, false)
	if err != nil {
		return nil, err
	}
	return events[len(events)-1], nil
}

// MapSpanToEvents converts an OTEL ReadOnlySpan into correlated AEP v0.2.0
// lifecycle events (e.g. tool.called + tool.result/error.raised, task.created +
// task.completed/task.failed, handoff.started + handoff.completed, plus
// memory.read, memory.write, policy.blocked, and task.updated span events).
func MapSpanToEvents(span trace.ReadOnlySpan, resource map[string]string) ([]*aep.Event, error) {
	return mapSpan(span, resource, true)
}

func resolveServiceName(span trace.ReadOnlySpan, resource map[string]string) string {
	if s := resource["service.name"]; s != "" {
		return s
	}
	if res := span.Resource(); res != nil {
		for _, kv := range res.Attributes() {
			if string(kv.Key) == "service.name" {
				if v := kv.Value.AsString(); v != "" {
					return v
				}
			}
		}
	}
	return "unknown"
}

func mapSpan(span trace.ReadOnlySpan, resource map[string]string, emitLifecycle bool) ([]*aep.Event, error) {
	spanName := span.Name()
	spanKind := span.SpanKind().String()
	attrs := attrsToMap(span.Attributes())
	traceID := formatTraceID(span.SpanContext().TraceID())
	spanID := formatSpanID(span.SpanContext().SpanID())

	serviceName := resolveServiceName(span, resource)
	source := fmt.Sprintf("agent://%s", serviceName)
	sessionID := deriveSessionID(traceID)
	if rawSess, ok := attrs["aep.session_id"].(string); ok && rawSess != "" {
		sessionID = rawSess
	}

	var parentCause *string
	if parent := span.Parent(); parent.HasSpanID() {
		cid := DeterministicEventID(traceID, formatSpanID(parent.SpanID()), "start")
		parentCause = &cid
	}

	startID := DeterministicEventID(traceID, spanID, "start")
	endID := DeterministicEventID(traceID, spanID, "end")
	startTime := span.StartTime().UTC()
	endTime := span.EndTime().UTC()
	if endTime.IsZero() {
		endTime = startTime
	}

	payload := buildPayload(attrs, spanName, spanKind)
	errored := span.Status().Code == codes.Error

	makeEvent := func(id string, evType aep.EventType, cause *string, p map[string]interface{}, ts bool) (*aep.Event, error) {
		opts := &aep.CreateEventOptions{
			Subject:     &spanName,
			CausationID: cause,
		}
		ev, err := aep.CreateEvent(source, evType, sessionID, traceID, p, opts)
		if err != nil {
			return nil, err
		}
		ev.ID = id
		if ts && !startTime.IsZero() {
			ev.Time = startTime.Format("2006-01-02T15:04:05.000Z")
		} else if !ts && !endTime.IsZero() {
			ev.Time = endTime.Format("2006-01-02T15:04:05.000Z")
		}
		return ev, nil
	}

	// Policy blocked
	if isPolicyBlocked(span, attrs) {
		payload["policy"] = stringAttr(attrs, "aep.policy", "otel_policy")
		payload["reason"] = stringAttr(attrs, "aep.policy.reason", span.Status().Description)
		ev, err := makeEvent(startID, aep.EventTypePolicyBlocked, parentCause, payload, true)
		if err != nil {
			return nil, err
		}
		return []*aep.Event{ev}, nil
	}

	// Memory operations
	if memType, ok := memoryEventType(spanName, attrs); ok {
		ev, err := makeEvent(startID, memType, parentCause, payload, true)
		if err != nil {
			return nil, err
		}
		return []*aep.Event{ev}, nil
	}

	// Explicit single event type overrides
	if rawType, ok := attrs["aep.event.type"].(string); ok {
		switch aep.EventType(rawType) {
		case aep.EventTypeTaskUpdated, aep.EventTypeErrorRaised:
			p := payload
			if aep.EventType(rawType) == aep.EventTypeErrorRaised {
				p = buildErrorPayload(span, attrs)
			}
			ev, err := makeEvent(startID, aep.EventType(rawType), parentCause, p, true)
			if err != nil {
				return nil, err
			}
			return []*aep.Event{ev}, nil
		}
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
		ev, err := makeEvent(endID, endType, parentCause, endPayload, false)
		if err != nil {
			return nil, err
		}
		return []*aep.Event{ev}, nil
	}

	startEv, err := makeEvent(startID, startType, parentCause, payload, true)
	if err != nil {
		return nil, err
	}
	out := []*aep.Event{startEv}

	for idx, se := range span.Events() {
		evType := aep.EventTypeTaskUpdated
		if se.Name == "exception" {
			evType = aep.EventTypeErrorRaised
		}
		evPayload := map[string]interface{}{
			"span_name":  spanName,
			"event_name": se.Name,
		}
		if len(se.Attributes) > 0 {
			evPayload["attributes"] = attrsToMap(se.Attributes)
		}
		midID := DeterministicEventID(traceID, spanID, fmt.Sprintf("ev_%d", idx))
		midEv, err := makeEvent(midID, evType, &startID, evPayload, true)
		if err != nil {
			return nil, err
		}
		if !se.Time.IsZero() {
			midEv.Time = se.Time.UTC().Format("2006-01-02T15:04:05.000Z")
		}
		out = append(out, midEv)
	}

	endEv, err := makeEvent(endID, endType, &startID, endPayload, false)
	if err != nil {
		return nil, err
	}
	out = append(out, endEv)
	return out, nil
}

func stringAttr(attrs map[string]interface{}, key, fallback string) string {
	if v, ok := attrs[key].(string); ok && v != "" {
		return v
	}
	return fallback
}

func isPolicyBlocked(span trace.ReadOnlySpan, attrs map[string]interface{}) bool {
	if attrs["aep.event.type"] == "policy.blocked" {
		return true
	}
	if b, ok := attrs["aep.policy.blocked"].(bool); ok && b {
		return true
	}
	if b, ok := attrs["policy.blocked"].(bool); ok && b {
		return true
	}
	msg := strings.ToLower(span.Status().Description)
	return strings.Contains(msg, "policy blocked") || strings.Contains(msg, "guardrail blocked")
}

func memoryEventType(name string, attrs map[string]interface{}) (aep.EventType, bool) {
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

func isTaskSpan(name string) bool {
	return strings.Contains(strings.ToLower(name), "task")
}

func isToolSpan(name, kind string) bool {
	k := strings.ToUpper(kind)
	return strings.Contains(strings.ToLower(name), "tool") &&
		(k == "CLIENT" || k == "SERVER")
}

func isToolSpanWithAttrs(name, kind string, attrs map[string]interface{}) bool {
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

func isHandoffSpanWithAttrs(name string, attrs map[string]interface{}) bool {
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

// isErrorSpan reports whether the span represents an error event (not merely a
// failure). It maps to error.raised only when the span has an error status AND
// its name contains "error"; task spans with error status map to task.failed.
func isErrorSpan(span trace.ReadOnlySpan) bool {
	return span.Status().Code == codes.Error &&
		strings.Contains(strings.ToLower(span.Name()), "error")
}

// attrsToMap converts an OTEL attribute slice to a plain map for payload use.
func attrsToMap(kvs []attribute.KeyValue) map[string]interface{} {
	m := make(map[string]interface{}, len(kvs))
	for _, kv := range kvs {
		m[string(kv.Key)] = kv.Value.AsInterface()
	}
	return m
}

func buildPayload(attrs map[string]interface{}, spanName, spanKind string) map[string]interface{} {
	payload := map[string]interface{}{
		"span_name": spanName,
		"span_kind": spanKind,
	}

	genAIAttrs := make(map[string]interface{})
	customAttrs := make(map[string]interface{})

	for k, v := range attrs {
		if strings.HasPrefix(k, "gen_ai.") {
			genAIAttrs[k] = v
		} else {
			customAttrs[k] = v
		}
	}

	if len(genAIAttrs) > 0 {
		payload["gen_ai"] = genAIAttrs
	}

	if len(customAttrs) > 0 {
		payload["attributes"] = customAttrs
	}

	return payload
}

func buildErrorPayload(span trace.ReadOnlySpan, attrs map[string]interface{}) map[string]interface{} {
	payload := buildPayload(attrs, span.Name(), span.SpanKind().String())

	if desc := span.Status().Description; desc != "" {
		payload["error_description"] = desc
	}

	for _, ev := range span.Events() {
		if ev.Name == "exception" {
			payload["exception"] = attrsToMap(ev.Attributes)
			break
		}
	}

	return payload
}

func formatTraceID(traceID [16]byte) string {
	return fmt.Sprintf("%032x", traceID)
}

func formatSpanID(spanID [8]byte) string {
	return fmt.Sprintf("%016x", spanID)
}

func deriveSessionID(traceID string) string {
	// Derive session ID from trace_id to ensure sessions group by distributed execution.
	// Use first 16 hex chars of trace_id (64 bits entropy) to prevent collisions
	// while maintaining consistency across all spans in a trace.
	if len(traceID) < 16 {
		return fmt.Sprintf("ses_%s", traceID)
	}
	return fmt.Sprintf("ses_%s", traceID[:16])
}
