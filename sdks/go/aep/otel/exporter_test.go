package otel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/resource"
	"go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestMapSpanToEventsLifecycleAndResource(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	res := resource.NewWithAttributes("", attribute.String("service.name", "planner-go"))
	tp := trace.NewTracerProvider(trace.WithResource(res), trace.WithSpanProcessor(recorder))
	defer tp.Shutdown(context.Background())

	tr := tp.Tracer("test")
	ctx, root := tr.Start(context.Background(), "plan")
	_, tool := tr.Start(ctx, "ai.toolCall")
	tool.SetAttributes(
		attribute.String("ai.operationId", "ai.toolCall"),
		attribute.String("gen_ai.tool.name", "search"),
	)
	tool.SetStatus(codes.Error, "timeout")
	tool.End()
	root.End()

	spans := recorder.Ended()
	if len(spans) != 2 {
		t.Fatalf("expected 2 spans, got %d", len(spans))
	}

	toolEvents, err := MapSpanToEvents(spans[0], nil)
	if err != nil {
		t.Fatalf("MapSpanToEvents(tool): %v", err)
	}
	if len(toolEvents) != 2 {
		t.Fatalf("expected 2 lifecycle events for tool, got %d", len(toolEvents))
	}
	if toolEvents[0].Source != "agent://planner-go" {
		t.Errorf("expected span resource source agent://planner-go, got %s", toolEvents[0].Source)
	}
	if toolEvents[0].Type != "tool.called" || toolEvents[1].Type != "error.raised" {
		t.Errorf("expected tool.called -> error.raised, got %s -> %s", toolEvents[0].Type, toolEvents[1].Type)
	}
	if toolEvents[1].CausationID == nil || *toolEvents[1].CausationID != toolEvents[0].ID {
		t.Errorf("expected end causation_id to equal start event id")
	}
}

func TestAEPSpanExporterPostsBatch(t *testing.T) {
	var received int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/events/batch" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		var body struct {
			Events []map[string]any `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode batch: %v", err)
		}
		received += len(body.Events)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":2}`))
	}))
	defer srv.Close()

	recorder := tracetest.NewSpanRecorder()
	tp := trace.NewTracerProvider(trace.WithSpanProcessor(recorder))
	defer tp.Shutdown(context.Background())

	_, span := tp.Tracer("t").Start(context.Background(), "work")
	span.End()

	exp := NewAEPSpanExporter(srv.URL, "k1", WithBatchSize(10))
	if err := exp.ExportSpans(context.Background(), recorder.Ended()); err != nil {
		t.Fatalf("ExportSpans failed: %v", err)
	}
	if received != 2 {
		t.Fatalf("expected 2 lifecycle events posted, got %d", received)
	}
	if err := exp.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if err := exp.ExportSpans(context.Background(), recorder.Ended()); err == nil {
		t.Fatal("expected error exporting after Shutdown")
	}
}
