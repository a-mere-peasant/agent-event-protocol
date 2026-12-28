package aepexporter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap"
)

func TestExporterPermanentErrorOn400AndLogsSupport(t *testing.T) {
	srv400 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv400.Close()

	cfg := createDefaultConfig()
	cfg.ServerURL = srv400.URL
	cfg.APIKey = "secret-key"
	cfg.HMACSecret = "hmac-secret"
	exp := newAEPExporter(cfg, zap.NewNop())

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "svc")
	sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetName("work")
	sp.SetTraceID(testTraceID)
	sp.SetSpanID(pcommon.SpanID([8]byte{1, 2, 3, 4, 5, 6, 7, 8}))

	err := exp.consumeTraces(context.Background(), td)
	if err == nil || !consumererror.IsPermanent(err) {
		t.Fatalf("expected permanent consumer error on HTTP 400, got %v", err)
	}

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "logger")
	rec := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	rec.SetSeverityNumber(plog.SeverityNumberError)
	rec.Body().SetStr("boom")

	events := logsToEvents(ld)
	if len(events) != 1 || events[0].Type != "error.raised" {
		t.Fatalf("expected 1 error.raised log event, got %+v", events)
	}
}
