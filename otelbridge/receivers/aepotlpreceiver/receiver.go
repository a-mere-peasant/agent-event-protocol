package aepotlpreceiver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap"
)

const maxRequestBodyBytes = 10 << 20 // 10 MiB

type aepOTLPReceiver struct {
	cfg           *Config
	logger        *zap.Logger
	traceConsumer consumer.Traces
	logConsumer   consumer.Logs
	server        *http.Server
}

func newReceiver(cfg *Config, logger *zap.Logger, tc consumer.Traces, lc consumer.Logs) *aepOTLPReceiver {
	return &aepOTLPReceiver{
		cfg:           cfg,
		logger:        logger,
		traceConsumer: tc,
		logConsumer:   lc,
	}
}

func (r *aepOTLPReceiver) Start(_ context.Context, _ component.Host) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/events", r.handleEvents)
	mux.HandleFunc("/events/batch", r.handleEvents)
	mux.HandleFunc("/webhook", r.handleWebhook)

	ln, err := net.Listen("tcp", r.cfg.Endpoint)
	if err != nil {
		return err
	}
	r.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if serveErr := r.server.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			r.logger.Error("aepotlp receiver server error", zap.Error(serveErr))
		}
	}()
	return nil
}

func (r *aepOTLPReceiver) Shutdown(ctx context.Context) error {
	if r.server == nil {
		return nil
	}
	return r.server.Shutdown(ctx)
}

func (r *aepOTLPReceiver) readBody(w http.ResponseWriter, req *http.Request) ([]byte, bool) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, false
	}
	limited := http.MaxBytesReader(w, req.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		http.Error(w, "failed reading body", http.StatusBadRequest)
		return nil, false
	}
	return body, true
}

func (r *aepOTLPReceiver) handleEvents(w http.ResponseWriter, req *http.Request) {
	body, ok := r.readBody(w, req)
	if !ok {
		return
	}
	events, err := decodeEvents(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := r.dispatch(req.Context(), events); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"accepted":true}`))
}

func (r *aepOTLPReceiver) handleWebhook(w http.ResponseWriter, req *http.Request) {
	body, ok := r.readBody(w, req)
	if !ok {
		return
	}
	if secret := string(r.cfg.WebhookSecret); secret != "" {
		sig := req.Header.Get("X-AEP-Signature")
		if !verifyWebhookSignature(body, sig, secret) {
			http.Error(w, "invalid webhook signature", http.StatusUnauthorized)
			return
		}
	}
	var wrapper struct {
		Event map[string]any `json:"event"`
	}
	if err := json.Unmarshal(body, &wrapper); err != nil || wrapper.Event == nil {
		http.Error(w, "invalid webhook payload", http.StatusBadRequest)
		return
	}
	if err := r.dispatch(req.Context(), []map[string]any{wrapper.Event}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"accepted":true}`))
}

func verifyWebhookSignature(body []byte, headerValue, secret string) bool {
	if headerValue == "" || secret == "" {
		return false
	}
	const prefix = "hmac-sha256="
	provided := strings.TrimSpace(headerValue)
	if strings.HasPrefix(provided, prefix) {
		provided = strings.TrimSpace(strings.TrimPrefix(provided, prefix))
	}
	if provided == "" {
		return false
	}
	got, err := base64.StdEncoding.DecodeString(provided)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

func decodeEvents(body []byte) ([]map[string]any, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, errors.New("empty request body")
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []map[string]any
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, err
	}
	if rawEvents, ok := obj["events"].([]any); ok {
		out := make([]map[string]any, 0, len(rawEvents))
		for _, item := range rawEvents {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out, nil
	}
	return []map[string]any{obj}, nil
}

func (r *aepOTLPReceiver) dispatch(ctx context.Context, events []map[string]any) error {
	if len(events) == 0 {
		return nil
	}
	if r.traceConsumer != nil {
		if err := r.traceConsumer.ConsumeTraces(ctx, eventsToTraces(events)); err != nil {
			return err
		}
	}
	if r.logConsumer != nil {
		if err := r.logConsumer.ConsumeLogs(ctx, eventsToLogs(events)); err != nil {
			return err
		}
	}
	return nil
}

func toTraceID(raw string) pcommon.TraceID {
	var tid pcommon.TraceID
	if len(raw) == 32 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 16 {
			copy(tid[:], b)
			return tid
		}
	}
	sum := sha256.Sum256([]byte(raw))
	copy(tid[:], sum[:16])
	return tid
}

func toSpanID(raw string) pcommon.SpanID {
	var sid pcommon.SpanID
	if len(raw) == 16 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 8 {
			copy(sid[:], b)
			return sid
		}
	}
	sum := sha256.Sum256([]byte(raw))
	copy(sid[:], sum[:8])
	return sid
}

func parseEventTime(ev map[string]any) pcommon.Timestamp {
	if s, ok := ev["time"].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return pcommon.NewTimestampFromTime(t)
		}
	}
	return pcommon.NewTimestampFromTime(time.Now().UTC())
}

func strField(ev map[string]any, key string) string {
	if v, ok := ev[key].(string); ok {
		return v
	}
	return ""
}

func eventsToTraces(events []map[string]any) ptrace.Traces {
	td := ptrace.NewTraces()
	bySource := make(map[string]ptrace.SpanSlice)

	for _, ev := range events {
		source := strField(ev, "source")
		if source == "" {
			source = "agent://unknown"
		}
		spans, ok := bySource[source]
		if !ok {
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("service.name", strings.TrimPrefix(source, "agent://"))
			rs.Resource().Attributes().PutStr("aep.source", source)
			spans = rs.ScopeSpans().AppendEmpty().Spans()
			bySource[source] = spans
		}
		sp := spans.AppendEmpty()
		evType := strField(ev, "type")
		evID := strField(ev, "id")
		sp.SetTraceID(toTraceID(strField(ev, "trace_id")))
		sp.SetSpanID(toSpanID(evID))
		if cause := strField(ev, "causation_id"); cause != "" {
			sp.SetParentSpanID(toSpanID(cause))
		}
		name := strField(ev, "subject")
		if name == "" {
			name = evType
		}
		sp.SetName(name)
		ts := parseEventTime(ev)
		sp.SetStartTimestamp(ts)
		sp.SetEndTimestamp(ts)
		sp.Attributes().PutStr("aep.event.id", evID)
		sp.Attributes().PutStr("aep.event.type", evType)
		if sid := strField(ev, "session_id"); sid != "" {
			sp.Attributes().PutStr("aep.session_id", sid)
		}
		if evType == "task.failed" || evType == "error.raised" || evType == "policy.blocked" {
			sp.Status().SetCode(ptrace.StatusCodeError)
			sp.Status().SetMessage(evType)
		} else {
			sp.Status().SetCode(ptrace.StatusCodeOk)
		}
	}
	return td
}

func eventsToLogs(events []map[string]any) plog.Logs {
	ld := plog.NewLogs()
	bySource := make(map[string]plog.LogRecordSlice)

	for _, ev := range events {
		source := strField(ev, "source")
		if source == "" {
			source = "agent://unknown"
		}
		recs, ok := bySource[source]
		if !ok {
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", strings.TrimPrefix(source, "agent://"))
			rl.Resource().Attributes().PutStr("aep.source", source)
			recs = rl.ScopeLogs().AppendEmpty().LogRecords()
			bySource[source] = recs
		}
		rec := recs.AppendEmpty()
		evType := strField(ev, "type")
		rec.SetTimestamp(parseEventTime(ev))
		rec.SetTraceID(toTraceID(strField(ev, "trace_id")))
		rec.SetSpanID(toSpanID(strField(ev, "id")))
		rec.Body().SetStr(evType)
		rec.Attributes().PutStr("aep.event.id", strField(ev, "id"))
		rec.Attributes().PutStr("aep.event.type", evType)
		if evType == "task.failed" || evType == "error.raised" || evType == "policy.blocked" {
			rec.SetSeverityNumber(plog.SeverityNumberError)
			rec.SetSeverityText("ERROR")
		} else {
			rec.SetSeverityNumber(plog.SeverityNumberInfo)
			rec.SetSeverityText("INFO")
		}
	}
	return ld
}
