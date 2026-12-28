package aepotlpreceiver

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.uber.org/zap"
)

func signWebhook(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "hmac-sha256=" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestHandleEventsAndSignedWebhook(t *testing.T) {
	traceSink := new(consumertest.TracesSink)
	logSink := new(consumertest.LogsSink)
	cfg := createDefaultConfig()
	cfg.WebhookSecret = "whsec_test"
	recv := newReceiver(cfg, zap.NewNop(), traceSink, logSink)

	// Single event -> traces + logs
	evBody := []byte(`{"id":"evt_0123456789abcdef0123456789abcdef","type":"tool.called","source":"agent://demo","trace_id":"trc_1","session_id":"ses_1","time":"2026-10-01T00:00:00.000Z"}`)
	req := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(evBody))
	w := httptest.NewRecorder()
	recv.handleEvents(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", w.Code, w.Body.String())
	}
	if traceSink.SpanCount() != 1 || logSink.LogRecordCount() != 1 {
		t.Fatalf("expected 1 span and 1 log, got %d / %d", traceSink.SpanCount(), logSink.LogRecordCount())
	}

	// Bad signature rejected
	whBody := []byte(`{"event":{"id":"evt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"policy.blocked","source":"agent://demo","trace_id":"trc_1"}}`)
	badReq := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(whBody))
	badReq.Header.Set("X-AEP-Signature", "hmac-sha256=bad")
	badW := httptest.NewRecorder()
	recv.handleWebhook(badW, badReq)
	if badW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid webhook signature, got %d", badW.Code)
	}

	// Valid signature accepted
	okReq := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(whBody))
	okReq.Header.Set("X-AEP-Signature", signWebhook(whBody, "whsec_test"))
	okW := httptest.NewRecorder()
	recv.handleWebhook(okW, okReq)
	if okW.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on valid webhook signature, got %d", okW.Code)
	}
	if traceSink.SpanCount() != 2 || logSink.LogRecordCount() != 2 {
		t.Fatalf("expected 2 spans and 2 logs, got %d / %d", traceSink.SpanCount(), logSink.LogRecordCount())
	}
	_ = context.Background()
}
