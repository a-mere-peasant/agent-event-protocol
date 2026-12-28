package aep

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateEventNoSSRFAndEmbeddedToolCalled(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Must NOT hit external URLs (SSRF eliminated)
	schemaRef := srv.URL + "/evil.schema.json"
	ev, err := CreateEvent("agent://t", EventTypeTaskCreated, "ses_1", "trc_1", map[string]any{"$schema": schemaRef}, nil)
	if err != nil {
		t.Fatalf("CreateEvent failed: %v", err)
	}
	res, err := ValidateEvent(ev)
	if err != nil {
		t.Fatalf("ValidateEvent failed: %v", err)
	}
	if hit {
		t.Fatal("ValidateEvent performed an outbound HTTP request (SSRF regression)")
	}
	if !res.Valid || len(res.Warnings) == 0 {
		t.Fatalf("expected valid=true with warning for unknown $schema, got %+v", res)
	}

	// Embedded tool-called.schema.json rejects invalid payloads as blocking error
	badTool, _ := CreateEvent("agent://t", EventTypeToolCalled, "ses_1", "trc_1", map[string]any{
		"$schema": "https://aep.dev/schemas/payloads/tool-called.schema.json",
	}, nil)
	resBad, err := ValidateEvent(badTool)
	if err != nil {
		t.Fatalf("ValidateEvent failed: %v", err)
	}
	if resBad.Valid || len(resBad.Errors) == 0 {
		t.Fatalf("expected invalid tool-called payload to fail validation, got %+v", resBad)
	}

	// Valid tool-called payload passes
	goodTool, _ := CreateEvent("agent://t", EventTypeToolCalled, "ses_1", "trc_1", map[string]any{
		"$schema":   "https://aep.dev/schemas/payloads/tool-called.schema.json",
		"tool_name": "search",
		"arguments": map[string]any{"q": "hello"},
	}, nil)
	resGood, err := ValidateEvent(goodTool)
	if err != nil || !resGood.Valid {
		t.Fatalf("expected valid tool-called payload, got err=%v res=%+v", err, resGood)
	}
}

func TestAuditBundleRejectsNonStringVersionAndAlg(t *testing.T) {
	bundle := map[string]any{
		"aep_audit_version": 123,
		"manifest": map[string]any{
			"aep_audit_version":  "0.1.0",
			"content_digest_alg": 999,
			"event_count":        0,
		},
		"events":    []any{},
		"signature": map[string]any{"alg": "hmac-sha256", "value": "AAAA"},
	}
	res := VerifyAuditBundle(bundle, "secret")
	if res.Valid {
		t.Fatal("expected tampered non-string version/alg bundle to fail verification")
	}
	joined := strings.Join(res.Errors, "; ")
	if !strings.Contains(joined, "aep_audit_version") || !strings.Contains(joined, "content_digest_alg") {
		t.Fatalf("expected both version and alg errors, got: %s", joined)
	}
}

func TestClientStringRedactsSuffixAndEscapesPath(t *testing.T) {
	var seenRawPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenRawPath = r.URL.EscapedPath()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"session_id":"s1","trace_id":"t1","source":"a","event_count":0,"started_at":"","updated_at":""}`))
	}))
	defer srv.Close()

	c := NewClientWithURL(srv.URL + "/")
	defer c.Close()
	c.SetAPIKey("aep_secretvalue9876")
	s := c.String()
	if strings.Contains(s, "9876") {
		t.Fatalf("Client.String leaked API key suffix: %s", s)
	}

	_, err := c.GetSession(context.Background(), "../admin")
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if !strings.Contains(seenRawPath, "..%2Fadmin") {
		t.Fatalf("expected escaped path segment ..%%2Fadmin, got %s", seenRawPath)
	}
}

func TestHTTP403MapsToAuthAndRetryAfterClamped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"Insufficient scope"}`))
	}))
	defer srv.Close()

	c := NewClientWithURL(srv.URL)
	c.SetMaxRetries(0)
	defer c.Close()
	_, err := c.GetMetrics(context.Background())
	var authErr *ErrAuth
	if !errors.As(err, &authErr) {
		t.Fatalf("expected ErrAuth on 403, got %T (%v)", err, err)
	}
	if ParseRetryAfter("-5") != 0 || ParseRetryAfter("") != 0 {
		t.Fatalf("expected negative/empty Retry-After to clamp to 0")
	}
}

func TestVerifyWebhookSignature(t *testing.T) {
	secret := "whsec_go_test"
	body := []byte(`{"ok":true}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if !VerifyWebhookSignature(body, "hmac-sha256="+sig, secret) {
		t.Fatal("expected valid webhook signature")
	}
	if VerifyWebhookSignature([]byte(`{"ok":false}`), "hmac-sha256="+sig, secret) {
		t.Fatal("expected tampered body to fail")
	}
}

func TestEventIDFormatTimestampAndExtraFields(t *testing.T) {
	ct := "application/json"
	ev, err := CreateEvent("agent://go", EventTypeTaskCreated, "ses_1", "trc_1", map[string]any{"k": "v"}, &CreateEventOptions{
		ContentType: &ct,
		ExtraFields: map[string]any{"custom_top": "preserved"},
	})
	if err != nil {
		t.Fatalf("CreateEvent failed: %v", err)
	}
	if !strings.HasPrefix(ev.ID, "evt_") || len(ev.ID) != 36 {
		t.Fatalf("expected evt_<32hex> ID, got %s", ev.ID)
	}
	if !strings.HasSuffix(ev.Time, "Z") || len(ev.Time) != 24 {
		t.Fatalf("expected millisecond UTC RFC3339 timestamp, got %s", ev.Time)
	}
	raw, _ := json.Marshal(ev)
	var roundTrip Event
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if roundTrip.ContentType == nil || *roundTrip.ContentType != ct {
		t.Fatalf("ContentType lost on round-trip")
	}
	if roundTrip.ExtraFields["custom_top"] != "preserved" {
		t.Fatalf("ExtraFields lost on round-trip: %+v", roundTrip.ExtraFields)
	}
}

func TestClientConcurrentMutationRaceFree(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := NewClientWithURL(srv.URL)
	defer c.Close()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c.SetAPIKey("aep_key_12345")
			c.SetTimeout(5 * time.Second)
			_, _ = c.GetHealth(context.Background())
		}(i)
	}
	wg.Wait()
}
