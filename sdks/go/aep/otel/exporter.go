package otel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/surpradhan/agent-event-protocol/sdks/go/aep"
	"go.opentelemetry.io/otel/sdk/trace"
)

// ExporterOption configures an AEPSpanExporter.
type ExporterOption func(*AEPSpanExporter)

// WithResource sets fallback resource attributes when spans omit service.name.
func WithResource(res map[string]string) ExporterOption {
	return func(e *AEPSpanExporter) { e.resource = res }
}

// WithBatchSize sets the maximum number of events sent per HTTP batch request.
func WithBatchSize(size int) ExporterOption {
	return func(e *AEPSpanExporter) {
		if size > 0 {
			e.batchSize = size
		}
	}
}

// WithEmitLifecycle toggles paired start/end lifecycle emission (default true).
func WithEmitLifecycle(enabled bool) ExporterOption {
	return func(e *AEPSpanExporter) { e.emitLifecycle = enabled }
}

// WithHTTPClient injects a custom HTTP client (useful for tests).
func WithHTTPClient(hc *http.Client) ExporterOption {
	return func(e *AEPSpanExporter) {
		if hc != nil {
			e.httpClient = hc
		}
	}
}

// AEPSpanExporter implements go.opentelemetry.io/otel/sdk/trace.SpanExporter,
// converting spans into deterministic AEP v0.2.0 lifecycle events and posting
// them to POST /events/batch (falling back to POST /events on 404/405).
type AEPSpanExporter struct {
	serverURL     string
	apiKey        string
	resource      map[string]string
	batchSize     int
	emitLifecycle bool
	httpClient    *http.Client

	mu     sync.Mutex
	closed bool
}

var _ trace.SpanExporter = (*AEPSpanExporter)(nil)

// NewAEPSpanExporter constructs a ready-to-use OTel SpanExporter targeting AEP.
func NewAEPSpanExporter(serverURL, apiKey string, opts ...ExporterOption) *AEPSpanExporter {
	e := &AEPSpanExporter{
		serverURL:     strings.TrimRight(strings.TrimSpace(serverURL), "/"),
		apiKey:        apiKey,
		batchSize:     100,
		emitLifecycle: true,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// ExportSpans maps and exports a batch of OTel spans to the AEP server.
func (e *AEPSpanExporter) ExportSpans(ctx context.Context, spans []trace.ReadOnlySpan) error {
	e.mu.Lock()
	closed := e.closed
	e.mu.Unlock()
	if closed {
		return errors.New("aep otel exporter is shut down")
	}
	if len(spans) == 0 {
		return nil
	}

	events := make([]*aep.Event, 0, len(spans)*2)
	for _, span := range spans {
		mapped, err := mapSpan(span, e.resource, e.emitLifecycle)
		if err != nil {
			return fmt.Errorf("mapping span %q: %w", span.Name(), err)
		}
		events = append(events, mapped...)
	}

	for i := 0; i < len(events); i += e.batchSize {
		end := i + e.batchSize
		if end > len(events) {
			end = len(events)
		}
		if err := e.postBatch(ctx, events[i:end]); err != nil {
			return err
		}
	}
	return nil
}

func (e *AEPSpanExporter) postBatch(ctx context.Context, batch []*aep.Event) error {
	payload, err := json.Marshal(map[string]any{"events": batch})
	if err != nil {
		return fmt.Errorf("marshalling batch: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.serverURL+"/events/batch", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if e.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+e.apiKey)
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		for _, ev := range batch {
			if err := e.postSingle(ctx, ev); err != nil {
				return err
			}
		}
		return nil
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("aep batch export failed with HTTP %d", resp.StatusCode)
	}
	return nil
}

func (e *AEPSpanExporter) postSingle(ctx context.Context, ev *aep.Event) error {
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.serverURL+"/events", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if e.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+e.apiKey)
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("aep single export failed with HTTP %d", resp.StatusCode)
	}
	return nil
}

// Shutdown closes idle connections and prevents future exports.
func (e *AEPSpanExporter) Shutdown(_ context.Context) error {
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	if e.httpClient != nil {
		e.httpClient.CloseIdleConnections()
	}
	return nil
}
