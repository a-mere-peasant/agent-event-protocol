package aepexporter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/surpradhan/agent-event-protocol/sdks/go/aep"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap"
)

// aepExporter converts OTEL traces and logs to AEP events and posts them in
// batches to /events/batch (falling back to single-event EmitBatch on 404/405).
type aepExporter struct {
	cfg        *Config
	client     *aep.Client
	httpClient *http.Client
	serverURL  string
	logger     *zap.Logger
}

func newAEPExporter(cfg *Config, logger *zap.Logger) *aepExporter {
	serverURL := strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	client := aep.NewClientWithURL(serverURL)
	if string(cfg.APIKey) != "" {
		client.SetAPIKey(string(cfg.APIKey))
	}
	timeout := cfg.TimeoutSettings.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &aepExporter{
		cfg:        cfg,
		client:     client,
		httpClient: &http.Client{Timeout: timeout},
		serverURL:  serverURL,
		logger:     logger,
	}
}

func (e *aepExporter) consumeTraces(ctx context.Context, td ptrace.Traces) error {
	events := tracesToEvents(td, e.cfg.shouldEmitLifecycle())
	return e.sendEvents(ctx, events)
}

func (e *aepExporter) consumeLogs(ctx context.Context, ld plog.Logs) error {
	events := logsToEvents(ld)
	return e.sendEvents(ctx, events)
}

func (e *aepExporter) sendEvents(ctx context.Context, events []*aep.Event) error {
	if len(events) == 0 {
		return nil
	}

	if secret := string(e.cfg.HMACSecret); secret != "" {
		for i, ev := range events {
			if ev.Signature == nil {
				signed, err := aep.SignEvent(ev, secret)
				if err != nil {
					return consumererror.NewPermanent(fmt.Errorf("signing event %s: %w", ev.ID, err))
				}
				events[i] = signed
			}
		}
	}

	batchSize := e.cfg.BatchSize
	if batchSize <= 0 {
		batchSize = len(events)
	}

	for start := 0; start < len(events); start += batchSize {
		end := start + batchSize
		if end > len(events) {
			end = len(events)
		}
		if err := e.postBatch(ctx, events[start:end]); err != nil {
			return err
		}
	}

	return nil
}

func (e *aepExporter) postBatch(ctx context.Context, batch []*aep.Event) error {
	body, err := json.Marshal(map[string]any{"events": batch})
	if err != nil {
		return consumererror.NewPermanent(fmt.Errorf("marshalling batch: %w", err))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.serverURL+"/events/batch", bytes.NewReader(body))
	if err != nil {
		return consumererror.NewPermanent(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key := string(e.cfg.APIKey); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		if _, err := e.client.EmitBatch(ctx, batch); err != nil {
			return err
		}
		return nil
	}
	if resp.StatusCode == http.StatusBadRequest ||
		resp.StatusCode == http.StatusUnauthorized ||
		resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusUnprocessableEntity {
		return consumererror.NewPermanent(fmt.Errorf("aep batch rejected with HTTP %d", resp.StatusCode))
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("aep batch failed with HTTP %d", resp.StatusCode)
	}
	return nil
}

func (e *aepExporter) shutdown(context.Context) error {
	if e.httpClient != nil {
		e.httpClient.CloseIdleConnections()
	}
	return e.client.Close()
}
