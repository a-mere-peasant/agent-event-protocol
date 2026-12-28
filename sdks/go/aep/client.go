package aep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultServerURL is the default AEP server URL.
const DefaultServerURL = "http://localhost:8787"

// Client is a thread-safe synchronous AEP HTTP client with dedicated transport,
// env var auto-configuration, optional HMAC auto-signing, and jittered retries.
type Client struct {
	mu           sync.RWMutex
	serverURL    string
	apiKey       string
	hmacSecret   string
	httpClient   *http.Client
	timeout      time.Duration
	maxRetries   int
	backoffBase  time.Duration
	backoffMax   time.Duration
}

func newDefaultHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     90 * time.Second,
		},
	}
}

// NewClient creates a new AEP client reading AEP_INGEST_URL and AEP_API_KEY from the environment.
func NewClient() *Client {
	urlStr := os.Getenv("AEP_INGEST_URL")
	if urlStr == "" {
		urlStr = DefaultServerURL
	}
	c := NewClientWithURL(urlStr)
	if key := os.Getenv("AEP_API_KEY"); key != "" {
		c.SetAPIKey(key)
	}
	return c
}

// NewClientWithURL creates a new AEP client with a custom server URL (trailing slashes trimmed).
func NewClientWithURL(serverURL string) *Client {
	timeout := 30 * time.Second
	return &Client{
		serverURL:   strings.TrimRight(strings.TrimSpace(serverURL), "/"),
		httpClient:  newDefaultHTTPClient(timeout),
		timeout:     timeout,
		maxRetries:  3,
		backoffBase: 500 * time.Millisecond,
		backoffMax:  30 * time.Second,
	}
}

// SetAPIKey sets the API key for authentication (thread-safe).
func (c *Client) SetAPIKey(apiKey string) {
	c.mu.Lock()
	c.apiKey = apiKey
	c.mu.Unlock()
}

// SetHMACSecret sets an optional HMAC secret for automatic v2 event signing before Emit (thread-safe).
func (c *Client) SetHMACSecret(secret string) {
	c.mu.Lock()
	c.hmacSecret = secret
	c.mu.Unlock()
}

// SetMaxRetries sets the number of retry attempts after the initial request (0 disables retries).
func (c *Client) SetMaxRetries(maxRetries int) {
	if maxRetries < 0 {
		maxRetries = 0
	}
	c.mu.Lock()
	c.maxRetries = maxRetries
	c.mu.Unlock()
}

// SetTimeout sets the HTTP client timeout (thread-safe).
func (c *Client) SetTimeout(timeout time.Duration) {
	c.mu.Lock()
	c.timeout = timeout
	cloned := *c.httpClient
	cloned.Timeout = timeout
	c.httpClient = &cloned
	c.mu.Unlock()
}

// Close closes idle connections on this client's dedicated transport.
func (c *Client) Close() error {
	c.mu.RLock()
	hc := c.httpClient
	c.mu.RUnlock()
	if hc != nil {
		hc.CloseIdleConnections()
	}
	return nil
}

// String returns a redacted string representation revealing at most the first 4 chars (never the secret suffix).
func (c *Client) String() string {
	c.mu.RLock()
	serverURL := c.serverURL
	apiKey := c.apiKey
	c.mu.RUnlock()

	apiKeyDisplay := "none"
	if apiKey != "" {
		visible := 4
		if half := len(apiKey) / 2; half < visible {
			visible = half
		}
		if visible > 0 {
			apiKeyDisplay = apiKey[:visible] + "***"
		} else {
			apiKeyDisplay = "***"
		}
	}
	return fmt.Sprintf("Client{serverURL=%s, apiKey=%s}", serverURL, apiKeyDisplay)
}

func (c *Client) snapshot() (serverURL, apiKey, hmacSecret string, hc *http.Client, maxRetries int, base, maxBackoff time.Duration) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.serverURL, c.apiKey, c.hmacSecret, c.httpClient, c.maxRetries, c.backoffBase, c.backoffMax
}

func (c *Client) computeBackoff(attempt int, base, maxBackoff time.Duration, retryAfterSecs int) time.Duration {
	ceiling := time.Duration(float64(base) * math.Pow(2, float64(attempt)))
	if ceiling > maxBackoff || ceiling <= 0 {
		ceiling = maxBackoff
	}
	delay := time.Duration(rand.Float64() * float64(ceiling))
	ra := time.Duration(retryAfterSecs) * time.Second
	if ra > delay {
		delay = ra
	}
	if delay > maxBackoff {
		delay = maxBackoff
	}
	return delay
}

func (c *Client) doRequest(ctx context.Context, method, path string, query url.Values, body []byte, contentType string) (*HTTPResponse, error) {
	serverURL, apiKey, _, hc, maxRetries, base, maxBackoff := c.snapshot()
	fullURL := serverURL + path
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}

	for attempt := 0; attempt <= maxRetries; attempt++ {
		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
		if err != nil {
			return nil, NewConnectionError("failed to create request", err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+apiKey)
		}

		resp, err := hc.Do(req)
		if err != nil {
			if attempt < maxRetries && ctx.Err() == nil {
				delay := c.computeBackoff(attempt, base, maxBackoff, 0)
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil, NewConnectionError("request cancelled", ctx.Err())
				case <-timer.C:
				}
				continue
			}
			return nil, NewConnectionError("failed to send request", err)
		}

		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500) && attempt < maxRetries {
			ra := ParseRetryAfter(resp.Header.Get("Retry-After"))
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			delay := c.computeBackoff(attempt, base, maxBackoff, ra)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, NewConnectionError("request cancelled", ctx.Err())
			case <-timer.C:
			}
			continue
		}

		return HandleResponse(resp)
	}
	return nil, NewConnectionError("request retries exhausted", errors.New("unreachable"))
}

func (c *Client) getJSON(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	httpResp, err := c.doRequest(ctx, http.MethodGet, path, query, nil, "")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(httpResp.Body, &out); err != nil {
		return nil, NewValidationError("failed to parse JSON response", err)
	}
	return out, nil
}

func (c *Client) postJSON(ctx context.Context, path string, payload any) (map[string]any, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, NewValidationError("failed to marshal request body", err)
	}
	httpResp, err := c.doRequest(ctx, http.MethodPost, path, nil, data, "application/json")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(httpResp.Body, &out); err != nil {
		return nil, NewValidationError("failed to parse JSON response", err)
	}
	return out, nil
}

func (c *Client) patchJSON(ctx context.Context, path string, payload any) (map[string]any, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, NewValidationError("failed to marshal request body", err)
	}
	httpResp, err := c.doRequest(ctx, http.MethodPatch, path, nil, data, "application/json")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(httpResp.Body, &out); err != nil {
		return nil, NewValidationError("failed to parse JSON response", err)
	}
	return out, nil
}

// Emit validates (and auto-signs if HMAC secret is set) then POSTs a single event to /events.
func (c *Client) Emit(ctx context.Context, event *Event) (*EmitResponse, error) {
	if event == nil {
		return nil, NewValidationError("event cannot be nil", nil)
	}

	result, err := ValidateEvent(event)
	if err != nil {
		return nil, err
	}
	if !result.Valid {
		ve := NewValidationError(fmt.Sprintf("event validation failed: %s", strings.Join(result.Errors, "; ")), nil)
		ve.Errors = result.Errors
		return nil, ve
	}

	_, _, hmacSecret, _, _, _, _ := c.snapshot()
	toSend := event
	if hmacSecret != "" {
		signed, err := SignEvent(event, hmacSecret)
		if err != nil {
			return nil, err
		}
		toSend = signed
	}

	eventJSON, err := json.Marshal(toSend)
	if err != nil {
		return nil, NewValidationError("failed to marshal event", err)
	}

	httpResp, err := c.doRequest(ctx, http.MethodPost, "/events", nil, eventJSON, "application/json")
	if err != nil {
		return nil, err
	}
	return UnmarshalEmitResponse(httpResp.Body)
}

// EmitBatch sends multiple events sequentially to POST /events.
func (c *Client) EmitBatch(ctx context.Context, events []*Event) ([]*EmitResponse, error) {
	if len(events) == 0 {
		return []*EmitResponse{}, nil
	}
	results := make([]*EmitResponse, len(events))
	for i, event := range events {
		resp, err := c.Emit(ctx, event)
		if err != nil {
			return nil, err
		}
		results[i] = resp
	}
	return results, nil
}

// GetSessions lists sessions (paginated).
func (c *Client) GetSessions(ctx context.Context, limit int, cursor string) (map[string]any, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	return c.getJSON(ctx, "/sessions", q)
}

// GetSession retrieves a session by ID (path-escaped).
func (c *Client) GetSession(ctx context.Context, sessionID string) (*SessionResponse, error) {
	if sessionID == "" {
		return nil, NewValidationError("sessionID cannot be empty", nil)
	}
	httpResp, err := c.doRequest(ctx, http.MethodGet, "/sessions/"+url.PathEscape(sessionID), nil, nil, "")
	if err != nil {
		return nil, err
	}
	return UnmarshalSessionResponse(httpResp.Body)
}

// GetSessionEvents lists events for a session with optional filters.
func (c *Client) GetSessionEvents(ctx context.Context, sessionID, eventType, textQuery, role string, limit int, cursor string) (map[string]any, error) {
	q := url.Values{}
	if eventType != "" {
		q.Set("type", eventType)
	}
	if textQuery != "" {
		q.Set("q", textQuery)
	}
	if role != "" {
		q.Set("role", role)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	return c.getJSON(ctx, "/sessions/"+url.PathEscape(sessionID)+"/events", q)
}

// GetSessionTree retrieves a session and all descendant sessions.
func (c *Client) GetSessionTree(ctx context.Context, sessionID string) (map[string]any, error) {
	return c.getJSON(ctx, "/sessions/"+url.PathEscape(sessionID)+"/tree", nil)
}

// GetSessionExport exports a session as JSON.
func (c *Client) GetSessionExport(ctx context.Context, sessionID string) (map[string]any, error) {
	q := url.Values{"format": []string{"json"}}
	return c.getJSON(ctx, "/sessions/"+url.PathEscape(sessionID)+"/export", q)
}

// GetSessionExportCSV exports a session as raw CSV text.
func (c *Client) GetSessionExportCSV(ctx context.Context, sessionID string) (string, error) {
	q := url.Values{"format": []string{"csv"}}
	httpResp, err := c.doRequest(ctx, http.MethodGet, "/sessions/"+url.PathEscape(sessionID)+"/export", q, nil, "")
	if err != nil {
		return "", err
	}
	return string(httpResp.Body), nil
}

// GetAuditBundle retrieves the signed JSON audit bundle for a session.
func (c *Client) GetAuditBundle(ctx context.Context, sessionID string) (map[string]any, error) {
	return c.getJSON(ctx, "/sessions/"+url.PathEscape(sessionID)+"/audit-bundle", nil)
}

// GetAuditBundlePDF retrieves the rendered PDF audit report for a session.
func (c *Client) GetAuditBundlePDF(ctx context.Context, sessionID string) ([]byte, error) {
	q := url.Values{"format": []string{"pdf"}}
	httpResp, err := c.doRequest(ctx, http.MethodGet, "/sessions/"+url.PathEscape(sessionID)+"/audit-bundle", q, nil, "")
	if err != nil {
		return nil, err
	}
	return httpResp.Body, nil
}

// GetWorkflows lists workflows (paginated).
func (c *Client) GetWorkflows(ctx context.Context, limit int, cursor string) (map[string]any, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	return c.getJSON(ctx, "/workflows", q)
}

// GetWorkflow retrieves a workflow tree by trace_id.
func (c *Client) GetWorkflow(ctx context.Context, traceID string) (map[string]any, error) {
	return c.getJSON(ctx, "/workflows/"+url.PathEscape(traceID), nil)
}

// GetWorkflowGraph retrieves the event-level causation graph for a trace_id.
func (c *Client) GetWorkflowGraph(ctx context.Context, traceID string) (map[string]any, error) {
	return c.getJSON(ctx, "/workflows/"+url.PathEscape(traceID)+"/graph", nil)
}

// GetWorkflowAuditBundle retrieves the signed JSON audit bundle for a workflow.
func (c *Client) GetWorkflowAuditBundle(ctx context.Context, traceID string) (map[string]any, error) {
	return c.getJSON(ctx, "/workflows/"+url.PathEscape(traceID)+"/audit-bundle", nil)
}

// GetHealth checks server liveness (draining response body for keep-alive reuse).
func (c *Client) GetHealth(ctx context.Context) (bool, error) {
	httpResp, err := c.doRequest(ctx, http.MethodGet, "/health", nil, nil, "")
	if err != nil {
		return false, err
	}
	return httpResp.StatusCode == http.StatusOK, nil
}

// GetHealthDetail retrieves the full /health JSON body.
func (c *Client) GetHealthDetail(ctx context.Context) (map[string]any, error) {
	return c.getJSON(ctx, "/health", nil)
}

// GetReady checks server readiness (draining response body for keep-alive reuse).
func (c *Client) GetReady(ctx context.Context) (bool, error) {
	httpResp, err := c.doRequest(ctx, http.MethodGet, "/ready", nil, nil, "")
	if err != nil {
		return false, err
	}
	return httpResp.StatusCode == http.StatusOK, nil
}

// GetReadyDetail retrieves the full /ready JSON body.
func (c *Client) GetReadyDetail(ctx context.Context) (map[string]any, error) {
	return c.getJSON(ctx, "/ready", nil)
}

// GetMetrics retrieves server metrics.
func (c *Client) GetMetrics(ctx context.Context) (map[string]any, error) {
	return c.GetMetricsWindow(ctx, "", "")
}

// GetMetricsWindow retrieves server metrics optionally bounded by ISO-8601 since/until timestamps.
func (c *Client) GetMetricsWindow(ctx context.Context, since, until string) (map[string]any, error) {
	q := url.Values{}
	if since != "" {
		q.Set("since", since)
	}
	if until != "" {
		q.Set("until", until)
	}
	return c.getJSON(ctx, "/metrics", q)
}

// GetRejections lists recent rejected events for the tenant.
func (c *Client) GetRejections(ctx context.Context, limit int) (map[string]any, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	return c.getJSON(ctx, "/rejections", q)
}

// GetPolicyBlockedAnalytics retrieves policy.blocked analytics.
func (c *Client) GetPolicyBlockedAnalytics(ctx context.Context, since, until string) (map[string]any, error) {
	q := url.Values{}
	if since != "" {
		q.Set("since", since)
	}
	if until != "" {
		q.Set("until", until)
	}
	return c.getJSON(ctx, "/analytics/policy-blocked", q)
}

// GetPerformanceAnalytics retrieves latency percentile analytics.
func (c *Client) GetPerformanceAnalytics(ctx context.Context, since, until string) (map[string]any, error) {
	q := url.Values{}
	if since != "" {
		q.Set("since", since)
	}
	if until != "" {
		q.Set("until", until)
	}
	return c.getJSON(ctx, "/analytics/performance", q)
}

// GetAnomalies retrieves anomaly detection results.
func (c *Client) GetAnomalies(ctx context.Context, since, until string) (map[string]any, error) {
	q := url.Values{}
	if since != "" {
		q.Set("since", since)
	}
	if until != "" {
		q.Set("until", until)
	}
	return c.getJSON(ctx, "/analytics/anomalies", q)
}

// RunQuery executes a structured custom analytics query.
func (c *Client) RunQuery(ctx context.Context, spec map[string]any) (map[string]any, error) {
	return c.postJSON(ctx, "/analytics/query", spec)
}

// CreateWebhook registers a new webhook endpoint.
func (c *Client) CreateWebhook(ctx context.Context, body map[string]any) (map[string]any, error) {
	return c.postJSON(ctx, "/webhooks", body)
}

// ListWebhooks lists registered webhooks for the tenant.
func (c *Client) ListWebhooks(ctx context.Context) (map[string]any, error) {
	return c.getJSON(ctx, "/webhooks", nil)
}

// GetWebhook fetches a single webhook by ID.
func (c *Client) GetWebhook(ctx context.Context, webhookID string) (map[string]any, error) {
	return c.getJSON(ctx, "/webhooks/"+url.PathEscape(webhookID), nil)
}

// UpdateWebhook updates a webhook by ID.
func (c *Client) UpdateWebhook(ctx context.Context, webhookID string, body map[string]any) (map[string]any, error) {
	return c.patchJSON(ctx, "/webhooks/"+url.PathEscape(webhookID), body)
}

// DeleteWebhook deletes a webhook by ID.
func (c *Client) DeleteWebhook(ctx context.Context, webhookID string) error {
	_, err := c.doRequest(ctx, http.MethodDelete, "/webhooks/"+url.PathEscape(webhookID), nil, nil, "")
	return err
}

// GetWebhookDeliveries fetches delivery attempts for a webhook.
func (c *Client) GetWebhookDeliveries(ctx context.Context, webhookID string, limit int) (map[string]any, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	return c.getJSON(ctx, "/webhooks/"+url.PathEscape(webhookID)+"/deliveries", q)
}

// GetComplianceReport retrieves a compliance report (soc2, hipaa, gdpr, eu_ai_act).
func (c *Client) GetComplianceReport(ctx context.Context, framework, session, trace, since, until string) (map[string]any, error) {
	q := url.Values{"framework": []string{framework}}
	if session != "" {
		q.Set("session", session)
	}
	if trace != "" {
		q.Set("trace", trace)
	}
	if since != "" {
		q.Set("since", since)
	}
	if until != "" {
		q.Set("until", until)
	}
	return c.getJSON(ctx, "/compliance/report", q)
}
