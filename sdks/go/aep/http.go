package aep

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// MaxResponseBytes caps HTTP response reads to protect callers against OOM.
const MaxResponseBytes = 10 << 20 // 10 MiB

// HTTPResponse represents the raw response from an AEP server HTTP request.
type HTTPResponse struct {
	StatusCode int
	Body       []byte
	Headers    http.Header
}

// EmitResponse represents the response from POST /events.
type EmitResponse struct {
	Accepted  bool   `json:"accepted"`
	Duplicate bool   `json:"duplicate"`
	ID        string `json:"id"`
}

// SessionResponse represents session metadata from GET /sessions/{id}.
type SessionResponse struct {
	SessionID       string  `json:"session_id"`
	TraceID         string  `json:"trace_id"`
	Source          string  `json:"source"`
	ParentSessionID *string `json:"parent_session_id"`
	AgentRole       *string `json:"agent_role"`
	EventCount      int     `json:"event_count"`
	StartedAt       string  `json:"started_at"`
	UpdatedAt       string  `json:"updated_at"`
}

func extractErrorFields(body []byte) (string, []string) {
	var errData map[string]any
	if err := json.Unmarshal(body, &errData); err != nil {
		return "", nil
	}
	var msg string
	for _, key := range []string{"message", "detail", "error"} {
		if s, ok := errData[key].(string); ok && s != "" {
			msg = s
			break
		}
	}
	var errs []string
	if raw, ok := errData["errors"].([]any); ok {
		for _, item := range raw {
			if s, ok := item.(string); ok {
				errs = append(errs, s)
			}
		}
	}
	return msg, errs
}

// HandleResponse reads a bounded HTTP response and maps non-2xx statuses to typed AEP errors.
func HandleResponse(resp *http.Response) (*HTTPResponse, error) {
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return nil, NewConnectionError("failed to read response body", err)
	}
	if int64(len(body)) > MaxResponseBytes {
		return nil, NewServerError("response body exceeds maximum allowed size", resp.StatusCode, nil)
	}

	httpResp := &HTTPResponse{
		StatusCode: resp.StatusCode,
		Body:       body,
		Headers:    resp.Header,
	}

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated ||
		resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return httpResp, nil
	}

	errMsg, errList := extractErrorFields(body)

	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		if errMsg == "" {
			errMsg = "authentication failed"
		}
		return httpResp, NewAuthError(errMsg, nil)
	case http.StatusNotFound:
		if errMsg == "" {
			errMsg = "resource not found"
		}
		return httpResp, NewNotFoundError(errMsg, nil)
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		if errMsg == "" {
			errMsg = "event schema validation failed"
		}
		ve := NewValidationError(errMsg, nil)
		ve.Errors = errList
		return httpResp, ve
	case http.StatusTooManyRequests:
		retryAfter := ParseRetryAfter(resp.Header.Get("Retry-After"))
		if errMsg == "" {
			errMsg = "rate limit exceeded"
		}
		return httpResp, NewRateLimitError(errMsg, retryAfter, nil)
	}

	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		if errMsg == "" {
			errMsg = string(body)
		}
		ve := NewValidationError(errMsg, nil)
		ve.Errors = errList
		return httpResp, ve
	}

	if resp.StatusCode >= 500 {
		if errMsg == "" {
			errMsg = "server error"
		}
		return httpResp, NewServerError(errMsg, resp.StatusCode, nil)
	}

	return httpResp, nil
}

// ParseRetryAfter parses Retry-After (integer seconds or HTTP-date).
// Negative values and missing/unparseable headers return 0.
func ParseRetryAfter(retryAfter string) int {
	trimmed := strings.TrimSpace(retryAfter)
	if trimmed == "" {
		return 0
	}
	if secs, err := strconv.Atoi(trimmed); err == nil {
		if secs < 0 {
			return 0
		}
		return secs
	}
	if t, err := http.ParseTime(trimmed); err == nil {
		duration := time.Until(t)
		if duration < 0 {
			return 0
		}
		return int(duration.Seconds())
	}
	return 0
}

// UnmarshalEmitResponse unmarshals an emit response.
func UnmarshalEmitResponse(data []byte) (*EmitResponse, error) {
	var resp EmitResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, NewValidationError("failed to parse emit response", err)
	}
	return &resp, nil
}

// UnmarshalSessionResponse unmarshals a session response.
func UnmarshalSessionResponse(data []byte) (*SessionResponse, error) {
	var resp SessionResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, NewValidationError("failed to parse session response", err)
	}
	return &resp, nil
}
