package aep

import (
	"context"
	"sync"
	"time"
)

// DefaultAsyncMaxConcurrency caps concurrent goroutines launched by AsyncClient batch methods.
const DefaultAsyncMaxConcurrency = 16

// AsyncClient is a concurrency-bounded asynchronous AEP HTTP client.
type AsyncClient struct {
	baseClient     *Client
	maxConcurrency int
}

// NewAsyncClient creates a new async AEP client (reading env vars via NewClient).
func NewAsyncClient() *AsyncClient {
	return &AsyncClient{
		baseClient:     NewClient(),
		maxConcurrency: DefaultAsyncMaxConcurrency,
	}
}

// NewAsyncClientWithURL creates a new async AEP client with a custom server URL.
func NewAsyncClientWithURL(serverURL string) *AsyncClient {
	return &AsyncClient{
		baseClient:     NewClientWithURL(serverURL),
		maxConcurrency: DefaultAsyncMaxConcurrency,
	}
}

// SetAPIKey sets the API key for authentication.
func (ac *AsyncClient) SetAPIKey(apiKey string) { ac.baseClient.SetAPIKey(apiKey) }

// SetHMACSecret sets the HMAC secret for automatic v2 signing.
func (ac *AsyncClient) SetHMACSecret(secret string) { ac.baseClient.SetHMACSecret(secret) }

// SetTimeout sets the HTTP client timeout.
func (ac *AsyncClient) SetTimeout(timeout time.Duration) { ac.baseClient.SetTimeout(timeout) }

// SetMaxConcurrency sets the maximum number of concurrent HTTP requests for batch emits.
func (ac *AsyncClient) SetMaxConcurrency(n int) {
	if n < 1 {
		n = 1
	}
	ac.maxConcurrency = n
}

// Close closes the underlying client connection pool.
func (ac *AsyncClient) Close() error { return ac.baseClient.Close() }

// String returns a redacted string representation of the async client.
func (ac *AsyncClient) String() string { return "AsyncClient{" + ac.baseClient.String() + "}" }

// EmitAsync sends a single event asynchronously.
func (ac *AsyncClient) EmitAsync(ctx context.Context, event *Event) <-chan *EmitResult {
	resultChan := make(chan *EmitResult, 1)
	go func() {
		defer close(resultChan)
		resp, err := ac.baseClient.Emit(ctx, event)
		resultChan <- &EmitResult{Response: resp, Error: err}
	}()
	return resultChan
}

// EmitBatch sends multiple events concurrently with a bounded worker semaphore.
func (ac *AsyncClient) EmitBatch(ctx context.Context, events []*Event) ([]*EmitResponse, error) {
	if len(events) == 0 {
		return []*EmitResponse{}, nil
	}

	limit := ac.maxConcurrency
	if limit < 1 {
		limit = DefaultAsyncMaxConcurrency
	}
	sem := make(chan struct{}, limit)

	results := make([]*EmitResponse, len(events))
	errs := make([]error, len(events))
	var wg sync.WaitGroup

	for i, event := range events {
		select {
		case <-ctx.Done():
			errs[i] = ctx.Err()
			continue
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(idx int, evt *Event) {
			defer wg.Done()
			defer func() { <-sem }()
			resp, err := ac.baseClient.Emit(ctx, evt)
			results[idx] = resp
			errs[idx] = err
		}(i, event)
	}

	wg.Wait()

	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return results, nil
}

// EmitResult holds the result of an async emit operation.
type EmitResult struct {
	Response *EmitResponse
	Error    error
}

// EmitBatchConcurrent sends multiple events concurrently (bounded) and streams results as they finish.
func (ac *AsyncClient) EmitBatchConcurrent(ctx context.Context, events []*Event) <-chan *EmitResult {
	resultChan := make(chan *EmitResult, len(events))
	limit := ac.maxConcurrency
	if limit < 1 {
		limit = DefaultAsyncMaxConcurrency
	}

	go func() {
		defer close(resultChan)
		sem := make(chan struct{}, limit)
		var wg sync.WaitGroup

		for _, event := range events {
			select {
			case <-ctx.Done():
				resultChan <- &EmitResult{Error: ctx.Err()}
				continue
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func(evt *Event) {
				defer wg.Done()
				defer func() { <-sem }()
				resp, err := ac.baseClient.Emit(ctx, evt)
				resultChan <- &EmitResult{Response: resp, Error: err}
			}(event)
		}

		wg.Wait()
	}()

	return resultChan
}
