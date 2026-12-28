package aep

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
)

// TimestampFormatUTC is the canonical millisecond-precision UTC RFC3339 format used across AEP.
const TimestampFormatUTC = "2006-01-02T15:04:05.000Z"

// Event represents a complete AEP event envelope with all required and optional fields.
type Event struct {
	SpecVersion     string            `json:"specversion"`                 // AEP spec version ("0.2.0")
	ID              string            `json:"id"`                          // Unique event identifier (evt_<32hex>)
	Time            string            `json:"time"`                        // RFC3339 millisecond UTC timestamp
	Source          string            `json:"source"`                      // Agent identifier (e.g., "agent://my-agent")
	Type            EventType         `json:"type"`                        // Core event type
	SessionID       string            `json:"session_id"`                  // Session ID grouping related events
	ParentSessionID *string           `json:"parent_session_id,omitempty"` // Parent session for sub-agents
	AgentRole       *AgentRole        `json:"agent_role,omitempty"`        // Agent role in workflow
	TraceID         string            `json:"trace_id"`                    // Trace ID linking all events in workflow
	CausationID     *string           `json:"causation_id,omitempty"`      // Parent event ID for causation chain
	Subject         *string           `json:"subject,omitempty"`           // Short human-readable subject
	IdempotencyKey  *string           `json:"idempotency_key,omitempty"`   // Key for deduplication
	Schema          *string           `json:"schema,omitempty"`            // Envelope-level payload schema label
	ContentType     *string           `json:"content_type,omitempty"`      // Payload media type
	Signature       *Signature        `json:"signature,omitempty"`         // HMAC-SHA256 signature
	Tenant          *string           `json:"tenant,omitempty"`            // Tenant identifier
	Labels          map[string]string `json:"labels,omitempty"`            // Key-value metadata labels
	Extensions      map[string]any    `json:"extensions,omitempty"`        // Custom extension fields
	Payload         any               `json:"payload"`                     // Event-specific payload data
	ExtraFields     map[string]any    `json:"-"`                           // Unknown top-level fields (additionalProperties: true)
}

type eventAlias Event

// MarshalJSON serializes Event while preserving any unknown top-level ExtraFields.
func (e Event) MarshalJSON() ([]byte, error) {
	base, err := json.Marshal(eventAlias(e))
	if err != nil {
		return nil, err
	}
	if len(e.ExtraFields) == 0 {
		return base, nil
	}
	var m map[string]any
	if err := json.Unmarshal(base, &m); err != nil {
		return nil, err
	}
	for k, v := range e.ExtraFields {
		if _, exists := m[k]; !exists {
			m[k] = v
		}
	}
	return json.Marshal(m)
}

// UnmarshalJSON deserializes Event while capturing unknown top-level fields into ExtraFields.
func (e *Event) UnmarshalJSON(data []byte) error {
	var alias eventAlias
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	*e = Event(alias)

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	known := map[string]bool{
		"specversion": true, "id": true, "time": true, "source": true, "type": true,
		"session_id": true, "parent_session_id": true, "agent_role": true, "trace_id": true,
		"causation_id": true, "subject": true, "idempotency_key": true, "schema": true,
		"content_type": true, "signature": true, "tenant": true, "labels": true,
		"extensions": true, "payload": true,
	}
	for k, v := range raw {
		if !known[k] {
			if e.ExtraFields == nil {
				e.ExtraFields = make(map[string]any)
			}
			e.ExtraFields[k] = v
		}
	}
	return nil
}

// Signature represents the HMAC signature of an event for authentication and integrity verification.
type Signature struct {
	Alg   string `json:"alg"`             // Algorithm used ("hmac-sha256")
	Value string `json:"value"`           // Base64-encoded signature value
	Canon string `json:"canon,omitempty"` // Canonicalization version marker ("v1" | "v2")
}

// CreateEventOptions holds optional fields and overrides for creating an event.
type CreateEventOptions struct {
	ID              string
	Time            string
	ParentSessionID *string
	AgentRole       *AgentRole
	CausationID     *string
	Subject         *string
	IdempotencyKey  *string
	Schema          *string
	ContentType     *string
	Signature       *Signature
	Tenant          *string
	Labels          map[string]string
	Extensions      map[string]any
	ExtraFields     map[string]any
}

// CreateEvent creates a new AEP event with canonical evt_<32hex> ID and millisecond UTC timestamp.
func CreateEvent(source string, eventType EventType, sessionID, traceID string, payload any, opts *CreateEventOptions) (*Event, error) {
	if !IsValidEventType(eventType) {
		return nil, NewValidationError("invalid event type", nil)
	}

	if opts != nil && opts.AgentRole != nil && !IsValidAgentRole(*opts.AgentRole) {
		return nil, NewValidationError("invalid agent role", nil)
	}

	id := "evt_" + strings.ReplaceAll(uuid.New().String(), "-", "")
	ts := time.Now().UTC().Format(TimestampFormatUTC)
	if opts != nil {
		if opts.ID != "" {
			id = opts.ID
		}
		if opts.Time != "" {
			ts = opts.Time
		}
	}

	event := &Event{
		SpecVersion: "0.2.0",
		ID:          id,
		Time:        ts,
		Source:      source,
		Type:        eventType,
		SessionID:   sessionID,
		TraceID:     traceID,
		Payload:     payload,
	}

	if opts != nil {
		event.ParentSessionID = opts.ParentSessionID
		event.AgentRole = opts.AgentRole
		event.CausationID = opts.CausationID
		event.Subject = opts.Subject
		event.IdempotencyKey = opts.IdempotencyKey
		event.Schema = opts.Schema
		event.ContentType = opts.ContentType
		event.Signature = opts.Signature
		event.Tenant = opts.Tenant
		event.Labels = opts.Labels
		event.Extensions = opts.Extensions
		event.ExtraFields = opts.ExtraFields
	}

	return event, nil
}
