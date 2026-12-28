package aep

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

//go:embed schemas/*.schema.json schemas/payloads/*.schema.json
var schemaFS embed.FS

var (
	envelopeSchema *jsonschema.Schema
	payloadSchemas = make(map[string]*jsonschema.Schema)
	schemaMutex    sync.Mutex
	schemasLoaded  bool
)

// initSchemas loads all embedded schemas once, thread-safe.
func initSchemas() error {
	schemaMutex.Lock()
	defer schemaMutex.Unlock()

	if schemasLoaded {
		return nil
	}

	envelopeData, err := schemaFS.ReadFile("schemas/aep-envelope.schema.json")
	if err != nil {
		return fmt.Errorf("failed to read envelope schema: %w", err)
	}
	envelopeSchema, err = compileSchema("aep-envelope.schema.json", envelopeData)
	if err != nil {
		return fmt.Errorf("failed to parse envelope schema: %w", err)
	}

	entries, err := schemaFS.ReadDir("schemas/payloads")
	if err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".schema.json") {
				continue
			}
			data, err := schemaFS.ReadFile("schemas/payloads/" + entry.Name())
			if err != nil {
				continue
			}
			compiled, err := compileSchema("schemas/payloads/"+entry.Name(), data)
			if err != nil {
				continue
			}
			payloadSchemas[entry.Name()] = compiled
			// Also allow lookup without the .schema.json suffix
			payloadSchemas[strings.TrimSuffix(entry.Name(), ".schema.json")] = compiled
		}
	}

	schemasLoaded = true
	return nil
}

// utf8BOM is the UTF-8 byte order mark, which is invalid at the start of a JSON
// document (RFC 8259) and rejected by the parser. Some schema sources emit it.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

func compileSchema(name string, data []byte) (*jsonschema.Schema, error) {
	data = bytes.TrimPrefix(data, utf8BOM)
	c := jsonschema.NewCompiler()
	c.AssertFormat = true
	if err := c.AddResource(name, bytes.NewReader(data)); err != nil {
		return nil, err
	}
	return c.Compile(name)
}

func resolveEmbeddedPayloadSchema(schemaRef string) *jsonschema.Schema {
	normalized := strings.ReplaceAll(schemaRef, "\\", "/")
	base := path.Base(normalized)
	if base == "" || base == "." || base == ".." || base == "/" {
		return nil
	}
	if s, ok := payloadSchemas[base]; ok {
		return s
	}
	if !strings.HasSuffix(base, ".schema.json") {
		if s, ok := payloadSchemas[base+".schema.json"]; ok {
			return s
		}
	}
	return nil
}

// ValidationResult holds the results of validation.
type ValidationResult struct {
	Valid    bool
	Errors   []string
	Warnings []string
}

// ValidateEvent validates an event against the embedded AEP v0.2.0 envelope
// schema and (when payload.$schema is present) any matching embedded payload
// schema. Performs zero outbound network requests (eliminating SSRF/OOM/cache leaks).
func ValidateEvent(event *Event) (*ValidationResult, error) {
	if err := initSchemas(); err != nil {
		return nil, err
	}

	result := &ValidationResult{
		Valid:    true,
		Errors:   []string{},
		Warnings: []string{},
	}

	eventJSON, err := json.Marshal(event)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal event: %w", err)
	}

	var eventData any
	if err := json.Unmarshal(eventJSON, &eventData); err != nil {
		return nil, fmt.Errorf("failed to unmarshal event: %w", err)
	}

	if err := envelopeSchema.Validate(eventData); err != nil {
		result.Valid = false
		result.Errors = append(result.Errors, err.Error())
	}

	if !IsValidEventType(event.Type) {
		result.Valid = false
		result.Errors = append(result.Errors, fmt.Sprintf("invalid event type: %v", event.Type))
	}

	// Check payload.$schema (canonical AEP convention) against embedded schemas only.
	var payloadSchemaRef string
	if m, ok := event.Payload.(map[string]any); ok {
		if ref, ok := m["$schema"].(string); ok {
			payloadSchemaRef = ref
		}
	}
	if payloadSchemaRef == "" && event.Schema != nil && *event.Schema != "" {
		// Unresolvable envelope-level schema URI → non-blocking warning (no HTTP fetch).
		if resolveEmbeddedPayloadSchema(*event.Schema) == nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("[warn] schema '%s' could not be resolved locally; accepted as-is", *event.Schema))
		}
	}

	if payloadSchemaRef != "" {
		if ps := resolveEmbeddedPayloadSchema(payloadSchemaRef); ps != nil {
			if err := validateAgainstSchema(event.Payload, ps); err != nil {
				result.Valid = false
				result.Errors = append(result.Errors, fmt.Sprintf("payload %v (from $schema: %s)", err, payloadSchemaRef))
			}
		} else {
			result.Warnings = append(result.Warnings, fmt.Sprintf("[warn] payload.$schema '%s' could not be resolved; payload accepted as-is", payloadSchemaRef))
		}
	}

	return result, nil
}

func validateAgainstSchema(payload any, schema *jsonschema.Schema) error {
	if payload == nil {
		return nil
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}
	var payloadData any
	if err := json.Unmarshal(payloadJSON, &payloadData); err != nil {
		return fmt.Errorf("failed to unmarshal payload: %w", err)
	}
	return schema.Validate(payloadData)
}
