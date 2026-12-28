package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/surpradhan/agent-event-protocol/sdks/go/aep"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "emit":
		handleEmit(os.Args[2:])
	case "session":
		handleSession(os.Args[2:])
	case "validate":
		handleValidate(os.Args[2:])
	case "audit-verify":
		handleAuditVerify(os.Args[2:])
	case "health":
		handleHealth(os.Args[2:])
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func handleEmit(args []string) {
	fs := flag.NewFlagSet("emit", flag.ExitOnError)
	source := fs.String("source", "", "Event source (required)")
	eventType := fs.String("type", "", "Event type (required)")
	sessionID := fs.String("session", "", "Session ID (required)")
	traceID := fs.String("trace", "", "Trace ID (required)")
	payloadStr := fs.String("payload", "{}", "JSON payload object")
	hmacSecret := fs.String("hmac-secret", os.Getenv("AEP_HMAC_SECRET"), "HMAC secret for v2 signing (optional)")
	serverURL := fs.String("server", envOrDefault("AEP_INGEST_URL", aep.DefaultServerURL), "AEP server URL")
	apiKey := fs.String("key", os.Getenv("AEP_API_KEY"), "API key (defaults to AEP_API_KEY)")

	_ = fs.Parse(args)

	if *source == "" || *eventType == "" || *sessionID == "" || *traceID == "" {
		fmt.Fprintln(os.Stderr, "Error: --source, --type, --session, and --trace are required")
		fs.PrintDefaults()
		os.Exit(1)
	}

	var payload map[string]any
	if err := json.Unmarshal([]byte(*payloadStr), &payload); err != nil {
		log.Fatalf("Invalid --payload JSON: %v", err)
	}

	event, err := aep.CreateEvent(*source, aep.EventType(*eventType), *sessionID, *traceID, payload, nil)
	if err != nil {
		log.Fatalf("Failed to create event: %v", err)
	}

	client := aep.NewClientWithURL(*serverURL)
	defer client.Close()
	if *apiKey != "" {
		client.SetAPIKey(*apiKey)
	}
	if *hmacSecret != "" {
		client.SetHMACSecret(*hmacSecret)
	}

	resp, err := client.Emit(context.Background(), event)
	if err != nil {
		log.Fatalf("Failed to emit event: %v", err)
	}

	fmt.Printf("Event emitted successfully!\nID: %s\nAccepted: %v\nDuplicate: %v\n", resp.ID, resp.Accepted, resp.Duplicate)
}

func handleSession(args []string) {
	fs := flag.NewFlagSet("session", flag.ExitOnError)
	sessionID := fs.String("id", "", "Session ID (required)")
	serverURL := fs.String("server", envOrDefault("AEP_INGEST_URL", aep.DefaultServerURL), "AEP server URL")
	apiKey := fs.String("key", os.Getenv("AEP_API_KEY"), "API key (defaults to AEP_API_KEY)")

	_ = fs.Parse(args)

	if *sessionID == "" {
		fmt.Fprintln(os.Stderr, "Error: --id is required")
		fs.PrintDefaults()
		os.Exit(1)
	}

	client := aep.NewClientWithURL(*serverURL)
	defer client.Close()
	if *apiKey != "" {
		client.SetAPIKey(*apiKey)
	}

	session, err := client.GetSession(context.Background(), *sessionID)
	if err != nil {
		log.Fatalf("Failed to get session: %v", err)
	}

	fmt.Printf("Session: %s\nTrace ID: %s\nSource: %s\nEvent Count: %d\nStarted At: %s\nUpdated At: %s\n",
		session.SessionID, session.TraceID, session.Source, session.EventCount, session.StartedAt, session.UpdatedAt)
}

func handleValidate(args []string) {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	filePath := fs.String("file", "", "Event JSON file (required)")
	_ = fs.Parse(args)

	if *filePath == "" {
		fmt.Fprintln(os.Stderr, "Error: --file is required")
		fs.PrintDefaults()
		os.Exit(1)
	}

	data, err := os.ReadFile(*filePath)
	if err != nil {
		log.Fatalf("Failed to read file: %v", err)
	}
	var event aep.Event
	if err := json.Unmarshal(data, &event); err != nil {
		fmt.Fprintf(os.Stderr, "Invalid JSON: %v\n", err)
		os.Exit(1)
	}

	res, err := aep.ValidateEvent(&event)
	if err != nil {
		log.Fatalf("Validation error: %v", err)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(os.Stderr, "%s\n", w)
	}
	if !res.Valid {
		for _, e := range res.Errors {
			fmt.Fprintf(os.Stderr, "ERROR: %s\n", e)
		}
		os.Exit(1)
	}
	fmt.Println("VALID")
}

func handleAuditVerify(args []string) {
	fs := flag.NewFlagSet("audit-verify", flag.ExitOnError)
	filePath := fs.String("file", "", "Audit bundle JSON file (required)")
	secret := fs.String("secret", os.Getenv("AUDIT_SIGNING_SECRET"), "Audit signing secret")
	_ = fs.Parse(args)

	if *filePath == "" || *secret == "" {
		fmt.Fprintln(os.Stderr, "Error: --file and --secret (or AUDIT_SIGNING_SECRET) are required")
		fs.PrintDefaults()
		os.Exit(1)
	}

	data, err := os.ReadFile(*filePath)
	if err != nil {
		log.Fatalf("Failed to read audit bundle: %v", err)
	}
	res, err := aep.VerifyAuditBundleJSON(data, *secret)
	if err != nil {
		log.Fatalf("Invalid bundle JSON: %v", err)
	}
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
	if !res.Valid {
		os.Exit(1)
	}
}

func handleHealth(args []string) {
	fs := flag.NewFlagSet("health", flag.ExitOnError)
	serverURL := fs.String("server", envOrDefault("AEP_INGEST_URL", aep.DefaultServerURL), "AEP server URL")
	_ = fs.Parse(args)

	client := aep.NewClientWithURL(*serverURL)
	defer client.Close()

	healthy, err := client.GetHealth(context.Background())
	if err != nil {
		log.Fatalf("Health check failed: %v", err)
	}
	if healthy {
		fmt.Println("Server is healthy")
		os.Exit(0)
	}
	fmt.Println("Server is not healthy")
	os.Exit(1)
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `AEP Go SDK CLI

Usage:
  aep-go <command> [options]

Commands:
  emit          Emit an event (--payload, --hmac-secret, AEP_API_KEY supported)
  session       Get session information
  validate      Validate event JSON file against embedded schemas
  audit-verify  Verify a signed audit bundle offline
  health        Check server health
  help          Show this help message
`)
}
