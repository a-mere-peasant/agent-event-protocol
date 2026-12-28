// Package aepotlpreceiver implements an OpenTelemetry Collector receiver that
// accepts AEP v0.2.0 events (single, batch, or HMAC-signed webhook deliveries)
// and translates them into OpenTelemetry Traces and Logs.
package aepotlpreceiver

import (
	"errors"

	"go.opentelemetry.io/collector/config/configopaque"
)

// Config configures the AEP -> OTel HTTP receiver.
type Config struct {
	// Endpoint to listen on (defaults to loopback 127.0.0.1:8788 for safety).
	Endpoint string `mapstructure:"endpoint"`
	// WebhookSecret optionally verifies X-AEP-Signature (hmac-sha256=<b64>).
	WebhookSecret configopaque.String `mapstructure:"webhook_secret"`
}

func (cfg *Config) Validate() error {
	if cfg.Endpoint == "" {
		return errors.New("aepotlp: endpoint is required")
	}
	return nil
}

func createDefaultConfig() *Config {
	return &Config{
		Endpoint: "127.0.0.1:8788",
	}
}
