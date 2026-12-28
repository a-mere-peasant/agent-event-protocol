package aepotlpreceiver

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/receiver"
)

const (
	typeStr   = "aepotlp"
	stability = component.StabilityLevelBeta
)

// NewFactory returns a Collector receiver factory for AEP -> OTel traces and logs.
func NewFactory() receiver.Factory {
	return receiver.NewFactory(
		component.MustNewType(typeStr),
		func() component.Config { return createDefaultConfig() },
		receiver.WithTraces(createTracesReceiver, stability),
		receiver.WithLogs(createLogsReceiver, stability),
	)
}

func createTracesReceiver(
	_ context.Context,
	set receiver.CreateSettings,
	cfg component.Config,
	next consumer.Traces,
) (receiver.Traces, error) {
	return newReceiver(cfg.(*Config), set.Logger, next, nil), nil
}

func createLogsReceiver(
	_ context.Context,
	set receiver.CreateSettings,
	cfg component.Config,
	next consumer.Logs,
) (receiver.Logs, error) {
	return newReceiver(cfg.(*Config), set.Logger, nil, next), nil
}
