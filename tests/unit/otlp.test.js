"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");

const { deterministicEventId, otlpTracesToEvents, otlpLogsToEvents } = require("../../src/otlp");
const { eventsToOtlpTraces } = require("../../src/otelExport");
const { validateEvent } = require("../../src/validator");

describe("OTLP traces & logs mapper (src/otlp.js)", () => {
  it("generates deterministic evt_<32hex> IDs resolving parent/child causation DAGs", () => {
    const body = {
      resourceSpans: [
        {
          resource: { attributes: [{ key: "service.name", value: { stringValue: "orchestrator" } }] },
          scopeSpans: [
            {
              spans: [
                {
                  traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
                  spanId: "00f067aa0ba902b7",
                  name: "plan_task",
                  kind: 1,
                  startTimeUnixNano: "1760000000000000000",
                  endTimeUnixNano: "1760000000500000000",
                  attributes: [{ key: "gen_ai.request.model", value: { stringValue: "gpt-4o" } }],
                  status: { code: 1 }
                },
                {
                  traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
                  spanId: "b7ad6b7169203331",
                  parentSpanId: "00f067aa0ba902b7",
                  name: "ai.toolCall",
                  kind: 1, // SpanKind=INTERNAL — Vercel AI SDK tool call!
                  startTimeUnixNano: "1760000000100000000",
                  endTimeUnixNano: "1760000000300000000",
                  attributes: [
                    { key: "ai.operationId", value: { stringValue: "ai.toolCall" } },
                    { key: "gen_ai.tool.name", value: { stringValue: "web_search" } }
                  ],
                  status: { code: 1 }
                }
              ]
            }
          ]
        }
      ]
    };

    const { events, error } = otlpTracesToEvents(body);
    assert.equal(error, null);
    assert.equal(events.length, 4);

    for (const ev of events) {
      assert.match(ev.id, /^evt_[0-9a-f]{32}$/);
      assert.equal(validateEvent(ev).valid, true, JSON.stringify(validateEvent(ev)));
    }

    const byId = new Map(events.map((e) => [e.id, e]));
    const rootStart = deterministicEventId("4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7", "start");
    const toolStart = deterministicEventId("4bf92f3577b34da6a3ce929d0e0e4736", "b7ad6b7169203331", "start");
    const toolEnd = deterministicEventId("4bf92f3577b34da6a3ce929d0e0e4736", "b7ad6b7169203331", "end");

    assert.equal(byId.get(rootStart).type, "task.created");
    assert.equal(byId.get(toolStart).type, "tool.called");
    assert.equal(byId.get(toolStart).causation_id, rootStart);
    assert.equal(byId.get(toolEnd).type, "tool.result");
    assert.equal(byId.get(toolEnd).causation_id, toolStart);
    assert.ok(byId.has(byId.get(toolStart).causation_id));
    assert.ok(byId.has(byId.get(toolEnd).causation_id));
  });

  it("maps all 12 core AEP event types and maps errored spans to failure types", () => {
    const body = {
      resourceSpans: [
        {
          resource: { attributes: [{ key: "service.name", value: { stringValue: "agent" } }] },
          scopeSpans: [
            {
              spans: [
                {
                  traceId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  spanId: "1111111111111111",
                  name: "failing-step", // no "error" or "task" in name!
                  startTimeUnixNano: "1760000001000000000",
                  endTimeUnixNano: "1760000001200000000",
                  status: { code: 2, message: "timeout" },
                  events: [{ name: "checkpoint", timeUnixNano: "1760000001100000000" }]
                },
                {
                  traceId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  spanId: "2222222222222222",
                  name: "execute_tool",
                  startTimeUnixNano: "1760000001000000000",
                  endTimeUnixNano: "1760000001100000000",
                  attributes: [{ key: "gen_ai.operation.name", value: { stringValue: "execute_tool" } }],
                  status: { code: 2, message: "boom" }
                },
                {
                  traceId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  spanId: "3333333333333333",
                  name: "delegate_worker",
                  startTimeUnixNano: "1760000001000000000",
                  endTimeUnixNano: "1760000001200000000",
                  status: { code: 1 }
                },
                {
                  traceId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  spanId: "4444444444444444",
                  name: "memory.read",
                  startTimeUnixNano: "1760000001000000000",
                  endTimeUnixNano: "1760000001010000000"
                },
                {
                  traceId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  spanId: "5555555555555555",
                  name: "memory.write",
                  startTimeUnixNano: "1760000001000000000",
                  endTimeUnixNano: "1760000001010000000"
                },
                {
                  traceId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  spanId: "6666666666666666",
                  name: "guardrail_check",
                  startTimeUnixNano: "1760000001000000000",
                  attributes: [{ key: "aep.policy.blocked", value: { boolValue: true } }]
                },
                {
                  traceId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  spanId: "7777777777777777",
                  name: "tool_ok",
                  startTimeUnixNano: "1760000001000000000",
                  endTimeUnixNano: "1760000001050000000",
                  attributes: [{ key: "tool.name", value: { stringValue: "calc" } }]
                },
                {
                  traceId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  spanId: "8888888888888888",
                  name: "task_ok",
                  startTimeUnixNano: "1760000001000000000",
                  endTimeUnixNano: "1760000001050000000"
                }
              ]
            }
          ]
        }
      ]
    };

    const { events } = otlpTracesToEvents(body);
    const seen = new Set(events.map((e) => e.type));
    const expectedAll12 = [
      "task.created",
      "task.updated",
      "task.completed",
      "task.failed",
      "tool.called",
      "tool.result",
      "memory.read",
      "memory.write",
      "handoff.started",
      "handoff.completed",
      "policy.blocked",
      "error.raised"
    ];
    for (const t of expectedAll12) {
      assert.ok(seen.has(t), `missing core event type ${t}; got ${Array.from(seen).join(", ")}`);
    }
  });

  it("maps OTLP logs to task.updated, error.raised, and policy.blocked", () => {
    const { events, error } = otlpLogsToEvents({
      resourceLogs: [
        {
          resource: { attributes: [{ key: "service.name", value: { stringValue: "svc" } }] },
          scopeLogs: [
            {
              logRecords: [
                { severityText: "INFO", body: { stringValue: "working" }, timeUnixNano: "1760000000000000000" },
                { severityNumber: 17, severityText: "ERROR", body: { stringValue: "crashed" }, timeUnixNano: "1760000000000000000" },
                {
                  severityText: "WARN",
                  body: { stringValue: "blocked" },
                  attributes: [{ key: "aep.policy.blocked", value: { boolValue: true } }],
                  timeUnixNano: "1760000000000000000"
                }
              ]
            }
          ]
        }
      ]
    });
    assert.equal(error, null);
    assert.deepEqual(events.map((e) => e.type), ["task.updated", "error.raised", "policy.blocked"]);
    for (const ev of events) {
      assert.equal(validateEvent(ev).valid, true);
    }
  });

  it("round-trips AEP lifecycle pairs to OTLP resourceSpans", () => {
    const { events } = otlpTracesToEvents({
      resourceSpans: [
        {
          resource: { attributes: [{ key: "service.name", value: { stringValue: "planner" } }] },
          scopeSpans: [
            {
              spans: [
                {
                  traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
                  spanId: "00f067aa0ba902b7",
                  name: "plan",
                  startTimeUnixNano: "1760000000000000000",
                  endTimeUnixNano: "1760000000500000000",
                  attributes: [{ key: "gen_ai.request.model", value: { stringValue: "claude-4" } }],
                  status: { code: 1 }
                }
              ]
            }
          ]
        }
      ]
    });
    const otlp = eventsToOtlpTraces(events);
    assert.equal(otlp.resourceSpans.length, 1);
    const spans = otlp.resourceSpans[0].scopeSpans[0].spans;
    assert.equal(spans.length, 1);
    assert.equal(spans[0].traceId, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert.equal(spans[0].spanId, "00f067aa0ba902b7");
    assert.equal(spans[0].startTimeUnixNano, "1760000000000000000");
    assert.equal(spans[0].endTimeUnixNano, "1760000000500000000");
    assert.equal(spans[0].status.code, 1);
  });
});
