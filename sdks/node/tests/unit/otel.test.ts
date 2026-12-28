import { afterEach, describe, expect, it, vi } from "vitest";

import {
  AEPSpanExporter,
  ExportResultCode,
  deterministicEventId,
  mapSpanToEvents,
} from "../../src/otel/index";
import { validateEvent } from "../../src/validator";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Node OTel mapper & exporter", () => {
  it("maps Vercel AI SDK INTERNAL tool spans with deterministic causation DAGs", () => {
    const traceId = "4bf92f3577b34da6a3ce929d0e0e4736";
    const events = mapSpanToEvents({
      name: "ai.toolCall",
      kind: 0, // INTERNAL
      spanContext: () => ({ traceId, spanId: "b7ad6b7169203331" }),
      parentSpanId: "00f067aa0ba902b7",
      startTime: [1760000000, 100_000_000],
      endTime: [1760000000, 300_000_000],
      status: { code: 1 },
      attributes: {
        "ai.operationId": "ai.toolCall",
        "gen_ai.tool.name": "web_search",
      },
      resource: { attributes: { "service.name": "trip-planner" } },
    });

    expect(events.map((e) => e.type)).toEqual(["tool.called", "tool.result"]);
    expect(events[0]!.source).toBe("agent://trip-planner");
    expect(events[0]!.id).toBe(deterministicEventId(traceId, "b7ad6b7169203331", "start"));
    expect(events[0]!.causation_id).toBe(
      deterministicEventId(traceId, "00f067aa0ba902b7", "start"),
    );
    expect(events[1]!.causation_id).toBe(events[0]!.id);
    for (const ev of events) {
      expect(validateEvent(ev).valid).toBe(true);
    }
  });

  it("covers policy.blocked, memory.*, handoff.*, task.updated, task.failed, and error.raised", () => {
    const baseCtx = (spanId: string) => () => ({
      traceId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      spanId,
    });
    const collected = [
      ...mapSpanToEvents({
        name: "check",
        spanContext: baseCtx("1111111111111111"),
        attributes: { "aep.policy.blocked": true },
      }),
      ...mapSpanToEvents({ name: "memory.read", spanContext: baseCtx("2222222222222222") }),
      ...mapSpanToEvents({ name: "memory.write", spanContext: baseCtx("3333333333333333") }),
      ...mapSpanToEvents({ name: "delegate_agent", spanContext: baseCtx("4444444444444444") }),
      ...mapSpanToEvents({
        name: "failing-step",
        spanContext: baseCtx("5555555555555555"),
        status: { code: 2, message: "boom" },
        events: [{ name: "checkpoint" }],
      }),
      ...mapSpanToEvents({
        name: "execute_tool",
        spanContext: baseCtx("6666666666666666"),
        attributes: { "gen_ai.operation.name": "execute_tool" },
        status: { code: 2, message: "tool boom" },
      }),
    ];
    const types = new Set(collected.map((e) => e.type));
    for (const t of [
      "policy.blocked",
      "memory.read",
      "memory.write",
      "handoff.started",
      "handoff.completed",
      "task.created",
      "task.updated",
      "task.failed",
      "tool.called",
      "error.raised",
    ]) {
      expect(types.has(t)).toBe(true);
    }
  });

  it("exports mapped events via POST /events/batch and fails after shutdown", async () => {
    const spy = vi.fn(
      async (_url: string) => new Response(JSON.stringify({ accepted: 2 }), { status: 202 }),
    );
    vi.stubGlobal("fetch", spy);

    const exporter = new AEPSpanExporter({ serverUrl: "http://srv:8787/", apiKey: "k1" });
    const result = await new Promise<{ code: number }>((resolve) =>
      exporter.export(
        [
          {
            name: "plan",
            spanContext: () => ({
              traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
              spanId: "00f067aa0ba902b7",
            }),
            resource: { attributes: { "service.name": "planner" } },
          },
        ],
        resolve,
      ),
    );
    expect(result.code).toBe(ExportResultCode.SUCCESS);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(String(spy.mock.calls[0]![0])).toBe("http://srv:8787/events/batch");

    await exporter.shutdown();
    const afterShutdown = await new Promise<{ code: number }>((resolve) =>
      exporter.export(
        [
          {
            name: "plan",
            spanContext: () => ({
              traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
              spanId: "00f067aa0ba902b7",
            }),
          },
        ],
        resolve,
      ),
    );
    expect(afterShutdown.code).toBe(ExportResultCode.FAILED);
  });
});
