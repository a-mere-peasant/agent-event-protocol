"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");

const { diffEventStreams } = require("../../src/replayDiff");

describe("replayDiff (src/replayDiff.js)", () => {
  it("aligns sequences with LCS, computes tool/cost deltas, and flags regressions", () => {
    const baseline = [
      {
        id: "evt_1",
        type: "task.created",
        time: "2026-10-01T00:00:00.000Z",
        source: "agent://a",
        payload: { model: "gpt-4o", input_tokens: 100_000, output_tokens: 0 }
      },
      {
        id: "evt_2",
        type: "tool.called",
        time: "2026-10-01T00:00:01.000Z",
        source: "agent://a",
        payload: { tool_name: "search", arguments: { q: "hi" } }
      },
      {
        id: "evt_3",
        type: "task.completed",
        time: "2026-10-01T00:00:02.000Z",
        source: "agent://a",
        payload: {}
      }
    ];

    const candidate = [
      {
        id: "evt_10",
        type: "task.created",
        time: "2026-10-01T00:00:00.000Z",
        source: "agent://a",
        payload: { model: "gpt-4o", input_tokens: 300_000, output_tokens: 0 }
      },
      {
        id: "evt_11",
        type: "tool.called",
        time: "2026-10-01T00:00:01.000Z",
        source: "agent://a",
        payload: { tool_name: "search", arguments: { q: "hi" } }
      },
      {
        id: "evt_12",
        type: "tool.called",
        time: "2026-10-01T00:00:02.000Z",
        source: "agent://a",
        payload: { tool_name: "fallback_fetch", arguments: {} }
      },
      {
        id: "evt_13",
        type: "error.raised",
        time: "2026-10-01T00:00:05.000Z",
        source: "agent://a",
        payload: { error: "timeout" }
      }
    ];

    const diff = diffEventStreams(baseline, candidate, { scope: "workflow", id_a: "a", id_b: "b" });
    assert.equal(diff.alignment, "lcs");
    assert.equal(diff.first_divergence_index, 2);
    assert.deepEqual(diff.tool_diff.added_tools, ["fallback_fetch"]);
    assert.equal(diff.metrics.delta.error_count, 1);
    assert.equal(diff.regression_detected, true);
    const kinds = new Set(diff.regressions.map((r) => r.kind));
    assert.ok(kinds.has("new_errors"));
    assert.ok(kinds.has("cost_increase"));
    assert.ok(kinds.has("latency_increase"));
  });

  it("reports identical streams with no divergence and no regressions", () => {
    const events = [
      { id: "e1", type: "task.created", time: "2026-10-01T00:00:00.000Z", source: "agent://x", payload: {} }
    ];
    const diff = diffEventStreams(events, events);
    assert.equal(diff.first_divergence_index, -1);
    assert.equal(diff.first_divergence, null);
    assert.equal(diff.regression_detected, false);
  });

  it("falls back cleanly to prefix alignment when lenA * lenB exceeds LCS bound", () => {
    const mk = (len) =>
      Array.from({ length: len }, (_, i) => ({
        id: `e_${i}`,
        type: "task.updated",
        time: `2026-10-01T00:00:${String(i % 60).padStart(2, "0")}.000Z`,
        source: "agent://big",
        payload: {}
      }));
    const diff = diffEventStreams(mk(501), mk(501));
    assert.equal(diff.alignment, "prefix");
    assert.equal(diff.regression_detected, false);
  });
});
