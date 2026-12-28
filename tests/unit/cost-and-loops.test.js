"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");

const { normalizeModelName, estimateEventCost, summarizeCost } = require("../../src/costAnalytics");
const { detectLoops } = require("../../src/loopDetector");

describe("costAnalytics (src/costAnalytics.js)", () => {
  it("normalizes provider prefixes and dated model suffixes", () => {
    assert.equal(normalizeModelName("anthropic/claude-sonnet-4-20250514"), "claude-sonnet-4");
    assert.equal(normalizeModelName("openai/gpt-4o-2024-11-20"), "gpt-4o");
    assert.equal(normalizeModelName("google/gemini-2.5-flash"), "gemini-2.5-flash");
    assert.equal(normalizeModelName("custom-local-llm"), "custom-local-llm");
  });

  it("estimates cost from direct fields, gen_ai attrs, and explicit cost_usd override", () => {
    const e1 = {
      source: "agent://planner",
      session_id: "ses_1",
      trace_id: "trc_1",
      payload: {
        model: "gpt-4o",
        input_tokens: 1_000_000,
        output_tokens: 500_000
      }
    };
    assert.equal(estimateEventCost(e1).cost_usd, 7.5);

    const e2 = {
      source: "agent://writer",
      session_id: "ses_1",
      trace_id: "trc_1",
      payload: {
        gen_ai: {
          "gen_ai.request.model": "claude-sonnet-4-20250514",
          "gen_ai.usage.input_tokens": 100_000,
          "gen_ai.usage.output_tokens": 100_000
        }
      }
    };
    assert.equal(estimateEventCost(e2).cost_usd, 1.8);

    const e3 = {
      source: "agent://custom",
      session_id: "ses_2",
      trace_id: "trc_2",
      payload: { model: "unknown-x", cost_usd: 0.42, total_tokens: 1000 }
    };
    const est3 = estimateEventCost(e3);
    assert.equal(est3.explicit, true);
    assert.equal(est3.cost_usd, 0.42);

    const summary = summarizeCost([e1, e2, e3], { budgetUsd: 5.0 });
    assert.equal(summary.total_cost_usd, 9.72);
    assert.equal(summary.priced_event_count, 3);
    assert.equal(summary.by_trace[0].trace_id, "trc_1");
    assert.equal(summary.by_trace[0].cost_usd, 9.3);
    assert.equal(summary.budget_alerts.length, 2); // trace trc_1 + session ses_1
  });

  it("tracks unpriced models without crashing", () => {
    const summary = summarizeCost([
      {
        source: "agent://x",
        session_id: "ses_u",
        trace_id: "trc_u",
        payload: { model: "mystery-model", input_tokens: 500, output_tokens: 500 }
      }
    ]);
    assert.equal(summary.total_cost_usd, 0);
    assert.equal(summary.priced_event_count, 0);
    assert.deepEqual(summary.unpriced_models, ["mystery-model"]);
  });
});

describe("loopDetector (src/loopDetector.js)", () => {
  it("detects consecutive repeated tool.called streaks regardless of JSON key order", () => {
    const events = [0, 1, 2, 3].map((i) => ({
      id: `evt_${i}`,
      type: "tool.called",
      time: `2026-10-01T00:00:0${i}.000Z`,
      source: "agent://looper",
      session_id: "ses_streak",
      trace_id: "trc_streak",
      payload: {
        tool_name: "search",
        arguments: i % 2 === 0 ? { a: 1, b: 2 } : { b: 2, a: 1 }
      }
    }));

    const result = detectLoops(events, { minRepeats: 3 });
    assert.equal(result.total_sessions_scanned, 1);
    assert.equal(result.looping_sessions_count, 1);
    assert.equal(result.loops[0].pattern, "streak");
    assert.equal(result.loops[0].repeat_count, 4);
    assert.equal(result.loops[0].severity, "medium");
  });

  it("detects 2-step ping-pong cycles across tool calls and ignores normal work", () => {
    const names = ["fetch", "parse", "fetch", "parse", "fetch", "parse"];
    const events = names.map((tool, i) => ({
      id: `evt_c_${i}`,
      type: "tool.called",
      time: `2026-10-01T00:01:0${i}.000Z`,
      source: "agent://pingpong",
      session_id: "ses_cycle",
      trace_id: "trc_cycle",
      payload: { tool_name: tool, arguments: { q: "x" } }
    }));
    const clean = [
      {
        id: "evt_ok_1",
        type: "tool.called",
        time: "2026-10-01T00:02:00.000Z",
        source: "agent://clean",
        session_id: "ses_clean",
        trace_id: "trc_clean",
        payload: { tool_name: "one", arguments: {} }
      },
      {
        id: "evt_ok_2",
        type: "tool.called",
        time: "2026-10-01T00:02:01.000Z",
        source: "agent://clean",
        session_id: "ses_clean",
        trace_id: "trc_clean",
        payload: { tool_name: "two", arguments: {} }
      }
    ];

    const result = detectLoops([...events, ...clean]);
    assert.equal(result.total_sessions_scanned, 2);
    assert.equal(result.looping_sessions_count, 1);
    assert.equal(result.loops[0].pattern, "cycle_2");
    assert.equal(result.loops[0].repeat_count, 3);
  });
});
