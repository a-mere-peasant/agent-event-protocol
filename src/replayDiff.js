"use strict";

/**
 * src/replayDiff.js — pure workflow/session replay diff & regression detector.
 *
 * Aligns two chronologically ordered AEP event streams via bounded LCS
 * (falling back to prefix/index alignment if lenA * lenB > MAX_LCS_CELLS),
 * computes metric & tool deltas reusing summarizeCost(), and flags regressions.
 */

const { summarizeCost } = require("./costAnalytics");

const MAX_LCS_CELLS = 250_000;
const ERROR_TYPES = new Set(["task.failed", "error.raised"]);

function compareEvents(a, b) {
  const ta = typeof a?.time === "string" ? a.time : "";
  const tb = typeof b?.time === "string" ? b.time : "";
  if (ta < tb) return -1;
  if (ta > tb) return 1;
  const ia = typeof a?.id === "string" ? a.id : "";
  const ib = typeof b?.id === "string" ? b.id : "";
  return ia < ib ? -1 : ia > ib ? 1 : 0;
}

function stepSignature(ev) {
  const payload = ev && typeof ev.payload === "object" && ev.payload !== null ? ev.payload : {};
  const label = payload.tool_name || payload.tool || ev?.subject || ev?.source || "";
  return `${ev?.type || "unknown"}:${String(label)}`;
}

function toolNameOf(ev) {
  const payload = ev && typeof ev.payload === "object" && ev.payload !== null ? ev.payload : {};
  const raw = payload.tool_name || payload.tool || null;
  return typeof raw === "string" && raw ? raw : null;
}

function computeMetrics(events) {
  const cost = summarizeCost(events);
  let errorCount = 0;
  let policyBlockedCount = 0;
  let toolCalls = 0;
  const toolCounts = {};
  let minMs = null;
  let maxMs = null;

  for (const ev of events) {
    if (!ev || typeof ev !== "object") continue;
    if (ERROR_TYPES.has(ev.type)) errorCount += 1;
    if (ev.type === "policy.blocked") policyBlockedCount += 1;
    if (ev.type === "tool.called") {
      toolCalls += 1;
      const tool = toolNameOf(ev) || "unknown";
      toolCounts[tool] = (toolCounts[tool] || 0) + 1;
    }
    const ms = typeof ev.time === "string" ? Date.parse(ev.time) : NaN;
    if (!Number.isNaN(ms)) {
      if (minMs === null || ms < minMs) minMs = ms;
      if (maxMs === null || ms > maxMs) maxMs = ms;
    }
  }

  return {
    event_count: events.length,
    duration_ms: minMs !== null && maxMs !== null ? Math.max(0, maxMs - minMs) : 0,
    error_count: errorCount,
    policy_blocked_count: policyBlockedCount,
    tool_calls: toolCalls,
    total_tokens: cost.total_tokens,
    total_cost_usd: cost.total_cost_usd,
    _toolCounts: toolCounts
  };
}

function alignLcs(sigA, sigB) {
  const m = sigA.length;
  const n = sigB.length;
  const dp = Array.from({ length: m + 1 }, () => new Uint32Array(n + 1));

  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (sigA[i] === sigB[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const steps = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (sigA[i] === sigB[j]) {
      steps.push({ status: "unchanged", signature: sigA[i], index_a: i, index_b: j });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      steps.push({ status: "removed", signature: sigA[i], index_a: i, index_b: null });
      i += 1;
    } else {
      steps.push({ status: "added", signature: sigB[j], index_a: null, index_b: j });
      j += 1;
    }
  }
  while (i < m) {
    steps.push({ status: "removed", signature: sigA[i], index_a: i, index_b: null });
    i += 1;
  }
  while (j < n) {
    steps.push({ status: "added", signature: sigB[j], index_a: null, index_b: j });
    j += 1;
  }
  return steps;
}

function alignPrefix(sigA, sigB) {
  const maxLen = Math.max(sigA.length, sigB.length);
  const steps = [];
  for (let k = 0; k < maxLen; k++) {
    if (k < sigA.length && k < sigB.length && sigA[k] === sigB[k]) {
      steps.push({ status: "unchanged", signature: sigA[k], index_a: k, index_b: k });
    } else {
      if (k < sigA.length) {
        steps.push({ status: "removed", signature: sigA[k], index_a: k, index_b: null });
      }
      if (k < sigB.length) {
        steps.push({ status: "added", signature: sigB[k], index_a: null, index_b: k });
      }
    }
  }
  return steps;
}

function roundUsd(v) {
  return Math.round(v * 1_000_000) / 1_000_000;
}

/**
 * Diff two event streams (baseline A vs candidate B) and detect regressions.
 */
function diffEventStreams(rawA, rawB, meta = {}) {
  const eventsA = (Array.isArray(rawA) ? rawA.filter(Boolean) : []).slice().sort(compareEvents);
  const eventsB = (Array.isArray(rawB) ? rawB.filter(Boolean) : []).slice().sort(compareEvents);

  const sigA = eventsA.map(stepSignature);
  const sigB = eventsB.map(stepSignature);

  const usedLcs = sigA.length * sigB.length <= MAX_LCS_CELLS;
  const steps = usedLcs ? alignLcs(sigA, sigB) : alignPrefix(sigA, sigB);

  const firstDivergenceIndex = steps.findIndex((s) => s.status !== "unchanged");
  const firstDivergence = firstDivergenceIndex === -1 ? null : steps[firstDivergenceIndex];

  const metricsA = computeMetrics(eventsA);
  const metricsB = computeMetrics(eventsB);
  const toolsA = metricsA._toolCounts;
  const toolsB = metricsB._toolCounts;
  delete metricsA._toolCounts;
  delete metricsB._toolCounts;

  const delta = {
    event_count: metricsB.event_count - metricsA.event_count,
    duration_ms: metricsB.duration_ms - metricsA.duration_ms,
    error_count: metricsB.error_count - metricsA.error_count,
    policy_blocked_count: metricsB.policy_blocked_count - metricsA.policy_blocked_count,
    tool_calls: metricsB.tool_calls - metricsA.tool_calls,
    total_tokens: metricsB.total_tokens - metricsA.total_tokens,
    total_cost_usd: roundUsd(metricsB.total_cost_usd - metricsA.total_cost_usd)
  };

  const allTools = Array.from(new Set([...Object.keys(toolsA), ...Object.keys(toolsB)])).sort();
  const addedTools = [];
  const removedTools = [];
  const countDeltas = {};
  for (const t of allTools) {
    const ca = toolsA[t] || 0;
    const cb = toolsB[t] || 0;
    if (ca === 0 && cb > 0) addedTools.push(t);
    if (ca > 0 && cb === 0) removedTools.push(t);
    if (ca !== cb) countDeltas[t] = cb - ca;
  }

  const regressions = [];
  if (delta.error_count > 0) {
    regressions.push({ kind: "new_errors", message: `Error count increased by ${delta.error_count}` });
  }
  if (delta.policy_blocked_count > 0) {
    regressions.push({
      kind: "new_policy_blocks",
      message: `policy.blocked count increased by ${delta.policy_blocked_count}`
    });
  }
  if (metricsA.total_cost_usd > 0 && metricsB.total_cost_usd > metricsA.total_cost_usd * 1.25) {
    regressions.push({
      kind: "cost_increase",
      message: `Cost rose from $${metricsA.total_cost_usd} to $${metricsB.total_cost_usd} (>25%)`
    });
  }
  if (metricsA.duration_ms > 0 && metricsB.duration_ms > metricsA.duration_ms * 1.5) {
    regressions.push({
      kind: "latency_increase",
      message: `Duration rose from ${metricsA.duration_ms}ms to ${metricsB.duration_ms}ms (>50%)`
    });
  }

  return {
    ...meta,
    alignment: usedLcs ? "lcs" : "prefix",
    first_divergence_index: firstDivergenceIndex,
    first_divergence: firstDivergence,
    steps,
    metrics: { a: metricsA, b: metricsB, delta },
    tool_diff: {
      added_tools: addedTools,
      removed_tools: removedTools,
      count_deltas: countDeltas
    },
    regression_detected: regressions.length > 0,
    regressions
  };
}

module.exports = {
  MAX_LCS_CELLS,
  stepSignature,
  diffEventStreams
};
