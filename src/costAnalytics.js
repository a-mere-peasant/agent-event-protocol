"use strict";

/**
 * src/costAnalytics.js — pure LLM token & cost attribution analytics.
 *
 * No I/O: the storage backend fetches tenant-scoped, time-windowed events
 * (reusing db.getEventsForQuery) and hands them here — matching src/analytics.js,
 * src/performance.js, and src/anomalies.js.
 */

// USD per 1M tokens ({ input, output }).
const DEFAULT_MODEL_PRICING = {
  "gpt-4o": { input: 2.5, output: 10.0 },
  "gpt-4o-mini": { input: 0.15, output: 0.6 },
  "gpt-4.1": { input: 2.0, output: 8.0 },
  "o3-mini": { input: 1.1, output: 4.4 },
  "claude-3-5-sonnet": { input: 3.0, output: 15.0 },
  "claude-3-7-sonnet": { input: 3.0, output: 15.0 },
  "claude-sonnet-4": { input: 3.0, output: 15.0 },
  "claude-opus-4": { input: 15.0, output: 75.0 },
  "gemini-2.5-pro": { input: 1.25, output: 10.0 },
  "gemini-2.5-flash": { input: 0.3, output: 2.5 },
  "gemini-2.0-flash": { input: 0.1, output: 0.4 }
};

function toNonNegNumber(value) {
  if (typeof value === "number" && Number.isFinite(value) && value >= 0) {
    return value;
  }
  if (typeof value === "string" && value.trim() !== "") {
    const n = Number(value);
    if (Number.isFinite(n) && n >= 0) return n;
  }
  return null;
}

function roundUsd(value) {
  return Math.round(value * 1_000_000) / 1_000_000;
}

/**
 * Normalize provider/dated model names (e.g. "anthropic/claude-sonnet-4-20250514"
 * -> "claude-sonnet-4") so pricing lookups match reliably.
 */
function normalizeModelName(model, pricing = DEFAULT_MODEL_PRICING) {
  if (typeof model !== "string") return null;
  let cleaned = model.trim().toLowerCase();
  if (!cleaned) return null;

  // Strip provider prefix like "openai/" or "anthropic/".
  const slash = cleaned.lastIndexOf("/");
  if (slash !== -1 && slash < cleaned.length - 1) {
    cleaned = cleaned.slice(slash + 1);
  }

  if (Object.prototype.hasOwnProperty.call(pricing, cleaned)) {
    return cleaned;
  }

  // Strip common snapshot/date suffixes (e.g. -20250514, -2024-11-20, -latest, -001).
  const withoutDate = cleaned
    .replace(/-\d{4}-\d{2}-\d{2}$/, "")
    .replace(/-\d{8}$/, "")
    .replace(/-latest$/, "")
    .replace(/-\d{3}$/, "");
  if (Object.prototype.hasOwnProperty.call(pricing, withoutDate)) {
    return withoutDate;
  }

  // Longest prefix match in pricing table (e.g. claude-3-5-sonnet-v2).
  const keys = Object.keys(pricing).sort((a, b) => b.length - a.length);
  for (const key of keys) {
    if (cleaned === key || cleaned.startsWith(`${key}-`)) {
      return key;
    }
  }
  return cleaned;
}

/**
 * Extract model, token usage, and optional explicit cost override from an event.
 */
function extractUsage(event) {
  const payload = event && typeof event.payload === "object" && event.payload !== null
    ? event.payload
    : {};
  const usage = payload.usage && typeof payload.usage === "object" ? payload.usage : {};
  const genAi = payload.gen_ai && typeof payload.gen_ai === "object" ? payload.gen_ai : {};
  const attrs = payload.attributes && typeof payload.attributes === "object" ? payload.attributes : {};

  const rawModel =
    payload.model ??
    payload.model_name ??
    usage.model ??
    genAi["gen_ai.request.model"] ??
    genAi["gen_ai.response.model"] ??
    attrs["gen_ai.request.model"] ??
    attrs["gen_ai.response.model"] ??
    attrs["ai.model.id"] ??
    null;

  const model = typeof rawModel === "string" && rawModel.trim() ? rawModel.trim() : null;

  const explicitCost =
    toNonNegNumber(payload.cost_usd) ??
    toNonNegNumber(usage.cost_usd) ??
    toNonNegNumber(genAi["gen_ai.usage.cost_usd"]) ??
    null;

  const inputTokens =
    toNonNegNumber(payload.input_tokens) ??
    toNonNegNumber(payload.prompt_tokens) ??
    toNonNegNumber(usage.input_tokens) ??
    toNonNegNumber(usage.prompt_tokens) ??
    toNonNegNumber(genAi["gen_ai.usage.input_tokens"]) ??
    toNonNegNumber(attrs["gen_ai.usage.input_tokens"]) ??
    0;

  const outputTokens =
    toNonNegNumber(payload.output_tokens) ??
    toNonNegNumber(payload.completion_tokens) ??
    toNonNegNumber(usage.output_tokens) ??
    toNonNegNumber(usage.completion_tokens) ??
    toNonNegNumber(genAi["gen_ai.usage.output_tokens"]) ??
    toNonNegNumber(attrs["gen_ai.usage.output_tokens"]) ??
    0;

  const rawTotal =
    toNonNegNumber(payload.total_tokens) ??
    toNonNegNumber(usage.total_tokens) ??
    toNonNegNumber(genAi["gen_ai.usage.total_tokens"]) ??
    toNonNegNumber(attrs["gen_ai.usage.total_tokens"]) ??
    null;

  const totalTokens = rawTotal !== null ? rawTotal : inputTokens + outputTokens;

  return {
    model,
    input_tokens: inputTokens,
    output_tokens: outputTokens,
    total_tokens: totalTokens,
    explicit_cost_usd: explicitCost
  };
}

/**
 * Estimate cost (USD) for a single AEP event.
 */
function estimateEventCost(event, pricing = DEFAULT_MODEL_PRICING) {
  const usage = extractUsage(event);
  const normalizedModel = normalizeModelName(usage.model, pricing);
  const hasUsage = usage.input_tokens > 0 || usage.output_tokens > 0 || usage.total_tokens > 0;

  if (usage.explicit_cost_usd !== null) {
    return {
      model: usage.model,
      normalized_model: normalizedModel,
      input_tokens: usage.input_tokens,
      output_tokens: usage.output_tokens,
      total_tokens: usage.total_tokens,
      cost_usd: roundUsd(usage.explicit_cost_usd),
      priced: true,
      explicit: true
    };
  }

  if (normalizedModel && Object.prototype.hasOwnProperty.call(pricing, normalizedModel) && hasUsage) {
    const rate = pricing[normalizedModel];
    // If only total_tokens was provided, attribute it to input rate conservatively.
    const inTok = usage.input_tokens > 0 || usage.output_tokens > 0 ? usage.input_tokens : usage.total_tokens;
    const outTok = usage.output_tokens;
    const cost = (inTok / 1_000_000) * rate.input + (outTok / 1_000_000) * rate.output;
    return {
      model: usage.model,
      normalized_model: normalizedModel,
      input_tokens: usage.input_tokens,
      output_tokens: usage.output_tokens,
      total_tokens: usage.total_tokens,
      cost_usd: roundUsd(cost),
      priced: true,
      explicit: false
    };
  }

  return {
    model: usage.model,
    normalized_model: normalizedModel,
    input_tokens: usage.input_tokens,
    output_tokens: usage.output_tokens,
    total_tokens: usage.total_tokens,
    cost_usd: 0,
    priced: false,
    explicit: false
  };
}

function addBucket(map, key, est) {
  if (!map.has(key)) {
    map.set(key, {
      key,
      cost_usd: 0,
      input_tokens: 0,
      output_tokens: 0,
      total_tokens: 0,
      event_count: 0
    });
  }
  const bucket = map.get(key);
  bucket.cost_usd = roundUsd(bucket.cost_usd + est.cost_usd);
  bucket.input_tokens += est.input_tokens;
  bucket.output_tokens += est.output_tokens;
  bucket.total_tokens += est.total_tokens;
  bucket.event_count += 1;
}

function sortedBuckets(map, fieldName, limit) {
  return Array.from(map.values())
    .sort((a, b) => b.cost_usd - a.cost_usd || b.total_tokens - a.total_tokens || a.key.localeCompare(b.key))
    .slice(0, limit)
    .map((b) => ({
      [fieldName]: b.key,
      cost_usd: b.cost_usd,
      input_tokens: b.input_tokens,
      output_tokens: b.output_tokens,
      total_tokens: b.total_tokens,
      event_count: b.event_count
    }));
}

/**
 * Aggregate LLM token usage and USD cost across a list of events.
 */
function summarizeCost(events, opts = {}) {
  const pricing = opts.pricing || DEFAULT_MODEL_PRICING;
  const limit = Number.isInteger(opts.limit) && opts.limit > 0 ? opts.limit : 50;
  const budgetUsd =
    typeof opts.budgetUsd === "number" && Number.isFinite(opts.budgetUsd) && opts.budgetUsd > 0
      ? opts.budgetUsd
      : null;

  const list = Array.isArray(events) ? events : [];
  let totalCostUsd = 0;
  let totalInputTokens = 0;
  let totalOutputTokens = 0;
  let totalTokens = 0;
  let pricedEventCount = 0;
  const unpricedModels = new Set();

  const byModel = new Map();
  const bySource = new Map();
  const bySession = new Map();
  const byTrace = new Map();

  for (const event of list) {
    if (!event || typeof event !== "object") continue;
    const est = estimateEventCost(event, pricing);
    const hasSignal = est.priced || est.total_tokens > 0 || est.model !== null;
    if (!hasSignal) continue;

    totalCostUsd = roundUsd(totalCostUsd + est.cost_usd);
    totalInputTokens += est.input_tokens;
    totalOutputTokens += est.output_tokens;
    totalTokens += est.total_tokens;

    if (est.priced) {
      pricedEventCount += 1;
    } else if (est.normalized_model) {
      unpricedModels.add(est.normalized_model);
    }

    const modelKey = est.normalized_model || "unknown";
    const sourceKey = typeof event.source === "string" && event.source ? event.source : "unknown";
    const sessionKey = typeof event.session_id === "string" && event.session_id ? event.session_id : "unknown";
    const traceKey = typeof event.trace_id === "string" && event.trace_id ? event.trace_id : "unknown";

    addBucket(byModel, modelKey, est);
    addBucket(bySource, sourceKey, est);
    addBucket(bySession, sessionKey, est);
    addBucket(byTrace, traceKey, est);
  }

  const byTraceRows = sortedBuckets(byTrace, "trace_id", limit);
  const bySessionRows = sortedBuckets(bySession, "session_id", limit);

  const budgetAlerts = [];
  if (budgetUsd !== null) {
    for (const row of byTraceRows) {
      if (row.cost_usd > budgetUsd) {
        budgetAlerts.push({
          scope: "trace",
          id: row.trace_id,
          cost_usd: row.cost_usd,
          budget_usd: budgetUsd,
          overage_usd: roundUsd(row.cost_usd - budgetUsd)
        });
      }
    }
    for (const row of bySessionRows) {
      if (row.cost_usd > budgetUsd) {
        budgetAlerts.push({
          scope: "session",
          id: row.session_id,
          cost_usd: row.cost_usd,
          budget_usd: budgetUsd,
          overage_usd: roundUsd(row.cost_usd - budgetUsd)
        });
      }
    }
  }

  return {
    total_cost_usd: totalCostUsd,
    total_input_tokens: totalInputTokens,
    total_output_tokens: totalOutputTokens,
    total_tokens: totalTokens,
    event_count: list.length,
    priced_event_count: pricedEventCount,
    unpriced_models: Array.from(unpricedModels).sort(),
    by_model: sortedBuckets(byModel, "model", limit),
    by_source: sortedBuckets(bySource, "source", limit),
    by_session: bySessionRows,
    by_trace: byTraceRows,
    budget_alerts: budgetAlerts
  };
}

module.exports = {
  DEFAULT_MODEL_PRICING,
  normalizeModelName,
  extractUsage,
  estimateEventCost,
  summarizeCost
};
