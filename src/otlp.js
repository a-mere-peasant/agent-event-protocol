"use strict";

/**
 * OTLP/HTTP JSON (Traces & Logs) -> AEP v0.2.0 event mapper.
 *
 * Design invariants:
 *   1. Deterministic event IDs (`evt_<32hex>`) derived from
 *      `(traceId, spanId, phase)` so `causation_id` always resolves to a real
 *      stored event — fixing `edge_count: 0` in workflow graphs and `0` latency
 *      samples in performance analytics.
 *   2. All 12 core AEP event types are reachable via explicit `aep.event.type`,
 *      OTel GenAI (`gen_ai.*`), Vercel AI SDK (`ai.toolCall` even with
 *      `SpanKind=INTERNAL`), span events, and error status mapping.
 *   3. Failed spans map to `task.failed` / `error.raised` / `policy.blocked`,
 *      never silently falling through to `task.completed`.
 */

const crypto = require("crypto");

const CORE_EVENT_TYPES = new Set([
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
]);

const DEFAULT_MAX_EVENTS = 500;
const SPAN_STATUS_ERROR = 2;
const SPAN_KIND_CLIENT = 3;

function deterministicEventId(traceId, spanId, phase) {
  const hash = crypto
    .createHash("sha256")
    .update(`otel:${traceId}:${spanId}:${phase}`, "utf8")
    .digest("hex");
  return `evt_${hash.slice(0, 32)}`;
}

function sanitizeId(raw, prefix, fallback) {
  if (typeof raw !== "string" || raw.length === 0) return fallback;
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 256);
  if (cleaned.length === 0) return fallback;
  if (prefix && !cleaned.startsWith(prefix) && cleaned.length + prefix.length <= 256) {
    return `${prefix}${cleaned}`;
  }
  return cleaned;
}

function unixNanoToIso(ns, fallbackIso) {
  if (ns === undefined || ns === null || ns === "") return fallbackIso;
  try {
    const big = BigInt(String(ns));
    if (big <= 0n) return fallbackIso;
    const ms = Number(big / 1_000_000n);
    const d = new Date(ms);
    if (Number.isNaN(d.getTime())) return fallbackIso;
    return d.toISOString();
  } catch {
    return fallbackIso;
  }
}

function unwrapAnyValue(v) {
  if (!v || typeof v !== "object") return v;
  if (v.stringValue !== undefined) return v.stringValue;
  if (v.boolValue !== undefined) return Boolean(v.boolValue);
  if (v.intValue !== undefined) {
    const n = Number(v.intValue);
    return Number.isSafeInteger(n) ? n : String(v.intValue);
  }
  if (v.doubleValue !== undefined) return Number(v.doubleValue);
  if (v.arrayValue && Array.isArray(v.arrayValue.values)) {
    return v.arrayValue.values.map(unwrapAnyValue);
  }
  if (v.kvlistValue && Array.isArray(v.kvlistValue.values)) {
    const out = {};
    for (const kv of v.kvlistValue.values) {
      if (kv && typeof kv.key === "string") {
        out[kv.key] = unwrapAnyValue(kv.value);
      }
    }
    return out;
  }
  if (v.bytesValue !== undefined) return String(v.bytesValue);
  return undefined;
}

function attrsToMap(attrs) {
  const out = {};
  if (!Array.isArray(attrs)) return out;
  for (const attr of attrs) {
    if (!attr || typeof attr.key !== "string") continue;
    out[attr.key] = unwrapAnyValue(attr.value);
  }
  return out;
}

function isErrorStatus(status) {
  if (!status || typeof status !== "object") return false;
  return (
    status.code === SPAN_STATUS_ERROR ||
    status.code === "STATUS_CODE_ERROR" ||
    status.code === "ERROR"
  );
}

function isToolSpan(name, attrs, kind) {
  if (attrs["gen_ai.operation.name"] === "execute_tool") return true;
  if (typeof attrs["ai.operationId"] === "string" && attrs["ai.operationId"].startsWith("ai.toolCall")) {
    return true;
  }
  if (attrs["tool.name"] !== undefined || attrs["gen_ai.tool.name"] !== undefined) return true;
  if (attrs["aep.tool_name"] !== undefined) return true;
  const lower = String(name || "").toLowerCase();
  if (lower.includes("tool") && !lower.includes("toolkit")) return true;
  if ((kind === SPAN_KIND_CLIENT || kind === "SPAN_KIND_CLIENT") && lower.startsWith("call ")) {
    return true;
  }
  return false;
}

function isHandoffSpan(name, attrs) {
  const op = String(attrs["gen_ai.operation.name"] || "").toLowerCase();
  if (op === "handoff" || op === "delegate" || op === "transfer") return true;
  if (attrs["aep.handoff.to"] !== undefined || attrs["handoff.to"] !== undefined) return true;
  const lower = String(name || "").toLowerCase();
  return lower.includes("handoff") || lower.includes("delegate") || lower.includes("transfer");
}

function isMemorySpan(name, attrs) {
  const explicit = attrs["aep.event.type"];
  if (explicit === "memory.read" || explicit === "memory.write") return explicit;
  const op = String(attrs["gen_ai.operation.name"] || "").toLowerCase();
  const lower = String(name || "").toLowerCase();
  if (
    lower.startsWith("memory.write") ||
    lower.includes("memory_write") ||
    op === "memory_write" ||
    attrs["memory.operation"] === "write"
  ) {
    return "memory.write";
  }
  if (
    lower.startsWith("memory.read") ||
    lower.includes("memory_read") ||
    op === "memory_read" ||
    op === "retrieve" ||
    attrs["memory.operation"] === "read"
  ) {
    return "memory.read";
  }
  return null;
}

function isPolicyBlockedSpan(span, attrs) {
  if (attrs["aep.event.type"] === "policy.blocked") return true;
  if (attrs["aep.policy.blocked"] === true || attrs["aep.policy.blocked"] === "true") return true;
  if (attrs["policy.blocked"] === true || attrs["policy.blocked"] === "true") return true;
  const msg = String(span?.status?.message || "").toLowerCase();
  return msg.includes("policy blocked") || msg.includes("guardrail blocked");
}

function normalizeSource(resAttrs, spanAttrs) {
  if (typeof spanAttrs["aep.source"] === "string" && spanAttrs["aep.source"].length > 0) {
    return spanAttrs["aep.source"];
  }
  if (typeof resAttrs["aep.source"] === "string" && resAttrs["aep.source"].length > 0) {
    return resAttrs["aep.source"];
  }
  const svc = resAttrs["service.name"] || spanAttrs["gen_ai.agent.name"] || "unknown";
  return String(svc).includes("://") ? String(svc) : `agent://${svc}`;
}

function buildBasePayload(name, resAttrs, spanAttrs, span) {
  const payload = {
    span_name: String(name || "unnamed"),
    otel_trace_id: span.traceId || "",
    otel_span_id: span.spanId || ""
  };
  if (spanAttrs["gen_ai.operation.name"] !== undefined) {
    payload.operation = spanAttrs["gen_ai.operation.name"];
  }
  if (spanAttrs["gen_ai.request.model"] !== undefined) {
    payload.model = spanAttrs["gen_ai.request.model"];
  } else if (spanAttrs["ai.model.id"] !== undefined) {
    payload.model = spanAttrs["ai.model.id"];
  }
  if (spanAttrs["gen_ai.usage.input_tokens"] !== undefined) {
    payload.input_tokens = spanAttrs["gen_ai.usage.input_tokens"];
  }
  if (spanAttrs["gen_ai.usage.output_tokens"] !== undefined) {
    payload.output_tokens = spanAttrs["gen_ai.usage.output_tokens"];
  }
  if (spanAttrs["gen_ai.usage.total_tokens"] !== undefined) {
    payload.total_tokens = spanAttrs["gen_ai.usage.total_tokens"];
  }
  const toolName =
    spanAttrs["aep.tool_name"] ??
    spanAttrs["gen_ai.tool.name"] ??
    spanAttrs["tool.name"] ??
    spanAttrs["ai.toolCall.name"];
  if (toolName !== undefined) {
    payload.tool_name = String(toolName);
  }
  if (resAttrs["service.version"] !== undefined) {
    payload.service_version = String(resAttrs["service.version"]);
  }
  const attrCopy = {};
  for (const [k, v] of Object.entries(spanAttrs)) {
    if (!k.startsWith("aep.")) attrCopy[k] = v;
  }
  if (Object.keys(attrCopy).length > 0) payload.attributes = attrCopy;
  return payload;
}

function makeEnvelope({
  id,
  time,
  source,
  type,
  sessionId,
  traceId,
  parentSessionId,
  agentRole,
  subject,
  causationId,
  payload
}) {
  const ev = {
    specversion: "0.2.0",
    id,
    time,
    source,
    type,
    session_id: sessionId,
    trace_id: traceId,
    payload
  };
  if (parentSessionId) ev.parent_session_id = parentSessionId;
  if (agentRole === "orchestrator" || agentRole === "subagent" || agentRole === "standalone") {
    ev.agent_role = agentRole;
  }
  if (subject) ev.subject = String(subject).slice(0, 256);
  if (causationId) ev.causation_id = causationId;
  return ev;
}

function spanToEvents(span, resAttrs, fallbackNowIso) {
  const traceId = String(span.traceId || "0".repeat(32));
  const spanId = String(span.spanId || crypto.randomBytes(8).toString("hex"));
  const parentSpanId = span.parentSpanId ? String(span.parentSpanId) : "";
  const spanAttrs = attrsToMap(span.attributes);
  const name = span.name || "span";
  const source = normalizeSource(resAttrs, spanAttrs);

  const aepTraceId = sanitizeId(spanAttrs["aep.trace_id"], "", sanitizeId(traceId, "trc_", "trc_otel"));
  const aepSessionId = sanitizeId(
    spanAttrs["aep.session_id"] || resAttrs["aep.session_id"],
    "",
    sanitizeId(traceId, "ses_", "ses_otel")
  );
  const parentSessionId =
    typeof spanAttrs["aep.parent_session_id"] === "string"
      ? sanitizeId(spanAttrs["aep.parent_session_id"], "", undefined)
      : undefined;
  const agentRole =
    typeof spanAttrs["aep.agent_role"] === "string"
      ? spanAttrs["aep.agent_role"]
      : parentSpanId
        ? "subagent"
        : "orchestrator";

  const startIso = unixNanoToIso(span.startTimeUnixNano, fallbackNowIso);
  const endIso = unixNanoToIso(span.endTimeUnixNano, startIso);
  const startId = deterministicEventId(traceId, spanId, "start");
  const endId = deterministicEventId(traceId, spanId, "end");
  const parentCauseId = parentSpanId
    ? deterministicEventId(traceId, parentSpanId, "start")
    : undefined;

  const basePayload = buildBasePayload(name, resAttrs, spanAttrs, span);
  const out = [];
  const errored = isErrorStatus(span.status);
  const explicitType =
    typeof spanAttrs["aep.event.type"] === "string" && CORE_EVENT_TYPES.has(spanAttrs["aep.event.type"])
      ? spanAttrs["aep.event.type"]
      : null;

  // Explicit single-event mapping (memory.*, policy.blocked, task.updated, error.raised)
  if (
    explicitType === "memory.read" ||
    explicitType === "memory.write" ||
    explicitType === "policy.blocked" ||
    explicitType === "task.updated" ||
    explicitType === "error.raised"
  ) {
    out.push(
      makeEnvelope({
        id: startId,
        time: startIso,
        source,
        type: explicitType,
        sessionId: aepSessionId,
        traceId: aepTraceId,
        parentSessionId,
        agentRole,
        subject: name,
        causationId: parentCauseId,
        payload:
          explicitType === "policy.blocked"
            ? {
                ...basePayload,
                policy: String(spanAttrs["aep.policy"] || spanAttrs["policy.name"] || "otel_policy"),
                reason: String(spanAttrs["aep.policy.reason"] || span?.status?.message || name)
              }
            : explicitType === "error.raised"
              ? {
                  ...basePayload,
                  error: String(span?.status?.message || name),
                  error_type: String(spanAttrs["exception.type"] || "Error")
                }
              : basePayload
      })
    );
    return out;
  }

  // Policy blocked heuristic
  if (isPolicyBlockedSpan(span, spanAttrs)) {
    out.push(
      makeEnvelope({
        id: startId,
        time: startIso,
        source,
        type: "policy.blocked",
        sessionId: aepSessionId,
        traceId: aepTraceId,
        parentSessionId,
        agentRole,
        subject: name,
        causationId: parentCauseId,
        payload: {
          ...basePayload,
          policy: String(spanAttrs["aep.policy"] || spanAttrs["policy.name"] || "otel_policy"),
          reason: String(spanAttrs["aep.policy.reason"] || span?.status?.message || name)
        }
      })
    );
    return out;
  }

  // Memory heuristic
  const memType = isMemorySpan(name, spanAttrs);
  if (memType) {
    out.push(
      makeEnvelope({
        id: startId,
        time: startIso,
        source,
        type: memType,
        sessionId: aepSessionId,
        traceId: aepTraceId,
        parentSessionId,
        agentRole,
        subject: name,
        causationId: parentCauseId,
        payload: basePayload
      })
    );
    return out;
  }

  // Explicit single lifecycle override if caller passed a terminal/start type explicitly
  if (explicitType) {
    let startType = "task.created";
    let endType = explicitType;
    if (explicitType === "tool.result" || explicitType === "tool.called") {
      startType = "tool.called";
      endType = errored ? "error.raised" : "tool.result";
    } else if (explicitType === "handoff.started" || explicitType === "handoff.completed") {
      startType = "handoff.started";
      endType = errored ? "error.raised" : "handoff.completed";
    } else if (explicitType === "task.created") {
      startType = "task.created";
      endType = errored ? "task.failed" : "task.completed";
    }
    if (explicitType === "task.created" || explicitType === "tool.called" || explicitType === "handoff.started") {
      out.push(
        makeEnvelope({
          id: startId,
          time: startIso,
          source,
          type: explicitType,
          sessionId: aepSessionId,
          traceId: aepTraceId,
          parentSessionId,
          agentRole,
          subject: name,
          causationId: parentCauseId,
          payload: basePayload
        })
      );
      return out;
    }
    // Emit paired start + end so causation DAG and latency analytics stay intact.
    out.push(
      makeEnvelope({
        id: startId,
        time: startIso,
        source,
        type: startType,
        sessionId: aepSessionId,
        traceId: aepTraceId,
        parentSessionId,
        agentRole,
        subject: name,
        causationId: parentCauseId,
        payload: basePayload
      }),
      makeEnvelope({
        id: endId,
        time: endIso,
        source,
        type: endType,
        sessionId: aepSessionId,
        traceId: aepTraceId,
        parentSessionId,
        agentRole,
        subject: name,
        causationId: startId,
        payload: errored
          ? {
              ...basePayload,
              status: "failed",
              error: String(span?.status?.message || name),
              error_type: String(spanAttrs["exception.type"] || "Error")
            }
          : { ...basePayload, status: "completed" }
      })
    );
    return out;
  }

  // Automatic classification into start/end lifecycle pairs
  let startType = "task.created";
  let endType = errored ? "task.failed" : "task.completed";
  if (isHandoffSpan(name, spanAttrs)) {
    startType = "handoff.started";
    endType = errored ? "error.raised" : "handoff.completed";
  } else if (isToolSpan(name, spanAttrs, span.kind)) {
    startType = "tool.called";
    endType = errored ? "error.raised" : "tool.result";
    if (!basePayload.tool_name) {
      basePayload.tool_name = String(name);
    }
  }

  out.push(
    makeEnvelope({
      id: startId,
      time: startIso,
      source,
      type: startType,
      sessionId: aepSessionId,
      traceId: aepTraceId,
      parentSessionId,
      agentRole,
      subject: name,
      causationId: parentCauseId,
      payload: basePayload
    })
  );

  // Span events (e.g. task.updated checkpoints, exceptions)
  if (Array.isArray(span.events)) {
    span.events.forEach((se, idx) => {
      if (!se || typeof se !== "object") return;
      const seAttrs = attrsToMap(se.attributes);
      const seType =
        typeof seAttrs["aep.event.type"] === "string" && CORE_EVENT_TYPES.has(seAttrs["aep.event.type"])
          ? seAttrs["aep.event.type"]
          : se.name === "exception"
            ? "error.raised"
            : "task.updated";
      out.push(
        makeEnvelope({
          id: deterministicEventId(traceId, spanId, `ev_${idx}`),
          time: unixNanoToIso(se.timeUnixNano, startIso),
          source,
          type: seType,
          sessionId: aepSessionId,
          traceId: aepTraceId,
          parentSessionId,
          agentRole,
          subject: se.name || name,
          causationId: startId,
          payload: {
            ...basePayload,
            event_name: String(se.name || "event"),
            ...(seAttrs["exception.message"] ? { error: String(seAttrs["exception.message"]) } : {}),
            ...(seAttrs["exception.type"] ? { error_type: String(seAttrs["exception.type"]) } : {})
          }
        })
      );
    });
  }

  out.push(
    makeEnvelope({
      id: endId,
      time: endIso,
      source,
      type: endType,
      sessionId: aepSessionId,
      traceId: aepTraceId,
      parentSessionId,
      agentRole,
      subject: name,
      causationId: startId,
      payload: errored
        ? {
            ...basePayload,
            status: "failed",
            error: String(span?.status?.message || name),
            error_type: String(spanAttrs["exception.type"] || "Error")
          }
        : { ...basePayload, status: "completed" }
    })
  );

  return out;
}

/**
 * Convert an OTLP/HTTP JSON traces request body into AEP v0.2.0 events.
 */
function otlpTracesToEvents(body, opts = {}) {
  const maxEvents = opts.maxEvents || DEFAULT_MAX_EVENTS;
  const nowIso = (opts.now || new Date()).toISOString();
  if (!body || typeof body !== "object" || !Array.isArray(body.resourceSpans)) {
    return { events: [], truncated: false, error: "Expected OTLP JSON object with resourceSpans array" };
  }

  const events = [];
  let truncated = false;

  for (const rs of body.resourceSpans) {
    if (!rs || typeof rs !== "object") continue;
    const resAttrs = attrsToMap(rs.resource && rs.resource.attributes);
    const scopeSpans = Array.isArray(rs.scopeSpans) ? rs.scopeSpans : [];
    for (const ss of scopeSpans) {
      const spans = ss && Array.isArray(ss.spans) ? ss.spans : [];
      for (const span of spans) {
        if (!span || typeof span !== "object") continue;
        const mapped = spanToEvents(span, resAttrs, nowIso);
        for (const ev of mapped) {
          if (events.length >= maxEvents) {
            truncated = true;
            return { events, truncated, error: null };
          }
          events.push(ev);
        }
      }
    }
  }

  return { events, truncated, error: null };
}

/**
 * Convert an OTLP/HTTP JSON logs request body into AEP v0.2.0 events.
 */
function otlpLogsToEvents(body, opts = {}) {
  const maxEvents = opts.maxEvents || DEFAULT_MAX_EVENTS;
  const nowIso = (opts.now || new Date()).toISOString();
  if (!body || typeof body !== "object" || !Array.isArray(body.resourceLogs)) {
    return { events: [], truncated: false, error: "Expected OTLP JSON object with resourceLogs array" };
  }

  const events = [];
  let truncated = false;

  for (const rl of body.resourceLogs) {
    if (!rl || typeof rl !== "object") continue;
    const resAttrs = attrsToMap(rl.resource && rl.resource.attributes);
    const scopeLogs = Array.isArray(rl.scopeLogs) ? rl.scopeLogs : [];
    for (const sl of scopeLogs) {
      const records = sl && Array.isArray(sl.logRecords) ? sl.logRecords : [];
      for (let i = 0; i < records.length; i++) {
        if (events.length >= maxEvents) {
          truncated = true;
          return { events, truncated, error: null };
        }
        const rec = records[i];
        if (!rec || typeof rec !== "object") continue;
        const recAttrs = attrsToMap(rec.attributes);
        const traceId = String(rec.traceId || recAttrs["aep.trace_id"] || `log_${i}`);
        const spanId = String(rec.spanId || `rec_${i}`);
        const sevNum = Number(rec.severityNumber || 0);
        const sevText = String(rec.severityText || "").toUpperCase();
        const isErr = sevNum >= 17 || sevText === "ERROR" || sevText === "FATAL";

        let type = "task.updated";
        if (typeof recAttrs["aep.event.type"] === "string" && CORE_EVENT_TYPES.has(recAttrs["aep.event.type"])) {
          type = recAttrs["aep.event.type"];
        } else if (recAttrs["aep.policy.blocked"] === true || recAttrs["policy.blocked"] === true) {
          type = "policy.blocked";
        } else if (isErr) {
          type = "error.raised";
        }

        const msg = unwrapAnyValue(rec.body);
        const payload = {
          message: typeof msg === "string" ? msg : JSON.stringify(msg ?? ""),
          severity: sevText || String(sevNum)
        };
        if (type === "policy.blocked") {
          payload.policy = String(recAttrs["aep.policy"] || recAttrs["policy.name"] || "otel_policy");
          payload.reason = String(recAttrs["aep.policy.reason"] || payload.message);
        }
        if (type === "error.raised") {
          payload.error = payload.message;
          payload.error_type = String(recAttrs["exception.type"] || "LogError");
        }

        const cause = rec.spanId ? deterministicEventId(traceId, spanId, "start") : undefined;
        events.push(
          makeEnvelope({
            id: deterministicEventId(traceId, spanId, `log_${i}_${rec.timeUnixNano || i}`),
            time: unixNanoToIso(rec.timeUnixNano || rec.observedTimeUnixNano, nowIso),
            source: normalizeSource(resAttrs, recAttrs),
            type,
            sessionId: sanitizeId(
              recAttrs["aep.session_id"] || resAttrs["aep.session_id"],
              "",
              sanitizeId(traceId, "ses_", "ses_otel")
            ),
            traceId: sanitizeId(recAttrs["aep.trace_id"], "", sanitizeId(traceId, "trc_", "trc_otel")),
            agentRole: typeof recAttrs["aep.agent_role"] === "string" ? recAttrs["aep.agent_role"] : "standalone",
            subject: recAttrs["aep.subject"] ? String(recAttrs["aep.subject"]) : undefined,
            causationId: cause,
            payload
          })
        );
      }
    }
  }

  return { events, truncated, error: null };
}

module.exports = {
  CORE_EVENT_TYPES,
  DEFAULT_MAX_EVENTS,
  deterministicEventId,
  otlpTracesToEvents,
  otlpLogsToEvents
};
