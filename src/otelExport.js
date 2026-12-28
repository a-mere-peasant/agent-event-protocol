"use strict";

/**
 * AEP v0.2.0 events -> OTLP/HTTP JSON (`resourceSpans`) exporter.
 *
 * Groups events by `source`, correlates start/end lifecycle pairs via
 * `causation_id`, computes nanosecond timestamps, preserves `gen_ai.*` and
 * `aep.*` attributes, and maps failure/blocked events to OTel ERROR status.
 */

const crypto = require("crypto");

const START_TO_END = {
  "task.created": new Set(["task.completed", "task.failed"]),
  "tool.called": new Set(["tool.result", "error.raised"]),
  "handoff.started": new Set(["handoff.completed", "error.raised"])
};

function hexId(raw, length) {
  if (typeof raw === "string" && new RegExp(`^[0-9a-fA-F]{${length}}$`).test(raw)) {
    return raw.toLowerCase();
  }
  return crypto
    .createHash("sha256")
    .update(String(raw || "aep"), "utf8")
    .digest("hex")
    .slice(0, length);
}

function isoToUnixNano(iso) {
  const ms = Date.parse(String(iso || ""));
  if (Number.isNaN(ms) || ms <= 0) return "0";
  return (BigInt(ms) * 1_000_000n).toString();
}

function toAttr(key, value) {
  if (value === undefined || value === null) return null;
  if (typeof value === "boolean") return { key, value: { boolValue: value } };
  if (typeof value === "number") {
    return Number.isInteger(value)
      ? { key, value: { intValue: String(value) } }
      : { key, value: { doubleValue: value } };
  }
  if (typeof value === "string") return { key, value: { stringValue: value } };
  return { key, value: { stringValue: JSON.stringify(value) } };
}

function operationForType(type) {
  if (type === "tool.called" || type === "tool.result") return "execute_tool";
  if (type === "handoff.started" || type === "handoff.completed") return "handoff";
  if (type === "memory.read") return "memory_read";
  if (type === "memory.write") return "memory_write";
  if (type === "policy.blocked") return "policy_check";
  return "invoke_agent";
}

function isErrorType(type) {
  return type === "task.failed" || type === "error.raised" || type === "policy.blocked";
}

/**
 * Convert an array of AEP v0.2.0 events into an OTLP/HTTP JSON traces document.
 */
function eventsToOtlpTraces(events, opts = {}) {
  const list = Array.isArray(events) ? events : [];
  const byId = new Map();
  const childrenByCause = new Map();

  for (const ev of list) {
    if (!ev || typeof ev !== "object") continue;
    if (ev.id) byId.set(ev.id, ev);
    if (ev.causation_id) {
      if (!childrenByCause.has(ev.causation_id)) childrenByCause.set(ev.causation_id, []);
      childrenByCause.get(ev.causation_id).push(ev);
    }
  }

  const consumedEndIds = new Set();
  const endByStartId = new Map();

  for (const ev of list) {
    const allowedEnds = START_TO_END[ev.type];
    if (!allowedEnds || !ev.id) continue;
    const children = childrenByCause.get(ev.id) || [];
    const endMatch = children.find((c) => allowedEnds.has(c.type) && !consumedEndIds.has(c.id));
    if (endMatch) {
      endByStartId.set(ev.id, endMatch);
      consumedEndIds.add(endMatch.id);
    }
  }

  const spansBySource = new Map();

  for (const ev of list) {
    if (!ev || typeof ev !== "object" || consumedEndIds.has(ev.id)) continue;
    const endEv = endByStartId.get(ev.id);
    const source = String(ev.source || "agent://unknown");
    const payload = ev.payload && typeof ev.payload === "object" ? ev.payload : {};
    const endPayload = endEv && endEv.payload && typeof endEv.payload === "object" ? endEv.payload : {};

    const otelTraceId = hexId(payload.otel_trace_id || ev.trace_id, 32);
    const spanId = hexId(payload.otel_span_id || ev.id, 16);
    const parentEvent = ev.causation_id ? byId.get(ev.causation_id) : undefined;
    const parentSpanId = parentEvent
      ? hexId((parentEvent.payload && parentEvent.payload.otel_span_id) || parentEvent.id, 16)
      : undefined;

    const failed = isErrorType(ev.type) || (endEv ? isErrorType(endEv.type) : false);
    const attrs = [
      toAttr("aep.event.id", ev.id),
      toAttr("aep.event.type", ev.type),
      toAttr("aep.end_event.id", endEv ? endEv.id : undefined),
      toAttr("aep.end_event.type", endEv ? endEv.type : undefined),
      toAttr("aep.session_id", ev.session_id),
      toAttr("aep.trace_id", ev.trace_id),
      toAttr("aep.agent_role", ev.agent_role),
      toAttr("aep.parent_session_id", ev.parent_session_id),
      toAttr("gen_ai.operation.name", payload.operation || operationForType(ev.type)),
      toAttr("gen_ai.request.model", payload.model || endPayload.model),
      toAttr("gen_ai.tool.name", payload.tool_name || endPayload.tool_name),
      toAttr("gen_ai.usage.input_tokens", endPayload.input_tokens ?? payload.input_tokens),
      toAttr("gen_ai.usage.output_tokens", endPayload.output_tokens ?? payload.output_tokens),
      toAttr("gen_ai.usage.total_tokens", endPayload.total_tokens ?? payload.total_tokens)
    ].filter(Boolean);

    const span = {
      traceId: otelTraceId,
      spanId,
      name: String(ev.subject || payload.tool_name || payload.span_name || ev.type),
      kind: ev.type === "tool.called" || ev.type === "tool.result" ? 3 : 1,
      startTimeUnixNano: isoToUnixNano(ev.time),
      endTimeUnixNano: isoToUnixNano(endEv ? endEv.time : ev.time),
      attributes: attrs,
      status: failed
        ? {
            code: 2,
            message: String(
              endPayload.error || payload.error || payload.reason || (endEv ? endEv.type : ev.type)
            )
          }
        : { code: 1 }
    };
    if (parentSpanId && parentSpanId !== spanId) {
      span.parentSpanId = parentSpanId;
    }

    if (!spansBySource.has(source)) spansBySource.set(source, []);
    spansBySource.get(source).push(span);
  }

  const serviceFallback = opts.serviceName || "aep-server";
  const resourceSpans = [];
  for (const [source, spans] of spansBySource) {
    const svcName = source.replace(/^[a-z]+:\/\//, "") || serviceFallback;
    resourceSpans.push({
      resource: {
        attributes: [
          toAttr("service.name", svcName),
          toAttr("aep.source", source),
          toAttr("aep.specversion", "0.2.0")
        ]
      },
      scopeSpans: [
        {
          scope: { name: "aep.otelExport", version: "0.2.0" },
          spans
        }
      ]
    });
  }

  return { resourceSpans };
}

module.exports = {
  eventsToOtlpTraces,
  hexId,
  isoToUnixNano
};
