/**
 * OpenTelemetry span -> AEP v0.2.0 event mapper.
 *
 * Uses a structural {@link OTelSpanLike} interface so `@surpradhan/aep` needs
 * no hard dependency on `@opentelemetry/sdk-trace-base`. Produces deterministic
 * `evt_<32hex>` lifecycle IDs identical to `src/otlp.js`, Go, and Python so
 * `causation_id` always resolves to a real stored event.
 */

import { createHash } from "node:crypto";

import type { AEPEvent } from "../types.js";

export interface OTelSpanContextLike {
  traceId: string;
  spanId: string;
}

export interface OTelSpanEventLike {
  name: string;
  time?: [number, number] | number | string;
  attributes?: Record<string, unknown>;
}

export interface OTelSpanLike {
  name: string;
  kind?: number | string;
  spanContext(): OTelSpanContextLike;
  parentSpanId?: string;
  parentSpanContext?: { spanId?: string };
  startTime?: [number, number] | number | string;
  endTime?: [number, number] | number | string;
  status?: { code?: number | string; message?: string };
  attributes?: Record<string, unknown>;
  events?: OTelSpanEventLike[];
  resource?: { attributes?: Record<string, unknown> };
}

const CORE_TYPES = new Set([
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
  "error.raised",
]);

export function deterministicEventId(traceId: string, spanId: string, phase: string): string {
  const digest = createHash("sha256")
    .update(`otel:${traceId}:${spanId}:${phase}`, "utf8")
    .digest("hex");
  return `evt_${digest.slice(0, 32)}`;
}

function hrTimeToIso(
  input: [number, number] | number | string | undefined,
  fallback: string,
): string {
  if (input === undefined) return fallback;
  if (typeof input === "string") {
    const d = new Date(input);
    return Number.isNaN(d.getTime()) ? fallback : d.toISOString();
  }
  if (typeof input === "number") {
    const d = new Date(input);
    return Number.isNaN(d.getTime()) ? fallback : d.toISOString();
  }
  const [sec, nano] = input;
  const ms = sec * 1000 + Math.floor(nano / 1_000_000);
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? fallback : d.toISOString();
}

function sanitizeId(raw: unknown, prefix: string, fallback: string): string {
  if (typeof raw !== "string" || raw.length === 0) return fallback;
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 256);
  if (!cleaned) return fallback;
  if (prefix && !cleaned.startsWith(prefix) && cleaned.length + prefix.length <= 256) {
    return `${prefix}${cleaned}`;
  }
  return cleaned;
}

function isErrorStatus(status?: { code?: number | string }): boolean {
  if (!status) return false;
  return status.code === 2 || status.code === "ERROR" || status.code === "STATUS_CODE_ERROR";
}

function isToolSpan(
  name: string,
  kind: number | string | undefined,
  attrs: Record<string, unknown>,
): boolean {
  if (attrs["gen_ai.operation.name"] === "execute_tool") return true;
  if (
    typeof attrs["ai.operationId"] === "string" &&
    attrs["ai.operationId"].startsWith("ai.toolCall")
  ) {
    return true;
  }
  if (attrs["tool.name"] !== undefined || attrs["gen_ai.tool.name"] !== undefined) return true;
  if (attrs["aep.tool_name"] !== undefined) return true;
  const lower = name.toLowerCase();
  if (lower.includes("tool") && !lower.includes("toolkit")) return true;
  const k = typeof kind === "string" ? kind.toUpperCase() : kind;
  return (k === 2 || k === 3 || k === "CLIENT") && lower.startsWith("call ");
}

function isHandoffSpan(name: string, attrs: Record<string, unknown>): boolean {
  const op = String(attrs["gen_ai.operation.name"] ?? "").toLowerCase();
  if (op === "handoff" || op === "delegate" || op === "transfer") return true;
  if (attrs["aep.handoff.to"] !== undefined || attrs["handoff.to"] !== undefined) return true;
  const lower = name.toLowerCase();
  return lower.includes("handoff") || lower.includes("delegate") || lower.includes("transfer");
}

function memoryType(
  name: string,
  attrs: Record<string, unknown>,
): "memory.read" | "memory.write" | null {
  if (attrs["aep.event.type"] === "memory.read" || attrs["aep.event.type"] === "memory.write") {
    return attrs["aep.event.type"];
  }
  const op = String(attrs["gen_ai.operation.name"] ?? "").toLowerCase();
  const lower = name.toLowerCase();
  if (
    lower.startsWith("memory.write") ||
    op === "memory_write" ||
    attrs["memory.operation"] === "write"
  ) {
    return "memory.write";
  }
  if (
    lower.startsWith("memory.read") ||
    op === "memory_read" ||
    op === "retrieve" ||
    attrs["memory.operation"] === "read"
  ) {
    return "memory.read";
  }
  return null;
}

export interface MapSpanOptions {
  resource?: Record<string, unknown>;
  emitLifecycle?: boolean;
}

/**
 * Convert an OTel-compatible span into one or more AEP v0.2.0 events.
 * Emits correlated start/end lifecycle pairs by default so causation DAGs
 * and latency analytics work out of the box.
 */
export function mapSpanToEvents(span: OTelSpanLike, opts: MapSpanOptions = {}): AEPEvent[] {
  const ctx = span.spanContext();
  const traceId = ctx.traceId || "0".repeat(32);
  const spanId = ctx.spanId || "0".repeat(16);
  const parentSpanId = span.parentSpanContext?.spanId ?? span.parentSpanId ?? "";
  const attrs: Record<string, unknown> = { ...(span.attributes ?? {}) };
  const resAttrs: Record<string, unknown> = {
    ...(span.resource?.attributes ?? {}),
    ...(opts.resource ?? {}),
  };

  const rawSource =
    (typeof attrs["aep.source"] === "string" && attrs["aep.source"]) ||
    (typeof resAttrs["aep.source"] === "string" && resAttrs["aep.source"]) ||
    (typeof resAttrs["service.name"] === "string" && resAttrs["service.name"]) ||
    (typeof attrs["gen_ai.agent.name"] === "string" && attrs["gen_ai.agent.name"]) ||
    "unknown";
  const source = rawSource.includes("://") ? rawSource : `agent://${rawSource}`;

  const aepTraceId = sanitizeId(attrs["aep.trace_id"], "", sanitizeId(traceId, "trc_", "trc_otel"));
  const aepSessionId = sanitizeId(
    attrs["aep.session_id"] ?? resAttrs["aep.session_id"],
    "",
    sanitizeId(traceId, "ses_", "ses_otel"),
  );
  const agentRole =
    attrs["aep.agent_role"] === "orchestrator" ||
    attrs["aep.agent_role"] === "subagent" ||
    attrs["aep.agent_role"] === "standalone"
      ? attrs["aep.agent_role"]
      : parentSpanId
        ? "subagent"
        : "orchestrator";

  const nowIso = new Date().toISOString();
  const startIso = hrTimeToIso(span.startTime, nowIso);
  const endIso = hrTimeToIso(span.endTime, startIso);
  const startId = deterministicEventId(traceId, spanId, "start");
  const endId = deterministicEventId(traceId, spanId, "end");
  const parentCause = parentSpanId
    ? deterministicEventId(traceId, parentSpanId, "start")
    : undefined;
  const errored = isErrorStatus(span.status);
  const emitLifecycle = opts.emitLifecycle ?? true;

  const basePayload: Record<string, unknown> = {
    span_name: span.name,
    otel_trace_id: traceId,
    otel_span_id: spanId,
  };
  if (attrs["gen_ai.operation.name"] !== undefined)
    basePayload.operation = attrs["gen_ai.operation.name"];
  if (attrs["gen_ai.request.model"] !== undefined)
    basePayload.model = attrs["gen_ai.request.model"];
  else if (attrs["ai.model.id"] !== undefined) basePayload.model = attrs["ai.model.id"];
  const toolName =
    attrs["aep.tool_name"] ??
    attrs["gen_ai.tool.name"] ??
    attrs["tool.name"] ??
    attrs["ai.toolCall.name"];
  if (toolName !== undefined) basePayload.tool_name = String(toolName);
  if (attrs["gen_ai.usage.input_tokens"] !== undefined)
    basePayload.input_tokens = attrs["gen_ai.usage.input_tokens"];
  if (attrs["gen_ai.usage.output_tokens"] !== undefined)
    basePayload.output_tokens = attrs["gen_ai.usage.output_tokens"];
  if (Object.keys(attrs).length > 0) basePayload.attributes = attrs;

  const make = (
    id: string,
    time: string,
    type: string,
    causationId: string | undefined,
    payload: Record<string, unknown>,
  ): AEPEvent => {
    const ev: AEPEvent = {
      specversion: "0.2.0",
      id,
      time,
      source,
      type,
      session_id: aepSessionId,
      trace_id: aepTraceId,
      agent_role: agentRole,
      subject: span.name.slice(0, 256),
      payload,
    };
    if (causationId) ev.causation_id = causationId;
    if (typeof attrs["aep.parent_session_id"] === "string") {
      ev.parent_session_id = sanitizeId(attrs["aep.parent_session_id"], "", "ses_parent");
    }
    return ev;
  };

  const explicit =
    typeof attrs["aep.event.type"] === "string" && CORE_TYPES.has(attrs["aep.event.type"])
      ? attrs["aep.event.type"]
      : undefined;

  if (
    explicit === "policy.blocked" ||
    attrs["aep.policy.blocked"] === true ||
    attrs["policy.blocked"] === true
  ) {
    return [
      make(startId, startIso, "policy.blocked", parentCause, {
        ...basePayload,
        policy: String(attrs["aep.policy"] ?? attrs["policy.name"] ?? "otel_policy"),
        reason: String(attrs["aep.policy.reason"] ?? span.status?.message ?? span.name),
      }),
    ];
  }

  const mem = memoryType(span.name, attrs);
  if (mem) {
    return [make(startId, startIso, mem, parentCause, basePayload)];
  }

  if (explicit === "task.updated" || explicit === "error.raised") {
    return [
      make(
        startId,
        startIso,
        explicit,
        parentCause,
        explicit === "error.raised"
          ? {
              ...basePayload,
              error: String(span.status?.message ?? span.name),
              error_type: "Error",
            }
          : basePayload,
      ),
    ];
  }

  let startType = "task.created";
  let endType = errored ? "task.failed" : "task.completed";
  if (
    isHandoffSpan(span.name, attrs) ||
    explicit === "handoff.started" ||
    explicit === "handoff.completed"
  ) {
    startType = "handoff.started";
    endType = errored ? "error.raised" : "handoff.completed";
  } else if (
    isToolSpan(span.name, span.kind, attrs) ||
    explicit === "tool.called" ||
    explicit === "tool.result"
  ) {
    startType = "tool.called";
    endType = errored ? "error.raised" : "tool.result";
    if (!basePayload.tool_name) basePayload.tool_name = span.name;
  }

  if (!emitLifecycle) {
    return [
      make(endId, endIso, endType, parentCause, {
        ...basePayload,
        status: errored ? "failed" : "completed",
      }),
    ];
  }

  const out: AEPEvent[] = [make(startId, startIso, startType, parentCause, basePayload)];
  if (Array.isArray(span.events)) {
    span.events.forEach((se, idx) => {
      out.push(
        make(
          deterministicEventId(traceId, spanId, `ev_${idx}`),
          hrTimeToIso(se.time, startIso),
          se.name === "exception" ? "error.raised" : "task.updated",
          startId,
          { ...basePayload, event_name: se.name },
        ),
      );
    });
  }
  out.push(
    make(endId, endIso, endType, startId, {
      ...basePayload,
      status: errored ? "failed" : "completed",
      ...(errored ? { error: String(span.status?.message ?? span.name), error_type: "Error" } : {}),
    }),
  );
  return out;
}
