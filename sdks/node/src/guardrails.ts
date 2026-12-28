/**
 * Pre-signing PII/secret redaction and client-side guardrail circuit-breakers.
 * Mirrors `src/guardrails.js` and `sdks/python/aep/_guardrails.py`.
 */

import { stableStringify } from "./signature.js";
import type { AEPEvent } from "./types.js";

export interface RedactionFinding {
  detector: string;
  path: string;
  count: number;
}

export interface RedactOptions {
  detectors?: string[];
  replacement?: string;
}

export interface GuardrailDecision {
  allowed: boolean;
  rule?: string;
  reason?: string;
  violations: Array<{ rule: string; reason: string }>;
}

const DLP_PATTERNS: Record<string, RegExp> = {
  aws_key: /\bAKIA[0-9A-Z]{16}\b/g,
  api_token: /\b(?:sk|ghp|gho|ghs|xoxb|xoxp)-[A-Za-z0-9_-]{16,128}\b|\bghp_[A-Za-z0-9]{36}\b/g,
  private_key: /-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----/g,
  ssn: /\b\d{3}-\d{2}-\d{4}\b/g,
  email: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}\b/g,
};

export const ALL_DETECTORS = [...Object.keys(DLP_PATTERNS), "credit_card"];

const MODEL_PRICING: Record<string, [number, number]> = {
  "gpt-4o": [2.5, 10.0],
  "gpt-4o-mini": [0.15, 0.6],
  "gpt-4.1": [2.0, 8.0],
  "o3-mini": [1.1, 4.4],
  "claude-3-5-sonnet": [3.0, 15.0],
  "claude-3-7-sonnet": [3.0, 15.0],
  "claude-sonnet-4": [3.0, 15.0],
  "claude-opus-4": [15.0, 75.0],
  "gemini-2.5-pro": [1.25, 10.0],
  "gemini-2.5-flash": [0.3, 2.5],
  "gemini-2.0-flash": [0.1, 0.4],
};

function luhnCheck(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    const code = digits.charCodeAt(i);
    if (code < 48 || code > 57) return false;
    let d = code - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function redactCreditCards(text: string, replacement: string): { text: string; count: number } {
  const out: string[] = [];
  let count = 0;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text.charCodeAt(i);
    if (c < 48 || c > 57) {
      out.push(text[i]!);
      i += 1;
      continue;
    }
    const start = i;
    let digits = "";
    let j = i;
    while (j < n && digits.length <= 19) {
      const ch = text.charCodeAt(j);
      if (ch >= 48 && ch <= 57) {
        digits += text[j]!;
        j += 1;
      } else if (
        (ch === 32 || ch === 45) &&
        j + 1 < n &&
        text.charCodeAt(j + 1) >= 48 &&
        text.charCodeAt(j + 1) <= 57
      ) {
        j += 1;
      } else {
        break;
      }
    }
    const prevDigit =
      start > 0 && text.charCodeAt(start - 1) >= 48 && text.charCodeAt(start - 1) <= 57;
    const nextDigit = j < n && text.charCodeAt(j) >= 48 && text.charCodeAt(j) <= 57;
    if (!prevDigit && !nextDigit && luhnCheck(digits)) {
      out.push(replacement);
      count += 1;
    } else {
      out.push(text.slice(start, j));
    }
    i = j > start ? j : start + 1;
  }
  return { text: out.join(""), count };
}

function redactString(
  text: string,
  active: string[],
  replacement: string,
  path: string,
  findings: RedactionFinding[],
): string {
  let result = text;
  for (const detector of active) {
    if (detector === "credit_card") {
      const res = redactCreditCards(result, replacement);
      if (res.count > 0) findings.push({ detector, path, count: res.count });
      result = res.text;
      continue;
    }
    const re = DLP_PATTERNS[detector];
    if (!re) continue;
    re.lastIndex = 0;
    let count = 0;
    result = result.replace(re, () => {
      count += 1;
      return replacement;
    });
    if (count > 0) findings.push({ detector, path, count });
  }
  return result;
}

/**
 * Return a deep-copied event with PII/secrets in `event.payload` redacted so
 * callers can safely invoke `signEvent()` afterward with a valid signature.
 */
export function redactEvent(
  event: AEPEvent,
  opts: RedactOptions = {},
): { event: AEPEvent; findings: RedactionFinding[] } {
  const cloned = structuredClone(event);
  const replacement = opts.replacement ?? "[REDACTED]";
  const active =
    opts.detectors !== undefined
      ? opts.detectors.filter((d) => ALL_DETECTORS.includes(d))
      : ALL_DETECTORS;
  const findings: RedactionFinding[] = [];
  if (active.length === 0) return { event: cloned, findings };

  const walk = (value: unknown, path: string, depth: number): unknown => {
    if (depth > 16 || value === null || value === undefined) return value;
    if (typeof value === "string") return redactString(value, active, replacement, path, findings);
    if (Array.isArray(value)) return value.map((v, idx) => walk(v, `${path}[${idx}]`, depth + 1));
    if (typeof value === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = walk(v, path ? `${path}.${k}` : k, depth + 1);
      }
      return out;
    }
    return value;
  };

  if (cloned.payload !== undefined) {
    cloned.payload = walk(cloned.payload, "payload", 0) as Record<string, unknown>;
  }
  return { event: cloned, findings };
}

function estimateCost(event: AEPEvent): number {
  const payload =
    event.payload && typeof event.payload === "object"
      ? (event.payload as Record<string, unknown>)
      : {};
  if (typeof payload.cost_usd === "number" && payload.cost_usd >= 0) return payload.cost_usd;
  const rawModel = String(payload.model ?? "")
    .trim()
    .toLowerCase();
  const model = rawModel.includes("/") ? rawModel.slice(rawModel.lastIndexOf("/") + 1) : rawModel;
  const inTok = Number(payload.input_tokens ?? payload.prompt_tokens ?? 0) || 0;
  const outTok = Number(payload.output_tokens ?? payload.completion_tokens ?? 0) || 0;
  if (!model || (inTok === 0 && outTok === 0)) return 0;
  for (const [key, [inRate, outRate]] of Object.entries(MODEL_PRICING)) {
    if (model === key || model.startsWith(`${key}-`)) {
      return (inTok / 1_000_000) * inRate + (outTok / 1_000_000) * outRate;
    }
  }
  return 0;
}

export interface CircuitBreakerOptions {
  maxRepeats?: number;
  maxCostUsd?: number;
  blockedTools?: string[];
}

export class ClientCircuitBreaker {
  private readonly maxRepeats: number;
  private readonly maxCostUsd?: number;
  private readonly blockedTools: string[];
  private readonly state = new Map<
    string,
    { costUsd: number; lastSig: string | null; streak: number }
  >();

  constructor(opts: CircuitBreakerOptions = {}) {
    this.maxRepeats = Math.max(2, opts.maxRepeats ?? 5);
    this.maxCostUsd = opts.maxCostUsd;
    this.blockedTools = opts.blockedTools ?? [];
  }

  private matchBlockedTool(toolName: string): string | undefined {
    return this.blockedTools.find((pat) =>
      pat.endsWith("*") ? toolName.startsWith(pat.slice(0, -1)) : toolName === pat,
    );
  }

  check(event: AEPEvent): GuardrailDecision {
    const sid = event.session_id || "default";
    let entry = this.state.get(sid);
    if (!entry) {
      entry = { costUsd: 0, lastSig: null, streak: 0 };
      this.state.set(sid, entry);
    }

    const violations: Array<{ rule: string; reason: string }> = [];
    const payload =
      event.payload && typeof event.payload === "object"
        ? (event.payload as Record<string, unknown>)
        : {};

    if (event.type === "tool.called") {
      const toolName = String(payload.tool_name ?? payload.tool ?? event.subject ?? "");
      const matched = this.matchBlockedTool(toolName);
      if (matched) {
        violations.push({
          rule: "tool_denylist",
          reason: `Tool '${toolName}' blocked by pattern '${matched}'`,
        });
      }
      const args = payload.arguments ?? payload.args ?? {};
      const sig = `${toolName}:${stableStringify(args)}`;
      if (entry.lastSig === sig) {
        entry.streak += 1;
      } else {
        entry.lastSig = sig;
        entry.streak = 1;
      }
      if (entry.streak >= this.maxRepeats) {
        violations.push({
          rule: "max_loop_repeats",
          reason: `Tool call repeated ${entry.streak} times (limit ${this.maxRepeats})`,
        });
      }
    }

    if (this.maxCostUsd !== undefined) {
      const projected = entry.costUsd + estimateCost(event);
      if (projected > this.maxCostUsd) {
        violations.push({
          rule: "max_cost_usd",
          reason: `Projected session cost $${projected.toFixed(6)} exceeds $${this.maxCostUsd}`,
        });
      } else if (violations.length === 0) {
        entry.costUsd = projected;
      }
    }

    if (violations.length > 0) {
      return {
        allowed: false,
        rule: violations[0]!.rule,
        reason: violations[0]!.reason,
        violations,
      };
    }
    return { allowed: true, violations: [] };
  }

  reset(sessionId?: string): void {
    if (sessionId === undefined) this.state.clear();
    else this.state.delete(sessionId);
  }
}
