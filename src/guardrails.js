"use strict";

/**
 * src/guardrails.js — bounded, TTL-evicted guardrail policy engine & linear-time
 * DLP circuit-breaker.
 *
 * All DLP matchers avoid nested quantifiers / catastrophic backtracking so
 * scanning large payloads stays strictly linear-time. Policy and session state
 * are hard-capped per tenant and globally to prevent unbounded memory growth.
 */

const crypto = require("crypto");
const { stableStringify } = require("./_canonical");
const { estimateEventCost } = require("./costAnalytics");

const MAX_POLICIES_PER_TENANT = 100;
const MAX_TENANTS = 5000;
const MAX_TRACKED_SESSIONS = 10000;
const SESSION_TTL_MS = 3600_000; // 1 hour
const MAX_POLICY_TTL_MS = 30 * 24 * 3600_000; // 30 days
const MAX_SCAN_DEPTH = 16;

// Linear-time regex detectors (no nested quantifiers).
const DLP_PATTERNS = {
  aws_key: /\bAKIA[0-9A-Z]{16}\b/g,
  api_token: /\b(?:sk|ghp|gho|ghs|xoxb|xoxp)-[A-Za-z0-9_-]{16,128}\b|\bghp_[A-Za-z0-9]{36}\b/g,
  private_key: /-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----/g,
  ssn: /\b\d{3}-\d{2}-\d{4}\b/g,
  email: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}\b/g
};

const ALL_DLP_DETECTORS = [...Object.keys(DLP_PATTERNS), "credit_card"];
const VALID_RULE_TYPES = new Set(["dlp", "tool_denylist", "max_cost_usd", "max_loop_repeats"]);
const VALID_ACTIONS = new Set(["block", "audit"]);

/** Verify a digit string with the Luhn checksum algorithm. */
function luhnCheck(digits) {
  if (typeof digits !== "string" || digits.length < 13 || digits.length > 19) return false;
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

/** Linear-time credit-card candidate scan (digits optionally separated by single space/dash). */
function findCreditCardMatches(text) {
  const hits = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text.charCodeAt(i);
    if (c < 48 || c > 57) {
      i += 1;
      continue;
    }
    const start = i;
    let digits = "";
    let j = i;
    while (j < n && digits.length <= 19) {
      const ch = text.charCodeAt(j);
      if (ch >= 48 && ch <= 57) {
        digits += text[j];
        j += 1;
      } else if ((ch === 32 || ch === 45) && j + 1 < n && text.charCodeAt(j + 1) >= 48 && text.charCodeAt(j + 1) <= 57) {
        j += 1;
      } else {
        break;
      }
    }
    const prevIsDigit = start > 0 && text.charCodeAt(start - 1) >= 48 && text.charCodeAt(start - 1) <= 57;
    const nextIsDigit = j < n && text.charCodeAt(j) >= 48 && text.charCodeAt(j) <= 57;
    if (!prevIsDigit && !nextIsDigit && digits.length >= 13 && digits.length <= 19 && luhnCheck(digits)) {
      hits.push({ start, end: j });
    }
    i = j > start ? j : start + 1;
  }
  return hits;
}

function scanStringForDlp(text, activeDetectors, path, findings, seen) {
  for (const detector of activeDetectors) {
    if (detector === "credit_card") {
      const matches = findCreditCardMatches(text);
      if (matches.length > 0) {
        const key = `${detector}:${path}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({ detector, path, count: matches.length });
        }
      }
      continue;
    }
    const baseRe = DLP_PATTERNS[detector];
    if (!baseRe) continue;
    baseRe.lastIndex = 0;
    let count = 0;
    while (baseRe.exec(text) !== null) {
      count += 1;
      if (count >= 25) break;
    }
    if (count > 0) {
      const key = `${detector}:${path}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({ detector, path, count });
      }
    }
  }
}

/**
 * Scan any JSON-like payload for PII/secret patterns in linear time.
 * Returns [{ detector, path, count }] without ever leaking matched secret values.
 */
function scanPayloadForDlp(payload, detectors) {
  const active = Array.isArray(detectors) && detectors.length > 0
    ? detectors.filter((d) => ALL_DLP_DETECTORS.includes(d))
    : ALL_DLP_DETECTORS;
  if (active.length === 0) return [];

  const findings = [];
  const seen = new Set();

  const walk = (value, path, depth) => {
    if (depth > MAX_SCAN_DEPTH || value === null || value === undefined) return;
    if (typeof value === "string") {
      scanStringForDlp(value, active, path, findings, seen);
      return;
    }
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i++) {
        walk(value[i], `${path}[${i}]`, depth + 1);
      }
      return;
    }
    if (typeof value === "object") {
      for (const k of Object.keys(value)) {
        walk(value[k], path ? `${path}.${k}` : k, depth + 1);
      }
    }
  };

  walk(payload, "payload", 0);
  return findings;
}

function matchToolPattern(toolName, pattern) {
  if (typeof toolName !== "string" || typeof pattern !== "string") return false;
  if (pattern.endsWith("*")) {
    return toolName.startsWith(pattern.slice(0, -1));
  }
  return toolName === pattern;
}

function toolSignature(event) {
  const payload = event && typeof event.payload === "object" && event.payload !== null
    ? event.payload
    : {};
  const toolName = String(payload.tool_name || payload.tool || event.subject || "");
  const args = payload.arguments ?? payload.args ?? payload.input ?? {};
  let serialized;
  try {
    serialized = stableStringify(args);
  } catch {
    serialized = String(args);
  }
  return `${toolName}:${serialized}`;
}

/**
 * Validate a guardrail policy creation payload.
 */
function validatePolicy(body) {
  const errors = [];
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, errors: ["Policy body must be a JSON object"], normalized: null };
  }

  const name = typeof body.name === "string" ? body.name.trim() : "";
  if (!name) errors.push("'name' must be a non-empty string");
  else if (name.length > 120) errors.push("'name' must be <= 120 characters");

  const ruleType = body.rule_type;
  if (!VALID_RULE_TYPES.has(ruleType)) {
    errors.push(`'rule_type' must be one of: ${Array.from(VALID_RULE_TYPES).join(", ")}`);
  }

  const action = body.action === undefined ? "block" : body.action;
  if (!VALID_ACTIONS.has(action)) {
    errors.push("'action' must be 'block' or 'audit'");
  }

  const enabled = body.enabled === undefined ? true : body.enabled;
  if (typeof enabled !== "boolean") {
    errors.push("'enabled' must be a boolean");
  }

  let ttlMs = null;
  if (body.ttl_ms !== undefined && body.ttl_ms !== null) {
    if (typeof body.ttl_ms !== "number" || !Number.isFinite(body.ttl_ms) || body.ttl_ms <= 0) {
      errors.push("'ttl_ms' must be a positive number");
    } else {
      ttlMs = Math.min(Math.floor(body.ttl_ms), MAX_POLICY_TTL_MS);
    }
  }

  const rawConfig = body.config && typeof body.config === "object" && !Array.isArray(body.config)
    ? body.config
    : {};
  const config = {};

  if (ruleType === "dlp") {
    if (rawConfig.detectors !== undefined) {
      if (!Array.isArray(rawConfig.detectors) || rawConfig.detectors.length === 0) {
        errors.push("'config.detectors' must be a non-empty array when provided");
      } else {
        const bad = rawConfig.detectors.filter((d) => !ALL_DLP_DETECTORS.includes(d));
        if (bad.length > 0) {
          errors.push(`Unknown DLP detector(s): ${bad.join(", ")}`);
        } else {
          config.detectors = Array.from(new Set(rawConfig.detectors));
        }
      }
    } else {
      config.detectors = [...ALL_DLP_DETECTORS];
    }
  } else if (ruleType === "tool_denylist") {
    if (!Array.isArray(rawConfig.tools) || rawConfig.tools.length === 0) {
      errors.push("'config.tools' must be a non-empty array of tool names or prefixes");
    } else if (!rawConfig.tools.every((t) => typeof t === "string" && t.trim().length > 0)) {
      errors.push("Each entry in 'config.tools' must be a non-empty string");
    } else {
      config.tools = Array.from(new Set(rawConfig.tools.map((t) => t.trim())));
    }
  } else if (ruleType === "max_cost_usd") {
    if (
      typeof rawConfig.threshold_usd !== "number" ||
      !Number.isFinite(rawConfig.threshold_usd) ||
      rawConfig.threshold_usd <= 0
    ) {
      errors.push("'config.threshold_usd' must be a positive number");
    } else {
      config.threshold_usd = rawConfig.threshold_usd;
    }
  } else if (ruleType === "max_loop_repeats") {
    if (
      !Number.isInteger(rawConfig.max_repeats) ||
      rawConfig.max_repeats < 2
    ) {
      errors.push("'config.max_repeats' must be an integer >= 2");
    } else {
      config.max_repeats = rawConfig.max_repeats;
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors, normalized: null };
  }

  return {
    ok: true,
    errors: [],
    normalized: {
      name,
      rule_type: ruleType,
      action,
      enabled,
      ttl_ms: ttlMs,
      config
    }
  };
}

class GuardrailEngine {
  constructor(opts = {}) {
    this.maxPoliciesPerTenant = opts.maxPoliciesPerTenant || MAX_POLICIES_PER_TENANT;
    this.maxTenants = opts.maxTenants || MAX_TENANTS;
    this.maxTrackedSessions = opts.maxTrackedSessions || MAX_TRACKED_SESSIONS;
    this.sessionTtlMs = opts.sessionTtlMs || SESSION_TTL_MS;
    this.policiesByTenant = new Map();
    this.sessions = new Map();
  }

  _evictExpiredPolicies(tenantId, nowMs) {
    const map = this.policiesByTenant.get(tenantId);
    if (!map) return null;
    for (const [id, policy] of map) {
      if (policy.expires_at_ms !== null && nowMs >= policy.expires_at_ms) {
        map.delete(id);
      }
    }
    if (map.size === 0) {
      this.policiesByTenant.delete(tenantId);
      return null;
    }
    return map;
  }

  _evictExpiredSessions(nowMs) {
    for (const [key, state] of this.sessions) {
      if (nowMs - state.updatedAt >= this.sessionTtlMs) {
        this.sessions.delete(key);
      }
    }
    while (this.sessions.size > this.maxTrackedSessions) {
      const oldest = this.sessions.keys().next().value;
      if (oldest === undefined) break;
      this.sessions.delete(oldest);
    }
  }

  _publicPolicy(policy) {
    return {
      id: policy.id,
      tenant_id: policy.tenant_id,
      name: policy.name,
      rule_type: policy.rule_type,
      action: policy.action,
      enabled: policy.enabled,
      config: policy.config,
      ttl_ms: policy.ttl_ms,
      created_at: policy.created_at,
      updated_at: policy.updated_at,
      expires_at: policy.expires_at
    };
  }

  createPolicy(tenantId, spec, now = new Date()) {
    const check = validatePolicy(spec);
    if (!check.ok) return { ok: false, status: 400, errors: check.errors };

    const nowMs = now.getTime();
    let map = this._evictExpiredPolicies(tenantId, nowMs);
    if (!map) {
      if (this.policiesByTenant.size >= this.maxTenants) {
        const oldestTenant = this.policiesByTenant.keys().next().value;
        if (oldestTenant !== undefined) this.policiesByTenant.delete(oldestTenant);
      }
      map = new Map();
      this.policiesByTenant.set(tenantId, map);
    }

    if (map.size >= this.maxPoliciesPerTenant) {
      return {
        ok: false,
        status: 429,
        errors: [`Tenant policy limit (${this.maxPoliciesPerTenant}) reached`]
      };
    }

    const id = `pol_${crypto.randomBytes(12).toString("hex")}`;
    const expiresAtMs = check.normalized.ttl_ms !== null ? nowMs + check.normalized.ttl_ms : null;
    const iso = now.toISOString();
    const policy = {
      id,
      tenant_id: tenantId,
      ...check.normalized,
      created_at: iso,
      updated_at: iso,
      expires_at_ms: expiresAtMs,
      expires_at: expiresAtMs !== null ? new Date(expiresAtMs).toISOString() : null
    };
    map.set(id, policy);
    return { ok: true, policy: this._publicPolicy(policy) };
  }

  listPolicies(tenantId, now = new Date()) {
    const map = this._evictExpiredPolicies(tenantId, now.getTime());
    if (!map) return [];
    return Array.from(map.values()).map((p) => this._publicPolicy(p));
  }

  getPolicy(tenantId, id, now = new Date()) {
    const map = this._evictExpiredPolicies(tenantId, now.getTime());
    const policy = map ? map.get(id) : undefined;
    return policy ? this._publicPolicy(policy) : null;
  }

  updatePolicy(tenantId, id, patch, now = new Date()) {
    const nowMs = now.getTime();
    const map = this._evictExpiredPolicies(tenantId, nowMs);
    const existing = map ? map.get(id) : undefined;
    if (!existing) return { ok: false, status: 404, errors: ["Policy not found"] };

    if (!patch || typeof patch !== "object" || Array.isArray(patch)) {
      return { ok: false, status: 400, errors: ["Patch body must be a JSON object"] };
    }

    const merged = {
      name: patch.name !== undefined ? patch.name : existing.name,
      rule_type: patch.rule_type !== undefined ? patch.rule_type : existing.rule_type,
      action: patch.action !== undefined ? patch.action : existing.action,
      enabled: patch.enabled !== undefined ? patch.enabled : existing.enabled,
      ttl_ms: patch.ttl_ms !== undefined ? patch.ttl_ms : existing.ttl_ms,
      config: patch.config !== undefined ? patch.config : existing.config
    };
    const check = validatePolicy(merged);
    if (!check.ok) return { ok: false, status: 400, errors: check.errors };

    const expiresAtMs = check.normalized.ttl_ms !== null ? nowMs + check.normalized.ttl_ms : null;
    const updated = {
      ...existing,
      ...check.normalized,
      updated_at: now.toISOString(),
      expires_at_ms: expiresAtMs,
      expires_at: expiresAtMs !== null ? new Date(expiresAtMs).toISOString() : null
    };
    map.set(id, updated);
    return { ok: true, policy: this._publicPolicy(updated) };
  }

  deletePolicy(tenantId, id, now = new Date()) {
    const map = this._evictExpiredPolicies(tenantId, now.getTime());
    if (!map) return false;
    const deleted = map.delete(id);
    if (map.size === 0) this.policiesByTenant.delete(tenantId);
    return deleted;
  }

  clear() {
    this.policiesByTenant.clear();
    this.sessions.clear();
  }

  /**
   * Evaluate an event against the tenant's active policies.
   */
  evaluate(tenantId, event, { recordState = false, now = new Date() } = {}) {
    const nowMs = now.getTime();
    const map = this._evictExpiredPolicies(tenantId, nowMs);
    const activePolicies = map ? Array.from(map.values()).filter((p) => p.enabled) : [];
    if (activePolicies.length === 0) {
      return { allowed: true, blocked: false, violations: [] };
    }

    const sessionId = typeof event?.session_id === "string" && event.session_id ? event.session_id : "unknown";
    const sessionKey = `${tenantId}:${sessionId}`;
    let state = this.sessions.get(sessionKey);
    if (state && nowMs - state.updatedAt >= this.sessionTtlMs) {
      this.sessions.delete(sessionKey);
      state = undefined;
    }

    const eventCost = estimateEventCost(event).cost_usd;
    const projectedCost = (state ? state.costUsd : 0) + eventCost;
    const isToolCall = event && event.type === "tool.called";
    const sig = isToolCall ? toolSignature(event) : null;
    const projectedStreak = isToolCall
      ? (state && state.lastToolSig === sig ? state.toolStreak + 1 : 1)
      : (state ? state.toolStreak : 0);

    const violations = [];
    for (const policy of activePolicies) {
      if (policy.rule_type === "dlp") {
        const findings = scanPayloadForDlp(event?.payload, policy.config.detectors);
        if (findings.length > 0) {
          violations.push({
            policy_id: policy.id,
            policy: policy.name,
            rule_type: policy.rule_type,
            action: policy.action,
            reason: `DLP matched: ${Array.from(new Set(findings.map((f) => f.detector))).join(", ")}`,
            findings
          });
        }
      } else if (policy.rule_type === "tool_denylist" && isToolCall) {
        const toolName = String(event?.payload?.tool_name || event?.payload?.tool || event?.subject || "");
        const matched = policy.config.tools.find((pat) => matchToolPattern(toolName, pat));
        if (matched) {
          violations.push({
            policy_id: policy.id,
            policy: policy.name,
            rule_type: policy.rule_type,
            action: policy.action,
            reason: `Tool '${toolName}' denied by pattern '${matched}'`,
            findings: [{ tool: toolName, pattern: matched }]
          });
        }
      } else if (policy.rule_type === "max_cost_usd") {
        if (projectedCost > policy.config.threshold_usd) {
          violations.push({
            policy_id: policy.id,
            policy: policy.name,
            rule_type: policy.rule_type,
            action: policy.action,
            reason: `Projected session cost $${projectedCost.toFixed(6)} exceeds threshold $${policy.config.threshold_usd}`,
            findings: [{ projected_cost_usd: projectedCost, threshold_usd: policy.config.threshold_usd }]
          });
        }
      } else if (policy.rule_type === "max_loop_repeats" && isToolCall) {
        if (projectedStreak >= policy.config.max_repeats) {
          violations.push({
            policy_id: policy.id,
            policy: policy.name,
            rule_type: policy.rule_type,
            action: policy.action,
            reason: `Tool call repeated ${projectedStreak} times (limit ${policy.config.max_repeats})`,
            findings: [{ repeat_count: projectedStreak, max_repeats: policy.config.max_repeats }]
          });
        }
      }
    }

    const blocked = violations.some((v) => v.action === "block");
    if (recordState) {
      if (!state) {
        state = { costUsd: 0, lastToolSig: null, toolStreak: 0, updatedAt: nowMs };
        this.sessions.set(sessionKey, state);
        this._evictExpiredSessions(nowMs);
      }
      if (!blocked) {
        state.costUsd = projectedCost;
      }
      if (isToolCall) {
        state.lastToolSig = sig;
        state.toolStreak = projectedStreak;
      }
      state.updatedAt = nowMs;
    }

    return {
      allowed: !blocked,
      blocked,
      violations
    };
  }

  /**
   * Build a schema-valid synthetic policy.blocked AEP v0.2.0 envelope.
   */
  buildPolicyBlockedEvent(triggerEvent, violations, now = new Date()) {
    const primary = violations[0] || {
      policy_id: "pol_unknown",
      policy: "guardrail",
      rule_type: "unknown",
      action: "block",
      reason: "Blocked by guardrail policy",
      findings: []
    };
    const ev = {
      specversion: "0.2.0",
      id: `evt_${crypto.randomBytes(16).toString("hex")}`,
      time: now.toISOString(),
      source: typeof triggerEvent?.source === "string" && triggerEvent.source
        ? triggerEvent.source
        : "agent://guardrails",
      type: "policy.blocked",
      session_id: typeof triggerEvent?.session_id === "string" && triggerEvent.session_id
        ? triggerEvent.session_id
        : "ses_guardrails",
      trace_id: typeof triggerEvent?.trace_id === "string" && triggerEvent.trace_id
        ? triggerEvent.trace_id
        : "trc_guardrails",
      payload: {
        policy: primary.policy,
        policy_id: primary.policy_id,
        rule_type: primary.rule_type,
        action: primary.action,
        reason: primary.reason,
        blocked_event_type: triggerEvent?.type || "unknown",
        findings: primary.findings,
        violation_count: violations.length
      }
    };
    if (typeof triggerEvent?.id === "string" && triggerEvent.id) {
      ev.causation_id = triggerEvent.id;
    }
    if (typeof triggerEvent?.parent_session_id === "string" && triggerEvent.parent_session_id) {
      ev.parent_session_id = triggerEvent.parent_session_id;
    }
    if (
      triggerEvent?.agent_role === "orchestrator" ||
      triggerEvent?.agent_role === "subagent" ||
      triggerEvent?.agent_role === "standalone"
    ) {
      ev.agent_role = triggerEvent.agent_role;
    }
    return ev;
  }
}

module.exports = {
  ALL_DLP_DETECTORS,
  MAX_POLICIES_PER_TENANT,
  MAX_TENANTS,
  MAX_TRACKED_SESSIONS,
  SESSION_TTL_MS,
  luhnCheck,
  scanPayloadForDlp,
  validatePolicy,
  GuardrailEngine
};
