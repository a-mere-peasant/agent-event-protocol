"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");

const {
  luhnCheck,
  scanPayloadForDlp,
  validatePolicy,
  GuardrailEngine
} = require("../../src/guardrails");
const { validateEvent } = require("../../src/validator");

describe("guardrails DLP & policy engine (src/guardrails.js)", () => {
  it("validates Luhn checksums and scans payloads without leaking secrets", () => {
    assert.equal(luhnCheck("4111111111111111"), true);
    assert.equal(luhnCheck("4111111111111112"), false);

    const findings = scanPayloadForDlp({
      note: "aws AKIAIOSFODNN7EXAMPLE mail alice@example.com card 4111-1111-1111-1111 ssn 123-45-6789",
      tok: "sk-1234567890abcdef1234567890",
      pem: "-----BEGIN RSA PRIVATE KEY-----\nabc"
    });
    const detectors = new Set(findings.map((f) => f.detector));
    for (const d of ["aws_key", "email", "credit_card", "ssn", "api_token", "private_key"]) {
      assert.ok(detectors.has(d), `missing detector ${d}`);
    }
    assert.equal(JSON.stringify(findings).includes("AKIAIOSFODNN7EXAMPLE"), false);
  });

  it("scans 100KB payloads in linear time without ReDoS", () => {
    const big = "a".repeat(100_000) + "@";
    const start = Date.now();
    const findings = scanPayloadForDlp({ text: big });
    const elapsedMs = Date.now() - start;
    assert.equal(findings.length, 0);
    assert.ok(elapsedMs < 500, `DLP scan took too long: ${elapsedMs}ms`);
  });

  it("enforces all 4 rule types, block vs audit, TTL expiry, and max caps", () => {
    const engine = new GuardrailEngine({ maxPoliciesPerTenant: 4, maxTrackedSessions: 2 });
    const t0 = new Date("2026-10-01T00:00:00.000Z");

    assert.equal(validatePolicy({ name: "", rule_type: "dlp" }).ok, false);
    assert.equal(validatePolicy({ name: "bad", rule_type: "nope" }).ok, false);

    const pDlp = engine.createPolicy("t1", { name: "no-secrets", rule_type: "dlp", action: "block" }, t0);
    const pTool = engine.createPolicy("t1", {
      name: "no-shell",
      rule_type: "tool_denylist",
      config: { tools: ["exec_*", "rm"] }
    }, t0);
    const pCost = engine.createPolicy("t1", {
      name: "budget",
      rule_type: "max_cost_usd",
      action: "audit",
      config: { threshold_usd: 1.0 }
    }, t0);
    const pLoop = engine.createPolicy("t1", {
      name: "anti-loop",
      rule_type: "max_loop_repeats",
      config: { max_repeats: 2 },
      ttl_ms: 5000
    }, t0);
    assert.ok(pDlp.ok && pTool.ok && pCost.ok && pLoop.ok);

    // 5th policy hits cap
    assert.equal(engine.createPolicy("t1", { name: "overflow", rule_type: "dlp" }, t0).status, 429);

    // DLP blocks
    const d1 = engine.evaluate("t1", {
      type: "task.created",
      session_id: "s1",
      trace_id: "tr1",
      payload: { key: "AKIAIOSFODNN7EXAMPLE" }
    }, { recordState: true, now: t0 });
    assert.equal(d1.blocked, true);
    const synthetic = engine.buildPolicyBlockedEvent(
      { id: "evt_00000000000000000000000000000001", type: "task.created", session_id: "s1", trace_id: "tr1", source: "agent://a" },
      d1.violations,
      t0
    );
    assert.equal(validateEvent(synthetic).valid, true);

    // Tool prefix denylist blocks
    const d2 = engine.evaluate("t1", {
      type: "tool.called",
      session_id: "s1",
      trace_id: "tr1",
      payload: { tool_name: "exec_bash", arguments: {} }
    }, { recordState: true, now: t0 });
    assert.equal(d2.blocked, true);

    // Cost rule is audit-only
    const d3 = engine.evaluate("t1", {
      type: "task.completed",
      session_id: "s2",
      trace_id: "tr2",
      payload: { cost_usd: 1.5 }
    }, { recordState: true, now: t0 });
    assert.equal(d3.blocked, false);
    assert.equal(d3.allowed, true);
    assert.equal(d3.violations.length, 1);

    // Loop repeats blocks on 2nd identical tool call before TTL expiry
    const call = {
      type: "tool.called",
      session_id: "s3",
      trace_id: "tr3",
      payload: { tool_name: "search", arguments: { q: "x" } }
    };
    assert.equal(engine.evaluate("t1", call, { recordState: true, now: t0 }).blocked, false);
    assert.equal(engine.evaluate("t1", call, { recordState: true, now: t0 }).blocked, true);

    // After TTL expires, loop policy is evicted lazily
    const tLater = new Date(t0.getTime() + 10_000);
    assert.equal(engine.listPolicies("t1", tLater).length, 3);
    assert.equal(engine.getPolicy("t1", pLoop.policy.id, tLater), null);

    // Tracked session cap stays bounded
    assert.ok(engine.sessions.size <= 2);
  });
});
