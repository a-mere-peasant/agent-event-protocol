"use strict";

const { describe, it, before, after } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const os = require("os");
const path = require("path");
const fs = require("fs");

const TEST_DB = path.join(os.tmpdir(), `aep-guardrails-${Date.now()}.db`);
process.env.DATABASE_PATH = TEST_DB;
process.env.ADMIN_TOKEN = `test-admin-${crypto.randomUUID()}`;

for (const k of Object.keys(require.cache)) {
  if (k.includes("agent-event-protocol/src")) delete require.cache[k];
}

const { app, guardrails } = require("../../src/server");
const db = require("../../src/db");

let server;
let baseUrl;
let keyA;
let keyB;

before(async () => {
  guardrails.clear();
  await db.init();
  await new Promise((resolve) => {
    server = app.listen(0, "127.0.0.1", () => {
      baseUrl = `http://127.0.0.1:${server.address().port}`;
      resolve();
    });
  });
  const createKey = async (tenantId, label) => {
    const r = await fetch(`${baseUrl}/admin/keys`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${process.env.ADMIN_TOKEN}`
      },
      body: JSON.stringify({ tenantId, label, scopes: ["read", "write"] })
    });
    assert.equal(r.status, 201);
    return (await r.json()).key;
  };
  keyA = await createKey("tenant-guard-a", "a");
  keyB = await createKey("tenant-guard-b", "b");
});

after(async () => {
  guardrails.clear();
  if (server) await new Promise((resolve) => server.close(resolve));
  await db.closeDb();
  try {
    fs.unlinkSync(TEST_DB);
  } catch {}
});

describe("Guardrail CRUD, evaluate, live POST /events blocking, and tenant isolation", () => {
  it("enforces tenant-scoped policies and emits synthetic policy.blocked events", async () => {
    // Create DLP block policy for tenant A
    const rCreate = await fetch(`${baseUrl}/guardrails/policies`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${keyA}` },
      body: JSON.stringify({
        name: "block-aws-keys",
        rule_type: "dlp",
        action: "block",
        config: { detectors: ["aws_key"] }
      })
    });
    assert.equal(rCreate.status, 201);
    const { policy } = await rCreate.json();

    // Tenant B cannot see or delete Tenant A's policy
    const rListB = await fetch(`${baseUrl}/guardrails/policies`, {
      headers: { authorization: `Bearer ${keyB}` }
    });
    assert.equal((await rListB.json()).policies.length, 0);
    const rDelB = await fetch(`${baseUrl}/guardrails/policies/${policy.id}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${keyB}` }
    });
    assert.equal(rDelB.status, 404);

    // Dry-run evaluate does not persist or return 422
    const leakEvent = {
      specversion: "0.2.0",
      id: `evt_${crypto.randomBytes(16).toString("hex")}`,
      time: "2026-10-01T00:00:00.000Z",
      source: "agent://leaky",
      type: "tool.called",
      session_id: "ses_guard_1",
      trace_id: "trc_guard_1",
      payload: { tool_name: "write_note", arguments: { text: "AKIAIOSFODNN7EXAMPLE" } }
    };
    const rEval = await fetch(`${baseUrl}/guardrails/evaluate`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${keyA}` },
      body: JSON.stringify(leakEvent)
    });
    assert.equal(rEval.status, 200);
    assert.equal((await rEval.json()).blocked, true);

    // Live POST /events blocks with 422 and records synthetic policy.blocked
    const rBlocked = await fetch(`${baseUrl}/events`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${keyA}` },
      body: JSON.stringify(leakEvent)
    });
    assert.equal(rBlocked.status, 422);
    const blockedBody = await rBlocked.json();
    assert.equal(blockedBody.blocked, true);
    assert.match(blockedBody.policy_event_id, /^evt_[0-9a-f]{32}$/);

    // Verify synthetic policy.blocked appears in session events & analytics
    const rSess = await fetch(`${baseUrl}/sessions/ses_guard_1/events`, {
      headers: { authorization: `Bearer ${keyA}` }
    });
    assert.equal(rSess.status, 200);
    const sessData = await rSess.json();
    assert.equal(sessData.events.length, 1);
    assert.equal(sessData.events[0].type, "policy.blocked");

    const rAnalytics = await fetch(`${baseUrl}/analytics/policy-blocked`, {
      headers: { authorization: `Bearer ${keyA}` }
    });
    assert.equal(rAnalytics.status, 200);
    assert.ok((await rAnalytics.json()).total >= 1);

    // Switch policy to audit mode via PATCH -> event accepted with guardrail_alerts
    const rPatch = await fetch(`${baseUrl}/guardrails/policies/${policy.id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json", authorization: `Bearer ${keyA}` },
      body: JSON.stringify({ action: "audit" })
    });
    assert.equal(rPatch.status, 200);
    const rAudit = await fetch(`${baseUrl}/events`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${keyA}` },
      body: JSON.stringify({
        ...leakEvent,
        id: `evt_${crypto.randomBytes(16).toString("hex")}`
      })
    });
    assert.equal(rAudit.status, 202);
    assert.equal((await rAudit.json()).guardrail_alerts, 1);

    // Tenant B is unaffected and can emit freely
    const rEmitB = await fetch(`${baseUrl}/events`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${keyB}` },
      body: JSON.stringify({
        ...leakEvent,
        id: `evt_${crypto.randomBytes(16).toString("hex")}`,
        session_id: "ses_guard_b",
        trace_id: "trc_guard_b"
      })
    });
    assert.equal(rEmitB.status, 202);

    // Delete policy -> 204
    const rDelA = await fetch(`${baseUrl}/guardrails/policies/${policy.id}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${keyA}` }
    });
    assert.equal(rDelA.status, 204);
  });
});
