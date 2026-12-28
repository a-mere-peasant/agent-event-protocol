"use strict";

const { describe, it, before, after } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const os = require("os");
const path = require("path");
const fs = require("fs");

const TEST_DB = path.join(os.tmpdir(), `aep-cost-loops-${Date.now()}.db`);
process.env.DATABASE_PATH = TEST_DB;
process.env.ADMIN_TOKEN = `test-admin-${crypto.randomUUID()}`;

for (const k of Object.keys(require.cache)) {
  if (k.includes("agent-event-protocol/src")) delete require.cache[k];
}

const { app } = require("../../src/server");
const db = require("../../src/db");

let server;
let baseUrl;
let apiKey;

before(async () => {
  await db.init();
  await new Promise((resolve) => {
    server = app.listen(0, "127.0.0.1", () => {
      baseUrl = `http://127.0.0.1:${server.address().port}`;
      resolve();
    });
  });
  const res = await fetch(`${baseUrl}/admin/keys`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${process.env.ADMIN_TOKEN}`
    },
    body: JSON.stringify({ tenantId: "tenant-cost", label: "cost-key", scopes: ["read", "write"] })
  });
  assert.equal(res.status, 201);
  apiKey = (await res.json()).key;
});

after(async () => {
  if (server) await new Promise((resolve) => server.close(resolve));
  await db.closeDb();
  try {
    fs.unlinkSync(TEST_DB);
  } catch {}
});

describe("GET /analytics/cost and GET /analytics/loops", () => {
  it("computes tenant-scoped cost breakdown, budget alerts, CSV, and detected loops", async () => {
    const emit = async (ev) => {
      const r = await fetch(`${baseUrl}/events`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
        body: JSON.stringify({
          specversion: "0.2.0",
          id: `evt_${crypto.randomBytes(16).toString("hex")}`,
          source: "agent://exp",
          ...ev
        })
      });
      assert.equal(r.status, 202);
    };

    await emit({
      time: "2026-10-01T00:00:00.000Z",
      type: "task.completed",
      session_id: "ses_cost_1",
      trace_id: "trc_cost_1",
      payload: { model: "gpt-4o", input_tokens: 200_000, output_tokens: 100_000 }
    });
    for (let i = 0; i < 3; i++) {
      await emit({
        time: `2026-10-01T00:01:0${i}.000Z`,
        type: "tool.called",
        session_id: "ses_loop_1",
        trace_id: "trc_loop_1",
        payload: { tool_name: "retry_fetch", arguments: { url: "https://example.com" } }
      });
    }

    const rCost = await fetch(`${baseUrl}/analytics/cost?budget_usd=1.0`, {
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(rCost.status, 200);
    const cost = await rCost.json();
    assert.equal(cost.total_cost_usd, 1.5);
    assert.equal(cost.budget_alerts.length, 2);

    const rCostCsv = await fetch(`${baseUrl}/analytics/cost?format=csv`, {
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(rCostCsv.status, 200);
    assert.match(rCostCsv.headers.get("content-type"), /text\/csv/);
    assert.ok((await rCostCsv.text()).includes("trc_cost_1"));

    const rLoops = await fetch(`${baseUrl}/analytics/loops?min_repeats=3`, {
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(rLoops.status, 200);
    const loops = await rLoops.json();
    assert.equal(loops.looping_sessions_count, 1);
    assert.equal(loops.loops[0].pattern, "streak");
    assert.equal(loops.loops[0].repeat_count, 3);

    const rBadBudget = await fetch(`${baseUrl}/analytics/cost?budget_usd=-5`, {
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(rBadBudget.status, 400);

    const rBadMin = await fetch(`${baseUrl}/analytics/loops?min_repeats=1`, {
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(rBadMin.status, 400);
  });
});
