"use strict";

const { describe, it, before, after } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const os = require("os");
const path = require("path");
const fs = require("fs");

const TEST_DB = path.join(os.tmpdir(), `aep-otlp-test-${Date.now()}.db`);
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
    server = app.listen(0, () => {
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
    body: JSON.stringify({ tenantId: "tenant-otlp", label: "otlp-key", scopes: ["read", "write"] })
  });
  assert.equal(res.status, 201);
  const data = await res.json();
  apiKey = data.key;
});

after(async () => {
  if (server) await new Promise((resolve) => server.close(resolve));
  if (typeof db.close === "function") await db.close();
  try {
    fs.unlinkSync(TEST_DB);
  } catch {
    /* ignore */
  }
});

describe("Batch & bidirectional OTLP HTTP endpoints", () => {
  it("supports POST /events/batch with 202, 200 duplicate, and 207 partial success", async () => {
    const valid1 = {
      specversion: "0.2.0",
      id: `evt_${crypto.randomBytes(16).toString("hex")}`,
      time: "2026-10-01T00:00:00.000Z",
      source: "agent://batch",
      type: "task.created",
      session_id: "ses_batch_1",
      trace_id: "trc_batch_1",
      payload: { step: 1 }
    };
    const r1 = await fetch(`${baseUrl}/events/batch`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
      body: JSON.stringify({ events: [valid1] })
    });
    assert.equal(r1.status, 202);
    const b1 = await r1.json();
    assert.equal(b1.accepted, 1);

    // Re-send same event -> duplicate (200)
    const rDup = await fetch(`${baseUrl}/events/batch`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
      body: JSON.stringify([valid1])
    });
    assert.equal(rDup.status, 200);
    assert.equal((await rDup.json()).duplicates, 1);

    // Partial success (207)
    const rMix = await fetch(`${baseUrl}/events/batch`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
      body: JSON.stringify({
        events: [
          {
            ...valid1,
            id: `evt_${crypto.randomBytes(16).toString("hex")}`,
            type: "task.completed",
            causation_id: valid1.id
          },
          { bad: true }
        ]
      })
    });
    assert.equal(rMix.status, 207);
    const bMix = await rMix.json();
    assert.equal(bMix.accepted, 1);
    assert.equal(bMix.rejected, 1);
  });

  it("ingests OTLP traces with working causation graph and exports OTLP resourceSpans", async () => {
    const traceId = "4bf92f3577b34da6a3ce929d0e0e4736";
    const otlpBody = {
      resourceSpans: [
        {
          resource: { attributes: [{ key: "service.name", value: { stringValue: "otlp-agent" } }] },
          scopeSpans: [
            {
              spans: [
                {
                  traceId,
                  spanId: "00f067aa0ba902b7",
                  name: "orchestrate",
                  kind: 1,
                  startTimeUnixNano: "1760000000000000000",
                  endTimeUnixNano: "1760000000500000000",
                  status: { code: 1 }
                },
                {
                  traceId,
                  spanId: "b7ad6b7169203331",
                  parentSpanId: "00f067aa0ba902b7",
                  name: "ai.toolCall",
                  kind: 1,
                  startTimeUnixNano: "1760000000100000000",
                  endTimeUnixNano: "1760000000300000000",
                  attributes: [
                    { key: "ai.operationId", value: { stringValue: "ai.toolCall" } },
                    { key: "gen_ai.tool.name", value: { stringValue: "search" } }
                  ],
                  status: { code: 1 }
                }
              ]
            }
          ]
        }
      ]
    };

    const rIngest = await fetch(`${baseUrl}/otlp/v1/traces`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
      body: JSON.stringify(otlpBody)
    });
    assert.equal(rIngest.status, 200);
    const ingestData = await rIngest.json();
    assert.equal(ingestData.accepted, 4);
    assert.equal(ingestData.rejected, 0);

    const aepTraceId = `trc_${traceId}`;
    const aepSessionId = `ses_${traceId}`;

    // Verify causation DAG edges are non-zero!
    const rGraph = await fetch(`${baseUrl}/workflows/${aepTraceId}/graph`, {
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(rGraph.status, 200);
    const graph = await rGraph.json();
    assert.ok(graph.edge_count >= 3, `expected >=3 causation edges, got ${graph.edge_count}`);

    // Export session & workflow back to OTLP JSON
    const rSessOtlp = await fetch(`${baseUrl}/sessions/${aepSessionId}/otlp`, {
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(rSessOtlp.status, 200);
    const sessOtlp = await rSessOtlp.json();
    assert.equal(sessOtlp.resourceSpans[0].scopeSpans[0].spans.length, 2);

    const rWfOtlp = await fetch(`${baseUrl}/workflows/${aepTraceId}/otlp`, {
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(rWfOtlp.status, 200);
    const wfOtlp = await rWfOtlp.json();
    assert.equal(wfOtlp.resourceSpans[0].scopeSpans[0].spans.length, 2);
  });

  it("ingests OTLP logs via /v1/logs and /otlp/v1/logs", async () => {
    const r = await fetch(`${baseUrl}/v1/logs`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
      body: JSON.stringify({
        resourceLogs: [
          {
            resource: { attributes: [{ key: "service.name", value: { stringValue: "logger" } }] },
            scopeLogs: [
              {
                logRecords: [
                  {
                    severityText: "ERROR",
                    severityNumber: 17,
                    body: { stringValue: "tool failed" },
                    timeUnixNano: "1760000000000000000"
                  }
                ]
              }
            ]
          }
        ]
      })
    });
    assert.equal(r.status, 200);
    const data = await r.json();
    assert.equal(data.accepted, 1);
  });
});
