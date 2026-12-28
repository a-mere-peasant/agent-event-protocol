"use strict";

const { describe, it, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");
const execFileAsync = promisify(execFile);
const crypto = require("crypto");
const os = require("os");
const path = require("path");
const fs = require("fs");

const TEST_DB = path.join(os.tmpdir(), `aep-diff-${Date.now()}.db`);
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
  const r = await fetch(`${baseUrl}/admin/keys`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${process.env.ADMIN_TOKEN}`
    },
    body: JSON.stringify({ tenantId: "tenant-diff", label: "diff-key", scopes: ["read", "write"] })
  });
  assert.equal(r.status, 201);
  apiKey = (await r.json()).key;
});

after(async () => {
  if (server) await new Promise((resolve) => server.close(resolve));
  await db.closeDb();
  try {
    fs.unlinkSync(TEST_DB);
  } catch {}
});

describe("Replay diff endpoints & aep diff CLI", () => {
  it("diffs sessions and workflows over HTTP and via node src/cli.js diff", async () => {
    const emit = async (ev) => {
      const r = await fetch(`${baseUrl}/events`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
        body: JSON.stringify({
          specversion: "0.2.0",
          id: `evt_${crypto.randomBytes(16).toString("hex")}`,
          source: "agent://diff",
          ...ev
        })
      });
      assert.equal(r.status, 202);
    };

    await emit({
      time: "2026-10-01T00:00:00.000Z",
      type: "task.created",
      session_id: "ses_diff_a",
      trace_id: "trc_diff_a",
      payload: {}
    });
    await emit({
      time: "2026-10-01T00:00:00.000Z",
      type: "task.created",
      session_id: "ses_diff_b",
      trace_id: "trc_diff_b",
      payload: {}
    });
    await emit({
      time: "2026-10-01T00:00:01.000Z",
      type: "error.raised",
      session_id: "ses_diff_b",
      trace_id: "trc_diff_b",
      payload: { error: "boom" }
    });

    const rSess = await fetch(`${baseUrl}/sessions/ses_diff_a/diff/ses_diff_b`, {
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(rSess.status, 200);
    const sDiff = await rSess.json();
    assert.equal(sDiff.scope, "session");
    assert.equal(sDiff.regression_detected, true);

    const rWf = await fetch(`${baseUrl}/workflows/trc_diff_a/diff/trc_diff_b`, {
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(rWf.status, 200);
    assert.equal((await rWf.json()).scope, "workflow");

    const r404 = await fetch(`${baseUrl}/workflows/trc_diff_a/diff/missing`, {
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(r404.status, 404);

    const r400 = await fetch(`${baseUrl}/sessions/ses_diff_a/diff/bad..id`, {
      headers: { authorization: `Bearer ${apiKey}` }
    });
    assert.equal(r400.status, 400);

    const { stdout: out } = await execFileAsync(
      process.execPath,
      [
        path.join(__dirname, "../../src/cli.js"),
        "diff",
        "trc_diff_a",
        "trc_diff_b",
        "--json",
        "--server",
        baseUrl,
        "--key",
        apiKey
      ],
      { encoding: "utf8" }
    );
    const cliJson = JSON.parse(out);
    assert.equal(cliJson.scope, "workflow");
    assert.equal(cliJson.regression_detected, true);
  });
});
