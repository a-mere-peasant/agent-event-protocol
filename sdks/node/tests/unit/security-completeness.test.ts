import { createHmac } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";

import { verifyAuditBundle } from "../../src/audit";
import { AEPClient, BatchingAEPClient } from "../../src/client";
import { createEvent } from "../../src/event";
import { AEPValidationError } from "../../src/exceptions";
import { computeBackoffMs, handleResponse } from "../../src/http";
import { EmissionCore } from "../../src/instrument";
import { signEvent, verifySignature, verifyWebhookSignature } from "../../src/signature";
import { validateEvent } from "../../src/validator";

afterEach(() => {
  vi.restoreAllMocks();
});

function mockFetch(impl: (url: string, init: RequestInit) => Response | Promise<Response>) {
  const spy = vi.fn(async (url: string | URL | Request, init?: RequestInit) =>
    impl(String(url), init ?? {}),
  );
  vi.stubGlobal("fetch", spy);
  return spy;
}

describe("Node SDK security & completeness (Issue #8)", () => {
  it("throws AEPValidationError on invalid runtime canon in signEvent", () => {
    const ev = createEvent("agent://x", "task.created", "ses_1", "trc_1", {});
    expect(() => signEvent(ev, "secret", { canon: "v3" as unknown as "v1" | "v2" })).toThrow(
      AEPValidationError,
    );
  });

  it("verifies webhook signatures in constant time matching server format", () => {
    const body = '{"delivery_id":"d1","event":{"type":"task.created"}}';
    const secret = "whsec_test_secret";
    const digest = createHmac("sha256", secret).update(body, "utf8").digest("base64");

    expect(verifyWebhookSignature(body, `hmac-sha256=${digest}`, secret)).toBe(true);
    expect(verifyWebhookSignature(Buffer.from(body, "utf8"), digest, secret)).toBe(true);
    expect(verifyWebhookSignature(body, `hmac-sha256=${digest}`, "wrong-secret")).toBe(false);
    expect(verifyWebhookSignature(body, "hmac-sha256=", secret)).toBe(false);
    expect(verifyWebhookSignature(body, undefined, secret)).toBe(false);
  });

  it("rejects non-string manifest.content_digest_alg and top-level aep_audit_version", () => {
    const res = verifyAuditBundle(
      {
        aep_audit_version: 2,
        manifest: {
          aep_audit_version: "1.0",
          content_digest_alg: 123,
          content_digest: "abc",
          event_count: 0,
        },
        events: [],
        signature: { alg: "hmac-sha256", value: "AAAA" },
      },
      "secret",
    );
    expect(res.valid).toBe(false);
    expect(res.errors.some((e) => e.includes("content_digest_alg must be a string"))).toBe(true);
    expect(res.errors.some((e) => e.includes("aep_audit_version must be a string"))).toBe(true);
  });

  it("handles Windows backslash traversal in payload.$schema", () => {
    const ev = createEvent("agent://x", "tool.called", "ses_1", "trc_1", {
      $schema: "..\\..\\tool-called.schema.json",
    });
    const res = validateEvent(ev);
    expect(res.valid).toBe(false);
    expect(res.errors.some((e) => e.includes("tool-called.schema.json"))).toBe(true);
  });

  it("supports text, bytes, 204 No Content, and 422 validation errors in handleResponse", async () => {
    await expect(handleResponse(new Response("a,b\n1,2\n", { status: 200 }), "text")).resolves.toBe(
      "a,b\n1,2\n",
    );
    const pdf = await handleResponse(
      new Response(new Uint8Array([0x25, 0x50, 0x44, 0x46]), { status: 200 }),
      "bytes",
    );
    expect(Array.from(pdf)).toEqual([0x25, 0x50, 0x44, 0x46]);
    await expect(handleResponse(new Response(null, { status: 204 }), "json")).resolves.toBeNull();
    await expect(handleResponse(new Response(null, { status: 204 }), "text")).resolves.toBe("");
    await expect(handleResponse(new Response(null, { status: 204 }), "bytes")).resolves.toEqual(
      new Uint8Array(0),
    );
    await expect(
      handleResponse(new Response(JSON.stringify({ errors: ["invalid"] }), { status: 422 })),
    ).rejects.toBeInstanceOf(AEPValidationError);
  });

  it("computes bounded jittered backoff honoring Retry-After", () => {
    expect(computeBackoffMs(0, 200, 30_000, 5)).toBe(5000);
    expect(computeBackoffMs(0, 200, 3000, 10)).toBe(3000);
    const sample = computeBackoffMs(1, 200, 30_000, 0);
    expect(sample).toBeGreaterThanOrEqual(0);
    expect(sample).toBeLessThanOrEqual(400);
  });

  it("auto-signs events when hmacSecret is set without mutating caller event", async () => {
    const spy = mockFetch(() => new Response(JSON.stringify({ accepted: true }), { status: 202 }));
    const client = new AEPClient({ serverUrl: "http://srv:1", hmacSecret: "top-secret" });
    const ev = createEvent("agent://x", "task.created", "ses_1", "trc_1", { a: 1 });
    await client.emit(ev);

    expect(ev.signature).toBeUndefined();
    const sent = JSON.parse(spy.mock.calls[0]![1]!.body as string);
    expect(verifySignature(sent, "top-secret").valid).toBe(true);
  });

  it("retries transient 503 and 429 responses", async () => {
    let calls = 0;
    mockFetch(() => {
      calls += 1;
      if (calls === 1) return new Response(JSON.stringify({ error: "busy" }), { status: 503 });
      if (calls === 2)
        return new Response(JSON.stringify({ error: "slow" }), {
          status: 429,
          headers: { "Retry-After": "0" },
        });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });
    const client = new AEPClient({ serverUrl: "http://srv:1", maxRetries: 3, backoffBaseMs: 5 });
    await expect(client.health()).resolves.toEqual({ ok: true });
    expect(calls).toBe(3);
  });

  it("bounds emitBatch concurrency and preserves result order", async () => {
    let inFlight = 0;
    let maxSeen = 0;
    mockFetch(async (_url, init) => {
      inFlight += 1;
      maxSeen = Math.max(maxSeen, inFlight);
      await new Promise((r) => setTimeout(r, 10));
      inFlight -= 1;
      const body = JSON.parse(init.body as string);
      return new Response(JSON.stringify({ id: body.id }), { status: 202 });
    });
    const client = new AEPClient({ serverUrl: "http://srv:1", maxBatchConcurrency: 2 });
    const events = Array.from({ length: 6 }, (_, i) =>
      createEvent("agent://x", "task.created", "ses_1", "trc_1", { i }),
    );
    const results = await client.emitBatch(events);
    expect(maxSeen).toBeLessThanOrEqual(2);
    expect(results.map((r) => r.id)).toEqual(events.map((e) => e.id));
  });

  it("returns CSV text and PDF bytes and covers full server API endpoints", async () => {
    const spy = mockFetch((url) => {
      if (url.includes("format=csv")) {
        return new Response("id,type\nevt_1,task.created\n", {
          status: 200,
          headers: { "content-type": "text/csv" },
        });
      }
      if (url.includes("format=pdf")) {
        return new Response(new Uint8Array([1, 2, 3]), {
          status: 200,
          headers: { "content-type": "application/pdf" },
        });
      }
      if (url.includes("/webhooks/wh_1") && !url.includes("deliveries")) {
        return new Response(null, { status: 204 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });
    const client = new AEPClient({ serverUrl: "http://srv:1" });

    expect(await client.getSessionExport("ses/1", "csv")).toBe("id,type\nevt_1,task.created\n");
    expect(Array.from(await client.getAuditBundle("ses_1", "pdf"))).toEqual([1, 2, 3]);
    await client.getSession("ses_1");
    await client.getSessionEvents("ses_1", { role: "orchestrator" });
    await client.getWorkflows({ limit: 10 });
    await client.getWorkflowGraph("trc_1");
    await client.getWorkflowAuditBundle("trc_1");
    await client.getMetrics({ since: "2026-01-01T00:00:00Z", until: "2026-01-02T00:00:00Z" });
    await client.getRejections({ limit: 5 });
    await client.getPolicyBlockedAnalytics({ since: "2026-01-01T00:00:00Z" });
    await client.getPerformanceAnalytics();
    await client.getAnomalies();
    await client.runQuery({ type: "tool.called" });
    await client.listSavedQueries();
    await client.createSavedQuery({ name: "q1" });
    await client.getSavedQuery("q_1");
    await client.runSavedQuery("q_1");
    await client.deleteSavedQuery("q_1");
    await client.listWebhooks();
    await client.createWebhook({ target_url: "https://example.com/hook" });
    await client.updateWebhook("wh_1", { enabled: false });
    await client.getWebhookDeliveries("wh_1", { limit: 10 });
    expect(await client.deleteWebhook("wh_1")).toBeNull();
    await client.getComplianceReport({ since: "2026-01-01T00:00:00Z" });

    const urls = spy.mock.calls.map((c) => String(c[0]));
    expect(urls.some((u) => u.includes("/sessions/ses%2F1/export?format=csv"))).toBe(true);
    expect(urls.some((u) => u.includes("role=orchestrator"))).toBe(true);
    expect(urls.some((u) => u.endsWith("/workflows/trc_1/graph"))).toBe(true);
    expect(urls.some((u) => u.includes("/metrics?since="))).toBe(true);
    expect(urls.some((u) => u.includes("/compliance/report?since="))).toBe(true);
  });

  it("flushes BatchingAEPClient and rejects emits after close()", async () => {
    const spy = mockFetch(() => new Response(JSON.stringify({ accepted: true }), { status: 202 }));
    const batcher = new BatchingAEPClient({
      serverUrl: "http://srv:1",
      maxBatchSize: 2,
      flushIntervalMs: 5000,
    });
    const e1 = createEvent("agent://x", "task.created", "ses_1", "trc_1", { n: 1 });
    const e2 = createEvent("agent://x", "task.completed", "ses_1", "trc_1", { n: 2 });
    expect(batcher.emit(e1)).toBe(true);
    expect(batcher.emit(e2)).toBe(true);
    await batcher.close();
    expect(batcher.emit(e1)).toBe(false);
    expect(spy).toHaveBeenCalledTimes(2);
  });

  it("emits policy.blocked and drops events after EmissionCore.close()", async () => {
    const received: string[] = [];
    const core = new EmissionCore({
      emit: async (ev) => {
        received.push(ev.type);
        return { accepted: true };
      },
    });
    const id = core.emitPolicyBlocked({
      policy: "max_tokens",
      reason: "limit exceeded",
      sessionId: "ses_1",
      traceId: "trc_1",
      source: "agent://guard",
    });
    expect(id).toMatch(/^evt_/);
    await core.close(2000);
    expect(received).toEqual(["policy.blocked"]);

    core.emitPolicyBlocked({
      policy: "after_close",
      reason: "ignored",
      sessionId: "ses_1",
      traceId: "trc_1",
      source: "agent://guard",
    });
    await core.flush(100);
    expect(received).toEqual(["policy.blocked"]);
  });
});
