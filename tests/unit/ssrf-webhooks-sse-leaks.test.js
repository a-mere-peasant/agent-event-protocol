"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");

const {
  isBlockedIPv4,
  isBlockedIPv6,
  matchesAllowlist,
  isHostAllowlisted,
  validateWebhookUrl
} = require("../../src/ssrf");
const {
  Semaphore,
  QueueFullError,
  deliverOnce,
  dispatchEvent
} = require("../../src/webhookDelivery");

describe("Track 2 — SSRF multicast, NAT64, 6to4, Teredo & IPv6 allowlist", () => {
  it("blocks IPv4 multicast 224.0.0.0/4", () => {
    assert.equal(isBlockedIPv4("224.0.0.1"), true);
    assert.equal(isBlockedIPv4("239.255.255.250"), true);
  });

  it("blocks IPv6 multicast, RFC 8215 NAT64, 6to4 private, and Teredo private", () => {
    assert.equal(isBlockedIPv6("ff02::1"), true);
    assert.equal(isBlockedIPv6("64:ff9b:1::127.0.0.1"), true);
    assert.equal(isBlockedIPv6("2002:7f00:0001::1"), true); // 127.0.0.1 in 6to4
    assert.equal(isBlockedIPv6("2002:0a00:0001::1"), true); // 10.0.0.1 in 6to4
    assert.equal(isBlockedIPv6("2002:5db8:d822::1"), false); // 93.184.216.34 (public) in 6to4
    // Teredo for 127.0.0.1: ~(0x7f00)=0x80ff, ~(0x0001)=0xfffe
    assert.equal(isBlockedIPv6("2001:0000:4136:e378:8000:63bf:80ff:fffe"), true);
  });

  it("parses IPv6 allowlist entries cleanly", () => {
    assert.equal(matchesAllowlist("::1", "8080", ["[::1]:8080"]), true);
    assert.equal(matchesAllowlist("::1", "9090", ["[::1]:8080"]), false);
    assert.equal(matchesAllowlist("::1", "8080", ["::1"]), true);
    assert.equal(isHostAllowlisted("::1", ["[::1]:8080"]), true);
    assert.equal(validateWebhookUrl("http://[::1]:8080/hook", { allowlist: ["[::1]:8080"] }).ok, true);
    assert.equal(validateWebhookUrl("http://[::1]:9090/hook", { allowlist: ["[::1]:8080"] }).ok, false);
  });
});

describe("Track 2 — webhook Semaphore backpressure & permanent SSRF errors", () => {
  it("rejects with QueueFullError when maxQueue is exceeded", async () => {
    const sem = new Semaphore(1, 1);
    await sem.acquire(); // active = 1
    const waiting = sem.acquire(); // queue.length = 1 (full)
    await assert.rejects(() => sem.acquire(), QueueFullError);
    sem.release();
    await waiting;
    sem.release();
  });

  it("marks guarded-lookup ssrf: errors permanent in deliverOnce", async () => {
    const deps = {
      httpPost: async () => {
        throw new Error("ssrf: host resolved to a blocked address (127.0.0.1)");
      }
    };
    const res = await deliverOnce("https://example.com/hook", "{}", deps, { timeoutMs: 1000 }, "");
    assert.equal(res.ok, false);
    assert.equal(res.permanent, true);
  });

  it("transitions pending delivery row to failed if an unexpected error throws after insert", async () => {
    const prev = process.env.WEBHOOKS_ENABLED;
    process.env.WEBHOOKS_ENABLED = "true";
    const updates = [];
    try {
      const store = {
        listWebhooks: async () => [{ id: "wh_1", target_url: "https://example.com/hook", event_types: ["*"], enabled: true }],
        createWebhookDelivery: async () => {},
        getWebhookSigningSecret: async () => null,
        updateWebhookDelivery: async (_id, _tid, patch) => { updates.push(patch); }
      };
      const deps = {
        httpPost: async () => ({ statusCode: 200 }),
        sleep: async () => {},
        now: () => {
          const c = deps._calls++;
          if (c === 1) throw new Error("boom");
          return new Date("2026-06-01T00:00:00.000Z");
        },
        _calls: 0
      };
      const results = await dispatchEvent(
        { id: "evt_1", type: "task.created" },
        "tenant-1",
        { db: store, deps, config: { maxRetries: 0, timeoutMs: 1000, maxConcurrent: 2, maxQueue: 2, backoffBaseMs: 1, backoffMaxMs: 1, backoffFactor: 2 }, allowlist: "" }
      );
      assert.equal(results[0].status, "failed");
      assert.equal(updates.some((u) => u.status === "failed"), true);
    } finally {
      if (prev === undefined) delete process.env.WEBHOOKS_ENABLED;
      else process.env.WEBHOOKS_ENABLED = prev;
    }
  });
});
