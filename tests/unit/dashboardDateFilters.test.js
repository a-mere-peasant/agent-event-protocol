"use strict";

/**
 * Unit tests for dashboard date/time filter controls and request query wiring
 * (src/public/dashboard.html):
 *  - Policy Analytics, Performance, Anomalies (shared datetime-local bar)
 *  - Custom Analytics (datetime-local inputs)
 *  - Webhook Deliveries (datetime-local inputs -> GET /webhooks/:id/deliveries)
 */

const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { URL } = require("node:url");
const vm = require("node:vm");

const DASHBOARD_PATH = path.join(__dirname, "../../src/public/dashboard.html");
const DASHBOARD_HTML = fs.readFileSync(DASHBOARD_PATH, "utf8");

function extractDashboardScript(html) {
  const match = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(match, "expected inline <script> in dashboard.html");
  return match[1];
}

function createMockElement(id) {
  const listeners = new Map();
  const attrs = new Map();
  const classes = new Set();
  return {
    id,
    value: "",
    innerHTML: "",
    textContent: "",
    className: "",
    style: {},
    dataset: {},
    hidden: false,
    checked: false,
    disabled: false,
    isConnected: true,
    classList: {
      toggle(cls, force) {
        if (force === undefined) {
          if (classes.has(cls)) classes.delete(cls);
          else classes.add(cls);
        } else if (force) {
          classes.add(cls);
        } else {
          classes.delete(cls);
        }
      },
      contains(cls) {
        return classes.has(cls);
      }
    },
    setAttribute(k, v) {
      attrs.set(k, String(v));
    },
    getAttribute(k) {
      return attrs.get(k) ?? null;
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(type, ev = {}) {
      for (const fn of listeners.get(type) || []) fn(ev);
    },
    querySelectorAll() {
      return [];
    },
    appendChild() {},
    focus() {},
    reset() {}
  };
}

/**
 * Boot the real dashboard inline script in a lightweight VM with a mock DOM
 * and fetch recorder so we test actual URL construction and event handlers.
 */
async function bootDashboard() {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, createMockElement(id));
    return elements.get(id);
  };

  const requests = [];
  let nextDeliveries = [];

  const mockFetch = async (url, opts = {}) => {
    requests.push({ url, opts });
    let payload = {};
    if (url.startsWith("/analytics/policy-blocked")) {
      payload = { total: 0, by_policy: [], by_action: [], by_source: [], by_day: [], recent: [] };
    } else if (url.startsWith("/analytics/performance")) {
      payload = { total_operations: 0, overall: {}, by_tool: [], by_agent: [], by_operation: [], slowest: [] };
    } else if (url.startsWith("/analytics/anomalies")) {
      payload = { anomaly_count: 0, trace_count: 0, threshold: 3.5, baselines: {}, anomalies: [] };
    } else if (/^\/webhooks\/[^/]+\/deliveries/.test(url)) {
      payload = { webhook_id: "wh_1", deliveries: nextDeliveries };
    } else if (url.startsWith("/sessions")) {
      payload = { sessions: [] };
    } else if (url.startsWith("/workflows")) {
      payload = { workflows: [] };
    } else if (url.startsWith("/metrics")) {
      payload = { session_count: 0, received: 0, accepted: 0, rejected: 0, workflow_count: 0 };
    } else if (url.startsWith("/auth/sse-ticket")) {
      payload = { ticket: "t_test" };
    }
    return {
      ok: true,
      status: 200,
      async json() {
        return payload;
      }
    };
  };

  const storage = new Map();
  const sessionStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k)
  };

  const document = {
    hidden: true,
    body: { appendChild() {} },
    getElementById: getEl,
    querySelectorAll: () => [],
    querySelector: () => null,
    createElement: (tag) => createMockElement(tag)
  };

  const location = { search: "", pathname: "/", hash: "" };
  const history = { replaceState() {} };

  const sandbox = {
    console,
    Date,
    Math,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Map,
    Set,
    JSON,
    RegExp,
    Error,
    URL,
    URLSearchParams,
    encodeURIComponent,
    decodeURIComponent,
    parseInt,
    parseFloat,
    isNaN,
    setTimeout: () => 0,
    clearTimeout: () => {},
    setInterval: () => 0,
    clearInterval: () => {},
    fetch: mockFetch,
    sessionStorage,
    document,
    location,
    history,
    navigator: {},
    EventSource: class {
      close() {}
    }
  };
  sandbox.window = sandbox;
  sandbox.window.addEventListener = () => {};

  const ctx = vm.createContext(sandbox);
  vm.runInContext(extractDashboardScript(DASHBOARD_HTML), ctx);
  // Drain boot-time async fetches (loadAll -> loadWorkflowList / initSSE).
  await new Promise((r) => setTimeout(r, 0));
  requests.length = 0;

  return {
    ctx,
    getEl,
    requests,
    setDeliveries(rows) {
      nextDeliveries = rows;
    }
  };
}

describe("dashboard.html date picker markup", () => {
  test("analytics and custom analytics date filters use datetime-local inputs (not text)", () => {
    for (const id of ["shared-since", "shared-until", "cq-since", "cq-until"]) {
      const re = new RegExp(`<input[^>]*id="${id}"[^>]*type="datetime-local"`);
      assert.match(DASHBOARD_HTML, re, `expected #${id} to be type="datetime-local"`);
    }
    for (const legacy of ["an-since", "an-until", "pf-since", "pf-until", "ad-since", "ad-until"]) {
      assert.doesNotMatch(
        DASHBOARD_HTML,
        new RegExp(`id="${legacy}"`),
        `legacy text input #${legacy} should not be present`
      );
    }
  });

  test("webhook deliveries panel has datetime-local since/until inputs and quick range controls", () => {
    const cardMatch = DASHBOARD_HTML.match(/id="wh-deliveries-card"[\s\S]*?<\/div>\s*<\/div>/);
    assert.ok(cardMatch, "expected #wh-deliveries-card markup");
    assert.match(
      DASHBOARD_HTML,
      /<input[^>]*id="wh-del-since"[^>]*type="datetime-local"/,
      "expected #wh-del-since datetime-local input"
    );
    assert.match(
      DASHBOARD_HTML,
      /<input[^>]*id="wh-del-until"[^>]*type="datetime-local"/,
      "expected #wh-del-until datetime-local input"
    );
    assert.match(DASHBOARD_HTML, /setQuickRange\('wh-del',1\)/);
    assert.match(DASHBOARD_HTML, /setQuickRange\('wh-del',24\)/);
    assert.match(DASHBOARD_HTML, /setQuickRange\('wh-del',168\)/);
    assert.match(DASHBOARD_HTML, /clearRange\('wh-del'\)/);
  });
});

describe("dashboard date filter query wiring", () => {
  test("toIso converts datetime-local values to ISO-8601 and returns empty string for blank/invalid", async () => {
    const { ctx } = await bootDashboard();
    const expected = new Date("2026-06-13T10:30").toISOString();
    assert.equal(ctx.toIso("2026-06-13T10:30"), expected);
    assert.equal(ctx.toIso(""), "");
    assert.equal(ctx.toIso(null), "");
    assert.equal(ctx.toIso("not-a-date"), "");
  });

  test("analytics loaders omit since/until when empty and pass ISO-8601 params when set", async () => {
    const { ctx, getEl, requests } = await bootDashboard();

    await ctx.loadAnalytics();
    await ctx.loadPerformance();
    await ctx.loadAnomalies();
    assert.deepEqual(
      requests.map((r) => r.url),
      ["/analytics/policy-blocked", "/analytics/performance", "/analytics/anomalies"]
    );

    requests.length = 0;
    const sinceLocal = "2026-06-13T00:00";
    const untilLocal = "2026-06-14T00:00";
    getEl("shared-since").value = sinceLocal;
    getEl("shared-until").value = untilLocal;

    await ctx.loadAnalytics();
    await ctx.loadPerformance();
    await ctx.loadAnomalies();

    const expectedQs = new URLSearchParams({
      since: new Date(sinceLocal).toISOString(),
      until: new Date(untilLocal).toISOString()
    }).toString();

    assert.deepEqual(
      requests.map((r) => r.url),
      [
        `/analytics/policy-blocked?${expectedQs}`,
        `/analytics/performance?${expectedQs}`,
        `/analytics/anomalies?${expectedQs}`
      ]
    );

    // Clearing restores unfiltered behavior.
    requests.length = 0;
    ctx.clearRange("shared");
    await ctx.loadAnalytics();
    assert.equal(requests[0].url, "/analytics/policy-blocked");
  });

  test("loadWebhookDeliveries omits query params when date inputs are empty", async () => {
    const { ctx, requests } = await bootDashboard();
    await ctx.loadWebhookDeliveries("wh_abc123");
    assert.equal(requests.length, 1);
    assert.equal(requests[0].url, "/webhooks/wh_abc123/deliveries");
  });

  test("loadWebhookDeliveries passes ISO-8601 since and/or until when set", async () => {
    const { ctx, getEl, requests } = await bootDashboard();
    const sinceLocal = "2026-06-13T01:15";
    const untilLocal = "2026-06-13T02:45";

    // Only since set
    getEl("wh-del-since").value = sinceLocal;
    await ctx.loadWebhookDeliveries("wh_abc123");
    assert.equal(
      requests.pop().url,
      "/webhooks/wh_abc123/deliveries?" + new URLSearchParams({ since: new Date(sinceLocal).toISOString() })
    );

    // Both since and until set
    getEl("wh-del-until").value = untilLocal;
    await ctx.loadWebhookDeliveries("wh_abc123");
    assert.equal(
      requests.pop().url,
      "/webhooks/wh_abc123/deliveries?" +
        new URLSearchParams({
          since: new Date(sinceLocal).toISOString(),
          until: new Date(untilLocal).toISOString()
        })
    );

    // Only until set
    getEl("wh-del-since").value = "";
    await ctx.loadWebhookDeliveries("wh_abc123");
    assert.equal(
      requests.pop().url,
      "/webhooks/wh_abc123/deliveries?" + new URLSearchParams({ until: new Date(untilLocal).toISOString() })
    );

    // Cleared via clearRange -> no query string
    ctx.clearRange("wh-del");
    await ctx.loadWebhookDeliveries("wh_abc123");
    assert.equal(requests.pop().url, "/webhooks/wh_abc123/deliveries");
  });

  test("setQuickRange and change events reload the selected webhook with ISO bounds", async () => {
    const { ctx, getEl, requests } = await bootDashboard();

    // No webhook selected yet -> change event is a safe no-op.
    getEl("wh-del-since").value = "2026-06-13T00:00";
    getEl("wh-del-since").dispatchEvent("change");
    assert.equal(requests.length, 0);

    // Select a webhook, then trigger quick range + reload.
    ctx.clearRange("wh-del");
    await ctx.loadWebhookDeliveries("wh_sel");
    requests.length = 0;

    ctx.setQuickRange("wh-del", 24);
    assert.ok(getEl("wh-del-since").value, "expected wh-del-since to be populated");
    assert.ok(getEl("wh-del-until").value, "expected wh-del-until to be populated");
    ctx.reloadSelectedWebhookDeliveries();
    // Allow async handler to invoke fetch.
    await new Promise((r) => setTimeout(r, 0));

    assert.equal(requests.length, 1);
    const parsed = new URL("http://localhost" + requests[0].url);
    assert.equal(parsed.pathname, "/webhooks/wh_sel/deliveries");
    assert.ok(parsed.searchParams.get("since"), "expected since param");
    assert.ok(parsed.searchParams.get("until"), "expected until param");
    assert.ok(parsed.searchParams.get("since") < parsed.searchParams.get("until"));

    // Clearing via native input change reloads without query params.
    requests.length = 0;
    getEl("wh-del-since").value = "";
    getEl("wh-del-until").value = "";
    getEl("wh-del-until").dispatchEvent("change");
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(requests.length, 1);
    assert.equal(requests[0].url, "/webhooks/wh_sel/deliveries");
  });

  test("empty state message distinguishes filtered vs unfiltered webhook deliveries", async () => {
    const { ctx, getEl, setDeliveries } = await bootDashboard();
    setDeliveries([]);

    await ctx.loadWebhookDeliveries("wh_empty");
    assert.match(getEl("wh-deliveries").innerHTML, /No delivery attempts recorded yet/);

    getEl("wh-del-since").value = "2026-06-13T00:00";
    await ctx.loadWebhookDeliveries("wh_empty");
    assert.match(getEl("wh-deliveries").innerHTML, /No delivery attempts in the selected window/);
  });
});
