/**
 * `AEPClient` — an async, `fetch`-based client for the AEP ingest + query API.
 * Mirrors `sdks/python/aep/client.py` (JS has no separate sync client). Reads
 * `AEP_INGEST_URL` / `AEP_API_KEY` from the environment when not passed in.
 */

import { DEFAULT_SERVER_URL } from "./constants.js";
import { AEPConnectionError, AEPError, AEPRateLimitError, AEPServerError } from "./exceptions.js";
import { computeBackoffMs, handleResponse, type ResponseType } from "./http.js";
import { signEvent } from "./signature.js";
import { AEPEvent } from "./types.js";

export interface AEPClientOptions {
  serverUrl?: string;
  apiKey?: string;
  /** Optional HMAC-SHA256 secret to auto-sign unsigned events before POSTing. */
  hmacSecret?: string;
  /** Per-request timeout in milliseconds (default 10000). */
  timeoutMs?: number;
  /** Maximum retry attempts after the initial try on 429/5xx/network errors (default 3). */
  maxRetries?: number;
  /** Base exponential backoff delay in milliseconds (default 200). */
  backoffBaseMs?: number;
  /** Maximum exponential backoff delay in milliseconds (default 30000). */
  backoffMaxMs?: number;
  /** Maximum concurrent in-flight requests for `emitBatch` (default 16). */
  maxBatchConcurrency?: number;
}

export type ListParams = {
  limit?: number;
  cursor?: string;
};

/** Params for {@link AEPClient.getSessionEvents} — adds server-side filters. */
export type SessionEventParams = ListParams & {
  /** Filter to a single event type, e.g. `"tool.called"`. */
  type?: string;
  /** Filter to an agent role, e.g. `"orchestrator"` | `"subagent"` | `"standalone"`. */
  role?: string;
  /** Free-text query filter. */
  q?: string;
};

/** Optional time window filter for metrics / analytics / compliance endpoints. */
export type TimeWindowParams = {
  since?: string;
  until?: string;
  [key: string]: string | number | boolean | undefined;
};

type QueryValue = string | number | boolean | undefined;

function sleepWithUnref(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
}

export class AEPClient {
  private readonly serverUrl: string;
  private readonly apiKey: string | undefined;
  private readonly hmacSecret: string | undefined;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly backoffBaseMs: number;
  private readonly backoffMaxMs: number;
  private readonly maxBatchConcurrency: number;

  constructor(options: AEPClientOptions = {}) {
    const url = options.serverUrl ?? process.env.AEP_INGEST_URL ?? DEFAULT_SERVER_URL;
    this.serverUrl = url.replace(/\/+$/, "");
    this.apiKey = options.apiKey ?? process.env.AEP_API_KEY ?? undefined;
    this.hmacSecret = options.hmacSecret;
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.maxRetries = Math.max(0, options.maxRetries ?? 3);
    this.backoffBaseMs = Math.max(1, options.backoffBaseMs ?? 200);
    this.backoffMaxMs = Math.max(this.backoffBaseMs, options.backoffMaxMs ?? 30_000);
    this.maxBatchConcurrency = Math.max(1, options.maxBatchConcurrency ?? 16);
  }

  /** POST a single event to `/events` (auto-signs with `hmacSecret` when configured). */
  emit(event: AEPEvent): Promise<Record<string, unknown>> {
    const payload =
      this.hmacSecret && !event.signature ? signEvent({ ...event }, this.hmacSecret) : event;
    return this.post("/events", payload) as Promise<Record<string, unknown>>;
  }

  /**
   * Emit a batch of events with bounded concurrency; resolves to per-event
   * results in input order.
   */
  async emitBatch(
    events: AEPEvent[],
    maxConcurrency = this.maxBatchConcurrency,
  ): Promise<Record<string, unknown>[]> {
    if (events.length === 0) return [];
    const limit = Math.max(1, Math.min(maxConcurrency, events.length));
    const results = new Array<Record<string, unknown>>(events.length);
    let nextIndex = 0;

    const worker = async (): Promise<void> => {
      while (nextIndex < events.length) {
        const idx = nextIndex++;
        results[idx] = await this.emit(events[idx]!);
      }
    };
    await Promise.all(Array.from({ length: limit }, () => worker()));
    return results;
  }

  getSessions(params: ListParams = {}): Promise<Record<string, unknown>> {
    return this.get("/sessions", { limit: params.limit ?? 50, cursor: params.cursor });
  }

  getSession(sessionId: string): Promise<Record<string, unknown>> {
    return this.get(`/sessions/${encodeURIComponent(sessionId)}`);
  }

  getSessionEvents(
    sessionId: string,
    params: SessionEventParams = {},
  ): Promise<Record<string, unknown>> {
    return this.get(`/sessions/${encodeURIComponent(sessionId)}/events`, {
      limit: params.limit ?? 100,
      cursor: params.cursor,
      type: params.type,
      role: params.role,
      q: params.q,
    });
  }

  getSessionTree(sessionId: string): Promise<Record<string, unknown>> {
    return this.get(`/sessions/${encodeURIComponent(sessionId)}/tree`);
  }

  getSessionExport(sessionId: string, format?: "json"): Promise<Record<string, unknown>>;
  getSessionExport(sessionId: string, format: "csv"): Promise<string>;
  getSessionExport(sessionId: string, format?: string): Promise<Record<string, unknown> | string>;
  getSessionExport(sessionId: string, format = "json"): Promise<Record<string, unknown> | string> {
    const rt: ResponseType = format === "csv" ? "text" : "json";
    return this.get(`/sessions/${encodeURIComponent(sessionId)}/export`, { format }, rt) as Promise<
      Record<string, unknown> | string
    >;
  }

  getAuditBundle(sessionId: string, format?: "json"): Promise<Record<string, unknown>>;
  getAuditBundle(sessionId: string, format: "pdf"): Promise<Uint8Array>;
  getAuditBundle(sessionId: string, format?: string): Promise<Record<string, unknown> | Uint8Array>;
  getAuditBundle(
    sessionId: string,
    format = "json",
  ): Promise<Record<string, unknown> | Uint8Array> {
    const rt: ResponseType = format === "pdf" ? "bytes" : "json";
    return this.get(
      `/sessions/${encodeURIComponent(sessionId)}/audit-bundle`,
      format === "json" ? undefined : { format },
      rt,
    ) as Promise<Record<string, unknown> | Uint8Array>;
  }

  getWorkflows(params: ListParams = {}): Promise<Record<string, unknown>> {
    return this.get("/workflows", { limit: params.limit ?? 50, cursor: params.cursor });
  }

  getWorkflow(traceId: string): Promise<Record<string, unknown>> {
    return this.get(`/workflows/${encodeURIComponent(traceId)}`);
  }

  getWorkflowGraph(traceId: string): Promise<Record<string, unknown>> {
    return this.get(`/workflows/${encodeURIComponent(traceId)}/graph`);
  }

  getWorkflowAuditBundle(traceId: string): Promise<Record<string, unknown>> {
    return this.get(`/workflows/${encodeURIComponent(traceId)}/audit-bundle`);
  }

  getMetrics(params: TimeWindowParams = {}): Promise<Record<string, unknown>> {
    return this.get("/metrics", params);
  }

  getRejections(params: ListParams = {}): Promise<Record<string, unknown>> {
    return this.get("/rejections", { limit: params.limit, cursor: params.cursor });
  }

  getPolicyBlockedAnalytics(params: TimeWindowParams = {}): Promise<Record<string, unknown>> {
    return this.get("/analytics/policy-blocked", params);
  }

  getPerformanceAnalytics(params: TimeWindowParams = {}): Promise<Record<string, unknown>> {
    return this.get("/analytics/performance", params);
  }

  getAnomalies(params: TimeWindowParams = {}): Promise<Record<string, unknown>> {
    return this.get("/analytics/anomalies", params);
  }

  runQuery(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.post("/analytics/query", body) as Promise<Record<string, unknown>>;
  }

  listSavedQueries(): Promise<Record<string, unknown>> {
    return this.get("/analytics/saved-queries");
  }

  createSavedQuery(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.post("/analytics/saved-queries", body) as Promise<Record<string, unknown>>;
  }

  getSavedQuery(id: string): Promise<Record<string, unknown>> {
    return this.get(`/analytics/saved-queries/${encodeURIComponent(id)}`);
  }

  deleteSavedQuery(id: string): Promise<Record<string, unknown> | null> {
    return this.delete(`/analytics/saved-queries/${encodeURIComponent(id)}`);
  }

  runSavedQuery(id: string, body: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
    return this.post(`/analytics/saved-queries/${encodeURIComponent(id)}/run`, body) as Promise<
      Record<string, unknown>
    >;
  }

  listWebhooks(): Promise<Record<string, unknown>> {
    return this.get("/webhooks");
  }

  createWebhook(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.post("/webhooks", body) as Promise<Record<string, unknown>>;
  }

  getWebhook(id: string): Promise<Record<string, unknown>> {
    return this.get(`/webhooks/${encodeURIComponent(id)}`);
  }

  updateWebhook(id: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.patch(`/webhooks/${encodeURIComponent(id)}`, body);
  }

  deleteWebhook(id: string): Promise<Record<string, unknown> | null> {
    return this.delete(`/webhooks/${encodeURIComponent(id)}`);
  }

  getWebhookDeliveries(id: string, params: ListParams = {}): Promise<Record<string, unknown>> {
    return this.get(`/webhooks/${encodeURIComponent(id)}/deliveries`, {
      limit: params.limit,
      cursor: params.cursor,
    });
  }

  getComplianceReport(params: TimeWindowParams = {}): Promise<Record<string, unknown>> {
    return this.get("/compliance/report", params);
  }

  health(): Promise<Record<string, unknown>> {
    return this.get("/health");
  }

  ready(): Promise<Record<string, unknown>> {
    return this.get("/ready");
  }

  // -- internals ------------------------------------------------------------

  private headers(): Record<string, string> {
    const h: Record<string, string> = { "content-type": "application/json" };
    if (this.apiKey) h["authorization"] = `Bearer ${this.apiKey}`;
    return h;
  }

  private buildUrl(path: string, params?: Record<string, QueryValue>): string {
    let url = this.serverUrl + path;
    if (params) {
      const qs = new URLSearchParams();
      for (const [k, v] of Object.entries(params)) {
        if (v !== undefined) qs.set(k, String(v));
      }
      const s = qs.toString();
      if (s) url += `?${s}`;
    }
    return url;
  }

  private get(
    path: string,
    params?: Record<string, QueryValue>,
    responseType: ResponseType = "json",
  ): Promise<Record<string, unknown>> {
    return this.request("GET", this.buildUrl(path, params), undefined, responseType) as Promise<
      Record<string, unknown>
    >;
  }

  private post(path: string, body: unknown, responseType: ResponseType = "json"): Promise<unknown> {
    return this.request("POST", this.serverUrl + path, JSON.stringify(body), responseType);
  }

  private patch(path: string, body: unknown): Promise<Record<string, unknown>> {
    return this.request("PATCH", this.serverUrl + path, JSON.stringify(body), "json") as Promise<
      Record<string, unknown>
    >;
  }

  private delete(path: string): Promise<Record<string, unknown> | null> {
    return this.request("DELETE", this.serverUrl + path, undefined, "json") as Promise<Record<
      string,
      unknown
    > | null>;
  }

  private async request(
    method: string,
    url: string,
    body?: string,
    responseType: ResponseType = "json",
  ): Promise<unknown> {
    let lastErr: unknown;
    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      // One timeout spanning the whole exchange — connect, headers, AND body read.
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      timer.unref?.();
      try {
        let resp: Response;
        try {
          resp = await fetch(url, {
            method,
            headers: this.headers(),
            body,
            signal: controller.signal,
          });
        } catch (err) {
          throw new AEPConnectionError(
            `Cannot reach AEP server at ${this.serverUrl}: ${(err as Error).message}`,
          );
        }
        try {
          if (responseType === "text") return await handleResponse(resp, "text");
          if (responseType === "bytes") return await handleResponse(resp, "bytes");
          return await handleResponse(resp, "json");
        } catch (err) {
          if (err instanceof AEPError) throw err;
          throw new AEPConnectionError(
            `Failed reading response from ${this.serverUrl}: ${(err as Error).message}`,
          );
        }
      } catch (err) {
        lastErr = err;
        const retryable =
          err instanceof AEPRateLimitError ||
          err instanceof AEPConnectionError ||
          (err instanceof AEPServerError && err.statusCode >= 500);
        if (!retryable || attempt >= this.maxRetries) throw err;
        const retryAfter = err instanceof AEPRateLimitError ? err.retryAfter : 0;
        const delayMs = computeBackoffMs(
          attempt,
          this.backoffBaseMs,
          this.backoffMaxMs,
          retryAfter,
        );
        await sleepWithUnref(delayMs);
      } finally {
        clearTimeout(timer);
      }
    }
    throw lastErr;
  }
}

export interface BatchingAEPClientOptions extends AEPClientOptions {
  /** Maximum number of events per flush batch (default 50). */
  maxBatchSize?: number;
  /** Periodic auto-flush interval in milliseconds (default 1000). */
  flushIntervalMs?: number;
  /** Maximum buffered events before dropping the oldest (default 10000). */
  maxQueueSize?: number;
  /** Optional callback invoked when a batch flush encounters an error. */
  onError?: (err: unknown, batch: AEPEvent[]) => void;
}

/**
 * Buffered micro-batching wrapper around {@link AEPClient}. Enqueues events
 * synchronously, flushes when `maxBatchSize` is reached or on an `.unref()`'d
 * interval timer, and rejects further submissions after `close()`.
 */
export class BatchingAEPClient {
  private readonly client: AEPClient;
  private readonly maxBatchSize: number;
  private readonly maxQueueSize: number;
  private readonly onError?: (err: unknown, batch: AEPEvent[]) => void;
  private readonly queue: AEPEvent[] = [];
  private timer: ReturnType<typeof setInterval> | null = null;
  private flushing: Promise<void> | null = null;
  private closed = false;
  dropped = 0;

  constructor(options: BatchingAEPClientOptions = {}) {
    this.client = new AEPClient(options);
    this.maxBatchSize = Math.max(1, options.maxBatchSize ?? 50);
    this.maxQueueSize = Math.max(this.maxBatchSize, options.maxQueueSize ?? 10_000);
    this.onError = options.onError;
    const intervalMs = Math.max(10, options.flushIntervalMs ?? 1000);
    this.timer = setInterval(() => {
      void this.flush();
    }, intervalMs);
    this.timer.unref?.();
  }

  emit(event: AEPEvent): boolean {
    if (this.closed) return false;
    if (this.queue.length >= this.maxQueueSize) {
      this.queue.shift();
      this.dropped += 1;
    }
    this.queue.push(event);
    if (this.queue.length >= this.maxBatchSize) {
      void this.flush();
    }
    return true;
  }

  async flush(): Promise<void> {
    if (this.flushing) {
      await this.flushing;
      if (this.queue.length === 0) return;
    }
    const run = (async () => {
      while (this.queue.length > 0) {
        const batch = this.queue.splice(0, this.maxBatchSize);
        try {
          await this.client.emitBatch(batch);
        } catch (err) {
          this.onError?.(err, batch);
        }
      }
    })();
    this.flushing = run;
    try {
      await run;
    } finally {
      if (this.flushing === run) this.flushing = null;
    }
  }

  async close(): Promise<void> {
    this.closed = true;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    await this.flush();
  }
}
