/**
 * OpenTelemetry JS `SpanExporter` implementation for `@surpradhan/aep`.
 *
 * Batches mapped AEP events and sends them to `POST /events/batch` (with
 * graceful fallback to `AEPClient.emitBatch` when targeting older servers).
 */

import { AEPClient, type AEPClientOptions } from "../client.js";
import type { AEPEvent } from "../types.js";
import { mapSpanToEvents, type OTelSpanLike } from "./mapper.js";

/** Matches `@opentelemetry/core` `ExportResultCode`. */
export const ExportResultCode = {
  SUCCESS: 0,
  FAILED: 1,
} as const;

export interface ExportResult {
  code: number;
  error?: Error;
}

export interface AEPSpanExporterOptions extends AEPClientOptions {
  /** Optional pre-built client (overrides `serverUrl`/`apiKey` options). */
  client?: AEPClient;
  /** Default resource attributes merged beneath each span's own resource. */
  resource?: Record<string, unknown>;
  /** Maximum events per `/events/batch` POST (default 100). */
  batchSize?: number;
  /** Emit start/end lifecycle pairs (default true). */
  emitLifecycle?: boolean;
  /** Use `POST /events/batch` endpoint (default true). */
  useBatchEndpoint?: boolean;
}

export class AEPSpanExporter {
  private readonly client: AEPClient;
  private readonly serverUrl: string;
  private readonly apiKey: string | undefined;
  private readonly resource: Record<string, unknown>;
  private readonly batchSize: number;
  private readonly emitLifecycle: boolean;
  private readonly useBatchEndpoint: boolean;
  private readonly pending: AEPEvent[] = [];
  private closed = false;

  constructor(options: AEPSpanExporterOptions = {}) {
    this.client = options.client ?? new AEPClient(options);
    this.serverUrl = (
      options.serverUrl ??
      process.env.AEP_INGEST_URL ??
      "http://localhost:8787"
    ).replace(/\/+$/, "");
    this.apiKey = options.apiKey ?? process.env.AEP_API_KEY;
    this.resource = options.resource ?? {};
    this.batchSize = Math.max(1, options.batchSize ?? 100);
    this.emitLifecycle = options.emitLifecycle ?? true;
    this.useBatchEndpoint = options.useBatchEndpoint ?? true;
  }

  export(spans: OTelSpanLike[], resultCallback: (result: ExportResult) => void): void {
    if (this.closed) {
      resultCallback({ code: ExportResultCode.FAILED, error: new Error("Exporter is shut down") });
      return;
    }
    if (!spans.length) {
      resultCallback({ code: ExportResultCode.SUCCESS });
      return;
    }

    const mapped: AEPEvent[] = [];
    for (const span of spans) {
      mapped.push(
        ...mapSpanToEvents(span, {
          resource: this.resource,
          emitLifecycle: this.emitLifecycle,
        }),
      );
    }

    void this.sendChunks(mapped)
      .then(() => resultCallback({ code: ExportResultCode.SUCCESS }))
      .catch((err) =>
        resultCallback({
          code: ExportResultCode.FAILED,
          error: err instanceof Error ? err : new Error(String(err)),
        }),
      );
  }

  private async sendChunks(events: AEPEvent[]): Promise<void> {
    for (let i = 0; i < events.length; i += this.batchSize) {
      const chunk = events.slice(i, i + this.batchSize);
      if (this.useBatchEndpoint) {
        const headers: Record<string, string> = { "content-type": "application/json" };
        if (this.apiKey) headers["authorization"] = `Bearer ${this.apiKey}`;
        const resp = await fetch(`${this.serverUrl}/events/batch`, {
          method: "POST",
          headers,
          body: JSON.stringify({ events: chunk }),
        });
        if (resp.status === 404 || resp.status === 405) {
          await this.client.emitBatch(chunk);
          continue;
        }
        if (resp.status >= 400) {
          throw new Error(`AEP batch export failed with HTTP ${resp.status}`);
        }
      } else {
        await this.client.emitBatch(chunk);
      }
    }
  }

  async forceFlush(): Promise<void> {
    if (this.pending.length === 0) return;
    const batch = this.pending.splice(0, this.pending.length);
    await this.sendChunks(batch);
  }

  async shutdown(): Promise<void> {
    this.closed = true;
    await this.forceFlush();
  }
}
