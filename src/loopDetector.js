"use strict";

/**
 * src/loopDetector.js — pure runaway agent/tool loop detection.
 *
 * Groups events per session sorted chronologically and detects:
 *   1. Repeated streaks: consecutive tool.called / error.raised / task.failed
 *      events sharing the same deterministic signature (streak >= minRepeats).
 *   2. Ping-pong / cycles: repeating 2-step (A, B, A, B) or 3-step
 *      (A, B, C, A, B, C) cycles across tool.called or handoff.started
 *      (cycles >= minCycles).
 */

const { stableStringify } = require("./_canonical");

const STREAK_TYPES = new Set(["tool.called", "error.raised", "task.failed"]);
const CYCLE_TYPES = new Set(["tool.called", "handoff.started"]);

const DEFAULT_MIN_REPEATS = 3;
const DEFAULT_MIN_CYCLES = 2;
const DEFAULT_LIMIT = 50;
const MAX_SAMPLE_IDS = 10;

function signatureFor(event) {
  const payload = event && typeof event.payload === "object" && event.payload !== null
    ? event.payload
    : {};
  const label =
    payload.tool_name ||
    payload.tool ||
    (payload.to_agent ? `${payload.from_agent || ""}->${payload.to_agent}` : "") ||
    event.subject ||
    "";

  let detail;
  if (event.type === "error.raised" || event.type === "task.failed") {
    detail = payload.error ?? payload.message ?? payload.error_type ?? "";
  } else if (event.type === "handoff.started") {
    detail = { from: payload.from_agent ?? null, to: payload.to_agent ?? null };
  } else {
    detail = payload.arguments ?? payload.args ?? payload.input ?? {};
  }

  let serialized;
  try {
    serialized = stableStringify(detail);
  } catch {
    serialized = String(detail);
  }
  return `${event.type}:${String(label)}:${serialized}`;
}

function severityFor(pattern, count) {
  if (pattern === "streak") {
    if (count >= 10) return "critical";
    if (count >= 6) return "high";
    if (count >= 4) return "medium";
    return "low";
  }
  if (count >= 6) return "critical";
  if (count >= 4) return "high";
  if (count >= 3) return "medium";
  return "low";
}

function compareTime(a, b) {
  const ta = typeof a.time === "string" ? a.time : "";
  const tb = typeof b.time === "string" ? b.time : "";
  if (ta < tb) return -1;
  if (ta > tb) return 1;
  const ia = typeof a.id === "string" ? a.id : "";
  const ib = typeof b.id === "string" ? b.id : "";
  return ia < ib ? -1 : ia > ib ? 1 : 0;
}

function detectStreaks(sessionEvents, minRepeats) {
  const found = [];
  const relevant = sessionEvents.filter((e) => STREAK_TYPES.has(e.type));
  if (relevant.length < minRepeats) return found;

  let runStart = 0;
  let runSig = signatureFor(relevant[0]);

  const flush = (endExclusive) => {
    const len = endExclusive - runStart;
    if (len < minRepeats) return;
    const first = relevant[runStart];
    const last = relevant[endExclusive - 1];
    found.push({
      session_id: first.session_id || "unknown",
      trace_id: first.trace_id || "unknown",
      source: first.source || "unknown",
      pattern: "streak",
      signature: runSig,
      repeat_count: len,
      severity: severityFor("streak", len),
      first_seen: first.time || null,
      last_seen: last.time || null,
      sample_event_ids: relevant.slice(runStart, Math.min(endExclusive, runStart + MAX_SAMPLE_IDS)).map((e) => e.id)
    });
  };

  for (let i = 1; i < relevant.length; i++) {
    const sig = signatureFor(relevant[i]);
    if (sig !== runSig) {
      flush(i);
      runStart = i;
      runSig = sig;
    }
  }
  flush(relevant.length);
  return found;
}

function detectCycles(sessionEvents, minCycles) {
  const found = [];
  const relevant = sessionEvents.filter((e) => CYCLE_TYPES.has(e.type));
  if (relevant.length < minCycles * 2) return found;

  const sigs = relevant.map(signatureFor);
  const visited = new Set();

  for (let period = 2; period <= 3; period++) {
    let i = 0;
    while (i + period * minCycles <= relevant.length) {
      // Skip degenerate constant sequences (already reported as streaks).
      let allEqual = true;
      for (let p = 1; p < period; p++) {
        if (sigs[i + p] !== sigs[i]) {
          allEqual = false;
          break;
        }
      }
      if (allEqual) {
        i += 1;
        continue;
      }

      let cycles = 1;
      while (i + (cycles + 1) * period <= relevant.length) {
        let matches = true;
        for (let p = 0; p < period; p++) {
          if (sigs[i + cycles * period + p] !== sigs[i + p]) {
            matches = false;
            break;
          }
        }
        if (!matches) break;
        cycles += 1;
      }

      if (cycles >= minCycles) {
        const endExclusive = i + cycles * period;
        const cycleSig = sigs.slice(i, i + period).join(" -> ");
        const dedupeKey = `${relevant[i].session_id}:${cycleSig}:${i}`;
        if (!visited.has(dedupeKey)) {
          visited.add(dedupeKey);
          const first = relevant[i];
          const last = relevant[endExclusive - 1];
          found.push({
            session_id: first.session_id || "unknown",
            trace_id: first.trace_id || "unknown",
            source: first.source || "unknown",
            pattern: `cycle_${period}`,
            signature: cycleSig,
            repeat_count: cycles,
            severity: severityFor("cycle", cycles),
            first_seen: first.time || null,
            last_seen: last.time || null,
            sample_event_ids: relevant.slice(i, Math.min(endExclusive, i + MAX_SAMPLE_IDS)).map((e) => e.id)
          });
        }
        i = endExclusive;
      } else {
        i += 1;
      }
    }
  }

  return found;
}

/**
 * Scan events for runaway consecutive streaks and 2/3-step ping-pong cycles.
 */
function detectLoops(events, opts = {}) {
  const minRepeats = Number.isInteger(opts.minRepeats) && opts.minRepeats >= 2
    ? opts.minRepeats
    : DEFAULT_MIN_REPEATS;
  const minCycles = Number.isInteger(opts.minCycles) && opts.minCycles >= 2
    ? opts.minCycles
    : DEFAULT_MIN_CYCLES;
  const limit = Number.isInteger(opts.limit) && opts.limit > 0 ? opts.limit : DEFAULT_LIMIT;

  const list = Array.isArray(events) ? events : [];
  const bySession = new Map();

  for (const event of list) {
    if (!event || typeof event !== "object") continue;
    const sid = typeof event.session_id === "string" && event.session_id ? event.session_id : "unknown";
    if (!bySession.has(sid)) bySession.set(sid, []);
    bySession.get(sid).push(event);
  }

  const loops = [];
  const loopingSessions = new Set();

  for (const [sid, sessionEvents] of bySession) {
    sessionEvents.sort(compareTime);
    const streaks = detectStreaks(sessionEvents, minRepeats);
    const cycles = detectCycles(sessionEvents, minCycles);
    const combined = [...streaks, ...cycles];
    if (combined.length > 0) {
      loopingSessions.add(sid);
      loops.push(...combined);
    }
  }

  loops.sort((a, b) => b.repeat_count - a.repeat_count || a.session_id.localeCompare(b.session_id));

  return {
    total_sessions_scanned: bySession.size,
    looping_sessions_count: loopingSessions.size,
    loops: loops.slice(0, limit)
  };
}

module.exports = {
  signatureFor,
  detectLoops
};
