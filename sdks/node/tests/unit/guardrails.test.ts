import { describe, expect, it } from "vitest";

import { createEvent } from "../../src/event";
import { ClientCircuitBreaker, redactEvent } from "../../src/guardrails";
import { signEvent, verifySignature } from "../../src/signature";

describe("Node SDK pre-signing redaction & circuit-breaker", () => {
  it("redacts secrets without mutating caller event and keeps v2 signatures valid", () => {
    const ev = createEvent("agent://node", "tool.called", "ses_1", "trc_1", {
      tool_name: "note",
      arguments: {
        msg: "aws AKIAIOSFODNN7EXAMPLE email bob@example.com card 4111-1111-1111-1111",
        ssn: "123-45-6789",
        token: "sk-1234567890abcdef1234567890",
      },
    });
    const { event: redacted, findings } = redactEvent(ev);
    const origArgs = ev.payload.arguments as Record<string, string>;
    const redArgs = redacted.payload.arguments as Record<string, string>;

    expect(origArgs.msg).toContain("AKIAIOSFODNN7EXAMPLE");
    expect(redArgs.msg).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(redArgs.msg).not.toContain("bob@example.com");
    expect(redArgs.msg).not.toContain("4111-1111-1111-1111");
    expect(redArgs.ssn).toBe("[REDACTED]");
    expect(redArgs.token).toBe("[REDACTED]");
    expect(new Set(findings.map((f) => f.detector))).toEqual(
      new Set(["aws_key", "email", "credit_card", "ssn", "api_token"]),
    );

    const signed = signEvent(redacted, "secret-123");
    expect(verifySignature(signed, "secret-123").valid).toBe(true);
  });

  it("enforces tool denylist, loop repeats, and cost budget", () => {
    const cb = new ClientCircuitBreaker({
      maxRepeats: 2,
      maxCostUsd: 1.0,
      blockedTools: ["exec_*"],
    });

    const denied = createEvent("agent://node", "tool.called", "s1", "t1", {
      tool_name: "exec_sh",
      arguments: {},
    });
    expect(cb.check(denied).allowed).toBe(false);
    expect(cb.check(denied).rule).toBe("tool_denylist");

    const loopEv = createEvent("agent://node", "tool.called", "s2", "t2", {
      tool_name: "search",
      arguments: { q: "x" },
    });
    expect(cb.check(loopEv).allowed).toBe(true);
    const blocked = cb.check(loopEv);
    expect(blocked.allowed).toBe(false);
    expect(blocked.rule).toBe("max_loop_repeats");

    cb.reset("s2");
    expect(cb.check(loopEv).allowed).toBe(true);

    const expensive = createEvent("agent://node", "task.completed", "s3", "t3", {
      model: "gpt-4o",
      input_tokens: 500_000,
    });
    expect(cb.check(expensive).allowed).toBe(false);
    expect(cb.check(expensive).rule).toBe("max_cost_usd");
  });
});
