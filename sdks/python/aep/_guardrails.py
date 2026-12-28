"""Pre-signing PII/secret redaction and client-side guardrail circuit-breakers."""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from typing import Any

_DLP_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "api_token": re.compile(
        r"\b(?:sk|ghp|gho|ghs|xoxb|xoxp)-[A-Za-z0-9_-]{16,128}\b|\bghp_[A-Za-z0-9]{36}\b"
    ),
    "private_key": re.compile(r"-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}\b"),
}

ALL_DETECTORS: tuple[str, ...] = (*_DLP_PATTERNS.keys(), "credit_card")

_MODEL_INPUT_PRICING: dict[str, tuple[float, float]] = {
    "gpt-4o": (2.5, 10.0),
    "gpt-4o-mini": (0.15, 0.6),
    "gpt-4.1": (2.0, 8.0),
    "o3-mini": (1.1, 4.4),
    "claude-3-5-sonnet": (3.0, 15.0),
    "claude-3-7-sonnet": (3.0, 15.0),
    "claude-sonnet-4": (3.0, 15.0),
    "claude-opus-4": (15.0, 75.0),
    "gemini-2.5-pro": (1.25, 10.0),
    "gemini-2.5-flash": (0.3, 2.5),
    "gemini-2.0-flash": (0.1, 0.4),
}


def _luhn_check(digits: str) -> bool:
    if len(digits) < 13 or len(digits) > 19 or not digits.isdigit():
        return False
    total = 0
    double = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        double = not double
    return total % 10 == 0


def _redact_credit_cards(
    text: str, replacement: str
) -> tuple[str, int]:
    out: list[str] = []
    count = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if not ("0" <= ch <= "9"):
            out.append(ch)
            i += 1
            continue
        start = i
        digits: list[str] = []
        j = i
        while j < n and len(digits) <= 19:
            c = text[j]
            if "0" <= c <= "9":
                digits.append(c)
                j += 1
            elif c in (" ", "-") and j + 1 < n and "0" <= text[j + 1] <= "9":
                j += 1
            else:
                break
        prev_digit = start > 0 and "0" <= text[start - 1] <= "9"
        next_digit = j < n and "0" <= text[j] <= "9"
        digit_str = "".join(digits)
        if not prev_digit and not next_digit and _luhn_check(digit_str):
            out.append(replacement)
            count += 1
        else:
            out.append(text[start:j])
        i = j if j > start else start + 1
    return "".join(out), count


def _redact_string(
    text: str,
    active: tuple[str, ...],
    replacement: str,
    path: str,
    findings: list[dict[str, Any]],
) -> str:
    result = text
    for detector in active:
        if detector == "credit_card":
            result, count = _redact_credit_cards(result, replacement)
            if count:
                findings.append({"detector": detector, "path": path, "count": count})
            continue
        pattern = _DLP_PATTERNS.get(detector)
        if pattern is None:
            continue
        result, count = pattern.subn(replacement, result)
        if count:
            findings.append({"detector": detector, "path": path, "count": count})
    return result


def redact_event(
    event: dict[str, Any],
    *,
    detectors: list[str] | tuple[str, ...] | None = None,
    replacement: str = "[REDACTED]",
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Deep-copy and redact PII/secrets in `event["payload"]` prior to signing."""
    cloned = copy.deepcopy(event)
    active = (
        tuple(d for d in detectors if d in ALL_DETECTORS)
        if detectors is not None
        else ALL_DETECTORS
    )
    findings: list[dict[str, Any]] = []
    if not active or not isinstance(cloned, dict):
        return cloned, findings

    def _walk(value: Any, path: str, depth: int) -> Any:
        if depth > 16 or value is None:
            return value
        if isinstance(value, str):
            return _redact_string(value, active, replacement, path, findings)
        if isinstance(value, list):
            return [_walk(v, f"{path}[{idx}]", depth + 1) for idx, v in enumerate(value)]
        if isinstance(value, dict):
            return {k: _walk(v, f"{path}.{k}" if path else str(k), depth + 1) for k, v in value.items()}
        return value

    if "payload" in cloned:
        cloned["payload"] = _walk(cloned["payload"], "payload", 0)
    return cloned, findings


def _estimate_cost(event: dict[str, Any]) -> float:
    payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    explicit = payload.get("cost_usd")
    if isinstance(explicit, (int, float)) and explicit >= 0:
        return float(explicit)
    model = str(payload.get("model") or "").strip().lower().split("/")[-1]
    in_tok = float(payload.get("input_tokens") or payload.get("prompt_tokens") or 0)
    out_tok = float(payload.get("output_tokens") or payload.get("completion_tokens") or 0)
    if not model or (in_tok == 0 and out_tok == 0):
        return 0.0
    for key, (in_rate, out_rate) in _MODEL_INPUT_PRICING.items():
        if model == key or model.startswith(f"{key}-"):
            return (in_tok / 1_000_000.0) * in_rate + (out_tok / 1_000_000.0) * out_rate
    return 0.0


@dataclass
class GuardrailDecision:
    """Result of evaluating an event against a `ClientCircuitBreaker`."""

    allowed: bool
    reason: str | None = None
    rule: str | None = None
    violations: list[dict[str, Any]] = field(default_factory=list)


class ClientCircuitBreaker:
    """Client-side pre-emit circuit-breaker for tool denylists, loops, and cost."""

    def __init__(
        self,
        *,
        max_repeats: int = 5,
        max_cost_usd: float | None = None,
        blocked_tools: list[str] | tuple[str, ...] | None = None,
    ) -> None:
        self.max_repeats = max(2, int(max_repeats))
        self.max_cost_usd = max_cost_usd
        self.blocked_tools = tuple(blocked_tools or ())
        self._state: dict[str, dict[str, Any]] = {}

    def _matches_blocked_tool(self, tool_name: str) -> str | None:
        for pat in self.blocked_tools:
            if pat.endswith("*") and tool_name.startswith(pat[:-1]):
                return pat
            if tool_name == pat:
                return pat
        return None

    def check(self, event: dict[str, Any]) -> GuardrailDecision:
        """Check an event and update per-session loop/cost counters."""
        session_id = str(event.get("session_id") or "default")
        state = self._state.setdefault(
            session_id, {"cost_usd": 0.0, "last_sig": None, "streak": 0}
        )
        violations: list[dict[str, Any]] = []
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}

        if event.get("type") == "tool.called":
            tool_name = str(payload.get("tool_name") or payload.get("tool") or event.get("subject") or "")
            matched = self._matches_blocked_tool(tool_name)
            if matched:
                violations.append(
                    {
                        "rule": "tool_denylist",
                        "reason": f"Tool '{tool_name}' blocked by pattern '{matched}'",
                    }
                )
            args = payload.get("arguments", payload.get("args", {}))
            sig = f"{tool_name}:{json.dumps(args, sort_keys=True, default=str)}"
            if state["last_sig"] == sig:
                state["streak"] += 1
            else:
                state["last_sig"] = sig
                state["streak"] = 1
            if state["streak"] >= self.max_repeats:
                violations.append(
                    {
                        "rule": "max_loop_repeats",
                        "reason": f"Tool call repeated {state['streak']} times (limit {self.max_repeats})",
                    }
                )

        if self.max_cost_usd is not None:
            projected = state["cost_usd"] + _estimate_cost(event)
            if projected > self.max_cost_usd:
                violations.append(
                    {
                        "rule": "max_cost_usd",
                        "reason": f"Projected session cost ${projected:.6f} exceeds ${self.max_cost_usd}",
                    }
                )
            elif not violations:
                state["cost_usd"] = projected

        if violations:
            return GuardrailDecision(
                allowed=False,
                rule=violations[0]["rule"],
                reason=violations[0]["reason"],
                violations=violations,
            )
        return GuardrailDecision(allowed=True)

    def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._state.clear()
        else:
            self._state.pop(session_id, None)
