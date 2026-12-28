"""Tests for Python SDK pre-signing PII/secret redaction and ClientCircuitBreaker."""

from aep import (
    ClientCircuitBreaker,
    create_event,
    redact_event,
    sign_event,
    verify_signature,
)


def test_redact_event_preserves_original_and_valid_signature():
    event = create_event(
        source="agent://py",
        type="tool.called",
        session_id="ses_1",
        trace_id="trc_1",
        payload={
            "tool_name": "note",
            "arguments": {
                "msg": "aws AKIAIOSFODNN7EXAMPLE email bob@example.com card 4111-1111-1111-1111",
                "ssn": "123-45-6789",
                "token": "sk-1234567890abcdef1234567890",
            },
        },
    )
    redacted, findings = redact_event(event)
    assert "AKIAIOSFODNN7EXAMPLE" in event["payload"]["arguments"]["msg"]
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted["payload"]["arguments"]["msg"]
    assert "bob@example.com" not in redacted["payload"]["arguments"]["msg"]
    assert "4111-1111-1111-1111" not in redacted["payload"]["arguments"]["msg"]
    assert redacted["payload"]["arguments"]["ssn"] == "[REDACTED]"
    assert redacted["payload"]["arguments"]["token"] == "[REDACTED]"
    assert {f["detector"] for f in findings} >= {
        "aws_key",
        "email",
        "credit_card",
        "ssn",
        "api_token",
    }

    signed = sign_event(redacted, "secret-123")
    assert verify_signature(signed, "secret-123")["valid"] is True


def test_client_circuit_breaker_denylist_loops_and_cost():
    cb = ClientCircuitBreaker(max_repeats=2, max_cost_usd=1.0, blocked_tools=["exec_*"])

    denied = create_event(
        "agent://py", "tool.called", "ses_a", "trc_a", {"tool_name": "exec_sh", "arguments": {}}
    )
    assert cb.check(denied).allowed is False
    assert cb.check(denied).rule == "tool_denylist"

    loop_ev = create_event(
        "agent://py", "tool.called", "ses_b", "trc_b", {"tool_name": "search", "arguments": {"q": "x"}}
    )
    assert cb.check(loop_ev).allowed is True
    assert cb.check(loop_ev).allowed is False
    assert cb.check(loop_ev).rule == "max_loop_repeats"

    cb.reset("ses_b")
    assert cb.check(loop_ev).allowed is True

    cost_ev = create_event(
        "agent://py", "task.completed", "ses_c", "trc_c", {"model": "gpt-4o", "input_tokens": 500_000}
    )
    assert cb.check(cost_ev).allowed is False
    assert cb.check(cost_ev).rule == "max_cost_usd"
