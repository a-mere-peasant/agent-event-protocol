from __future__ import annotations

import base64
import hashlib
import hmac
import json
import pathlib
import threading

import httpx
import pytest
import respx

from aep import (
    AEPClient,
    AsyncAEPClient,
    BatchingAEPClient,
    canonicalize_v2,
    create_event,
    sign_event,
    stable_stringify,
    validate_event,
    verify_audit_bundle,
    verify_signature,
    verify_webhook_signature,
)
from aep._signature import _ecma_format_float
from aep.instrument import _Emitter


def test_ecma_float_formatting_kat():
    cases = [
        (0.0, "0"),
        (-0.0, "0"),
        (2.0, "2"),
        (100.0, "100"),
        (-0.5, "-0.5"),
        (0.1, "0.1"),
        (98.6, "98.6"),
        (1e-6, "0.000001"),
        (1e-7, "1e-7"),
        (1.5e-10, "1.5e-10"),
        (1e20, "100000000000000000000"),
        (1e21, "1e+21"),
        (5e-324, "5e-324"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
    ]
    for val, expected in cases:
        assert _ecma_format_float(val) == expected
    assert stable_stringify(float("nan")) == "null"
    assert stable_stringify(float("inf")) == "null"
    assert stable_stringify(True) == "true"


def test_cross_language_signature_kats():
    secret = "shared-secret-123"
    ev1 = {
        "specversion": "0.2.0",
        "id": "evt_fixedtest0001",
        "time": "2026-06-05T12:00:00.000Z",
        "source": "agent://node-parity",
        "type": "task.created",
        "session_id": "ses_parity01",
        "trace_id": "trc_parity0001",
        "agent_role": "orchestrator",
        "payload": {"framework": "node", "nested": {"b": 2, "a": 1}},
    }
    assert sign_event(dict(ev1), secret, canon="v1")["signature"]["value"] == (
        "zPZDN4bGfJF4MJlyWu9HQXpkr5SlaqOAD9JUEj3Sev0="
    )
    assert sign_event(dict(ev1), secret, canon="v2")["signature"]["value"] == (
        "M3OGzpZ4+SX0MStNZ0wJtb+TV+h/xcy9yPIRC0VaoJQ="
    )

    ev2 = {
        "specversion": "0.2.0",
        "id": "evt_special01",
        "time": "2026-06-05T12:00:00.000Z",
        "source": "agent://x",
        "type": "task.created",
        "session_id": "ses_s",
        "trace_id": "trc_s",
        "subject": "a<b>&c\u2028d\u2029e",
        "payload": {
            "html": "1<2 && 3>2",
            "k&v": "x",
            "sep": "p\u2028q\u2029r",
            "ctrl": "tab\tnl\nx\b\f\x01y",
            "uni": "λ→😀",
        },
    }
    assert sign_event(dict(ev2), secret, canon="v1")["signature"]["value"] == (
        "L3fdoku4FOb5tR5Hr/3U5Vmmk/7UZlf67mW83999DOI="
    )
    assert sign_event(dict(ev2), secret, canon="v2")["signature"]["value"] == (
        "tVtj/rav+ocjUpP6SssCMc9k0phC0FUd62YJZFiSizc="
    )

    # Whole-number float matches int in v2 canonical form
    ev_float = create_event(
        source="agent://x",
        type="task.created",
        session_id="ses_f",
        trace_id="trc_f",
        payload={"n": 1.0, "neg_zero": -0.0, "tiny": 1e-5},
    )
    assert '"n":1' in canonicalize_v2(ev_float)
    assert '"neg_zero":0' in canonicalize_v2(ev_float)
    assert '"tiny":0.00001' in canonicalize_v2(ev_float)
    signed = sign_event(ev_float, secret)
    assert verify_signature(signed, secret)["valid"] is True


def test_audit_bundle_kat():
    kat_path = pathlib.Path(__file__).resolve().parents[4] / "tests" / "fixtures" / "audit" / "kat-bundle.json"
    bundle = json.loads(kat_path.read_text(encoding="utf-8"))
    res = verify_audit_bundle(bundle, "shared-secret-123")
    assert res["valid"] is True
    assert res["content_digest_match"] is True
    assert res["manifest_signature_valid"] is True


def test_verify_webhook_signature():
    secret = "whsec_test_secret"
    raw = '{"event":"ok"}'
    sig = base64.b64encode(hmac.new(secret.encode(), raw.encode(), hashlib.sha256).digest()).decode()
    assert verify_webhook_signature(raw, f"hmac-sha256={sig}", secret) is True
    assert verify_webhook_signature(raw, sig, secret) is True
    assert verify_webhook_signature(raw + " ", f"hmac-sha256={sig}", secret) is False
    assert verify_webhook_signature(raw, "not-base64!!!", secret) is False
    assert verify_webhook_signature(raw, f"hmac-sha256={sig}", "") is False


def test_validator_rfc3339_and_backslash_traversal():
    bad_time = create_event(
        source="agent://x",
        type="task.created",
        session_id="ses_1",
        trace_id="trc_1",
        time="not-a-date",
        payload={},
    )
    res = validate_event(bad_time)
    assert res["valid"] is False
    assert any("date-time" in e or "time" in e for e in res["errors"])

    trav = create_event(
        source="agent://x",
        type="tool.called",
        session_id="ses_1",
        trace_id="trc_1",
        payload={"$schema": "..\\..\\pyproject.toml"},
    )
    res_trav = validate_event(trav)
    assert res_trav["valid"] is True
    assert any(e.startswith("[warn]") for e in res_trav["errors"])


def test_emitter_flush_does_not_spawn_threads_and_rejects_after_close():
    sent: list[dict] = []

    class DummyClient:
        def emit(self, ev: dict) -> dict:
            sent.append(ev)
            return {"accepted": True}

    em = _Emitter(DummyClient(), max_queue=10)
    threads_before = threading.active_count()
    em.submit({"id": "1", "type": "task.created"})
    assert em.flush(timeout=2.0) is True
    assert threading.active_count() <= threads_before
    em.close(timeout=2.0)
    count_after_close = len(sent)
    em.submit({"id": "2", "type": "task.created"})
    assert len(sent) == count_after_close


def test_batching_aep_client():
    seen: list[dict] = []

    class DummyClient:
        def emit(self, ev: dict) -> dict:
            seen.append(ev)
            return {"accepted": True}

        def close(self) -> None:
            pass

    with BatchingAEPClient(client=DummyClient(), max_queue=8) as emitter:
        assert emitter.submit({"id": "a"}) is True
        assert emitter.submit({"id": "b"}) is True
        assert emitter.flush(timeout=2.0) is True
    assert [e["id"] for e in seen] == ["a", "b"]
    assert emitter.submit({"id": "c"}) is False


@respx.mock
def test_sync_client_path_escaping_csv_pdf_and_new_endpoints():
    base = "http://aep.test"
    respx.get(f"{base}/sessions/..%2Fadmin/events").mock(
        return_value=httpx.Response(200, json={"events": [], "next_cursor": None})
    )
    respx.get(f"{base}/sessions/ses_1/export").mock(
        return_value=httpx.Response(200, text="session_id,id\nses_1,evt_1\n")
    )
    respx.get(f"{base}/sessions/ses_1/audit-bundle").mock(
        return_value=httpx.Response(200, content=b"%PDF-1.4")
    )
    respx.get(f"{base}/workflows/trc_1/graph").mock(
        return_value=httpx.Response(200, json={"trace_id": "trc_1", "nodes": [], "edges": []})
    )
    respx.get(f"{base}/workflows").mock(
        return_value=httpx.Response(200, json={"workflows": [], "next_cursor": None})
    )
    respx.delete(f"{base}/webhooks/wh_1").mock(return_value=httpx.Response(204))
    respx.get(f"{base}/compliance/report").mock(
        return_value=httpx.Response(200, json={"framework": "soc2"})
    )

    with AEPClient(server_url=base, api_key="aep_1234567890", max_retries=0) as client:
        assert client.get_session_events("../admin", role="subagent")["events"] == []
        csv_text = client.get_session_export("ses_1", format="csv", role="orchestrator")
        assert isinstance(csv_text, str) and "ses_1,evt_1" in csv_text
        pdf_bytes = client.get_audit_bundle("ses_1", format="pdf")
        assert pdf_bytes == b"%PDF-1.4"
        assert client.get_workflow_graph("trc_1")["trace_id"] == "trc_1"
        assert client.get_workflows()["workflows"] == []
        assert client.delete_webhook("wh_1") is None
        assert client.get_compliance_report("soc2")["framework"] == "soc2"


@pytest.mark.asyncio
@respx.mock
async def test_async_client_bounded_batch_and_csv():
    base = "http://aep.test"
    respx.post(f"{base}/events").mock(return_value=httpx.Response(202, json={"accepted": True}))
    respx.get(f"{base}/sessions/ses_1/export").mock(
        return_value=httpx.Response(200, text="col\nval\n")
    )
    async with AsyncAEPClient(server_url=base, api_key="aep_1234567890", max_retries=0) as client:
        out = await client.emit_batch([{"id": f"e{i}"} for i in range(10)], max_concurrency=3)
        assert len(out) == 10
        assert await client.get_session_export("ses_1", format="csv") == "col\nval\n"
