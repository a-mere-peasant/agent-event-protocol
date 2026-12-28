from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any, Literal

# Canonicalization versions understood by this module (issue #59).
#
# • v2 (deep, default) — canonicalize_v2: a deep, recursively key-sorted form
#   covering the whole event including nested payloads, byte-identical to the
#   server's ``canonicalizeV2`` (src/_canonical.js). v2 signatures carry a
#   ``signature.canon: "v2"`` marker. This is now the DEFAULT so payload
#   tamper-evidence is on without opt-in.
# • v1 (legacy) — _canonicalize: shallow, envelope-only. The array-replacer-style
#   rule drops nested object contents (``payload`` → ``{}``). Identical across the
#   Node, Python, Go SDKs and the server; covers the envelope but NOT nested
#   payloads. Select it explicitly with ``canon="v1"``.
#
# ``sign_event`` defaults to v2 (issue #59 default flip); pass ``canon="v1"`` for
# the legacy envelope-only form. ``verify_signature`` honours the marker and
# treats an absent marker as transition mode (accept either form), matching the
# server.
#
# Compatibility: a v2-default emitter requires a v2-aware server (server PR #60+).
# The current server requires v2 and rejects legacy v1 with 401 (issue #65, v1
# retirement complete). ``canon="v1"`` is retained only for talking to an older
# self-hosted server that predates ``signature.canon`` support.
_SUPPORTED_CANON = frozenset({"v1", "v2"})


def sign_event(
    event: dict[str, Any], secret: str, *, canon: Literal["v1", "v2"] = "v2"
) -> dict[str, Any]:
    """Add an HMAC-SHA256 signature to *event* in-place and return it.

    Args:
        event: the event envelope (mutated in place).
        secret: the HMAC shared secret.
        canon: canonicalization version — ``"v2"`` (default, deep, covers nested
            payloads, records a ``signature.canon`` marker) or ``"v1"`` (legacy,
            envelope-only, no marker).

    Raises:
        ValueError: if *canon* is not ``"v1"`` or ``"v2"``. (Fail loudly on a
            typo rather than silently signing the wrong/unmarked form — the
            verifier is strict about the marker, so the emitter is too.)

    The v2 path uses :func:`canonicalize_v2`; the v1 path mirrors the
    canonical-form algorithm in src/signature.js (shallow-copy, drop
    ``signature``, sort top-level keys, JSON-encode).
    """
    if canon not in _SUPPORTED_CANON:
        raise ValueError(f"Unsupported canon {canon!r} — expected 'v1' or 'v2'")
    canonical = canonicalize_v2(event) if canon == "v2" else _canonicalize(event)
    digest = hmac.new(
        secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    signature: dict[str, str] = {
        "alg": "hmac-sha256",
        "value": base64.b64encode(digest).decode("utf-8"),
    }
    if canon == "v2":
        signature["canon"] = "v2"
    event["signature"] = signature
    return event


def verify_signature(event: dict[str, Any], secret: str) -> dict[str, bool | str]:
    """Verify the HMAC-SHA256 signature on an event envelope.

    Version-aware (issue #59): honours ``signature.canon`` — ``"v2"`` verifies
    against the deep form only, ``"v1"`` against the shallow form only, and an
    absent marker is transition mode (accepted if it matches *either* form, so
    legacy shallow emitters and unmarked deep ones both keep working). Mirrors
    ``verifySignature()`` in src/signature.js. Uses :func:`hmac.compare_digest`
    for timing-safe comparison.

    Timing note: in transition mode an unmarked event may run a second HMAC +
    constant-time compare when the first form does not match. Each compare is
    constant-time; the extra round only reveals "the v1 form didn't match", never
    key material — so it is not a forgery oracle. A marked sig does one round.

    Returns:
        ``{"valid": True}`` on success, or ``{"valid": False, "error": "<reason>"}``
        on failure. Never raises — all error paths return ``valid=False``.
    """
    if not isinstance(event, dict):
        return {"valid": False, "error": "Event is missing a 'signature' field"}
    sig = event.get("signature")
    if not isinstance(sig, dict):
        return {"valid": False, "error": "Event is missing a 'signature' field"}
    if sig.get("alg") != "hmac-sha256":
        return {
            "valid": False,
            "error": f"Unsupported signature algorithm {sig.get('alg')!r} — expected 'hmac-sha256'",
        }
    value = sig.get("value")
    if not isinstance(value, str) or not value:
        return {"valid": False, "error": "signature.value is missing or not a string"}

    canon = sig.get("canon")
    if canon is not None and (not isinstance(canon, str) or canon not in _SUPPORTED_CANON):
        return {
            "valid": False,
            "error": f"Unsupported signature canonicalization {canon!r} — expected 'v1' or 'v2'",
        }

    try:
        provided_digest = base64.b64decode(value)
    except Exception:
        return {"valid": False, "error": "Signature mismatch"}

    # Absent marker → transition mode: accept either form.
    forms: tuple[str, ...] = (
        ("v2",) if canon == "v2" else ("v1",) if canon == "v1" else ("v1", "v2")
    )
    for form in forms:
        canonical = canonicalize_v2(event) if form == "v2" else _canonicalize(event)
        expected_digest = hmac.new(
            secret.encode("utf-8"),
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        if hmac.compare_digest(expected_digest, provided_digest):
            return {"valid": True}

    return {"valid": False, "error": "Signature mismatch"}


def _utf16_key(s: str) -> bytes:
    """UTF-16BE bytes sort identically to JS UTF-16 code-unit order (RFC 8785 §3.2.3)."""
    return s.encode("utf-16-be", errors="surrogatepass")


def _ecma_format_float(val: float) -> str:
    """Format an IEEE-754 float per ECMA-262 Number::toString / RFC 8785 §3.2.2.3."""
    import math

    if not math.isfinite(val):
        return "null"
    if val == 0.0:
        return "0"

    neg = val < 0.0
    x = -val if neg else val
    # Python's repr(float) uses David Gay's dtoa (shortest exact round-trippable).
    s = repr(x)
    if "e" in s or "E" in s:
        mant, exp_str = s.lower().split("e")
        exp = int(exp_str)
    else:
        mant = s
        exp = 0

    if "." in mant:
        int_part, frac_part = mant.split(".")
        digits = int_part + frac_part
        exp -= len(frac_part)
    else:
        digits = mant

    digits = digits.lstrip("0")
    stripped = digits.rstrip("0")
    exp += len(digits) - len(stripped)
    digits = stripped or "0"

    k = len(digits)
    n = exp + k  # value = 0.<digits> * 10**n

    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        e_val = n - 1
        e_sign = "+" if e_val >= 0 else "-"
        mantissa = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
        body = f"{mantissa}e{e_sign}{abs(e_val)}"

    return f"-{body}" if neg else body


def _ecma_quote(s: str) -> str:
    """Quote a JSON string matching ECMAScript JSON.stringify (RFC 8785)."""
    out = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def stable_stringify(value: Any, *, key_filter: frozenset[str] | None = None) -> str:
    """Deep, RFC 8785 / ECMAScript canonical JSON string matching src/_canonical.js."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        # Match Node.js IEEE-754 double serialization for values > 2^53.
        if abs(value) <= 9007199254740991:
            return str(value)
        return _ecma_format_float(float(value))
    if isinstance(value, float):
        return _ecma_format_float(value)
    if isinstance(value, str):
        return _ecma_quote(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(stable_stringify(item, key_filter=key_filter) for item in value) + "]"
    if isinstance(value, dict):
        keys = [k for k in value if key_filter is None or k in key_filter]
        keys.sort(key=_utf16_key)
        parts = [
            f"{_ecma_quote(str(k))}:{stable_stringify(value[k], key_filter=key_filter)}"
            for k in keys
        ]
        return "{" + ",".join(parts) + "}"
    # Fallback via JSON round-trip for custom JSON-serializable values.
    return stable_stringify(json.loads(json.dumps(value)), key_filter=key_filter)


def _canonicalize(event: dict[str, Any]) -> str:
    """Return the **v1** canonical JSON string used as the HMAC input.

    Mirrors ``canonicalize()`` in src/signature.js exactly:
    * Removes the ``signature`` field.
    * Sorts all top-level keys by UTF-16 code units.
    * Recursively filters nested object keys to only those in the top-level
      sorted key set and emits them in sorted order.
    """
    copy = {k: v for k, v in event.items() if k != "signature"}
    key_set = frozenset(copy.keys())
    return stable_stringify(copy, key_filter=key_set)


def canonicalize_v2(event: dict[str, Any]) -> str:
    """Return the **v2** (deep) RFC 8785 / ECMAScript canonical JSON string."""
    copy = {k: v for k, v in event.items() if k != "signature"}
    return stable_stringify(copy)


def verify_webhook_signature(
    raw_body: str | bytes, header_value: str, secret: str
) -> bool:
    """Verify an outbound AEP webhook ``X-AEP-Signature`` header in constant time.

    Accepts either ``hmac-sha256=<base64>`` or a bare ``<base64>`` digest.
    Never raises on malformed input.
    """
    if not isinstance(secret, str) or not secret:
        return False
    if not isinstance(header_value, str) or not header_value:
        return False
    if isinstance(raw_body, str):
        body_bytes = raw_body.encode("utf-8")
    elif isinstance(raw_body, (bytes, bytearray)):
        body_bytes = bytes(raw_body)
    else:
        return False

    provided = header_value.strip()
    if provided.lower().startswith("hmac-sha256="):
        provided = provided[len("hmac-sha256="):]
    if not provided:
        return False

    try:
        provided_digest = base64.b64decode(provided, validate=True)
    except Exception:
        return False
    if len(provided_digest) != 32:
        return False

    expected_digest = hmac.new(
        secret.encode("utf-8"),
        body_bytes,
        hashlib.sha256,
    ).digest()
    return hmac.compare_digest(expected_digest, provided_digest)
