"""Tests for Origin allowlisting, JSON-RPC 2.0 envelope, and HMAC bearer tokens."""

import pytest

from mcp_stateless_security import (
    AuthClaims,
    SecurityValidationError,
    sign_token,
    validate_jsonrpc_envelope,
    validate_origin,
    verify_token,
)

SECRET = b"test-hmac-secret-at-least-32-bytes!!"


def test_validate_origin_allows_exact_match_and_blocks_wildcard_or_unknown() -> None:
    allowed = {"https://app.devjun.net", "http://localhost:3000"}
    assert validate_origin("https://app.devjun.net/", allowed) == "https://app.devjun.net"

    with pytest.raises(SecurityValidationError):
        validate_origin(None, allowed)
    with pytest.raises(SecurityValidationError):
        validate_origin("https://evil.example", allowed)
    with pytest.raises(ValueError):
        validate_origin("https://app.devjun.net", {"*"})


def test_validate_jsonrpc_envelope_enforces_2_0_contract() -> None:
    assert validate_jsonrpc_envelope({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) == (
        "tools/list"
    )
    with pytest.raises(SecurityValidationError):
        validate_jsonrpc_envelope({"jsonrpc": "1.0", "method": "tools/list"})
    with pytest.raises(SecurityValidationError):
        validate_jsonrpc_envelope({"jsonrpc": "2.0", "method": ""})
    with pytest.raises(SecurityValidationError):
        validate_jsonrpc_envelope({"jsonrpc": "2.0", "method": "tools/call", "params": "bad"})


def test_hmac_token_roundtrip_and_security_rejections() -> None:
    claims = AuthClaims(sub="svc-a", aud="mcp-gw", exp=200.0, scopes=("mcp:read",))
    token = sign_token(claims, SECRET)

    verified = verify_token(token, SECRET, expected_audience="mcp-gw", clock=lambda: 150.0)
    assert verified.sub == "svc-a"
    assert verified.scopes == ("mcp:read",)

    with pytest.raises(SecurityValidationError):
        verify_token(token, SECRET, expected_audience="other-gw", clock=lambda: 150.0)
    with pytest.raises(SecurityValidationError):
        verify_token(token, SECRET, expected_audience="mcp-gw", clock=lambda: 200.0)
    with pytest.raises(SecurityValidationError):
        verify_token(token, b"wrong-secret-key-minimum-length", expected_audience="mcp-gw")

    tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
    with pytest.raises(SecurityValidationError):
        verify_token(tampered, SECRET, expected_audience="mcp-gw", clock=lambda: 150.0)
