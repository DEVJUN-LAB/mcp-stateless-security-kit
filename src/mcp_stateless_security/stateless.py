"""Stateless Streamable HTTP request guards: Origin check, JSON-RPC 2.0, and HMAC tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from mcp_stateless_security.models import AuthClaims


class SecurityValidationError(ValueError):
    """Raised when an incoming stateless MCP HTTP request fails security checks."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def validate_origin(origin: str | None, allowed_origins: set[str]) -> str:
    """Enforce explicit scheme://host[:port] Origin allowlisting (never wildcard '*')."""
    if not allowed_origins or "*" in allowed_origins:
        raise ValueError("allowed_origins must be non-empty and must not contain '*'")
    if not origin:
        raise SecurityValidationError("Missing required Origin header")

    normalized = origin.rstrip("/")
    parsed = urlparse(normalized)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise SecurityValidationError(f"Malformed Origin header: {origin}")

    normalized_allowed = {item.rstrip("/") for item in allowed_origins}
    if normalized not in normalized_allowed:
        raise SecurityValidationError(f"Origin not allowed: {origin}")
    return normalized


def validate_jsonrpc_envelope(payload: dict[str, Any]) -> str:
    """Validate minimal JSON-RPC 2.0 request envelope and return non-empty method name."""
    if payload.get("jsonrpc") != "2.0":
        raise SecurityValidationError("Invalid or missing jsonrpc='2.0' version")

    method = payload.get("method")
    if not isinstance(method, str) or not method.strip():
        raise SecurityValidationError("Missing valid JSON-RPC 'method'")

    req_id = payload.get("id")
    if req_id is not None and not isinstance(req_id, (str, int)):
        raise SecurityValidationError("JSON-RPC 'id' must be string, int, or None")

    if "params" in payload and not isinstance(payload["params"], (dict, list)):
        raise SecurityValidationError("JSON-RPC 'params' must be dict or list when present")

    return method


def sign_token(claims: AuthClaims, secret: bytes) -> str:
    """Sign AuthClaims as a compact HS256 JWT-like token using stdlib HMAC-SHA256."""
    if len(secret) < 16:
        raise ValueError("HMAC signing secret must be at least 16 bytes")

    header_b64 = _b64url_encode(b'{"alg":"HS256","typ":"JWT"}')
    payload_dict = {
        "sub": claims.sub,
        "aud": claims.aud,
        "exp": claims.exp,
        "scopes": list(claims.scopes),
    }
    payload_bytes = json.dumps(payload_dict, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def verify_token(
    token: str,
    secret: bytes,
    *,
    expected_audience: str,
    clock: Callable[[], float] = time.time,
) -> AuthClaims:
    """Verify HMAC-SHA256 token signature, expiration, and audience binding."""
    parts = token.split(".")
    if len(parts) != 3:
        raise SecurityValidationError("Malformed bearer token format")

    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret, signing_input, hashlib.sha256).digest()

    try:
        header_raw = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        actual_sig = _b64url_decode(sig_b64)
        payload_raw = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise SecurityValidationError("Corrupted token encoding") from exc

    if not isinstance(header_raw, dict) or header_raw.get("alg") != "HS256":
        raise SecurityValidationError("Unsupported token algorithm")

    if not hmac.compare_digest(actual_sig, expected_sig):
        raise SecurityValidationError("Invalid token signature")

    if not isinstance(payload_raw, dict):
        raise SecurityValidationError("Invalid token claims payload")

    aud = payload_raw.get("aud")
    sub = payload_raw.get("sub")
    exp = payload_raw.get("exp")
    scopes_raw = payload_raw.get("scopes", [])

    if aud != expected_audience:
        raise SecurityValidationError("Token audience mismatch")
    if not isinstance(sub, str) or not sub:
        raise SecurityValidationError("Missing token subject")
    if not isinstance(exp, (int, float)) or float(exp) <= clock():
        raise SecurityValidationError("Token expired")
    if not isinstance(scopes_raw, list):
        raise SecurityValidationError("Invalid scopes claim")

    return AuthClaims(
        sub=sub,
        aud=str(aud),
        exp=float(exp),
        scopes=tuple(str(s) for s in scopes_raw),
    )
