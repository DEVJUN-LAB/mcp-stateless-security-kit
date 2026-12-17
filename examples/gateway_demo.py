"""End-to-end simulation of a stateless MCP gateway security pipeline (no network needed)."""

from __future__ import annotations

import json
from pathlib import Path

from mcp_stateless_security import (
    AuditLog,
    AuthClaims,
    PolicyDecisionKind,
    PolicyEngine,
    PolicyRule,
    sign_token,
    validate_jsonrpc_envelope,
    validate_origin,
    verify_manifest,
    verify_token,
)


def main() -> None:
    examples_dir = Path(__file__).resolve().parent
    manifest = json.loads((examples_dir / "sample_manifest.json").read_text(encoding="utf-8"))
    lockfile = json.loads((examples_dir / "sample_lock.json").read_text(encoding="utf-8"))

    integrity = verify_manifest(manifest["tools"], lockfile)
    if not integrity.passed:
        raise RuntimeError(f"Manifest drift blocked: {integrity.findings}")

    origin = validate_origin("https://console.example.internal", {"https://console.example.internal"})
    method = validate_jsonrpc_envelope(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "query_ledger"}}
    )

    secret = b"demo-signing-key-32-bytes-minimum!!"
    token = sign_token(
        AuthClaims(
            sub="ops-agent",
            aud="mcp-gateway",
            exp=4_000_000_000.0,
            scopes=("ledger:read", "transfer:write"),
        ),
        secret,
    )
    claims = verify_token(
        token,
        secret,
        expected_audience="mcp-gateway",
        clock=lambda: 1_700_000_000,
    )

    policy = PolicyEngine(
        [
            PolicyRule(tool_name="query_ledger", required_scopes=frozenset({"ledger:read"})),
            PolicyRule(
                tool_name="create_transfer_draft",
                required_scopes=frozenset({"transfer:write"}),
                requires_human_approval=True,
            ),
        ]
    )

    read_decision = policy.evaluate("query_ledger", claims)
    write_decision = policy.evaluate("create_transfer_draft", claims, human_approved=False)

    audit = AuditLog()
    audit.append(
        actor=claims.sub,
        tool_name="query_ledger",
        decision=read_decision.kind.value,
        detail=f"origin={origin} method={method}",
    )
    audit.append(
        actor=claims.sub,
        tool_name="create_transfer_draft",
        decision=write_decision.kind.value,
        detail="held token=sk-1234567890abcdefghijklmn until operator approval",
    )

    assert read_decision.kind is PolicyDecisionKind.ALLOW
    assert write_decision.kind is PolicyDecisionKind.REQUIRE_APPROVAL
    assert audit.verify_chain() is True

    print(
        json.dumps(
            {
                "integrity_passed": integrity.passed,
                "origin_verified": origin,
                "read_decision": read_decision.kind.value,
                "write_decision": write_decision.kind.value,
                "audit_entries": len(audit.entries),
                "audit_chain_valid": audit.verify_chain(),
                "scrubbed_detail": audit.entries[1].detail,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
