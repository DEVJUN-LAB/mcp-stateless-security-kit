"""Tests for default-deny RBAC and Human-in-the-Loop approval gates."""

import pytest

from mcp_stateless_security import AuthClaims, PolicyDecisionKind, PolicyEngine, PolicyRule


def _engine() -> PolicyEngine:
    return PolicyEngine(
        [
            PolicyRule(tool_name="read_docs", required_scopes=frozenset({"docs:read"})),
            PolicyRule(
                tool_name="drop_index",
                required_scopes=frozenset({"admin:write"}),
                requires_human_approval=True,
            ),
        ]
    )


def test_unregistered_tool_and_missing_scopes_are_denied() -> None:
    engine = _engine()
    claims = AuthClaims(sub="agent-1", aud="gw", exp=9999.0, scopes=("docs:read",))

    unknown = engine.evaluate("unknown_tool", claims)
    assert unknown.kind is PolicyDecisionKind.DENY
    assert unknown.reason == "default_deny_unregistered_tool"

    no_scope = engine.evaluate("drop_index", claims)
    assert no_scope.kind is PolicyDecisionKind.DENY
    assert no_scope.missing_scopes == ("admin:write",)


def test_authorized_read_and_hitl_approval_gate() -> None:
    engine = _engine()
    admin = AuthClaims(
        sub="agent-admin",
        aud="gw",
        exp=9999.0,
        scopes=("docs:read", "admin:write"),
    )

    assert engine.evaluate("read_docs", admin).kind is PolicyDecisionKind.ALLOW

    needs_hitl = engine.evaluate("drop_index", admin, human_approved=False)
    assert needs_hitl.kind is PolicyDecisionKind.REQUIRE_APPROVAL

    approved = engine.evaluate("drop_index", admin, human_approved=True)
    assert approved.kind is PolicyDecisionKind.ALLOW


def test_duplicate_policy_rule_raises() -> None:
    with pytest.raises(ValueError):
        PolicyEngine([PolicyRule(tool_name="dup"), PolicyRule(tool_name="dup")])
