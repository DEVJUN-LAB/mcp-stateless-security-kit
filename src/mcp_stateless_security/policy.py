"""Default-deny RBAC and Human-in-the-Loop (HITL) approval policy engine."""

from __future__ import annotations

from mcp_stateless_security.models import (
    AuthClaims,
    PolicyDecision,
    PolicyDecisionKind,
    PolicyRule,
)


class PolicyEngine:
    """Evaluates whether authenticated claims may execute an MCP tool."""

    def __init__(self, rules: list[PolicyRule]) -> None:
        self._rules: dict[str, PolicyRule] = {}
        for rule in rules:
            if rule.tool_name in self._rules:
                raise ValueError(f"Duplicate PolicyRule for tool '{rule.tool_name}'")
            self._rules[rule.tool_name] = rule

    def evaluate(
        self,
        tool_name: str,
        claims: AuthClaims,
        *,
        human_approved: bool = False,
    ) -> PolicyDecision:
        """Return ALLOW, DENY, or REQUIRE_APPROVAL under default-deny semantics."""
        rule = self._rules.get(tool_name)
        if rule is None:
            return PolicyDecision(
                kind=PolicyDecisionKind.DENY,
                tool_name=tool_name,
                reason="default_deny_unregistered_tool",
            )

        held = set(claims.scopes)
        missing = tuple(sorted(rule.required_scopes - held))
        if missing:
            return PolicyDecision(
                kind=PolicyDecisionKind.DENY,
                tool_name=tool_name,
                reason="missing_required_scopes",
                missing_scopes=missing,
            )

        if rule.requires_human_approval and not human_approved:
            return PolicyDecision(
                kind=PolicyDecisionKind.REQUIRE_APPROVAL,
                tool_name=tool_name,
                reason="human_approval_required",
            )

        return PolicyDecision(
            kind=PolicyDecisionKind.ALLOW,
            tool_name=tool_name,
            reason="authorized",
        )
