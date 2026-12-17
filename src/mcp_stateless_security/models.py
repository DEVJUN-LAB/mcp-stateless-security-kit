"""Immutable data models and error types for stateless MCP gateway security."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class DriftKind(StrEnum):
    """Classification of manifest drift detected against a pinned lockfile."""

    TOOL_MODIFIED = "tool_modified"
    TOOL_ADDED_UNPINNED = "tool_added_unpinned"
    TOOL_REMOVED = "tool_removed"


@dataclass(frozen=True, slots=True)
class DriftFinding:
    """Single manifest integrity violation detected against a pinned lockfile."""

    kind: DriftKind
    tool_name: str
    expected_digest: str | None
    actual_digest: str | None
    message: str


@dataclass(frozen=True, slots=True)
class IntegrityReport:
    """Aggregated integrity verification result for an MCP tool manifest."""

    passed: bool
    pinned_count: int
    current_count: int
    findings: tuple[DriftFinding, ...] = ()


@dataclass(frozen=True, slots=True)
class AuthClaims:
    """Verified stateless bearer token claims."""

    sub: str
    aud: str
    exp: float
    scopes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PolicyRule:
    """Authorization policy binding an MCP tool to required scopes and approval."""

    tool_name: str
    required_scopes: frozenset[str] = field(default_factory=frozenset)
    requires_human_approval: bool = False


class PolicyDecisionKind(StrEnum):
    """Three-way policy verdict before invoking an upstream MCP tool."""

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Structured authorization verdict returned by PolicyEngine."""

    kind: PolicyDecisionKind
    tool_name: str
    reason: str
    missing_scopes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """Single hash-chained audit record."""

    sequence: int
    timestamp: str
    actor: str
    tool_name: str
    decision: str
    detail: str
    prev_hash: str
    entry_hash: str
