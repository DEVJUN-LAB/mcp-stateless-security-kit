"""Tamper-evident SHA-256 hash-chained audit logger with credential redaction."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime

from mcp_stateless_security.models import AuditEntry

GENESIS_HASH = "0" * 64

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"sk-[A-Za-z0-9_-]{20,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._-]{16,}"), "Bearer [REDACTED_TOKEN]"),
    (
        re.compile(r"(?i)(password|secret|api_key|token)\s*=\s*['\"][^'\"]+['\"]"),
        r"\1='[REDACTED]'",
    ),
)


def mask_sensitive_detail(detail: str) -> str:
    """Scrub secret tokens from audit log detail strings before hashing."""
    cleaned = detail
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def _compute_entry_hash(
    *,
    sequence: int,
    timestamp: str,
    actor: str,
    tool_name: str,
    decision: str,
    detail: str,
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "sequence": sequence,
            "timestamp": timestamp,
            "actor": actor,
            "tool_name": tool_name,
            "decision": decision,
            "detail": detail,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_chain(entries: list[AuditEntry]) -> bool:
    """Verify sequence continuity, genesis anchor, and SHA-256 chain hashes."""
    expected_prev = GENESIS_HASH
    for expected_seq, entry in enumerate(entries):
        if entry.sequence != expected_seq or entry.prev_hash != expected_prev:
            return False
        recomputed = _compute_entry_hash(
            sequence=entry.sequence,
            timestamp=entry.timestamp,
            actor=entry.actor,
            tool_name=entry.tool_name,
            decision=entry.decision,
            detail=entry.detail,
            prev_hash=entry.prev_hash,
        )
        if entry.entry_hash != recomputed:
            return False
        expected_prev = entry.entry_hash
    return True


class AuditLog:
    """In-memory append-only hash-chained audit buffer with JSONL export."""

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []

    @property
    def entries(self) -> tuple[AuditEntry, ...]:
        """Immutable snapshot of logged audit entries."""
        return tuple(self._entries)

    def append(
        self,
        *,
        actor: str,
        tool_name: str,
        decision: str,
        detail: str = "",
        timestamp: str | None = None,
    ) -> AuditEntry:
        """Mask sensitive detail, link to previous hash, and append a new AuditEntry."""
        seq = len(self._entries)
        prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
        ts = timestamp or datetime.now(UTC).isoformat()
        safe_detail = mask_sensitive_detail(detail)
        entry_hash = _compute_entry_hash(
            sequence=seq,
            timestamp=ts,
            actor=actor,
            tool_name=tool_name,
            decision=decision,
            detail=safe_detail,
            prev_hash=prev_hash,
        )
        entry = AuditEntry(
            sequence=seq,
            timestamp=ts,
            actor=actor,
            tool_name=tool_name,
            decision=decision,
            detail=safe_detail,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        """Verify integrity of every entry currently held in the log."""
        return verify_chain(self._entries)

    def to_jsonl(self) -> str:
        """Serialize audit entries as newline-delimited JSON."""
        lines = [
            json.dumps(
                {
                    "sequence": e.sequence,
                    "timestamp": e.timestamp,
                    "actor": e.actor,
                    "tool_name": e.tool_name,
                    "decision": e.decision,
                    "detail": e.detail,
                    "prev_hash": e.prev_hash,
                    "entry_hash": e.entry_hash,
                },
                ensure_ascii=False,
            )
            for e in self._entries
        ]
        return "\n".join(lines)
