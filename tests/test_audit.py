"""Tests for hash-chained audit logging, tamper detection, and secret scrubbing."""

from dataclasses import replace

from mcp_stateless_security import GENESIS_HASH, AuditLog, verify_chain


def test_audit_log_chains_hashes_and_scrubs_secrets() -> None:
    log = AuditLog()
    first = log.append(
        actor="svc-1",
        tool_name="read_docs",
        decision="allow",
        detail="token=sk-1234567890abcdefghijklmnop",
        timestamp="2026-12-17T00:00:00+00:00",
    )
    second = log.append(
        actor="svc-1",
        tool_name="drop_index",
        decision="require_approval",
        detail="gh=ghp_1234567890abcdefghij",
        timestamp="2026-12-17T00:00:01+00:00",
    )

    assert first.prev_hash == GENESIS_HASH
    assert second.prev_hash == first.entry_hash
    assert "sk-1234567890" not in first.detail
    assert "ghp_1234567890" not in second.detail
    assert "[REDACTED_API_KEY]" in first.detail
    assert "[REDACTED_GH_TOKEN]" in second.detail
    assert log.verify_chain() is True
    assert len(log.to_jsonl().splitlines()) == 2


def test_audit_verify_chain_detects_tampering() -> None:
    log = AuditLog()
    log.append(actor="svc-1", tool_name="a", decision="allow", timestamp="2026-12-17T00:00:00Z")
    log.append(actor="svc-1", tool_name="b", decision="deny", timestamp="2026-12-17T00:00:01Z")

    entries = list(log.entries)
    entries[0] = replace(entries[0], decision="allow_forged")
    assert verify_chain(entries) is False
