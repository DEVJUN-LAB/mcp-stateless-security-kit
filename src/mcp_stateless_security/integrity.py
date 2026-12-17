"""SHA-256 skill/tool manifest pinning to detect remote MCP rug-pull mutations."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from mcp_stateless_security.models import DriftFinding, DriftKind, IntegrityReport

LOCKFILE_SCHEMA_VERSION = 1


def _canonical_tool_payload(tool: dict[str, Any]) -> str:
    schema = tool.get("inputSchema") if "inputSchema" in tool else tool.get("parameters", {})
    normalized = {
        "name": str(tool.get("name") or ""),
        "description": str(tool.get("description") or "").strip(),
        "inputSchema": schema if schema is not None else {},
    }
    return json.dumps(normalized, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def compute_tool_digest(tool: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest for a single MCP tool definition."""
    payload = _canonical_tool_payload(tool).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def create_lockfile(tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate a deterministic lockfile mapping tool names to SHA-256 digests."""
    pins: dict[str, str] = {}
    for index, tool in enumerate(tools):
        name = str(tool.get("name") or "").strip()
        if not name:
            raise ValueError(f"Tool at index {index} is missing a non-empty 'name'")
        if name in pins:
            raise ValueError(f"Duplicate tool name '{name}' in manifest")
        pins[name] = compute_tool_digest(tool)

    return {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "tools": dict(sorted(pins.items())),
    }


def verify_manifest(tools: list[dict[str, Any]], lockfile: dict[str, Any]) -> IntegrityReport:
    """Compare live tool definitions against a reviewed lockfile."""
    raw_pins = lockfile.get("tools")
    if not isinstance(raw_pins, dict):
        raise ValueError("Lockfile must contain a 'tools' mapping of tool_name -> sha256")
    pinned: dict[str, str] = {str(k): str(v) for k, v in raw_pins.items()}

    current: dict[str, str] = {}
    for index, tool in enumerate(tools):
        name = str(tool.get("name") or "").strip()
        if not name:
            raise ValueError(f"Tool at index {index} is missing a non-empty 'name'")
        if name in current:
            raise ValueError(f"Duplicate tool name '{name}' in manifest")
        current[name] = compute_tool_digest(tool)

    findings: list[DriftFinding] = []
    all_names = sorted(set(pinned) | set(current))

    for name in all_names:
        exp = pinned.get(name)
        act = current.get(name)
        if exp is None and act is not None:
            findings.append(
                DriftFinding(
                    kind=DriftKind.TOOL_ADDED_UNPINNED,
                    tool_name=name,
                    expected_digest=None,
                    actual_digest=act,
                    message=f"Tool '{name}' is not present in pinned lockfile.",
                )
            )
        elif exp is not None and act is None:
            findings.append(
                DriftFinding(
                    kind=DriftKind.TOOL_REMOVED,
                    tool_name=name,
                    expected_digest=exp,
                    actual_digest=None,
                    message=f"Pinned tool '{name}' disappeared from manifest.",
                )
            )
        elif exp is not None and act is not None and exp != act:
            findings.append(
                DriftFinding(
                    kind=DriftKind.TOOL_MODIFIED,
                    tool_name=name,
                    expected_digest=exp,
                    actual_digest=act,
                    message=(
                        f"Tool '{name}' digest changed (possible description or schema rug-pull)."
                    ),
                )
            )

    return IntegrityReport(
        passed=len(findings) == 0,
        pinned_count=len(pinned),
        current_count=len(current),
        findings=tuple(findings),
    )
