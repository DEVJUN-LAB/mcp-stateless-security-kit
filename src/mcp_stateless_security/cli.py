"""Zero-dependency CLI (`mcp-sec`) for MCP manifest, audit-log, and policy checks."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from mcp_stateless_security.audit import verify_chain
from mcp_stateless_security.integrity import create_lockfile, verify_manifest
from mcp_stateless_security.models import (
    AuditEntry,
    AuthClaims,
    PolicyDecisionKind,
    PolicyRule,
)
from mcp_stateless_security.policy import PolicyEngine

# Dry-run claims for `check-policy`: no token is verified here, the scopes are
# taken as given so operators can preview a PolicyEngine verdict in CI.
_DRY_RUN_CLAIMS_EXP = 9999999999.0

_CHECK_POLICY_EXIT_CODES: dict[PolicyDecisionKind, int] = {
    PolicyDecisionKind.ALLOW: 0,
    PolicyDecisionKind.DENY: 1,
    PolicyDecisionKind.REQUIRE_APPROVAL: 2,
}


def _load_tools(manifest_path: Path) -> list[dict[str, Any]]:
    raw: Any = json.loads(manifest_path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return [{str(k): v for k, v in item.items()} for item in raw if isinstance(item, dict)]
    if isinstance(raw, dict) and isinstance(raw.get("tools"), list):
        return [
            {str(k): v for k, v in item.items()}
            for item in raw["tools"]
            if isinstance(item, dict)
        ]
    raise ValueError("Manifest JSON must be a list of tool objects or {'tools': [...]}")


def _run_pin(args: argparse.Namespace) -> int:
    try:
        tools = _load_tools(Path(args.manifest_path))
        lockfile = create_lockfile(tools)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error pinning manifest: {exc}", file=sys.stderr)
        return 1

    rendered = json.dumps(lockfile, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"Pinned {len(lockfile['tools'])} tools -> {args.output}")
    else:
        sys.stdout.write(rendered)
    return 0


def _run_verify(args: argparse.Namespace) -> int:
    try:
        tools = _load_tools(Path(args.manifest_path))
        lock_raw: Any = json.loads(Path(args.lock).read_text(encoding="utf-8"))
        if not isinstance(lock_raw, dict):
            raise ValueError("Lockfile JSON must be an object")
        lockfile: dict[str, Any] = {str(k): v for k, v in lock_raw.items()}
        report = verify_manifest(tools, lockfile)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error verifying manifest: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        payload = {
            "passed": report.passed,
            "pinned_count": report.pinned_count,
            "current_count": report.current_count,
            "findings": [
                {
                    "kind": f.kind.value,
                    "tool_name": f.tool_name,
                    "expected_digest": f.expected_digest,
                    "actual_digest": f.actual_digest,
                    "message": f.message,
                }
                for f in report.findings
            ],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        status = "PASS" if report.passed else "FAIL"
        print(f"[{status}] pinned={report.pinned_count} current={report.current_count}")
        for f in report.findings:
            print(f"  - [{f.kind.value.upper()}] {f.tool_name}: {f.message}")

    return 0 if report.passed else 1


_AUDIT_STR_FIELDS = (
    "timestamp",
    "actor",
    "tool_name",
    "decision",
    "detail",
    "prev_hash",
    "entry_hash",
)


def _parse_audit_entry(raw: Any, line_no: int) -> AuditEntry:
    if not isinstance(raw, dict):
        raise ValueError(f"line {line_no}: audit entry must be a JSON object")
    sequence = raw.get("sequence")
    if not isinstance(sequence, int) or isinstance(sequence, bool):
        raise ValueError(f"line {line_no}: 'sequence' must be an integer")
    fields: dict[str, str] = {}
    for name in _AUDIT_STR_FIELDS:
        value = raw.get(name)
        if not isinstance(value, str):
            raise ValueError(f"line {line_no}: '{name}' must be a string")
        fields[name] = value
    return AuditEntry(
        sequence=sequence,
        timestamp=fields["timestamp"],
        actor=fields["actor"],
        tool_name=fields["tool_name"],
        decision=fields["decision"],
        detail=fields["detail"],
        prev_hash=fields["prev_hash"],
        entry_hash=fields["entry_hash"],
    )


def _load_audit_entries(jsonl_path: Path) -> list[AuditEntry]:
    entries: list[AuditEntry] = []
    for line_no, line in enumerate(
        jsonl_path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            raw: Any = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {line_no}: invalid JSON ({exc.msg})") from exc
        entries.append(_parse_audit_entry(raw, line_no))
    return entries


def _run_verify_audit(args: argparse.Namespace) -> int:
    try:
        entries = _load_audit_entries(Path(args.jsonl_path))
    except (OSError, ValueError) as exc:
        print(f"Error verifying audit log: {exc}", file=sys.stderr)
        return 1

    # An empty log trivially satisfies verify_chain([]), but it proves nothing
    # about operations, so treat it as a verification failure.
    if not entries:
        passed, reason = False, "empty_audit_log"
    elif verify_chain(entries):
        passed, reason = True, "chain_intact"
    else:
        passed, reason = False, "hash_chain_mismatch"

    if args.format == "json":
        payload = {"passed": passed, "entries": len(entries), "reason": reason}
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        status = "PASS" if passed else "FAIL"
        print(f"[{status}] entries={len(entries)} reason={reason}")
        if reason == "empty_audit_log":
            print("  - audit log contains no entries; nothing was verified")
        elif reason == "hash_chain_mismatch":
            print("  - sequence, prev_hash linkage, or entry hash does not match")

    return 0 if passed else 1


def _load_policy_rules(policy_path: Path) -> list[PolicyRule]:
    raw: Any = json.loads(policy_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
        raise ValueError("Policy JSON must be an object with a 'rules' list")
    rules: list[PolicyRule] = []
    for index, item in enumerate(raw["rules"]):
        if not isinstance(item, dict):
            raise ValueError(f"rules[{index}] must be an object")
        tool_name = item.get("tool_name")
        if not isinstance(tool_name, str) or not tool_name:
            raise ValueError(f"rules[{index}].tool_name must be a non-empty string")
        required = item.get("required_scopes", [])
        if not isinstance(required, list) or not all(
            isinstance(scope, str) for scope in required
        ):
            raise ValueError(f"rules[{index}].required_scopes must be a list of strings")
        requires_approval = item.get("requires_human_approval", False)
        if not isinstance(requires_approval, bool):
            raise ValueError(f"rules[{index}].requires_human_approval must be a boolean")
        rules.append(
            PolicyRule(
                tool_name=tool_name,
                required_scopes=frozenset(required),
                requires_human_approval=requires_approval,
            )
        )
    return rules


def _run_check_policy(args: argparse.Namespace) -> int:
    try:
        engine = PolicyEngine(_load_policy_rules(Path(args.policy_path)))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error checking policy: {exc}", file=sys.stderr)
        return 1

    scopes = tuple(scope.strip() for scope in args.scopes.split(",") if scope.strip())
    claims = AuthClaims(
        sub="cli-dry-run",
        aud="mcp-gateway",
        exp=_DRY_RUN_CLAIMS_EXP,
        scopes=scopes,
    )
    decision = engine.evaluate(
        args.tool, claims, human_approved=args.human_approved
    )
    verdict = decision.kind.name

    if args.format == "json":
        payload = {
            "decision": verdict,
            "tool_name": decision.tool_name,
            "reason": decision.reason,
            "missing_scopes": list(decision.missing_scopes),
            "scopes": list(scopes),
            "human_approved": args.human_approved,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"{verdict} tool={decision.tool_name} reason={decision.reason}")
        if decision.missing_scopes:
            print(f"  missing_scopes={','.join(decision.missing_scopes)}")

    return _CHECK_POLICY_EXIT_CODES[decision.kind]


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for the `mcp-sec` CLI."""
    parser = argparse.ArgumentParser(
        prog="mcp-sec",
        description=(
            "Pin and verify MCP tool manifests, verify hash-chained audit "
            "logs, and dry-run authorization policy decisions."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    pin_cmd = sub.add_parser("pin", help="Generate a SHA-256 lockfile for an MCP tool manifest.")
    pin_cmd.add_argument("manifest_path", help="Path to manifest JSON file")
    pin_cmd.add_argument("-o", "--output", help="Destination lockfile path (defaults to stdout)")

    verify_cmd = sub.add_parser("verify", help="Verify an MCP tool manifest against a lockfile.")
    verify_cmd.add_argument("manifest_path", help="Path to current manifest JSON file")
    verify_cmd.add_argument("--lock", required=True, help="Path to reviewed lockfile JSON")
    verify_cmd.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format",
    )

    audit_cmd = sub.add_parser(
        "verify-audit",
        help="Verify a hash-chained audit log (JSONL) for tampering.",
    )
    audit_cmd.add_argument("jsonl_path", help="Path to audit log JSONL file")
    audit_cmd.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format",
    )

    policy_cmd = sub.add_parser(
        "check-policy",
        help="Dry-run a PolicyEngine authorization decision (exit 0/2/1).",
    )
    policy_cmd.add_argument("policy_path", help="Path to policy JSON file")
    policy_cmd.add_argument("--tool", required=True, help="Tool name to evaluate")
    policy_cmd.add_argument(
        "--scopes",
        default="",
        help="Comma-separated scopes held by the caller (may be empty)",
    )
    policy_cmd.add_argument(
        "--human-approved",
        action="store_true",
        help="Simulate a completed human approval (HITL) step",
    )
    policy_cmd.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "pin":
        return _run_pin(args)
    if args.command == "verify":
        return _run_verify(args)
    if args.command == "verify-audit":
        return _run_verify_audit(args)
    if args.command == "check-policy":
        return _run_check_policy(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
