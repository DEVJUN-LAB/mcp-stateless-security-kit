"""Zero-dependency CLI (`mcp-sec`) for pinning and verifying MCP tool manifests."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from mcp_stateless_security.integrity import create_lockfile, verify_manifest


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


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for the `mcp-sec` CLI."""
    parser = argparse.ArgumentParser(
        prog="mcp-sec",
        description="Pin and verify MCP tool manifests against SHA-256 lockfiles.",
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

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "pin":
        return _run_pin(args)
    if args.command == "verify":
        return _run_verify(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
