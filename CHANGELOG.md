# Changelog

All notable changes to `mcp-stateless-security-kit` are documented in this file.

## [0.2.0] - 2026-12-28

### Added
- `mcp-sec verify-audit <jsonl_path> [--format text|json]` CLI command exposing `audit.verify_chain()` for CI/operations: verifies sequence continuity and SHA-256 hash-chain linkage of a JSONL audit log, exiting `1` on tampering, parse errors, or an empty log (an empty log verifies nothing, so it is treated as a failure).
- `mcp-sec check-policy <policy.json> --tool <name> --scopes <s1,s2> [--human-approved] [--format text|json]` dry-run authorization check backed by `PolicyEngine`, printing `ALLOW` / `REQUIRE_APPROVAL` / `DENY` with exit codes `0` / `2` / `1` so CI can distinguish "needs human approval" from "denied". Scopes are taken as given; no token is verified.
- `examples/policy.example.json` sample policy for `check-policy` and `examples/github-action-mcp-sec.yml`, a copy-ready GitHub Actions workflow that runs `mcp-sec verify` on pull requests.
- README sections for the new CLI commands (including exit-code tables), GitHub Actions setup, and links to the MCP permission/audit design and production MCP gateway articles.

### Changed
- `mcp-sec pin` / `mcp-sec verify` signatures and behavior are unchanged.

## [0.1.0] - 2026-12-17

### Added
- Initial release with SHA-256 skill/manifest pinning (`integrity.py`) to block rug-pull tool mutations.
- Stateless Streamable HTTP validation (`stateless.py`): strict `Origin` allowlisting, JSON-RPC 2.0 envelope checks, and stdlib HMAC-SHA256 bearer-token signing/verification.
- Default-deny RBAC and Human-in-the-Loop approval gate (`policy.py`).
- Tamper-evident SHA-256 hash-chained `AuditLog` with credential redaction and JSONL chain verification (`audit.py`).
- Zero-dependency `mcp-sec` CLI (`pin`, `verify`) and strict `mypy --strict` + `ruff` + `pytest-cov` CI workflow.
