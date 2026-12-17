# Changelog

All notable changes to `mcp-stateless-security-kit` are documented in this file.

## [0.1.0] - 2026-12-17

### Added
- Initial release with SHA-256 skill/manifest pinning (`integrity.py`) to block rug-pull tool mutations.
- Stateless Streamable HTTP validation (`stateless.py`): strict `Origin` allowlisting, JSON-RPC 2.0 envelope checks, and stdlib HMAC-SHA256 bearer-token signing/verification.
- Default-deny RBAC and Human-in-the-Loop approval gate (`policy.py`).
- Tamper-evident SHA-256 hash-chained `AuditLog` with credential redaction and JSONL chain verification (`audit.py`).
- Zero-dependency `mcp-sec` CLI (`pin`, `verify`) and strict `mypy --strict` + `ruff` + `pytest-cov` CI workflow.
