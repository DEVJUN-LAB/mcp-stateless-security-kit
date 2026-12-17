# Threat Model & Operational Boundaries

`mcp-stateless-security-kit` implements application-layer verification primitives for stateless Model Context Protocol (MCP) gateways using only Python 3.11+ standard library modules.

## Threats Mitigated

1. **Remote Skill / Tool Rug-Pull (`integrity.py`):**
   An external MCP server mutates a tool's `description` or `inputSchema` after review to inject hidden prompt instructions or broaden input fields. Canonical JSON SHA-256 digests (`sort_keys=True`) detect `TOOL_MODIFIED`, `TOOL_ADDED_UNPINNED`, and `TOOL_REMOVED` before requests are routed.
2. **DNS Rebinding & CSWSH (`stateless.py`):**
   `validate_origin()` requires explicit origin matches (never wildcard `*`) before handling Streamable HTTP calls.
3. **Session-Affinity Breaks & Unscoped Tokens (`stateless.py`):**
   Stateless containers behind load balancers lose in-memory stdio sessions. Self-contained HMAC-SHA256 tokens carry `sub`, `aud`, `exp`, and `scopes` without shared session state.
4. **Over-Privileged Autonomous Tool Calls (`policy.py`):**
   Default-deny rules isolate read vs write tools and force `REQUIRE_APPROVAL` for destructive or external-side-effect actions until `human_approved=True`.
5. **Silent Log Tampering & Secret Leaks (`audit.py`):**
   Every policy decision is hashed together with `prev_hash` (`SHA-256`) and masked for common credential patterns (`sk-`, `ghp_`, `Bearer`).

## When NOT to Use This Library As-Is

- **Asymmetric OIDC / External IdP Verification:** `verify_token()` uses symmetric HMAC-SHA256 (`HS256`) via stdlib `hmac` so zero third-party crypto packages are needed. For enterprise OIDC (`RS256` / `ES256` JWKS verification), verify the JWT with your gateway/IdP library first and pass extracted claims into `PolicyEngine`.
- **Single-Host Audit Persistence:** `AuditLog` chains entries in memory and exports JSONL; ship each entry to append-only object storage or SIEM so an attacker with host shell access cannot rewrite both the log and the tip hash.
- **High-Throughput Edge WAF:** Terminate TLS, rate limiting, and coarse IP filtering at your reverse proxy before invoking Python application policy checks.

## Reference Guides

- [Super MCP Security: Skill Rug-Pull, AuthZ, and Stateless Architecture](https://devjun.net/super-mcp-security-ep2-skill-rugpull-authz-stateless/?utm_source=github&utm_medium=readme&utm_campaign=mcp_sec)
- [Enterprise MCP & AI Agent Architecture Guide](https://devjun.net/enterprise-mcp-architecture-guide/?utm_source=github&utm_medium=readme&utm_campaign=mcp_sec)
