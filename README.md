# mcp-stateless-security-kit

[![CI](https://github.com/DEVJUN-LAB/mcp-stateless-security-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/DEVJUN-LAB/mcp-stateless-security-kit/actions/workflows/ci.yml)

Zero-dependency Python 3.11+ security kit and CLI for stateless MCP gateways: SHA-256 skill/tool rug-pull pinning, strict Origin and HMAC token validation, default-deny RBAC with human approval gates, and hash-chained audit logs.

로컬 `stdio` 세션을 벗어나 수평 확장 가능한 Stateless Streamable HTTP MCP 게이트웨이를 운영할 때 필요한 **원격 도구 변경(Rug-pull) 해시 검증**, **Origin·토큰 무상태 검증**, **최소 권한 RBAC + 승인 게이트(HITL)**, **변조 탐지형 감사 로그**를 외부 의존성 없이 구현한 레퍼런스 키트입니다.

## Core Modules

| Module | Control Objective | Mechanism |
|---|---|---|
| `integrity.py` | Detect unapproved remote tool description/schema changes | Canonical JSON SHA-256 lockfile (`pin` / `verify`) |
| `stateless.py` | Safe multi-replica Streamable HTTP request validation | Strict `Origin` allowlist, JSON-RPC 2.0 envelope check, HMAC-SHA256 tokens |
| `policy.py` | Prevent autonomous over-privileged execution | Default-deny scope RBAC and `REQUIRE_APPROVAL` human-in-the-loop gate |
| `audit.py` | Non-repudiable execution trace without leaking credentials | SHA-256 hash-chained `AuditEntry` log with secret scrubbing & chain verification |
| `cli.py` | Gate deployments and CI pipelines on pinned MCP manifests | `mcp-sec pin` and `mcp-sec verify` (`0` pass / `1` drift) |

## Quickstart

Requires Python 3.11+. Zero third-party runtime dependencies are required.

```bash
python -m pip install -e ".[dev]"
ruff check .
mypy --strict src
pytest -v --cov=mcp_stateless_security
python examples/gateway_demo.py
```

### CLI Usage: Pin & Verify MCP Manifests

Generate a deterministic lockfile from an audited MCP tool manifest:

```bash
mcp-sec pin examples/sample_manifest.json -o /tmp/mcp.lock.json
```

Fail CI or gateway startup (`exit 1`) if any remote tool changes its prompt description, parameters, or adds unpinned capabilities:

```bash
mcp-sec verify examples/sample_manifest.json --lock examples/sample_lock.json
mcp-sec verify examples/sample_manifest.json --lock examples/sample_lock.json --format json
```

## Library Usage Snapshot

```python
from mcp_stateless_security import (
    AuditLog,
    AuthClaims,
    PolicyEngine,
    PolicyRule,
    verify_manifest,
)

engine = PolicyEngine([
    PolicyRule(tool_name="read_orders", required_scopes=frozenset({"orders:read"})),
    PolicyRule(
        tool_name="refund_order",
        required_scopes=frozenset({"orders:write"}),
        requires_human_approval=True,
    ),
])

claims = AuthClaims(sub="agent-svc", aud="mcp-gateway", exp=9999999999.0, scopes=("orders:read", "orders:write"))
decision = engine.evaluate("refund_order", claims, human_approved=False)
# decision.kind == PolicyDecisionKind.REQUIRE_APPROVAL

audit = AuditLog()
audit.append(actor=claims.sub, tool_name="refund_order", decision=decision.kind.value, detail="awaiting approval")
assert audit.verify_chain() is True
```

See [examples/gateway_demo.py](examples/gateway_demo.py) for an end-to-end simulation of Origin check -> HMAC verification -> Rug-pull drift check -> RBAC/HITL -> Audit verification.

## Threat Model & Boundaries

- Review [docs/threat-model.md](docs/threat-model.md) before production adoption (includes notes on switching HMAC-SHA256 to OIDC/JWKS `RS256` and shipping audit logs off-host).
- Security reporting: [SECURITY.md](SECURITY.md) (`devjun@devjun.net`).
- Release history: [CHANGELOG.md](CHANGELOG.md).

## Reference Architecture

Detailed architectural analysis and MCP gateway patterns are documented on DEVJUN:

- **MCP Security & Stateless Architecture**: Skill rug-pull threats, authorization boundaries, and Stateless Streamable HTTP — [DEVJUN Guide](https://devjun.net/super-mcp-security-ep2-skill-rugpull-authz-stateless/?utm_source=github&utm_medium=readme&utm_campaign=mcp_sec)
- **Enterprise MCP & AI Agent Architecture Guide**: ACI · MCP · A2A 3-layer separation and Gateway/OTel/Eval design — [Architecture Hub](https://devjun.net/enterprise-mcp-architecture-guide/?utm_source=github&utm_medium=readme&utm_campaign=mcp_sec)

## Contact

- DEVJUN (`https://devjun.net`) — `devjun@devjun.net`
- License: [MIT](LICENSE)
