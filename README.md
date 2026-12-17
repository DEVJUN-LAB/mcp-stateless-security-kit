# mcp-stateless-security-kit

[![CI](https://github.com/DEVJUN-LAB/mcp-stateless-security-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/DEVJUN-LAB/mcp-stateless-security-kit/actions/workflows/ci.yml)

로컬 `stdio` 기반 MCP 서버를 로드밸런서 뒤의 다중 컨테이너(Stateless Streamable HTTP) 환경으로 옮길 때 필요한 보안 경계 검증 유틸리티입니다. 외부 MCP 서버가 도구 설명·스키마를 몰래 바꾸는 스킬 변조(Rug-pull) 탐지, `Origin`/JSON-RPC 2.0/무상태 HMAC 토큰 검증, 기본 거부 RBAC + 승인 게이트(HITL), 변조 탐지형 감사 로그를 Python 3.11+ 표준 라이브러리만으로 구현했습니다.

## Included Components

| Module | Control Point | Details |
|---|---|---|
| `integrity.py` | 원격 도구·스킬 무결성 | Canonical JSON `SHA-256` 락파일 대조 (`TOOL_MODIFIED`, `TOOL_ADDED_UNPINNED`, `TOOL_REMOVED`) |
| `stateless.py` | Streamable HTTP 요청 입구 | 명시적 `Origin` 허용 목록(`*` 거부), JSON-RPC 2.0 검증, HMAC-SHA256 토큰 검증 |
| `policy.py` | 도구 실행 직전 인가 | 미등록 도구 기본 거부(`DENY`), 스코프 검사, 민감 작업 `REQUIRE_APPROVAL` 반환 |
| `audit.py` | 사후 추적 및 증적 | `SHA-256` 해시 체인 `AuditEntry`, 로그 내 시크릿 마스킹, JSONL 내보내기 및 `verify_chain()` |
| `cli.py` | 배포·CI 게이트 | `mcp-sec pin` 및 `mcp-sec verify` (변조 시 `exit 1`) |

## Pin & Verify Workflow

검토가 끝난 MCP 도구 매니페스트의 해시 락파일을 생성한 뒤, 배포 전이나 런타임 기동 시 대조합니다.

```bash
mcp-sec pin examples/sample_manifest.json -o /tmp/mcp.lock.json
mcp-sec verify examples/sample_manifest.json --lock examples/sample_lock.json
mcp-sec verify examples/sample_manifest.json --lock examples/sample_lock.json --format json
```

## Run Tests Locally

```bash
python -m pip install -e ".[dev]"
ruff check .
mypy --strict src
pytest -v --cov=mcp_stateless_security
python examples/gateway_demo.py
```

## Policy & Audit Integration

```python
from mcp_stateless_security import (
    AuditLog,
    AuthClaims,
    PolicyEngine,
    PolicyRule,
)

engine = PolicyEngine([
    PolicyRule(tool_name="read_orders", required_scopes=frozenset({"orders:read"})),
    PolicyRule(
        tool_name="refund_order",
        required_scopes=frozenset({"orders:write"}),
        requires_human_approval=True,
    ),
])

claims = AuthClaims(
    sub="agent-svc",
    aud="mcp-gateway",
    exp=9999999999.0,
    scopes=("orders:read", "orders:write"),
)
decision = engine.evaluate("refund_order", claims, human_approved=False)

audit = AuditLog()
audit.append(
    actor=claims.sub,
    tool_name="refund_order",
    decision=decision.kind.value,
    detail="awaiting approval",
)
assert audit.verify_chain() is True
```

요청 입구(Origin, HMAC)부터 매니페스트 대조·인가·감사까지 연결한 시뮬레이션은 [examples/gateway_demo.py](examples/gateway_demo.py)에서 확인할 수 있습니다.

## Known Trade-Offs

- 외부 IdP 비대칭키(`RS256`/`ES256` JWKS) 검증이 필요한 환경에서는 게이트웨이 앞단에서 JWT를 검증한 뒤 클레임만 `PolicyEngine`에 넘기는 구조를 권장합니다.
- `AuditLog` 해시 체인이 호스트 내부 변조까지 막으려면 엔트리 생성 시마다 외부 append-only 스토리지로 전송해야 합니다.

상세 위협 모델은 [docs/threat-model.md](docs/threat-model.md), 보안 제보 절차는 [SECURITY.md](SECURITY.md), 변경 이력은 [CHANGELOG.md](CHANGELOG.md)에 정리되어 있습니다.

## Related Architecture Articles

- [Super MCP Security: Skill Rug-Pull, AuthZ & Stateless Architecture](https://devjun.net/super-mcp-security-ep2-skill-rugpull-authz-stateless/?utm_source=github&utm_medium=readme&utm_campaign=mcp_sec)
- [Enterprise MCP & AI Agent Architecture Guide](https://devjun.net/enterprise-mcp-architecture-guide/?utm_source=github&utm_medium=readme&utm_campaign=mcp_sec)

## Contact & License

- DEVJUN (`https://devjun.net`, `devjun@devjun.net`)
- [MIT License](LICENSE)
