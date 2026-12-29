# mcp-stateless-security-kit

[![CI](https://github.com/DEVJUN-LAB/mcp-stateless-security-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/DEVJUN-LAB/mcp-stateless-security-kit/actions/workflows/ci.yml)

로컬 `stdio` 기반 MCP 서버를 로드밸런서 뒤의 다중 컨테이너(Stateless Streamable HTTP) 환경으로 옮길 때 필요한 보안 경계 검증 유틸리티입니다. 외부 MCP 서버가 도구 설명·스키마를 몰래 바꾸는 스킬 변조(Rug-pull) 탐지, `Origin`/JSON-RPC 2.0/무상태 HMAC 토큰 검증, 기본 거부 RBAC + 승인 게이트(HITL), 변조 탐지형 감사 로그를 Python 3.11+ 표준 라이브러리만으로 구현했습니다.

## Installation (설치 순서)

Python 3.11+ 환경에서 아래 순서대로 실행합니다.

```bash
git clone https://github.com/DEVJUN-LAB/mcp-stateless-security-kit.git
cd mcp-stateless-security-kit
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
mcp-sec --help
```

Windows: `.venv\Scripts\activate` · 기여: [CONTRIBUTING.md](CONTRIBUTING.md)

## Included Components

| Module | Control Point | Details |
|---|---|---|
| `integrity.py` | 원격 도구·스킬 무결성 | Canonical JSON `SHA-256` 락파일 대조 (`TOOL_MODIFIED`, `TOOL_ADDED_UNPINNED`, `TOOL_REMOVED`) |
| `stateless.py` | Streamable HTTP 요청 입구 | 명시적 `Origin` 허용 목록(`*` 거부), JSON-RPC 2.0 검증, HMAC-SHA256 토큰 검증 |
| `policy.py` | 도구 실행 직전 인가 | 미등록 도구 기본 거부(`DENY`), 스코프 검사, 민감 작업 `REQUIRE_APPROVAL` 반환 |
| `audit.py` | 사후 추적 및 증적 | `SHA-256` 해시 체인 `AuditEntry`, 로그 내 시크릿 마스킹, JSONL 내보내기 및 `verify_chain()` |
| `cli.py` | 배포·CI 게이트 | `mcp-sec pin`/`verify` (변조 시 `exit 1`), `verify-audit` (감사 로그 해시 체인 검증), `check-policy` (인가 드라이런) |

## Pin & Verify Workflow

검토가 끝난 MCP 도구 매니페스트의 해시 락파일을 생성한 뒤, 배포 전이나 런타임 기동 시 대조합니다.

```bash
mcp-sec pin examples/sample_manifest.json -o /tmp/mcp.lock.json
mcp-sec verify examples/sample_manifest.json --lock examples/sample_lock.json
mcp-sec verify examples/sample_manifest.json --lock examples/sample_lock.json --format json
```

## Audit Log Verification (`verify-audit`)

`AuditLog.to_jsonl()` 형식(JSONL, 한 줄당 엔트리 1개)의 해시 체인이 변조되지 않았는지 CI·운영 점검에서 검증합니다. 빈 줄은 무시합니다.

```bash
mcp-sec verify-audit audit.jsonl
mcp-sec verify-audit audit.jsonl --format json
```

| 상황 | 출력 | Exit code |
|---|---|---|
| 체인 정상 | `[PASS] entries=<n> reason=chain_intact` | `0` |
| 변조·체인 불일치 (시퀀스/`prev_hash`/엔트리 해시) | `[FAIL] ... reason=hash_chain_mismatch` | `1` |
| 빈 파일 (엔트리 0개) | `[FAIL] entries=0 reason=empty_audit_log` | `1` |
| 파싱 오류·필드 누락·파일 없음 | stderr에 `Error verifying audit log: ...` | `1` |

빈 파일은 해시 체인 관점에서는 자명하게 통과하지만 운영 증적으로는 아무것도 검증하지 못하므로, 의도적으로 실패(`exit 1`)로 처리합니다.

## Example Flow

1. `mcp-sec pin`으로 검토된 도구 매니페스트의 락파일을 만듭니다.
2. 배포 전 `mcp-sec verify`로 매니페스트 변조 여부를 확인합니다.
3. `mcp-sec check-policy`로 도구 호출 인가 결과를 미리 확인합니다.
4. [`examples/gateway_demo.py`](examples/gateway_demo.py)로 요청 입구부터 승인 게이트와 감사 기록까지의 흐름을 실행합니다.
5. 실행 후 `mcp-sec verify-audit`로 감사 로그 해시 체인을 검증합니다.


## Policy Dry-Run (`check-policy`)

배포 전에 정책 파일 기준으로 특정 도구 호출이 허용되는지 미리 판정합니다. 스코프는 주어진 값 그대로 사용하며 토큰 검증은 하지 않는 드라이런입니다(내부 클레임은 `sub="cli-dry-run"`으로 구성됩니다). 정책 파일 형식은 [examples/policy.example.json](examples/policy.example.json)을 참고하세요.

```bash
# ALLOW (exit 0)
mcp-sec check-policy examples/policy.example.json --tool read_orders --scopes orders:read

# REQUIRE_APPROVAL (exit 2) — 승인 게이트가 걸린 도구
mcp-sec check-policy examples/policy.example.json --tool refund_order --scopes orders:write

# ALLOW (exit 0) — 사람 승인이 끝난 상태를 시뮬레이션
mcp-sec check-policy examples/policy.example.json --tool refund_order --scopes orders:write --human-approved

# DENY (exit 1) — 미등록 도구(기본 거부) 또는 스코프 부족
mcp-sec check-policy examples/policy.example.json --tool delete_everything --scopes orders:read,orders:write

# CI 파이프라인 연동용 JSON 출력
mcp-sec check-policy examples/policy.example.json --tool refund_order --scopes orders:write --format json
```

`--scopes`는 쉼표 구분이며 빈 문자열(`--scopes ""`)도 허용됩니다.

| 판정 | 의미 | Exit code |
|---|---|---|
| `ALLOW` | 스코프 충족, 승인 게이트 없음 또는 승인 완료 | `0` |
| `REQUIRE_APPROVAL` | 스코프는 충족하나 사람 승인(HITL) 필요 | `2` |
| `DENY` | 미등록 도구(기본 거부) 또는 필수 스코프 부족 | `1` |
| 입력 오류 | 정책 파일 없음·형식 오류 (stderr에 `Error checking policy: ...`) | `1` |

`REQUIRE_APPROVAL`을 `DENY`와 다른 코드(`2`)로 구분하므로, CI에서 "승인 대기"와 "거부"를 다르게 처리할 수 있습니다. 입력 오류는 stderr 메시지로 `DENY` 판정과 구분됩니다.

## GitHub Actions

[examples/github-action-mcp-sec.yml](examples/github-action-mcp-sec.yml)을 사용하는 레포의 `.github/workflows/mcp-sec.yml`로 복사하면, PR마다 매니페스트가 검토된 락파일과 일치하는지 검증합니다. 복사 후 파일 상단의 `MANIFEST_PATH`/`LOCK_PATH` 환경 변수를 실제 매니페스트·락파일 경로로 바꾸세요. 도구가 추가·삭제·수정되면 `mcp-sec verify`가 `exit 1`로 실패해 PR 체크가 막힙니다.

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
- [사내 시스템에 MCP를 붙일 때 먼저 정해야 할 권한·감사 설계](https://devjun.net/mcp-permission-audit-design/?utm_source=github&utm_medium=readme&utm_campaign=mcp_sec)
- [프로덕션 MCP 게이트웨이·A2A·OTel·Eval 파이프라인](https://devjun.net/production-mcp-gateway-a2a-otel-eval-pipeline/?utm_source=github&utm_medium=readme&utm_campaign=mcp_sec)

## Contact & License

- DEVJUN (`https://devjun.net`, `devjun@devjun.net`)
- [MIT License](LICENSE)
