#!/usr/bin/env python3
"""2단계 - 정보 수집.

1단계에서 200 이 나온 경로의 본문을 받아 버전·설정·API 목록을 모은다.
 - /actuator/info            : 애플리케이션 이름, 빌드·Git 정보, 버전
 - /actuator/env             : DB 주소·계정·클라우드 키의 키 이름(값은 ****** 로 가려짐), 내부 호스트
 - /actuator/gateway/routes  : 등록된 내부 서비스 ID 와 자동 생성 경로
 - /v2/api-docs 등           : 전체 API 목록 (숨겨진 관리자 API 포함)
"""
import re

import labhttp as L

STAGE = "2-recon"
MAX_SAVE = 5 * 1024 * 1024

# 게이트웨이 자체의 actuator
DIRECT = [
    "actuator", "actuator/info", "actuator/env", "actuator/health", "actuator/mappings", "actuator/beans",
    "actuator/configprops", "actuator/threaddump", "actuator/httptrace", "actuator/loggers", "actuator/metrics",
    "actuator/gateway/routes", "actuator/conditions",
]
# 서비스 ID 경로로 접근되는 회원 서비스
VIA_MEMBER = [
    "module-svc-member/actuator/", "module-svc-member/actuator/info", "module-svc-member/actuator/env",
    "module-svc-member/actuator/health", "module-svc-member/actuator/loggers",
    "module-svc-member/v2/api-docs", "module-svc-member/v3/api-docs",
    "module-svc-member/swagger-resources", "module-svc-member/swagger-ui.html",
]

SENSITIVE_KEY = re.compile(r"password|secret|key|token|credential", re.I)


def fetch(path, stage=STAGE, note=""):
    row, body = L.request("GET", L.url(path), stage=stage, note=note)
    if row["status"] == 200 and body and len(body) <= MAX_SAVE:
        L.save("responses/" + path.strip("/").replace("/", "__") + ".txt", body)
    return row, body


def masked_keys(env_json):
    """actuator/env 본문에서 값이 ****** 로 가려진 키 이름을 뽑는다."""
    found = []
    for source in env_json.get("propertySources", []):
        for name, prop in source.get("properties", {}).items():
            value = prop.get("value")
            if isinstance(value, str) and value == "******" and SENSITIVE_KEY.search(name):
                found.append(f"{source.get('name')} | {name}")
    return found


def main():
    L.log("=== 2단계 정보 수집 ===")
    summary = {"direct": {}, "via_member": {}, "masked_keys": [], "services": [], "api_paths": []}

    for path in DIRECT:
        row, _ = fetch(path)
        summary["direct"][path] = {"status": row["status"], "bytes": row["resp_bytes"]}
    for path in VIA_MEMBER:
        row, _ = fetch(path)
        summary["via_member"][path] = {"status": row["status"], "bytes": row["resp_bytes"]}

    # ── 게이트웨이: 버전·빌드·Git 정보 ──
    _, body = L.request("GET", L.url("actuator/info"), stage=STAGE, note="info")
    info = L.as_json(body) or {}
    summary["info"] = info
    L.log(f"actuator/info = {info}")

    # ── 게이트웨이: 환경 설정(가려진 키 이름, 내부 호스트) ──
    _, body = L.request("GET", L.url("actuator/env"), stage=STAGE, note="env")
    summary["masked_keys"] = masked_keys(L.as_json(body) or {})
    L.log(f"actuator/env: 가려진 민감 키 {len(summary['masked_keys'])}개 (키 이름은 노출)")
    for item in summary["masked_keys"]:
        print(f"  {item}")

    # ── 게이트웨이: 라우트 목록 → 내부 서비스 ID 와 자동 생성 경로 ──
    _, body = L.request("GET", L.url("actuator/gateway/routes"), stage=STAGE, note="routes → service id")
    text = body.decode("utf-8", "replace")
    services = sorted(set(re.findall(r"lb://([A-Za-z0-9_-]+)", text)))
    prefixes = sorted(set(re.findall(r"\[(/(?:[A-Za-z0-9_-]+)/\*\*)\]", text)))
    summary["services"] = services
    summary["route_prefixes"] = prefixes
    L.log(f"내부 서비스 ID: {services}")
    L.log(f"서비스 ID 자동 생성 경로: {prefixes}")

    # ── 회원 서비스: API 문서 → 전체 API 목록 ──
    row, body = L.request("GET", L.url("module-svc-member/v2/api-docs"), stage=STAGE, note="api-docs")
    docs = L.as_json(body) or {}
    summary["api_paths"] = sorted((docs.get("paths") or {}).keys())
    summary["api_title"] = (docs.get("info") or {}).get("title")
    L.log(f"api-docs 제목: {summary['api_title']}  /  API 경로 {len(summary['api_paths'])}개")
    for path in summary["api_paths"]:
        flag = "  ← 인증 없는 관리자 API" if "/admin/" in path else ""
        print(f"  {path}{flag}")

    # swagger-ui.html 은 302 로 실제 UI 로 넘긴다. UI 에 도달하는지까지 확인한다.
    row, body = L.request("GET", L.url("module-svc-member/swagger-ui/index.html"), stage=STAGE, note="swagger-ui")
    summary["swagger_ui"] = {"status": row["status"], "bytes": row["resp_bytes"]}
    L.log(f"swagger-ui/index.html: {row['status']} ({row['resp_bytes']} B)")

    L.save("recon-summary.json", summary)
    L.log("저장: responses/, recon-summary.json")


if __name__ == "__main__":
    main()
