#!/usr/bin/env python3
"""5단계 - 내부 서비스 호출·접근.

게이트웨이가 서비스 ID 로 자동 만든 경로(/module-svc-member/...)를 통해, 원래는 내부망에서만
쓰이는 회원 서비스 API 와 actuator 에 도달한다. 대상은 2단계의 라우트 목록에서 얻은 서비스 ID 다.

사용: python3 06_internal_service.py
"""
import labhttp as L

STAGE = "5-internal-service"
MEMBER = "module-svc-member"

# 존재할 수 있는 다른 서비스 ID 도 찔러 본다 (404 면 없는 서비스, 503 이면 있지만 내려간 서비스).
GUESS = ["module-svc-order", "module-svc-coupon", "module-svc-point", "eureka-server", "config-server"]


def main():
    L.log("=== 5단계 내부 서비스 호출 ===")
    evidence = {"calls": [], "guessed_services": {}}

    L.log("--- 내부 API 호출 (인증 없음) ---")
    calls = [
        ("GET", f"{MEMBER}/api/members/2", None, "회원 1건 조회 (ID 만으로)"),
        ("GET", f"{MEMBER}/api/admin/members", None, "숨겨진 관리자 API: 전체 회원 목록"),
        ("POST", f"{MEMBER}/api/auth/login", {"loginId": "labadmin"}, "로그인 → JWT 발급"),
    ]
    token = None
    for method, path, body, note in calls:
        row, payload = L.request(method, L.url(path), body=body, stage=STAGE, note=note)
        text = payload.decode("utf-8", "replace")
        evidence["calls"].append({"method": method, "path": "/" + path, "status": row["status"],
                                  "bytes": row["resp_bytes"], "body": text[:2000], "note": note})
        L.log(f"{method} /{path} -> {row['status']}  # {note}")
        print("  " + text[:400])
        doc = L.as_json(payload) or {}
        if isinstance(doc, dict) and doc.get("accessToken"):
            token = doc["accessToken"]

    if token:
        row, payload = L.request("GET", L.url(f"{MEMBER}/api/members/me"), stage=STAGE,
                                 headers={"Authorization": "Bearer " + token}, note="발급받은 JWT 로 본인 조회")
        L.log(f"GET /{MEMBER}/api/members/me -> {row['status']}  # 발급받은 JWT 사용")
        print("  " + payload.decode("utf-8", "replace")[:400])
        evidence["calls"].append({"method": "GET", "path": f"/{MEMBER}/api/members/me",
                                  "status": row["status"], "bytes": row["resp_bytes"],
                                  "body": payload.decode("utf-8", "replace")[:2000], "note": "발급받은 JWT 사용"})

    L.log("--- 회원 서비스의 actuator 도 직접 도달 ---")
    for path in [f"{MEMBER}/actuator/health", f"{MEMBER}/actuator/info", f"{MEMBER}/actuator/loggers"]:
        row, _ = L.request("GET", L.url(path), stage=STAGE, note="actuator via service id")
        L.log(f"GET /{path} -> {row['status']} ({row['resp_bytes']} B)")
        evidence["calls"].append({"method": "GET", "path": "/" + path, "status": row["status"],
                                  "bytes": row["resp_bytes"], "note": "actuator via service id"})

    L.log("--- 다른 내부 서비스 ID 추측 ---")
    for service in GUESS:
        row, _ = L.request("GET", L.url(f"{service}/actuator/env"), stage=STAGE, note="guess service id")
        evidence["guessed_services"][service] = row["status"]
        L.log(f"GET /{service}/actuator/env -> {row['status']}")

    L.save("internal-service.json", evidence)
    L.log("저장: internal-service.json")


if __name__ == "__main__":
    main()
